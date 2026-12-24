//! DNS resolver cache with flush (openspec change
//! `add-observability`; wraith `.dns` parity): a small TTL cache in
//! front of the system resolver, observable and flushable via the
//! debug surface.

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Cache entry.
struct Entry {
    addrs: Vec<SocketAddr>,
    at: Instant,
    hits: u64,
}

/// A TTL cache in front of `ToSocketAddrs`.
pub struct DnsCache {
    ttl: Duration,
    entries: Mutex<HashMap<String, Entry>>,
    lookups: Mutex<(u64, u64)>, // (total, cache hits)
}

impl DnsCache {
    pub fn new(ttl: Duration) -> Self {
        DnsCache {
            ttl,
            entries: Mutex::new(HashMap::new()),
            lookups: Mutex::new((0, 0)),
        }
    }

    /// Resolve `host:port` through the cache (system resolver on a
    /// miss). Errors pass through uncached (negative caching of
    /// transient failures would be its own policy).
    pub fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        let key = format!("{host}:{port}");
        {
            let mut entries = match self.entries.lock() {
                Ok(entries) => entries,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(entry) = entries.get_mut(&key) {
                if entry.at.elapsed() < self.ttl {
                    entry.hits = entry.hits.saturating_add(1);
                    if let Ok(mut stats) = self.lookups.lock() {
                        stats.0 = stats.0.saturating_add(1);
                        stats.1 = stats.1.saturating_add(1);
                    }
                    return Ok(entry.addrs.clone());
                }
            }
        }
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(
                key,
                Entry {
                    addrs: addrs.clone(),
                    at: Instant::now(),
                    hits: 0,
                },
            );
        }
        if let Ok(mut stats) = self.lookups.lock() {
            stats.0 = stats.0.saturating_add(1);
        }
        Ok(addrs)
    }

    /// Drop every cached entry; returns the number flushed.
    pub fn flush(&self) -> usize {
        match self.entries.lock() {
            Ok(mut entries) => entries.drain().count(),
            Err(poisoned) => poisoned.into_inner().drain().count(),
        }
    }

    /// Debug snapshot: (host, age-secs, hits) rows plus lookup
    /// stats.
    pub fn snapshot(&self) -> (Vec<(String, u64, u64)>, (u64, u64)) {
        let rows = match self.entries.lock() {
            Ok(entries) => entries
                .iter()
                .map(|(key, entry)| {
                    (
                        key.clone(),
                        u64::try_from(entry.at.elapsed().as_secs()).unwrap_or(0),
                        entry.hits,
                    )
                })
                .collect(),
            Err(poisoned) => poisoned
                .into_inner()
                .keys()
                .cloned()
                .map(|k| (k, 0, 0))
                .collect(),
        };
        let stats = match self.lookups.lock() {
            Ok(stats) => *stats,
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        (rows, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_resolves_and_flushes() {
        let cache = DnsCache::new(Duration::from_secs(3600));
        let first = cache.resolve("localhost", 12345).unwrap();
        assert!(!first.is_empty());
        let second = cache.resolve("localhost", 12345).unwrap();
        assert_eq!(first, second);
        let (rows, (total, hits)) = cache.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(total, 2);
        assert_eq!(hits, 1);
        assert_eq!(cache.flush(), 1);
        let (rows, _) = cache.snapshot();
        assert!(rows.is_empty());
        // Unknown hosts error without caching.
        assert!(cache.resolve("no-such-host.invalid", 1).is_err());
        let (rows, _) = cache.snapshot();
        assert!(rows.is_empty());
    }
}
