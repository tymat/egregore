//! Server pool rotation (openspec change `add-irc-client`).
//!
//! Wraith parity: shuffle-on-load, round-robin rotation, `server-
//! cycle-wait` backoff between full cycles, and jump-to-specific-
//! server. Pool order derives from the config (or a runtime `set
//! servers` override — the caller owns which list seeds the pool).

use std::time::Duration;

use egregore_core::config::ServerEntry;
use rand::Rng;

/// Default `server-cycle-wait` (wraith default: 30s between
/// attempts).
pub const DEFAULT_CYCLE_WAIT: Duration = Duration::from_secs(30);

/// An ordered, rotating pool of IRC servers.
#[derive(Debug, Clone)]
pub struct ServerPool {
    entries: Vec<ServerEntry>,
    cursor: usize,
    /// Failures on the current entry (reset by [`ServerPool::mark_ok`]).
    consecutive_failures: u32,
    cycle_wait: Duration,
    /// Jump target: tried before normal rotation resumes.
    jump: Option<usize>,
}

impl ServerPool {
    /// Build a pool, shuffling the entry order (wraith
    /// shuffle-on-load). An empty pool is legal (it fails to connect)
    /// so misconfiguration surfaces at connect time.
    pub fn shuffled(entries: Vec<ServerEntry>) -> Self {
        let mut entries = entries;
        shuffle(&mut entries);
        ServerPool {
            entries,
            cursor: 0,
            consecutive_failures: 0,
            cycle_wait: DEFAULT_CYCLE_WAIT,
            jump: None,
        }
    }

    /// A pool in config order (tests, deterministic paths).
    pub fn ordered(entries: Vec<ServerEntry>) -> Self {
        ServerPool {
            entries,
            cursor: 0,
            consecutive_failures: 0,
            cycle_wait: DEFAULT_CYCLE_WAIT,
            jump: None,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn cycle_wait(&self) -> Duration {
        self.cycle_wait
    }

    pub fn set_cycle_wait(&mut self, wait: Duration) {
        self.cycle_wait = wait;
    }

    /// The entry the next connection attempt will use. Does not
    /// advance; a jump target wins over the cursor.
    pub fn peek(&self) -> Option<&ServerEntry> {
        self.jump.and_then(|idx| self.entries.get(idx)).or_else(|| {
            self.entries
                .get(self.cursor.checked_rem(self.entries.len())?)
        })
    }

    /// Consume the current target and advance to the next one. A
    /// full pass over the pool gates on `cycle_wait` (the caller
    /// sleeps before retrying; this returns how long to wait).
    pub fn advance(&mut self) -> Option<(ServerEntry, Duration)> {
        if self.entries.is_empty() {
            return None;
        }
        let idx = match self.jump.take() {
            Some(idx) => idx.min(self.entries.len().saturating_sub(1)),
            None => self.cursor.checked_rem(self.entries.len())?,
        };
        let entry = self.entries.get(idx)?.clone();
        self.cursor = idx.saturating_add(1);
        // Wrapping a full cycle means the whole pool failed: report
        // the cycle-wait backoff instead of hammering entry 0 again.
        let wait = if self.cursor.is_multiple_of(self.entries.len()) && self.entries.len() > 1 {
            self.cycle_wait
        } else {
            Duration::ZERO
        };
        Some((entry, wait))
    }

    /// Record a connection failure on the current entry.
    pub fn mark_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }

    /// Record a successful connection.
    pub fn mark_ok(&mut self) {
        self.consecutive_failures = 0;
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Jump to a specific server on the next attempt (`.jump`
    /// semantics). Matches on host (case-insensitively) or
    /// host:port; returns false when no entry matches.
    pub fn jump_to(&mut self, target: &str) -> bool {
        let target = target.trim().to_ascii_lowercase();
        if let Some(idx) = self.entries.iter().position(|entry| {
            format!("{}:{}", entry.host.to_ascii_lowercase(), entry.port) == target
        }) {
            self.jump = Some(idx);
            return true;
        }
        if let Some(idx) = self
            .entries
            .iter()
            .position(|entry| entry.host.to_ascii_lowercase() == target)
        {
            self.jump = Some(idx);
            return true;
        }
        false
    }

    /// Replace the pool contents (runtime `set servers` override),
    /// shuffling the new order.
    pub fn replace(&mut self, entries: Vec<ServerEntry>) {
        *self = ServerPool::shuffled(entries);
    }

    /// Every entry, in current rotation order.
    pub fn entries(&self) -> &[ServerEntry] {
        &self.entries
    }
}

/// Fisher–Yates shuffle (in-place; `gen_range(0..=i)` keeps the
/// index math lint-clean).
fn shuffle<T>(slice: &mut [T]) {
    let mut rng = rand::thread_rng();
    for i in (1..slice.len()).rev() {
        let j = rng.gen_range(0..=i);
        slice.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn entry(host: &str, port: u16) -> ServerEntry {
        ServerEntry {
            host: host.to_string(),
            port,
            tls: false,
            password: None,
            family: egregore_core::config::Family::Any,
        }
    }

    #[test]
    fn rotates_round_robin() {
        let mut pool = ServerPool::ordered(vec![entry("a", 1), entry("b", 2), entry("c", 3)]);
        let hosts: Vec<String> = (0..5).map(|_| pool.advance().unwrap().0.host).collect();
        assert_eq!(hosts, vec!["a", "b", "c", "a", "b"]);
    }

    #[test]
    fn full_cycle_gates_on_cycle_wait() {
        let mut pool = ServerPool::ordered(vec![entry("a", 1), entry("b", 2)]);
        assert_eq!(pool.advance().unwrap().1, Duration::ZERO);
        assert_eq!(pool.advance().unwrap().1, DEFAULT_CYCLE_WAIT);
        assert_eq!(pool.advance().unwrap().1, Duration::ZERO);
        pool.set_cycle_wait(Duration::from_secs(5));
        assert_eq!(pool.advance().unwrap().1, Duration::from_secs(5));
    }

    #[test]
    fn jump_targets_and_resumes() {
        let mut pool = ServerPool::ordered(vec![entry("a", 1), entry("b", 2), entry("c", 3)]);
        assert!(pool.jump_to("B:2"));
        assert_eq!(pool.advance().unwrap().0.host, "b");
        // Rotation resumes from after the jump target.
        assert_eq!(pool.advance().unwrap().0.host, "c");
        assert!(pool.jump_to("a"));
        assert_eq!(pool.advance().unwrap().0.host, "a");
        assert!(!pool.jump_to("nope"));
        assert_eq!(pool.advance().unwrap().0.host, "b");
    }

    #[test]
    fn failure_accounting() {
        let mut pool = ServerPool::ordered(vec![entry("a", 1)]);
        pool.mark_failure();
        pool.mark_failure();
        assert_eq!(pool.consecutive_failures(), 2);
        pool.mark_ok();
        assert_eq!(pool.consecutive_failures(), 0);
    }

    #[test]
    fn shuffle_keeps_membership() {
        let entries: Vec<ServerEntry> = (0..20).map(|i| entry(&format!("h{i}"), 6667)).collect();
        let pool = ServerPool::shuffled(entries);
        let mut hosts: Vec<String> = pool.entries().iter().map(|e| e.host.clone()).collect();
        hosts.sort();
        let mut expected: Vec<String> = (0..20).map(|i| format!("h{i}")).collect();
        expected.sort();
        assert_eq!(hosts, expected);
    }

    #[test]
    fn empty_pool_fails_cleanly() {
        let mut pool = ServerPool::ordered(vec![]);
        assert!(pool.advance().is_none());
        assert!(pool.peek().is_none());
        assert!(!pool.jump_to("x"));
    }
}
