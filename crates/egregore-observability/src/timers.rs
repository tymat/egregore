//! Timer inventory (openspec change `add-observability`; wraith
//! `.timers` parity): recurring timers register themselves for the
//! debug surface.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// One registered timer's view.
#[derive(Debug, Clone)]
pub struct TimerInfo {
    pub name: String,
    pub interval: Duration,
    pub registered_at: Instant,
}

#[derive(Default)]
pub struct TimerRegistry {
    timers: Mutex<Vec<TimerInfo>>,
}

impl TimerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or refresh) a timer by name.
    pub fn register(&self, name: &str, interval: Duration) {
        let info = TimerInfo {
            name: name.to_string(),
            interval,
            registered_at: Instant::now(),
        };
        let mut timers = match self.timers.lock() {
            Ok(timers) => timers,
            Err(poisoned) => poisoned.into_inner(),
        };
        match timers.iter_mut().find(|t| t.name == info.name) {
            Some(slot) => *slot = info,
            None => timers.push(info),
        }
    }

    /// Snapshot: (name, interval-secs, age-secs).
    pub fn snapshot(&self) -> Vec<(String, u64, u64)> {
        let timers = match self.timers.lock() {
            Ok(timers) => timers,
            Err(poisoned) => poisoned.into_inner(),
        };
        timers
            .iter()
            .map(|t| {
                (
                    t.name.clone(),
                    t.interval.as_secs(),
                    u64::try_from(t.registered_at.elapsed().as_secs()).unwrap_or(0),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_and_snapshots() {
        let registry = TimerRegistry::new();
        registry.register("sweep", Duration::from_secs(10));
        registry.register("sweep", Duration::from_secs(10)); // idempotent
        registry.register("ping", Duration::from_secs(30));
        let snap = registry.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.contains(&("sweep".to_string(), 10, 0)));
        assert!(snap.contains(&("ping".to_string(), 30, 0)));
    }
}
