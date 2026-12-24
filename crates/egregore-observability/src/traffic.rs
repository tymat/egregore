//! Traffic accounting (openspec change `add-observability`; wraith
//! traffic counters parity): bytes per class × direction, split
//! today/lifetime, rolling over daily at 03:00.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Traffic classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum TrafficClass {
    Irc,
    Botnet,
    Console,
    Transfer,
}

impl TrafficClass {
    pub const ALL: [TrafficClass; 4] = [
        TrafficClass::Irc,
        TrafficClass::Botnet,
        TrafficClass::Console,
        TrafficClass::Transfer,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TrafficClass::Irc => "irc",
            TrafficClass::Botnet => "botnet",
            TrafficClass::Console => "console",
            TrafficClass::Transfer => "transfer",
        }
    }
}

/// Direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Rx,
    Tx,
}

impl Dir {
    pub fn name(self) -> &'static str {
        match self {
            Dir::Rx => "rx",
            Dir::Tx => "tx",
        }
    }
}

/// The unix-time seconds since the day start.
fn day_key(unix: u64) -> u64 {
    unix / 86_400
}

/// The next 03:00 rollover boundary at or after `unix` (pure,
/// testable): 3am of the current day, or of the next day once past.
pub fn next_rollover(unix: u64) -> u64 {
    let day_start = day_key(unix).saturating_mul(86_400);
    let three_am = day_start.saturating_add(3 * 3600);
    if unix >= three_am {
        three_am.saturating_add(86_400)
    } else {
        three_am
    }
}

/// Byte counters per class × direction × {today, lifetime}.
pub struct TrafficAccountant {
    today: [[AtomicU64; 2]; 4],
    lifetime: [[AtomicU64; 2]; 4],
    state: Mutex<(u64, u64)>, // (current day key, next rollover)
}

impl TrafficAccountant {
    pub fn new(unix_now: u64) -> Self {
        TrafficAccountant {
            today: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            lifetime: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            state: Mutex::new((day_key(unix_now), next_rollover(unix_now))),
        }
    }

    fn index(class: TrafficClass, dir: Dir) -> (usize, usize) {
        let class = match class {
            TrafficClass::Irc => 0usize,
            TrafficClass::Botnet => 1,
            TrafficClass::Console => 2,
            TrafficClass::Transfer => 3,
        };
        let dir = match dir {
            Dir::Rx => 0usize,
            Dir::Tx => 1,
        };
        (class, dir)
    }

    /// Record `bytes`; rolls the today counters at 03:00.
    pub fn record(&self, class: TrafficClass, dir: Dir, bytes: u64, unix_now: u64) {
        if let Ok(mut state) = self.state.lock() {
            if unix_now >= state.1 {
                for row in &self.today {
                    for cell in row {
                        cell.store(0, Ordering::Relaxed);
                    }
                }
                state.0 = day_key(unix_now);
                state.1 = next_rollover(unix_now);
            }
        }
        let (class, dir) = Self::index(class, dir);
        if let Some(cell) = self.today.get(class).and_then(|row| row.get(dir)) {
            cell.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(cell) = self.lifetime.get(class).and_then(|row| row.get(dir)) {
            cell.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// (class, dir, today, lifetime) snapshot.
    pub fn snapshot(&self) -> Vec<(TrafficClass, Dir, u64, u64)> {
        TrafficClass::ALL
            .iter()
            .flat_map(|class| [Dir::Rx, Dir::Tx].map(|dir| (*class, dir)))
            .map(|(class, dir)| {
                let (c, d) = Self::index(class, dir);
                let today = self
                    .today
                    .get(c)
                    .and_then(|row| row.get(d))
                    .map(|cell| cell.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let lifetime = self
                    .lifetime
                    .get(c)
                    .and_then(|row| row.get(d))
                    .map(|cell| cell.load(Ordering::Relaxed))
                    .unwrap_or(0);
                (class, dir, today, lifetime)
            })
            .collect()
    }
}

/// Human byte formatting (KiB/MiB/GiB, one decimal).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value >= KIB * KIB * KIB {
        format!("{:.1} GiB", value / (KIB * KIB * KIB))
    } else if value >= KIB * KIB {
        format!("{:.1} MiB", value / (KIB * KIB))
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollover_boundaries() {
        // 2026-12-25 00:30 → 03:00 same day.
        let midnight = 1_767_225_600u64; // 00:00 UTC
        assert_eq!(next_rollover(midnight + 1800), midnight + 3 * 3600);
        // 03:00 sharp rolls to the NEXT 03:00.
        assert_eq!(
            next_rollover(midnight + 3 * 3600),
            midnight + 86_400 + 3 * 3600
        );
        // 23:00 → next day's 03:00.
        assert_eq!(
            next_rollover(midnight + 23 * 3600),
            midnight + 86_400 + 3 * 3600
        );
    }

    #[test]
    fn counters_split_and_roll() {
        let t0 = 1_767_225_600u64; // day start
        let acc = TrafficAccountant::new(t0 + 100);
        acc.record(TrafficClass::Irc, Dir::Rx, 100, t0 + 200);
        acc.record(TrafficClass::Irc, Dir::Rx, 50, t0 + 300);
        acc.record(TrafficClass::Botnet, Dir::Tx, 10, t0 + 300);
        let snap = acc.snapshot();
        assert!(snap.contains(&(TrafficClass::Irc, Dir::Rx, 150, 150)));
        assert!(snap.contains(&(TrafficClass::Botnet, Dir::Tx, 10, 10)));
        // Past 03:00: today resets, lifetime keeps.
        let next_day = t0 + 86_400 + 500;
        acc.record(TrafficClass::Irc, Dir::Rx, 7, next_day);
        let snap = acc.snapshot();
        assert!(snap.contains(&(TrafficClass::Irc, Dir::Rx, 7, 157)));
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }
}
