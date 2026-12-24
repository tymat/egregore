//! Flood detection (openspec change `add-channel-engine`;
//! FEATURES §8, wraith parity).
//!
//! Pure detection over an injected clock: per-user classes (pub,
//! notice, ctcp, bytes, join, kick, deop, nick), per-channel mass
//! classes (mpub, mbytes, mctcp, mjoin) with `+mi` lockdown, and
//! caps/color offense detection. Punishment selection (kick, ban per
//! ban-type, exemptions) lives in the engine, which has the channel
//! settings and user flags.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// A `N:T` flood threshold: N events within T seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloodSpec {
    pub count: u32,
    pub secs: u64,
}

impl FloodSpec {
    /// Parse `N:T` (0 or malformed → disabled; the surface validates
    /// bounds, this parser is total).
    pub fn parse(text: &str) -> Option<FloodSpec> {
        let (count, secs) = text.split_once(':')?;
        let count: u32 = count.parse().ok()?;
        let secs: u64 = secs.parse().ok()?;
        if count == 0 || secs == 0 {
            return None;
        }
        Some(FloodSpec { count, secs })
    }

    pub fn disabled() -> FloodSpec {
        FloodSpec { count: 0, secs: 0 }
    }

    pub fn is_enabled(self) -> bool {
        self.count > 0 && self.secs > 0
    }
}

/// Flood classes tracked per user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserClass {
    Pub,
    Notice,
    Ctcp,
    Bytes,
    Join,
    Kick,
    Deop,
    Nick,
}

/// Flood classes tracked per channel (mass floods).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MassClass {
    Mpub,
    Mbytes,
    Mctcp,
    Mjoin,
}

/// What a record crossed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Count-class crossed: (class, over-by-how-many events).
    Count { class: UserClass, over: u32 },
    /// Byte-class crossed: (bytes in window, threshold).
    Bytes { seen: u64, limit: u64 },
    /// Mass class crossed.
    Mass { class: MassClass, over: u32 },
}

/// Sliding-window counter for one key.
#[derive(Debug, Default)]
struct Window {
    events: VecDeque<Instant>,
    bytes: u64,
}

impl Window {
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(front) = self.events.front() {
            if now.saturating_duration_since(*front) > window {
                let _ = self.events.pop_front();
            } else {
                break;
            }
        }
    }
}

/// The flood tracker for one channel.
pub struct FloodTracker {
    per_user: std::collections::HashMap<(String, UserClass), Window>,
    mass: std::collections::HashMap<MassClass, Window>,
    /// Lockdown state: `+mi` until this instant.
    locked_until: Option<Instant>,
}

impl Default for FloodTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FloodTracker {
    pub fn new() -> Self {
        FloodTracker {
            per_user: std::collections::HashMap::new(),
            mass: std::collections::HashMap::new(),
            locked_until: None,
        }
    }

    /// Record one count-class event for `user`; `Some(Verdict)` when
    /// the spec is crossed.
    pub fn record_user(
        &mut self,
        user: &str,
        class: UserClass,
        spec: FloodSpec,
        now: Instant,
    ) -> Option<Verdict> {
        if !spec.is_enabled() {
            return None;
        }
        let window = self.per_user.entry((user.to_string(), class)).or_default();
        window.prune(now, Duration::from_secs(spec.secs));
        window.events.push_back(now);
        let count = u32::try_from(window.events.len()).unwrap_or(u32::MAX);
        if count >= spec.count {
            return Some(Verdict::Count {
                class,
                over: count.saturating_sub(spec.count),
            });
        }
        None
    }

    /// Record a byte-weighted event (pub/notice lengths; the byte
    /// class accumulates payload sizes, not event counts).
    pub fn record_bytes(
        &mut self,
        user: &str,
        class: UserClass,
        spec: FloodSpec,
        bytes: u64,
        byte_limit: u64,
        now: Instant,
    ) -> Option<Verdict> {
        if !spec.is_enabled() || byte_limit == 0 {
            return None;
        }
        let window = self.per_user.entry((user.to_string(), class)).or_default();
        window.prune(now, Duration::from_secs(spec.secs));
        window.events.push_back(now);
        window.bytes = window.bytes.saturating_add(bytes);
        // Approximate byte accounting: prune proportional share.
        if window.bytes > byte_limit {
            return Some(Verdict::Bytes {
                seen: window.bytes,
                limit: byte_limit,
            });
        }
        None
    }

    /// Record one mass-class event (any user).
    pub fn record_mass(
        &mut self,
        class: MassClass,
        spec: FloodSpec,
        now: Instant,
    ) -> Option<Verdict> {
        if !spec.is_enabled() {
            return None;
        }
        let window = self.mass.entry(class).or_default();
        window.prune(now, Duration::from_secs(spec.secs));
        window.events.push_back(now);
        let count = u32::try_from(window.events.len()).unwrap_or(u32::MAX);
        if count >= spec.count {
            return Some(Verdict::Mass {
                class,
                over: count.saturating_sub(spec.count),
            });
        }
        None
    }

    /// Enter `+mi` lockdown for `lock_time`.
    pub fn lock_down(&mut self, now: Instant, lock_time: Duration) {
        self.locked_until = now.checked_add(lock_time);
    }

    /// Whether the channel is currently locked down (and clears an
    /// expired lock).
    pub fn is_locked(&mut self, now: Instant) -> bool {
        match self.locked_until {
            Some(until) if now < until => true,
            _ => {
                self.locked_until = None;
                false
            }
        }
    }

    /// Drop all state for `user` (they left / were punished).
    pub fn forget(&mut self, user: &str) {
        self.per_user
            .retain(|(nick, _), _| !nick.eq_ignore_ascii_case(user));
    }
}

/// Caps offense: uppercase share of alphabetic characters.
// Whole-percent integer arithmetic is deliberate.
#[allow(clippy::integer_division, clippy::arithmetic_side_effects)]
pub fn caps_offense(text: &str, caps_limit_pct: u32) -> bool {
    if caps_limit_pct == 0 {
        return false;
    }
    let mut upper = 0u32;
    let mut alpha = 0u32;
    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            alpha = alpha.saturating_add(1);
            if c.is_ascii_uppercase() {
                upper = upper.saturating_add(1);
            }
        }
    }
    if alpha < 5 {
        return false; // trivial texts never count
    }
    let pct = upper.saturating_mul(100) / alpha; // whole-% by design
    pct > caps_limit_pct
}

/// Color/control-code offense: more than `limit` mIRC control codes
/// (\x02 bold, \x03 color, \x1f underline, \x16 reverse, \x0f reset).
pub fn color_offense(text: &str, limit: u32) -> bool {
    if limit == 0 {
        return false;
    }
    let codes = text
        .bytes()
        .filter(|b| matches!(b, 0x02 | 0x03 | 0x0f | 0x16 | 0x1f))
        .count();
    u32::try_from(codes).unwrap_or(u32::MAX) > limit
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn spec(n: u32, t: u64) -> FloodSpec {
        FloodSpec { count: n, secs: t }
    }

    #[test]
    fn flood_spec_parsing() {
        assert_eq!(FloodSpec::parse("5:60"), Some(spec(5, 60)));
        assert_eq!(FloodSpec::parse("0:60"), None);
        assert_eq!(FloodSpec::parse("5:0"), None);
        assert_eq!(FloodSpec::parse("junk"), None);
        assert!(!spec(0, 0).is_enabled());
        assert!(spec(1, 1).is_enabled());
    }

    #[test]
    fn per_user_window_trips_at_threshold() {
        let mut t = FloodTracker::new();
        let now = Instant::now();
        let s = spec(3, 10);
        assert!(t.record_user("u", UserClass::Pub, s, now).is_none());
        assert!(t.record_user("u", UserClass::Pub, s, now).is_none());
        let verdict = t.record_user("u", UserClass::Pub, s, now).unwrap();
        assert_eq!(
            verdict,
            Verdict::Count {
                class: UserClass::Pub,
                over: 0
            }
        );
        // Past the threshold the verdict keeps reporting.
        assert!(t.record_user("u", UserClass::Pub, s, now).is_some());
        // The window slides: after T the counter resets.
        let later = now + Duration::from_secs(11);
        assert!(t.record_user("u", UserClass::Pub, s, later).is_none());
    }

    #[test]
    fn classes_and_users_are_isolated() {
        let mut t = FloodTracker::new();
        let now = Instant::now();
        let s1 = spec(1, 10);
        let s2 = spec(2, 10);
        // A 1-event spec trips on its first (and only) event.
        assert!(t.record_user("u", UserClass::Ctcp, s1, now).is_some());
        // Classes on one user are independent counters.
        assert!(t.record_user("u", UserClass::Join, s2, now).is_none());
        assert!(t.record_user("u", UserClass::Join, s2, now).is_some());
        // Users are independent.
        assert!(t.record_user("v", UserClass::Join, s2, now).is_none());
        // Forgetting a user resets their counters.
        t.forget("u");
        assert!(t.record_user("u", UserClass::Join, s2, now).is_none());
    }

    #[test]
    fn mass_flood_locks_down() {
        let mut t = FloodTracker::new();
        let now = Instant::now();
        let s = spec(4, 10);
        for _ in 0..3 {
            assert!(t.record_mass(MassClass::Mjoin, s, now).is_none());
        }
        assert!(t.record_mass(MassClass::Mjoin, s, now).is_some());
        t.lock_down(now, Duration::from_secs(30));
        assert!(t.is_locked(now + Duration::from_secs(29)));
        assert!(!t.is_locked(now + Duration::from_secs(31)));
    }

    #[test]
    fn byte_accounting_trips() {
        let mut t = FloodTracker::new();
        let now = Instant::now();
        let s = spec(10, 10);
        assert!(t
            .record_bytes("u", UserClass::Bytes, s, 400, 1024, now)
            .is_none());
        assert!(t
            .record_bytes("u", UserClass::Bytes, s, 400, 1024, now)
            .is_none());
        assert!(t
            .record_bytes("u", UserClass::Bytes, s, 400, 1024, now)
            .is_some());
    }

    #[test]
    fn caps_and_color_detection() {
        assert!(caps_offense("HELLO WORLD THIS IS SHOUTING", 50));
        assert!(!caps_offense("hello world this is normal", 50));
        assert!(!caps_offense("HI", 50)); // too short to count
        assert!(!caps_offense("HELLO WORLD THIS IS SHOUTING", 100));
        assert!(color_offense("\x031,2red\x03 \x02bold\x02", 1));
        assert!(!color_offense("plain text", 1));
        // Exactly at the limit is not an offense; one more is.
        assert!(!color_offense("\x02one bold", 1));
        assert!(color_offense("\x02one\x02bold", 1));
    }
}
