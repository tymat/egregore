//! Nick management (openspec change `add-irc-client`): primary +
//! jupenick, BX-style rotation on collision, 432/433/437 handling
//! with jupe-state tracking, and ISON/MONITOR regain with a 2-second
//! debounce (wraith `server.mod` parity).

use std::time::Duration;

/// Default alternate characters for BX-style rotation.
pub const DEFAULT_ALTCHARS: [char; 5] = ['`', '_', '^', '|', '\\'];

/// Regain debounce (FEATURES §5: 2s).
pub const REGAIN_DEBOUNCE: Duration = Duration::from_secs(2);

/// Collision numerics classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NickError {
    /// 433 — nickname is in use.
    InUse,
    /// 432 — erroneous nickname (invalid characters).
    Erroneous,
    /// 437 — nick unavailable (juped / channel collision).
    Unavailable,
}

impl NickError {
    pub fn from_numeric(numeric: &str) -> Option<NickError> {
        match numeric {
            "433" => Some(NickError::InUse),
            "432" => Some(NickError::Erroneous),
            "437" => Some(NickError::Unavailable),
            _ => None,
        }
    }
}

/// Nick state machine for one bot.
#[derive(Debug, Clone)]
pub struct NickManager {
    /// The nick we ultimately want.
    primary: String,
    /// A nick to hold (jupenick) once the primary is secured.
    jupenick: Option<String>,
    /// Current on-wire nick.
    current: String,
    altchars: Vec<char>,
    nicklen: usize,
    /// Nicks known-juped (432/433/437 at registration or regain):
    /// never re-tried automatically.
    juped: Vec<String>,
    /// True while we hold a nick other than the primary (regain
    /// pending).
    rotated: bool,
    /// Whether the primary regain attempt may fire (debounce).
    regain_last: Option<std::time::Instant>,
    /// MONITOR is available (regain via MONITOR instead of ISON
    /// polling).
    monitor: bool,
}

impl NickManager {
    pub fn new(primary: &str) -> Self {
        NickManager {
            primary: primary.to_string(),
            jupenick: None,
            current: primary.to_string(),
            altchars: DEFAULT_ALTCHARS.to_vec(),
            nicklen: 9,
            juped: Vec::new(),
            rotated: false,
            regain_last: None,
            monitor: false,
        }
    }

    pub fn primary(&self) -> &str {
        &self.primary
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    pub fn jupenick(&self) -> Option<&str> {
        self.jupenick.as_deref()
    }

    pub fn set_jupenick(&mut self, nick: Option<String>) {
        self.jupenick = nick;
    }

    pub fn set_altchars(&mut self, chars: Vec<char>) {
        self.altchars = if chars.is_empty() {
            DEFAULT_ALTCHARS.to_vec()
        } else {
            chars
        };
    }

    pub fn set_nicklen(&mut self, nicklen: usize) {
        self.nicklen = nicklen.clamp(1, 50);
    }

    pub fn set_monitor(&mut self, supported: bool) {
        self.monitor = supported;
    }

    pub fn uses_monitor(&self) -> bool {
        self.monitor
    }

    /// Record the nick actually accepted by the server.
    pub fn accepted(&mut self, nick: &str) {
        self.current = nick.to_string();
        self.rotated = !nick.eq_ignore_ascii_case(&self.primary);
    }

    /// Handle a collision on `nick`. Returns the next nick to try
    /// (BX-style: append an altchar, then rotate the last char,
    /// then a random alphanumeric — honoring NICKLEN), or None when
    /// the space is exhausted.
    pub fn collision(&mut self, nick: &str, kind: NickError) -> Option<String> {
        if kind != NickError::InUse {
            // 432/437: the nick is juped/invalid — never retry it.
            if !self.juped.iter().any(|n| n.eq_ignore_ascii_case(nick)) {
                self.juped.push(nick.to_string());
            }
        } else if !self.rotated && nick.eq_ignore_ascii_case(&self.primary) {
            // First collision on the primary at registration is the
            // normal rotate-away path (not a jupe).
        } else if !self.juped.iter().any(|n| n.eq_ignore_ascii_case(nick)) {
            // Repeated 433 on a rotated nick: treat as juped too.
            self.juped.push(nick.to_string());
        }
        // Candidates derive from the last ACCEPTED nick (the primary
        // until something registers): rotation never compounds on a
        // rejected nick.
        let next = self.rotate(&self.current.clone())?;
        Some(next)
    }

    /// Produce the next rotation of `nick`.
    fn rotate(&self, nick: &str) -> Option<String> {
        let owned: Vec<char> = nick.chars().collect();
        // 1. Append each altchar in turn (when under NICKLEN).
        if owned.len() < self.nicklen {
            for alt in &self.altchars {
                let candidate = format!("{nick}{alt}");
                if !self.is_juped(&candidate) {
                    return Some(candidate);
                }
            }
        }
        // 2. Rotate: replace the last char with each altchar.
        if let Some(last) = owned.len().checked_sub(1) {
            let stem: String = owned.get(..last).unwrap_or_default().iter().collect();
            for alt in &self.altchars {
                let candidate = format!("{stem}{alt}");
                if candidate.chars().count() <= self.nicklen && !self.is_juped(&candidate) {
                    return Some(candidate);
                }
            }
            // 3. Random alphanumeric last resort.
            let candidate = format!("{stem}{}", random_nick_char());
            if candidate.chars().count() <= self.nicklen && !self.is_juped(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn is_juped(&self, nick: &str) -> bool {
        self.juped.iter().any(|n| n.eq_ignore_ascii_case(nick))
    }

    /// Whether the primary is currently held by someone else and we
    /// want it back.
    pub fn regain_pending(&self) -> bool {
        self.rotated
    }

    /// Whether a regain attempt may fire now (2s debounce).
    pub fn regain_ready(&mut self, now: std::time::Instant) -> bool {
        if !self.rotated {
            return false;
        }
        match self.regain_last {
            Some(last) if now.duration_since(last) < REGAIN_DEBOUNCE => false,
            _ => {
                self.regain_last = Some(now);
                true
            }
        }
    }

    /// The nick the regain machinery should watch: the primary (and
    /// the jupenick when the primary is already held by us).
    pub fn watch_list(&self) -> Vec<String> {
        let mut watch = vec![self.primary.clone()];
        if let Some(jupe) = &self.jupenick {
            if !self.rotated && !jupe.eq_ignore_ascii_case(&self.primary) {
                watch.push(jupe.clone());
            }
        }
        watch
    }

    /// Record a MONITOR/ISON reply line: nicks reported online.
    /// Returns the nick to switch TO when a watched nick came back
    /// free (i.e., absent from the online set).
    pub fn monitor_reply(&mut self, online: &[String]) -> Option<String> {
        if !self.regain_pending() {
            return None;
        }
        let online_lower: Vec<String> = online.iter().map(|n| n.to_ascii_lowercase()).collect();
        if online_lower.contains(&self.primary.to_ascii_lowercase()) {
            return None;
        }
        Some(self.primary.clone())
    }

    /// The jupenick to grab once the primary is secured (returns
    /// None when unset, already held, or currently juped).
    pub fn jupe_to_hold(&self) -> Option<String> {
        let jupe = self.jupenick.as_ref()?;
        if self.rotated || jupe.eq_ignore_ascii_case(&self.current) || self.is_juped(jupe) {
            return None;
        }
        Some(jupe.clone())
    }

    /// Release a held nick (`rn` botnet command / human release):
    /// stop holding the jupenick (swap back if we are ON it).
    pub fn release(&mut self, nick: &str) -> Option<String> {
        if let Some(jupe) = self.jupenick.clone() {
            if jupe.eq_ignore_ascii_case(nick) {
                self.jupenick = None;
                if self.current.eq_ignore_ascii_case(nick) {
                    // We are sitting on the jupe: the caller swaps to
                    // a rotated nick; suggest one.
                    return self
                        .rotate(&self.primary)
                        .or_else(|| Some(self.rotate("x").unwrap_or_default()));
                }
                return None;
            }
        }
        // Releasing the primary is not a thing; ignore.
        None
    }
}

fn random_nick_char() -> char {
    // Deterministic-enough pick without pulling RNG state into the
    // pure state machine: cycle a process-wide counter.
    use std::sync::atomic::{AtomicU8, Ordering};
    static COUNTER: AtomicU8 = AtomicU8::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let idx = usize::from(n).checked_rem(CHARS.len()).unwrap_or(0);
    CHARS.get(idx).map(|b| *b as char).unwrap_or('x')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn rotation_appends_then_rotates() {
        let mut nm = NickManager::new("wraith");
        nm.set_nicklen(30);
        // First collision: append each altchar in turn.
        assert_eq!(nm.collision("wraith", NickError::InUse).unwrap(), "wraith`");
        assert_eq!(
            nm.collision("wraith`", NickError::InUse).unwrap(),
            "wraith_"
        );
        assert_eq!(
            nm.collision("wraith_", NickError::InUse).unwrap(),
            "wraith^"
        );
        // Rotation exhausts appends before rotating the last char.
        nm.set_nicklen(6); // "wraith" is exactly 6
        let next = nm.collision("wraith", NickError::InUse);
        // Cannot append (at NICKLEN): rotate the last char.
        assert_eq!(next.unwrap(), "wrait`");
    }

    #[test]
    fn juped_nicks_never_retried() {
        let mut nm = NickManager::new("bot");
        nm.set_nicklen(30);
        assert!(nm.collision("bot", NickError::Erroneous).is_some());
        assert!(nm.juped.iter().any(|n| n.eq_ignore_ascii_case("bot")));
        // The next rotation must skip candidates that got juped.
        let next = nm.collision("bot`", NickError::Unavailable).unwrap();
        assert_ne!(next, "bot`");
        assert!(nm.juped.iter().any(|n| n == "bot`"));
    }

    #[test]
    fn regain_via_monitor_reply() {
        let mut nm = NickManager::new("wraith");
        nm.accepted("wraith`");
        assert!(nm.regain_pending());
        // Primary still online: nothing to do.
        assert_eq!(
            nm.monitor_reply(&["WRAITH".to_string(), "other".to_string()]),
            None
        );
        // Primary free: switch back.
        assert_eq!(
            nm.monitor_reply(&["other".to_string()]),
            Some("wraith".to_string())
        );
        nm.accepted("wraith");
        assert!(!nm.regain_pending());
    }

    #[test]
    fn regain_debounce() {
        let mut nm = NickManager::new("wraith");
        nm.accepted("wraith`");
        let now = std::time::Instant::now();
        assert!(nm.regain_ready(now));
        assert!(!nm.regain_ready(now + Duration::from_secs(1)));
        assert!(nm.regain_ready(now + Duration::from_secs(3)));
    }

    #[test]
    fn jupe_holding_and_release() {
        let mut nm = NickManager::new("wraith");
        nm.set_jupenick(Some("wraith_".to_string()));
        nm.accepted("wraith");
        assert_eq!(nm.jupe_to_hold(), Some("wraith_".to_string()));
        nm.accepted("wraith_");
        assert_eq!(nm.jupe_to_hold(), None); // already held
                                             // Release while sitting on the jupe suggests a rotated nick.
        let swap = nm.release("wraith_").unwrap();
        assert!(!swap.is_empty());
        assert_eq!(nm.jupenick(), None);
    }

    #[test]
    fn numerics_classify() {
        assert_eq!(NickError::from_numeric("433"), Some(NickError::InUse));
        assert_eq!(NickError::from_numeric("432"), Some(NickError::Erroneous));
        assert_eq!(NickError::from_numeric("437"), Some(NickError::Unavailable));
        assert_eq!(NickError::from_numeric("001"), None);
    }

    #[test]
    fn watch_list_shape() {
        let mut nm = NickManager::new("wraith");
        nm.set_jupenick(Some("jupe".to_string()));
        nm.accepted("wraith");
        assert_eq!(nm.watch_list(), vec!["wraith", "jupe"]);
        nm.accepted("wraith`");
        // Rotated: only the primary matters for regain.
        assert_eq!(nm.watch_list(), vec!["wraith"]);
    }
}
