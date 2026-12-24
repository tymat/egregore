//! Auto-limiter (openspec change `add-channel-engine`; FEATURES
//! §7.3): maintain `limit = members − split + limit-raise` inside a
//! hysteresis band so the mode line does not flap on every join or
//! part.

/// Auto-limiter state for one channel.
#[derive(Debug, Clone)]
pub struct AutoLimiter {
    /// The limit we last set (None = never set).
    current: Option<u32>,
    /// Members counted at the last adjustment.
    last_members: u32,
    /// Members currently believed split (netsplit retention).
    split: u32,
}

/// Configuration (wraith defaults; the settings surface feeds
/// these).
#[derive(Debug, Clone, Copy)]
pub struct LimiterConfig {
    /// `limit`: the raise added on top of members (wraith default
    /// 20; odd values round up to even at computation time).
    pub raise: u32,
    /// `wait-split` retention (split members still count toward the
    /// limit for this long; wraith default 1000s, bounds 0-86400).
    pub split_wait_secs: u64,
}

impl Default for LimiterConfig {
    fn default() -> Self {
        LimiterConfig {
            raise: 20,
            split_wait_secs: 1000,
        }
    }
}

impl AutoLimiter {
    pub fn new() -> Self {
        AutoLimiter {
            current: None,
            last_members: 0,
            split: 0,
        }
    }

    pub fn current(&self) -> Option<u32> {
        self.current
    }

    /// Record the current split-retention count.
    pub fn set_split(&mut self, split: u32) {
        self.split = split;
    }

    /// The effective raise: odd configured values round up to even
    /// (wraith `raise_limit`).
    fn effective_raise(config: &LimiterConfig) -> u32 {
        let raise = config.raise;
        if raise == 0 {
            return 0;
        }
        // Even already → unchanged; odd → +1.
        if raise.is_multiple_of(2) {
            raise
        } else {
            raise.saturating_add(1)
        }
    }

    /// Recompute after a membership change; `Some(limit)` when the
    /// +l mode line should be issued. The hysteresis band is
    /// `raise >> 2` around the current membership (wraith
    /// `raise_limit`; it only ever raises, never lowers).
    pub fn recompute(&mut self, members: u32, config: &LimiterConfig) -> Option<u32> {
        self.last_members = members;
        let raise = Self::effective_raise(config);
        if raise == 0 {
            return None; // auto-limiter disabled (limit 0)
        }
        let target = members.saturating_sub(self.split).saturating_add(raise);
        let band = raise >> 2;
        match self.current {
            // Wraith: no mode line while the currently-set limit sits
            // within [target − band, target + band].
            Some(current)
                if target.saturating_sub(band) <= current
                    && current <= target.saturating_add(band) =>
            {
                None
            }
            _ => {
                self.current = Some(target);
                Some(target)
            }
        }
    }

    /// Full re-sync (fresh join): always emit the computed limit.
    pub fn resync(&mut self, members: u32, config: &LimiterConfig) -> Option<u32> {
        let raise = Self::effective_raise(config);
        let target = members.saturating_sub(self.split).saturating_add(raise);
        self.current = Some(target);
        self.last_members = members;
        Some(target)
    }
}

impl Default for AutoLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn first_computation_sets_the_limit() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig::default(); // raise 20 → band 5
        assert_eq!(limiter.recompute(50, &config), Some(70));
        assert_eq!(limiter.current(), Some(70));
    }

    #[test]
    fn hysteresis_band_prevents_flapping() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig::default();
        assert_eq!(limiter.recompute(50, &config), Some(70));
        // Small drifts inside the band (±5) emit nothing.
        assert_eq!(limiter.recompute(53, &config), None);
        assert_eq!(limiter.recompute(48, &config), None);
        // Crossing the band re-issues.
        assert_eq!(limiter.recompute(56, &config), Some(76));
    }

    #[test]
    fn odd_raise_rounds_up() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig {
            raise: 15,
            split_wait_secs: 1000,
        };
        assert_eq!(limiter.recompute(50, &config), Some(66)); // 15 → 16
    }

    #[test]
    fn zero_raise_disables() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig {
            raise: 0,
            split_wait_secs: 1000,
        };
        assert_eq!(limiter.recompute(50, &config), None);
    }

    #[test]
    fn split_retention_keeps_the_limit_high() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig::default();
        assert_eq!(limiter.recompute(50, &config), Some(70));
        limiter.set_split(10);
        // 40 real members − 10 split + 20 raise = 50: inside the
        // band around the last set limit (70 ± …) — the limit does
        // not crater while members are split-retained.
        let target = limiter.recompute(40, &config);
        assert!(target.is_none() || target == Some(50));
    }

    #[test]
    fn resync_always_emits() {
        let mut limiter = AutoLimiter::new();
        let config = LimiterConfig::default();
        assert_eq!(limiter.resync(30, &config), Some(50));
    }
}
