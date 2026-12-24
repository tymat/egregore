//! Channel flag bits (openspec change `add-channel-engine`;
//! FEATURES §7.1, wraith `channels.mod` parity).
//!
//! The persisted `Channel::chanflags` u64 uses this layout. Flag
//! *names* (not letters — wraith chanset used words) map to bits
//! here; the settings surface parses `+enforcebans`-style tokens.

/// Channel flag bits (single allocation, ≤ 64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub struct ChanFlags;

impl ChanFlags {
    pub const ENFORCEBANS: u64 = 1 << 0;
    pub const DYNAMICBANS: u64 = 1 << 1;
    pub const USERBANS: u64 = 1 << 2;
    pub const CLOSED: u64 = 1 << 3;
    pub const BITCH: u64 = 1 << 4;
    pub const BOTBITCH: u64 = 1 << 5;
    pub const TAKE: u64 = 1 << 6;
    pub const PROTECT: u64 = 1 << 7;
    pub const BACKUP: u64 = 1 << 8;
    pub const SECRET: u64 = 1 << 9;
    pub const RBL: u64 = 1 << 10;
    pub const CYCLE: u64 = 1 << 11;
    pub const INACTIVE: u64 = 1 << 12;
    pub const VOICE: u64 = 1 << 13;
    pub const VOICEBITCH: u64 = 1 << 14;
    pub const NODESYNCH: u64 = 1 << 15;
    pub const FASTOP: u64 = 1 << 16;
    pub const PRIVATE: u64 = 1 << 17;
    pub const AUTOOP: u64 = 1 << 18;
    pub const FLOODBAN: u64 = 1 << 19;
    pub const DYNAMICEXEMPTS: u64 = 1 << 20;
    pub const USEREXEMPTS: u64 = 1 << 21;
    pub const DYNAMICINVITES: u64 = 1 << 22;
    pub const USERINVITES: u64 = 1 << 23;

    /// (name, bit) in canonical order.
    pub const TABLE: [(&str, u64); 24] = [
        ("enforcebans", Self::ENFORCEBANS),
        ("dynamicbans", Self::DYNAMICBANS),
        ("userbans", Self::USERBANS),
        ("closed", Self::CLOSED),
        ("bitch", Self::BITCH),
        ("botbitch", Self::BOTBITCH),
        ("take", Self::TAKE),
        ("protect", Self::PROTECT),
        ("backup", Self::BACKUP),
        ("secret", Self::SECRET),
        ("rbl", Self::RBL),
        ("cycle", Self::CYCLE),
        ("inactive", Self::INACTIVE),
        ("voice", Self::VOICE),
        ("voicebitch", Self::VOICEBITCH),
        ("nodesynch", Self::NODESYNCH),
        ("fastop", Self::FASTOP),
        ("private", Self::PRIVATE),
        ("autoop", Self::AUTOOP),
        ("floodban", Self::FLOODBAN),
        ("dynamicexempts", Self::DYNAMICEXEMPTS),
        ("userexempts", Self::USEREXEMPTS),
        ("dynamicinvites", Self::DYNAMICINVITES),
        ("userinvites", Self::USERINVITES),
    ];

    /// Wraith `def_chanset` for a fresh channel: +enforcebans
    /// +dynamicbans +userbans +cycle +userexempts +userinvites,
    /// everything else off.
    pub fn defaults() -> u64 {
        Self::ENFORCEBANS
            | Self::DYNAMICBANS
            | Self::USERBANS
            | Self::CYCLE
            | Self::USEREXEMPTS
            | Self::USERINVITES
    }

    /// Apply `+flag`/`-flag` tokens (returns unknown tokens).
    pub fn apply_tokens(flags: &mut u64, tokens: &[&str]) -> Vec<String> {
        let mut unknown = Vec::new();
        for token in tokens {
            let (on, name) = match token.strip_prefix('+') {
                Some(name) => (true, name),
                None => match token.strip_prefix('-') {
                    Some(name) => (false, name),
                    None => (true, *token),
                },
            };
            match Self::TABLE.iter().find(|(known, _)| *known == name) {
                Some((_, bit)) => {
                    if on {
                        *flags |= *bit;
                    } else {
                        *flags &= !*bit;
                    }
                    // Interlocks (FEATURES §7.1): take implies
                    // closed+bitch.
                    if on && *bit == Self::TAKE {
                        *flags |= Self::CLOSED | Self::BITCH;
                    }
                }
                None => unknown.push(name.to_string()),
            }
        }
        unknown
    }

    /// Render the active flags as `+a +b` tokens (diagnostics).
    pub fn render(flags: u64) -> String {
        let mut out = Vec::new();
        for (name, bit) in Self::TABLE {
            if flags & bit != 0 {
                out.push(format!("+{name}"));
            }
        }
        out.join(" ")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn table_bits_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for (_, bit) in ChanFlags::TABLE {
            assert!(seen.insert(bit), "duplicate bit {bit}");
        }
    }

    #[test]
    fn defaults_match_wraith() {
        let flags = ChanFlags::defaults();
        assert!(flags & ChanFlags::ENFORCEBANS != 0);
        assert!(flags & ChanFlags::DYNAMICBANS != 0);
        assert!(flags & ChanFlags::USERBANS != 0);
        assert!(flags & ChanFlags::USEREXEMPTS != 0);
        assert!(flags & ChanFlags::BITCH == 0);
    }

    #[test]
    fn token_application_and_interlocks() {
        let mut flags = ChanFlags::defaults();
        let unknown = ChanFlags::apply_tokens(&mut flags, &["+bitch", "-userbans", "+nope"]);
        assert_eq!(unknown, vec!["nope"]);
        assert!(flags & ChanFlags::BITCH != 0);
        assert!(flags & ChanFlags::USERBANS == 0);
        let mut flags = 0;
        ChanFlags::apply_tokens(&mut flags, &["+take"]);
        assert!(flags & ChanFlags::CLOSED != 0);
        assert!(flags & ChanFlags::BITCH != 0);
        assert!(ChanFlags::render(flags).contains("+take"));
    }
}
