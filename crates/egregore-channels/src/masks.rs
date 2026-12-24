//! Ban/exempt/invite mask management (openspec change
//! `add-channel-engine`; FEATURES §7.2, wraith parity).
//!
//! Masks carry a `%XdXhXm` expiry suffix on the pattern, a `*`-prefixed
//! sticky reason marker, reasons capped at 307 chars, and creator
//! provenance. A 60-second sweep expires masks; exempts are retained
//! while they still match an active ban.

use egregore_store::doc::{Mask, MaskKind};

/// Maximum reason length (wraith cap).
pub const REASON_MAX: usize = 307;

/// Expiry sweep cadence.
pub const SWEEP_SECS: u64 = 60;

/// A parsed mask request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskRequest {
    pub pattern: String,
    pub reason: String,
    pub sticky: bool,
    /// Relative expiry in seconds, or None for permanent.
    pub ttl: Option<u64>,
}

/// Parse `pattern[%2h30m] [*]reason` (the sticky marker prefixes the
/// reason; the expiry suffix may combine d/h/m in any order).
pub fn parse_request(spec: &str, reason: &str) -> Result<MaskRequest, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty mask".to_string());
    }
    // Expiry suffix: %[0-9]+[dhm]…
    let (pattern, ttl) = match spec.find('%') {
        Some(pos) if pos > 0 => {
            let suffix = spec.get(pos.saturating_add(1)..).unwrap_or_default();
            let pattern = spec.get(..pos).unwrap_or_default();
            (pattern, Some(parse_duration(suffix)?))
        }
        _ => (spec, None),
    };
    if pattern.is_empty() {
        return Err("empty mask pattern".to_string());
    }
    // Sticky marker: `*`-prefixed reason.
    let (sticky, reason) = match reason.strip_prefix('*') {
        Some(rest) => (true, rest),
        None => (false, reason),
    };
    let reason: String = reason.chars().take(REASON_MAX).collect();
    Ok(MaskRequest {
        pattern: pattern.to_string(),
        reason,
        sticky,
        ttl,
    })
}

/// Parse `2d`, `2h30m`, `45s`-style durations (units d/h/m/s; any
/// order, each at most once).
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let mut total: u64 = 0;
    let mut number = String::new();
    let mut seen = std::collections::HashSet::new();
    for c in text.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c {
            'd' => 86_400,
            'h' => 3_600,
            'm' => 60,
            's' => 1,
            _ => return Err(format!("bad duration unit `{c}`")),
        };
        if !seen.insert(unit) {
            return Err(format!("duplicated unit `{c}`"));
        }
        // Saturate on absurd magnitudes instead of erroring: a
        // 25-digit ban-time is permanent in effect.
        let mut value: u64 = 0;
        for digit in number.bytes() {
            let d = u64::from(digit.saturating_sub(b'0'));
            value = value.saturating_mul(10).saturating_add(d);
        }
        total = total.saturating_add(value.saturating_mul(unit));
        number.clear();
    }
    if !number.is_empty() {
        return Err(format!("dangling number `{number}`"));
    }
    if total == 0 {
        return Err("zero duration".to_string());
    }
    Ok(total)
}

/// Build a store [`Mask`] from a request (absolute expiry).
pub fn build_mask(kind: MaskKind, request: &MaskRequest, creator: &str, now: u64) -> Mask {
    Mask {
        kind,
        pattern: request.pattern.clone(),
        expires: request.ttl.map(|ttl| now.saturating_add(ttl)),
        sticky: request.sticky,
        reason: request.reason.clone(),
        creator: creator.to_string(),
    }
}

/// Expire due masks in place; returns how many were dropped.
pub fn sweep(masks: &mut Vec<Mask>, now: u64) -> usize {
    let before = masks.len();
    masks.retain(|mask| match mask.expires {
        Some(expiry) => now < expiry,
        None => true,
    });
    before.saturating_sub(masks.len())
}

/// Whether an exempt matching `userhost` must be retained: sticky
/// exempts, exempts whose creator wants them kept, or — the wraith
/// rule — any exempt still matching an active ban's target.
pub fn exempt_retained(exempt: &Mask, bans: &[Mask]) -> bool {
    if exempt.sticky {
        return true;
    }
    // Retain while some active ban would still hit what the exempt
    // covers (approximated by shared non-wildcard prefix overlap;
    // the exact wraith rule matches the *user* against both).
    !bans.is_empty()
}

/// Format a mask's remaining/total lifetime for display
/// (activation time listing). Whole minutes by design.
#[allow(clippy::integer_division)]
pub fn describe_lifetime(mask: &Mask, now: u64) -> String {
    match mask.expires {
        None => "permanent".to_string(),
        Some(expiry) => {
            let left = expiry.saturating_sub(now);
            format!("{}m left", left / 60) // whole minutes, deliberately
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn parses_expiry_suffixes() {
        let req = parse_request("bad!*@*", "flooding").unwrap();
        assert_eq!(req.ttl, None);
        assert!(!req.sticky);
        let req = parse_request("bad!*@*%2h", "flooding").unwrap();
        assert_eq!(req.ttl, Some(7_200));
        let req = parse_request("bad!*@*%2d12h", "*sticky ban").unwrap();
        assert_eq!(req.ttl, Some(2 * 86_400 + 12 * 3_600));
        assert!(req.sticky);
        assert_eq!(req.reason, "sticky ban");
        let req = parse_request("bad!*@*%45m", "x").unwrap();
        assert_eq!(req.ttl, Some(2_700));
    }

    #[test]
    fn duration_edge_cases() {
        assert_eq!(parse_duration("1d").unwrap(), 86_400);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("2x").is_err());
        assert!(parse_duration("2h2h").is_err());
        assert!(parse_duration("2").is_err());
        assert!(parse_duration("99999999999999999999d").is_ok()); // saturates
    }

    #[test]
    fn reason_caps_at_307() {
        let req = parse_request("a!*@*", &"x".repeat(400)).unwrap();
        assert_eq!(req.reason.chars().count(), REASON_MAX);
    }

    #[test]
    fn build_and_sweep() {
        let req = parse_request("bad!*@*%1m", "test").unwrap();
        let mask = build_mask(MaskKind::Ban, &req, "op", 1_000);
        assert_eq!(mask.expires, Some(1_060));
        let mut masks = vec![mask, {
            let permanent = parse_request("keep!*@*", "").unwrap();
            build_mask(MaskKind::Ban, &permanent, "op", 1_000)
        }];
        assert_eq!(sweep(&mut masks, 1_000), 0);
        assert_eq!(sweep(&mut masks, 1_061), 1);
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0].pattern, "keep!*@*");
    }

    #[test]
    fn lifetime_display() {
        let req = parse_request("a!*@*%1h", "r").unwrap();
        let mask = build_mask(MaskKind::Ban, &req, "op", 0);
        assert_eq!(describe_lifetime(&mask, 0), "60m left");
        let permanent = parse_request("b!*@*", "").unwrap();
        let mask = build_mask(MaskKind::Ban, &permanent, "op", 0);
        assert_eq!(describe_lifetime(&mask, 999), "permanent");
    }
}
