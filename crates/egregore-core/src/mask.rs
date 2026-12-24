//! Hostmask matching (docs/FEATURES.md §10, wraith `src/match.cc`
//! parity): wildmatch (`*`/`?`), CIDR masks (`*!*@10.0.0.0/8`,
//! same-family enforced), comma→`?` normalization, and best-match
//! scoring. Everything here is a total function — no input crashes
//! (fuzz-verified in `fuzz/mask_match.rs`).

/// Normalize a hostmask for storage/matching: commas become `?`
/// (wraith parity — commas cannot appear in a real hostmask but were
/// historically accepted and mapped).
pub fn normalize_mask(mask: &str) -> String {
    mask.replace(',', "?")
}

/// Classic wildmatch: `*` matches any run, `?` any single char.
/// Case-insensitive (hostmasks are). Iterative, no recursion, no
/// panics on any input.
pub fn wild_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        let pc = p.get(pi).copied();
        match pc {
            Some('*') => {
                star = pi;
                mark = ti;
                pi = pi.saturating_add(1);
            }
            Some('?') => {
                ti = ti.saturating_add(1);
                pi = pi.saturating_add(1);
            }
            Some(c) if Some(c) == t.get(ti).copied() => {
                ti = ti.saturating_add(1);
                pi = pi.saturating_add(1);
            }
            _ => {
                if star == usize::MAX {
                    return false;
                }
                pi = star.saturating_add(1);
                mark = mark.saturating_add(1);
                ti = mark;
            }
        }
    }
    while p.get(pi) == Some(&'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

/// Match score for best-mask selection: the number of literal
/// (non-wildcard) characters in the pattern — higher wins ties the
/// way wraith's matcher did (longer, more specific masks score
/// higher). Returns `None` when the mask does not match.
pub fn match_score(pattern: &str, text: &str) -> Option<usize> {
    if wild_match(pattern, text) {
        Some(
            normalize_mask(pattern)
                .chars()
                .filter(|c| *c != '*' && *c != '?')
                .count(),
        )
    } else {
        None
    }
}

/// Parse a CIDR suffix (`addr/len`) into `(addr, len)`.
fn split_cidr(mask: &str) -> Option<(&str, u8)> {
    let (addr, len) = mask.rsplit_once('/')?;
    let len: u8 = len.parse().ok()?;
    Some((addr, len))
}

fn parse_v4(addr: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = addr.split('.');
    for octet in out.iter_mut() {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_v6(addr: &str) -> Option<[u8; 16]> {
    // Full and abbreviated forms via std's parser.
    use std::str::FromStr;
    std::net::Ipv6Addr::from_str(addr)
        .ok()
        .map(|ip| ip.octets())
}

/// CIDR containment: `addr/len` covers `ip`. Same-family enforced
/// (v4 mask never covers v6 address and vice versa), prefix length
/// bounded per family. Total function.
pub fn cidr_covers(mask_cidr: &str, ip: &str) -> bool {
    let Some((mask_addr, len)) = split_cidr(mask_cidr) else {
        return false;
    };
    let mask_v4 = parse_v4(mask_addr);
    let ip_v4 = parse_v4(ip);
    if let (Some(m), Some(a)) = (mask_v4, ip_v4) {
        if len > 32 {
            return false;
        }
        return prefix_eq(&m, &a, len);
    }
    let mask_v6 = parse_v6(mask_addr);
    let ip_v6 = parse_v6(ip);
    if let (Some(m), Some(a)) = (mask_v6, ip_v6) {
        if len > 128 {
            return false;
        }
        return prefix_eq(&m, &a, len);
    }
    false
}

fn prefix_eq(a: &[u8], b: &[u8], bits: u8) -> bool {
    let full = usize::from(bits).div_euclid(8);
    let rem = usize::from(bits) % 8;
    if a.get(..full).unwrap_or(&[]) != b.get(..full).unwrap_or(&[]) {
        return false;
    }
    if rem == 0 {
        return true;
    }
    let shift = 8u32.saturating_sub(rem as u32);
    let mask = 0xffu8.checked_shr(shift).unwrap_or(0);
    a.get(full).copied().unwrap_or(0) & mask == b.get(full).copied().unwrap_or(0) & mask
}

/// Split a full IRC userhost `nick!user@host`.
pub fn split_userhost(userhost: &str) -> (&str, &str, &str) {
    let (nick, rest) = userhost.split_once('!').unwrap_or(("", userhost));
    let (user, host) = rest.split_once('@').unwrap_or((rest, ""));
    (nick, user, host)
}

/// Match one hostmask pattern (any of `nick!user@host`, `user@host`,
/// `*!user@host`, or a bare CIDR `*!*@a.b.c.d/nn`) against a full
/// userhost. Returns the score on match. CIDR only applies to the
/// host part. Total function — never panics on any input.
pub fn mask_match(mask: &str, userhost: &str) -> Option<usize> {
    let mask = normalize_mask(mask);
    let userhost_lc = userhost.to_ascii_lowercase();
    let (m_nick, m_rest) = mask.rsplit_once('!').unwrap_or(("", mask.as_str()));
    let (m_user, m_host) = m_rest.rsplit_once('@').unwrap_or((m_rest, ""));
    let (nick, user, host) = split_userhost(&userhost_lc);

    // A CIDR mask must cover the host exactly (no wildcards mixed in).
    if m_host.contains('/') {
        let bare = m_host.trim_matches('*');
        if !cidr_covers(bare, host) {
            return None;
        }
    } else if !m_host.is_empty() && !wild_match(m_host, host) {
        return None;
    }
    if !m_user.is_empty() && !wild_match(m_user, user) {
        return None;
    }
    if !m_nick.is_empty() && !wild_match(m_nick, nick) {
        return None;
    }
    Some(
        mask.chars()
            .filter(|c| *c != '*' && *c != '?' && *c != '!' && *c != '@' && *c != '/')
            .count(),
    )
}

/// Best match across a mask list: the highest-scoring entry index.
pub fn best_match<'a>(masks: &'a [String], userhost: &str) -> Option<(usize, &'a str)> {
    masks
        .iter()
        .enumerate()
        .filter_map(|(index, mask)| mask_match(mask, userhost).map(|score| (score, index, mask)))
        .max_by_key(|(score, _, _)| *score)
        .map(|(_, index, mask)| (index, mask.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildmatch_basics() {
        assert!(wild_match("*", "anything"));
        assert!(wild_match("*.example.net", "foo.example.net"));
        assert!(!wild_match("*.example.net", "foo.example.com"));
        assert!(wild_match("u?er", "user"));
        assert!(!wild_match("u?er", "usr"));
        assert!(wild_match("*!*@*", "nick!user@host"));
        assert!(wild_match("EXAMPLE.net", "example.NET"), "case-insensitive");
        assert!(wild_match("a*c", "abc"));
        assert!(wild_match("a*c", "a/c"));
        assert!(wild_match("a*b*c", "aXXbYYc"));
        assert!(!wild_match("a*b*c", "aXXb"));
        // Empty pattern matches only empty text.
        assert!(wild_match("", ""));
        assert!(!wild_match("", "x"));
    }

    #[test]
    fn wraith_known_mask_cases() {
        // Classic eggdrop/wraith examples.
        assert!(mask_match("*!*@*.example.net", "nick!user@irc.example.net").is_some());
        assert!(mask_match("*!foo@*", "nick!foo@anywhere").is_some());
        assert!(mask_match("ni*!*@*", "nick!user@host").is_some());
        assert_eq!(mask_match("other!*@*", "nick!user@host"), None);
        // Comma normalization.
        assert!(mask_match("a,b!*@*", "a?b!u@h").is_some());
    }

    #[test]
    fn cidr_matching() {
        // The spec scenario.
        assert!(mask_match("*!*@192.0.2.0/24", "n!u@192.0.2.55").is_some());
        assert_eq!(mask_match("*!*@192.0.2.0/24", "n!u@192.0.3.55"), None);
        assert!(mask_match("*!*@10.0.0.0/8", "n!u@10.255.1.2").is_some());
        assert_eq!(mask_match("*!*@10.0.0.0/8", "n!u@11.0.0.1"), None);
        // Family mismatch never matches.
        assert_eq!(mask_match("*!*@10.0.0.0/8", "n!u@2001:db8::1"), None);
        assert_eq!(mask_match("*!*@2001:db8::/32", "n!u@10.0.0.1"), None);
        // v6 works.
        assert!(mask_match("*!*@2001:db8::/32", "n!u@2001:db8:ffff::1").is_some());
        assert_eq!(mask_match("*!*@2001:db8::/32", "n!u@2001:db9::1"), None);
        // Out-of-range prefix lengths.
        assert!(!cidr_covers("10.0.0.0/33", "10.0.0.1"));
        assert!(!cidr_covers("2001:db8::/129", "2001:db8::1"));
        // Garbage never matches and never panics.
        assert!(!cidr_covers("not-a-cidr", "10.0.0.1"));
        assert!(!cidr_covers("10.0.0.0/", "10.0.0.1"));
    }

    #[test]
    fn scoring_prefers_specific_masks() {
        let masks = vec![
            "*!*@*".to_string(),
            "*!*@*.example.net".to_string(),
            "*!user@host.example.net".to_string(),
        ];
        let (index, mask) = best_match(&masks, "nick!user@host.example.net").unwrap();
        assert_eq!(index, 2, "most specific wins: {mask}");
        let score = match_score("*!user@host.example.net", "n!user@host.example.net").unwrap();
        let generic = match_score("*!*@*", "n!user@host.example.net").unwrap();
        assert!(score > generic);
    }

    #[test]
    fn stress_never_panics() {
        // Deterministic random patterns/hosts (xorshift).
        let mut state: u64 = 0x6d61_536b;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for _ in 0..20_000 {
            let len = (next() % 64) as usize;
            let pattern: String = (0..len)
                .map(|_| {
                    let c = (next() % 64) as u8;
                    char::from(match c {
                        0..=3 => b'*',
                        4..=7 => b'?',
                        8..=9 => b'!',
                        10..=11 => b'@',
                        12..=13 => b'/',
                        _ => b'a' + (c % 26),
                    })
                })
                .collect();
            let text: String = (0..len)
                .map(|_| char::from(b'a' + ((next() % 26) as u8)))
                .collect();
            let _ = wild_match(&pattern, &text);
            let _ = mask_match(&pattern, &text);
        }
    }
}
