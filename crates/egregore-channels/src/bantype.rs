//! ban-type mask shaping (openspec change `add-channel-engine`;
//! wraith `misc.cc maskaddr` parity, types 0-29).
//!
//! `d = type % 5` picks the base shape; `type >= 10` adds digit
//! masking on hostnames (`?` per digit for 10-19, digit-runs
//! collapsed to `*` for 20-29). Numeric IPs keep their dotted
//! shape (`a.b.c.*`); IPv6 masks after the last `.` (or `:`).

/// Shape a `nick!user@host` into a ban mask per `ban_type`
/// (0-29; out-of-range values are clamped to the table).
pub fn mask_address(userhost: &str, ban_type: u32) -> String {
    let ban_type = ban_type.min(29);
    let (nick, user, host) = split_userhost(userhost);
    let _ = nick; // wraith bans never pin the nick (every table row
                  // starts `*!`); the nick is always wildcarded.
    let user = strip_ident_prefix(&user);
    let d = ban_type % 5;
    let mask_user = match d {
        0 => user.clone(),
        1 => {
            // Last 9 chars of the ident.
            let tail: String = user
                .chars()
                .rev()
                .take(9)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("*{tail}")
        }
        _ => "*".to_string(),
    };
    match d {
        3 | 4 => {
            let host_part = shape_host(&host, ban_type);
            format!("*!{mask_user}@{host_part}")
        }
        _ => {
            // Host kept whole (digit-masked for types ≥ 10).
            let host_part = if ban_type >= 10 {
                mask_digits(&host, ban_type >= 20)
            } else {
                host.clone()
            };
            format!("*!{mask_user}@{host_part}")
        }
    }
}

fn split_userhost(userhost: &str) -> (String, String, String) {
    let (nu, host): (&str, &str) = match userhost.rsplit_once('@') {
        Some((nu, host)) => (nu, host),
        None => (userhost, "*"),
    };
    let (nick, user): (&str, &str) = match nu.split_once('!') {
        Some((nick, user)) => (nick, user),
        None => (nu, "*"),
    };
    (nick.to_string(), user.to_string(), host.to_string())
}

/// Strip the common ident-marker prefix (`~`, `+`, `-`, `^`, `=`).
fn strip_ident_prefix(user: &str) -> String {
    match user.chars().next() {
        Some('~' | '+' | '-' | '^' | '=') => user.chars().skip(1).collect(),
        _ => user.to_string(),
    }
}

/// Host shaping for the `d == 3 | 4` rows plus digit masking.
fn shape_host(host: &str, ban_type: u32) -> String {
    let is_v4 = host.split('.').count() == 4
        && host
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let is_v6 = host.contains(':');
    if is_v4 {
        // a.b.c.* — truncate the last octet.
        let parts: Vec<&str> = host.split('.').collect();
        let prefix: Vec<&str> = parts.iter().take(3).copied().collect();
        return format!("{}.*", prefix.join("."));
    }
    if is_v6 {
        // Mask after the last `.` if present, else after the last `:`.
        let cut = host
            .rfind('.')
            .unwrap_or_else(|| host.rfind(':').unwrap_or(0));
        let head = host.get(..cut).unwrap_or(host);
        return format!("{head}:*");
    }
    // Hostname: truncate at the last dot → prefix.*
    let masked = if ban_type >= 10 {
        mask_digits(host, ban_type >= 20)
    } else {
        host.to_string()
    };
    match masked.rfind('.') {
        Some(pos) if pos > 0 => match masked.get(..pos) {
            Some(head) => format!("{head}.*"),
            None => masked,
        },
        _ => masked,
    }
}

/// Digit masking for hostnames: `?` per digit (10-19) or one `*`
/// per digit-run (20-29).
fn mask_digits(host: &str, runs: bool) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in host.chars() {
        if c.is_ascii_digit() {
            if runs {
                if !in_run {
                    out.push('*');
                    in_run = true;
                }
            } else {
                out.push('?');
            }
        } else {
            in_run = false;
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    const UH: &str = "nick!~ident@host203.example.com";

    #[test]
    fn base_shapes() {
        // d=0: user kept (ident prefix stripped).
        assert_eq!(mask_address(UH, 0), "*!ident@host203.example.com");
        // d=1: last 9 chars of the ident (`*` prefix).
        assert_eq!(mask_address("n!username@h.com", 1), "*!*username@h.com");
        // d=2: user wildcarded.
        assert_eq!(mask_address(UH, 2), "*!*@host203.example.com");
        // d=3/4: host truncated at the last dot.
        assert_eq!(mask_address(UH, 3), "*!*@host203.example.*");
        assert_eq!(mask_address(UH, 4), "*!*@host203.example.*");
        assert_eq!(mask_address(UH, 5), "*!ident@host203.example.com");
        assert_eq!(mask_address(UH, 8), "*!*@host203.example.*");
    }

    #[test]
    fn ipv4_shapes_to_class_c() {
        assert_eq!(mask_address("n!u@192.168.1.23", 3), "*!*@192.168.1.*");
        // Even digit-masking types keep the dotted shape.
        assert_eq!(mask_address("n!u@192.168.1.23", 13), "*!*@192.168.1.*");
        assert_eq!(mask_address("n!u@192.168.1.23", 23), "*!*@192.168.1.*");
    }

    #[test]
    fn ipv6_masks_after_last_separator() {
        let v6 = mask_address("n!u@2001:db8::1", 3);
        assert!(v6.starts_with("*!*@"), "{v6}");
        assert!(v6.ends_with(":*"), "{v6}");
    }

    #[test]
    fn digit_masking_variants() {
        // 10-19: each digit → `?` (d=2 keeps the host untruncated).
        assert_eq!(mask_address(UH, 12), "*!*@host???.example.com");
        // 20-29: digit-runs → `*`.
        assert_eq!(mask_address(UH, 22), "*!*@host*.example.com");
        // d=3/4 rows truncate at the last dot after masking.
        assert_eq!(mask_address(UH, 13), "*!*@host???.example.*");
        assert_eq!(mask_address(UH, 23), "*!*@host*.example.*");
    }

    #[test]
    fn out_of_range_clamps_and_short_hosts() {
        assert_eq!(mask_address(UH, 99), mask_address(UH, 29));
        // Hostname with no dot: kept whole on d=3.
        assert_eq!(mask_address("n!u@localhost", 3), "*!*@localhost");
    }

    #[test]
    fn ident_prefixes_strip() {
        assert_eq!(mask_address("n!+x@h", 0), "*!x@h");
        assert_eq!(mask_address("n!x@h", 0), "*!x@h");
    }
}
