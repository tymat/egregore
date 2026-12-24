//! WHOX member enumeration (openspec change `add-irc-client`).
//!
//! Request construction with field selection, reply parsing, and
//! chaining that caps in-flight WHO bytes so a join to a huge
//! channel cannot overflow SendQ.

/// WHOX field selection (wraith `send_chan_who`): channel, host,
/// nick, user, flags, realname, hops, numeric IP. Ratbox-family
/// replies arrive in a canonical order regardless of the request
/// string (see [`parse_354`]).
pub const WHOX_FIELDS: &str = "%c%h%n%u%f%r%d%i";

/// Maximum in-flight channel enumerations (wraith's intended chain:
/// one WHO at a time, the next admitted on 315 — SendQ protection).
pub const MAX_INFLIGHT_WHOS: usize = 1;

/// One enumerated member.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WhoEntry {
    pub channel: String,
    pub nick: String,
    pub user: String,
    pub host: String,
    /// Numeric IP when the server disclosed it (`i` field; `0` or
    /// unresolved when hidden).
    pub ip: Option<String>,
    /// Channel flags: away (H/G), oper (`*`), prefix chars.
    pub flags: String,
    pub hops: Option<u32>,
}

/// Build a WHOX request line for one channel.
pub fn who_line(channel: &str) -> String {
    format!("WHO {channel} {WHOX_FIELDS}")
}

/// Parse one `354` parameter list into an entry. Ratbox-family
/// replies arrive as `<mynick> <channel> <user> <ip> <host> <nick>
/// <flags> <hops> [:<realname>]`; unknown shapes yield None
/// (dropped, never fatal — replies are untrusted).
pub fn parse_354(params: &[String]) -> Option<WhoEntry> {
    // params[0] = our nick; skip it.
    if params.len() < 8 {
        return None;
    }
    let get = |i: usize| params.get(i).cloned().unwrap_or_default();
    let hops = get(7).parse::<u32>().ok();
    Some(WhoEntry {
        channel: get(1),
        user: get(2),
        ip: {
            let ip = get(3);
            if ip.is_empty() || ip == "0" || ip == "255.255.255.255" {
                None
            } else {
                Some(ip)
            }
        },
        host: get(4),
        nick: get(5),
        flags: get(6),
        hops,
    })
}

/// Chained-WHO admission: tracks in-flight enumerations and queues
/// the rest, bounding the outstanding-reply volume.
#[derive(Debug, Default)]
pub struct WhoChain {
    inflight: Vec<String>,
    queued: Vec<String>,
}

impl WhoChain {
    pub fn new() -> Self {
        WhoChain::default()
    }

    /// Admit (or queue) an enumeration request; returns the lines
    /// that may be sent NOW (possibly empty).
    pub fn request(&mut self, channel: &str) -> Vec<String> {
        self.queued.push(channel.to_string());
        self.drain()
    }

    fn drain(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while self.inflight.len() < MAX_INFLIGHT_WHOS {
            match self.queued.first() {
                Some(channel) if !self.inflight.contains(channel) => {
                    self.inflight.push(channel.clone());
                    out.push(who_line(channel));
                    self.queued.remove(0);
                }
                _ => break,
            }
        }
        out
    }

    /// A `315` (end of WHO) for `channel`: mark it complete and
    /// admit queued requests.
    pub fn end_of_who(&mut self, channel: &str) -> Vec<String> {
        self.inflight.retain(|c| !c.eq_ignore_ascii_case(channel));
        self.drain()
    }

    pub fn inflight(&self) -> &[String] {
        &self.inflight
    }

    pub fn queued(&self) -> &[String] {
        &self.queued
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn params(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn builds_whox_line() {
        assert_eq!(who_line("#big"), "WHO #big %c%h%n%u%f%r%d%i");
    }

    #[test]
    fn parses_354_reply() {
        let entry = parse_354(&params(&[
            "me",
            "#big",
            "ident",
            "203.0.113.9",
            "host.example",
            "nick",
            "H@*",
            "2",
        ]))
        .unwrap();
        assert_eq!(entry.channel, "#big");
        assert_eq!(entry.user, "ident");
        assert_eq!(entry.ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(entry.host, "host.example");
        assert_eq!(entry.nick, "nick");
        assert_eq!(entry.flags, "H@*");
        assert_eq!(entry.hops, Some(2));
        // Cloaked/hidden IPs do not claim a numeric address.
        let hidden = parse_354(&params(&[
            "me",
            "#big",
            "ident",
            "0",
            "host.example",
            "nick",
            "G",
            "1",
        ]))
        .unwrap();
        assert_eq!(hidden.ip, None);
    }

    #[test]
    fn poison_354_drops() {
        assert!(parse_354(&params(&["me"])).is_none());
        assert!(parse_354(&[]).is_none());
        assert!(parse_354(&params(&["me", "#c", "u", "ip", "h", "n", "flags", "NaN"])).is_some());
    }

    #[test]
    fn chains_one_who_in_flight() {
        let mut chain = WhoChain::new();
        let send = chain.request("#a");
        assert_eq!(send, vec![who_line("#a")]);
        // One at a time (SendQ protection): #b queues until #a ends.
        let queued = chain.request("#b");
        assert!(queued.is_empty());
        assert_eq!(chain.queued(), &["#b".to_string()]);
        // End of WHO for #a admits #b.
        let admitted = chain.end_of_who("#A");
        assert_eq!(admitted, vec![who_line("#b")]);
        assert_eq!(chain.inflight().len(), 1);
        // Duplicate requests for the in-flight channel re-send once
        // the current enumeration ends.
        let again = chain.request("#b");
        assert!(again.is_empty());
        let readmit = chain.end_of_who("#b");
        assert_eq!(readmit, vec![who_line("#b")]);
        assert_eq!(chain.inflight().len(), 1);
    }
}
