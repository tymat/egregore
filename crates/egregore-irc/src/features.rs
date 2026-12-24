//! `004`/`005` capability negotiation
//! (openspec change `add-irc-client`; wraith `servmsg.cc` parity).
//!
//! Negotiated state lives in [`ServerFeatures`]; a fresh instance is
//! built on every connect and dropped on disconnect, so nothing
//! leaks across server rotations.

use crate::line::CaseMap;

/// Server capabilities negotiated from `004`/`005`.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerFeatures {
    /// From `004` param 1 (our nick), param 2: the server's name.
    pub server_name: String,
    /// From `004` param 3: the ircd version string.
    pub version: String,
    /// NETWORK= token.
    pub network: Option<String>,
    /// MODES= — max modes per MODE command.
    pub modes: usize,
    /// NICKLEN= — maximum nick bytes (default 9, RFC1459).
    pub nicklen: usize,
    /// MONITOR= — monitor-list capacity (None = no MONITOR).
    pub monitor: Option<usize>,
    /// PENALTY present — the ircd charges IRCnet-style penalties.
    pub penalty: bool,
    /// WHOX present — extended WHO with field selection.
    pub whox: bool,
    /// DEAF=D — the deaf-mode letter (usually `D`).
    pub deaf: Option<char>,
    /// CALLERID=g — the caller-id letter (usually `g`).
    pub callerid: Option<char>,
    /// EXCEPTS=e — ban-exemption list letter.
    pub excepts: Option<char>,
    /// INVEX=I — invite-exemption list letter.
    pub invex: Option<char>,
    /// CPRIVMSG available (chanop-only targeted messages).
    pub cprivmsg: bool,
    /// CNOTICE available.
    pub cnotice: bool,
    /// MAXBANS= — legacy cap on the ban list.
    pub maxbans: Option<u32>,
    /// MAXLIST= raw token (e.g. `beI:100`) — per-list caps.
    pub maxlist: Option<String>,
    /// CASEMAPPING= (default rfc1459).
    pub casemap: CaseMap,
    /// CHANTYPES= (default `#&`).
    pub chantypes: String,
    /// Whether 004 has been seen (negotiation is complete only
    /// after the end-of-ISUPPORT numeric, tracked by the caller).
    pub saw_004: bool,
}

impl Default for ServerFeatures {
    fn default() -> Self {
        ServerFeatures {
            server_name: String::new(),
            version: String::new(),
            network: None,
            modes: 3,
            nicklen: 9,
            monitor: None,
            penalty: false,
            whox: false,
            deaf: None,
            callerid: None,
            excepts: None,
            invex: None,
            cprivmsg: false,
            cnotice: false,
            maxbans: None,
            maxlist: None,
            casemap: CaseMap::Rfc1459,
            chantypes: "#&".to_string(),
            saw_004: false,
        }
    }
}

impl ServerFeatures {
    /// Apply a `004` line: `004 <nick> <servername> <version> …`.
    pub fn apply_004(&mut self, params: &[String]) {
        // params[0] is our nick; [1] server; [2] version.
        if let Some(server) = params.get(1) {
            self.server_name = server.clone();
        }
        if let Some(version) = params.get(2) {
            self.version = version.clone();
        }
        self.saw_004 = true;
    }

    /// Apply one `005` line's tokens (params 1..n-1 are tokens; the
    /// final `:are supported by this server` trailer is ignored).
    pub fn apply_005(&mut self, params: &[String]) {
        for token in params.iter().skip(1) {
            if token.starts_with(':') {
                break;
            }
            let (key, value) = match token.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (token.as_str(), None),
            };
            self.apply_token(key, value);
        }
    }

    fn apply_token(&mut self, key: &str, value: Option<&str>) {
        let as_char = |v: Option<&str>| v.and_then(|s| s.chars().next());
        let as_usize = |v: Option<&str>| v.and_then(|s| s.parse::<usize>().ok());
        match key {
            "NETWORK" => self.network = value.map(str::to_string),
            "MODES" => {
                if let Some(modes) = as_usize(value) {
                    self.modes = modes.clamp(1, 20);
                }
            }
            "NICKLEN" => {
                if let Some(nicklen) = as_usize(value) {
                    self.nicklen = nicklen.clamp(1, 50);
                }
            }
            "MONITOR" => self.monitor = as_usize(value),
            "PENALTY" => self.penalty = true,
            "WHOX" => self.whox = true,
            "DEAF" => self.deaf = as_char(value).or(Some('D')),
            "CALLERID" => self.callerid = as_char(value).or(Some('g')),
            "EXCEPTS" => self.excepts = as_char(value).or(Some('e')),
            "INVEX" => self.invex = as_char(value).or(Some('I')),
            "CPRIVMSG" => self.cprivmsg = true,
            "CNOTICE" => self.cnotice = true,
            "MAXBANS" => {
                self.maxbans = value.and_then(|v| v.parse::<u32>().ok());
            }
            "MAXLIST" => self.maxlist = value.map(str::to_string),
            "CASEMAPPING" => {
                if let Some(value) = value {
                    self.casemap = CaseMap::parse(value);
                }
            }
            "CHANTYPES" => {
                self.chantypes = value.unwrap_or("#&").chars().take(8).collect();
            }
            _ => {}
        }
    }

    /// Whether the ircd is burst-aware (connect burst discipline):
    /// hybrid/ratbox/charybdis/ircd-seven advertise themselves in
    /// the `004` version string.
    pub fn burst_aware(&self) -> bool {
        let v = self.version.to_ascii_lowercase();
        v.contains("hybrid")
            || v.contains("ratbox")
            || v.contains("charybdis")
            || v.contains("ircd-seven")
            || v.contains("solanum")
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
    fn parses_004_and_005_tokens() {
        let mut f = ServerFeatures::default();
        f.apply_004(&params(&["mynick", "irc.example.net", "charybdis-4.1.2"]));
        assert_eq!(f.server_name, "irc.example.net");
        assert_eq!(f.version, "charybdis-4.1.2");
        assert!(f.burst_aware());
        assert!(f.saw_004);

        f.apply_005(&params(&[
            "mynick",
            "MODES=4",
            "NICKLEN=30",
            "CASEMAPPING=ascii",
            "MONITOR=100",
            "WHOX",
            "PENALTY",
            "DEAF=D",
            "CALLERID=g",
            "EXCEPTS=e",
            "INVEX=I",
            "CPRIVMSG",
            "CNOTICE",
            "MAXBANS=100",
            "MAXLIST=beI:100",
            "NETWORK=ExampleNet",
            "CHANTYPES=#&",
            ":are supported by this server",
        ]));
        assert_eq!(f.modes, 4);
        assert_eq!(f.nicklen, 30);
        assert_eq!(f.casemap, CaseMap::Ascii);
        assert_eq!(f.monitor, Some(100));
        assert!(f.whox && f.penalty && f.cprivmsg && f.cnotice);
        assert_eq!(f.deaf, Some('D'));
        assert_eq!(f.callerid, Some('g'));
        assert_eq!(f.excepts, Some('e'));
        assert_eq!(f.invex, Some('I'));
        assert_eq!(f.maxbans, Some(100));
        assert_eq!(f.maxlist.as_deref(), Some("beI:100"));
        assert_eq!(f.network.as_deref(), Some("ExampleNet"));
        assert_eq!(f.chantypes, "#&");
    }

    #[test]
    fn defaults_and_clamps() {
        let mut f = ServerFeatures::default();
        f.apply_005(&params(&["n", "NICKLEN=9999", "MODES=0"]));
        assert_eq!(f.nicklen, 50);
        assert_eq!(f.modes, 1);
        assert_eq!(f.casemap, CaseMap::Rfc1459);
        assert!(!f.penalty);
        assert!(!f.burst_aware());
    }

    #[test]
    fn resets_across_connections() {
        let mut f = ServerFeatures::default();
        f.apply_005(&params(&["n", "CASEMAPPING=ascii"]));
        assert_eq!(f.casemap, CaseMap::Ascii);
        // Drop → fresh: nothing leaks across a rotation.
        let fresh = ServerFeatures::default();
        assert_eq!(fresh.casemap, CaseMap::Rfc1459);
        assert_eq!(fresh.nicklen, 9);
    }

    #[test]
    fn multi_line_005_accumulates() {
        let mut f = ServerFeatures::default();
        f.apply_005(&params(&["n", "MODES=4", "NICKLEN=15", ":are supported"]));
        f.apply_005(&params(&["n", "WHOX", "NETWORK=X", ":are supported"]));
        assert_eq!(f.modes, 4);
        assert_eq!(f.nicklen, 15);
        assert!(f.whox);
        assert_eq!(f.network.as_deref(), Some("X"));
    }
}
