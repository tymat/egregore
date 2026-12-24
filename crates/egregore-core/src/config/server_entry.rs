//! IRC server pool entries.
//!
//! Entry syntax (docs/ARCHITECTURE.md §15.1):
//! `[ircs://]host[:port[:password]]` — an `ircs://` prefix selects TLS
//! (default port 6697); its absence means plain IRC (default port
//! 6667). IPv6 literal hosts must be bracketed.

use std::fmt;
use std::str::FromStr;

use serde::Serialize;
use thiserror::Error;

/// Default port for plain IRC entries.
pub const DEFAULT_PORT_PLAIN: u16 = 6667;
/// Default port for TLS (`ircs://`) entries.
pub const DEFAULT_PORT_TLS: u16 = 6697;

/// A single parsed server pool entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEntry {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub password: Option<String>,
}

/// Errors produced while parsing a single server entry.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServerEntryError {
    #[error("entry is empty")]
    Empty,
    #[error("entry contains whitespace")]
    Whitespace,
    #[error("IPv6 literals must be bracketed, e.g. `[2001:db8::1]'")]
    UnbracketedIpv6,
    #[error("IPv6 literal is missing its closing bracket")]
    UnterminatedIpv6,
    #[error("unexpected `{0}` after the IPv6 bracket")]
    GarbageAfterIpv6(String),
    #[error("invalid port `{value}`: {reason}")]
    Port { value: String, reason: String },
    #[error("empty password (drop the trailing colon if no password is needed)")]
    EmptyPassword,
    #[error("port must not be zero")]
    ZeroPort,
}

impl FromStr for ServerEntry {
    type Err = ServerEntryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_server_entry(s)
    }
}

/// Parse a server pool entry string.
///
/// This is a total function: any input yields either a parsed entry or
/// a typed error. It never panics (fuzz-verified).
pub fn parse_server_entry(input: &str) -> Result<ServerEntry, ServerEntryError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(ServerEntryError::Empty);
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(ServerEntryError::Whitespace);
    }

    let (tls, body) = match raw.strip_prefix("ircs://") {
        Some(rest) => (true, rest),
        None => (false, raw.strip_prefix("irc://").unwrap_or(raw)),
    };

    // Split into host and `port[:password]` remainder.
    let (host, remainder) = if let Some(inner) = body.strip_prefix('[') {
        let Some((host, after)) = inner.split_once(']') else {
            return Err(ServerEntryError::UnterminatedIpv6);
        };
        if after.is_empty() {
            (host, "")
        } else if let Some(tail) = after.strip_prefix(':') {
            (host, tail)
        } else {
            return Err(ServerEntryError::GarbageAfterIpv6(after.to_string()));
        }
    } else {
        // `host:port:password` has at most two colons; more means an
        // unbracketed IPv6 literal (or garbage).
        let colons = body.chars().filter(|c| *c == ':').count();
        if colons > 2 {
            return Err(ServerEntryError::UnbracketedIpv6);
        }
        let mut parts = body.splitn(3, ':');
        let host = parts.next().unwrap_or("");
        let remainder = parts.next().unwrap_or("");
        let password = parts.next();
        if let Some(password) = password {
            if password.is_empty() {
                return Err(ServerEntryError::EmptyPassword);
            }
            return finish(host, remainder, Some(password.to_string()), tls);
        }
        (host, remainder)
    };

    if host.is_empty() {
        return Err(ServerEntryError::Empty);
    }

    finish(host, remainder, None, tls)
}

fn finish(
    host: &str,
    port_str: &str,
    password: Option<String>,
    tls: bool,
) -> Result<ServerEntry, ServerEntryError> {
    if host.is_empty() {
        return Err(ServerEntryError::Empty);
    }
    let port = if port_str.is_empty() {
        if tls {
            DEFAULT_PORT_TLS
        } else {
            DEFAULT_PORT_PLAIN
        }
    } else {
        match port_str.parse::<u16>() {
            Ok(0) => return Err(ServerEntryError::ZeroPort),
            Ok(port) => port,
            Err(_) => {
                return Err(ServerEntryError::Port {
                    value: port_str.to_string(),
                    reason: "must be an integer between 1 and 65535".to_string(),
                });
            }
        }
    };
    Ok(ServerEntry {
        host: host.to_string(),
        port,
        tls,
        password,
    })
}

/// Serialize back to the config string form (roundtrips through
/// [`parse_server_entry`]).
impl Serialize for ServerEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl fmt::Display for ServerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.tls {
            write!(f, "ircs://")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]", self.host)?;
        } else {
            write!(f, "{}", self.host)?;
        }
        write!(f, ":{}", self.port)?;
        if let Some(password) = &self.password {
            write!(f, ":{}", password)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_hostname_default_port() {
        let e = parse_server_entry("efnet.port80.se").unwrap();
        assert_eq!(
            e,
            ServerEntry {
                host: "efnet.port80.se".into(),
                port: 6667,
                tls: false,
                password: None,
            }
        );
    }

    #[test]
    fn tls_prefix_default_port() {
        let e = parse_server_entry("ircs://irc.underworld.no").unwrap();
        assert!(e.tls);
        assert_eq!(e.port, 6697);
    }

    #[test]
    fn tls_explicit_port() {
        let e = parse_server_entry("ircs://irc.choopa.net:9999").unwrap();
        assert!(e.tls);
        assert_eq!(e.port, 9999);
    }

    #[test]
    fn bracketed_ipv6_with_port() {
        let e = parse_server_entry("[2001:db8::1]:6697").unwrap();
        assert_eq!(e.host, "2001:db8::1");
        assert_eq!(e.port, 6697);
        assert!(!e.tls);
    }

    #[test]
    fn bracketed_ipv6_tls_default() {
        let e = parse_server_entry("ircs://[2001:db8::1]").unwrap();
        assert_eq!(e.host, "2001:db8::1");
        assert_eq!(e.port, 6697);
        assert!(e.tls);
    }

    #[test]
    fn host_port_password() {
        let e = parse_server_entry("irc.example.net:7000:s3cret").unwrap();
        assert_eq!(e.port, 7000);
        assert_eq!(e.password.as_deref(), Some("s3cret"));
    }

    #[test]
    fn irc_prefix_is_plain() {
        let e = parse_server_entry("irc://irc.example.net").unwrap();
        assert!(!e.tls);
        assert_eq!(e.port, 6667);
    }

    #[test]
    fn errors() {
        assert_eq!(parse_server_entry(""), Err(ServerEntryError::Empty));
        assert_eq!(parse_server_entry("   "), Err(ServerEntryError::Empty));
        assert_eq!(
            parse_server_entry("irc.example net"),
            Err(ServerEntryError::Whitespace)
        );
        assert_eq!(
            parse_server_entry("2001:db8::1"),
            Err(ServerEntryError::UnbracketedIpv6)
        );
        assert_eq!(
            parse_server_entry("[2001:db8::1"),
            Err(ServerEntryError::UnterminatedIpv6)
        );
        assert_eq!(
            parse_server_entry("[2001:db8::1]x"),
            Err(ServerEntryError::GarbageAfterIpv6("x".into()))
        );
        assert!(matches!(
            parse_server_entry("irc.example.net:notaport"),
            Err(ServerEntryError::Port { .. })
        ));
        assert_eq!(
            parse_server_entry("irc.example.net:0"),
            Err(ServerEntryError::ZeroPort)
        );
        assert_eq!(
            parse_server_entry("irc.example.net:7000:"),
            Err(ServerEntryError::EmptyPassword)
        );
        assert_eq!(parse_server_entry(":6667"), Err(ServerEntryError::Empty));
    }

    #[test]
    fn roundtrip_display() {
        for input in [
            "efnet.port80.se",
            "ircs://irc.choopa.net:9999",
            "[2001:db8::1]:6697",
            "irc.example.net:7000:s3cret",
        ] {
            let parsed = parse_server_entry(input).unwrap();
            let rendered = parsed.to_string();
            let reparsed = parse_server_entry(&rendered).unwrap();
            assert_eq!(parsed, reparsed, "roundtrip failed for {input}");
        }
    }
}
