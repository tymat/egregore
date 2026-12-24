//! Tandem/2 wire codec: frames, the command table, parse/render.

use thiserror::Error;

/// Maximum wire line length; oversized lines are dropped (never fatal).
pub const MAX_LINE: usize = 8192;

/// Maximum command code length.
const MAX_CODE: usize = 24;

/// The full tandem/2 command table (wraith-parity codes; `gi`/`mr`/
/// `rn` promoted from zapf to first-class), sorted for binary search.
/// A unit test enforces the sort order.
pub const COMMAND_TABLE: [&str; 46] = [
    "a", "aw", "bye", "c", "cjoin", "cp", "cpart", "cset", "ct", "cycle", "down", "e", "el", "gi",
    "i", "j", "kl", "l", "lo", "mr", "n", "nc", "p", "pi", "po", "pt", "r", "rc", "rn", "rr", "s",
    "sb", "si", "sj", "sp", "t", "tb", "td", "ts", "u", "ul", "un", "v", "va", "vab", "w",
];

/// Codes whose FIRST argument is an origin of the form `<x>@<nick>` —
/// subject to anti-spoof validation against the sending link's nick
/// (docs/ARCHITECTURE.md §8.2).
pub const ORIGIN_FIRST_CODES: [&str; 6] = ["p", "r", "t", "l", "ul", "w"];

/// A parsed tandem frame: command code plus space-separated arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub code: String,
    pub args: Vec<String>,
}

/// Codec errors; all are per-line (drop the line, keep the session).
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum CodecError {
    #[error("line exceeds the {MAX_LINE}-byte cap")]
    TooLong,
    #[error("invalid UTF-8")]
    InvalidUtf8,
    #[error("missing command code")]
    Empty,
    #[error("command code too long (max {MAX_CODE})")]
    CodeTooLong,
    #[error("command code `{0}` is not ASCII alphanumeric")]
    BadCodeChars(String),
    #[error("argument {index} contains whitespace or control characters")]
    BadArg { index: usize },
}

impl Frame {
    pub fn new(code: &str, args: &[&str]) -> Self {
        Self {
            code: code.to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
        }
    }

    /// Build from already-owned strings (share deltas and other
    /// runtime-generated frames).
    pub fn from_args(code: &str, args: Vec<String>) -> Self {
        Self {
            code: code.to_string(),
            args,
        }
    }

    pub fn arg(&self, index: usize) -> Option<&str> {
        self.args.get(index).map(String::as_str)
    }

    /// Render to a wire line (without the trailing newline).
    pub fn render(&self) -> String {
        let mut line = self.code.clone();
        for arg in &self.args {
            line.push(' ');
            line.push_str(arg);
        }
        line
    }

    // ---- Typed constructors for the core control messages ----

    /// `v <buildts> <commit> <fflags> <role>` — version handshake.
    pub fn version(buildts: u64, commit: &str, fflags: u64, role: &str) -> Self {
        Self::new(
            "v",
            &[&buildts.to_string(), commit, &fflags.to_string(), role],
        )
    }

    /// Parsed form of [`Frame::version`].
    pub fn as_version(&self) -> Option<(u64, String, u64, String)> {
        if self.code != "v" {
            return None;
        }
        Some((
            self.arg(0)?.parse().ok()?,
            self.arg(1)?.to_string(),
            self.arg(2).or(None)?.parse().ok()?,
            self.arg(3)?.to_string(),
        ))
    }

    /// `tb <nick>` — identity assertion.
    pub fn this_bot(nick: &str) -> Self {
        Self::new("tb", &[nick])
    }

    pub fn as_this_bot(&self) -> Option<&str> {
        if self.code == "tb" {
            self.arg(0)
        } else {
            None
        }
    }

    /// `el` — end of link burst.
    pub fn end_link() -> Self {
        Self::new("el", &[])
    }

    /// `pi <id>` / `po <id>` — keepalive pair.
    pub fn ping(id: u64) -> Self {
        Self::new("pi", &[&id.to_string()])
    }

    pub fn pong(id: u64) -> Self {
        Self::new("po", &[&id.to_string()])
    }

    pub fn as_ping(&self) -> Option<u64> {
        if self.code == "pi" {
            self.arg(0).and_then(|id| id.parse().ok())
        } else {
            None
        }
    }

    /// `n <nick> <via>` — new bot announcement.
    pub fn new_bot(nick: &str, via: &str) -> Self {
        Self::new("n", &[nick, via])
    }

    pub fn as_new_bot(&self) -> Option<(String, String)> {
        if self.code == "n" {
            Some((self.arg(0)?.to_string(), self.arg(1)?.to_string()))
        } else {
            None
        }
    }

    /// `un <nick>` — bot left the net.
    pub fn unlinked(nick: &str) -> Self {
        Self::new("un", &[nick])
    }

    /// `bye <reason>` — graceful disconnect.
    pub fn bye(reason: &str) -> Self {
        Self::new("bye", &[reason])
    }

    /// Extract the nick from an origin argument `<x>@<nick>`.
    pub fn origin_nick(origin: &str) -> Option<&str> {
        let (_, nick) = origin.rsplit_once('@')?;
        if nick.is_empty() {
            None
        } else {
            Some(nick)
        }
    }
}

/// Parse one wire line into a frame. A total function: any input is
/// either a frame or a typed error — never a panic (stress-verified).
pub fn parse_line(line: &str) -> Result<Frame, CodecError> {
    if line.len() > MAX_LINE {
        return Err(CodecError::TooLong);
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split(' ');
    let code = parts.next().unwrap_or("");
    if code.is_empty() {
        return Err(CodecError::Empty);
    }
    if code.chars().count() > MAX_CODE {
        return Err(CodecError::CodeTooLong);
    }
    if !code
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '@' || c == '-' || c == '_')
    {
        return Err(CodecError::BadCodeChars(code.to_string()));
    }
    let mut args = Vec::new();
    for (index, arg) in parts.enumerate() {
        if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CodecError::BadArg { index });
        }
        args.push(arg.to_string());
    }
    Ok(Frame {
        code: code.to_string(),
        args,
    })
}

/// Whether a code is part of the known tandem/2 table. Unknown codes
/// are tolerated on the wire (logged, delivered, not crashed on).
pub fn is_known_code(code: &str) -> bool {
    COMMAND_TABLE.binary_search(&code).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_core_messages() {
        let frames = vec![
            Frame::version(1_700_000_000, "abc1234", 1, "leaf"),
            Frame::this_bot("rewound"),
            Frame::end_link(),
            Frame::ping(42),
            Frame::pong(42),
            Frame::new_bot("rewound", "hub1"),
            Frame::unlinked("rewound"),
            Frame::bye("restarting"),
            Frame::new("c", &["user@rewound", "0", "hello", "net"]),
            Frame::new("p", &["from@a", "to@b", "note", "text"]),
            Frame::new("lo", &["leaf-a", "cmds", ".status", "ran"]),
        ];
        for frame in frames {
            let line = frame.render();
            let reparsed = parse_line(&line).unwrap();
            assert_eq!(frame, reparsed, "roundtrip failed for `{line}`");
        }
    }

    #[test]
    fn typed_accessors() {
        let v = Frame::version(7, "deadbee", 2, "hub");
        assert_eq!(
            v.as_version(),
            Some((7, "deadbee".to_string(), 2, "hub".to_string()))
        );
        assert_eq!(Frame::this_bot("x").as_this_bot(), Some("x"));
        assert_eq!(Frame::ping(9).as_ping(), Some(9));
        assert_eq!(
            Frame::new_bot("x", "hub1").as_new_bot(),
            Some(("x".to_string(), "hub1".to_string()))
        );
        assert!(Frame::this_bot("x").as_version().is_none());
    }

    #[test]
    fn origin_nick_extraction() {
        assert_eq!(Frame::origin_nick("user@rewound"), Some("rewound"));
        assert_eq!(Frame::origin_nick("sock:3@rewound"), Some("rewound"));
        assert_eq!(Frame::origin_nick("x@leaf-a"), Some("leaf-a"));
        assert_eq!(Frame::origin_nick("no-at-sign"), None);
        assert_eq!(Frame::origin_nick("x@"), None);
    }

    #[test]
    fn parse_errors() {
        assert_eq!(parse_line(""), Err(CodecError::Empty));
        assert_eq!(parse_line("   "), Err(CodecError::Empty));
        assert!(matches!(
            parse_line(&"x".repeat(MAX_LINE + 1)),
            Err(CodecError::TooLong)
        ));
        assert!(matches!(
            parse_line(&format!("{} arg", "!bad")),
            Err(CodecError::BadCodeChars(_))
        ));
        assert!(matches!(
            parse_line("c a b\u{0}c"),
            Err(CodecError::BadArg { .. })
        ));
    }

    #[test]
    fn known_codes() {
        for pair in COMMAND_TABLE.windows(2) {
            assert!(
                pair[0] < pair[1],
                "table not sorted: {} !< {}",
                pair[0],
                pair[1]
            );
        }
        for code in COMMAND_TABLE {
            assert!(is_known_code(code), "{code} must be known");
        }
        assert!(!is_known_code("zzz-unknown"));
    }

    #[test]
    fn stress_never_panics() {
        // Deterministic random input (xorshift), mirroring core's
        // stress harness.
        let mut state: u64 = 0x7a11_e55e;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for _ in 0..50_000 {
            let len = (next() % 300) as usize;
            let input: String = (0..len)
                .map(|_| char::from_u32(next() as u32).unwrap_or('\u{fffd}'))
                .collect();
            let _ = parse_line(&input);
            let _ = parse_line(&input.escape_default().to_string());
        }
    }
}
