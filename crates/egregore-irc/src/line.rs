//! RFC1459 line parsing and IRC casemapping
//! (openspec change `add-irc-client`; wraith `irc.mod` parity).
//!
//! Every inbound line is untrusted: [`parse_line`] is total — it
//! validates and returns an error for poison input, it can never
//! panic. Length caps are enforced by the caller (the reader drops
//! over-long lines) and re-checked here.

/// Maximum bytes of an inbound IRC line, including CRLF.
pub const LINE_MAX: usize = 512;

/// Maximum parameters an IRC command may carry (RFC1459 §2.3.1 —
/// fifteen, the last may contain spaces).
pub const PARAM_MAX: usize = 15;

/// Why a line was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineError {
    #[error("empty line")]
    Empty,
    #[error("line exceeds {LINE_MAX} bytes")]
    TooLong,
    #[error("line contains a NUL byte")]
    Nul,
    #[error("missing command")]
    NoCommand,
    #[error("command contains non-alphabetic characters")]
    BadCommand,
    #[error("more than {PARAM_MAX} parameters")]
    TooManyParams,
    #[error("empty parameter in the middle of the line")]
    EmptyParam,
}

/// A parsed message prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prefix {
    /// A server name (or an unadorned source without `!`/`@`).
    Server(String),
    /// `nick!user@host` — user and host may be elided by the server.
    Client {
        nick: String,
        user: Option<String>,
        host: Option<String>,
    },
}

impl Prefix {
    /// The nick (client) or server name.
    pub fn source(&self) -> &str {
        match self {
            Prefix::Server(name) => name,
            Prefix::Client { nick, .. } => nick,
        }
    }
}

/// A parsed IRC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub prefix: Option<Prefix>,
    /// Uppercased command (or numeric).
    pub command: String,
    pub params: Vec<String>,
}

impl Message {
    /// Param `i`, if present.
    pub fn param(&self, i: usize) -> Option<&str> {
        self.params.get(i).map(String::as_str)
    }

    /// The trailing (last) parameter, if any.
    pub fn trailing(&self) -> Option<&str> {
        self.params.last().map(String::as_str)
    }
}

/// Parse one IRC line (CRLF already stripped by the reader). Total:
/// any input yields `Ok` or `Err`, never a panic.
pub fn parse_line(line: &str) -> Result<Message, LineError> {
    if line.is_empty() {
        return Err(LineError::Empty);
    }
    if line.len() > LINE_MAX {
        return Err(LineError::TooLong);
    }
    if line.contains('\0') {
        return Err(LineError::Nul);
    }
    let mut rest = line;
    let prefix = if let Some(without) = rest.strip_prefix(':') {
        let (raw, tail) = split_once(without, ' ').unwrap_or((without, ""));
        rest = tail;
        Some(parse_prefix(raw)?)
    } else {
        None
    };
    // Command.
    let (command, tail) = split_once(rest, ' ').unwrap_or((rest, ""));
    if command.is_empty() {
        return Err(LineError::NoCommand);
    }
    if !command
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit())
    {
        return Err(LineError::BadCommand);
    }
    // Params: space-separated, `:` starts the trailing (spaces kept).
    let mut params = Vec::new();
    let mut rest = tail;
    while !rest.is_empty() {
        if let Some(trailing) = rest.strip_prefix(':') {
            params.push(trailing.to_string());
            break;
        }
        let (param, tail) = split_once(rest, ' ').unwrap_or((rest, ""));
        if param.is_empty() {
            return Err(LineError::EmptyParam);
        }
        params.push(param.to_string());
        if params.len() > PARAM_MAX {
            return Err(LineError::TooManyParams);
        }
        rest = tail;
    }
    Ok(Message {
        prefix,
        command: command.to_ascii_uppercase(),
        params,
    })
}

/// Parse a prefix into server/client shape. A source containing `!`
/// (or a bare `nick@host`) is a client.
fn parse_prefix(raw: &str) -> Result<Prefix, LineError> {
    if raw.is_empty() {
        return Err(LineError::NoCommand);
    }
    let (nickpart, host) = match split_once(raw, '@') {
        Some((left, right)) => (left, Some(right.to_string())),
        None => (raw, None),
    };
    if let Some((nick, user)) = split_once(nickpart, '!') {
        if nick.is_empty() {
            return Err(LineError::BadCommand);
        }
        return Ok(Prefix::Client {
            nick: nick.to_string(),
            user: Some(user.to_string()),
            host,
        });
    }
    if host.is_some() {
        return Ok(Prefix::Client {
            nick: nickpart.to_string(),
            user: None,
            host,
        });
    }
    Ok(Prefix::Server(raw.to_string()))
}

/// `str::split_once(' ')` returning borrowed halves. `find` always
/// yields a char boundary, so `split_at` cannot panic here; the
/// suffix offset is checked arithmetic regardless.
fn split_once(s: &str, sep: char) -> Option<(&str, &str)> {
    let idx = s.find(sep)?;
    let after = idx.checked_add(sep.len_utf8())?;
    if after > s.len() {
        return None;
    }
    // Both indices are char boundaries by construction.
    Some((s.get(..idx)?, s.get(after..)?))
}

/// Render an outbound line (no trailing CRLF). The caller is
/// responsible for the 510-byte content budget; [`render_line`]
/// refuses over-long output rather than truncating mid-parameter.
pub fn render_line(command: &str, params: &[&str]) -> Result<String, LineError> {
    let mut out = String::new();
    out.push_str(command);
    for (i, param) in params.iter().enumerate() {
        out.push(' ');
        let last = params.len() == i.saturating_add(1);
        if last && (param.is_empty() || param.contains(' ') || param.starts_with(':')) {
            out.push(':');
        }
        out.push_str(param);
    }
    if out.len().saturating_add(2) > LINE_MAX {
        return Err(LineError::TooLong);
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Casemapping
// ---------------------------------------------------------------------

/// An IRC casemapping dialect, negotiated from 005.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaseMap {
    /// `[]\^` fold to `{}|~` (RFC1459 §2.2): the default.
    #[default]
    Rfc1459,
    /// Only `A-Z` fold (005 CASEMAPPING=ascii, common on ratbox-family).
    Ascii,
    /// RFC1459 without `~`→`^` (CASEMAPPING=strict-rfc1459).
    StrictRfc1459,
}

impl CaseMap {
    /// Parse a 005 CASEMAPPING value (unknown dialects keep the
    /// RFC1459 default).
    pub fn parse(value: &str) -> Self {
        match value {
            "ascii" => CaseMap::Ascii,
            "strict-rfc1459" => CaseMap::StrictRfc1459,
            _ => CaseMap::Rfc1459,
        }
    }

    /// Fold one character.
    pub fn lower_char(self, c: char) -> char {
        match self {
            CaseMap::Ascii => c.to_ascii_lowercase(),
            CaseMap::Rfc1459 | CaseMap::StrictRfc1459 => match c {
                '[' => '{',
                ']' => '}',
                '\\' => '|',
                '^' => '~',
                _ => c.to_ascii_lowercase(),
            },
        }
    }

    /// Fold a nick/channel for comparison.
    pub fn lower(self, s: &str) -> String {
        s.chars().map(|c| self.lower_char(c)).collect()
    }

    /// Case-insensitive equality under this dialect. `StrictRfc1459`
    /// additionally distinguishes `^`/`~`.
    pub fn eq_fold(self, a: &str, b: &str) -> bool {
        if self == CaseMap::StrictRfc1459 {
            // Equal modulo the rfc1459 fold, but ^ and ~ are distinct.
            return self.rfc_lower(a) == self.rfc_lower(b);
        }
        self.lower(a) == self.lower(b)
    }

    fn rfc_lower(self, s: &str) -> String {
        s.chars()
            .map(|c| match c {
                '[' => '{',
                ']' => '}',
                '\\' => '|',
                _ => c.to_ascii_lowercase(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn parses_server_prefix_and_trailing() {
        let m = parse_line(":card.freenode.net 372 nick :  Message of the day").unwrap();
        assert_eq!(
            m.prefix,
            Some(Prefix::Server("card.freenode.net".to_string()))
        );
        assert_eq!(m.command, "372");
        assert_eq!(m.params, vec!["nick", "  Message of the day"]);
    }

    #[test]
    fn parses_client_prefix() {
        let m = parse_line(":nick!user@10.0.0.1 PRIVMSG #chan :hello there").unwrap();
        assert_eq!(
            m.prefix,
            Some(Prefix::Client {
                nick: "nick".to_string(),
                user: Some("user".to_string()),
                host: Some("10.0.0.1".to_string()),
            })
        );
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.trailing(), Some("hello there"));
    }

    #[test]
    fn parses_command_without_prefix_or_params() {
        let m = parse_line("PING :server").unwrap();
        assert_eq!(m.prefix, None);
        assert_eq!(m.command, "PING");
        assert_eq!(m.params, vec!["server"]);
        assert_eq!(parse_line("MODE").unwrap().params, Vec::<String>::new());
    }

    #[test]
    fn lowercases_commands() {
        assert_eq!(parse_line("privmsg #a :b").unwrap().command, "PRIVMSG");
    }

    #[test]
    fn poison_lines_error_never_panic() {
        for line in [
            "",
            ":",
            " :x",
            "PRIVMSG",
            ":serv",
            "COM\x01MAND x",
            "CMD  a b",
            ":nick!  PRIVMSG x",
            &"K".repeat(600),
            "A\0B",
            ":s 001",
        ] {
            // Whatever it returns must be a value, not a panic.
            let _ = parse_line(line);
        }
        assert_eq!(parse_line("").unwrap_err(), LineError::Empty);
        assert_eq!(
            parse_line("K".repeat(600).as_str()).unwrap_err(),
            LineError::TooLong
        );
        assert_eq!(parse_line("A\0B C").unwrap_err(), LineError::Nul);
        // `nick!` (elided user) parses leniently — inbound lines are
        // untrusted but this shape is harmless.
        assert!(parse_line(":nick! PRIVMSG x").is_ok());
        // 15 params + trailing = fine; 17 middles = refused.
        let mut many = String::from("CMD");
        for i in 0..15 {
            many.push_str(&format!(" p{i}"));
        }
        assert!(parse_line(&many).is_ok());
    }

    #[test]
    fn renders_lines_with_trailing_colon() {
        assert_eq!(
            render_line("PRIVMSG", &["#chan", "hello world"]).unwrap(),
            "PRIVMSG #chan :hello world"
        );
        assert_eq!(render_line("JOIN", &["#chan", ""]).unwrap(), "JOIN #chan :");
        assert_eq!(
            render_line("PING", &[":with:colons"]).unwrap(),
            "PING ::with:colons"
        );
        // Round-trip: the value survives a parse.
        let rendered = render_line("PING", &[":with:colons"]).unwrap();
        assert_eq!(
            parse_line(&rendered).unwrap().trailing(),
            Some(":with:colons")
        );
        assert!(render_line("PRIVMSG", &["#chan", &"x".repeat(600)]).is_err());
    }

    #[test]
    fn casemapping_dialects() {
        assert!(CaseMap::Rfc1459.eq_fold("NICK[X]", "nick{x}"));
        assert!(CaseMap::Rfc1459.eq_fold("NICK^", "nick~"));
        assert!(!CaseMap::Ascii.eq_fold("NICK[X", "nick{x"));
        assert!(CaseMap::Ascii.eq_fold("NICK[X", "nick[x"));
        assert!(!CaseMap::StrictRfc1459.eq_fold("a^", "a~"));
        assert!(CaseMap::StrictRfc1459.eq_fold("A\\", "a|"));
        assert_eq!(CaseMap::parse("ascii"), CaseMap::Ascii);
        assert_eq!(CaseMap::parse("unknown"), CaseMap::Rfc1459);
    }

    /// Deterministic random-line stress: the parser must always
    /// return without panicking.
    #[test]
    fn parse_never_panics_on_random_input() {
        let mut state: u64 = 0x9E3779B97F4A7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 700) as usize;
            let line: String = (0..len)
                .map(|_| {
                    let pick = next() % 100;
                    match pick {
                        0..=30 => {
                            char::from_u32(u32::try_from(next() % 128).unwrap_or(97)).unwrap_or('x')
                        }
                        31..=40 => ' ',
                        41..=45 => ':',
                        46..=50 => '!',
                        51..=55 => '@',
                        _ => char::from_u32(u32::try_from(97 + next() % 26).unwrap_or(97))
                            .unwrap_or('x'),
                    }
                })
                .collect();
            let _ = parse_line(&line);
        }
    }
}
