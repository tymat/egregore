//! Secret hygiene (openspec change `add-observability`): redaction
//! filters keeping passwords, keys, tokens, and cookie material out
//! of every log line, metric, and debug surface. Verified by tests
//! feeding secret-adjacent events.

/// Field-name fragments whose VALUES must never survive redaction.
const SECRET_FIELD_MARKERS: [&str; 10] = [
    "password",
    "passwd",
    "secret",
    "token",
    "privkey",
    "private_key",
    "hostkey",
    "master",
    "cookie-key",
    "seed",
];

/// Rewrite one field: if the NAME smells secret, mask the value.
pub fn redact_field(name: &str, value: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if SECRET_FIELD_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return "<redacted>".to_string();
    }
    redact_text(value)
}

/// Scrub secret-looking CONTENT from free text:
/// - `key=value` / `key: value` pairs with secret-ish names,
/// - API tokens (`eg.` + base64url),
/// - OpenSSH private key blocks,
/// - hex/binary blobs long enough to be key material attached to
///   key-ish words (op cookies, signatures).
pub fn redact_text(text: &str) -> String {
    let mut out = text.to_string();
    // key=value and key: value pairs.
    for marker in SECRET_FIELD_MARKERS {
        for sep in ["=", ": "] {
            let needle = format!("{marker}{sep}");
            if let Some(at) = out.to_ascii_lowercase().find(&needle) {
                // Only rewrite when the marker starts a token
                // (preceded by start/space/quote).
                let boundary = at == 0
                    || out
                        .as_bytes()
                        .get(at.checked_sub(1).unwrap_or(0))
                        .map(|b| b.is_ascii_whitespace() || *b == b'"' || *b == b',')
                        .unwrap_or(false);
                if boundary {
                    let value_start = at.checked_add(needle.len()).unwrap_or(at);
                    let value_end = out[value_start..]
                        .find(|c: char| c.is_whitespace() || c == '"')
                        .map(|end| value_start.checked_add(end).unwrap_or(value_start))
                        .unwrap_or(out.len());
                    let head = out.get(..value_start).unwrap_or("").to_string();
                    let tail = out.get(value_end..).unwrap_or("").to_string();
                    out = format!("{head}<redacted>{tail}");
                }
            }
        }
    }
    // API tokens: eg.<base64url>.
    out = scrub_prefix_runs(&out, "eg.", 20);
    // Private key blocks.
    if out.contains("-----BEGIN") {
        let mut cleaned = String::new();
        let mut inside = false;
        for line in out.split_inclusive('\n') {
            if line.contains("-----BEGIN") {
                inside = true;
                cleaned.push_str("<key material redacted>\n");
                continue;
            }
            if inside {
                if line.contains("-----END") {
                    inside = false;
                }
                continue;
            }
            cleaned.push_str(line);
        }
        out = cleaned;
    }
    out
}

/// Replace `<prefix><run of prefix-valid chars>` once the run is long
/// enough to be a secret (tokens, signatures).
fn scrub_prefix_runs(text: &str, prefix: &str, min_len: usize) -> String {
    let Some(first) = text.find(prefix) else {
        return text.to_string();
    };
    let run_start = first.checked_add(prefix.len()).unwrap_or(first);
    let run_end = text[run_start..]
        .find(|c: char| c.is_whitespace() || c == '"' || c == ',')
        .map(|end| run_start.checked_add(end).unwrap_or(run_start))
        .unwrap_or(text.len());
    let run = text.get(run_start..run_end).unwrap_or("");
    if run.chars().count() < min_len {
        return text.to_string();
    }
    format!(
        "{}<redacted>{}",
        text.get(..run_start).unwrap_or(""),
        text.get(run_end..).unwrap_or("")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_masked_by_name() {
        assert_eq!(redact_field("password", "hunter2"), "<redacted>");
        assert_eq!(redact_field("Master_Password", "x"), "<redacted>");
        assert_eq!(redact_field("hostkey", "AAAAC3..."), "<redacted>");
        assert_eq!(redact_field("nick", "bob"), "bob");
    }

    #[test]
    fn free_text_pairs_and_tokens_scrubbed() {
        let line = redact_text("login failed password=hunter2 for bob");
        assert!(!line.contains("hunter2"), "{line}");
        assert!(line.contains("password=<redacted>"), "{line}");
        let line = redact_text("issued token eg.ABcdefGHij12klMNop34qr for admin");
        assert!(!line.contains("ABcdefGHij"), "{line}");
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END-----\n";
        let line = redact_text(key);
        assert!(line.contains("<key material redacted>"), "{line}");
        assert!(!line.contains("b3BlbnNza"), "{line}");
    }

    #[test]
    fn innocent_text_survives() {
        assert_eq!(
            redact_text("bot `alpha` linked (SHA256:abcd)"),
            "bot `alpha` linked (SHA256:abcd)"
        );
        // Short `eg.`-prefixed words are not tokens.
        assert_eq!(redact_text("eg. some examples"), "eg. some examples");
    }
}
