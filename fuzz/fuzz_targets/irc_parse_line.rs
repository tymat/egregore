#![no_main]

//! Fuzz the RFC1459 line parser: every input must produce a value
//! or an error — never a panic (untrusted-line posture).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(message) = egregore_irc::line::parse_line(text) {
            // Re-rendering a parsed message must stay within budget.
            let params: Vec<&str> = message.params.iter().map(String::as_str).collect();
            let _ = egregore_irc::line::render_line(&message.command, &params);
        }
    }
});
