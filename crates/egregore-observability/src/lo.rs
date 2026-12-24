//! Leaf→hub log forwarding over tandem `lo` with hub timestamp
//! normalization via `ts` (openspec change `add-observability`).
//! Both directions are pure functions over frames; the runtimes wire
//! them (leaf forwards, hub broadcasts + re-stamps).

use crate::classes::Class;

/// Percent-encode whitespace/control bytes (tandem args cannot carry
/// them raw).
pub fn encode_payload(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || byte.is_ascii_graphic() && byte != b'%' && byte != b' ' {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn decode_payload(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let escape = bytes.get(i) == Some(&b'%');
        let hi = i
            .checked_add(1)
            .and_then(|at| bytes.get(at))
            .and_then(|b| (*b as char).to_digit(16));
        let lo = i
            .checked_add(2)
            .and_then(|at| bytes.get(at))
            .and_then(|b| (*b as char).to_digit(16));
        if escape {
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(u8::try_from((hi << 4) | lo).unwrap_or(b'%'));
                i = i.saturating_add(3);
                continue;
            }
        }
        if let Some(byte) = bytes.get(i) {
            out.push(*byte);
        }
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `lo <from> <class> <ts> <payload>` — one forwarded log event.
pub struct ForwardedLog {
    pub from: String,
    pub class: Class,
    pub ts_unix: u64,
    pub message: String,
}

pub fn encode_lo(from: &str, class: Class, ts_unix: u64, message: &str) -> Vec<String> {
    vec![
        from.to_string(),
        class.letter().to_string(),
        ts_unix.to_string(),
        encode_payload(message),
    ]
}

pub fn decode_lo(args: &[String]) -> Option<ForwardedLog> {
    let from = args.first()?.clone();
    let class = Class::from_letter(args.get(1)?.chars().next()?)?;
    let ts_unix = args.get(2)?.parse().ok()?;
    let message = decode_payload(args.get(3)?);
    Some(ForwardedLog {
        from,
        class,
        ts_unix,
        message,
    })
}

/// The hub→leaf timesync frame: `ts <unix>`.
pub fn encode_ts(unix: u64) -> Vec<String> {
    vec![unix.to_string()]
}

pub fn decode_ts(args: &[String]) -> Option<u64> {
    args.first()?.parse().ok()
}

/// The clock offset a leaf applies to forwarded timestamps:
/// `hub_now - local_now` (saturating; clocks within the same decade).
pub fn clock_offset(hub_now: u64, local_now: u64) -> i64 {
    i64::try_from(hub_now)
        .unwrap_or(0)
        .saturating_sub(i64::try_from(local_now).unwrap_or(0))
}

/// Apply an offset to a local timestamp for hub normalization.
pub fn normalize(local_ts: u64, offset: i64) -> u64 {
    let shifted = i64::try_from(local_ts).unwrap_or(0).saturating_add(offset);
    shifted.max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_encoding_round_trips() {
        let msg = "link down: password=<redacted> (50% packet loss)\n\ttabs";
        let encoded = encode_payload(msg);
        assert!(!encoded.chars().any(|c| c.is_whitespace()), "{encoded}");
        assert_eq!(decode_payload(&encoded), msg);
    }

    #[test]
    fn lo_frames_round_trip() {
        let args = encode_lo("botA", Class::Errors, 1_700_000_000, "deopped in #lab");
        let parsed = decode_lo(&args).unwrap();
        assert_eq!(parsed.from, "botA");
        assert_eq!(parsed.class, Class::Errors);
        assert_eq!(parsed.ts_unix, 1_700_000_000);
        assert_eq!(parsed.message, "deopped in #lab");
        // Bad shapes yield None (never a panic).
        assert!(decode_lo(&[]).is_none());
        assert!(decode_lo(&["a".into(), "?".into(), "1".into(), "x".into()]).is_none());
        assert!(decode_lo(&["a".into(), "e".into(), "notanumber".into(), "x".into()]).is_none());
    }

    #[test]
    fn ts_frames_and_offsets() {
        let args = encode_ts(1_700_000_100);
        assert_eq!(decode_ts(&args), Some(1_700_000_100));
        assert_eq!(decode_ts(&[]), None);
        let offset = clock_offset(1_700_000_100, 1_700_000_090);
        assert_eq!(offset, 10);
        assert_eq!(normalize(1_700_000_050, offset), 1_700_000_060);
        // Negative offsets clamp at zero instead of panicking.
        assert_eq!(normalize(5, -10), 0);
    }
}
