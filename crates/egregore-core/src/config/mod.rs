//! Configuration schemas for hub and leaf (member bot) processes.
//!
//! The schemas mirror docs/ARCHITECTURE.md §15. Loading is a total
//! function: any malformed input produces a typed error, never a panic.

pub mod hub;
pub mod leaf;
pub mod loader;
pub mod server_entry;

pub use hub::HubConfig;
pub use leaf::{BotEntry, HubRef, LeafConfig};
pub use loader::{load, Role};
pub use server_entry::{parse_server_entry, Family, ServerEntry, ServerEntryError};

use serde::{Deserialize, Deserializer};

/// Deserialize a `Vec<String>` of server entries, reporting the index of
/// any entry that fails to parse.
fn de_servers<'de, D>(deserializer: D) -> Result<Vec<ServerEntry>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(raw.len());
    for (idx, entry) in raw.iter().enumerate() {
        match parse_server_entry(entry) {
            Ok(parsed) => out.push(parsed),
            Err(err) => {
                return Err(serde::de::Error::custom(format!(
                    "servers[{idx}]: `{entry}`: {err}"
                )));
            }
        }
    }
    Ok(out)
}

/// Deserialize an optional server list (per-bot override) with the same
/// index-reporting behavior as [`de_servers`].
fn de_servers_opt<'de, D>(deserializer: D) -> Result<Option<Vec<ServerEntry>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<Vec<String>>::deserialize(deserializer)?;
    match raw {
        None => Ok(None),
        Some(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (idx, entry) in entries.iter().enumerate() {
                match parse_server_entry(entry) {
                    Ok(parsed) => out.push(parsed),
                    Err(err) => {
                        return Err(serde::de::Error::custom(format!(
                            "servers[{idx}]: `{entry}`: {err}"
                        )));
                    }
                }
            }
            Ok(Some(out))
        }
    }
}

#[cfg(test)]
mod stress {
    //! Deterministic random-input stress: the parsers must never panic
    //! on any input (CONTRIBUTOR.md). Runs on stable in every CI pass;
    //! the `fuzz/` cargo-fuzz targets provide deeper coverage under
    //! nightly.

    use super::*;

    /// xorshift64* — tiny deterministic PRNG, no dependency.
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next_u64() % bound.max(1)
        }
    }

    #[test]
    fn server_entry_never_panics_on_random_input() {
        let mut rng = Rng(0x5eed_1234_abcd_ef01);
        for _ in 0..20_000 {
            let len = self_len(&mut rng);
            let input: String = (0..len)
                .map(|_| char::from_u32(rng.next_u64() as u32).unwrap_or('\u{fffd}'))
                .collect();
            let _ = parse_server_entry(&input);
            let escaped = input.as_bytes().escape_ascii().to_string();
            let _ = parse_server_entry(&escaped);
        }
    }

    fn self_len(rng: &mut Rng) -> usize {
        rng.below(64) as usize
    }

    #[test]
    fn json_parsers_never_panic_on_random_bytes() {
        let mut rng = Rng(0x0bad_c0de_0bad_c0de);
        for _ in 0..5_000 {
            let len = rng.below(512) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
            // Raw bytes: invalid UTF-8 must be rejected, not panic.
            if let Ok(text) = String::from_utf8(bytes.clone()) {
                let _ = LeafConfig::from_json_str(&text);
                let _ = HubConfig::from_json_str(&text);
            }
            // ASCII-shaped garbage (valid UTF-8, invalid JSON).
            let ascii: String = bytes
                .iter()
                .map(|b| char::from(b & 0x7f))
                .filter(|c| !c.is_control())
                .collect();
            let _ = LeafConfig::from_json_str(&ascii);
            let _ = HubConfig::from_json_str(&ascii);
        }
    }

    #[test]
    fn json_parsers_survive_structured_mutations() {
        // Start from a valid document and truncate/mutate it — the
        // classic fuzzer sweet spot around JSON structure.
        let leaf = format!(
            concat!(
                r#"{{"privkey": "-----BEGIN OPENSSH PRIVATE KEY-----\nZ\n"#,
                r#"-----END OPENSSH PRIVATE KEY-----", "hubs": [{{"host": "h","#,
                r#""hostkey": "{}"}}], "bots": [{{"nick": "a", "#,
                r#""servers": ["ircs://h:1"]}}], "servers": ["h"]}}"#
            ),
            "A".repeat(68)
        );
        let mut rng = Rng(0xfeed_face_cafe_babe);
        for _ in 0..5_000 {
            let mut mutated = leaf.clone().into_bytes();
            if let Some(last) = mutated.last_mut() {
                *last = rng.next_u64() as u8;
            }
            let cut = rng.below(mutated.len() as u64 + 1) as usize;
            mutated.truncate(cut);
            if let Ok(text) = String::from_utf8(mutated) {
                let _ = LeafConfig::from_json_str(&text);
            }
        }
    }
}
