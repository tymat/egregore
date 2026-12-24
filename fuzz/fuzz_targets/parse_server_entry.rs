#![no_main]

use egregore_core::config::parse_server_entry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = std::str::from_utf8(data) {
        // Must never panic on any input; errors are fine.
        let _ = parse_server_entry(entry);
    }
});
