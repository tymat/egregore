#![no_main]

use egregore_core::config::LeafConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(json) = std::str::from_utf8(data) {
        // Must never panic on any input; errors are fine.
        let _ = LeafConfig::from_json_str(json);
    }
});
