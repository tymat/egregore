#![no_main]

use egregore_core::config::HubConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(json) = std::str::from_utf8(data) {
        // Must never panic on any input; errors are fine.
        let _ = HubConfig::from_json_str(json);
    }
});
