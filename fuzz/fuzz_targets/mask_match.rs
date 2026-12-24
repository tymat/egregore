#![no_main]

use egregore_core::mask;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Split the input into (pattern, text) on the first newline and
    // hammer the matcher: wild_match and mask_match must be total
    // functions — any input, no panic.
    if let Ok(text) = std::str::from_utf8(data) {
        let (pattern, host) = match text.split_once('\n') {
            Some((p, h)) => (p, h),
            None => (text, text),
        };
        let _ = mask::wild_match(pattern, host);
        let _ = mask::mask_match(pattern, host);
        let _ = mask::match_score(pattern, host);
        let _ = mask::cidr_covers(pattern, host);
    }
});
