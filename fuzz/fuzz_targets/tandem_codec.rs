#![no_main]

//! Fuzz the tandem wire codec: every input must parse to a frame or
//! an error — never a panic. A parsed frame must round-trip through
//! `render` stably (render is the canonical wire form).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(frame) = egregore_botnet::codec::parse_line(text) {
            let rendered = frame.render();
            if let Ok(reparsed) = egregore_botnet::codec::parse_line(&rendered) {
                assert_eq!(reparsed.render(), rendered, "render must be canonical");
            }
        }
    }
});
