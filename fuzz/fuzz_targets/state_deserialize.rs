#![no_main]

use egregore_store::persist;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The state deserializer over arbitrary bytes: must return an
    // error for garbage, never panic (spec: state resilience).
    let _ = persist::deserialize(data);
    // The crypto envelope over arbitrary bytes is exercised by the
    // same property (wrong key / corrupt / truncated all Err).
    let key = *egregore_store::crypto::derive_key("fuzz");
    let _ = egregore_store::crypto::open(data, &key);
});
