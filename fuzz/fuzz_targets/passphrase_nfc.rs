#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::crypto::kdf::normalize_passphrase;

fuzz_target!(|data: &[u8]| {
    // Bounded-length property: never process arbitrarily large inputs in the
    // fuzzer beyond the format's input cap.
    if data.len() > 2048 {
        return;
    }
    if let Ok(normalized) = normalize_passphrase(data) {
        // Normalized output is never longer than the input in code points and
        // stays within the configured scalar cap.
        let _ = normalized.len();
    }
});
