#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::manifest::envelope::{open_manifest_file, validate_manifest_framing};

fuzz_target!(|data: &[u8]| {
    if validate_manifest_framing(data).is_ok() {
        let _ = open_manifest_file(data, &[0x22; 16], &[0x11; 32]);
    }
});
