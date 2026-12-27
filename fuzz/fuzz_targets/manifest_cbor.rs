#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::manifest::cbor::cbor_to_manifest;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = cbor_to_manifest(data) {
        let _ = manifest.validate();
    }
});
