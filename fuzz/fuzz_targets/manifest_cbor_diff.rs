#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::manifest::cbor::{cbor_to_manifest, manifest_to_cbor_bytes};
use vault_core::manifest::cbor_reference::{
    cbor_to_manifest as cbor_to_manifest_reference,
    manifest_to_cbor_bytes as manifest_to_cbor_bytes_reference,
};

fuzz_target!(|data: &[u8]| {
    let reference = cbor_to_manifest_reference(data);
    let current = cbor_to_manifest(data);
    match (reference, current) {
        (Ok(reference), Ok(current)) => {
            assert_eq!(reference, current);
            let current_bytes = manifest_to_cbor_bytes(&current).unwrap();
            let reference_bytes = manifest_to_cbor_bytes_reference(&reference).unwrap();
            assert_eq!(current_bytes, reference_bytes);
            assert_eq!(current_bytes, data);
        }
        (Err(reference), Err(current)) => assert_eq!(reference, current),
        (reference, current) => {
            panic!("manifest decoder mismatch: reference={reference:?} current={current:?}")
        }
    }
});
