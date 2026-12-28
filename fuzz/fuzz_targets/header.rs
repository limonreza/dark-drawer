#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::header::Header;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = Header::parse(data) {
        let _ = header.format_version();
        let _ = header.vault_id();
        let _ = header.header_mac();
        for slot in header.slots() {
            let _ = slot.slot_type();
            let _ = slot.slot_id();
            let _ = slot.class();
            let _ = slot.kdf_alg();
            let _ = slot.aead_alg();
        }
        if let Ok(encoded) = header.to_bytes() {
            let _ = Header::parse(&encoded);
        }
    }
});
