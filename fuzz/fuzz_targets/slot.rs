#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::header::Slot;

fuzz_target!(|data: &[u8]| {
    if let Ok(slot) = Slot::parse(data) {
        let _ = slot.slot_type();
        let _ = slot.slot_id();
        let _ = slot.class();
        let _ = slot.kdf_alg();
        let _ = slot.aead_alg();
        if let Ok(encoded) = slot.to_bytes() {
            let _ = Slot::parse(&encoded);
        }
    }
});
