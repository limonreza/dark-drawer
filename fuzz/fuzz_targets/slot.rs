#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::header::Slot;

fuzz_target!(|data: &[u8]| {
    let _ = Slot::parse(data);
});
