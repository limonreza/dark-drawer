#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::header::Header;

fuzz_target!(|data: &[u8]| {
    let _ = Header::parse(data);
});
