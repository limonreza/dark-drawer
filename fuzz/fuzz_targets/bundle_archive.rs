#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::bundle::parse_archive;

fuzz_target!(|data: &[u8]| {
    let _ = parse_archive(data);
});
