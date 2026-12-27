#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::bundle::{assemble_selected_parts, parse_part_file};

fuzz_target!(|data: &[u8]| {
    let _ = parse_part_file(data);
    let _ = assemble_selected_parts(&[data]);
});
