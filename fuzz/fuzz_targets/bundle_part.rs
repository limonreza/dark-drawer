#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::bundle::{assemble_selected_parts, parse_part_file};

fuzz_target!(|data: &[u8]| {
    let _ = parse_part_file(data);
    let _ = assemble_selected_parts(&[data]);

    if data.len() >= 3 {
        let split_len = usize::from(u16::from_le_bytes([data[0], data[1]]));
        let rest = &data[2..];
        let split = split_len % (rest.len() + 1);
        let (first, second) = rest.split_at(split);
        let _ = parse_part_file(first);
        let _ = parse_part_file(second);
        let _ = assemble_selected_parts(&[first, second]);
        let _ = assemble_selected_parts(&[second, first]);
        let _ = assemble_selected_parts(&[first, first]);
        let _ = assemble_selected_parts(&[first]);
    }
});
