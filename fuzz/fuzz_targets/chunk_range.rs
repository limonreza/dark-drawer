#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::format::chunk::{
    chunk_count_for_size, chunk_final_flag, chunk_plaintext_len,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 24 {
        return;
    }
    let size = u64::from_be_bytes(data[0..8].try_into().unwrap_or([0; 8]));
    let chunk_size = u64::from_be_bytes(data[8..16].try_into().unwrap_or([0; 8]));
    let index = u64::from_be_bytes(data[16..24].try_into().unwrap_or([0; 8]));
    let _ = chunk_count_for_size(size, chunk_size);
    let _ = chunk_plaintext_len(size, chunk_size, index);
    let _ = chunk_final_flag(size, chunk_size, index);
});
