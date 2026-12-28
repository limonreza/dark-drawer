#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::crypto::FileKey;
use vault_core::format::chunk::{
    chunk_count_for_size, chunk_final_flag, chunk_plaintext_len, open_chunk, open_chunk_range,
    seal_chunk,
};

const MAX_FUZZ_PLAINTEXT: usize = 128;

fuzz_target!(|data: &[u8]| {
    if data.len() < 24 {
        return;
    }
    let mut size_bytes = [0u8; 8];
    let mut chunk_bytes = [0u8; 8];
    let mut index_bytes = [0u8; 8];
    size_bytes.copy_from_slice(&data[0..8]);
    chunk_bytes.copy_from_slice(&data[8..16]);
    index_bytes.copy_from_slice(&data[16..24]);
    let size = u64::from_be_bytes(size_bytes);
    let chunk_size = u64::from_be_bytes(chunk_bytes);
    let index = u64::from_be_bytes(index_bytes);
    let _ = chunk_count_for_size(size, chunk_size);
    let _ = chunk_plaintext_len(size, chunk_size, index);
    let _ = chunk_final_flag(size, chunk_size, index);

    // Exercise authenticated chunk opening and range slicing. The plaintext
    // is capped so each iteration stays cheap; a fresh key is generated per
    // iteration and the sealed blob drives the success path.
    if data.len() <= 40 {
        return;
    }
    let plaintext_end = data.len().min(40 + MAX_FUZZ_PLAINTEXT);
    let plaintext = &data[40..plaintext_end];
    if plaintext.is_empty() || plaintext.len() > MAX_FUZZ_PLAINTEXT {
        return;
    }

    let Ok(file_key) = FileKey::generate() else {
        return;
    };
    let vault_id = [0x11; 16];
    let file_id = [0x22; 16];
    let chunk_index = index & 0xffff;
    let Ok(sealed) = seal_chunk(&vault_id, &file_id, &file_key, chunk_index, true, plaintext)
    else {
        return;
    };

    let expected_len = plaintext.len() as u64;
    let _ = open_chunk(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &sealed.blob_sha256,
        &sealed.blob,
    );
    let _ = open_chunk(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        false,
        expected_len,
        &sealed.blob_sha256,
        &sealed.blob,
    );

    // In-range and derived out-of-range byte ranges.
    let _ = open_chunk_range(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &sealed.blob_sha256,
        &sealed.blob,
        0,
        expected_len,
    );
    let mut offset_bytes = [0u8; 8];
    let mut length_bytes = [0u8; 8];
    offset_bytes.copy_from_slice(&data[24..32]);
    length_bytes.copy_from_slice(&data[32..40]);
    let offset = u64::from_be_bytes(offset_bytes);
    let length = u64::from_be_bytes(length_bytes);
    let _ = open_chunk_range(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &sealed.blob_sha256,
        &sealed.blob,
        offset,
        length,
    );
    let _ = open_chunk_range(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &sealed.blob_sha256,
        &sealed.blob,
        expected_len,
        1,
    );

    // Hash mismatch and authentication failure paths.
    let mut bad_blob = sealed.blob.clone();
    if let Some(last) = bad_blob.last_mut() {
        *last ^= 1;
    }
    let _ = open_chunk(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &sealed.blob_sha256,
        &bad_blob,
    );
    let _ = open_chunk(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len.saturating_sub(1),
        &sealed.blob_sha256,
        &sealed.blob,
    );
    let mut bad_sha = sealed.blob_sha256;
    bad_sha[0] ^= 1;
    let _ = open_chunk(
        &vault_id,
        &file_id,
        &file_key,
        chunk_index,
        true,
        expected_len,
        &bad_sha,
        &sealed.blob,
    );
});
