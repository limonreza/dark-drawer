#![forbid(unsafe_code)]

//! Chunk plaintext layout and encrypted blob primitives (`FORMAT.md` section 5).

use zeroize::Zeroizing;

use crate::crypto::aad::chunk_aad;
use crate::crypto::aead;
use crate::crypto::keys::FileKey;
use crate::crypto::random::{random_bytes, random_id};
use crate::error::{Result, VaultError};
use crate::limits::{MAX_CHUNK_SIZE, MAX_CHUNKS_PER_ITEM, MIN_CHUNK_SIZE, NONCE_BYTES, TAG_BYTES};

const BLOB_OVERHEAD: usize = NONCE_BYTES + TAG_BYTES;

/// A sealed chunk blob and its manifest metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedChunk {
    /// Random blob ID for the manifest.
    pub blob_id: [u8; 16],
    /// Complete blob bytes: `Nonce[24] || Ciphertext[P+16]`.
    pub blob: Vec<u8>,
    /// Ciphertext length excluding the nonce, `P + 16`.
    pub ciphertext_len: u64,
    /// SHA-256 of the complete blob.
    pub blob_sha256: [u8; 32],
}

/// Compute `chunk_count` for an item size and chunk size.
pub fn chunk_count_for_size(size: u64, chunk_size: u64) -> Result<u64> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(VaultError::MalformedChunk);
    }
    if size == 0 {
        return Ok(0);
    }
    let quotient = size / chunk_size;
    let remainder = size % chunk_size;
    let count = if remainder == 0 {
        quotient
    } else {
        quotient.checked_add(1).ok_or(VaultError::MalformedChunk)?
    };
    if count == 0 || count > MAX_CHUNKS_PER_ITEM {
        return Err(VaultError::MalformedChunk);
    }
    Ok(count)
}

/// Derive the plaintext length of one chunk from the item size and index.
pub fn chunk_plaintext_len(size: u64, chunk_size: u64, chunk_index: u64) -> Result<u64> {
    let count = chunk_count_for_size(size, chunk_size)?;
    if count == 0 || chunk_index >= count {
        return Err(VaultError::MalformedChunk);
    }
    if chunk_index + 1 < count {
        return Ok(chunk_size);
    }
    let prefix_chunks = count.checked_sub(1).ok_or(VaultError::MalformedChunk)?;
    let prefix_bytes = prefix_chunks
        .checked_mul(chunk_size)
        .ok_or(VaultError::MalformedChunk)?;
    let last_len = size
        .checked_sub(prefix_bytes)
        .ok_or(VaultError::MalformedChunk)?;
    if last_len == 0 || last_len > chunk_size {
        return Err(VaultError::MalformedChunk);
    }
    Ok(last_len)
}

/// Whether the chunk at `chunk_index` is the final chunk of the item.
pub fn chunk_final_flag(size: u64, chunk_size: u64, chunk_index: u64) -> Result<bool> {
    let count = chunk_count_for_size(size, chunk_size)?;
    if count == 0 || chunk_index >= count {
        return Err(VaultError::MalformedChunk);
    }
    Ok(chunk_index + 1 == count)
}

/// Seal one non-empty chunk with a fresh random nonce and blob ID.
pub fn seal_chunk(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &FileKey,
    chunk_index: u64,
    final_flag: bool,
    plaintext: &[u8],
) -> Result<SealedChunk> {
    let nonce = random_bytes::<24>()?;
    let blob_id = random_id()?;
    seal_chunk_with_nonce(
        vault_id,
        file_id,
        file_key,
        chunk_index,
        final_flag,
        plaintext,
        nonce,
        blob_id,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_chunk_with_nonce(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &FileKey,
    chunk_index: u64,
    final_flag: bool,
    plaintext: &[u8],
    nonce: [u8; 24],
    blob_id: [u8; 16],
) -> Result<SealedChunk> {
    if plaintext.is_empty() || plaintext.len() > MAX_CHUNK_SIZE as usize {
        return Err(VaultError::MalformedChunk);
    }
    let plaintext_len = u64::try_from(plaintext.len()).map_err(|_| VaultError::MalformedChunk)?;
    let flag = u8::from(final_flag);
    let aad = chunk_aad(vault_id, file_id, chunk_index, flag, plaintext_len)?;
    let ciphertext = aead::seal(file_key.as_bytes(), &nonce, plaintext, &aad)?;
    let expected_ciphertext_len = plaintext
        .len()
        .checked_add(TAG_BYTES)
        .ok_or(VaultError::MalformedChunk)?;
    if ciphertext.len() != expected_ciphertext_len {
        return Err(VaultError::EncryptionFailed);
    }
    let ciphertext_len = u64::try_from(ciphertext.len()).map_err(|_| VaultError::MalformedChunk)?;
    let blob_len = NONCE_BYTES
        .checked_add(ciphertext.len())
        .ok_or(VaultError::MalformedChunk)?;
    let mut blob = Vec::with_capacity(blob_len);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    let blob_sha256 = aead::sha256(&blob);
    Ok(SealedChunk {
        blob_id,
        blob,
        ciphertext_len,
        blob_sha256,
    })
}

/// Authenticate and open one complete chunk blob.
///
/// The complete blob is hashed and AEAD-opened before any plaintext is
/// returned. Returned plaintext is zeroized on drop.
#[allow(clippy::too_many_arguments)]
pub fn open_chunk(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &FileKey,
    chunk_index: u64,
    final_flag: bool,
    expected_plaintext_len: u64,
    expected_blob_sha256: &[u8; 32],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if expected_plaintext_len == 0 || expected_plaintext_len > MAX_CHUNK_SIZE {
        return Err(VaultError::MalformedChunk);
    }
    let expected_blob_len = expected_plaintext_len
        .checked_add(BLOB_OVERHEAD as u64)
        .ok_or(VaultError::MalformedChunk)?;
    let expected_blob_len_usize =
        usize::try_from(expected_blob_len).map_err(|_| VaultError::MalformedChunk)?;
    if blob.len() != expected_blob_len_usize {
        return Err(VaultError::MalformedChunk);
    }
    let actual_sha256 = aead::sha256(blob);
    if !aead::sha256_matches(expected_blob_sha256, &actual_sha256) {
        return Err(VaultError::BlobHashMismatch);
    }

    let (nonce_bytes, ciphertext) = blob
        .split_at_checked(NONCE_BYTES)
        .ok_or(VaultError::MalformedChunk)?;
    let nonce: [u8; 24] = nonce_bytes
        .try_into()
        .map_err(|_| VaultError::MalformedChunk)?;
    let flag = u8::from(final_flag);
    let aad = chunk_aad(vault_id, file_id, chunk_index, flag, expected_plaintext_len)?;
    let plaintext = aead::open(file_key.as_bytes(), &nonce, ciphertext, &aad)
        .map_err(|_| VaultError::ChunkAuthenticationFailed)?;
    if plaintext.len() as u64 != expected_plaintext_len {
        return Err(VaultError::ChunkAuthenticationFailed);
    }
    Ok(plaintext)
}

/// Authenticate a full chunk blob, then return a copy of the requested range.
#[allow(clippy::too_many_arguments)]
pub fn open_chunk_range(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    file_key: &FileKey,
    chunk_index: u64,
    final_flag: bool,
    expected_plaintext_len: u64,
    expected_blob_sha256: &[u8; 32],
    blob: &[u8],
    offset: u64,
    length: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let plaintext = open_chunk(
        vault_id,
        file_id,
        file_key,
        chunk_index,
        final_flag,
        expected_plaintext_len,
        expected_blob_sha256,
        blob,
    )?;
    let end = offset
        .checked_add(length)
        .ok_or(VaultError::MalformedChunk)?;
    if end > expected_plaintext_len {
        return Err(VaultError::MalformedChunk);
    }
    let start_usize = usize::try_from(offset).map_err(|_| VaultError::MalformedChunk)?;
    let end_usize = usize::try_from(end).map_err(|_| VaultError::MalformedChunk)?;
    let slice = plaintext
        .get(start_usize..end_usize)
        .ok_or(VaultError::MalformedChunk)?;
    Ok(Zeroizing::new(slice.to_vec()))
}
