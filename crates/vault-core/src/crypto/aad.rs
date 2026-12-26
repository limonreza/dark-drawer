#![forbid(unsafe_code)]

//! Fixed domain strings and canonical AAD encoding (`FORMAT.md` section 1.4).

use crate::error::{Result, VaultError};

/// HKDF info for the header HMAC key.
pub const DOMAIN_HEADER_MAC_KEY: &str = "drgv1/header-mac-key";
/// HKDF info for the manifest AEAD key.
pub const DOMAIN_MANIFEST_KEY: &str = "drgv1/manifest-key";
/// Manifest AEAD domain.
pub const DOMAIN_MANIFEST_AEAD: &str = "drgv1/manifest-aead";
/// File chunk AEAD domain.
pub const DOMAIN_CHUNK_AEAD: &str = "drgv1/chunk-aead";
/// Thumbnail AEAD domain.
pub const DOMAIN_THUMBNAIL_AEAD: &str = "drgv1/thumbnail-aead";
/// Passphrase slot wrap domain.
pub const DOMAIN_SLOT_PASSPHRASE_AEAD: &str = "drgv1/slot/passphrase-aead";
/// Recovery slot wrap domain.
pub const DOMAIN_SLOT_RECOVERY_AEAD: &str = "drgv1/slot/recovery-aead";
/// HKDF info for the recovery wrapping key.
pub const DOMAIN_SLOT_RECOVERY_KEK: &str = "drgv1/slot/recovery-kek";

/// Encode `u16(domain_len) || domain || (u32(len(field)) || field)*`.
pub fn encode_aad(domain: &str, fields: &[&[u8]]) -> Result<Vec<u8>> {
    let domain_len =
        u16::try_from(domain.len()).map_err(|_| VaultError::MalformedAssociatedData)?;
    let mut total = 2usize
        .checked_add(domain.len())
        .ok_or(VaultError::MalformedAssociatedData)?;
    for field in fields {
        let field_len =
            u32::try_from(field.len()).map_err(|_| VaultError::MalformedAssociatedData)?;
        total = total
            .checked_add(4)
            .and_then(|n| n.checked_add(field_len as usize))
            .ok_or(VaultError::MalformedAssociatedData)?;
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&domain_len.to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    for field in fields {
        let field_len =
            u32::try_from(field.len()).map_err(|_| VaultError::MalformedAssociatedData)?;
        out.extend_from_slice(&field_len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// AAD for a passphrase or recovery slot.
#[allow(clippy::too_many_arguments)]
pub fn slot_aad(
    format_version: u16,
    vault_id: &[u8; 16],
    slot_type: u16,
    slot_id: &[u8; 16],
    kdf_alg: u16,
    aead_alg: u16,
    kdf_params: &[u8],
    salt: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>> {
    let domain = match slot_type {
        0x0001 => DOMAIN_SLOT_PASSPHRASE_AEAD,
        0x0002 => DOMAIN_SLOT_RECOVERY_AEAD,
        _ => return Err(VaultError::MalformedAssociatedData),
    };
    let format_version = format_version.to_be_bytes();
    let slot_type = slot_type.to_be_bytes();
    let kdf_alg = kdf_alg.to_be_bytes();
    let aead_alg = aead_alg.to_be_bytes();
    encode_aad(
        domain,
        &[
            &format_version,
            vault_id,
            &slot_type,
            slot_id,
            &kdf_alg,
            &aead_alg,
            kdf_params,
            salt,
            nonce,
        ],
    )
}

/// AAD for a manifest object.
pub fn manifest_aad(format_version: u16, vault_id: &[u8; 16]) -> Result<Vec<u8>> {
    let format_version = format_version.to_be_bytes();
    encode_aad(DOMAIN_MANIFEST_AEAD, &[&format_version, vault_id])
}

/// AAD for a chunk blob.
pub fn chunk_aad(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    chunk_index: u64,
    final_flag: u8,
    plaintext_len: u64,
) -> Result<Vec<u8>> {
    if final_flag > 1 {
        return Err(VaultError::MalformedChunk);
    }
    let chunk_index = chunk_index.to_be_bytes();
    let final_flag = [final_flag];
    let plaintext_len = plaintext_len.to_be_bytes();
    encode_aad(
        DOMAIN_CHUNK_AEAD,
        &[vault_id, file_id, &chunk_index, &final_flag, &plaintext_len],
    )
}

/// AAD for a thumbnail blob.
pub fn thumbnail_aad(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    plaintext_len: u32,
    format: u8,
) -> Result<Vec<u8>> {
    if !matches!(format, 1..=3)
        || plaintext_len == 0
        || plaintext_len as usize > crate::limits::MAX_THUMBNAIL_PLAINTEXT
    {
        return Err(VaultError::MalformedAssociatedData);
    }
    let plaintext_len = plaintext_len.to_be_bytes();
    let format = [format];
    encode_aad(
        DOMAIN_THUMBNAIL_AEAD,
        &[vault_id, file_id, &plaintext_len, &format],
    )
}
