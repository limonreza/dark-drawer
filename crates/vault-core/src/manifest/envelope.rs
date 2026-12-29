#![forbid(unsafe_code)]

//! Manifest file envelope (`FORMAT.md` section 6.1).
//!
//! File layout:
//!   `DRGV1 || 0x02 || FormatVersion[u16] || Flags[u16] || Nonce[24] || Ciphertext[L+16]`
//! Total = 50 + L bytes, must be <= MAX_MANIFEST_BYTES.
//!
//! Encryption: XChaCha20-Poly1305 with `K_manifest` (HKDF-SHA256 from MasterKey),
//! fresh nonce, AAD = `AAD("drgv1/manifest-aead", [format_version, vault_id])`.

use crate::crypto::aead;
use crate::crypto::kdf::derive_manifest_key;
use crate::error::{Result, VaultError};
use crate::limits::{MAX_MANIFEST_BYTES, NONCE_BYTES};
use zeroize::Zeroizing;

const OBJECT_TYPE_MANIFEST: u8 = 0x02;
const FORMAT_VERSION: u16 = 1;
const FLAGS: u16 = 0x0000;
const HEADER_SIZE: usize = 5 + 1 + 2 + 2 + NONCE_BYTES; // 50

/// Seal manifest CBOR bytes into a manifest file object.
///
/// `cbor_bytes` is consumed and zeroized once the sealed object is built, so
/// the plaintext CBOR and the sealed envelope are never both live after this
/// function returns.
pub fn seal_manifest_file(
    cbor_bytes: Zeroizing<Vec<u8>>,
    vault_id: &[u8; 16],
    master_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let key = derive_manifest_key(master_key, vault_id)?;
    let nonce = crate::crypto::random::random_bytes::<NONCE_BYTES>()?;
    let aad = crate::crypto::aad::manifest_aad(FORMAT_VERSION, vault_id)?;
    let ciphertext = aead::seal(&key, &nonce, &cbor_bytes, &aad)?;
    // `cbor_bytes` is zeroized and dropped here; `sealed` is the only live buffer.
    let total = HEADER_SIZE
        .checked_add(ciphertext.len())
        .ok_or(VaultError::MalformedManifest)?;
    if total > MAX_MANIFEST_BYTES {
        return Err(VaultError::MalformedManifest);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DRGV1");
    out.push(OBJECT_TYPE_MANIFEST);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&FLAGS.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Validate the manifest file's clear framing (no decryption). This is used
/// by quick verification and before credential-based opening.
pub fn validate_manifest_framing(blob: &[u8]) -> Result<()> {
    if blob.len() < HEADER_SIZE + crate::limits::TAG_BYTES || blob.len() > MAX_MANIFEST_BYTES {
        return Err(VaultError::MalformedManifest);
    }
    if &blob[0..5] != b"DRGV1" {
        return Err(VaultError::MalformedManifest);
    }
    if blob[5] != OBJECT_TYPE_MANIFEST {
        return Err(VaultError::MalformedManifest);
    }
    let format_version = u16::from_be_bytes([blob[6], blob[7]]);
    if format_version > FORMAT_VERSION {
        return Err(VaultError::UpdateRequired);
    }
    if format_version != FORMAT_VERSION {
        return Err(VaultError::MalformedManifest);
    }
    let flags = u16::from_be_bytes([blob[8], blob[9]]);
    if flags != FLAGS {
        return Err(VaultError::MalformedManifest);
    }
    Ok(())
}

/// Open and authenticate a manifest file object, returning the plaintext CBOR
/// zeroized on drop.
pub fn open_manifest_file(
    blob: &[u8],
    vault_id: &[u8; 16],
    master_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    validate_manifest_framing(blob)?;
    let format_version = u16::from_be_bytes([blob[6], blob[7]]);
    let nonce: [u8; NONCE_BYTES] = blob[10..10 + NONCE_BYTES]
        .try_into()
        .map_err(|_| VaultError::MalformedManifest)?;
    let ciphertext = &blob[10 + NONCE_BYTES..];

    let key = derive_manifest_key(master_key, vault_id)?;
    let aad = crate::crypto::aad::manifest_aad(format_version, vault_id)?;
    let plaintext =
        aead::open(&key, &nonce, ciphertext, &aad).map_err(|_| VaultError::ManifestIntegrity)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn zero_id() -> [u8; 16] {
        [0u8; 16]
    }

    fn zero_key() -> [u8; 32] {
        [0u8; 32]
    }

    #[test]
    fn seal_and_open_manifest_round_trip() {
        let cbor = Zeroizing::new(b"hello manifest cbor".to_vec());
        let vault_id = zero_id();
        let master_key = zero_key();
        let sealed = seal_manifest_file(cbor, &vault_id, &master_key).unwrap();
        assert!(sealed.len() > HEADER_SIZE);
        let opened = open_manifest_file(&sealed, &vault_id, &master_key).unwrap();
        assert_eq!(opened.as_slice(), b"hello manifest cbor");
    }

    #[test]
    fn wrong_key_rejected() {
        let cbor = Zeroizing::new(b"hello manifest cbor".to_vec());
        let vault_id = zero_id();
        let master_key = zero_key();
        let sealed = seal_manifest_file(cbor, &vault_id, &master_key).unwrap();
        let wrong_key = [42u8; 32];
        assert!(open_manifest_file(&sealed, &vault_id, &wrong_key).is_err());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let cbor = Zeroizing::new(b"hello manifest cbor".to_vec());
        let vault_id = zero_id();
        let master_key = zero_key();
        let mut sealed = seal_manifest_file(cbor, &vault_id, &master_key).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        assert!(open_manifest_file(&sealed, &vault_id, &master_key).is_err());
    }

    #[test]
    fn wrong_magic_rejected() {
        let mut bad = vec![0x00u8; HEADER_SIZE + 16];
        bad[0..5].copy_from_slice(b"XXXXX");
        assert!(open_manifest_file(&bad, &zero_id(), &zero_key()).is_err());
    }

    #[test]
    fn oversize_manifest_rejected() {
        let vault_id = zero_id();
        let master_key = zero_key();
        let cbor = Zeroizing::new(vec![0u8; MAX_MANIFEST_BYTES + 1]);
        assert!(seal_manifest_file(cbor, &vault_id, &master_key).is_err());
    }
}
