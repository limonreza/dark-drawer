#![forbid(unsafe_code)]

//! Passphrase normalization, Argon2id, HKDF, HMAC and recovery KDF calls.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::crypto::aad::{DOMAIN_HEADER_MAC_KEY, DOMAIN_MANIFEST_KEY};
use crate::error::{Result, VaultError};
use crate::limits::{
    DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P, DEFAULT_ARGON2_T, MAX_ARGON2_M_KIB, MAX_ARGON2_P,
    MAX_ARGON2_T, MAX_PASSPHRASE_BYTES, MAX_PASSPHRASE_INPUT_BYTES, MIN_ARGON2_M_KIB, MIN_ARGON2_P,
    MIN_ARGON2_T, MIN_PASSPHRASE_SCALARS,
};

/// Validated Argon2id slot parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Time/iteration cost.
    pub t_cost: u32,
    /// Parallelism cost.
    pub p_cost: u32,
}

impl Argon2Params {
    /// Defaults used for new or changed passphrase slots.
    pub const DEFAULT: Self = Self {
        m_cost: DEFAULT_ARGON2_M_KIB,
        t_cost: DEFAULT_ARGON2_T,
        p_cost: DEFAULT_ARGON2_P,
    };

    /// Validate against the format bounds in `FORMAT.md` section 2.3.
    pub fn new(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&m_cost)
            || !(MIN_ARGON2_T..=MAX_ARGON2_T).contains(&t_cost)
            || !(MIN_ARGON2_P..=MAX_ARGON2_P).contains(&p_cost)
        {
            return Err(VaultError::MalformedHeader);
        }
        Ok(Self {
            m_cost,
            t_cost,
            p_cost,
        })
    }

    /// Encode as the 12-byte slot `kdf_params` field.
    pub fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.m_cost.to_be_bytes());
        out[4..8].copy_from_slice(&self.t_cost.to_be_bytes());
        out[8..12].copy_from_slice(&self.p_cost.to_be_bytes());
        out
    }

    /// Decode and validate the 12-byte slot `kdf_params` field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 12] = bytes.try_into().map_err(|_| VaultError::MalformedHeader)?;
        let m_cost = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let t_cost = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let p_cost = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Self::new(m_cost, t_cost, p_cost)
    }
}

/// Validate and NFC-normalize a passphrase.
///
/// Raw UTF-8 input is bounded before normalization; the normalized byte and
/// scalar limits are applied after one NFC pass. The returned string is
/// zeroized on drop.
pub fn normalize_passphrase(input: &[u8]) -> Result<Zeroizing<String>> {
    if input.len() > MAX_PASSPHRASE_INPUT_BYTES {
        return Err(VaultError::InvalidPassphrase);
    }
    let text = core::str::from_utf8(input).map_err(|_| VaultError::InvalidPassphrase)?;
    let normalized = Zeroizing::new(text.nfc().collect::<String>());
    if normalized.len() > MAX_PASSPHRASE_BYTES {
        return Err(VaultError::InvalidPassphrase);
    }
    let scalars = normalized.chars().count();
    if !(MIN_PASSPHRASE_SCALARS..=MAX_PASSPHRASE_BYTES).contains(&scalars) {
        return Err(VaultError::InvalidPassphrase);
    }
    Ok(normalized)
}

/// Derive a 32-byte passphrase wrapping key with Argon2id v1.3.
pub fn argon2id_derive(
    normalized_passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Argon2Params::new(params.m_cost, params.t_cost, params.p_cost)?;
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| VaultError::KeyDerivation)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normalized_passphrase.as_bytes(), salt, &mut *out)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(out)
}

/// HKDF-SHA256 with explicit salt and info, producing 32 bytes.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, &mut *out)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(out)
}

/// Derive `K_header_mac` from the MasterKey and vault ID.
pub fn derive_header_mac_key(
    master_key: &[u8; 32],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    hkdf_sha256_32(master_key, vault_id, DOMAIN_HEADER_MAC_KEY.as_bytes())
}

/// Compute HMAC-SHA256 over `data`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| VaultError::KeyDerivation)?;
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    Ok(tag.into())
}

/// Verify HMAC-SHA256 in constant time.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], expected: &[u8; 32]) -> Result<bool> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| VaultError::KeyDerivation)?;
    mac.update(data);
    let actual = mac.finalize().into_bytes();
    let actual: [u8; 32] = actual.into();
    Ok(bool::from(actual.ct_eq(expected)))
}

/// Derive the 32-byte wrapping key for a recovery slot from 256-bit entropy.
pub fn recovery_kek(entropy: &[u8; 32], slot_salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    hkdf_sha256_32(
        entropy,
        slot_salt,
        crate::crypto::aad::DOMAIN_SLOT_RECOVERY_KEK.as_bytes(),
    )
}

/// Derive `K_manifest` from the MasterKey and vault ID.
pub fn derive_manifest_key(
    master_key: &[u8; 32],
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    hkdf_sha256_32(
        master_key,
        vault_id,
        DOMAIN_MANIFEST_KEY.as_bytes(),
    )
}
