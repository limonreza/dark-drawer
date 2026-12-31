#![forbid(unsafe_code)]

//! Vault header (`0x01`) and slot structure (`FORMAT.md` section 4).

use crate::crypto::aad::slot_aad;
use crate::crypto::aead;
use crate::crypto::kdf::{
    Argon2Params, argon2id_derive, derive_header_mac_key, hmac_sha256, hmac_sha256_verify,
    normalize_passphrase, recovery_kek,
};
use crate::crypto::keys::MasterKey;
use crate::crypto::random::{random_bytes, random_id};
use crate::crypto::recovery::{
    entropy_from_recovery_input, generate_recovery_entropy, mnemonic_from_entropy,
};
use crate::error::{Result, VaultError};
use crate::limits::{
    ID_BYTES, MAX_HEADER_BYTES, MAX_SLOT_BYTES, MAX_SLOTS, NONCE_BYTES, SLOT_SALT_BYTES,
    WRAPPED_KEY_BYTES,
};

/// Header magic bytes.
pub const MAGIC: &[u8; 5] = b"DRGV1";
/// Object type for a vault header.
pub const OBJECT_TYPE_HEADER: u8 = 0x01;
/// Supported format version.
pub const FORMAT_VERSION_V1: u16 = 1;
/// XChaCha20-Poly1305 algorithm identifier.
pub const ALG_XCHACHA20_POLY1305: u16 = 0x0001;
/// Argon2id v1.3 algorithm identifier.
pub const ALG_ARGON2ID: u16 = 0x0002;
/// HKDF-SHA256 algorithm identifier.
pub const ALG_HKDF_SHA256: u16 = 0x0003;
/// SHA-256 algorithm identifier.
pub const ALG_SHA256: u16 = 0x0004;
/// HMAC-SHA256 algorithm identifier.
pub const ALG_HMAC_SHA256: u16 = 0x0005;
/// Passphrase slot type.
pub const SLOT_TYPE_PASSPHRASE: u16 = 0x0001;
/// Recovery slot type.
pub const SLOT_TYPE_RECOVERY: u16 = 0x0002;

/// Classification of a parsed slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotClass {
    /// A supported, structurally valid passphrase slot.
    PassphraseEnabled,
    /// A supported, structurally valid recovery slot.
    RecoveryEnabled,
    /// An unknown slot type or a passphrase/recovery slot with an unsupported
    /// algorithm pair. It is preserved byte-for-byte and never used for crypto.
    Disabled,
}

/// A parsed header slot.
#[derive(Clone, PartialEq, Eq)]
pub struct Slot {
    slot_type: u16,
    slot_id: [u8; ID_BYTES],
    kdf_alg: u16,
    aead_alg: u16,
    kdf_params: Vec<u8>,
    salt: Vec<u8>,
    nonce: Vec<u8>,
    wrapped_key: Vec<u8>,
    class: SlotClass,
}

impl core::fmt::Debug for Slot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Slot")
            .field("slot_type", &self.slot_type)
            .field("slot_id", &self.slot_id)
            .field("kdf_alg", &self.kdf_alg)
            .field("aead_alg", &self.aead_alg)
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

impl Slot {
    /// The slot type field.
    pub fn slot_type(&self) -> u16 {
        self.slot_type
    }

    /// The unique slot ID.
    pub fn slot_id(&self) -> &[u8; ID_BYTES] {
        &self.slot_id
    }

    /// Whether this slot is enabled or disabled.
    pub fn class(&self) -> SlotClass {
        self.class
    }

    /// The KDF algorithm identifier.
    pub fn kdf_alg(&self) -> u16 {
        self.kdf_alg
    }

    /// The AEAD algorithm identifier.
    pub fn aead_alg(&self) -> u16 {
        self.aead_alg
    }

    /// Argon2 memory cost in KiB for an enabled passphrase slot.
    pub fn kdf_memory_kib(&self) -> Result<u32> {
        Ok(Argon2Params::from_bytes(&self.kdf_params)?.m_cost)
    }

    /// Encode this slot (without its outer `u32` length prefix).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let kdf_params_len =
            u16::try_from(self.kdf_params.len()).map_err(|_| VaultError::MalformedHeader)?;
        let salt_len = u16::try_from(self.salt.len()).map_err(|_| VaultError::MalformedHeader)?;
        let nonce_len = u16::try_from(self.nonce.len()).map_err(|_| VaultError::MalformedHeader)?;
        let wrapped_len =
            u16::try_from(self.wrapped_key.len()).map_err(|_| VaultError::MalformedHeader)?;
        let total = 2usize
            .checked_add(ID_BYTES)
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(self.kdf_params.len()))
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(self.salt.len()))
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(self.nonce.len()))
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(self.wrapped_key.len()))
            .ok_or(VaultError::MalformedHeader)?;
        if total > MAX_SLOT_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.slot_type.to_be_bytes());
        out.extend_from_slice(&self.slot_id);
        out.extend_from_slice(&self.kdf_alg.to_be_bytes());
        out.extend_from_slice(&self.aead_alg.to_be_bytes());
        out.extend_from_slice(&kdf_params_len.to_be_bytes());
        out.extend_from_slice(&self.kdf_params);
        out.extend_from_slice(&salt_len.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&nonce_len.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&wrapped_len.to_be_bytes());
        out.extend_from_slice(&self.wrapped_key);
        Ok(out)
    }

    /// Parse one encoded slot without its `u32` outer length prefix.
    /// Hostile-input validation entry point used by tests and fuzzing.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SLOT_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let mut reader = Reader::new(bytes);
        let slot_type = reader.u16()?;
        let slot_id = array16(reader.take(ID_BYTES)?)?;
        let kdf_alg = reader.u16()?;
        let aead_alg = reader.u16()?;
        let kdf_params = reader.length_prefixed_u16()?;
        let salt = reader.length_prefixed_u16()?;
        let nonce = reader.length_prefixed_u16()?;
        let wrapped_key = reader.length_prefixed_u16()?;
        if reader.remaining() != 0 {
            return Err(VaultError::MalformedHeader);
        }

        let class = match (slot_type, kdf_alg, aead_alg) {
            (SLOT_TYPE_PASSPHRASE, ALG_ARGON2ID, ALG_XCHACHA20_POLY1305) => {
                if kdf_params.len() != 12
                    || salt.len() != SLOT_SALT_BYTES
                    || nonce.len() != NONCE_BYTES
                    || wrapped_key.len() != WRAPPED_KEY_BYTES
                {
                    return Err(VaultError::MalformedHeader);
                }
                Argon2Params::from_bytes(&kdf_params)?;
                SlotClass::PassphraseEnabled
            }
            (SLOT_TYPE_RECOVERY, ALG_HKDF_SHA256, ALG_XCHACHA20_POLY1305) => {
                if !kdf_params.is_empty()
                    || salt.len() != SLOT_SALT_BYTES
                    || nonce.len() != NONCE_BYTES
                    || wrapped_key.len() != WRAPPED_KEY_BYTES
                {
                    return Err(VaultError::MalformedHeader);
                }
                SlotClass::RecoveryEnabled
            }
            _ => SlotClass::Disabled,
        };

        Ok(Self {
            slot_type,
            slot_id,
            kdf_alg,
            aead_alg,
            kdf_params,
            salt,
            nonce,
            wrapped_key,
            class,
        })
    }

    fn aad(&self, format_version: u16, vault_id: &[u8; 16]) -> Result<Vec<u8>> {
        slot_aad(
            format_version,
            vault_id,
            self.slot_type,
            &self.slot_id,
            self.kdf_alg,
            self.aead_alg,
            &self.kdf_params,
            &self.salt,
            &self.nonce,
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PassphraseSlotMaterial {
    slot_id: [u8; 16],
    salt: [u8; 16],
    nonce: [u8; 24],
}

struct RecoverySlotMaterial {
    slot_id: [u8; 16],
    salt: [u8; 16],
    nonce: [u8; 24],
    entropy: zeroize::Zeroizing<[u8; 32]>,
}

/// A parsed v1 vault header.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    format_version: u16,
    vault_id: [u8; 16],
    manifest_alg: u16,
    chunk_alg: u16,
    thumbnail_alg: u16,
    header_mac_alg: u16,
    slots: Vec<Slot>,
    header_mac: [u8; 32],
}

impl core::fmt::Debug for Header {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Header")
            .field("format_version", &self.format_version)
            .field("vault_id", &self.vault_id)
            .field("slot_count", &self.slots.len())
            .finish_non_exhaustive()
    }
}

/// A successfully unlocked header with its MasterKey.
pub struct UnlockedHeader {
    header: Header,
    master_key: MasterKey,
    read_only: bool,
}

impl core::fmt::Debug for UnlockedHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedHeader")
            .field("header", &self.header)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl UnlockedHeader {
    /// The authenticated header object.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// True when any disabled/unknown slot is present. Every mutation must be
    /// refused while this is true.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Encode the header including its HeaderMAC.
    pub fn header_bytes(&self) -> Result<Vec<u8>> {
        self.header.to_bytes()
    }

    pub(crate) fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    /// Replace the authenticated header after a header-only rewrite, verifying
    /// its MAC with the existing MasterKey.
    pub(crate) fn replace_header(&mut self, header: Header) -> Result<()> {
        header.verify_mac(&self.master_key)?;
        self.read_only = header.has_disabled_slots();
        self.header = header;
        Ok(())
    }
}

/// Credential supplied to recovery rotation.
pub enum HeaderCredential<'a> {
    /// Current passphrase bytes.
    Passphrase(&'a [u8]),
    /// Current 24-word recovery phrase bytes.
    Recovery(&'a [u8]),
}

impl core::fmt::Debug for HeaderCredential<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("HeaderCredential::Passphrase([REDACTED])"),
            Self::Recovery(_) => f.write_str("HeaderCredential::Recovery([REDACTED])"),
        }
    }
}

impl Header {
    /// Parse and structurally validate a v1 header without running a KDF or
    /// verifying the HeaderMAC.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 + 1 + 2 + 4 + 32 || bytes.len() > MAX_HEADER_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(5)? != MAGIC {
            return Err(VaultError::MalformedHeader);
        }
        let object_type = reader.u8()?;
        if object_type != OBJECT_TYPE_HEADER {
            return Err(VaultError::MalformedHeader);
        }
        let format_version = reader.u16()?;
        if format_version > FORMAT_VERSION_V1 {
            return Err(VaultError::UpdateRequired);
        }
        if format_version != FORMAT_VERSION_V1 {
            return Err(VaultError::MalformedHeader);
        }
        let body_len_u32 = reader.u32()?;
        let body_len = usize::try_from(body_len_u32).map_err(|_| VaultError::MalformedHeader)?;
        let total = 12usize
            .checked_add(body_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(VaultError::MalformedHeader)?;
        if total != bytes.len() || total > MAX_HEADER_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let body = reader.take(body_len)?;
        let header_mac = array32(reader.take(32)?)?;
        if reader.remaining() != 0 {
            return Err(VaultError::MalformedHeader);
        }

        let mut body_reader = Reader::new(body);
        let vault_id = array16(body_reader.take(16)?)?;
        let manifest_alg = body_reader.u16()?;
        let chunk_alg = body_reader.u16()?;
        let thumbnail_alg = body_reader.u16()?;
        let header_mac_alg = body_reader.u16()?;
        let slot_count = usize::from(body_reader.u16()?);
        if !(1..=MAX_SLOTS).contains(&slot_count) {
            return Err(VaultError::MalformedHeader);
        }

        let mut slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let slot_len_u32 = body_reader.u32()?;
            let slot_len =
                usize::try_from(slot_len_u32).map_err(|_| VaultError::MalformedHeader)?;
            if slot_len == 0 || slot_len > MAX_SLOT_BYTES {
                return Err(VaultError::MalformedHeader);
            }
            let slot_bytes = body_reader.take(slot_len)?;
            slots.push(Slot::parse(slot_bytes)?);
        }
        if body_reader.remaining() != 0 {
            return Err(VaultError::MalformedHeader);
        }

        for (index, slot) in slots.iter().enumerate() {
            for earlier in &slots[..index] {
                if earlier.slot_id == slot.slot_id {
                    return Err(VaultError::MalformedHeader);
                }
            }
        }

        let mut passphrase_slots = 0usize;
        let mut recovery_slots = 0usize;
        for slot in &slots {
            match slot.slot_type {
                SLOT_TYPE_PASSPHRASE => passphrase_slots += 1,
                SLOT_TYPE_RECOVERY => recovery_slots += 1,
                _ => {}
            }
        }
        if passphrase_slots != 1 || recovery_slots != 1 {
            return Err(VaultError::MalformedHeader);
        }

        if manifest_alg != ALG_XCHACHA20_POLY1305
            || chunk_alg != ALG_XCHACHA20_POLY1305
            || thumbnail_alg != ALG_XCHACHA20_POLY1305
            || header_mac_alg != ALG_HMAC_SHA256
        {
            return Err(VaultError::UpdateRequired);
        }

        Ok(Self {
            format_version,
            vault_id,
            manifest_alg,
            chunk_alg,
            thumbnail_alg,
            header_mac_alg,
            slots,
            header_mac,
        })
    }

    /// The format version (always 1 for supported headers).
    pub fn format_version(&self) -> u16 {
        self.format_version
    }

    /// The vault ID.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The header slots in wire order.
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// The stored HeaderMAC.
    pub fn header_mac(&self) -> &[u8; 32] {
        &self.header_mac
    }

    /// Encode the header including its stored HeaderMAC.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let prefix = self.serialize_prefix()?;
        let total = prefix
            .len()
            .checked_add(32)
            .ok_or(VaultError::MalformedHeader)?;
        if total > MAX_HEADER_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&self.header_mac);
        Ok(out)
    }

    fn serialize_prefix(&self) -> Result<Vec<u8>> {
        if self.format_version != FORMAT_VERSION_V1 {
            return Err(VaultError::MalformedHeader);
        }
        if self.slots.is_empty() || self.slots.len() > MAX_SLOTS {
            return Err(VaultError::MalformedHeader);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&self.vault_id);
        body.extend_from_slice(&self.manifest_alg.to_be_bytes());
        body.extend_from_slice(&self.chunk_alg.to_be_bytes());
        body.extend_from_slice(&self.thumbnail_alg.to_be_bytes());
        body.extend_from_slice(&self.header_mac_alg.to_be_bytes());
        let slot_count =
            u16::try_from(self.slots.len()).map_err(|_| VaultError::MalformedHeader)?;
        body.extend_from_slice(&slot_count.to_be_bytes());
        for slot in &self.slots {
            let slot_bytes = slot.to_bytes()?;
            let slot_len =
                u32::try_from(slot_bytes.len()).map_err(|_| VaultError::MalformedHeader)?;
            body.extend_from_slice(&slot_len.to_be_bytes());
            body.extend_from_slice(&slot_bytes);
        }
        let body_len = u32::try_from(body.len()).map_err(|_| VaultError::MalformedHeader)?;
        let total = 12usize
            .checked_add(body.len())
            .and_then(|n| n.checked_add(32))
            .ok_or(VaultError::MalformedHeader)?;
        if total > MAX_HEADER_BYTES {
            return Err(VaultError::MalformedHeader);
        }
        let mut prefix = Vec::with_capacity(12 + body.len());
        prefix.extend_from_slice(MAGIC);
        prefix.push(OBJECT_TYPE_HEADER);
        prefix.extend_from_slice(&self.format_version.to_be_bytes());
        prefix.extend_from_slice(&body_len.to_be_bytes());
        prefix.extend_from_slice(&body);
        Ok(prefix)
    }

    fn recompute_mac(&mut self, master_key: &MasterKey) -> Result<()> {
        let prefix = self.serialize_prefix()?;
        let key = derive_header_mac_key(master_key.as_bytes(), &self.vault_id)?;
        self.header_mac = hmac_sha256(&*key, &prefix)?;
        Ok(())
    }

    pub(crate) fn verify_mac(&self, master_key: &MasterKey) -> Result<()> {
        let prefix = self.serialize_prefix()?;
        let key = derive_header_mac_key(master_key.as_bytes(), &self.vault_id)?;
        if hmac_sha256_verify(&*key, &prefix, &self.header_mac)? {
            Ok(())
        } else {
            Err(VaultError::HeaderIntegrity)
        }
    }

    fn has_disabled_slots(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.class == SlotClass::Disabled)
    }

    fn unique_slot_of_type(&self, slot_type: u16) -> Result<&Slot> {
        let mut found = None;
        for slot in &self.slots {
            if slot.slot_type == slot_type {
                if found.is_some() {
                    return Err(VaultError::MalformedHeader);
                }
                found = Some(slot);
            }
        }
        found.ok_or(VaultError::MalformedHeader)
    }

    /// The Argon2 memory requirement in KiB of the enabled passphrase slot.
    /// Returns `None` when the slot is disabled or structurally unsupported;
    /// unlocking will return the relevant error instead.
    pub fn passphrase_kdf_memory_kib(&self) -> Option<u32> {
        let slot = self.unique_slot_of_type(SLOT_TYPE_PASSPHRASE).ok()?;
        if slot.class != SlotClass::PassphraseEnabled {
            return None;
        }
        slot.kdf_memory_kib().ok()
    }

    /// Unlock with a passphrase. No manifest is read in Phase 1.
    pub fn unlock_with_passphrase(&self, passphrase: &[u8]) -> Result<UnlockedHeader> {
        let slot = self.unique_slot_of_type(SLOT_TYPE_PASSPHRASE)?;
        if slot.class != SlotClass::PassphraseEnabled {
            return Err(VaultError::UnsupportedSlotMethod);
        }
        let normalized = normalize_passphrase(passphrase)?;
        let params = Argon2Params::from_bytes(&slot.kdf_params)?;
        let salt: [u8; 16] = slot
            .salt
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::MalformedHeader)?;
        let wrapping_key = argon2id_derive(normalized.as_str(), &salt, params)?;
        self.finish_unlock(slot, &wrapping_key)
    }

    /// Unlock with the recovery phrase. No manifest is read in Phase 1.
    pub fn unlock_with_recovery(&self, recovery: &[u8]) -> Result<UnlockedHeader> {
        let slot = self.unique_slot_of_type(SLOT_TYPE_RECOVERY)?;
        if slot.class != SlotClass::RecoveryEnabled {
            return Err(VaultError::UnsupportedSlotMethod);
        }
        let entropy = entropy_from_recovery_input(recovery)?;
        let salt: [u8; 16] = slot
            .salt
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::MalformedHeader)?;
        let wrapping_key = recovery_kek(&entropy, &salt)?;
        self.finish_unlock(slot, &wrapping_key)
    }

    fn finish_unlock(&self, slot: &Slot, wrapping_key: &[u8; 32]) -> Result<UnlockedHeader> {
        let aad = slot.aad(self.format_version, &self.vault_id)?;
        let nonce: [u8; 24] = slot
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::MalformedHeader)?;
        let plaintext = aead::open(wrapping_key, &nonce, &slot.wrapped_key, &aad)
            .map_err(|_| VaultError::WrongCredentialOrDamagedHeader)?;
        let key_bytes: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::WrongCredentialOrDamagedHeader)?,
        );
        let master_key = MasterKey::from_bytes(&key_bytes);
        self.verify_mac(&master_key)?;
        let read_only = self.has_disabled_slots();
        Ok(UnlockedHeader {
            header: self.clone(),
            master_key,
            read_only,
        })
    }

    /// Change the passphrase using the current passphrase.
    ///
    /// The recovery slot is preserved byte-for-byte. Refused on read-only
    /// headers.
    pub fn change_passphrase(
        &self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
    ) -> Result<Header> {
        let material = self.fresh_passphrase_material()?;
        self.change_passphrase_with_material(
            current_passphrase,
            new_passphrase,
            material,
            Argon2Params::DEFAULT,
        )
    }

    /// Set a new passphrase using only the recovery key.
    ///
    /// The old passphrase slot is removed; the recovery slot is preserved
    /// byte-for-byte. Refused on read-only headers.
    pub fn reset_passphrase_with_recovery(
        &self,
        recovery: &[u8],
        new_passphrase: &[u8],
    ) -> Result<Header> {
        let material = self.fresh_passphrase_material()?;
        self.reset_passphrase_with_recovery_material(
            recovery,
            new_passphrase,
            material,
            Argon2Params::DEFAULT,
        )
    }

    /// Rotate the recovery key authorized by either current credential.
    ///
    /// The new mnemonic is passed to `confirm` once. Returning `false` cancels
    /// before any new header bytes are produced.
    pub fn rotate_recovery(
        &self,
        credential: HeaderCredential<'_>,
        confirm: impl FnOnce(&str) -> bool,
    ) -> Result<Header> {
        let entropy = generate_recovery_entropy()?;
        let material = RecoverySlotMaterial {
            slot_id: self.fresh_slot_id()?,
            salt: random_bytes::<16>()?,
            nonce: random_bytes::<24>()?,
            entropy,
        };
        self.rotate_recovery_with_material(credential, material, confirm)
    }

    fn fresh_passphrase_material(&self) -> Result<PassphraseSlotMaterial> {
        Ok(PassphraseSlotMaterial {
            slot_id: self.fresh_slot_id()?,
            salt: random_bytes::<16>()?,
            nonce: random_bytes::<24>()?,
        })
    }

    fn fresh_slot_id(&self) -> Result<[u8; 16]> {
        for _ in 0..16 {
            let candidate = random_id()?;
            if !self.slots.iter().any(|slot| slot.slot_id == candidate) {
                return Ok(candidate);
            }
        }
        Err(VaultError::RandomnessUnavailable)
    }

    fn replace_slot(
        &self,
        master_key: &MasterKey,
        new_slot: Slot,
        slot_type: u16,
    ) -> Result<Header> {
        if self.has_disabled_slots() {
            return Err(VaultError::ReadOnly);
        }
        if self
            .slots
            .iter()
            .any(|slot| slot.slot_id == new_slot.slot_id)
        {
            return Err(VaultError::MalformedHeader);
        }
        let mut slots = Vec::with_capacity(self.slots.len());
        let mut replaced = false;
        for slot in &self.slots {
            if slot.slot_type == slot_type {
                if replaced {
                    return Err(VaultError::MalformedHeader);
                }
                slots.push(new_slot.clone());
                replaced = true;
            } else {
                slots.push(slot.clone());
            }
        }
        if !replaced {
            return Err(VaultError::MalformedHeader);
        }
        let expected_class = if slot_type == SLOT_TYPE_PASSPHRASE {
            SlotClass::PassphraseEnabled
        } else {
            SlotClass::RecoveryEnabled
        };
        if new_slot.class != expected_class {
            return Err(VaultError::MalformedHeader);
        }
        let mut new_header = Self {
            format_version: self.format_version,
            vault_id: self.vault_id,
            manifest_alg: self.manifest_alg,
            chunk_alg: self.chunk_alg,
            thumbnail_alg: self.thumbnail_alg,
            header_mac_alg: self.header_mac_alg,
            slots,
            header_mac: [0u8; 32],
        };
        new_header.recompute_mac(master_key)?;
        Ok(new_header)
    }

    fn change_passphrase_with_material(
        &self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        material: PassphraseSlotMaterial,
        params: Argon2Params,
    ) -> Result<Header> {
        let unlocked = self.unlock_with_passphrase(current_passphrase)?;
        if unlocked.read_only {
            return Err(VaultError::ReadOnly);
        }
        let normalized = normalize_passphrase(new_passphrase)?;
        let new_slot = build_passphrase_slot(
            &self.vault_id,
            self.format_version,
            material,
            params,
            normalized.as_str(),
            unlocked.master_key(),
        )?;
        self.replace_slot(unlocked.master_key(), new_slot, SLOT_TYPE_PASSPHRASE)
    }

    fn reset_passphrase_with_recovery_material(
        &self,
        recovery: &[u8],
        new_passphrase: &[u8],
        material: PassphraseSlotMaterial,
        params: Argon2Params,
    ) -> Result<Header> {
        let unlocked = self.unlock_with_recovery(recovery)?;
        if unlocked.read_only {
            return Err(VaultError::ReadOnly);
        }
        let normalized = normalize_passphrase(new_passphrase)?;
        let new_slot = build_passphrase_slot(
            &self.vault_id,
            self.format_version,
            material,
            params,
            normalized.as_str(),
            unlocked.master_key(),
        )?;
        self.replace_slot(unlocked.master_key(), new_slot, SLOT_TYPE_PASSPHRASE)
    }

    fn rotate_recovery_with_material(
        &self,
        credential: HeaderCredential<'_>,
        material: RecoverySlotMaterial,
        confirm: impl FnOnce(&str) -> bool,
    ) -> Result<Header> {
        let unlocked = match credential {
            HeaderCredential::Passphrase(passphrase) => self.unlock_with_passphrase(passphrase)?,
            HeaderCredential::Recovery(recovery) => self.unlock_with_recovery(recovery)?,
        };
        if unlocked.read_only {
            return Err(VaultError::ReadOnly);
        }
        let mnemonic = mnemonic_from_entropy(&material.entropy)?;
        if !confirm(mnemonic.as_str()) {
            return Err(VaultError::Cancelled);
        }
        let new_slot = build_recovery_slot(
            &self.vault_id,
            self.format_version,
            material,
            unlocked.master_key(),
        )?;
        self.replace_slot(unlocked.master_key(), new_slot, SLOT_TYPE_RECOVERY)
    }

    #[cfg(test)]
    pub(crate) fn change_passphrase_deterministic(
        &self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        material: ([u8; 16], [u8; 16], [u8; 24]),
        params: Argon2Params,
    ) -> Result<Header> {
        self.change_passphrase_with_material(
            current_passphrase,
            new_passphrase,
            PassphraseSlotMaterial {
                slot_id: material.0,
                salt: material.1,
                nonce: material.2,
            },
            params,
        )
    }

    #[cfg(test)]
    pub(crate) fn reset_passphrase_with_recovery_deterministic(
        &self,
        recovery: &[u8],
        new_passphrase: &[u8],
        material: ([u8; 16], [u8; 16], [u8; 24]),
        params: Argon2Params,
    ) -> Result<Header> {
        self.reset_passphrase_with_recovery_material(
            recovery,
            new_passphrase,
            PassphraseSlotMaterial {
                slot_id: material.0,
                salt: material.1,
                nonce: material.2,
            },
            params,
        )
    }

    #[cfg(test)]
    pub(crate) fn rotate_recovery_deterministic(
        &self,
        credential: HeaderCredential<'_>,
        material: ([u8; 16], [u8; 16], [u8; 24], [u8; 32]),
        confirm: impl FnOnce(&str) -> bool,
    ) -> Result<Header> {
        self.rotate_recovery_with_material(
            credential,
            RecoverySlotMaterial {
                slot_id: material.0,
                salt: material.1,
                nonce: material.2,
                entropy: zeroize::Zeroizing::new(material.3),
            },
            confirm,
        )
    }
}

fn build_passphrase_slot(
    vault_id: &[u8; 16],
    format_version: u16,
    material: PassphraseSlotMaterial,
    params: Argon2Params,
    normalized_passphrase: &str,
    master_key: &MasterKey,
) -> Result<Slot> {
    let params = Argon2Params::new(params.m_cost, params.t_cost, params.p_cost)?;
    let kdf_params = params.to_bytes();
    let wrapping_key = argon2id_derive(normalized_passphrase, &material.salt, params)?;
    let aad = slot_aad(
        format_version,
        vault_id,
        SLOT_TYPE_PASSPHRASE,
        &material.slot_id,
        ALG_ARGON2ID,
        ALG_XCHACHA20_POLY1305,
        &kdf_params,
        &material.salt,
        &material.nonce,
    )?;
    let wrapped_key = aead::seal(&wrapping_key, &material.nonce, master_key.as_bytes(), &aad)?;
    if wrapped_key.len() != WRAPPED_KEY_BYTES {
        return Err(VaultError::EncryptionFailed);
    }
    Ok(Slot {
        slot_type: SLOT_TYPE_PASSPHRASE,
        slot_id: material.slot_id,
        kdf_alg: ALG_ARGON2ID,
        aead_alg: ALG_XCHACHA20_POLY1305,
        kdf_params: kdf_params.to_vec(),
        salt: material.salt.to_vec(),
        nonce: material.nonce.to_vec(),
        wrapped_key,
        class: SlotClass::PassphraseEnabled,
    })
}

fn build_recovery_slot(
    vault_id: &[u8; 16],
    format_version: u16,
    material: RecoverySlotMaterial,
    master_key: &MasterKey,
) -> Result<Slot> {
    let wrapping_key = recovery_kek(&material.entropy, &material.salt)?;
    let aad = slot_aad(
        format_version,
        vault_id,
        SLOT_TYPE_RECOVERY,
        &material.slot_id,
        ALG_HKDF_SHA256,
        ALG_XCHACHA20_POLY1305,
        &[],
        &material.salt,
        &material.nonce,
    )?;
    let wrapped_key = aead::seal(&wrapping_key, &material.nonce, master_key.as_bytes(), &aad)?;
    if wrapped_key.len() != WRAPPED_KEY_BYTES {
        return Err(VaultError::EncryptionFailed);
    }
    Ok(Slot {
        slot_type: SLOT_TYPE_RECOVERY,
        slot_id: material.slot_id,
        kdf_alg: ALG_HKDF_SHA256,
        aead_alg: ALG_XCHACHA20_POLY1305,
        kdf_params: Vec::new(),
        salt: material.salt.to_vec(),
        nonce: material.nonce.to_vec(),
        wrapped_key,
        class: SlotClass::RecoveryEnabled,
    })
}

/// Generate a fresh vault header with a passphrase slot and a recovery slot.
///
/// The new mnemonic is displayed to the caller's confirmation callback once
/// before the header is returned. Returning `false` cancels creation and
/// zeroizes all generated secrets.
pub fn create_vault_header(
    passphrase: &[u8],
    confirm: impl FnOnce(&str) -> bool,
) -> Result<UnlockedHeader> {
    let vault_id = random_id()?;
    let master_key = MasterKey::generate()?;
    let pass_slot_id = random_id()?;
    let mut recovery_slot_id = random_id()?;
    for _ in 0..16 {
        if pass_slot_id != recovery_slot_id {
            break;
        }
        recovery_slot_id = random_id()?;
    }
    if pass_slot_id == recovery_slot_id {
        return Err(VaultError::RandomnessUnavailable);
    }
    let pass_material = PassphraseSlotMaterial {
        slot_id: pass_slot_id,
        salt: random_bytes::<16>()?,
        nonce: random_bytes::<24>()?,
    };
    let recovery_material = RecoverySlotMaterial {
        slot_id: recovery_slot_id,
        salt: random_bytes::<16>()?,
        nonce: random_bytes::<24>()?,
        entropy: generate_recovery_entropy()?,
    };
    create_vault_header_with_material(
        vault_id,
        master_key,
        passphrase,
        Argon2Params::DEFAULT,
        pass_material,
        recovery_material,
        confirm,
    )
}

#[allow(clippy::too_many_arguments)]
fn create_vault_header_with_material(
    vault_id: [u8; 16],
    master_key: MasterKey,
    passphrase: &[u8],
    params: Argon2Params,
    pass_material: PassphraseSlotMaterial,
    recovery_material: RecoverySlotMaterial,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<UnlockedHeader> {
    if pass_material.slot_id == recovery_material.slot_id {
        return Err(VaultError::MalformedHeader);
    }
    let normalized = normalize_passphrase(passphrase)?;
    let pass_slot = build_passphrase_slot(
        &vault_id,
        FORMAT_VERSION_V1,
        pass_material,
        params,
        normalized.as_str(),
        &master_key,
    )?;
    let mnemonic = mnemonic_from_entropy(&recovery_material.entropy)?;
    if !confirm(mnemonic.as_str()) {
        return Err(VaultError::Cancelled);
    }
    let recovery_slot =
        build_recovery_slot(&vault_id, FORMAT_VERSION_V1, recovery_material, &master_key)?;
    let mut header = Header {
        format_version: FORMAT_VERSION_V1,
        vault_id,
        manifest_alg: ALG_XCHACHA20_POLY1305,
        chunk_alg: ALG_XCHACHA20_POLY1305,
        thumbnail_alg: ALG_XCHACHA20_POLY1305,
        header_mac_alg: ALG_HMAC_SHA256,
        slots: vec![pass_slot, recovery_slot],
        header_mac: [0u8; 32],
    };
    header.recompute_mac(&master_key)?;
    Ok(UnlockedHeader {
        header,
        master_key,
        read_only: false,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_vault_header_deterministic(
    vault_id: [u8; 16],
    master_key: [u8; 32],
    passphrase: &[u8],
    params: Argon2Params,
    pass_material: ([u8; 16], [u8; 16], [u8; 24]),
    recovery_material: ([u8; 16], [u8; 16], [u8; 24], [u8; 32]),
    confirm: impl FnOnce(&str) -> bool,
) -> Result<UnlockedHeader> {
    let master_key = MasterKey::from_bytes(&master_key);
    create_vault_header_with_material(
        vault_id,
        master_key,
        passphrase,
        params,
        PassphraseSlotMaterial {
            slot_id: pass_material.0,
            salt: pass_material.1,
            nonce: pass_material.2,
        },
        RecoverySlotMaterial {
            slot_id: recovery_material.0,
            salt: recovery_material.1,
            nonce: recovery_material.2,
            entropy: zeroize::Zeroizing::new(recovery_material.3),
        },
        confirm,
    )
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(VaultError::MalformedHeader)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(VaultError::MalformedHeader)?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        let bytes = self.take(1)?;
        bytes.first().copied().ok_or(VaultError::MalformedHeader)
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| VaultError::MalformedHeader)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| VaultError::MalformedHeader)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn length_prefixed_u16(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u16()?);
        Ok(self.take(len)?.to_vec())
    }
}

fn array16(bytes: &[u8]) -> Result<[u8; 16]> {
    bytes.try_into().map_err(|_| VaultError::MalformedHeader)
}

fn array32(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| VaultError::MalformedHeader)
}

#[cfg(test)]
pub(crate) fn parse_slot_for_test(bytes: &[u8]) -> Result<Slot> {
    Slot::parse(bytes)
}

#[cfg(test)]
pub(crate) fn verify_header_mac_with_key(header: &Header, master_key: [u8; 32]) -> Result<()> {
    header.verify_mac(&MasterKey::from_bytes(&master_key))
}

#[cfg(test)]
pub(crate) fn header_from_slots_for_test(
    vault_id: [u8; 16],
    master_key: &MasterKey,
    slots: Vec<Slot>,
) -> Result<Header> {
    if slots.is_empty() || slots.len() > MAX_SLOTS {
        return Err(VaultError::MalformedHeader);
    }
    for (index, slot) in slots.iter().enumerate() {
        if slots[..index]
            .iter()
            .any(|earlier| earlier.slot_id == slot.slot_id)
        {
            return Err(VaultError::MalformedHeader);
        }
    }
    let mut header = Header {
        format_version: FORMAT_VERSION_V1,
        vault_id,
        manifest_alg: ALG_XCHACHA20_POLY1305,
        chunk_alg: ALG_XCHACHA20_POLY1305,
        thumbnail_alg: ALG_XCHACHA20_POLY1305,
        header_mac_alg: ALG_HMAC_SHA256,
        slots,
        header_mac: [0u8; 32],
    };
    header.recompute_mac(master_key)?;
    Ok(header)
}
