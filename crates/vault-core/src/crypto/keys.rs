#![forbid(unsafe_code)]

//! Key wrappers with redacted `Debug` output and drop zeroization.
//!
//! Every key type owns its 32-byte buffer and wipes it on drop. `from_bytes`
//! copies from a caller-supplied reference so the caller retains ownership of
//! the source buffer and can zeroize it separately after the call.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::random::fill_random;
use crate::error::Result;

/// 256-bit vault MasterKey.
///
/// It cannot be cloned, copied, formatted or serialized. Its bytes are wiped
/// when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Generate a fresh MasterKey from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut bytes[..])?;
        Ok(Self(*bytes))
    }

    /// Copy a 32-byte key from `bytes` into a new `MasterKey`. The caller
    /// retains ownership of `bytes` and may zeroize it after this call.
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Per-item 256-bit FileKey.
///
/// It cannot be formatted or serialized and its bytes are wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FileKey([u8; 32]);

impl FileKey {
    /// Generate a fresh FileKey from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut bytes[..])?;
        Ok(Self(*bytes))
    }

    /// Copy a 32-byte key from `bytes` into a new `FileKey`. The caller
    /// retains ownership of `bytes` and may zeroize it after this call.
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FileKey([REDACTED])")
    }
}

/// Per-thumbnail 256-bit ThumbKey.
///
/// It cannot be formatted or serialized and its bytes are wiped on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ThumbKey([u8; 32]);

impl ThumbKey {
    /// Generate a fresh ThumbKey from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut bytes[..])?;
        Ok(Self(*bytes))
    }

    /// Copy a 32-byte key from `bytes` into a new `ThumbKey`. The caller
    /// retains ownership of `bytes` and may zeroize it after this call.
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for ThumbKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ThumbKey([REDACTED])")
    }
}
