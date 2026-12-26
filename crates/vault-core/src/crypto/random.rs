#![forbid(unsafe_code)]

//! OS CSPRNG helpers.
//!
//! Production randomness comes only from `getrandom`. Fixed test inputs live
//! in test code or golden fixtures, never in these paths.

use crate::error::{Result, VaultError};

/// Fill a mutable buffer directly from the operating system CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| VaultError::RandomnessUnavailable)
}

/// Return `N` fresh random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Return a fresh random 16-byte ID.
pub fn random_id() -> Result<[u8; 16]> {
    random_bytes::<16>()
}
