#![forbid(unsafe_code)]

//! Durgo vault core.
//!
//! Provides the reviewed cryptographic primitives, header/slot format handling,
//! chunk/manifest/bundle format layers, local storage adapters and unlocked
//! session operations from `FORMAT.md`.

mod bundle_ops;
pub mod cancel;
pub mod crypto;
pub mod error;
pub mod format;
pub mod limits;
pub mod manifest;
pub mod session;
pub mod storage;

pub use error::{Result, VaultError};

#[cfg(test)]
mod phase1_tests;
#[cfg(test)]
mod phase2_tests;
