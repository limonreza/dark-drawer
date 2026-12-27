#![forbid(unsafe_code)]

//! Durgo vault core.
//!
//! Phase 1 provides the reviewed cryptographic primitives, header/slot
//! format handling and chunk-blob primitives from `FORMAT.md`.

pub mod crypto;
pub mod error;
pub mod format;
pub mod limits;
pub mod manifest;

pub use error::{Result, VaultError};

#[cfg(test)]
mod phase1_tests;
