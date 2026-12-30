#![forbid(unsafe_code)]

//! Phase 1 cryptography: key wrappers, KDFs, recovery keys, AEAD and AAD.

pub mod aad;
pub mod aead;
pub mod kdf;
pub mod keys;
pub mod random;
pub mod recovery;

pub use keys::{FileKey, MasterKey, ThumbKey};
