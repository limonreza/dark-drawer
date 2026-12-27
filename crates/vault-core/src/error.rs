#![forbid(unsafe_code)]

//! Redacted error model.
//!
//! Error messages never include passphrases, keys, recovery words, names or
//! paths.

use thiserror::Error;

/// Result alias used by this crate.
pub type Result<T> = core::result::Result<T, VaultError>;

/// Errors returned by the vault core.
///
/// Display strings carry only stable plain-language messages. Sensitive input
/// is never formatted into an error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The object was made by a newer or otherwise unsupported format/algorithm.
    #[error("this vault/bundle was made by a newer version of the app; update the app")]
    UpdateRequired,

    /// The authenticated vault is read-only because unsupported slots exist.
    #[error(
        "this vault is read-only because it uses unsupported key-slot algorithms; update the app"
    )]
    ReadOnly,

    /// The header framing, limits or enabled-slot rules are invalid.
    #[error("the vault header is malformed")]
    MalformedHeader,

    /// Input is not a valid passphrase under the format rules.
    #[error("the passphrase is invalid")]
    InvalidPassphrase,

    /// Input is not a valid v1 recovery key.
    #[error("the recovery key is invalid")]
    InvalidRecoveryPhrase,

    /// Credential verification failed for a bad credential or damaged slot.
    #[error("the credential is wrong or the header is damaged")]
    WrongCredentialOrDamagedHeader,

    /// The header MAC did not verify with the unwrapped key.
    #[error("header integrity check failed")]
    HeaderIntegrity,

    /// The requested slot is disabled by an unsupported algorithm pair.
    #[error("this key slot uses an unsupported method; update the app")]
    UnsupportedSlotMethod,

    /// Key derivation failed (for example, the platform could not allocate).
    #[error("key derivation failed")]
    KeyDerivation,

    /// Authenticated encryption failed to produce output.
    #[error("encryption failed")]
    EncryptionFailed,

    /// The operating system CSPRNG could not supply bytes.
    #[error("secure randomness is unavailable")]
    RandomnessUnavailable,

    /// The requested operation was cancelled before commit.
    #[error("the operation was cancelled")]
    Cancelled,

    /// Chunk layout parameters or a chunk index are invalid.
    #[error("the chunk is invalid")]
    MalformedChunk,

    /// The complete blob SHA-256 does not match the expected value.
    #[error("the blob hash does not match")]
    BlobHashMismatch,

    /// Chunk AEAD authentication failed.
    #[error("chunk authentication failed")]
    ChunkAuthenticationFailed,

    /// The manifest CBOR is malformed or fails schema validation.
    #[error("the manifest is malformed")]
    MalformedManifest,

    /// The manifest AEAD tag did not verify.
    #[error("manifest authentication failed")]
    ManifestIntegrity,

    /// An AAD field or domain length cannot be encoded.
    #[error("associated-data encoding is invalid")]
    MalformedAssociatedData,
}
