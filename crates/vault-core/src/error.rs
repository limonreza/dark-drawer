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

    /// A filesystem/storage operation failed. Details are never included
    /// because they may contain user paths or names.
    #[error("a storage operation failed")]
    StorageIo,

    /// Another session or process holds the vault writer lock.
    #[error("this vault is open in another operation")]
    VaultBusy,

    /// A destination path already exists; Durgo never overwrites it.
    #[error("the destination already exists")]
    DestinationExists,

    /// The session is locked.
    #[error("the vault is locked")]
    Locked,

    /// A vault/bundle limit would be exceeded.
    #[error("the requested change would exceed a vault format limit")]
    LimitExceeded,

    /// The bundle framing, blob table or folder layout is malformed.
    #[error("the bundle is malformed")]
    MalformedBundle,

    /// A bundle part failed its header, hash, offset or length checks.
    #[error("a bundle part is damaged")]
    DamagedBundlePart,

    /// The selected split-bundle parts do not form one complete valid set.
    #[error("the selected bundle parts are incomplete or inconsistent")]
    InvalidPartSelection,

    /// A blob referenced by the manifest is missing.
    #[error("a referenced blob is missing")]
    MissingBlob,

    /// A blob referenced by the manifest is present more than once or extra.
    #[error("the bundle contains unexpected blobs")]
    UnexpectedBlob,

    /// A blob ID already exists; blobs are never overwritten.
    #[error("a blob with this ID already exists")]
    DuplicateBlob,

    /// A folder or item name violates the manifest name rules.
    #[error("the name is invalid")]
    InvalidName,

    /// A requested item or folder does not exist in the authenticated manifest.
    #[error("the requested item or folder was not found")]
    NotFound,

    /// The passphrase KDF requires more memory than the caller's budget allows.
    #[error(
        "this vault needs more memory to unlock than the phone budget allows; confirm the retry to continue"
    )]
    KdfMemoryExceeded,
}
