//! UniFFI boundary for Durgo.
//!
//! This crate owns only the FFI surface: argument conversion, cancellation
//! handles, progress callbacks, panic containment and redacted errors. All
//! format, crypto, storage and media work stays in `vault-core` and
//! `vault-media`. Passphrases, recovery keys, item names and decrypted bytes
//! cross the boundary as byte arrays; nothing is logged and no error message
//! includes a path, name, credential or key.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use uniffi::UnexpectedUniFFICallbackError;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::format::header::HeaderCredential;
use vault_core::limits::{MAX_PART_SIZE, MIN_PART_SIZE};
use vault_core::manifest::schema::{
    ItemKind as CoreItemKind, ScrubMode as CoreScrubMode, ThumbnailFormat as CoreThumbnailFormat,
};
use vault_core::session::{
    BundleExportMode, BundleKind, BundleSource, Credential, ImportedItem as CoreImportedItem,
    ItemInput, ItemMetadata, MOBILE_KDF_MEMORY_BUDGET_KIB, ThumbnailInput, UnlockedVault,
};
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

/// Stable FFI error codes with plain-language messages. No variant carries a
/// path, item name, credential, key or other sensitive detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    /// The vault or bundle needs a newer app version.
    #[error("this vault/bundle was made by a newer version of the app; update the app")]
    UpdateRequired,
    /// The vault is read-only because of unsupported slots.
    #[error(
        "this vault is read-only because it uses unsupported key-slot algorithms; update the app"
    )]
    ReadOnly,
    /// Invalid header framing.
    #[error("the vault header is malformed")]
    MalformedHeader,
    /// Invalid passphrase under the format rules.
    #[error("the passphrase is invalid")]
    InvalidPassphrase,
    /// Invalid recovery key.
    #[error("the recovery key is invalid")]
    InvalidRecoveryPhrase,
    /// Credential verification failed.
    #[error("the credential is wrong or the header is damaged")]
    WrongCredentialOrDamagedHeader,
    /// Header MAC failure.
    #[error("header integrity check failed")]
    HeaderIntegrity,
    /// Unsupported slot method.
    #[error("this key slot uses an unsupported method; update the app")]
    UnsupportedSlotMethod,
    /// Key derivation failed.
    #[error("key derivation failed")]
    KeyDerivation,
    /// The KDF needs more memory than the default phone budget.
    #[error(
        "this vault needs more memory to unlock than the phone budget allows; confirm the retry to continue"
    )]
    KdfMemoryExceeded,
    /// Encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,
    /// CSPRNG failure.
    #[error("secure randomness is unavailable")]
    RandomnessUnavailable,
    /// Operation cancelled before commit.
    #[error("the operation was cancelled")]
    Cancelled,
    /// Invalid chunk parameters or index.
    #[error("the chunk is invalid")]
    MalformedChunk,
    /// Blob hash mismatch.
    #[error("the blob hash does not match")]
    BlobHashMismatch,
    /// Chunk authentication failed.
    #[error("chunk authentication failed")]
    ChunkAuthenticationFailed,
    /// Malformed manifest.
    #[error("the manifest is malformed")]
    MalformedManifest,
    /// Manifest authentication failed.
    #[error("manifest authentication failed")]
    ManifestIntegrity,
    /// Invalid associated data.
    #[error("associated-data encoding is invalid")]
    MalformedAssociatedData,
    /// Storage I/O failed without exposing details.
    #[error("a storage operation failed")]
    StorageIo,
    /// Another session or process holds the writer lock.
    #[error("this vault is open in another operation")]
    VaultBusy,
    /// Destination exists; never overwritten.
    #[error("the destination already exists")]
    DestinationExists,
    /// The session is locked.
    #[error("the vault is locked")]
    Locked,
    /// A format limit would be exceeded.
    #[error("the requested change would exceed a vault format limit")]
    LimitExceeded,
    /// Malformed bundle.
    #[error("the bundle is malformed")]
    MalformedBundle,
    /// Damaged bundle part.
    #[error("a bundle part is damaged")]
    DamagedBundlePart,
    /// Incomplete or inconsistent selected parts.
    #[error("the selected bundle parts are incomplete or inconsistent")]
    InvalidPartSelection,
    /// Missing referenced blob.
    #[error("a referenced blob is missing")]
    MissingBlob,
    /// Unexpected or duplicate blob in a bundle.
    #[error("the bundle contains unexpected blobs")]
    UnexpectedBlob,
    /// Duplicate blob ID.
    #[error("a blob with this ID already exists")]
    DuplicateBlob,
    /// Invalid item or folder name.
    #[error("the name is invalid")]
    InvalidName,
    /// Requested item or folder was not found.
    #[error("the requested item or folder was not found")]
    NotFound,
    /// Mode B or HEIC/HEIF/AVIF location-data consent is required.
    #[error("this file needs explicit consent before unscrubbed original bytes can be stored")]
    ConsentRequired,
    /// Invalid caller input (for example a malformed ID or option combination).
    #[error("the input is invalid")]
    InvalidInput,
    /// Mode A cannot scrub this format in v1.
    #[error(
        "this file type cannot be scrubbed safely in this version; convert it outside Durgo or choose Mode B after reading the metadata warning"
    )]
    MediaUnsupported,
    /// Mode A refused an unsupported feature.
    #[error("this file uses an unsupported feature and cannot be scrubbed safely")]
    MediaUnsupportedFeature,
    /// Malformed or truncated media.
    #[error("the media file is malformed or truncated")]
    MediaMalformed,
    /// Media exceeds a safe limit.
    #[error("the media file exceeds a safe size or structure limit")]
    MediaLimitExceeded,
    /// Non-default image orientation could not be preserved.
    #[error(
        "this image has a non-default orientation that could not be preserved safely; rotate or export it outside Durgo first"
    )]
    MediaOrientationUnsupported,
    /// HEIC/HEIF/AVIF requires the dedicated location-data consent.
    #[error(
        "HEIC, HEIF and AVIF files need explicit location-data consent before the original is stored"
    )]
    MediaLocationConsentRequired,
    /// Media read failure.
    #[error("a media read failed")]
    MediaIo,
    /// A foreign callback failed.
    #[error("a UI callback failed or panicked")]
    CallbackFailed,
    /// Internal failure contained at the FFI boundary.
    #[error("an internal operation failed")]
    Internal,
}

impl From<VaultError> for FfiError {
    fn from(value: VaultError) -> Self {
        match value {
            VaultError::UpdateRequired => Self::UpdateRequired,
            VaultError::ReadOnly => Self::ReadOnly,
            VaultError::MalformedHeader => Self::MalformedHeader,
            VaultError::InvalidPassphrase => Self::InvalidPassphrase,
            VaultError::InvalidRecoveryPhrase => Self::InvalidRecoveryPhrase,
            VaultError::WrongCredentialOrDamagedHeader => Self::WrongCredentialOrDamagedHeader,
            VaultError::HeaderIntegrity => Self::HeaderIntegrity,
            VaultError::UnsupportedSlotMethod => Self::UnsupportedSlotMethod,
            VaultError::KeyDerivation => Self::KeyDerivation,
            VaultError::KdfMemoryExceeded => Self::KdfMemoryExceeded,
            VaultError::EncryptionFailed => Self::EncryptionFailed,
            VaultError::RandomnessUnavailable => Self::RandomnessUnavailable,
            VaultError::Cancelled => Self::Cancelled,
            VaultError::MalformedChunk => Self::MalformedChunk,
            VaultError::BlobHashMismatch => Self::BlobHashMismatch,
            VaultError::ChunkAuthenticationFailed => Self::ChunkAuthenticationFailed,
            VaultError::MalformedManifest => Self::MalformedManifest,
            VaultError::ManifestIntegrity => Self::ManifestIntegrity,
            VaultError::MalformedAssociatedData => Self::MalformedAssociatedData,
            VaultError::StorageIo => Self::StorageIo,
            VaultError::VaultBusy => Self::VaultBusy,
            VaultError::DestinationExists => Self::DestinationExists,
            VaultError::Locked => Self::Locked,
            VaultError::LimitExceeded => Self::LimitExceeded,
            VaultError::MalformedBundle => Self::MalformedBundle,
            VaultError::DamagedBundlePart => Self::DamagedBundlePart,
            VaultError::InvalidPartSelection => Self::InvalidPartSelection,
            VaultError::MissingBlob => Self::MissingBlob,
            VaultError::UnexpectedBlob => Self::UnexpectedBlob,
            VaultError::DuplicateBlob => Self::DuplicateBlob,
            VaultError::InvalidName => Self::InvalidName,
            VaultError::NotFound => Self::NotFound,
        }
    }
}

impl From<UnexpectedUniFFICallbackError> for FfiError {
    fn from(_: UnexpectedUniFFICallbackError) -> Self {
        Self::CallbackFailed
    }
}

impl From<vault_media::MediaError> for FfiError {
    fn from(value: vault_media::MediaError) -> Self {
        match value {
            vault_media::MediaError::UnsupportedModeA { .. } => Self::MediaUnsupported,
            vault_media::MediaError::UnsupportedFormat => Self::MediaUnsupported,
            vault_media::MediaError::UnsupportedFeature { .. } => Self::MediaUnsupportedFeature,
            vault_media::MediaError::Malformed => Self::MediaMalformed,
            vault_media::MediaError::LimitExceeded => Self::MediaLimitExceeded,
            vault_media::MediaError::OrientationUnsupported => Self::MediaOrientationUnsupported,
            vault_media::MediaError::LocationDataConsentRequired => {
                Self::MediaLocationConsentRequired
            }
            vault_media::MediaError::Io => Self::MediaIo,
        }
    }
}

/// Progress phases reported by long-running operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ProgressPhase {
    /// Vault creation / initial KDF.
    Creating,
    /// Unlocking header and manifest.
    Unlocking,
    /// Media preparation and import.
    Importing,
    /// Bundle export.
    Exporting,
    /// Bundle verification.
    Verifying,
    /// Bundle import.
    ImportingBundle,
    /// Credential change / recovery rotation.
    Finalizing,
}

/// Coarse progress event. `total` is known for most streaming operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Progress {
    /// Current phase.
    pub phase: ProgressPhase,
    /// Completed units (bytes or steps), never a secret.
    pub completed: u64,
    /// Optional total units.
    pub total: Option<u64>,
}

/// Foreign trait called with progress events. Implementations should return
/// quickly and must not block the operation.
#[uniffi::export(foreign)]
pub trait ProgressListener: Send + Sync + std::fmt::Debug {
    /// Receive one progress event.
    fn on_progress(&self, progress: Progress) -> Result<(), FfiError>;
}

/// Foreign trait called once with a newly generated recovery mnemonic. The
/// bytes are UTF-8 words; the caller must show them to the user and confirm
/// before returning `true`. Returning `false` or an error cancels the
/// operation before any vault/header bytes are committed.
#[uniffi::export(foreign)]
pub trait RecoveryConfirmer: Send + Sync + std::fmt::Debug {
    /// Show and confirm a newly generated recovery mnemonic.
    fn confirm_recovery_key(&self, mnemonic: Vec<u8>) -> Result<bool, FfiError>;
}

/// Cancellation handle shared by a caller and one or more FFI operations.
#[derive(Debug, Clone, uniffi::Object)]
pub struct CancelToken {
    token: CancellationToken,
}

#[uniffi::export]
impl CancelToken {
    /// Create an uncancelled token.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            token: CancellationToken::new(),
        })
    }

    /// Request cancellation at the next safe boundary. Sticky.
    pub fn cancel(&self) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.token.cancel()));
    }

    /// Whether cancellation was already requested.
    pub fn is_cancelled(&self) -> bool {
        catch_unwind(AssertUnwindSafe(|| self.token.is_cancelled())).unwrap_or(false)
    }
}

impl CancelToken {
    fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

/// Import handling selected by the user. Mode A (`Scrub`) is the default;
/// Mode B (`PreserveOriginal`) requires explicit metadata-warning consent and
/// HEIC/HEIF/AVIF additionally requires dedicated location-data consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportPolicy {
    /// Scrub metadata and fail closed when that is not possible.
    Scrub,
    /// Preserve the original bytes after explicit consent.
    PreserveOriginal {
        /// User explicitly accepted that original metadata is kept.
        accept_metadata_warning: bool,
        /// User explicitly accepted location-data risk for HEIC/HEIF/AVIF.
        accept_location_data_consent: bool,
    },
}

/// Credential kind for operations that accept either a passphrase or recovery
/// key. Bytes are zeroized by Rust after use.
#[derive(uniffi::Enum)]
pub enum VaultCredential {
    /// Current passphrase bytes.
    Passphrase {
        /// UTF-8 passphrase bytes.
        value: Vec<u8>,
    },
    /// 24-word recovery phrase bytes.
    RecoveryKey {
        /// UTF-8 recovery phrase bytes.
        value: Vec<u8>,
    },
}

/// Media kind exposed to native shells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MediaKind {
    /// Image.
    Image,
    /// Video.
    Video,
    /// Audio.
    Audio,
    /// Other / unknown.
    Other,
}

/// Manifest scrub mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScrubStatus {
    /// Mode A scrubbed.
    ModeA,
    /// Mode B original preserved.
    ModeB,
}

/// Thumbnail encoding format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ThumbnailFormat {
    /// JPEG.
    Jpeg,
    /// PNG.
    Png,
    /// WebP.
    WebP,
}

/// Bundle export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BundleFormat {
    /// Folder bundle.
    Folder,
    /// Single archive file.
    Archive,
    /// Directory of split parts; requires `part_size`.
    Parts,
}

/// Bundle source for verification/import. Paths are never included in errors.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BundleSourceInput {
    /// Folder bundle root path.
    Folder {
        /// Source path.
        path: String,
    },
    /// Single archive file path.
    ArchivePath {
        /// Source path.
        path: String,
    },
    /// Single archive already in memory.
    ArchiveBytes {
        /// Archive bytes.
        bytes: Vec<u8>,
    },
    /// Explicitly user-selected part bytes.
    SelectedParts {
        /// Part file bytes; no sibling directory is scanned.
        parts: Vec<Vec<u8>>,
    },
}

/// One folder in the vault tree, used by native shells to render Albums.
/// Folder and parent IDs are raw 16-byte identifiers; names are UTF-8 bytes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderInfo {
    /// Unique folder ID.
    pub folder_id: Vec<u8>,
    /// Parent folder ID, or `None` for a top-level folder.
    pub parent_id: Option<Vec<u8>>,
    /// Folder name bytes.
    pub name: Vec<u8>,
}

/// Result of importing one item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportResult {
    /// Random 16-byte file ID.
    pub file_id: Vec<u8>,
    /// Final item name bytes (may have been automatically renamed).
    pub name: Vec<u8>,
    /// Whether collision handling renamed the item.
    pub renamed: bool,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Number of chunks.
    pub chunk_count: u64,
    /// Whether a thumbnail is stored.
    pub has_thumbnail: bool,
}

/// Metadata for one item shown in a list. Names are bytes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemInfo {
    /// 16-byte file ID.
    pub file_id: Vec<u8>,
    /// Parent folder ID, or `None` for root.
    pub folder_id: Option<Vec<u8>>,
    /// Item name bytes.
    pub name: Vec<u8>,
    /// MIME type.
    pub mime: String,
    /// Media kind.
    pub kind: MediaKind,
    /// Mode A or Mode B.
    pub scrub: ScrubStatus,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Duration in milliseconds when known.
    pub duration_ms: Option<u64>,
    /// Plaintext bytes per chunk.
    pub chunk_size: u64,
    /// Whether a thumbnail is stored.
    pub has_thumbnail: bool,
    /// Thumbnail encoding format when present.
    pub thumbnail_format: Option<ThumbnailFormat>,
}

/// Decrypted thumbnail bytes returned to the shell for in-memory display.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ThumbnailData {
    /// Encoding format.
    pub format: ThumbnailFormat,
    /// Encoded thumbnail bytes.
    pub data: Vec<u8>,
}

/// Result of exporting a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ExportResult {
    /// Exported format.
    pub format: BundleFormat,
    /// Number of blobs included.
    pub blob_count: u64,
    /// Total blob bytes included.
    pub blob_bytes: u64,
    /// Manifest generation of the export.
    pub generation: u64,
}

/// Result of quick (unauthenticated) bundle verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuickVerifyResult {
    /// Source kind checked.
    pub kind: BundleKindInfo,
    /// Bundle ID for archive/parts.
    pub bundle_id: Option<Vec<u8>>,
    /// Vault ID if the clear header parsed.
    pub vault_id: Option<Vec<u8>>,
    /// Always the not-tamper-proof, not-unlocked warning.
    pub label: String,
}

/// Result of full credential-requiring bundle verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FullVerifyResult {
    /// Source kind checked.
    pub kind: BundleKindInfo,
    /// Bundle ID for archive/parts.
    pub bundle_id: Option<Vec<u8>>,
    /// Authenticated vault ID.
    pub vault_id: Vec<u8>,
    /// Manifest generation.
    pub generation: u64,
    /// Folder count.
    pub folders: u64,
    /// Item count.
    pub items: u64,
    /// Referenced blobs verified.
    pub blobs: u64,
    /// Whether the vault would open read-only.
    pub read_only: bool,
}

/// Result of importing a bundle as a new vault.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportBundleResult {
    /// Source kind imported.
    pub kind: BundleKindInfo,
    /// Bundle ID for archive/parts.
    pub bundle_id: Option<Vec<u8>>,
    /// Preserved vault ID.
    pub vault_id: Vec<u8>,
    /// Preserved manifest generation.
    pub generation: u64,
    /// Folders imported.
    pub folders: u64,
    /// Items imported.
    pub items: u64,
    /// Blobs imported.
    pub blobs: u64,
}

/// Bundle form identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BundleKindInfo {
    /// Folder bundle.
    Folder,
    /// Single archive.
    Archive,
    /// Split parts.
    Parts,
}

impl From<BundleKind> for BundleKindInfo {
    fn from(value: BundleKind) -> Self {
        match value {
            BundleKind::Folder => Self::Folder,
            BundleKind::Archive => Self::Archive,
            BundleKind::Parts => Self::Parts,
        }
    }
}

impl From<CoreItemKind> for MediaKind {
    fn from(value: CoreItemKind) -> Self {
        match value {
            CoreItemKind::Image => Self::Image,
            CoreItemKind::Video => Self::Video,
            CoreItemKind::Audio => Self::Audio,
            CoreItemKind::Other => Self::Other,
        }
    }
}

impl From<CoreScrubMode> for ScrubStatus {
    fn from(value: CoreScrubMode) -> Self {
        match value {
            CoreScrubMode::ModeA => Self::ModeA,
            CoreScrubMode::ModeB => Self::ModeB,
        }
    }
}

impl From<CoreThumbnailFormat> for ThumbnailFormat {
    fn from(value: CoreThumbnailFormat) -> Self {
        match value {
            CoreThumbnailFormat::Jpeg => Self::Jpeg,
            CoreThumbnailFormat::Png => Self::Png,
            CoreThumbnailFormat::WebP => Self::WebP,
        }
    }
}

impl From<ThumbnailFormat> for CoreThumbnailFormat {
    fn from(value: ThumbnailFormat) -> Self {
        match value {
            ThumbnailFormat::Jpeg => Self::Jpeg,
            ThumbnailFormat::Png => Self::Png,
            ThumbnailFormat::WebP => Self::WebP,
        }
    }
}

/// An unlocked vault session. Locking zeroizes/drops keys and releases the
/// writer lock; dropping this object does the same.
#[derive(uniffi::Object)]
pub struct Vault {
    inner: Mutex<Option<Arc<UnlockedVault>>>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault")
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let taken = match self.inner.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(session) = taken {
            session.lock();
        }
    }
}

impl Vault {
    fn from_unlocked(unlocked: UnlockedVault) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(Arc::new(unlocked))),
        })
    }

    fn session(&self) -> Result<Arc<UnlockedVault>, FfiError> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.clone().ok_or(FfiError::Locked)
    }
}

#[uniffi::export]
impl Vault {
    /// Lock the session immediately: request cancellation, wait for in-flight
    /// work, drop keys and release the writer lock.
    pub fn lock(&self) -> Result<(), FfiError> {
        guard(|| {
            let taken = {
                let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                guard.take()
            };
            if let Some(session) = taken {
                session.lock();
            }
            Ok(())
        })
    }

    /// Whether the session is locked or already dropped.
    pub fn is_locked(&self) -> bool {
        catch_unwind(AssertUnwindSafe(|| {
            let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            match guard.as_ref() {
                None => true,
                Some(session) => session.is_locked(),
            }
        }))
        .unwrap_or(true)
    }

    /// Whether the unlocked vault is read-only because of unsupported slots.
    pub fn is_read_only(&self) -> Result<bool, FfiError> {
        guard(|| {
            let session = self.session()?;
            session.is_read_only().map_err(Into::into)
        })
    }

    /// Change the passphrase using the current passphrase. Header-only.
    pub fn change_passphrase(
        &self,
        current_passphrase: Vec<u8>,
        new_passphrase: Vec<u8>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<(), FfiError> {
        guard(|| {
            let session = self.session()?;
            let current = Zeroizing::new(current_passphrase);
            let new = Zeroizing::new(new_passphrase);
            let token = token_from(cancel);
            session
                .change_passphrase(&current, &new, &token)
                .map_err(Into::into)
        })
    }

    /// Set a new passphrase using only the recovery key. Header-only.
    pub fn reset_passphrase_with_recovery(
        &self,
        recovery_key: Vec<u8>,
        new_passphrase: Vec<u8>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<(), FfiError> {
        guard(|| {
            let session = self.session()?;
            let recovery = Zeroizing::new(recovery_key);
            let new = Zeroizing::new(new_passphrase);
            let token = token_from(cancel);
            session
                .reset_passphrase_with_recovery(&recovery, &new, &token)
                .map_err(Into::into)
        })
    }

    /// Rotate the recovery key authorized by a passphrase or recovery key. The
    /// new mnemonic is passed to `confirmer` once; declining or failing
    /// cancels before any header bytes are written.
    pub fn rotate_recovery_key(
        &self,
        credential: VaultCredential,
        confirmer: Arc<dyn RecoveryConfirmer>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<(), FfiError> {
        guard(|| {
            let session = self.session()?;
            let token = token_from(cancel);
            with_credential(credential, |cred| {
                let header_cred = match cred {
                    Credential::Passphrase(bytes) => HeaderCredential::Passphrase(bytes),
                    Credential::Recovery(bytes) => HeaderCredential::Recovery(bytes),
                };
                session
                    .rotate_recovery(
                        header_cred,
                        |mnemonic| {
                            matches!(
                                catch_unwind(AssertUnwindSafe(|| {
                                    confirmer.confirm_recovery_key(mnemonic.as_bytes().to_vec())
                                })),
                                Ok(Ok(true))
                            )
                        },
                        &token,
                    )
                    .map_err(Into::into)
            })
        })
    }

    /// Import one file. Mode A (`Scrub`) is the default and fails closed;
    /// Mode B requires explicit consent. The caller supplies the display name
    /// as bytes. No thumbnail is attached here; native shells generate one
    /// in memory from the scrubbed plaintext and call `set_thumbnail`.
    pub fn import_file(
        &self,
        source_path: String,
        name: Vec<u8>,
        folder_id: Option<Vec<u8>>,
        policy: ImportPolicy,
        cancel: Option<Arc<CancelToken>>,
        progress: Option<Arc<dyn ProgressListener>>,
    ) -> Result<ImportResult, FfiError> {
        guard(|| {
            let session = self.session()?;
            let token = token_from(cancel);
            token.check()?;
            let source_path = PathBuf::from(source_path);
            let name = String::from_utf8(name).map_err(|_| FfiError::InvalidInput)?;
            let folder_id = parse_optional_id(folder_id)?;
            let choice = import_choice(policy)?;

            emit(&progress, ProgressPhase::Importing, 0, None);
            let file = File::open(&source_path).map_err(|_| FfiError::MediaIo)?;
            let source = CancellableFile {
                inner: file,
                token: token.clone(),
            };
            let mut prepared = match vault_media::prepare(Box::new(source), choice) {
                Ok(prepared) => prepared,
                Err(error) => {
                    if token.is_cancelled() {
                        return Err(FfiError::Cancelled);
                    }
                    return Err(error.into());
                }
            };
            token.check()?;
            let size = prepared.size;
            emit(&progress, ProgressPhase::Importing, 0, Some(size));
            let scrub = match prepared.status {
                vault_media::ScrubStatus::Scrubbed => CoreScrubMode::ModeA,
                vault_media::ScrubStatus::PreservedOriginal => CoreScrubMode::ModeB,
            };
            let metadata = ItemMetadata {
                folder_id,
                name,
                mime: prepared.mime.to_string(),
                kind: match prepared.kind {
                    vault_media::MediaKind::Image => CoreItemKind::Image,
                    vault_media::MediaKind::Video => CoreItemKind::Video,
                    vault_media::MediaKind::Audio => CoreItemKind::Audio,
                    vault_media::MediaKind::Other => CoreItemKind::Other,
                },
                scrub,
                duration_ms: None,
                chunk_size: None,
                thumbnail: None,
            };
            let mut inputs = [ItemInput {
                metadata,
                reader: prepared.reader(),
            }];
            let report =
                session.import_items_with_progress(&mut inputs, &token, &mut |completed| {
                    emit(
                        &progress,
                        ProgressPhase::Importing,
                        completed.min(size),
                        Some(size),
                    );
                })?;
            if let Some(failure) = report.failure {
                return Err(failure.into());
            }
            let committed = report
                .committed
                .into_iter()
                .next()
                .ok_or(FfiError::Internal)?;
            emit(&progress, ProgressPhase::Importing, size, Some(size));
            Ok(import_result(committed))
        })
    }

    /// List all item metadata in manifest order. Names are returned as bytes.
    pub fn list_items(&self, cancel: Option<Arc<CancelToken>>) -> Result<Vec<ItemInfo>, FfiError> {
        guard(|| {
            let session = self.session()?;
            let token = token_from(cancel);
            token.check()?;
            let manifest = session.manifest()?;
            let mut out = Vec::with_capacity(manifest.items.len());
            for item in manifest.items {
                let thumbnail_format = item.thumbnail.as_ref().map(|thumb| thumb.format.into());
                out.push(ItemInfo {
                    file_id: item.file_id.to_vec(),
                    folder_id: item.folder_id.map(|id| id.to_vec()),
                    name: item.name.clone().into_bytes(),
                    mime: item.mime.clone(),
                    kind: item.kind.into(),
                    scrub: item.scrub.into(),
                    size: item.size,
                    duration_ms: item.duration_ms,
                    chunk_size: item.chunk_size,
                    has_thumbnail: thumbnail_format.is_some(),
                    thumbnail_format,
                });
            }
            Ok(out)
        })
    }

    /// List all folders in the vault tree (Albums). Folder names are bytes.
    /// Read-only; this does not create or modify folders.
    pub fn list_folders(
        &self,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<Vec<FolderInfo>, FfiError> {
        guard(|| {
            let session = self.session()?;
            let token = token_from(cancel);
            token.check()?;
            let manifest = session.manifest()?;
            Ok(manifest
                .folders
                .iter()
                .map(|folder| FolderInfo {
                    folder_id: folder.folder_id.to_vec(),
                    parent_id: folder.parent_id.map(|id| id.to_vec()),
                    name: folder.name.clone().into_bytes(),
                })
                .collect())
        })
    }

    /// Read and authenticate a bounded plaintext range for in-process
    /// playback. No plaintext file or network listener is created.
    pub fn read_range(
        &self,
        file_id: Vec<u8>,
        offset: u64,
        length: u64,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<Vec<u8>, FfiError> {
        guard(|| {
            let session = self.session()?;
            let file_id = parse_id(file_id)?;
            let token = token_from(cancel);
            let plain = session.read_range(file_id, offset, length, &token)?;
            Ok(plain.to_vec())
        })
    }

    /// Delete one item (manifest batch; blob cleanup is by later GC).
    pub fn delete_item(
        &self,
        file_id: Vec<u8>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<(), FfiError> {
        guard(|| {
            let session = self.session()?;
            let file_id = parse_id(file_id)?;
            let token = token_from(cancel);
            let report = session.delete_items(&[file_id], &token)?;
            if let Some(failure) = report.failure {
                return Err(failure.into());
            }
            if report.committed == 0 {
                return Err(FfiError::NotFound);
            }
            Ok(())
        })
    }

    /// Encrypt and store a shell-rendered thumbnail (≤ 1 MiB) from memory.
    /// For Mode A items the shell must render it from already-scrubbed bytes.
    pub fn set_thumbnail(
        &self,
        file_id: Vec<u8>,
        format: ThumbnailFormat,
        data: Vec<u8>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<(), FfiError> {
        guard(|| {
            let session = self.session()?;
            let file_id = parse_id(file_id)?;
            let token = token_from(cancel);
            if data.is_empty() || data.len() > 1024 * 1024 {
                return Err(FfiError::InvalidInput);
            }
            let mut input = ThumbnailInput {
                format: format.into(),
                plaintext: data,
            };
            let result = session
                .set_thumbnail(file_id, &input, &token)
                .map_err(Into::into);
            input.plaintext.zeroize();
            result
        })
    }

    /// Decrypt an item's thumbnail in memory, if present.
    pub fn get_thumbnail(
        &self,
        file_id: Vec<u8>,
        cancel: Option<Arc<CancelToken>>,
    ) -> Result<Option<ThumbnailData>, FfiError> {
        guard(|| {
            let session = self.session()?;
            let file_id = parse_id(file_id)?;
            let token = token_from(cancel);
            let thumb = session.read_thumbnail(file_id, &token)?;
            Ok(thumb.map(|(format, data)| ThumbnailData {
                format: format.into(),
                data: data.to_vec(),
            }))
        })
    }

    /// Export the vault as a folder, archive or split-part bundle. Existing
    /// destinations are never overwritten.
    #[allow(clippy::too_many_arguments)]
    pub fn export_bundle(
        &self,
        destination_path: String,
        format: BundleFormat,
        part_size: Option<u64>,
        cancel: Option<Arc<CancelToken>>,
        progress: Option<Arc<dyn ProgressListener>>,
    ) -> Result<ExportResult, FfiError> {
        guard(|| {
            let session = self.session()?;
            let token = token_from(cancel);
            token.check()?;
            let destination = PathBuf::from(destination_path);
            let mode = match (format, part_size) {
                (BundleFormat::Folder, None) => BundleExportMode::Folder,
                (BundleFormat::Archive, None) => BundleExportMode::Archive,
                (BundleFormat::Parts, Some(part_size))
                    if (MIN_PART_SIZE..=MAX_PART_SIZE).contains(&part_size) =>
                {
                    BundleExportMode::Parts { part_size }
                }
                _ => return Err(FfiError::InvalidInput),
            };
            let report = session.export_bundle_with_progress(
                &destination,
                mode,
                &token,
                &mut |completed, total| {
                    emit(&progress, ProgressPhase::Exporting, completed, Some(total));
                },
            )?;
            Ok(ExportResult {
                format,
                blob_count: report.blob_count as u64,
                blob_bytes: report.blob_bytes,
                generation: report.generation,
            })
        })
    }
}

/// Create a new vault at an absent destination and return an unlocked session.
/// `confirmer` receives the new recovery mnemonic once; returning `false` or
/// an error cancels before the vault is published.
#[uniffi::export]
pub fn create_vault(
    destination_path: String,
    passphrase: Vec<u8>,
    confirmer: Arc<dyn RecoveryConfirmer>,
    cancel: Option<Arc<CancelToken>>,
    progress: Option<Arc<dyn ProgressListener>>,
) -> Result<Arc<Vault>, FfiError> {
    guard(|| {
        let passphrase = Zeroizing::new(passphrase);
        let token = token_from(cancel);
        token.check()?;
        emit(&progress, ProgressPhase::Creating, 0, Some(1));
        let destination = PathBuf::from(destination_path);
        let result = UnlockedVault::create_vault(
            &destination,
            &passphrase,
            |mnemonic| {
                matches!(
                    catch_unwind(AssertUnwindSafe(|| {
                        confirmer.confirm_recovery_key(mnemonic.as_bytes().to_vec())
                    })),
                    Ok(Ok(true))
                )
            },
            true,
            &token,
        )?;
        let unlocked = result.ok_or(FfiError::Internal)?;
        emit(&progress, ProgressPhase::Creating, 1, Some(1));
        Ok(Vault::from_unlocked(unlocked))
    })
}

/// Unlock an existing vault with a passphrase. Unless
/// `allow_high_memory_kdf` is true, a passphrase slot requiring more than the
/// 256 MiB phone budget is refused with `KdfMemoryExceeded` so the UI can ask
/// for explicit confirmation and retry.
#[uniffi::export]
pub fn unlock_with_passphrase(
    vault_dir: String,
    passphrase: Vec<u8>,
    allow_high_memory_kdf: bool,
    cancel: Option<Arc<CancelToken>>,
    progress: Option<Arc<dyn ProgressListener>>,
) -> Result<Arc<Vault>, FfiError> {
    guard(|| {
        let passphrase = Zeroizing::new(passphrase);
        let token = token_from(cancel);
        token.check()?;
        emit(&progress, ProgressPhase::Unlocking, 0, Some(1));
        let dir = PathBuf::from(vault_dir);
        let budget = if allow_high_memory_kdf {
            None
        } else {
            Some(MOBILE_KDF_MEMORY_BUDGET_KIB)
        };
        let unlocked = UnlockedVault::open_vault_with_kdf_budget(
            &dir,
            Credential::Passphrase(&passphrase),
            budget,
            &token,
        )?;
        emit(&progress, ProgressPhase::Unlocking, 1, Some(1));
        Ok(Vault::from_unlocked(unlocked))
    })
}

/// Unlock an existing vault with its recovery key.
#[uniffi::export]
pub fn unlock_with_recovery_key(
    vault_dir: String,
    recovery_key: Vec<u8>,
    cancel: Option<Arc<CancelToken>>,
    progress: Option<Arc<dyn ProgressListener>>,
) -> Result<Arc<Vault>, FfiError> {
    guard(|| {
        let recovery = Zeroizing::new(recovery_key);
        let token = token_from(cancel);
        token.check()?;
        emit(&progress, ProgressPhase::Unlocking, 0, Some(1));
        let dir = PathBuf::from(vault_dir);
        let unlocked = UnlockedVault::open_vault(&dir, Credential::Recovery(&recovery), &token)?;
        emit(&progress, ProgressPhase::Unlocking, 1, Some(1));
        Ok(Vault::from_unlocked(unlocked))
    })
}

/// Import a bundle as a new vault at an absent destination.
#[uniffi::export]
pub fn import_bundle(
    destination_path: String,
    source: BundleSourceInput,
    credential: VaultCredential,
    cancel: Option<Arc<CancelToken>>,
    progress: Option<Arc<dyn ProgressListener>>,
) -> Result<ImportBundleResult, FfiError> {
    guard(|| {
        let token = token_from(cancel);
        token.check()?;
        emit(&progress, ProgressPhase::ImportingBundle, 0, Some(1));
        let destination = PathBuf::from(destination_path);
        let report = with_bundle_source(source, |src| {
            with_credential(credential, |cred| {
                UnlockedVault::import_bundle(src, cred, &destination, &token).map_err(Into::into)
            })
        })?;
        emit(&progress, ProgressPhase::ImportingBundle, 1, Some(1));
        Ok(ImportBundleResult {
            kind: report.kind.into(),
            bundle_id: report.bundle_id.map(|id| id.to_vec()),
            vault_id: report.vault_id.to_vec(),
            generation: report.generation,
            folders: report.folders as u64,
            items: report.items as u64,
            blobs: report.blobs as u64,
        })
    })
}

/// Quick structural bundle verification. Never proves authenticity; the
/// returned label always says it is not tamper-proof and not unlocked.
#[uniffi::export]
pub fn verify_bundle_quick(
    source: BundleSourceInput,
    cancel: Option<Arc<CancelToken>>,
) -> Result<QuickVerifyResult, FfiError> {
    guard(|| {
        let token = token_from(cancel);
        token.check()?;
        let report = with_bundle_source(source, |src| {
            UnlockedVault::verify_bundle_quick(src).map_err(Into::into)
        })?;
        Ok(QuickVerifyResult {
            kind: report.kind.into(),
            bundle_id: report.bundle_id.map(|id| id.to_vec()),
            vault_id: report.vault_id.map(|id| id.to_vec()),
            label: report.label.to_string(),
        })
    })
}

/// Full credential-requiring bundle verification (all HMAC/AEAD/hash checks).
#[uniffi::export]
pub fn verify_bundle_full(
    source: BundleSourceInput,
    credential: VaultCredential,
    cancel: Option<Arc<CancelToken>>,
    progress: Option<Arc<dyn ProgressListener>>,
) -> Result<FullVerifyResult, FfiError> {
    guard(|| {
        let token = token_from(cancel);
        token.check()?;
        emit(&progress, ProgressPhase::Verifying, 0, Some(1));
        let report = with_bundle_source(source, |src| {
            with_credential(credential, |cred| {
                UnlockedVault::verify_bundle_full(src, cred, &token).map_err(Into::into)
            })
        })?;
        emit(&progress, ProgressPhase::Verifying, 1, Some(1));
        Ok(FullVerifyResult {
            kind: report.kind.into(),
            bundle_id: report.bundle_id.map(|id| id.to_vec()),
            vault_id: report.vault_id.to_vec(),
            generation: report.generation,
            folders: report.folders as u64,
            items: report.items as u64,
            blobs: report.blobs as u64,
            read_only: report.read_only,
        })
    })
}

/// Source wrapper that lets cancellation interrupt media planning and prefix
/// reads before any chunk is sealed.
struct CancellableFile {
    inner: File,
    token: CancellationToken,
}

impl Read for CancellableFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.token.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        self.inner.read(buf)
    }
}

impl Seek for CancellableFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if self.token.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        self.inner.seek(pos)
    }
}

fn guard<T>(f: impl FnOnce() -> Result<T, FfiError>) -> Result<T, FfiError> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) => Err(FfiError::Internal),
    }
}

fn token_from(cancel: Option<Arc<CancelToken>>) -> CancellationToken {
    cancel.map(|token| token.token()).unwrap_or_default()
}

fn emit(
    listener: &Option<Arc<dyn ProgressListener>>,
    phase: ProgressPhase,
    completed: u64,
    total: Option<u64>,
) {
    if let Some(listener) = listener {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _ = listener.on_progress(Progress {
                phase,
                completed,
                total,
            });
        }));
    }
}

fn parse_id(bytes: Vec<u8>) -> Result<[u8; 16], FfiError> {
    bytes.try_into().map_err(|_| FfiError::InvalidInput)
}

fn parse_optional_id(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 16]>, FfiError> {
    match bytes {
        None => Ok(None),
        Some(bytes) => Ok(Some(parse_id(bytes)?)),
    }
}

fn import_choice(policy: ImportPolicy) -> Result<vault_media::ImportChoice, FfiError> {
    match policy {
        ImportPolicy::Scrub => Ok(vault_media::ImportChoice::Scrub),
        ImportPolicy::PreserveOriginal {
            accept_metadata_warning,
            accept_location_data_consent,
        } => {
            if !accept_metadata_warning {
                return Err(FfiError::ConsentRequired);
            }
            Ok(vault_media::ImportChoice::PreserveOriginal {
                location_data_consent: accept_location_data_consent,
            })
        }
    }
}

fn import_result(item: CoreImportedItem) -> ImportResult {
    ImportResult {
        file_id: item.file_id.to_vec(),
        name: item.name.into_bytes(),
        renamed: item.renamed,
        size: item.size,
        chunk_count: item.chunk_count,
        has_thumbnail: item.has_thumbnail,
    }
}

fn with_credential<T>(
    credential: VaultCredential,
    f: impl FnOnce(Credential<'_>) -> Result<T, FfiError>,
) -> Result<T, FfiError> {
    match credential {
        VaultCredential::Passphrase { value } => {
            let value = Zeroizing::new(value);
            f(Credential::Passphrase(&value))
        }
        VaultCredential::RecoveryKey { value } => {
            let value = Zeroizing::new(value);
            f(Credential::Recovery(&value))
        }
    }
}

fn with_bundle_source<T>(
    source: BundleSourceInput,
    f: impl FnOnce(BundleSource<'_>) -> Result<T, FfiError>,
) -> Result<T, FfiError> {
    match source {
        BundleSourceInput::Folder { path } => {
            let path = PathBuf::from(path);
            f(BundleSource::Folder(&path))
        }
        BundleSourceInput::ArchivePath { path } => {
            let path = PathBuf::from(path);
            f(BundleSource::ArchivePath(&path))
        }
        BundleSourceInput::ArchiveBytes { bytes } => f(BundleSource::ArchiveBytes(&bytes)),
        BundleSourceInput::SelectedParts { parts } => {
            let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            f(BundleSource::SelectedParts(&refs))
        }
    }
}
