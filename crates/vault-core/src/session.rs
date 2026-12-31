#![forbid(unsafe_code)]

//! Unlocked vault session operations (`docs/ARCHITECTURE.md` section 5).
//!
//! A session owns the local adapter (and therefore the writer lock), the
//! authenticated header with its MasterKey, and the authenticated typed
//! manifest. Operations are serialized through an internal mutex; the
//! cancellation token can be triggered from another thread and is checked at
//! chunk/batch/commit boundaries. Locking sets the token, waits for any
//! in-flight operation, drops all key material and releases the writer lock.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

use crate::cancel::CancellationToken;
use crate::crypto::aad::thumbnail_aad;
use crate::crypto::aead;
use crate::crypto::random::{random_bytes, random_id};
use crate::crypto::{FileKey, MasterKey, ThumbKey};
use crate::error::{Result, VaultError};
use crate::format::chunk::{chunk_final_flag, chunk_plaintext_len, open_chunk, seal_chunk};
use crate::format::header::{Header, HeaderCredential, UnlockedHeader, create_vault_header};
use crate::limits::{
    APPLICATION_MAX_ITEMS, DEFAULT_CHUNK_SIZE, MAX_CHUNKS_PER_ITEM, MAX_FOLDERS,
    MAX_MANIFEST_BYTES, MAX_THUMBNAIL_PLAINTEXT, NONCE_BYTES,
};
use crate::manifest::cbor::{cbor_to_manifest, manifest_to_cbor_bytes};
use crate::manifest::envelope::{open_manifest_file, seal_manifest_file};
use crate::manifest::naming::{NameKind, allocate_name};
use crate::manifest::schema::{
    Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat,
    validate_item_metadata,
};
use crate::storage::adapter::{
    BlobEntry, LocalVaultAdapter, QuarantineReport, create_staging_dir, read_bounded_regular,
};

pub use crate::bundle_ops::{
    BundleKind, BundleSource, FullVerifyReport, ImportBundleReport, QUICK_VERIFY_LABEL,
    QuickVerifyReport,
};
pub use crate::storage::bundle::BundleExportMode;

/// Phone unlock memory budget (`docs/ARCHITECTURE.md`, D5): passphrase KDF
/// slots above this are refused until the caller explicitly confirms a retry.
pub const MOBILE_KDF_MEMORY_BUDGET_KIB: u32 = 256 * 1024;

/// A credential presented to open or authorize a vault.
#[derive(Clone, Copy)]
pub enum Credential<'a> {
    /// Passphrase bytes (validated and NFC-normalized by the KDF layer).
    Passphrase(&'a [u8]),
    /// Recovery mnemonic bytes (whitespace folded by the recovery layer).
    Recovery(&'a [u8]),
}

impl core::fmt::Debug for Credential<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("Credential::Passphrase([REDACTED])"),
            Self::Recovery(_) => f.write_str("Credential::Recovery([REDACTED])"),
        }
    }
}

/// Thumbnail bytes supplied for an item import.
#[derive(Clone)]
pub struct ThumbnailInput {
    /// 1=JPEG, 2=PNG, 3=WebP.
    pub format: ThumbnailFormat,
    /// Encoded thumbnail bytes (1..=1 MiB).
    pub plaintext: Vec<u8>,
}

impl core::fmt::Debug for ThumbnailInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ThumbnailInput")
            .field("format", &self.format)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

/// Metadata for importing one media item.
#[derive(Clone, Debug)]
pub struct ItemMetadata {
    /// Destination folder, or `None` for the vault root.
    pub folder_id: Option<[u8; 16]>,
    /// Requested item name; collisions are auto-renamed.
    pub name: String,
    /// Lowercase MIME `type/subtype`.
    pub mime: String,
    /// Media kind; must agree with the MIME top-level type.
    pub kind: ItemKind,
    /// Mode A or Mode B.
    pub scrub: ScrubMode,
    /// Duration for audio/video, `None` otherwise (or unknown).
    pub duration_ms: Option<u64>,
    /// Explicit chunk size, or `None` for the 4 MiB default.
    pub chunk_size: Option<u64>,
    /// Optional pre-rendered thumbnail bytes.
    pub thumbnail: Option<ThumbnailInput>,
}

/// One reader-backed import request.
pub struct ItemInput<'a> {
    /// Item metadata.
    pub metadata: ItemMetadata,
    /// Plaintext source stream. It is read in bounded chunks and never stored.
    pub reader: &'a mut dyn Read,
}

/// Report for a newly imported item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedItem {
    /// Random file ID.
    pub file_id: [u8; 16],
    /// Final manifest name after automatic collision handling.
    pub name: String,
    /// True when the wanted name was auto-renamed.
    pub renamed: bool,
    /// Total plaintext bytes.
    pub size: u64,
    /// Number of sealed chunks.
    pub chunk_count: u64,
    /// Whether a thumbnail was stored.
    pub has_thumbnail: bool,
}

/// Result of a batched mutation. Earlier committed batches remain committed if
/// a later batch is cancelled or fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Items committed in completed batches.
    pub committed: Vec<ImportedItem>,
    /// Failure/cancellation after zero or more committed batches.
    pub failure: Option<VaultError>,
}

/// Result of batched deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteReport {
    /// Number of items removed by completed batches.
    pub committed: usize,
    /// Failure/cancellation after zero or more committed batches.
    pub failure: Option<VaultError>,
}

/// Resource budgets for choosing batch boundaries (`FORMAT.md` section 6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPolicy {
    /// Maximum item/folder changes in one batch.
    pub max_changes: usize,
    /// Target maximum canonical manifest plaintext bytes per batch.
    pub max_manifest_plaintext_bytes: usize,
    /// Target maximum staged new blob bytes per batch.
    pub max_staged_blob_bytes: u64,
}

impl Default for BatchPolicy {
    fn default() -> Self {
        Self {
            max_changes: 1_000,
            max_manifest_plaintext_bytes: 16 * 1024 * 1024,
            max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
        }
    }
}

impl BatchPolicy {
    fn effective_max_changes(&self) -> usize {
        self.max_changes.max(1)
    }

    fn effective_manifest_budget(&self) -> usize {
        self.max_manifest_plaintext_bytes.max(1)
    }

    fn effective_blob_budget(&self) -> u64 {
        self.max_staged_blob_bytes.max(1)
    }
}

/// Result of a created folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedFolder {
    /// Random folder ID.
    pub folder_id: [u8; 16],
    /// Final manifest name.
    pub name: String,
    /// True when the wanted name was auto-renamed.
    pub renamed: bool,
}

/// Result of moving/renaming a folder or item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveResult {
    /// Final manifest name.
    pub name: String,
    /// True when the wanted name was auto-renamed.
    pub renamed: bool,
}

/// Explicit confirmation matching the quarantine report the user was shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantinePurgeConfirmation {
    /// User confirmed permanent deletion.
    pub confirm_permanent: bool,
    /// Number of recognized files shown to the user.
    pub expected_files: usize,
    /// Total recognized bytes shown to the user.
    pub expected_bytes: u64,
}

/// Result of exporting the current vault as a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportReport {
    /// Exported bundle form.
    pub kind: BundleKind,
    /// Number of referenced blobs included.
    pub blob_count: usize,
    /// Total complete blob bytes included (nonce and ciphertext).
    pub blob_bytes: u64,
    /// Generation of the exported manifest (diagnostic only).
    pub generation: u64,
}

/// Garbage-collection result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcReport {
    /// Number of orphan blobs moved into `quarantine/`.
    pub quarantined: usize,
    /// Unexpected entries observed in `blobs/` and left untouched.
    pub unexpected_entries: usize,
    /// Stale uncommitted temp files removed.
    pub stale_temp_removed: usize,
}

struct SessionState {
    adapter: LocalVaultAdapter,
    header: UnlockedHeader,
    manifest: Manifest,
}

/// An unlocked vault session.
///
/// Dropping the value drops all keys and releases the writer lock. Use
/// [`Self::lock`] to cancel in-flight work and wait for an operation holding
/// the session lock to stop before keys are dropped.
pub struct UnlockedVault {
    token: CancellationToken,
    state: Mutex<Option<SessionState>>,
}

impl core::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let locked = self.is_locked();
        f.debug_struct("UnlockedVault")
            .field("locked", &locked)
            .finish_non_exhaustive()
    }
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl UnlockedVault {
    fn from_parts(adapter: LocalVaultAdapter, header: UnlockedHeader, manifest: Manifest) -> Self {
        Self {
            token: CancellationToken::new(),
            state: Mutex::new(Some(SessionState {
                adapter,
                header,
                manifest,
            })),
        }
    }

    /// Clone the session's cancellation token. Calling `cancel()` on it (or
    /// calling [`Self::lock`]) stops the current operation at its next
    /// boundary.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Whether the session is locked (no authenticated state remains).
    pub fn is_locked(&self) -> bool {
        match self.state.lock() {
            Ok(guard) => guard.is_none(),
            Err(_) => true,
        }
    }

    /// Lock the session: request cancellation, wait for any in-flight
    /// operation, zeroize/drop keys and manifest, and release the writer lock.
    pub fn lock(&self) {
        self.token.cancel();
        let taken = match self.state.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        drop(taken);
    }

    /// Whether the authenticated vault is read-only because of unsupported
    /// slots. Returns `Err(Locked)` after lock.
    pub fn is_read_only(&self) -> Result<bool> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(state.header.read_only())
    }

    /// The authenticated header (without the MasterKey).
    pub fn header(&self) -> Result<Header> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(state.header.header().clone())
    }

    /// The vault ID from the authenticated header.
    pub fn vault_id(&self) -> Result<[u8; 16]> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(*state.header.header().vault_id())
    }

    /// A cloned snapshot of the authenticated manifest metadata.
    pub fn manifest(&self) -> Result<Manifest> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(state.manifest.clone())
    }

    /// The current manifest generation.
    pub fn generation(&self) -> Result<u64> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(state.manifest.generation)
    }

    /// Number of manifest commit attempts on this session's adapter (tests and
    /// benchmark assertions; not part of the FFI-facing surface).
    #[cfg(test)]
    pub(crate) fn manifest_commit_count(&self) -> Result<u64> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        Ok(state.adapter.manifest_commit_count())
    }

    fn state_guard(&self) -> Result<MutexGuard<'_, Option<SessionState>>> {
        self.state.lock().map_err(|_| VaultError::Locked)
    }

    fn check_token(&self, cancel: &CancellationToken) -> Result<()> {
        if self.token.is_cancelled() || cancel.is_cancelled() {
            Err(VaultError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Create a new vault at an absent destination. The initial manifest has
    /// generation 1. The destination is published atomically with no-replace
    /// semantics. The returned session is present only when `keep_unlocked` is
    /// true.
    pub fn create_vault(
        destination: &Path,
        passphrase: &[u8],
        confirm_mnemonic: impl FnOnce(&str) -> bool,
        keep_unlocked: bool,
        cancel: &CancellationToken,
    ) -> Result<Option<Self>> {
        cancel.check()?;
        ensure_absent(destination)?;
        let parent = parent_dir(destination)?;

        let header = create_vault_header(passphrase, confirm_mnemonic)?;
        cancel.check()?;
        let manifest = Manifest {
            schema_version: 1,
            generation: 1,
            folders: Vec::new(),
            items: Vec::new(),
        };
        let cbor = Zeroizing::new(manifest_to_cbor_bytes(&manifest)?);
        let cbor_hash = aead::sha256(cbor.as_slice());
        let vault_id = *header.header().vault_id();
        let sealed_manifest = seal_manifest_file(cbor, &vault_id, header.master_key().as_bytes())?;
        let header_bytes = header.header_bytes()?;

        let staging = create_staging_dir(parent)?;
        let staging_path = staging.path().to_path_buf();
        let adapter = LocalVaultAdapter::create_staging(&staging_path)?;
        adapter.write_header(&header_bytes, |path| {
            verify_header_file_at_path(path, header.master_key(), Some(&header_bytes))
        })?;
        adapter.write_manifest(&sealed_manifest, |path| {
            verify_manifest_file_at_path(
                path,
                &vault_id,
                header.master_key(),
                Some(cbor_hash),
                Some(&sealed_manifest),
            )
        })?;
        adapter.sync_blobs()?;
        adapter.sync_vault()?;

        // Read back the staged objects and authenticate them again.
        let staged_header = adapter.read_header()?;
        verify_header_file_at_path_from_bytes(
            &staged_header,
            header.master_key(),
            Some(&header_bytes),
        )?;
        let staged_manifest = adapter.read_manifest()?;
        if staged_manifest != sealed_manifest {
            return Err(VaultError::MalformedManifest);
        }
        let staged_plain =
            open_manifest_file(&staged_manifest, &vault_id, header.master_key().as_bytes())?;
        if aead::sha256(staged_plain.as_slice()) != cbor_hash {
            return Err(VaultError::MalformedManifest);
        }
        cancel.check()?;

        let _kept_path = staging.keep();
        let adapter = match adapter.publish_new(destination) {
            Ok(adapter) => adapter,
            Err(e) => {
                // `publish_new` rolls back its own successful rename on a
                // post-rename sync error. Never remove `destination` here: a
                // failed rename (including a pre-existing collision) leaves
                // only this operation's staging path to clean up.
                let _ = fs::remove_dir_all(&_kept_path);
                return Err(e);
            }
        };
        if keep_unlocked {
            Ok(Some(Self::from_parts(adapter, header, manifest)))
        } else {
            drop(adapter);
            drop(header);
            drop(manifest);
            Ok(None)
        }
    }

    /// Open and unlock an existing vault. Acquires the writer lock first and
    /// reads only after the lock is held.
    pub fn open_vault(
        vault_dir: &Path,
        credential: Credential<'_>,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        Self::open_vault_with_kdf_budget(vault_dir, credential, None, cancel)
    }

    /// Open and unlock an existing vault, optionally refusing a passphrase
    /// slot whose Argon2 memory cost exceeds `max_passphrase_kdf_memory_kib`.
    /// Recovery slots use HKDF and are not affected by the memory budget.
    pub fn open_vault_with_kdf_budget(
        vault_dir: &Path,
        credential: Credential<'_>,
        max_passphrase_kdf_memory_kib: Option<u32>,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        cancel.check()?;
        let adapter = LocalVaultAdapter::open(vault_dir)?;
        let header_bytes = adapter.read_header()?;
        let header = Header::parse(&header_bytes)?;
        cancel.check()?;
        if let (Credential::Passphrase(_), Some(budget)) =
            (credential, max_passphrase_kdf_memory_kib)
            && let Some(required) = header.passphrase_kdf_memory_kib()
            && required > budget
        {
            return Err(VaultError::KdfMemoryExceeded);
        }
        let unlocked = match credential {
            Credential::Passphrase(passphrase) => header.unlock_with_passphrase(passphrase)?,
            Credential::Recovery(recovery) => header.unlock_with_recovery(recovery)?,
        };
        cancel.check()?;
        let vault_id = *unlocked.header().vault_id();
        let plaintext = {
            let manifest_bytes = adapter.read_manifest()?;
            cancel.check()?;
            open_manifest_file(&manifest_bytes, &vault_id, unlocked.master_key().as_bytes())?
        };
        cancel.check()?;
        let manifest = cbor_to_manifest(&plaintext)?;
        cancel.check()?;
        Ok(Self::from_parts(adapter, unlocked, manifest))
    }

    // ── folder operations ──────────────────────────────────────────────

    /// Create a folder under `parent_id` (or root). Existing sibling names are
    /// never changed; the incoming name is auto-renamed per ADR 0023.
    pub fn create_folder(
        &self,
        parent_id: Option<[u8; 16]>,
        wanted_name: &str,
        cancel: &CancellationToken,
    ) -> Result<CreatedFolder> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        if let Some(parent) = parent_id
            && !state.manifest.folders.iter().any(|f| f.folder_id == parent)
        {
            return Err(VaultError::NotFound);
        }
        if state.manifest.folders.len() >= MAX_FOLDERS as usize {
            return Err(VaultError::LimitExceeded);
        }

        let occupied: BTreeSet<String> = state
            .manifest
            .folders
            .iter()
            .filter(|f| f.parent_id == parent_id)
            .map(|f| f.name.clone())
            .collect();
        let name = allocate_name(NameKind::Folder, wanted_name, &occupied)?;
        let renamed = name != wanted_name;
        let folder_id = unique_id_for(&state.manifest)?;
        let folder = Folder {
            folder_id,
            parent_id,
            name: name.clone(),
        };
        let mut next = state.manifest.clone();
        insert_folder_sorted(&mut next, folder)?;
        commit_manifest(state, next, cancel, &self.token)?;
        Ok(CreatedFolder {
            folder_id,
            name,
            renamed,
        })
    }

    /// Move a folder to a new parent (or root) and/or rename it. Cycles and
    /// depth violations are rejected by manifest validation before commit.
    pub fn move_folder(
        &self,
        folder_id: [u8; 16],
        new_parent: Option<[u8; 16]>,
        wanted_name: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<MoveResult> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        if let Some(parent) = new_parent
            && !state.manifest.folders.iter().any(|f| f.folder_id == parent)
        {
            return Err(VaultError::NotFound);
        }
        let existing = state
            .manifest
            .folders
            .iter()
            .find(|f| f.folder_id == folder_id)
            .ok_or(VaultError::NotFound)?;
        let wanted = wanted_name.unwrap_or(&existing.name).to_string();

        if let Some(parent) = new_parent {
            let mut cursor = Some(parent);
            while let Some(id) = cursor {
                if id == folder_id {
                    return Err(VaultError::MalformedManifest);
                }
                cursor = state
                    .manifest
                    .folders
                    .iter()
                    .find(|f| f.folder_id == id)
                    .and_then(|f| f.parent_id);
            }
        }

        let occupied: BTreeSet<String> = state
            .manifest
            .folders
            .iter()
            .filter(|f| f.parent_id == new_parent && f.folder_id != folder_id)
            .map(|f| f.name.clone())
            .collect();
        let name = allocate_name(NameKind::Folder, &wanted, &occupied)?;
        let renamed = name != wanted;
        let mut next = state.manifest.clone();
        let target = next
            .folders
            .iter_mut()
            .find(|f| f.folder_id == folder_id)
            .ok_or(VaultError::NotFound)?;
        target.parent_id = new_parent;
        target.name = name.clone();
        commit_manifest(state, next, cancel, &self.token)?;
        Ok(MoveResult { name, renamed })
    }

    // ── item operations ────────────────────────────────────────────────

    /// Import one item from a plaintext stream. Chunks are sealed, stored,
    /// read back and AEAD-opened before one manifest commit.
    pub fn import_item(
        &self,
        metadata: &ItemMetadata,
        reader: &mut dyn Read,
        cancel: &CancellationToken,
    ) -> Result<ImportedItem> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        ensure_folder_exists(&state.manifest, metadata.folder_id)?;

        let (file_id, name, renamed) =
            allocate_item_identity(state, metadata.folder_id, &metadata.name, &[])?;
        if state.manifest.items.len() >= APPLICATION_MAX_ITEMS {
            return Err(VaultError::LimitExceeded);
        }

        let vault_id = *state.header.header().vault_id();
        let mut item_ids: Vec<[u8; 16]> = Vec::new();
        let mut item_bytes: u64 = 0;
        let staged = stage_item(
            &vault_id,
            &state.adapter,
            file_id,
            &name,
            metadata,
            reader,
            &self.token,
            cancel,
            &mut item_ids,
            &mut item_bytes,
            &mut |_| {},
        );
        let item = match staged {
            Ok(item) => item,
            Err(e) => {
                cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
                return Err(e);
            }
        };
        let result = item.clone_for_result(renamed);
        let mut next = state.manifest.clone();
        if let Err(e) = insert_item_sorted(&mut next, item) {
            cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
            return Err(e);
        }
        if let Err(e) = commit_manifest(state, next, cancel, &self.token) {
            cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
            return Err(e);
        }
        Ok(result)
    }

    /// Import several items using batched manifest commits. Earlier batches
    /// remain committed if a later batch fails or is cancelled.
    pub fn import_items(
        &self,
        items: &mut [ItemInput<'_>],
        cancel: &CancellationToken,
    ) -> Result<ImportReport> {
        self.import_items_with_policy(items, cancel, BatchPolicy::default())
    }

    /// Import items and report cumulative plaintext bytes read so far through
    /// `progress`. Cancellation is checked between bounded reads as well as at
    /// chunk and batch boundaries.
    pub fn import_items_with_progress(
        &self,
        items: &mut [ItemInput<'_>],
        cancel: &CancellationToken,
        progress: &mut dyn FnMut(u64),
    ) -> Result<ImportReport> {
        self.import_items_with_cap(
            items,
            cancel,
            BatchPolicy::default(),
            APPLICATION_MAX_ITEMS,
            progress,
        )
    }

    /// Like [`Self::import_items`] with explicit batch budgets (used by tests
    /// and benchmarks).
    pub fn import_items_with_policy(
        &self,
        items: &mut [ItemInput<'_>],
        cancel: &CancellationToken,
        policy: BatchPolicy,
    ) -> Result<ImportReport> {
        self.import_items_with_cap(items, cancel, policy, APPLICATION_MAX_ITEMS, &mut |_| {})
    }

    /// Benchmark-only entry point allowing the full format item limit while
    /// still using the production batched commit path.
    #[cfg(test)]
    pub(crate) fn import_items_at_format_limit(
        &self,
        items: &mut [ItemInput<'_>],
        cancel: &CancellationToken,
        policy: BatchPolicy,
    ) -> Result<ImportReport> {
        self.import_items_with_cap(
            items,
            cancel,
            policy,
            crate::limits::MAX_ITEMS as usize,
            &mut |_| {},
        )
    }

    fn import_items_with_cap(
        &self,
        items: &mut [ItemInput<'_>],
        cancel: &CancellationToken,
        policy: BatchPolicy,
        max_items: usize,
        progress: &mut dyn FnMut(u64),
    ) -> Result<ImportReport> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;

        let mut committed: Vec<ImportedItem> = Vec::new();
        // New items are accumulated separately and merged into the manifest
        // only at commit time, avoiding a full manifest clone during import.
        let mut pending_items: Vec<Item> = Vec::new();
        let mut pending_results: Vec<ImportedItem> = Vec::new();
        let mut pending_ids: Vec<[u8; 16]> = Vec::new();
        let mut pending_bytes: u64 = 0;
        let mut pending_growth: usize = 0;
        let mut staged_progress: u64 = 0;
        let max_changes = policy.effective_max_changes();
        let manifest_budget = policy.effective_manifest_budget();
        let blob_budget = policy.effective_blob_budget();

        for input in items.iter_mut() {
            if let Err(e) = self.check_token(cancel) {
                return self.finish_import_error(state, e, pending_ids, committed, pending_results);
            }
            if pending_results.len() >= max_changes
                && let Err(e) = self.commit_import_batch(
                    state,
                    &mut pending_items,
                    &mut pending_results,
                    &mut pending_ids,
                    &mut pending_bytes,
                    &mut pending_growth,
                    &mut committed,
                    cancel,
                )
            {
                return self.finish_import_error(state, e, pending_ids, committed, pending_results);
            }

            let metadata = input.metadata.clone();
            if let Err(e) = precheck_item(state, &pending_items, &metadata, max_items) {
                return self.finish_import_error(state, e, pending_ids, committed, pending_results);
            }
            let (file_id, name, renamed) = match allocate_item_identity(
                state,
                metadata.folder_id,
                &metadata.name,
                &pending_items,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return self.finish_import_error(
                        state,
                        e,
                        pending_ids,
                        committed,
                        pending_results,
                    );
                }
            };
            let vault_id = *state.header.header().vault_id();
            let mut item_ids: Vec<[u8; 16]> = Vec::new();
            let mut item_bytes: u64 = 0;
            let staged = stage_item(
                &vault_id,
                &state.adapter,
                file_id,
                &name,
                &metadata,
                input.reader,
                &self.token,
                cancel,
                &mut item_ids,
                &mut item_bytes,
                &mut |item_read| {
                    progress(staged_progress.saturating_add(item_read));
                },
            );
            let item = match staged {
                Ok(item) => item,
                Err(e) => {
                    cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
                    let mut pending_all = pending_ids;
                    pending_all.extend(item_ids);
                    return self.finish_import_error(
                        state,
                        e,
                        pending_all,
                        committed,
                        pending_results,
                    );
                }
            };
            staged_progress = staged_progress.saturating_add(item.size);
            let item_growth = match encoded_item_growth(&item) {
                Ok(v) => v,
                Err(e) => {
                    cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
                    let mut pending_all = pending_ids;
                    pending_all.extend(item_ids);
                    return self.finish_import_error(
                        state,
                        e,
                        pending_all,
                        committed,
                        pending_results,
                    );
                }
            };

            // If adding this item would cross a target budget while the current
            // batch already contains a valid change, commit the earlier batch
            // first and carry this item into the next batch.
            let manifest_limit_hit = pending_growth
                .checked_add(item_growth)
                .is_none_or(|v| v > manifest_budget);
            let blob_limit_hit = pending_bytes
                .checked_add(item_bytes)
                .is_none_or(|v| v > blob_budget);
            if !pending_results.is_empty()
                && (manifest_limit_hit || blob_limit_hit)
                && let Err(e) = self.commit_import_batch(
                    state,
                    &mut pending_items,
                    &mut pending_results,
                    &mut pending_ids,
                    &mut pending_bytes,
                    &mut pending_growth,
                    &mut committed,
                    cancel,
                )
            {
                cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
                let mut pending_all = pending_ids;
                pending_all.extend(item_ids);
                return self.finish_import_error(state, e, pending_all, committed, pending_results);
            }

            if let Err(e) = insert_item_sorted_pending(&mut pending_items, item) {
                cleanup_blobs(&state.adapter, &state.manifest, &item_ids);
                let mut pending_all = pending_ids;
                pending_all.extend(item_ids);
                return self.finish_import_error(state, e, pending_all, committed, pending_results);
            }
            let inserted = pending_items
                .iter()
                .find(|i| i.file_id == file_id)
                .ok_or(VaultError::MalformedManifest)?;
            let result = ImportedItem {
                file_id,
                name: name.clone(),
                renamed,
                size: inserted.size,
                chunk_count: inserted.chunk_count,
                has_thumbnail: metadata.thumbnail.is_some(),
            };
            pending_results.push(result);
            pending_ids.extend(item_ids);
            pending_bytes = pending_bytes.saturating_add(item_bytes);
            pending_growth = pending_growth.saturating_add(item_growth);
        }

        if let Err(e) = self.commit_import_batch(
            state,
            &mut pending_items,
            &mut pending_results,
            &mut pending_ids,
            &mut pending_bytes,
            &mut pending_growth,
            &mut committed,
            cancel,
        ) {
            return self.finish_import_error(state, e, pending_ids, committed, pending_results);
        }
        Ok(ImportReport {
            committed,
            failure: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_import_batch(
        &self,
        state: &mut SessionState,
        pending_items: &mut Vec<Item>,
        pending_results: &mut Vec<ImportedItem>,
        pending_ids: &mut Vec<[u8; 16]>,
        pending_bytes: &mut u64,
        pending_growth: &mut usize,
        committed: &mut Vec<ImportedItem>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if pending_results.is_empty() {
            return Ok(());
        }
        let generation = state
            .manifest
            .generation
            .checked_add(1)
            .ok_or(VaultError::MalformedManifest)?;
        let previous_generation = state.manifest.generation;
        let pending_file_ids: Vec<[u8; 16]> = pending_results.iter().map(|i| i.file_id).collect();
        // Take the manifest out of state so its memory is freed while the new
        // manifest is encoded, sealed and written. It is restored on failure
        // (with pending items removed) and replaced on success.
        let mut next = std::mem::replace(
            &mut state.manifest,
            Manifest {
                schema_version: 1,
                generation: 0,
                folders: Vec::new(),
                items: Vec::new(),
            },
        );
        next.generation = generation;
        // Merge the two sorted item lists in place, avoiding a clone of the
        // full manifest.
        let old_items = std::mem::take(&mut next.items);
        let mut merged = Vec::with_capacity(old_items.len() + pending_items.len());
        let mut old_iter = old_items.into_iter().peekable();
        let mut new_iter = pending_items.drain(..).peekable();
        loop {
            let take_old = match (old_iter.peek(), new_iter.peek()) {
                (Some(old), Some(new)) => old.file_id < new.file_id,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_old {
                if let Some(item) = old_iter.next() {
                    merged.push(item);
                }
            } else if let Some(item) = new_iter.next() {
                merged.push(item);
            }
        }
        drop(old_iter);
        drop(new_iter);
        pending_items.shrink_to_fit();
        next.items = merged;
        let cbor = match manifest_to_cbor_bytes(&next) {
            Ok(cbor) => Zeroizing::new(cbor),
            Err(e) => {
                next = restore_manifest_after_failed_batch(
                    next,
                    previous_generation,
                    &pending_file_ids,
                );
                state.manifest = next;
                return Err(e);
            }
        };
        let vault_id = state.header.header().vault_id();
        let sealed = match seal_manifest_file(cbor, vault_id, state.header.master_key().as_bytes())
        {
            Ok(sealed) => sealed,
            Err(e) => {
                next = restore_manifest_after_failed_batch(
                    next,
                    previous_generation,
                    &pending_file_ids,
                );
                state.manifest = next;
                return Err(e);
            }
        };
        if self.token.is_cancelled() || cancel.is_cancelled() {
            next =
                restore_manifest_after_failed_batch(next, previous_generation, &pending_file_ids);
            state.manifest = next;
            return Err(VaultError::Cancelled);
        }
        let result = {
            let adapter = &state.adapter;
            adapter.write_manifest(&sealed, |path| {
                let bytes = read_bounded_regular(path, MAX_MANIFEST_BYTES)?;
                if bytes != sealed {
                    return Err(VaultError::MalformedManifest);
                }
                Ok(())
            })
        };
        match result {
            Ok(()) => {
                state.manifest = next;
                committed.append(pending_results);
                pending_ids.clear();
                *pending_bytes = 0;
                *pending_growth = 0;
                Ok(())
            }
            Err(e) => {
                // If the rename already made the new manifest visible and only a
                // later directory fsync failed, update in-memory state so
                // callers never treat committed blobs as uncommitted.
                if let Ok(disk) = state.adapter.read_manifest()
                    && disk == sealed
                {
                    committed.append(pending_results);
                    pending_ids.clear();
                    *pending_bytes = 0;
                    *pending_growth = 0;
                    state.manifest = next;
                } else {
                    next = restore_manifest_after_failed_batch(
                        next,
                        previous_generation,
                        &pending_file_ids,
                    );
                    state.manifest = next;
                }
                Err(e)
            }
        }
    }

    fn finish_import_error(
        &self,
        state: &mut SessionState,
        error: VaultError,
        pending_ids: Vec<[u8; 16]>,
        committed: Vec<ImportedItem>,
        pending_results: Vec<ImportedItem>,
    ) -> Result<ImportReport> {
        cleanup_blobs(&state.adapter, &state.manifest, &pending_ids);
        drop(pending_results);
        if committed.is_empty() {
            Err(error)
        } else {
            Ok(ImportReport {
                committed,
                failure: Some(error),
            })
        }
    }

    /// Delete items in batches. Each batch increments generation once and only
    /// unlinks that batch's blobs after its manifest commit succeeds.
    pub fn delete_items(
        &self,
        file_ids: &[[u8; 16]],
        cancel: &CancellationToken,
    ) -> Result<DeleteReport> {
        self.delete_items_with_policy(file_ids, cancel, BatchPolicy::default())
    }

    /// Like [`Self::delete_items`] with explicit batch budgets.
    pub fn delete_items_with_policy(
        &self,
        file_ids: &[[u8; 16]],
        cancel: &CancellationToken,
        policy: BatchPolicy,
    ) -> Result<DeleteReport> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;

        let existing: BTreeSet<[u8; 16]> = state.manifest.items.iter().map(|i| i.file_id).collect();
        let mut seen = BTreeSet::new();
        let targets: Vec<[u8; 16]> = file_ids
            .iter()
            .copied()
            .filter(|id| existing.contains(id) && seen.insert(*id))
            .collect();
        if targets.is_empty() {
            return Ok(DeleteReport {
                committed: 0,
                failure: None,
            });
        }

        let max_changes = policy.effective_max_changes();
        let mut committed = 0usize;
        for batch in targets.chunks(max_changes) {
            if let Err(e) = self.check_token(cancel) {
                if committed == 0 {
                    return Err(e);
                }
                return Ok(DeleteReport {
                    committed,
                    failure: Some(e),
                });
            }
            let batch_set: BTreeSet<[u8; 16]> = batch.iter().copied().collect();
            let mut next = state.manifest.clone();
            let old_items = std::mem::take(&mut next.items);
            let mut remaining = Vec::with_capacity(old_items.len());
            let mut removed_blobs: Vec<[u8; 16]> = Vec::new();
            let mut removed_count = 0usize;
            for item in old_items {
                if batch_set.contains(&item.file_id) {
                    removed_count += 1;
                    removed_blobs.extend(item.chunks.iter().map(|c| c.blob_id));
                    if let Some(thumb) = &item.thumbnail {
                        removed_blobs.push(thumb.blob_id);
                    }
                } else {
                    remaining.push(item);
                }
            }
            next.items = remaining;
            let expected_generation = state
                .manifest
                .generation
                .checked_add(1)
                .ok_or(VaultError::MalformedManifest)?;
            let commit = commit_manifest(state, next, cancel, &self.token);
            let landed = commit.is_ok() || state.manifest.generation == expected_generation;
            if landed {
                committed += removed_count;
                // Unlink only after the manifest removing these items is
                // published. On a post-rename sync error the error is still
                // reported below and blobs may be left for later GC.
                for blob_id in &removed_blobs {
                    if let Err(e) = state.adapter.delete_chunk(blob_id) {
                        return Ok(DeleteReport {
                            committed,
                            failure: Some(e),
                        });
                    }
                }
                if let Err(e) = state.adapter.sync_blobs() {
                    return Ok(DeleteReport {
                        committed,
                        failure: Some(e),
                    });
                }
            }
            if let Err(e) = commit {
                if committed == 0 {
                    return Err(e);
                }
                return Ok(DeleteReport {
                    committed,
                    failure: Some(e),
                });
            }
        }
        Ok(DeleteReport {
            committed,
            failure: None,
        })
    }

    /// Move/rename an item. Moves into an occupied name auto-rename the
    /// incoming item; existing entries never change.
    pub fn move_item(
        &self,
        file_id: [u8; 16],
        new_folder: Option<[u8; 16]>,
        wanted_name: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<MoveResult> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        ensure_folder_exists(&state.manifest, new_folder)?;
        let existing = state
            .manifest
            .items
            .iter()
            .find(|i| i.file_id == file_id)
            .ok_or(VaultError::NotFound)?;
        let wanted = wanted_name.unwrap_or(&existing.name).to_string();
        let occupied: BTreeSet<String> = state
            .manifest
            .items
            .iter()
            .filter(|i| i.folder_id == new_folder && i.file_id != file_id)
            .map(|i| i.name.clone())
            .collect();
        let name = allocate_name(NameKind::Item, &wanted, &occupied)?;
        let renamed = name != wanted;
        let mut next = state.manifest.clone();
        let target = next
            .items
            .iter_mut()
            .find(|i| i.file_id == file_id)
            .ok_or(VaultError::NotFound)?;
        target.folder_id = new_folder;
        target.name = name.clone();
        commit_manifest(state, next, cancel, &self.token)?;
        Ok(MoveResult { name, renamed })
    }

    // ── reads ──────────────────────────────────────────────────────────

    /// Read and authenticate an arbitrary plaintext range of one item.
    /// Every touched chunk is authenticated in full before slicing.
    pub fn read_range(
        &self,
        file_id: [u8; 16],
        offset: u64,
        length: u64,
        cancel: &CancellationToken,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.read_item_range(file_id, offset, length, cancel)
    }

    /// Backwards-compatible alias for [`Self::read_range`].
    pub fn read_item_range(
        &self,
        file_id: [u8; 16],
        offset: u64,
        length: u64,
        cancel: &CancellationToken,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        let result_len = usize::try_from(length).map_err(|_| VaultError::LimitExceeded)?;
        let mut output: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(result_len)
            .map_err(|_| VaultError::LimitExceeded)?;

        let item = state
            .manifest
            .items
            .iter()
            .find(|i| i.file_id == file_id)
            .ok_or(VaultError::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(VaultError::MalformedChunk)?;
        if end > item.size {
            return Err(VaultError::MalformedChunk);
        }
        if length == 0 {
            return Ok(output);
        }
        let vault_id = *state.header.header().vault_id();
        let first_chunk = offset / item.chunk_size;
        let last_chunk = (end - 1) / item.chunk_size;
        for chunk_index in first_chunk..=last_chunk {
            self.check_token(cancel)?;
            let plain_len = chunk_plaintext_len(item.size, item.chunk_size, chunk_index)?;
            let final_flag = chunk_final_flag(item.size, item.chunk_size, chunk_index)?;
            let chunk = item
                .chunks
                .get(chunk_index as usize)
                .ok_or(VaultError::MalformedManifest)?;
            let expected_blob_len_u64 = chunk
                .ciphertext_len
                .checked_add(NONCE_BYTES as u64)
                .ok_or(VaultError::MalformedChunk)?;
            let expected_blob_len =
                usize::try_from(expected_blob_len_u64).map_err(|_| VaultError::MalformedChunk)?;
            let blob = state.adapter.get_chunk(&chunk.blob_id, expected_blob_len)?;
            let file_key = FileKey::from_bytes(&item.file_key);
            let plain = open_chunk(
                &vault_id,
                &item.file_id,
                &file_key,
                chunk_index,
                final_flag,
                plain_len,
                &chunk.blob_sha256,
                &blob,
            )?;
            let chunk_start = chunk_index
                .checked_mul(item.chunk_size)
                .ok_or(VaultError::MalformedChunk)?;
            let slice_start = offset.saturating_sub(chunk_start);
            let chunk_end = chunk_start
                .checked_add(plain_len)
                .ok_or(VaultError::MalformedChunk)?;
            let slice_end = end.min(chunk_end).saturating_sub(chunk_start);
            let start_usize =
                usize::try_from(slice_start).map_err(|_| VaultError::MalformedChunk)?;
            let end_usize = usize::try_from(slice_end).map_err(|_| VaultError::MalformedChunk)?;
            let slice = plain
                .get(start_usize..end_usize)
                .ok_or(VaultError::MalformedChunk)?;
            output.extend_from_slice(slice);
        }
        if output.len() != result_len {
            return Err(VaultError::MalformedChunk);
        }
        Ok(output)
    }

    /// Read and authenticate an item's thumbnail, if present.
    pub fn read_thumbnail(
        &self,
        file_id: [u8; 16],
        cancel: &CancellationToken,
    ) -> Result<Option<(ThumbnailFormat, Zeroizing<Vec<u8>>)>> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        self.check_token(cancel)?;
        let item = state
            .manifest
            .items
            .iter()
            .find(|i| i.file_id == file_id)
            .ok_or(VaultError::NotFound)?;
        let Some(thumb) = &item.thumbnail else {
            return Ok(None);
        };
        let expected_blob_len_u64 = thumb
            .ciphertext_len
            .checked_add(NONCE_BYTES as u64)
            .ok_or(VaultError::MalformedChunk)?;
        let expected_blob_len =
            usize::try_from(expected_blob_len_u64).map_err(|_| VaultError::MalformedChunk)?;
        let blob = state.adapter.get_chunk(&thumb.blob_id, expected_blob_len)?;
        let vault_id = *state.header.header().vault_id();
        let plain = open_thumbnail_blob(&vault_id, &item.file_id, thumb, &blob)?;
        Ok(Some((thumb.format, plain)))
    }

    /// Set or replace an item's thumbnail. Encrypts and stores a new
    /// thumbnail blob, verifies it by reading back and opening it, then
    /// commits one manifest batch. The replaced thumbnail blob is unlinked
    /// after the manifest commit succeeds; if unlinking fails, orphan GC
    /// quarantines it later.
    pub fn set_thumbnail(
        &self,
        file_id: [u8; 16],
        input: &ThumbnailInput,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        if input.plaintext.is_empty() || input.plaintext.len() > MAX_THUMBNAIL_PLAINTEXT {
            return Err(VaultError::MalformedChunk);
        }
        let old_blob = state
            .manifest
            .items
            .iter()
            .find(|item| item.file_id == file_id)
            .ok_or(VaultError::NotFound)?
            .thumbnail
            .as_ref()
            .map(|thumb| thumb.blob_id);
        let vault_id = *state.header.header().vault_id();
        let (thumb, blob) = seal_thumbnail_blob(&vault_id, &file_id, input)?;
        let new_blob_id = thumb.blob_id;

        let staged = (|| -> Result<()> {
            state.adapter.put_chunk(&new_blob_id, &blob)?;
            let readback = state.adapter.get_chunk(&new_blob_id, blob.len())?;
            let actual_hash = aead::sha256(&readback);
            if !aead::sha256_matches(&thumb.blob_sha256, &actual_hash) {
                return Err(VaultError::BlobHashMismatch);
            }
            let plain = open_thumbnail_blob(&vault_id, &file_id, &thumb, &readback)?;
            if plain.len() as u64 != thumb.plaintext_len {
                return Err(VaultError::MalformedChunk);
            }
            drop(plain);
            Ok(())
        })();
        if let Err(e) = staged {
            cleanup_blobs(&state.adapter, &state.manifest, &[new_blob_id]);
            return Err(e);
        }
        if let Err(e) = self.check_token(cancel) {
            cleanup_blobs(&state.adapter, &state.manifest, &[new_blob_id]);
            return Err(e);
        }

        let mut next = state.manifest.clone();
        let target = next
            .items
            .iter_mut()
            .find(|item| item.file_id == file_id)
            .ok_or(VaultError::NotFound)?;
        target.thumbnail = Some(thumb);
        if let Err(e) = commit_manifest(state, next, cancel, &self.token) {
            cleanup_blobs(&state.adapter, &state.manifest, &[new_blob_id]);
            return Err(e);
        }

        if let Some(old_blob_id) = old_blob {
            let referenced = referenced_blob_ids(&state.manifest);
            if !referenced.contains(&old_blob_id)
                && state.adapter.delete_chunk(&old_blob_id).is_ok()
            {
                let _ = state.adapter.sync_blobs();
            }
        }
        Ok(())
    }

    // ── bundle export ──────────────────────────────────────────────────

    /// Export the current header, manifest and exactly the referenced blobs
    /// as a folder, single archive or split-part directory bundle.
    ///
    /// Existing destinations are never overwritten. Each blob's required
    /// length and SHA-256 are checked before it is included. Cancellation is
    /// checked before each blob read and before durable staging commits.
    pub fn export_bundle(
        &self,
        destination: &Path,
        mode: BundleExportMode,
        cancel: &CancellationToken,
    ) -> Result<ExportReport> {
        self.export_bundle_with_progress(destination, mode, cancel, &mut |_, _| {})
    }

    /// Export a bundle and report `(completed, total)` bytes for reading blobs
    /// from the vault plus writing them to staged output. Cancellation is
    /// checked during blob reads and during bounded staging writes.
    pub fn export_bundle_with_progress(
        &self,
        destination: &Path,
        mode: BundleExportMode,
        cancel: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<ExportReport> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        self.check_token(cancel)?;

        let header_bytes = state.header.header_bytes()?;
        let vault_id = *state.header.header().vault_id();
        let manifest_bytes = {
            let cbor = Zeroizing::new(manifest_to_cbor_bytes(&state.manifest)?);
            seal_manifest_file(cbor, &vault_id, state.header.master_key().as_bytes())?
        };

        let mut expected_blob_bytes: u64 = 0;
        crate::bundle_ops::for_each_manifest_blob_ref(&state.manifest, |blob_ref| {
            let len = blob_ref.blob_len()?;
            expected_blob_bytes = expected_blob_bytes
                .checked_add(u64::try_from(len).map_err(|_| VaultError::LimitExceeded)?)
                .ok_or(VaultError::LimitExceeded)?;
            Ok(())
        })?;
        let total_work = expected_blob_bytes
            .checked_mul(2)
            .ok_or(VaultError::LimitExceeded)?;
        progress(0, total_work);

        let mut blobs: Vec<([u8; 16], Vec<u8>)> = Vec::new();
        let mut blob_bytes: u64 = 0;
        crate::bundle_ops::for_each_manifest_blob_ref(&state.manifest, |blob_ref| {
            self.check_token(cancel)?;
            let id = blob_ref.blob_id();
            let expected_len = blob_ref.blob_len()?;
            let blob = state.adapter.get_chunk(&id, expected_len)?;
            let actual = aead::sha256(&blob);
            if !aead::sha256_matches(blob_ref.blob_sha256(), &actual) {
                return Err(VaultError::BlobHashMismatch);
            }
            blob_bytes = blob_bytes
                .checked_add(blob.len() as u64)
                .ok_or(VaultError::LimitExceeded)?;
            progress(blob_bytes.min(expected_blob_bytes), total_work);
            blobs.push((id, blob));
            Ok(())
        })?;
        self.check_token(cancel)?;

        let mut check = || self.check_token(cancel);
        {
            let mut write_progress = |written: u64| {
                let completed = expected_blob_bytes
                    .saturating_add(written.min(expected_blob_bytes))
                    .min(total_work);
                progress(completed, total_work);
            };
            crate::storage::bundle::ExportBundleAdapter::write_checked_with_progress(
                destination,
                mode,
                &header_bytes,
                &manifest_bytes,
                &blobs,
                &mut check,
                &mut write_progress,
            )?;
        }
        progress(total_work, total_work);
        let kind = match mode {
            BundleExportMode::Folder => BundleKind::Folder,
            BundleExportMode::Archive => BundleKind::Archive,
            BundleExportMode::Parts { .. } => BundleKind::Parts,
        };
        Ok(ExportReport {
            kind,
            blob_count: blobs.len(),
            blob_bytes,
            generation: state.manifest.generation,
        })
    }

    // ── credential operations (header-only rewrites) ───────────────────

    /// Change the passphrase using the current passphrase. Header-only.
    pub fn change_passphrase(
        &self,
        current_passphrase: &[u8],
        new_passphrase: &[u8],
        cancel: &CancellationToken,
    ) -> Result<()> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        let new_header = state
            .header
            .header()
            .change_passphrase(current_passphrase, new_passphrase)?;
        self.check_token(cancel)?;
        commit_header(state, new_header, cancel, &self.token)
    }

    /// Set a new passphrase using only the recovery key. Header-only; the
    /// recovery slot is preserved byte-for-byte.
    pub fn reset_passphrase_with_recovery(
        &self,
        recovery: &[u8],
        new_passphrase: &[u8],
        cancel: &CancellationToken,
    ) -> Result<()> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        let new_header = state
            .header
            .header()
            .reset_passphrase_with_recovery(recovery, new_passphrase)?;
        self.check_token(cancel)?;
        commit_header(state, new_header, cancel, &self.token)
    }

    /// Rotate the recovery key authorized by a passphrase or recovery key.
    /// `confirm_mnemonic` receives the new mnemonic once; returning false
    /// cancels before any header bytes are written.
    pub fn rotate_recovery(
        &self,
        credential: HeaderCredential<'_>,
        confirm_mnemonic: impl FnOnce(&str) -> bool,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let mut guard = self.state_guard()?;
        let state = guard.as_mut().ok_or(VaultError::Locked)?;
        ensure_writable(state)?;
        self.check_token(cancel)?;
        let token = self.token.clone();
        let op_cancel = cancel.clone();
        let new_header = state
            .header
            .header()
            .rotate_recovery(credential, |mnemonic| {
                if token.is_cancelled() || op_cancel.is_cancelled() {
                    return false;
                }
                confirm_mnemonic(mnemonic)
            })?;
        self.check_token(cancel)?;
        commit_header(state, new_header, cancel, &self.token)
    }

    // ── orphan quarantine ──────────────────────────────────────────────

    /// Move unreferenced regular blobs into `quarantine/`. Only runs after
    /// authentication, under the session lock, and never in read-only mode.
    pub fn garbage_collect(&self, cancel: &CancellationToken) -> Result<GcReport> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        ensure_writable_ref(state)?;
        self.check_token(cancel)?;

        // Refuse to do any moves if quarantine exists as a non-directory or
        // symlink, even when there are currently no orphan blobs.
        let _ = state.adapter.quarantine_report()?;

        let referenced = referenced_blob_ids(&state.manifest);
        let mut orphans: Vec<[u8; 16]> = Vec::new();
        let mut unexpected_entries = 0usize;
        state.adapter.list_chunks(&mut |entry| {
            self.check_token(cancel)?;
            match entry {
                BlobEntry::Blob(id) => {
                    if !referenced.contains(&id) {
                        orphans.push(id);
                    }
                }
                BlobEntry::Symlink
                | BlobEntry::Directory
                | BlobEntry::NonRegular
                | BlobEntry::WrongCaseName
                | BlobEntry::UnrecognizedName => {
                    unexpected_entries += 1;
                }
            }
            Ok(())
        })?;

        self.check_token(cancel)?;
        let stale_temp_removed = state.adapter.remove_stale_temp_files()?;
        self.check_token(cancel)?;
        let mut quarantined = 0usize;
        for id in &orphans {
            self.check_token(cancel)?;
            state.adapter.quarantine_move(id)?;
            quarantined += 1;
        }
        Ok(GcReport {
            quarantined,
            unexpected_entries,
            stale_temp_removed,
        })
    }

    /// Inspect `quarantine/` without modifying it.
    pub fn quarantine_report(&self) -> Result<QuarantineReport> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        state.adapter.quarantine_report()
    }

    /// Permanently delete recognized quarantine files after explicit user
    /// confirmation matching the shown report. Refused on read-only vaults.
    pub fn purge_quarantine(
        &self,
        confirmation: QuarantinePurgeConfirmation,
        cancel: &CancellationToken,
    ) -> Result<usize> {
        let guard = self.state_guard()?;
        let state = guard.as_ref().ok_or(VaultError::Locked)?;
        ensure_writable_ref(state)?;
        self.check_token(cancel)?;
        let report = state.adapter.quarantine_report()?;
        if !confirmation.confirm_permanent
            || confirmation.expected_files != report.recognized_files
            || confirmation.expected_bytes != report.total_bytes
        {
            return Err(VaultError::Cancelled);
        }
        self.check_token(cancel)?;
        state.adapter.purge_quarantine()
    }
}

impl Item {
    fn clone_for_result(&self, renamed: bool) -> ImportedItem {
        let _ = renamed;
        ImportedItem {
            file_id: self.file_id,
            name: self.name.clone(),
            renamed,
            size: self.size,
            chunk_count: self.chunk_count,
            has_thumbnail: self.thumbnail.is_some(),
        }
    }
}

// ── helper functions ────────────────────────────────────────────────────

pub(crate) fn ensure_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => Err(VaultError::DestinationExists),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(VaultError::StorageIo),
    }
}

fn parent_dir(destination: &Path) -> Result<&Path> {
    destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(VaultError::StorageIo)
}

fn ensure_writable(state: &SessionState) -> Result<()> {
    if state.header.read_only() {
        Err(VaultError::ReadOnly)
    } else {
        Ok(())
    }
}

fn ensure_writable_ref(state: &SessionState) -> Result<()> {
    ensure_writable(state)
}

fn checkpoint_header_file(path: &Path, master: &MasterKey, expected: &[u8]) -> Result<()> {
    verify_header_file_at_path(path, master, Some(expected))
}

fn verify_header_file_at_path(
    path: &Path,
    master: &MasterKey,
    expected: Option<&[u8]>,
) -> Result<()> {
    let bytes = read_bounded_regular(path, crate::limits::MAX_HEADER_BYTES)?;
    verify_header_file_at_path_from_bytes(&bytes, master, expected)
}

fn verify_header_file_at_path_from_bytes(
    bytes: &[u8],
    master: &MasterKey,
    expected: Option<&[u8]>,
) -> Result<()> {
    if let Some(expected) = expected
        && bytes != expected
    {
        return Err(VaultError::MalformedHeader);
    }
    let header = Header::parse(bytes)?;
    header.verify_mac(master)
}

fn verify_manifest_file_at_path(
    path: &Path,
    vault_id: &[u8; 16],
    master: &MasterKey,
    expected_plaintext_hash: Option<[u8; 32]>,
    expected_bytes: Option<&[u8]>,
) -> Result<()> {
    let bytes = read_bounded_regular(path, MAX_MANIFEST_BYTES)?;
    if let Some(expected_bytes) = expected_bytes
        && bytes != expected_bytes
    {
        return Err(VaultError::MalformedManifest);
    }
    let plaintext = open_manifest_file(&bytes, vault_id, master.as_bytes())?;
    if let Some(expected_hash) = expected_plaintext_hash {
        if aead::sha256(plaintext.as_slice()) != expected_hash {
            return Err(VaultError::MalformedManifest);
        }
    } else {
        cbor_to_manifest(&plaintext)?;
    }
    Ok(())
}

fn commit_manifest(
    state: &mut SessionState,
    mut next: Manifest,
    cancel: &CancellationToken,
    session_token: &CancellationToken,
) -> Result<()> {
    ensure_writable(state)?;
    if session_token.is_cancelled() || cancel.is_cancelled() {
        return Err(VaultError::Cancelled);
    }
    next.generation = state
        .manifest
        .generation
        .checked_add(1)
        .ok_or(VaultError::MalformedManifest)?;
    // Swap the old manifest out of state before encoding `next`, so the old
    // manifest's memory is freed while the new manifest is encoded, sealed and
    // written. It is restored on failure and replaced on success.
    let old = std::mem::replace(
        &mut state.manifest,
        Manifest {
            schema_version: 1,
            generation: 0,
            folders: Vec::new(),
            items: Vec::new(),
        },
    );
    let cbor = Zeroizing::new(manifest_to_cbor_bytes(&next)?);
    let vault_id = state.header.header().vault_id();
    let sealed = seal_manifest_file(cbor, vault_id, state.header.master_key().as_bytes())?;
    if session_token.is_cancelled() || cancel.is_cancelled() {
        // Restore the old manifest before returning.
        state.manifest = old;
        return Err(VaultError::Cancelled);
    }
    let result = {
        let adapter = &state.adapter;
        adapter.write_manifest(&sealed, |path| {
            let bytes = read_bounded_regular(path, MAX_MANIFEST_BYTES)?;
            if bytes != sealed {
                return Err(VaultError::MalformedManifest);
            }
            Ok(())
        })
    };
    match result {
        Ok(()) => {
            state.manifest = next;
            drop(old);
            // Decode and validate the committed manifest from disk now that the
            // old manifest has been replaced; this avoids holding both the old
            // manifest and the plaintext decode simultaneously.
            let disk = state.adapter.read_manifest()?;
            let plaintext = open_manifest_file(
                &disk,
                state.header.header().vault_id(),
                state.header.master_key().as_bytes(),
            )?;
            cbor_to_manifest(&plaintext)?;
            Ok(())
        }
        Err(e) => {
            // If the rename already made the new manifest visible and only a
            // later directory fsync failed, update in-memory state so callers
            // never treat committed blobs as uncommitted. Compare sealed bytes
            // directly to avoid allocating a plaintext buffer here.
            if let Ok(disk) = state.adapter.read_manifest()
                && disk == sealed
            {
                state.manifest = next;
                drop(old);
            } else {
                state.manifest = old;
            }
            Err(e)
        }
    }
}

fn commit_header(
    state: &mut SessionState,
    next: Header,
    cancel: &CancellationToken,
    session_token: &CancellationToken,
) -> Result<()> {
    ensure_writable(state)?;
    if session_token.is_cancelled() || cancel.is_cancelled() {
        return Err(VaultError::Cancelled);
    }
    let bytes = next.to_bytes()?;
    let expected = next.to_bytes()?;
    let result = {
        let adapter = &state.adapter;
        let key = state.header.master_key();
        adapter.write_header(&bytes, |path| checkpoint_header_file(path, key, &bytes))
    };
    if result.is_ok() {
        state.header.replace_header(next)?;
        return Ok(());
    }
    // If the rename landed before a later directory fsync failure, keep
    // in-memory state aligned with disk and still report the error.
    if let Ok(disk) = state.adapter.read_header()
        && disk == expected
        && Header::parse(&disk)
            .and_then(|parsed| parsed.verify_mac(state.header.master_key()))
            .is_ok()
    {
        state.header.replace_header(next)?;
    }
    result
}

fn ensure_folder_exists(manifest: &Manifest, folder_id: Option<[u8; 16]>) -> Result<()> {
    if let Some(id) = folder_id
        && !manifest.folders.iter().any(|f| f.folder_id == id)
    {
        return Err(VaultError::NotFound);
    }
    Ok(())
}

fn unique_id_for(manifest: &Manifest) -> Result<[u8; 16]> {
    for _ in 0..16 {
        let id = random_id()?;
        let folder_clash = manifest.folders.iter().any(|f| f.folder_id == id);
        let item_clash = manifest.items.iter().any(|i| i.file_id == id);
        if !folder_clash && !item_clash {
            return Ok(id);
        }
    }
    Err(VaultError::RandomnessUnavailable)
}

fn insert_folder_sorted(manifest: &mut Manifest, folder: Folder) -> Result<()> {
    match manifest
        .folders
        .binary_search_by(|f| f.folder_id.cmp(&folder.folder_id))
    {
        Ok(_) => Err(VaultError::MalformedManifest),
        Err(pos) => {
            manifest.folders.insert(pos, folder);
            Ok(())
        }
    }
}

fn insert_item_sorted(manifest: &mut Manifest, item: Item) -> Result<()> {
    match manifest
        .items
        .binary_search_by(|i| i.file_id.cmp(&item.file_id))
    {
        Ok(_) => Err(VaultError::MalformedManifest),
        Err(pos) => {
            manifest.items.insert(pos, item);
            Ok(())
        }
    }
}

fn precheck_item(
    state: &SessionState,
    pending_items: &[Item],
    metadata: &ItemMetadata,
    max_items: usize,
) -> Result<()> {
    let _ = state;
    ensure_folder_exists(&state.manifest, metadata.folder_id)?;
    if state.manifest.items.len() + pending_items.len() >= max_items {
        return Err(VaultError::LimitExceeded);
    }
    let chunk_size = metadata.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
    validate_item_metadata(
        &metadata.mime,
        metadata.kind,
        metadata.duration_ms,
        chunk_size,
    )?;
    if let Some(thumb) = &metadata.thumbnail
        && (thumb.plaintext.is_empty() || thumb.plaintext.len() > MAX_THUMBNAIL_PLAINTEXT)
    {
        return Err(VaultError::MalformedChunk);
    }
    crate::manifest::naming::validate_name(&metadata.name)?;
    Ok(())
}

fn allocate_item_identity(
    state: &SessionState,
    folder_id: Option<[u8; 16]>,
    wanted_name: &str,
    pending_items: &[Item],
) -> Result<([u8; 16], String, bool)> {
    let occupied: BTreeSet<String> = state
        .manifest
        .items
        .iter()
        .chain(pending_items.iter())
        .filter(|i| i.folder_id == folder_id)
        .map(|i| i.name.clone())
        .collect();
    let name = allocate_name(NameKind::Item, wanted_name, &occupied)?;
    let renamed = name != wanted_name;
    let file_id = unique_id_for_extended(&state.manifest, pending_items)?;
    Ok((file_id, name, renamed))
}

/// Like [`unique_id_for`] but also checks IDs against pending (not yet
/// committed) items.
fn unique_id_for_extended(manifest: &Manifest, pending_items: &[Item]) -> Result<[u8; 16]> {
    for _ in 0..16 {
        let id = random_id()?;
        let folder_clash = manifest.folders.iter().any(|f| f.folder_id == id);
        let item_clash = manifest
            .items
            .iter()
            .chain(pending_items.iter())
            .any(|i| i.file_id == id);
        if !folder_clash && !item_clash {
            return Ok(id);
        }
    }
    Err(VaultError::RandomnessUnavailable)
}

fn insert_item_sorted_pending(pending_items: &mut Vec<Item>, item: Item) -> Result<()> {
    match pending_items.binary_search_by(|i| i.file_id.cmp(&item.file_id)) {
        Ok(_) => Err(VaultError::MalformedManifest),
        Err(pos) => {
            pending_items.insert(pos, item);
            Ok(())
        }
    }
}

fn restore_manifest_after_failed_batch(
    mut manifest: Manifest,
    generation: u64,
    pending_file_ids: &[[u8; 16]],
) -> Manifest {
    for id in pending_file_ids {
        if let Ok(pos) = manifest.items.binary_search_by(|i| i.file_id.cmp(id)) {
            manifest.items.remove(pos);
        }
    }
    manifest.generation = generation;
    manifest
}

#[allow(clippy::too_many_arguments)]
fn stage_item(
    vault_id: &[u8; 16],
    adapter: &LocalVaultAdapter,
    file_id: [u8; 16],
    name: &str,
    metadata: &ItemMetadata,
    reader: &mut dyn Read,
    session_token: &CancellationToken,
    cancel: &CancellationToken,
    item_ids: &mut Vec<[u8; 16]>,
    item_bytes: &mut u64,
    progress: &mut dyn FnMut(u64),
) -> Result<Item> {
    let chunk_size = metadata.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
    validate_item_metadata(
        &metadata.mime,
        metadata.kind,
        metadata.duration_ms,
        chunk_size,
    )?;
    crate::manifest::naming::validate_name(name)?;
    if let Some(thumb) = &metadata.thumbnail
        && (thumb.plaintext.is_empty() || thumb.plaintext.len() > MAX_THUMBNAIL_PLAINTEXT)
    {
        return Err(VaultError::MalformedChunk);
    }

    let file_key = FileKey::generate()?;
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut size: u64 = 0;
    let mut chunk_index: u64 = 0;
    let mut pending_byte: Option<u8> = None;
    let mut read_bytes: u64 = 0;

    loop {
        if session_token.is_cancelled() || cancel.is_cancelled() {
            return Err(VaultError::Cancelled);
        }
        let mut buffer: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        if let Some(byte) = pending_byte.take() {
            buffer.push(byte);
        }
        while (buffer.len() as u64) < chunk_size {
            if session_token.is_cancelled() || cancel.is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            let want = usize::try_from(chunk_size - buffer.len() as u64)
                .map_err(|_| VaultError::MalformedChunk)?;
            let start = buffer.len();
            let step = want.min(65_536);
            buffer.resize(start + step, 0);
            match reader.read(&mut buffer[start..]) {
                Ok(0) => {
                    buffer.truncate(start);
                    break;
                }
                Ok(n) => {
                    buffer.truncate(start + n);
                    read_bytes = read_bytes
                        .checked_add(u64::try_from(n).map_err(|_| VaultError::LimitExceeded)?)
                        .ok_or(VaultError::LimitExceeded)?;
                    progress(read_bytes);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    buffer.truncate(start);
                }
                Err(_) => return Err(VaultError::StorageIo),
            }
        }
        if buffer.is_empty() {
            break;
        }
        let final_flag = if (buffer.len() as u64) < chunk_size {
            true
        } else {
            let mut probe = [0u8; 1];
            loop {
                match reader.read(&mut probe) {
                    Ok(0) => break true,
                    Ok(_) => {
                        read_bytes = read_bytes.checked_add(1).ok_or(VaultError::LimitExceeded)?;
                        progress(read_bytes);
                        pending_byte = Some(probe[0]);
                        break false;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(VaultError::StorageIo),
                }
            }
        };
        if session_token.is_cancelled() || cancel.is_cancelled() {
            return Err(VaultError::Cancelled);
        }
        let plaintext_len = u64::try_from(buffer.len()).map_err(|_| VaultError::MalformedChunk)?;
        let sealed = seal_chunk(
            vault_id,
            &file_id,
            &file_key,
            chunk_index,
            final_flag,
            &buffer,
        )?;
        adapter.put_chunk(&sealed.blob_id, &sealed.blob)?;
        item_ids.push(sealed.blob_id);
        *item_bytes = item_bytes
            .checked_add(u64::try_from(sealed.blob.len()).map_err(|_| VaultError::LimitExceeded)?)
            .ok_or(VaultError::LimitExceeded)?;

        let readback = adapter.get_chunk(&sealed.blob_id, sealed.blob.len())?;
        let actual_hash = aead::sha256(&readback);
        if !aead::sha256_matches(&sealed.blob_sha256, &actual_hash) {
            return Err(VaultError::BlobHashMismatch);
        }
        let verified_plain = open_chunk(
            vault_id,
            &file_id,
            &file_key,
            chunk_index,
            final_flag,
            plaintext_len,
            &sealed.blob_sha256,
            &readback,
        )?;
        if verified_plain.len() as u64 != plaintext_len {
            return Err(VaultError::MalformedChunk);
        }
        drop(verified_plain);
        drop(buffer);

        chunks.push(Chunk {
            blob_id: sealed.blob_id,
            ciphertext_len: sealed.ciphertext_len,
            blob_sha256: sealed.blob_sha256,
        });
        size = size
            .checked_add(plaintext_len)
            .ok_or(VaultError::LimitExceeded)?;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(VaultError::LimitExceeded)?;
        if chunk_index > MAX_CHUNKS_PER_ITEM {
            return Err(VaultError::LimitExceeded);
        }
        if final_flag {
            break;
        }
    }

    let thumbnail = match &metadata.thumbnail {
        Some(input) => {
            if session_token.is_cancelled() || cancel.is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            let (thumb, blob) = seal_thumbnail_blob(vault_id, &file_id, input)?;
            adapter.put_chunk(&thumb.blob_id, &blob)?;
            item_ids.push(thumb.blob_id);
            *item_bytes = item_bytes
                .checked_add(u64::try_from(blob.len()).map_err(|_| VaultError::LimitExceeded)?)
                .ok_or(VaultError::LimitExceeded)?;
            let readback = adapter.get_chunk(&thumb.blob_id, blob.len())?;
            let actual_hash = aead::sha256(&readback);
            if !aead::sha256_matches(&thumb.blob_sha256, &actual_hash) {
                return Err(VaultError::BlobHashMismatch);
            }
            let plain = open_thumbnail_blob(vault_id, &file_id, &thumb, &readback)?;
            if plain.len() as u64 != thumb.plaintext_len {
                return Err(VaultError::MalformedChunk);
            }
            drop(plain);
            Some(thumb)
        }
        None => None,
    };

    Ok(Item {
        file_id,
        folder_id: metadata.folder_id,
        name: name.to_string(),
        mime: metadata.mime.clone(),
        kind: metadata.kind,
        size,
        chunk_size,
        chunk_count: chunks.len() as u64,
        chunks,
        file_key: *file_key.as_bytes(),
        scrub: metadata.scrub,
        duration_ms: metadata.duration_ms,
        thumbnail,
    })
}

fn seal_thumbnail_blob(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    input: &ThumbnailInput,
) -> Result<(Thumbnail, Vec<u8>)> {
    if input.plaintext.is_empty() || input.plaintext.len() > MAX_THUMBNAIL_PLAINTEXT {
        return Err(VaultError::MalformedChunk);
    }
    let plaintext_len_u32 =
        u32::try_from(input.plaintext.len()).map_err(|_| VaultError::MalformedChunk)?;
    let format_byte = input.format as u8;
    let aad = thumbnail_aad(vault_id, file_id, plaintext_len_u32, format_byte)?;
    let key = ThumbKey::generate()?;
    let nonce = random_bytes::<NONCE_BYTES>()?;
    let ciphertext = aead::seal(key.as_bytes(), &nonce, &input.plaintext, &aad)?;
    let ciphertext_len = u64::try_from(ciphertext.len()).map_err(|_| VaultError::LimitExceeded)?;
    let expected_ct = u64::try_from(input.plaintext.len())
        .map_err(|_| VaultError::LimitExceeded)?
        .checked_add(16)
        .ok_or(VaultError::LimitExceeded)?;
    if ciphertext_len != expected_ct {
        return Err(VaultError::EncryptionFailed);
    }
    let mut blob = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    let blob_id = random_id()?;
    let blob_sha256 = aead::sha256(&blob);
    let thumb = Thumbnail {
        blob_id,
        format: input.format,
        plaintext_len: input.plaintext.len() as u64,
        ciphertext_len,
        blob_sha256,
        key,
    };
    Ok((thumb, blob))
}

pub(crate) fn open_thumbnail_blob(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    thumb: &Thumbnail,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let expected_len = thumb
        .ciphertext_len
        .checked_add(NONCE_BYTES as u64)
        .ok_or(VaultError::MalformedChunk)?;
    let expected_len_usize =
        usize::try_from(expected_len).map_err(|_| VaultError::MalformedChunk)?;
    if blob.len() != expected_len_usize {
        return Err(VaultError::MalformedChunk);
    }
    let actual_hash = aead::sha256(blob);
    if !aead::sha256_matches(&thumb.blob_sha256, &actual_hash) {
        return Err(VaultError::BlobHashMismatch);
    }
    let (nonce_bytes, ciphertext) = blob
        .split_at_checked(NONCE_BYTES)
        .ok_or(VaultError::MalformedChunk)?;
    let nonce: [u8; NONCE_BYTES] = nonce_bytes
        .try_into()
        .map_err(|_| VaultError::MalformedChunk)?;
    let plaintext_len_u32 =
        u32::try_from(thumb.plaintext_len).map_err(|_| VaultError::MalformedChunk)?;
    let aad = thumbnail_aad(vault_id, file_id, plaintext_len_u32, thumb.format as u8)?;
    let plaintext = aead::open(thumb.key.as_bytes(), &nonce, ciphertext, &aad)?;
    if plaintext.len() as u64 != thumb.plaintext_len {
        return Err(VaultError::MalformedChunk);
    }
    Ok(plaintext)
}

fn cleanup_blobs(adapter: &LocalVaultAdapter, manifest: &Manifest, ids: &[[u8; 16]]) {
    if ids.is_empty() {
        return;
    }
    // Never remove a blob referenced by the current authenticated manifest:
    // a commit can land (rename) before a directory fsync error is reported.
    let referenced = referenced_blob_ids(manifest);
    let mut any = false;
    for id in ids {
        if referenced.contains(id) {
            continue;
        }
        if adapter.delete_chunk(id).is_ok() {
            any = true;
        }
    }
    if any {
        let _ = adapter.sync_blobs();
    }
}

fn referenced_blob_ids(manifest: &Manifest) -> BTreeSet<[u8; 16]> {
    let mut ids = BTreeSet::new();
    for item in &manifest.items {
        for chunk in &item.chunks {
            ids.insert(chunk.blob_id);
        }
        if let Some(thumb) = &item.thumbnail {
            ids.insert(thumb.blob_id);
        }
    }
    ids
}

fn encoded_item_growth(item: &Item) -> Result<usize> {
    // Conservative incremental growth estimate: full item encoding plus 16
    // bytes of map/array framing slack.
    let bytes = crate::manifest::cbor::encoded_item_len(item)?;
    bytes.checked_add(16).ok_or(VaultError::LimitExceeded)
}
