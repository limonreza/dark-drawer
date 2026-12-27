#![forbid(unsafe_code)]

//! Bundle source handling, full verification, quick verification and
//! new-vault import (`FORMAT.md` section 8, `docs/ARCHITECTURE.md` section 5.6).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::cancel::CancellationToken;
use crate::crypto::aead;
use crate::crypto::keys::FileKey;
use crate::error::{Result, VaultError};
use crate::format::bundle::{assemble_selected_parts, parse_archive};
use crate::format::chunk::{chunk_final_flag, chunk_plaintext_len, open_chunk};
use crate::format::header::Header;
use crate::limits::{MAX_HEADER_BYTES, MAX_MANIFEST_BYTES, NONCE_BYTES};
use crate::manifest::cbor::cbor_to_manifest;
use crate::manifest::envelope::{open_manifest_file, validate_manifest_framing};
use crate::manifest::schema::{Chunk, Item, Manifest, Thumbnail};
use crate::session::{Credential, UnlockedVault, ensure_absent, open_thumbnail_blob};
use crate::storage::adapter::{
    LocalVaultAdapter, create_staging_dir, open_regular_nofollow, read_bounded_regular,
};
use crate::storage::bundle::{FolderBundleSource, OwnedArchive};

/// Constant label included with every quick-verification result.
pub const QUICK_VERIFY_LABEL: &str = "NOT TAMPER-PROOF AND NOT UNLOCKED: quick verification only checks structural framing and unkeyed hashes. It cannot decrypt or validate the manifest, cannot establish authenticity, and does not show that the bundle is restorable.";

/// Physical form of a bundle source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    /// Folder bundle (`header.drg`, `manifest.drg`, `blobs/`).
    Folder,
    /// One `0x03` archive.
    Archive,
    /// User-selected `0x04` split parts.
    Parts,
}

/// Explicit bundle source supplied to import or verify.
#[derive(Clone, Copy)]
pub enum BundleSource<'a> {
    /// A folder bundle root.
    Folder(&'a Path),
    /// One single-file archive read from a path.
    ArchivePath(&'a Path),
    /// One single-file archive already in memory.
    ArchiveBytes(&'a [u8]),
    /// Explicitly selected part files. Names and paths are never consulted.
    SelectedParts(&'a [&'a [u8]]),
}

impl core::fmt::Debug for BundleSource<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Folder(_) => f.write_str("BundleSource::Folder([REDACTED])"),
            Self::ArchivePath(_) => f.write_str("BundleSource::ArchivePath([REDACTED])"),
            Self::ArchiveBytes(bytes) => f
                .debug_struct("BundleSource::ArchiveBytes")
                .field("len", &bytes.len())
                .finish(),
            Self::SelectedParts(parts) => f
                .debug_struct("BundleSource::SelectedParts")
                .field("count", &parts.len())
                .finish(),
        }
    }
}

/// Result of quick (unauthenticated) bundle verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickVerifyReport {
    /// Source form checked.
    pub kind: BundleKind,
    /// Bundle ID for archive/parts; absent for folder bundles.
    pub bundle_id: Option<[u8; 16]>,
    /// Vault ID if the clear header parsed.
    pub vault_id: Option<[u8; 16]>,
    /// Always the "not tamper-proof, not unlocked" warning.
    pub label: &'static str,
}

/// Result of full credential-requiring bundle verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullVerifyReport {
    /// Source form checked.
    pub kind: BundleKind,
    /// Bundle ID for archive/parts; absent for folder bundles.
    pub bundle_id: Option<[u8; 16]>,
    /// Vault ID from the authenticated header.
    pub vault_id: [u8; 16],
    /// Authenticated manifest generation (diagnostic only).
    pub generation: u64,
    /// Number of folders.
    pub folders: usize,
    /// Number of items.
    pub items: usize,
    /// Number of referenced blobs verified.
    pub blobs: usize,
    /// Whether the header contains unsupported slots and the vault would be
    /// read-only.
    pub read_only: bool,
}

/// Result of importing a bundle as a new vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBundleReport {
    /// Source form imported.
    pub kind: BundleKind,
    /// Bundle ID for archive/parts; absent for folder bundles.
    pub bundle_id: Option<[u8; 16]>,
    /// Preserved vault ID.
    pub vault_id: [u8; 16],
    /// Preserved manifest generation.
    pub generation: u64,
    /// Number of folders imported.
    pub folders: usize,
    /// Number of items imported.
    pub items: usize,
    /// Number of blobs imported.
    pub blobs: usize,
}

/// A referenced manifest blob.
pub(crate) enum ManifestBlobRef<'a> {
    /// A media chunk.
    Chunk {
        /// Owning item.
        item: &'a Item,
        /// Zero-based chunk index.
        index: u64,
        /// Chunk metadata.
        chunk: &'a Chunk,
    },
    /// An item thumbnail.
    Thumbnail {
        /// Owning item.
        item: &'a Item,
        /// Thumbnail metadata.
        thumb: &'a Thumbnail,
    },
}

impl ManifestBlobRef<'_> {
    pub(crate) fn blob_id(&self) -> [u8; 16] {
        match self {
            Self::Chunk { chunk, .. } => chunk.blob_id,
            Self::Thumbnail { thumb, .. } => thumb.blob_id,
        }
    }

    pub(crate) fn ciphertext_len(&self) -> u64 {
        match self {
            Self::Chunk { chunk, .. } => chunk.ciphertext_len,
            Self::Thumbnail { thumb, .. } => thumb.ciphertext_len,
        }
    }

    pub(crate) fn blob_sha256(&self) -> &[u8; 32] {
        match self {
            Self::Chunk { chunk, .. } => &chunk.blob_sha256,
            Self::Thumbnail { thumb, .. } => &thumb.blob_sha256,
        }
    }

    pub(crate) fn blob_len(&self) -> Result<usize> {
        let len = self
            .ciphertext_len()
            .checked_add(NONCE_BYTES as u64)
            .ok_or(VaultError::LimitExceeded)?;
        usize::try_from(len).map_err(|_| VaultError::LimitExceeded)
    }

    /// Verify length, hash and AEAD, immediately dropping zeroized plaintext.
    pub(crate) fn verify_and_zeroize(&self, vault_id: &[u8; 16], blob: &[u8]) -> Result<()> {
        let expected_blob_len = self.blob_len()?;
        if blob.len() != expected_blob_len {
            return Err(VaultError::MalformedChunk);
        }
        let actual = aead::sha256(blob);
        if !aead::sha256_matches(self.blob_sha256(), &actual) {
            return Err(VaultError::BlobHashMismatch);
        }
        match self {
            Self::Chunk { item, index, chunk } => {
                let plaintext_len = chunk_plaintext_len(item.size, item.chunk_size, *index)?;
                let final_flag = chunk_final_flag(item.size, item.chunk_size, *index)?;
                let file_key = FileKey::from_bytes(item.file_key);
                let plain = open_chunk(
                    vault_id,
                    &item.file_id,
                    &file_key,
                    *index,
                    final_flag,
                    plaintext_len,
                    &chunk.blob_sha256,
                    blob,
                )?;
                if plain.len() as u64 != plaintext_len {
                    return Err(VaultError::MalformedChunk);
                }
                drop(plain);
            }
            Self::Thumbnail { item, thumb } => {
                let plain = open_thumbnail_blob(vault_id, &item.file_id, thumb, blob)?;
                if plain.len() as u64 != thumb.plaintext_len {
                    return Err(VaultError::MalformedChunk);
                }
                drop(plain);
            }
        }
        Ok(())
    }
}

/// Visit every referenced chunk and thumbnail in manifest order.
pub(crate) fn for_each_manifest_blob_ref<F>(manifest: &Manifest, mut visit: F) -> Result<()>
where
    F: FnMut(&ManifestBlobRef<'_>) -> Result<()>,
{
    for item in &manifest.items {
        for (index, chunk) in item.chunks.iter().enumerate() {
            let index = u64::try_from(index).map_err(|_| VaultError::MalformedManifest)?;
            visit(&ManifestBlobRef::Chunk { item, index, chunk })?;
        }
        if let Some(thumb) = &item.thumbnail {
            visit(&ManifestBlobRef::Thumbnail { item, thumb })?;
        }
    }
    Ok(())
}

enum BlobOrigin {
    Folder(FolderBundleSource),
    Archive(OwnedArchive),
}

impl BlobOrigin {
    fn blob_ids(&self) -> Vec<[u8; 16]> {
        match self {
            Self::Folder(folder) => folder.blob_ids().to_vec(),
            Self::Archive(archive) => archive.blobs.iter().map(|b| b.blob_id).collect(),
        }
    }

    fn read_blob(&self, blob_id: &[u8; 16], expected_len: usize) -> Result<Vec<u8>> {
        match self {
            Self::Folder(folder) => folder.read_blob(blob_id, expected_len),
            Self::Archive(archive) => {
                let blob = archive.blob(blob_id).ok_or(VaultError::MissingBlob)?;
                if blob.blob.len() != expected_len {
                    return Err(VaultError::MalformedChunk);
                }
                Ok(blob.blob.clone())
            }
        }
    }

    fn check_table(
        &self,
        blob_id: &[u8; 16],
        manifest_ct_len: u64,
        manifest_sha: &[u8; 32],
    ) -> Result<()> {
        match self {
            Self::Folder(_) => Ok(()),
            Self::Archive(archive) => {
                let blob = archive.blob(blob_id).ok_or(VaultError::MissingBlob)?;
                if blob.ciphertext_len != manifest_ct_len {
                    return Err(VaultError::MalformedBundle);
                }
                if &blob.blob_sha256 != manifest_sha {
                    return Err(VaultError::BlobHashMismatch);
                }
                Ok(())
            }
        }
    }
}

struct ParsedBundle {
    kind: BundleKind,
    bundle_id: Option<[u8; 16]>,
    header_bytes: Vec<u8>,
    manifest_bytes: Vec<u8>,
    origin: BlobOrigin,
}

struct AuthenticatedBundle {
    unlocked: crate::format::header::UnlockedHeader,
    manifest: Manifest,
}

fn read_archive_path(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_regular_nofollow(path).map_err(|_| VaultError::StorageIo)?;
    let meta = file.metadata().map_err(|_| VaultError::StorageIo)?;
    if !meta.file_type().is_file() {
        return Err(VaultError::MalformedBundle);
    }
    let declared_len = meta.len();
    let len = usize::try_from(declared_len).map_err(|_| VaultError::LimitExceeded)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| VaultError::LimitExceeded)?;
    // Read at most declared_len + 1 so a file that grows concurrently cannot
    // force unbounded allocation; parse_archive rejects any length mismatch.
    let mut limited = (&mut file).take(declared_len.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| VaultError::StorageIo)?;
    if bytes.len() as u64 != declared_len {
        return Err(VaultError::MalformedBundle);
    }
    Ok(bytes)
}

fn selection_error(selection: &crate::format::bundle::PartSelection) -> VaultError {
    use crate::format::bundle::PartSelectionIssue;
    if selection
        .issues
        .iter()
        .any(|issue| matches!(issue, PartSelectionIssue::UnsupportedVersion { .. }))
    {
        return VaultError::UpdateRequired;
    }
    let only_damaged = !selection.issues.is_empty()
        && selection.issues.iter().all(|issue| {
            matches!(
                issue,
                PartSelectionIssue::Damaged { .. }
                    | PartSelectionIssue::ArchiveLengthMismatch { .. }
            )
        });
    if only_damaged {
        VaultError::DamagedBundlePart
    } else {
        VaultError::InvalidPartSelection
    }
}

fn load_source(source: BundleSource<'_>) -> Result<ParsedBundle> {
    match source {
        BundleSource::Folder(path) => {
            let folder = FolderBundleSource::open(path)?;
            let header_bytes = folder.header_bytes().to_vec();
            let manifest_bytes = folder.manifest_bytes().to_vec();
            Ok(ParsedBundle {
                kind: BundleKind::Folder,
                bundle_id: None,
                header_bytes,
                manifest_bytes,
                origin: BlobOrigin::Folder(folder),
            })
        }
        BundleSource::ArchivePath(path) => {
            let bytes = read_archive_path(path)?;
            let view = parse_archive(&bytes)?;
            let owned = OwnedArchive::from_view(&view);
            Ok(ParsedBundle {
                kind: BundleKind::Archive,
                bundle_id: Some(owned.bundle_id),
                header_bytes: owned.header.clone(),
                manifest_bytes: owned.manifest.clone(),
                origin: BlobOrigin::Archive(owned),
            })
        }
        BundleSource::ArchiveBytes(bytes) => {
            let view = parse_archive(bytes)?;
            let owned = OwnedArchive::from_view(&view);
            Ok(ParsedBundle {
                kind: BundleKind::Archive,
                bundle_id: Some(owned.bundle_id),
                header_bytes: owned.header.clone(),
                manifest_bytes: owned.manifest.clone(),
                origin: BlobOrigin::Archive(owned),
            })
        }
        BundleSource::SelectedParts(files) => {
            let selection = assemble_selected_parts(files);
            if !selection.is_ok() {
                return Err(selection_error(&selection));
            }
            let archive_bytes = selection
                .archive
                .as_deref()
                .ok_or(VaultError::InvalidPartSelection)?;
            let view = parse_archive(archive_bytes)?;
            let owned = OwnedArchive::from_view(&view);
            Ok(ParsedBundle {
                kind: BundleKind::Parts,
                bundle_id: Some(owned.bundle_id),
                header_bytes: owned.header.clone(),
                manifest_bytes: owned.manifest.clone(),
                origin: BlobOrigin::Archive(owned),
            })
        }
    }
}

fn check_header_clear(bytes: &[u8]) -> Result<Header> {
    Header::parse(bytes)
}

fn authenticate_and_verify(
    parsed: &ParsedBundle,
    credential: Credential<'_>,
    cancel: &CancellationToken,
) -> Result<AuthenticatedBundle> {
    cancel.check()?;
    let header = check_header_clear(&parsed.header_bytes)?;
    validate_manifest_framing(&parsed.manifest_bytes)?;
    cancel.check()?;
    let unlocked = match credential {
        Credential::Passphrase(passphrase) => header.unlock_with_passphrase(passphrase)?,
        Credential::Recovery(recovery) => header.unlock_with_recovery(recovery)?,
    };
    cancel.check()?;
    let vault_id = *unlocked.header().vault_id();
    let manifest_plain = open_manifest_file(
        &parsed.manifest_bytes,
        &vault_id,
        unlocked.master_key().as_bytes(),
    )?;
    let manifest = cbor_to_manifest(&manifest_plain)?;
    drop(manifest_plain);
    cancel.check()?;

    // The source blob set must equal the manifest's referenced set exactly.
    let source_ids_vec = parsed.origin.blob_ids();
    let source_ids: BTreeSet<[u8; 16]> = source_ids_vec.iter().copied().collect();
    if source_ids.len() != source_ids_vec.len() {
        return Err(VaultError::MalformedBundle);
    }
    let mut referenced: BTreeSet<[u8; 16]> = BTreeSet::new();
    for_each_manifest_blob_ref(&manifest, |blob_ref| {
        referenced.insert(blob_ref.blob_id());
        Ok(())
    })?;
    if referenced.difference(&source_ids).next().is_some() {
        return Err(VaultError::MissingBlob);
    }
    if source_ids.difference(&referenced).next().is_some() {
        return Err(VaultError::UnexpectedBlob);
    }

    for_each_manifest_blob_ref(&manifest, |blob_ref| {
        cancel.check()?;
        let id = blob_ref.blob_id();
        parsed
            .origin
            .check_table(&id, blob_ref.ciphertext_len(), blob_ref.blob_sha256())?;
        let expected_len = blob_ref.blob_len()?;
        let blob = parsed.origin.read_blob(&id, expected_len)?;
        blob_ref.verify_and_zeroize(&vault_id, &blob)?;
        Ok(())
    })?;
    cancel.check()?;

    Ok(AuthenticatedBundle { unlocked, manifest })
}

fn verify_header_file(
    path: &Path,
    master_key: &crate::crypto::MasterKey,
    expected: &[u8],
) -> Result<()> {
    let bytes = read_bounded_regular(path, MAX_HEADER_BYTES)?;
    if bytes != expected {
        return Err(VaultError::MalformedHeader);
    }
    let header = Header::parse(&bytes)?;
    header.verify_mac(master_key)
}

fn verify_manifest_file(
    path: &Path,
    vault_id: &[u8; 16],
    master_key: &crate::crypto::MasterKey,
    expected_bytes: &[u8],
    expected_manifest: &Manifest,
) -> Result<()> {
    let bytes = read_bounded_regular(path, MAX_MANIFEST_BYTES)?;
    if bytes != expected_bytes {
        return Err(VaultError::MalformedManifest);
    }
    validate_manifest_framing(&bytes)?;
    let plain = open_manifest_file(&bytes, vault_id, master_key.as_bytes())?;
    let decoded = cbor_to_manifest(&plain)?;
    if &decoded != expected_manifest {
        return Err(VaultError::MalformedManifest);
    }
    Ok(())
}

impl UnlockedVault {
    /// Full credential-requiring verification of a folder, archive or selected
    /// parts bundle. Writes nothing. This verifies authenticity and integrity,
    /// not freshness.
    pub fn verify_bundle_full(
        source: BundleSource<'_>,
        credential: Credential<'_>,
        cancel: &CancellationToken,
    ) -> Result<FullVerifyReport> {
        let parsed = load_source(source)?;
        let auth = authenticate_and_verify(&parsed, credential, cancel)?;
        let vault_id = *auth.unlocked.header().vault_id();
        Ok(FullVerifyReport {
            kind: parsed.kind,
            bundle_id: parsed.bundle_id,
            vault_id,
            generation: auth.manifest.generation,
            folders: auth.manifest.folders.len(),
            items: auth.manifest.items.len(),
            blobs: parsed.origin.blob_ids().len(),
            read_only: auth.unlocked.read_only(),
        })
    }

    /// Import a bundle as a complete new vault at an absent destination.
    ///
    /// The source form and exact blob set are identified structurally first,
    /// then every object and blob is authenticated (with zeroized plaintext)
    /// before any staging directory is created. Only after all checks pass is
    /// the complete vault staged, fsynced, verified by read-back and published
    /// with a no-replace rename. Existing destinations are never overwritten.
    /// The imported vault preserves its header, manifest bytes, generation and
    /// ciphertexts unchanged and is locked when this function returns.
    pub fn import_bundle(
        source: BundleSource<'_>,
        credential: Credential<'_>,
        destination: &Path,
        cancel: &CancellationToken,
    ) -> Result<ImportBundleReport> {
        cancel.check()?;
        ensure_absent(destination)?;
        let parsed = load_source(source)?;
        cancel.check()?;
        let auth = authenticate_and_verify(&parsed, credential, cancel)?;

        let vault_id = *auth.unlocked.header().vault_id();
        let master_key = auth.unlocked.master_key();
        let parent = destination.parent().ok_or(VaultError::StorageIo)?;
        cancel.check()?;
        ensure_absent(destination)?;

        let staging = create_staging_dir(parent)?;
        let staging_path = staging.path().to_path_buf();
        let adapter = LocalVaultAdapter::create_staging(&staging_path)?;

        adapter.write_header(&parsed.header_bytes, |path| {
            verify_header_file(path, master_key, &parsed.header_bytes)
        })?;
        adapter.write_manifest(&parsed.manifest_bytes, |path| {
            verify_manifest_file(
                path,
                &vault_id,
                master_key,
                &parsed.manifest_bytes,
                &auth.manifest,
            )
        })?;

        // Copy each blob into the staged vault, rechecking it against the
        // authenticated manifest in case the source changed after verification.
        for_each_manifest_blob_ref(&auth.manifest, |blob_ref| {
            cancel.check()?;
            let id = blob_ref.blob_id();
            parsed
                .origin
                .check_table(&id, blob_ref.ciphertext_len(), blob_ref.blob_sha256())?;
            let expected_len = blob_ref.blob_len()?;
            let blob = parsed.origin.read_blob(&id, expected_len)?;
            blob_ref.verify_and_zeroize(&vault_id, &blob)?;
            adapter.put_chunk(&id, &blob)
        })?;
        adapter.sync_blobs()?;
        adapter.sync_vault()?;

        // Read back and authenticate the staged header and manifest.
        let staged_header = adapter.read_header()?;
        verify_header_file_from_bytes(&staged_header, master_key, &parsed.header_bytes)?;
        let staged_manifest = adapter.read_manifest()?;
        validate_manifest_framing(&staged_manifest)?;
        let plain = open_manifest_file(&staged_manifest, &vault_id, master_key.as_bytes())?;
        let decoded = cbor_to_manifest(&plain)?;
        if staged_manifest != parsed.manifest_bytes || decoded != auth.manifest {
            return Err(VaultError::MalformedManifest);
        }
        for_each_manifest_blob_ref(&auth.manifest, |blob_ref| {
            cancel.check()?;
            let id = blob_ref.blob_id();
            let expected_len = blob_ref.blob_len()?;
            let blob = adapter.get_chunk(&id, expected_len)?;
            let actual = aead::sha256(&blob);
            if !aead::sha256_matches(blob_ref.blob_sha256(), &actual) {
                return Err(VaultError::BlobHashMismatch);
            }
            Ok(())
        })?;
        cancel.check()?;

        let kept_path = staging.keep();
        match adapter.publish_new(destination) {
            Ok(adapter) => {
                drop(adapter);
                Ok(ImportBundleReport {
                    kind: parsed.kind,
                    bundle_id: parsed.bundle_id,
                    vault_id,
                    generation: auth.manifest.generation,
                    folders: auth.manifest.folders.len(),
                    items: auth.manifest.items.len(),
                    blobs: parsed.origin.blob_ids().len(),
                })
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&kept_path);
                if e != VaultError::DestinationExists && destination.exists() {
                    let _ = fs::remove_dir_all(destination);
                }
                Err(e)
            }
        }
    }

    /// Quick verification without a credential. Never claims authenticity or
    /// restorability; the result always carries the warning label.
    pub fn verify_bundle_quick(source: BundleSource<'_>) -> Result<QuickVerifyReport> {
        let parsed = load_source(source)?;
        let header = check_header_clear(&parsed.header_bytes)?;
        validate_manifest_framing(&parsed.manifest_bytes)?;
        Ok(QuickVerifyReport {
            kind: parsed.kind,
            bundle_id: parsed.bundle_id,
            vault_id: Some(*header.vault_id()),
            label: QUICK_VERIFY_LABEL,
        })
    }
}

fn verify_header_file_from_bytes(
    bytes: &[u8],
    master_key: &crate::crypto::MasterKey,
    expected: &[u8],
) -> Result<()> {
    if bytes != expected {
        return Err(VaultError::MalformedHeader);
    }
    let header = Header::parse(bytes)?;
    header.verify_mac(master_key)
}
