#![forbid(unsafe_code)]

//! Local vault filesystem adapter.
//!
//! Implements the atomic commit primitives from `FORMAT.md` section 7.2:
//! stage temp file → fsync → read-back verify → atomic rename → directory
//! fsync. All temporary files live in the target directory with random names
//! that reveal no media name.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::AsFd;
use rustix::fs::{Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::crypto::random::fill_random;
use crate::error::{Result, VaultError};
use crate::limits::{MAX_HEADER_BYTES, MAX_MANIFEST_BYTES};

pub(crate) const HEADER_FILE: &str = "header.drg";
pub(crate) const MANIFEST_FILE: &str = "manifest.drg";
pub(crate) const LOCK_FILE: &str = ".writer.lock";
pub(crate) const BLOBS_DIR: &str = "blobs";
pub(crate) const QUARANTINE_DIR: &str = "quarantine";
pub(crate) const TEMP_PREFIX: &str = ".drgo-tmp-";
pub(crate) const STAGE_PREFIX: &str = ".drgo-stage-";

/// Test-only failure injection points for atomicity/crash tests.
///
/// The hook is thread-local so parallel tests cannot consume another test's
/// fault. Every arm is consumed by the next matching storage step.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;

    /// One atomic storage step that can be forced to fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Point {
        TempWrite,
        FileFsync,
        Verify,
        Rename,
        DirFsync,
        PublishDirFsync,
        Rollback,
    }

    thread_local! {
        static PENDING: RefCell<Vec<Point>> = const { RefCell::new(Vec::new()) };
    }

    /// Arm one failure for the current thread.
    pub fn arm(point: Point) {
        PENDING.with(|pending| pending.borrow_mut().push(point));
    }

    /// Arm several failures for the current thread (each consumed on its
    /// matching step, in any order).
    pub fn arm_sequence(points: &[Point]) {
        PENDING.with(|pending| pending.borrow_mut().extend_from_slice(points));
    }

    /// Consume the first armed failure matching `point`.
    pub fn take(point: Point) -> bool {
        PENDING.with(|pending| {
            let mut pending = pending.borrow_mut();
            if let Some(index) = pending.iter().position(|armed| *armed == point) {
                pending.remove(index);
                true
            } else {
                false
            }
        })
    }

    /// Clear any pending failure (used for test cleanup).
    pub fn clear() {
        PENDING.with(|pending| pending.borrow_mut().clear());
    }
}

#[cfg(test)]
use fault::{Point, take as take_fault};

/// One entry observed while streaming `blobs/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobEntry {
    /// A regular lowercase `<32 hex>.blob` file and its decoded ID.
    Blob([u8; 16]),
    /// A symlink was found; it was not followed.
    Symlink,
    /// A directory was found; it was not entered.
    Directory,
    /// A non-regular entry (device, socket, ...) was found.
    NonRegular,
    /// A regular file whose name is correctly shaped but not lowercase.
    WrongCaseName,
    /// Any other unrecognized entry.
    UnrecognizedName,
}

/// The eight required storage operations, object-safe for host shells/tests.
pub trait StorageAdapter {
    /// Read the header with a one-time size bound.
    fn read_header(&self) -> Result<Vec<u8>>;

    /// Stage, fsync, verify via callback, then replace `header.drg`.
    fn write_header(
        &self,
        bytes: &[u8],
        verifier: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<()>;

    /// Read the manifest with a one-time size bound.
    fn read_manifest(&self) -> Result<Vec<u8>>;

    /// Stage, fsync, verify via callback, then replace `manifest.drg`.
    fn write_manifest(
        &self,
        bytes: &[u8],
        verifier: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<()>;

    /// Store a new blob without ever overwriting an existing ID.
    fn put_chunk(&self, blob_id: &[u8; 16], blob: &[u8]) -> Result<()>;

    /// Read exactly `expected_len` bytes of a blob, never more than
    /// `expected_len + 1` bytes from disk.
    fn get_chunk(&self, blob_id: &[u8; 16], expected_len: usize) -> Result<Vec<u8>>;

    /// Unlink one named blob after the manifest no longer references it.
    /// Already-absent is success; callers sync the blobs directory per batch.
    fn delete_chunk(&self, blob_id: &[u8; 16]) -> Result<()>;

    /// Stream entries of `blobs/` to a visitor without following symlinks.
    fn list_chunks(&self, visitor: &mut dyn FnMut(BlobEntry) -> Result<()>) -> Result<()>;
}

/// The writer lock held by a `LocalVaultAdapter` for its lifetime.
#[derive(Debug)]
pub struct WriterLock {
    _file: File,
}

/// Quarantine inspection result, used before asking the user to confirm purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuarantineReport {
    /// Number of recognized regular quarantine files.
    pub recognized_files: usize,
    /// Total bytes of recognized regular quarantine files.
    pub total_bytes: u64,
    /// Entries that are not recognized regular quarantine files (kept).
    pub unexpected_entries: usize,
}

/// Local vault adapter. Every filesystem mutation of a vault goes through it.
pub struct LocalVaultAdapter {
    vault_dir: PathBuf,
    _lock: WriterLock,
    manifest_commits: AtomicU64,
}

impl LocalVaultAdapter {
    /// Open an existing vault directory and take the non-blocking exclusive
    /// writer lock. Fails with `VaultBusy` if another operation holds it.
    pub fn open(vault_dir: impl Into<PathBuf>) -> Result<Self> {
        let vault_dir = vault_dir.into();
        let meta = fs::symlink_metadata(&vault_dir).map_err(io_err)?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(VaultError::StorageIo);
        }
        let lock = take_writer_lock(&vault_dir)?;

        // Every valid vault has a real `blobs/` directory. Never follow a
        // symlink substituted for it.
        let blobs = vault_dir.join(BLOBS_DIR);
        let blobs_meta = fs::symlink_metadata(&blobs).map_err(io_err)?;
        if !blobs_meta.file_type().is_dir() || blobs_meta.file_type().is_symlink() {
            return Err(VaultError::StorageIo);
        }

        Ok(Self {
            vault_dir,
            _lock: lock,
            manifest_commits: AtomicU64::new(0),
        })
    }

    /// Create/use a staging directory as a new vault root and take its lock.
    /// The caller publishes the directory with [`Self::publish_new`].
    pub fn create_staging(staging_dir: impl Into<PathBuf>) -> Result<Self> {
        let vault_dir = staging_dir.into();
        fs::create_dir_all(&vault_dir).map_err(io_err)?;
        let lock = take_writer_lock(&vault_dir)?;
        fs::create_dir_all(vault_dir.join(BLOBS_DIR)).map_err(io_err)?;
        sync_dir(&vault_dir)?;
        Ok(Self {
            vault_dir,
            _lock: lock,
            manifest_commits: AtomicU64::new(0),
        })
    }

    /// Vault directory path.
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Number of manifest commits attempted by this adapter instance.
    #[cfg(test)]
    pub(crate) fn manifest_commit_count(&self) -> u64 {
        self.manifest_commits.load(Ordering::Relaxed)
    }

    /// Atomically publish this staged vault directory at `destination` with a
    /// no-replace rename, then fsync the destination's parent directory.
    pub fn publish_new(self, destination: impl Into<PathBuf>) -> Result<Self> {
        let destination = destination.into();
        let parent = destination
            .parent()
            .ok_or(VaultError::StorageIo)?
            .to_path_buf();
        rename_no_replace(&self.vault_dir, &destination, VaultError::DestinationExists)?;
        #[cfg(test)]
        if take_fault(Point::PublishDirFsync) {
            rollback_created(&destination)?;
            return Err(VaultError::StorageIo);
        }
        if let Err(e) = sync_dir(&parent) {
            // The rename landed and created this destination. Roll back only
            // that newly created object; a pre-existing destination never
            // reaches this point because rename is no-replace.
            rollback_created(&destination)?;
            return Err(e);
        }
        Ok(Self {
            vault_dir: destination,
            _lock: self._lock,
            manifest_commits: AtomicU64::new(self.manifest_commits.load(Ordering::Relaxed)),
        })
    }

    fn header_path(&self) -> PathBuf {
        self.vault_dir.join(HEADER_FILE)
    }

    fn manifest_path(&self) -> PathBuf {
        self.vault_dir.join(MANIFEST_FILE)
    }

    fn blobs_dir(&self) -> PathBuf {
        self.vault_dir.join(BLOBS_DIR)
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.vault_dir.join(QUARANTINE_DIR)
    }

    fn blob_path(&self, blob_id: &[u8; 16]) -> PathBuf {
        self.blobs_dir()
            .join(format!("{}.blob", blob_id_to_hex(blob_id)))
    }

    // ── header ──────────────────────────────────────────────────────────

    /// Read the header object, bounding size at `MAX_HEADER_BYTES`.
    pub fn read_header(&self) -> Result<Vec<u8>> {
        read_bounded_regular(&self.header_path(), MAX_HEADER_BYTES)
            .map_err(|e| map_read_error(e, VaultError::MalformedHeader))
    }

    /// Commit a new header atomically: temp → fsync → verifier reads temp →
    /// atomic rename over `header.drg` → directory fsync.
    pub fn write_header<F>(&self, bytes: &[u8], verifier: F) -> Result<()>
    where
        F: FnOnce(&Path) -> Result<()>,
    {
        self.write_replacing(&self.header_path(), bytes, verifier)
    }

    // ── manifest ────────────────────────────────────────────────────────

    /// Read the manifest object, bounding size at `MAX_MANIFEST_BYTES`.
    pub fn read_manifest(&self) -> Result<Vec<u8>> {
        read_bounded_regular(&self.manifest_path(), MAX_MANIFEST_BYTES)
            .map_err(|e| map_read_error(e, VaultError::MalformedManifest))
    }

    /// Commit a new manifest atomically (same protocol as `write_header`).
    pub fn write_manifest<F>(&self, bytes: &[u8], verifier: F) -> Result<()>
    where
        F: FnOnce(&Path) -> Result<()>,
    {
        self.manifest_commits.fetch_add(1, Ordering::Relaxed);
        self.write_replacing(&self.manifest_path(), bytes, verifier)
    }

    fn write_replacing<F>(&self, target: &Path, bytes: &[u8], verifier: F) -> Result<()>
    where
        F: FnOnce(&Path) -> Result<()>,
    {
        let dir = target.parent().ok_or(VaultError::StorageIo)?;
        let (_file, temp_path) = stage_temp_file(dir, bytes)?;
        #[cfg(test)]
        if take_fault(Point::Verify) {
            let _ = fs::remove_file(&temp_path);
            return Err(VaultError::StorageIo);
        }
        if let Err(e) = verifier(&temp_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(e);
        }
        #[cfg(test)]
        if take_fault(Point::Rename) {
            let _ = fs::remove_file(&temp_path);
            return Err(VaultError::StorageIo);
        }
        if let Err(e) = fs::rename(&temp_path, target) {
            let _ = fs::remove_file(&temp_path);
            return Err(io_err(e));
        }
        sync_dir(dir)?;
        Ok(())
    }

    // ── chunks / blobs ─────────────────────────────────────────────────

    /// Store a new chunk blob using create-new temp, fsync, no-replace rename
    /// and `blobs/` fsync. Fails with `DuplicateBlob` if the ID exists.
    pub fn put_chunk(&self, blob_id: &[u8; 16], blob: &[u8]) -> Result<()> {
        let dir = self.blobs_dir();
        let target = self.blob_path(blob_id);
        let (_file, temp_path) = stage_temp_file(&dir, blob)?;
        if let Err(e) = rename_no_replace(&temp_path, &target, VaultError::DuplicateBlob) {
            let _ = fs::remove_file(&temp_path);
            return Err(e);
        }
        sync_dir(&dir)?;
        Ok(())
    }

    /// Read a complete chunk blob, rejecting if its length differs from
    /// `expected_len`. Reads at most `expected_len + 1` bytes.
    pub fn get_chunk(&self, blob_id: &[u8; 16], expected_len: usize) -> Result<Vec<u8>> {
        let path = self.blob_path(blob_id);
        let mut file = open_regular_nofollow(&path)?;
        let mut buf = Vec::with_capacity(expected_len.min(1024 * 1024));
        let read = Read::take(&mut file, (expected_len as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(io_err)?;
        if read != expected_len {
            return Err(VaultError::MalformedChunk);
        }
        Ok(buf)
    }

    /// Delete a chunk blob. Already-absent is success. The caller fsyncs the
    /// blobs directory once per committed batch via [`Self::sync_blobs`].
    pub fn delete_chunk(&self, blob_id: &[u8; 16]) -> Result<()> {
        let path = self.blob_path(blob_id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Fsync the blobs directory after a batch of unlinks.
    pub fn sync_blobs(&self) -> Result<()> {
        sync_dir(&self.blobs_dir())
    }

    /// Fsync the vault directory.
    pub fn sync_vault(&self) -> Result<()> {
        sync_dir(&self.vault_dir)
    }

    /// Stream entries of `blobs/`, reporting recognized blobs and unexpected
    /// entries without following symlinks or recursing.
    pub fn list_chunks(&self, visitor: &mut dyn FnMut(BlobEntry) -> Result<()>) -> Result<()> {
        let dir = match fs::read_dir(self.blobs_dir()) {
            Ok(dir) => dir,
            Err(e) => return Err(io_err(e)),
        };
        for entry in dir {
            let entry = entry.map_err(io_err)?;
            let file_type = entry.file_type().map_err(io_err)?;
            if file_type.is_symlink() {
                visitor(BlobEntry::Symlink)?;
            } else if file_type.is_dir() {
                visitor(BlobEntry::Directory)?;
            } else if !file_type.is_file() {
                visitor(BlobEntry::NonRegular)?;
            } else {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    visitor(BlobEntry::UnrecognizedName)?;
                    continue;
                };
                match parse_blob_name(name) {
                    Some(id) => visitor(BlobEntry::Blob(id))?,
                    None if parse_blob_name_lenient(name).is_some() => {
                        visitor(BlobEntry::WrongCaseName)?
                    }
                    None => visitor(BlobEntry::UnrecognizedName)?,
                }
            }
        }
        Ok(())
    }

    // ── quarantine ─────────────────────────────────────────────────────

    /// Move an unreferenced regular blob into `quarantine/`. Never unlinks and
    /// never follows symlinks. Fsyncs both directories before returning.
    pub fn quarantine_move(&self, blob_id: &[u8; 16]) -> Result<()> {
        let src = self.blob_path(blob_id);
        let meta = fs::symlink_metadata(&src).map_err(io_err)?;
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            return Err(VaultError::StorageIo);
        }

        let qdir = self.quarantine_dir();
        match fs::symlink_metadata(&qdir) {
            Ok(meta) => {
                if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                    return Err(VaultError::StorageIo);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&qdir).map_err(io_err)?;
                sync_dir(&self.vault_dir)?;
            }
            Err(e) => return Err(io_err(e)),
        }

        let base = format!("{}.blob", blob_id_to_hex(blob_id));
        let mut last_err = VaultError::StorageIo;
        for attempt in 0..16u32 {
            let name = if attempt == 0 {
                base.clone()
            } else {
                let mut suffix = [0u8; 8];
                fill_random(&mut suffix)?;
                format!("{base}-{}", hex_lower(&suffix))
            };
            let dst = qdir.join(name);
            match rename_no_replace(&src, &dst, VaultError::DestinationExists) {
                Ok(()) => {
                    sync_dir(&self.blobs_dir())?;
                    sync_dir(&qdir)?;
                    return Ok(());
                }
                Err(VaultError::DestinationExists) => {
                    last_err = VaultError::DestinationExists;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    /// Inspect `quarantine/` without modifying it. Errors if `quarantine`
    /// exists as a non-directory or symlink.
    pub fn quarantine_report(&self) -> Result<QuarantineReport> {
        let qdir = self.quarantine_dir();
        let meta = match fs::symlink_metadata(&qdir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(QuarantineReport::default());
            }
            Err(e) => return Err(io_err(e)),
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(VaultError::StorageIo);
        }
        let mut report = QuarantineReport::default();
        for entry in fs::read_dir(&qdir).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let file_type = entry.file_type().map_err(io_err)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                report.unexpected_entries += 1;
                continue;
            };
            if file_type.is_file() && !file_type.is_symlink() && is_quarantine_name(name) {
                let meta = entry.metadata().map_err(io_err)?;
                report.recognized_files += 1;
                report.total_bytes = report
                    .total_bytes
                    .checked_add(meta.len())
                    .ok_or(VaultError::LimitExceeded)?;
            } else {
                report.unexpected_entries += 1;
            }
        }
        Ok(report)
    }

    /// Permanently remove recognized regular quarantine files. The caller
    /// must have obtained explicit user confirmation after showing the report.
    /// Unexpected entries are kept. Returns the number of removed files.
    pub fn purge_quarantine(&self) -> Result<usize> {
        let qdir = self.quarantine_dir();
        let meta = match fs::symlink_metadata(&qdir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io_err(e)),
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(VaultError::StorageIo);
        }
        let mut removed = 0usize;
        for entry in fs::read_dir(&qdir).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let file_type = entry.file_type().map_err(io_err)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if file_type.is_file() && !file_type.is_symlink() && is_quarantine_name(name) {
                fs::remove_file(entry.path()).map_err(io_err)?;
                removed += 1;
            }
        }
        if removed > 0 {
            sync_dir(&qdir)?;
        }
        Ok(removed)
    }

    /// Remove stale uncommitted temp files left by crashes. Only regular
    /// files matching the generic Durgo temp prefix in the vault root and
    /// `blobs/` are removed; symlinks, directories and other entries are kept.
    pub fn remove_stale_temp_files(&self) -> Result<usize> {
        let mut removed = 0;
        for dir in [self.vault_dir.clone(), self.blobs_dir()] {
            for entry in fs::read_dir(&dir).map_err(io_err)? {
                let entry = entry.map_err(io_err)?;
                let file_type = entry.file_type().map_err(io_err)?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if file_type.is_file() && !file_type.is_symlink() && name.starts_with(TEMP_PREFIX) {
                    fs::remove_file(entry.path()).map_err(io_err)?;
                    removed += 1;
                }
            }
            if removed > 0 {
                sync_dir(&dir)?;
            }
        }
        Ok(removed)
    }
}

impl StorageAdapter for LocalVaultAdapter {
    fn read_header(&self) -> Result<Vec<u8>> {
        LocalVaultAdapter::read_header(self)
    }

    fn write_header(
        &self,
        bytes: &[u8],
        verifier: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<()> {
        self.write_replacing(&self.header_path(), bytes, |path| verifier(path))
    }

    fn read_manifest(&self) -> Result<Vec<u8>> {
        LocalVaultAdapter::read_manifest(self)
    }

    fn write_manifest(
        &self,
        bytes: &[u8],
        verifier: &mut dyn FnMut(&Path) -> Result<()>,
    ) -> Result<()> {
        self.write_replacing(&self.manifest_path(), bytes, |path| verifier(path))
    }

    fn put_chunk(&self, blob_id: &[u8; 16], blob: &[u8]) -> Result<()> {
        LocalVaultAdapter::put_chunk(self, blob_id, blob)
    }

    fn get_chunk(&self, blob_id: &[u8; 16], expected_len: usize) -> Result<Vec<u8>> {
        LocalVaultAdapter::get_chunk(self, blob_id, expected_len)
    }

    fn delete_chunk(&self, blob_id: &[u8; 16]) -> Result<()> {
        LocalVaultAdapter::delete_chunk(self, blob_id)
    }

    fn list_chunks(&self, visitor: &mut dyn FnMut(BlobEntry) -> Result<()>) -> Result<()> {
        LocalVaultAdapter::list_chunks(self, visitor)
    }
}

// ── staging helpers (used by vault creation and bundle export) ─────────

/// Create a sibling staging directory in `parent` with a generic prefix and
/// random name. The returned `TempDir` removes itself on drop unless kept.
pub fn create_staging_dir(parent: &Path) -> Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(STAGE_PREFIX)
        .rand_bytes(8)
        .tempdir_in(parent)
        .map_err(|_| VaultError::StorageIo)
}

/// Atomically publish a staged directory/file at `destination` with a
/// no-replace rename, then fsync `destination`'s parent. The caller must
/// already have fsynced the staged contents.
pub fn publish_no_replace(staged: &Path, destination: &Path) -> Result<()> {
    let parent = destination.parent().ok_or(VaultError::StorageIo)?;
    rename_no_replace(staged, destination, VaultError::DestinationExists)?;
    #[cfg(test)]
    if take_fault(Point::PublishDirFsync) {
        rollback_created(destination)?;
        return Err(VaultError::StorageIo);
    }
    if let Err(e) = sync_dir(parent) {
        // The rename landed but its durability sync failed. Roll back only the
        // object this publish created; never touch a pre-existing collision.
        rollback_created(destination)?;
        return Err(e);
    }
    Ok(())
}

/// Remove a destination that this operation just created with a successful
/// no-replace rename. Callers only invoke this after that rename succeeded.
/// If removal itself fails the error is reported to the caller and no further
/// destructive cleanup is attempted; a pre-existing destination never reaches
/// this helper.
fn rollback_created(destination: &Path) -> Result<()> {
    #[cfg(test)]
    if take_fault(Point::Rollback) {
        return Err(VaultError::StorageIo);
    }
    let meta = fs::symlink_metadata(destination).map_err(io_err)?;
    if meta.file_type().is_dir() {
        fs::remove_dir_all(destination).map_err(io_err)?;
    } else {
        fs::remove_file(destination).map_err(io_err)?;
    }
    Ok(())
}

// ── helpers ─────────────────────────────────────────────────────────────

fn take_writer_lock(vault_dir: &Path) -> Result<WriterLock> {
    let lock_path = vault_dir.join(LOCK_FILE);
    // Open without truncating and without create-new; create if missing.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(io_err)?;
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(WriterLock { _file: file }),
        Err(fs4::TryLockError::WouldBlock) => Err(VaultError::VaultBusy),
        Err(fs4::TryLockError::Error(_)) => Err(VaultError::StorageIo),
    }
}

fn stage_temp_file(dir: &Path, bytes: &[u8]) -> Result<(File, PathBuf)> {
    let mut temp = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .rand_bytes(8)
        .tempfile_in(dir)
        .map_err(|_| VaultError::StorageIo)?;
    #[cfg(test)]
    if take_fault(Point::TempWrite) {
        return Err(VaultError::StorageIo);
    }
    temp.write_all(bytes).map_err(io_err)?;
    temp.flush().map_err(io_err)?;
    #[cfg(test)]
    if take_fault(Point::FileFsync) {
        return Err(VaultError::StorageIo);
    }
    sync_file(temp.as_file())?;
    temp.keep().map_err(|_| VaultError::StorageIo)
}

pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == Errno::NOENT {
            VaultError::MissingBlob
        } else {
            VaultError::StorageIo
        }
    })?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(io_err)?;
    if !meta.file_type().is_file() {
        return Err(VaultError::StorageIo);
    }
    Ok(file)
}

pub(crate) fn read_bounded_regular(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let read = file
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if read > max_bytes {
        return Err(VaultError::StorageIo);
    }
    Ok(buf)
}

fn map_read_error(err: VaultError, oversize_or_malformed: VaultError) -> VaultError {
    match err {
        VaultError::MissingBlob => VaultError::StorageIo,
        VaultError::StorageIo => oversize_or_malformed,
        other => other,
    }
}

fn rename_no_replace(old_path: &Path, new_path: &Path, conflict: VaultError) -> Result<()> {
    #[cfg(test)]
    if take_fault(Point::Rename) {
        return Err(VaultError::StorageIo);
    }
    let old_dir = old_path.parent().ok_or(VaultError::StorageIo)?;
    let new_dir = new_path.parent().ok_or(VaultError::StorageIo)?;
    let old_file = File::open(old_dir).map_err(io_err)?;
    let new_file = File::open(new_dir).map_err(io_err)?;
    let old_name = old_path.file_name().ok_or(VaultError::StorageIo)?;
    let new_name = new_path.file_name().ok_or(VaultError::StorageIo)?;
    match rustix::fs::renameat_with(
        old_file.as_fd(),
        old_name,
        new_file.as_fd(),
        new_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST || e == Errno::NOTEMPTY => Err(conflict),
        Err(_) => Err(VaultError::StorageIo),
    }
}

#[cfg(target_vendor = "apple")]
pub(crate) fn sync_file(file: &File) -> Result<()> {
    rustix::fs::fcntl_fullfsync(file).map_err(|_| VaultError::StorageIo)
}

#[cfg(not(target_vendor = "apple"))]
pub(crate) fn sync_file(file: &File) -> Result<()> {
    file.sync_all().map_err(io_err)
}

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    if take_fault(Point::DirFsync) {
        return Err(VaultError::StorageIo);
    }
    let file = File::open(dir).map_err(io_err)?;
    sync_file(&file)
}

fn io_err(_e: io::Error) -> VaultError {
    VaultError::StorageIo
}

pub(crate) fn blob_id_to_hex(id: &[u8; 16]) -> String {
    hex_lower(id)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parse a lowercase blob filename `<32 lowercase hex>.blob`.
pub(crate) fn parse_blob_name(name: &str) -> Option<[u8; 16]> {
    if !name.is_ascii() {
        return None;
    }
    let stem = name.strip_suffix(".blob")?;
    parse_lower_hex_16(stem)
}

fn parse_blob_name_lenient(name: &str) -> Option<[u8; 16]> {
    if !name.is_ascii() {
        return None;
    }
    let stem = name.strip_suffix(".blob")?;
    if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    parse_lower_hex_16(&stem.to_ascii_lowercase())
}

fn parse_lower_hex_16(stem: &str) -> Option<[u8; 16]> {
    if stem.len() != 32 {
        return None;
    }
    let bytes = stem.as_bytes();
    let mut out = [0u8; 16];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = lower_hex_val(chunk[0])?;
        let lo = lower_hex_val(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn lower_hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Check the lowercase quarantine naming scheme
/// `<32 lowercase hex>[-<random lowercase hex>].blob`.
pub(crate) fn is_quarantine_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".blob") else {
        return false;
    };
    let mut parts = stem.splitn(2, '-');
    let Some(id) = parts.next() else {
        return false;
    };
    if parse_lower_hex_16(id).is_none() {
        return false;
    }
    match parts.next() {
        None => true,
        Some(suffix) => {
            !suffix.is_empty()
                && suffix.len() % 2 == 0
                && suffix.bytes().all(|b| lower_hex_val(b).is_some())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn blob_name_round_trip_and_case_rules() {
        let id = [0xabu8; 16];
        let hex = blob_id_to_hex(&id);
        let name = format!("{hex}.blob");
        assert_eq!(parse_blob_name(&name), Some(id));
        let upper = format!("{}.blob", hex.to_ascii_uppercase());
        assert!(parse_blob_name(&upper).is_none());
        assert_eq!(parse_blob_name_lenient(&upper), Some(id));
        assert!(parse_blob_name("short.blob").is_none());
    }

    #[test]
    fn quarantine_name_recognition() {
        let id = blob_id_to_hex(&[0xabu8; 16]);
        assert!(is_quarantine_name(&format!("{id}.blob")));
        assert!(is_quarantine_name(&format!("{id}-deadbeef.blob")));
        assert!(!is_quarantine_name(&format!("{id}-.blob")));
        assert!(!is_quarantine_name(&format!("{id}-xyz.blob")));
        assert!(!is_quarantine_name(&format!(
            "{}.blob",
            id.to_ascii_uppercase()
        )));
        assert!(!is_quarantine_name("short.blob"));
        assert!(!is_quarantine_name("notablob"));
    }

    #[test]
    fn bounded_reads_reject_oversize_and_allow_exact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, b"hello").unwrap();
        assert_eq!(read_bounded_regular(&path, 5).unwrap(), b"hello");
        assert!(read_bounded_regular(&path, 4).is_err());
        assert!(read_bounded_regular(&path, 10_000).unwrap() == b"hello");
    }

    #[test]
    fn failed_publish_never_removes_preexisting_destination() {
        let root = tempfile::tempdir().unwrap();

        // Directory publish: a pre-existing destination survives a forced
        // pre-rename error (not reported as DestinationExists) and a real
        // collision. Rename is no-replace, so rollback must never run here.
        let existing_dir = root.path().join("existing-vault");
        fs::create_dir(&existing_dir).unwrap();
        fs::write(existing_dir.join("marker"), b"keep").unwrap();
        let staging_path = root.path().join(".drgo-stage-test-dir");
        let staged = LocalVaultAdapter::create_staging(&staging_path).unwrap();
        fs::write(staging_path.join("new"), b"ours").unwrap();
        fault::arm(Point::Rename);
        assert_eq!(
            staged.publish_new(&existing_dir).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert_eq!(fs::read(existing_dir.join("marker")).unwrap(), b"keep");
        assert!(!existing_dir.join("new").exists());
        assert!(staging_path.join("new").exists());

        let staged_collision = LocalVaultAdapter::create_staging(root.path().join("s2")).unwrap();
        assert_eq!(
            staged_collision.publish_new(&existing_dir).err(),
            Some(VaultError::DestinationExists)
        );
        assert_eq!(fs::read(existing_dir.join("marker")).unwrap(), b"keep");

        // File publish: same guarantee for archive-style destinations.
        let staged_file = root.path().join(".drgo-tmp-file");
        fs::write(&staged_file, b"ours").unwrap();
        let existing_file = root.path().join("existing.drg");
        fs::write(&existing_file, b"old").unwrap();
        fault::arm(Point::Rename);
        assert_eq!(
            publish_no_replace(&staged_file, &existing_file).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert_eq!(fs::read(&existing_file).unwrap(), b"old");
        assert_eq!(fs::read(&staged_file).unwrap(), b"ours");
        assert_eq!(
            publish_no_replace(&staged_file, &existing_file).err(),
            Some(VaultError::DestinationExists)
        );
        assert_eq!(fs::read(&existing_file).unwrap(), b"old");
    }

    #[test]
    fn rollback_removes_only_created_object_and_reports_its_own_failure() {
        let root = tempfile::tempdir().unwrap();
        let sentinel = root.path().join("unrelated");
        fs::write(&sentinel, b"keep").unwrap();

        // Successful rollback after the rename: our published file is gone,
        // the unrelated sibling is untouched.
        let staged = root.path().join(".drgo-tmp-ok");
        fs::write(&staged, b"ours").unwrap();
        let dest = root.path().join("rolled-back.drg");
        fault::arm(Point::PublishDirFsync);
        assert_eq!(
            publish_no_replace(&staged, &dest).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert!(!dest.exists());
        assert!(!staged.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");

        // Rollback itself fails: the just-published file is reported as an
        // error but left in place (never silently removed later), and the
        // caller has no destination-removal fallback.
        let staged2 = root.path().join(".drgo-tmp-fail");
        fs::write(&staged2, b"ours2").unwrap();
        let dest2 = root.path().join("rollback-failed.drg");
        fault::arm_sequence(&[Point::PublishDirFsync, Point::Rollback]);
        assert_eq!(
            publish_no_replace(&staged2, &dest2).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert_eq!(fs::read(&dest2).unwrap(), b"ours2");
        assert!(!staged2.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");

        // Directory/vault publish follows the same rules.
        let staging_path = root.path().join(".drgo-stage-ok");
        let staged_vault = LocalVaultAdapter::create_staging(&staging_path).unwrap();
        fs::write(staging_path.join("vault-marker"), b"ours-vault").unwrap();
        let dest_dir = root.path().join("rolled-back-vault");
        fault::arm(Point::PublishDirFsync);
        assert_eq!(
            staged_vault.publish_new(&dest_dir).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert!(!dest_dir.exists());
        assert!(!staging_path.exists());

        let staging_path2 = root.path().join(".drgo-stage-fail");
        let staged_vault2 = LocalVaultAdapter::create_staging(&staging_path2).unwrap();
        fs::write(staging_path2.join("vault-marker"), b"ours-vault-2").unwrap();
        let dest_dir2 = root.path().join("rollback-failed-vault");
        fault::arm_sequence(&[Point::PublishDirFsync, Point::Rollback]);
        assert_eq!(
            staged_vault2.publish_new(&dest_dir2).err(),
            Some(VaultError::StorageIo)
        );
        fault::clear();
        assert_eq!(
            fs::read(dest_dir2.join("vault-marker")).unwrap(),
            b"ours-vault-2"
        );
        assert!(!staging_path2.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    }

    #[test]
    fn staging_writes_and_replaces_files() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = LocalVaultAdapter::create_staging(dir.path()).unwrap();
        adapter
            .write_manifest(b"one", |p| {
                assert_eq!(fs::read(p).unwrap(), b"one");
                Ok(())
            })
            .unwrap();
        adapter
            .write_manifest(b"two", |p| {
                assert_eq!(fs::read(p).unwrap(), b"two");
                Ok(())
            })
            .unwrap();
        assert_eq!(adapter.read_manifest().unwrap(), b"two");
    }

    #[test]
    fn second_adapter_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = LocalVaultAdapter::create_staging(dir.path()).unwrap();
        assert!(matches!(
            LocalVaultAdapter::open(dir.path()),
            Err(VaultError::VaultBusy)
        ));
        drop(adapter);
        assert!(LocalVaultAdapter::open(dir.path()).is_ok());
    }
}
