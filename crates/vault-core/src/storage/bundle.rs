#![forbid(unsafe_code)]

//! Bundle folder source and export-side staging adapters
//! (`FORMAT.md` section 8, `docs/ARCHITECTURE.md` section 3.2).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::crypto::random::random_id;
use crate::error::{Result, VaultError};
use crate::format::bundle::{
    ArchiveView, assemble_selected_parts, encode_archive_with_bundle_id, parse_archive,
    part_file_name, split_archive_into_parts,
};
use crate::limits::{MAX_HEADER_BYTES, MAX_MANIFEST_BYTES};
#[cfg(test)]
use crate::storage::adapter::fault::{Point, take as take_fault};
use crate::storage::adapter::{
    blob_id_to_hex, create_staging_dir, open_regular_nofollow, parse_blob_name, publish_no_replace,
    read_bounded_regular, sync_dir, sync_file,
};

pub(crate) const HEADER_FILE: &str = "header.drg";
pub(crate) const MANIFEST_FILE: &str = "manifest.drg";
pub(crate) const BLOBS_DIR: &str = "blobs";

/// Read-side view of a folder bundle. Opening validates the exact allowed
/// layout and lowercase blob names without following symlinks.
pub struct FolderBundleSource {
    root: PathBuf,
    header_bytes: Vec<u8>,
    manifest_bytes: Vec<u8>,
    blob_ids: Vec<[u8; 16]>,
}

impl FolderBundleSource {
    /// Open and validate a folder bundle layout.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let meta = fs::symlink_metadata(&root).map_err(|_| VaultError::MalformedBundle)?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(VaultError::MalformedBundle);
        }

        let mut header_bytes: Option<Vec<u8>> = None;
        let mut manifest_bytes: Option<Vec<u8>> = None;
        let mut blob_ids: Option<Vec<[u8; 16]>> = None;

        for entry in fs::read_dir(&root).map_err(|_| VaultError::MalformedBundle)? {
            let entry = entry.map_err(|_| VaultError::MalformedBundle)?;
            let file_type = entry.file_type().map_err(|_| VaultError::MalformedBundle)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(VaultError::MalformedBundle);
            };
            match name {
                HEADER_FILE => {
                    if header_bytes.is_some() || file_type.is_symlink() || !file_type.is_file() {
                        return Err(VaultError::MalformedBundle);
                    }
                    header_bytes = Some(
                        read_bounded_regular(&root.join(HEADER_FILE), MAX_HEADER_BYTES)
                            .map_err(|_| VaultError::MalformedBundle)?,
                    );
                }
                MANIFEST_FILE => {
                    if manifest_bytes.is_some() || file_type.is_symlink() || !file_type.is_file() {
                        return Err(VaultError::MalformedBundle);
                    }
                    manifest_bytes = Some(
                        read_bounded_regular(&root.join(MANIFEST_FILE), MAX_MANIFEST_BYTES)
                            .map_err(|_| VaultError::MalformedBundle)?,
                    );
                }
                BLOBS_DIR => {
                    if blob_ids.is_some() || file_type.is_symlink() || !file_type.is_dir() {
                        return Err(VaultError::MalformedBundle);
                    }
                    blob_ids = Some(validate_blobs_dir(&root.join(BLOBS_DIR))?);
                }
                _ => return Err(VaultError::MalformedBundle),
            }
        }

        let header_bytes = header_bytes.ok_or(VaultError::MalformedBundle)?;
        let manifest_bytes = manifest_bytes.ok_or(VaultError::MalformedBundle)?;
        let mut blob_ids = blob_ids.ok_or(VaultError::MalformedBundle)?;
        blob_ids.sort();

        Ok(Self {
            root,
            header_bytes,
            manifest_bytes,
            blob_ids,
        })
    }

    /// Header object bytes.
    pub fn header_bytes(&self) -> &[u8] {
        &self.header_bytes
    }

    /// Manifest object bytes.
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    /// Blob IDs present in `blobs/`, in ascending order.
    pub fn blob_ids(&self) -> &[[u8; 16]] {
        &self.blob_ids
    }

    /// Read one complete blob with an exact expected length.
    pub fn read_blob(&self, blob_id: &[u8; 16], expected_len: usize) -> Result<Vec<u8>> {
        let path = self
            .root
            .join(BLOBS_DIR)
            .join(format!("{}.blob", blob_id_to_hex(blob_id)));
        let file = open_regular_nofollow(&path)?;
        let mut buf = Vec::with_capacity(expected_len.min(1024 * 1024));
        let read = Read::take(file, (expected_len as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| VaultError::StorageIo)?;
        if read != expected_len {
            return Err(VaultError::MalformedChunk);
        }
        Ok(buf)
    }

    /// Root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn validate_blobs_dir(dir: &Path) -> Result<Vec<[u8; 16]>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| VaultError::MalformedBundle)? {
        let entry = entry.map_err(|_| VaultError::MalformedBundle)?;
        let file_type = entry.file_type().map_err(|_| VaultError::MalformedBundle)?;
        if file_type.is_symlink() || !file_type.is_file() {
            return Err(VaultError::MalformedBundle);
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(VaultError::MalformedBundle);
        };
        let Some(id) = parse_blob_name(name) else {
            return Err(VaultError::MalformedBundle);
        };
        ids.push(id);
    }
    Ok(ids)
}

/// Owned archive contents (used by both single-archive and selected-parts
/// import/verify after the parts have been assembled).
#[derive(Debug, Clone)]
pub struct OwnedArchive {
    /// Bundle ID from the archive header.
    pub bundle_id: [u8; 16],
    /// Header object bytes.
    pub header: Vec<u8>,
    /// Manifest object bytes.
    pub manifest: Vec<u8>,
    /// Verified blob entries in ascending ID order.
    pub blobs: Vec<OwnedArchiveBlob>,
}

/// One owned archive blob with its table metadata.
#[derive(Debug, Clone)]
pub struct OwnedArchiveBlob {
    /// Blob ID.
    pub blob_id: [u8; 16],
    /// Ciphertext length excluding the 24-byte nonce.
    pub ciphertext_len: u64,
    /// SHA-256 of complete blob.
    pub blob_sha256: [u8; 32],
    /// Complete blob bytes.
    pub blob: Vec<u8>,
}

impl OwnedArchive {
    /// Parse and hash-check a complete archive byte stream.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let view: ArchiveView<'_> = parse_archive(bytes)?;
        Ok(Self::from_view(&view))
    }

    /// Clone a parsed archive view into owned data.
    pub fn from_view(view: &ArchiveView<'_>) -> Self {
        Self {
            bundle_id: view.bundle_id,
            header: view.header_bytes.to_vec(),
            manifest: view.manifest_bytes.to_vec(),
            blobs: view
                .blobs
                .iter()
                .map(|blob| OwnedArchiveBlob {
                    blob_id: blob.blob_id,
                    ciphertext_len: blob.ciphertext_len,
                    blob_sha256: blob.blob_sha256,
                    blob: blob.blob.to_vec(),
                })
                .collect(),
        }
    }

    /// Look up a blob by ID.
    pub fn blob(&self, blob_id: &[u8; 16]) -> Option<&OwnedArchiveBlob> {
        self.blobs.iter().find(|blob| &blob.blob_id == blob_id)
    }
}

/// Result of interpreting user-selected part files.
#[derive(Debug, Clone)]
pub enum SelectedPartsOutcome {
    /// A complete valid part set assembled into one owned archive.
    Archive(OwnedArchive),
    /// The selection was incomplete or inconsistent; all issues are listed.
    Invalid(crate::format::bundle::PartSelection),
    /// The selection was complete, but the assembled archive failed framing
    /// or blob-hash validation.
    ArchiveError(crate::error::VaultError),
}

/// Assemble selected parts by header only and parse the resulting archive.
pub fn open_selected_parts(files: &[Vec<u8>]) -> SelectedPartsOutcome {
    let refs: Vec<&[u8]> = files.iter().map(|f| f.as_slice()).collect();
    let selection = assemble_selected_parts(&refs);
    if selection.is_ok()
        && let Some(archive) = selection.archive.as_deref()
    {
        match OwnedArchive::from_bytes(archive) {
            Ok(owned) => return SelectedPartsOutcome::Archive(owned),
            Err(err) => return SelectedPartsOutcome::ArchiveError(err),
        }
    }
    SelectedPartsOutcome::Invalid(selection)
}

/// Export-side bundle staging/publish adapter. Every operation stages into a
/// sibling temporary location, fsyncs, verifies by reading back, and publishes
/// with a no-replace rename. Existing destinations are never overwritten.
pub struct ExportBundleAdapter;

fn total_blob_bytes(blobs: &[([u8; 16], Vec<u8>)]) -> Result<u64> {
    let mut total = 0u64;
    for (_, bytes) in blobs {
        total = total
            .checked_add(u64::try_from(bytes.len()).map_err(|_| VaultError::LimitExceeded)?)
            .ok_or(VaultError::LimitExceeded)?;
    }
    Ok(total)
}

const EXPORT_WRITE_CHUNK: usize = 1_048_576;

fn write_synced_new_chunked(
    path: &Path,
    bytes: &[u8],
    check: &mut dyn FnMut() -> Result<()>,
    on_written: &mut dyn FnMut(usize),
) -> Result<()> {
    #[cfg(test)]
    if take_fault(Point::TempWrite) {
        return Err(VaultError::StorageIo);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;
    for chunk in bytes.chunks(EXPORT_WRITE_CHUNK) {
        check()?;
        file.write_all(chunk).map_err(io_err)?;
        on_written(chunk.len());
    }
    file.flush().map_err(io_err)?;
    #[cfg(test)]
    if take_fault(Point::FileFsync) {
        return Err(VaultError::StorageIo);
    }
    sync_file(&file)?;
    Ok(())
}

fn read_file_checked(path: &Path, check: &mut dyn FnMut() -> Result<()>) -> Result<Vec<u8>> {
    let mut file = open_regular_nofollow(path)?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; EXPORT_WRITE_CHUNK];
    loop {
        check()?;
        let read = file.read(&mut buf).map_err(io_err)?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&buf[..read]);
    }
    Ok(out)
}

/// Export form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleExportMode {
    /// `<bundle>/header.drg`, `manifest.drg`, `blobs/*.blob`.
    Folder,
    /// One `0x03` archive file.
    Archive,
    /// A directory of `0x04` split parts.
    Parts {
        /// Maximum total file size of one part, header included.
        part_size: u64,
    },
}

impl ExportBundleAdapter {
    /// Export as a folder bundle to `destination`.
    pub fn write_folder(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
    ) -> Result<()> {
        Self::write_folder_checked(
            destination,
            header,
            manifest,
            blobs,
            &mut || Ok(()),
            &mut |_| {},
        )
    }

    fn write_folder_checked(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        check: &mut dyn FnMut() -> Result<()>,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check()?;
        ensure_absent(destination)?;
        let total_blob_bytes = total_blob_bytes(blobs)?;
        progress(0);
        let parent = parent_dir(destination)?;
        let staging = create_staging_dir(parent)?;
        let staging_path = staging.path().to_path_buf();

        fs::create_dir(staging_path.join(BLOBS_DIR)).map_err(|_| VaultError::StorageIo)?;
        write_synced_new(&staging_path.join(HEADER_FILE), header)?;
        write_synced_new(&staging_path.join(MANIFEST_FILE), manifest)?;

        let mut sorted: Vec<&([u8; 16], Vec<u8>)> = blobs.iter().collect();
        sorted.sort_by_key(|(id, _)| *id);
        for pair in sorted.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(VaultError::DuplicateBlob);
            }
        }
        let mut written = 0u64;
        let mut report_written = |n: usize| {
            written = written.saturating_add(n as u64);
            progress(written.min(total_blob_bytes));
        };
        for (blob_id, bytes) in &sorted {
            check()?;
            let path = staging_path
                .join(BLOBS_DIR)
                .join(format!("{}.blob", blob_id_to_hex(blob_id)));
            write_synced_new_chunked(&path, bytes, check, &mut report_written)?;
        }
        check()?;
        sync_dir(&staging_path.join(BLOBS_DIR))?;
        sync_dir(&staging_path)?;

        // Read back and verify directory layout, framing-independent sizes,
        // and every file's exact bytes.
        #[cfg(test)]
        if take_fault(Point::Verify) {
            return Err(VaultError::StorageIo);
        }
        let readback = FolderBundleSource::open(&staging_path)?;
        if readback.header_bytes() != header || readback.manifest_bytes() != manifest {
            return Err(VaultError::MalformedBundle);
        }
        if readback.blob_ids().len() != blobs.len() {
            return Err(VaultError::MalformedBundle);
        }
        for (blob_id, bytes) in &sorted {
            check()?;
            let got = readback.read_blob(blob_id, bytes.len())?;
            if &got != bytes {
                return Err(VaultError::MalformedBundle);
            }
        }
        check()?;
        progress(total_blob_bytes);

        let staged = staging.keep();
        match publish_no_replace(&staged, destination) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_dir_all(&staged);
                Err(e)
            }
        }
    }

    /// Export as one single-file archive to `destination`.
    pub fn write_archive(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
    ) -> Result<()> {
        Self::write_archive_checked(
            destination,
            header,
            manifest,
            blobs,
            &mut || Ok(()),
            &mut |_| {},
        )
    }

    fn write_archive_checked(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        check: &mut dyn FnMut() -> Result<()>,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check()?;
        ensure_absent(destination)?;
        let total_blob_bytes = total_blob_bytes(blobs)?;
        progress(0);
        let parent = parent_dir(destination)?;
        let bundle_id = random_id()?;
        let blob_refs: Vec<([u8; 16], &[u8])> = blobs
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
            .collect();
        let archive = encode_archive_with_bundle_id(bundle_id, header, manifest, &blob_refs)?;
        check()?;
        let mut written = 0u64;
        let mut report_written = |n: usize| {
            written = written.saturating_add(n as u64);
            progress(written.min(total_blob_bytes));
        };
        let (_file, temp_path) =
            stage_temp_bytes_chunked(parent, &archive, check, &mut report_written)?;
        #[cfg(test)]
        if take_fault(Point::Verify) {
            let _ = fs::remove_file(&temp_path);
            return Err(VaultError::StorageIo);
        }
        if let Err(e) = verify_archive_bytes(&temp_path, header, manifest, blobs, bundle_id, check)
        {
            let _ = fs::remove_file(&temp_path);
            return Err(e);
        }
        check()?;
        progress(total_blob_bytes);
        if let Err(e) = publish_no_replace(&temp_path, destination) {
            let _ = fs::remove_file(&temp_path);
            return Err(e);
        }
        Ok(())
    }

    /// Export as a directory of split part files to `destination`.
    pub fn write_parts(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        part_size: u64,
    ) -> Result<()> {
        Self::write_parts_checked(
            destination,
            header,
            manifest,
            blobs,
            part_size,
            &mut || Ok(()),
            &mut |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_parts_checked(
        destination: &Path,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        part_size: u64,
        check: &mut dyn FnMut() -> Result<()>,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check()?;
        ensure_absent(destination)?;
        let total_blob_bytes = total_blob_bytes(blobs)?;
        progress(0);
        let parent = parent_dir(destination)?;
        let bundle_id = random_id()?;
        let blob_refs: Vec<([u8; 16], &[u8])> = blobs
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
            .collect();
        let archive = encode_archive_with_bundle_id(bundle_id, header, manifest, &blob_refs)?;
        check()?;
        let parts = split_archive_into_parts(&archive, bundle_id, part_size)?;
        let part_count = u32::try_from(parts.len()).map_err(|_| VaultError::LimitExceeded)?;

        let staging = create_staging_dir(parent)?;
        let staging_path = staging.path().to_path_buf();
        let mut written = 0u64;
        let mut report_written = |n: usize| {
            written = written.saturating_add(n as u64);
            progress(written.min(total_blob_bytes));
        };
        for (index, part) in parts.iter().enumerate() {
            check()?;
            let index = u32::try_from(index).map_err(|_| VaultError::LimitExceeded)?;
            let name = part_file_name(&bundle_id, index, part_count);
            write_synced_new_chunked(&staging_path.join(name), part, check, &mut report_written)?;
        }
        check()?;
        sync_dir(&staging_path)?;

        // Read back every part file and verify the assembled archive.
        #[cfg(test)]
        if take_fault(Point::Verify) {
            return Err(VaultError::StorageIo);
        }
        let mut read_parts = Vec::with_capacity(parts.len());
        for index in 0..part_count {
            check()?;
            let name = part_file_name(&bundle_id, index, part_count);
            read_parts.push(read_file_checked(&staging_path.join(name), check)?);
        }
        check()?;
        let outcome = open_selected_parts(&read_parts);
        check()?;
        match outcome {
            SelectedPartsOutcome::Archive(owned) => {
                if owned.bundle_id != bundle_id
                    || owned.header != header
                    || owned.manifest != manifest
                    || owned.blobs.len() != blobs.len()
                {
                    return Err(VaultError::MalformedBundle);
                }
                for (id, bytes) in blobs {
                    let Some(found) = owned.blob(id) else {
                        return Err(VaultError::MalformedBundle);
                    };
                    if &found.blob != bytes {
                        return Err(VaultError::MalformedBundle);
                    }
                }
            }
            SelectedPartsOutcome::Invalid(_) | SelectedPartsOutcome::ArchiveError(_) => {
                return Err(VaultError::MalformedBundle);
            }
        }
        check()?;
        progress(total_blob_bytes);

        let staged = staging.keep();
        match publish_no_replace(&staged, destination) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_dir_all(&staged);
                Err(e)
            }
        }
    }

    /// Export in the requested mode.
    pub fn write(
        destination: &Path,
        mode: BundleExportMode,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
    ) -> Result<()> {
        Self::write_checked(destination, mode, header, manifest, blobs, &mut || Ok(()))
    }

    /// Export in the requested mode, checking cancellation at staging
    /// boundaries before the final no-replace publish.
    pub fn write_checked(
        destination: &Path,
        mode: BundleExportMode,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        Self::write_checked_with_progress(
            destination,
            mode,
            header,
            manifest,
            blobs,
            check,
            &mut |_| {},
        )
    }

    /// Export in the requested mode with cancellation checks and cumulative
    /// blob-payload write progress in bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn write_checked_with_progress(
        destination: &Path,
        mode: BundleExportMode,
        header: &[u8],
        manifest: &[u8],
        blobs: &[([u8; 16], Vec<u8>)],
        check: &mut dyn FnMut() -> Result<()>,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        check()?;
        match mode {
            BundleExportMode::Folder => {
                Self::write_folder_checked(destination, header, manifest, blobs, check, progress)
            }
            BundleExportMode::Archive => {
                Self::write_archive_checked(destination, header, manifest, blobs, check, progress)
            }
            BundleExportMode::Parts { part_size } => Self::write_parts_checked(
                destination,
                header,
                manifest,
                blobs,
                part_size,
                check,
                progress,
            ),
        }
    }
}

fn verify_archive_bytes(
    path: &Path,
    header: &[u8],
    manifest: &[u8],
    blobs: &[([u8; 16], Vec<u8>)],
    bundle_id: [u8; 16],
    check: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    check()?;
    let bytes = read_file_checked(path, check)?;
    let view = parse_archive(&bytes)?;
    if view.bundle_id != bundle_id
        || view.header_bytes != header
        || view.manifest_bytes != manifest
        || view.blobs.len() != blobs.len()
    {
        return Err(VaultError::MalformedBundle);
    }
    for (id, expected) in blobs {
        check()?;
        let Some(found) = view.blobs.iter().find(|b| &b.blob_id == id) else {
            return Err(VaultError::MalformedBundle);
        };
        if found.blob != expected.as_slice() {
            return Err(VaultError::MalformedBundle);
        }
    }
    Ok(())
}

fn ensure_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => Err(VaultError::DestinationExists),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(e)),
    }
}

fn parent_dir(destination: &Path) -> Result<&Path> {
    destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(VaultError::StorageIo)
}

fn write_synced_new(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(test)]
    if take_fault(Point::TempWrite) {
        return Err(VaultError::StorageIo);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;
    file.write_all(bytes).map_err(io_err)?;
    file.flush().map_err(io_err)?;
    #[cfg(test)]
    if take_fault(Point::FileFsync) {
        return Err(VaultError::StorageIo);
    }
    sync_file(&file)?;
    Ok(())
}

fn stage_temp_bytes_chunked(
    dir: &Path,
    bytes: &[u8],
    check: &mut dyn FnMut() -> Result<()>,
    on_written: &mut dyn FnMut(usize),
) -> Result<(File, PathBuf)> {
    let mut temp = tempfile::Builder::new()
        .prefix(crate::storage::adapter::STAGE_PREFIX)
        .rand_bytes(8)
        .tempfile_in(dir)
        .map_err(|_| VaultError::StorageIo)?;
    #[cfg(test)]
    if take_fault(Point::TempWrite) {
        return Err(VaultError::StorageIo);
    }
    for chunk in bytes.chunks(EXPORT_WRITE_CHUNK) {
        check()?;
        temp.write_all(chunk).map_err(io_err)?;
        on_written(chunk.len());
    }
    temp.flush().map_err(io_err)?;
    #[cfg(test)]
    if take_fault(Point::FileFsync) {
        return Err(VaultError::StorageIo);
    }
    sync_file(temp.as_file())?;
    temp.keep().map_err(|_| VaultError::StorageIo)
}

fn io_err(_e: std::io::Error) -> VaultError {
    VaultError::StorageIo
}
