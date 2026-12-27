#![forbid(unsafe_code)]

//! Bundle archive (`0x03`) and split-part (`0x04`) framing
//! (`FORMAT.md` section 8, `docs/adr/0021-header-identified-part-import.md`).

use std::collections::BTreeMap;

use crate::crypto::aead::sha256;
use crate::crypto::random::random_id;
use crate::error::{Result, VaultError};
use crate::limits::{
    MAX_BUNDLE_BLOBS, MAX_BUNDLE_PARTS, MAX_HEADER_BYTES, MAX_MANIFEST_BYTES, MAX_PART_SIZE,
    MIN_PART_SIZE, NONCE_BYTES, TAG_BYTES,
};

/// Common object magic bytes.
pub const MAGIC: &[u8; 5] = b"DRGV1";
/// Archive object type.
pub const OBJECT_TYPE_ARCHIVE: u8 = 0x03;
/// Part object type.
pub const OBJECT_TYPE_PART: u8 = 0x04;
/// Supported bundle format version.
pub const FORMAT_VERSION: u16 = 1;
/// Fixed archive prefix size (through `header_len`).
pub const ARCHIVE_PREFIX_LEN: usize = 42;
/// Fixed blob table entry size.
pub const BLOB_TABLE_ENTRY_LEN: usize = 56;
/// Fixed part header size.
pub const PART_HEADER_LEN: usize = 90;

/// One blob entry in an archive's table, with its verified bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveBlob<'a> {
    /// Blob ID.
    pub blob_id: [u8; 16],
    /// Ciphertext length excluding the 24-byte nonce.
    pub ciphertext_len: u64,
    /// SHA-256 of the complete blob (`Nonce || Ciphertext`).
    pub blob_sha256: [u8; 32],
    /// Complete blob bytes.
    pub blob: &'a [u8],
}

/// A parsed and hash-checked single-file archive view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveView<'a> {
    /// Random bundle ID.
    pub bundle_id: [u8; 16],
    /// Header bytes (clear framing checked by caller).
    pub header_bytes: &'a [u8],
    /// Manifest bytes (clear framing checked by caller).
    pub manifest_bytes: &'a [u8],
    /// Blobs in ascending `blob_id` order, verified by length and SHA-256.
    pub blobs: Vec<ArchiveBlob<'a>>,
}

/// Encode a single-file archive with a random bundle ID.
pub fn encode_archive(
    header_bytes: &[u8],
    manifest_bytes: &[u8],
    blobs: &[([u8; 16], &[u8])],
) -> Result<Vec<u8>> {
    let bundle_id = random_id()?;
    encode_archive_with_bundle_id(bundle_id, header_bytes, manifest_bytes, blobs)
}

/// Encode a single-file archive with a fixed bundle ID (vectors/tests).
pub fn encode_archive_with_bundle_id(
    bundle_id: [u8; 16],
    header_bytes: &[u8],
    manifest_bytes: &[u8],
    blobs: &[([u8; 16], &[u8])],
) -> Result<Vec<u8>> {
    if header_bytes.len() > MAX_HEADER_BYTES || manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(VaultError::LimitExceeded);
    }
    let count = u64::try_from(blobs.len()).map_err(|_| VaultError::LimitExceeded)?;
    if count > MAX_BUNDLE_BLOBS {
        return Err(VaultError::LimitExceeded);
    }

    type SortedBlobEntry<'a> = ([u8; 16], &'a [u8], u64, [u8; 32]);
    let mut sorted: Vec<SortedBlobEntry<'_>> = Vec::with_capacity(blobs.len());
    for (blob_id, blob) in blobs {
        if blob.len() < NONCE_BYTES + TAG_BYTES {
            return Err(VaultError::MalformedChunk);
        }
        let ciphertext_len =
            u64::try_from(blob.len() - NONCE_BYTES).map_err(|_| VaultError::LimitExceeded)?;
        sorted.push((*blob_id, *blob, ciphertext_len, sha256(blob)));
    }
    sorted.sort_by_key(|entry| entry.0);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(VaultError::DuplicateBlob);
        }
    }

    let mut total = ARCHIVE_PREFIX_LEN;
    total = checked_add_usize(total, header_bytes.len())?;
    total = checked_add_usize(total, 8)?;
    total = checked_add_usize(total, manifest_bytes.len())?;
    total = checked_add_usize(total, 8)?;
    total = checked_add_usize(
        total,
        checked_mul_usize(BLOB_TABLE_ENTRY_LEN, sorted.len())?,
    )?;
    for entry in &sorted {
        total = checked_add_usize(total, NONCE_BYTES)?;
        total = checked_add_usize(
            total,
            usize::try_from(entry.2).map_err(|_| VaultError::LimitExceeded)?,
        )?;
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(MAGIC);
    out.push(OBJECT_TYPE_ARCHIVE);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&bundle_id);
    out.extend_from_slice(&(total as u64).to_be_bytes());
    out.extend_from_slice(&(header_bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(manifest_bytes);
    out.extend_from_slice(&count.to_be_bytes());
    for (blob_id, _blob, ciphertext_len, hash) in &sorted {
        out.extend_from_slice(blob_id);
        out.extend_from_slice(&ciphertext_len.to_be_bytes());
        out.extend_from_slice(hash);
    }
    for (_blob_id, blob, _ciphertext_len, _hash) in &sorted {
        out.extend_from_slice(blob);
    }
    if out.len() != total {
        return Err(VaultError::MalformedBundle);
    }
    Ok(out)
}

/// Parse a single-file archive, checking all framing, lengths, sorted unique
/// blob IDs and each blob's SHA-256. Header/manifest framing is checked by the
/// caller because quick verify treats those errors separately.
pub fn parse_archive(bytes: &[u8]) -> Result<ArchiveView<'_>> {
    if bytes.len() < ARCHIVE_PREFIX_LEN {
        return Err(VaultError::MalformedBundle);
    }
    if &bytes[0..5] != MAGIC {
        return Err(VaultError::MalformedBundle);
    }
    if bytes[5] != OBJECT_TYPE_ARCHIVE {
        return Err(VaultError::MalformedBundle);
    }
    let version = u16::from_be_bytes([bytes[6], bytes[7]]);
    if version > FORMAT_VERSION {
        return Err(VaultError::UpdateRequired);
    }
    if version != FORMAT_VERSION {
        return Err(VaultError::MalformedBundle);
    }
    let flags = u16::from_be_bytes([bytes[8], bytes[9]]);
    if flags != 0 {
        return Err(VaultError::MalformedBundle);
    }
    let bundle_id: [u8; 16] = bytes[10..26]
        .try_into()
        .map_err(|_| VaultError::MalformedBundle)?;
    let declared_total = read_u64(bytes, 26)?;
    let header_len_u64 = read_u64(bytes, 34)?;
    let header_len = usize::try_from(header_len_u64).map_err(|_| VaultError::MalformedBundle)?;
    if header_len > MAX_HEADER_BYTES {
        return Err(VaultError::MalformedBundle);
    }
    if declared_total != bytes.len() as u64 {
        return Err(VaultError::MalformedBundle);
    }
    let mut pos = ARCHIVE_PREFIX_LEN;
    let header_bytes = take_slice(bytes, &mut pos, header_len)?;
    let manifest_len_u64 = read_u64_at(bytes, &mut pos)?;
    let manifest_len =
        usize::try_from(manifest_len_u64).map_err(|_| VaultError::MalformedBundle)?;
    if manifest_len > MAX_MANIFEST_BYTES {
        return Err(VaultError::MalformedBundle);
    }
    let manifest_bytes = take_slice(bytes, &mut pos, manifest_len)?;
    let blob_count = read_u64_at(bytes, &mut pos)?;
    if blob_count > MAX_BUNDLE_BLOBS {
        return Err(VaultError::MalformedBundle);
    }
    let blob_count_usize = usize::try_from(blob_count).map_err(|_| VaultError::MalformedBundle)?;
    let table_len = blob_count_usize
        .checked_mul(BLOB_TABLE_ENTRY_LEN)
        .ok_or(VaultError::MalformedBundle)?;
    if bytes.len().saturating_sub(pos) < table_len {
        return Err(VaultError::MalformedBundle);
    }

    let mut table: Vec<([u8; 16], u64, [u8; 32])> = Vec::with_capacity(blob_count_usize);
    let mut prev_id: Option<[u8; 16]> = None;
    for _ in 0..blob_count_usize {
        let blob_id: [u8; 16] = bytes[pos..pos + 16]
            .try_into()
            .map_err(|_| VaultError::MalformedBundle)?;
        pos += 16;
        let ciphertext_len = read_u64_at(bytes, &mut pos)?;
        if ciphertext_len < TAG_BYTES as u64 {
            return Err(VaultError::MalformedBundle);
        }
        let hash: [u8; 32] = bytes[pos..pos + 32]
            .try_into()
            .map_err(|_| VaultError::MalformedBundle)?;
        pos += 32;
        if let Some(prev) = prev_id
            && blob_id <= prev
        {
            return Err(VaultError::MalformedBundle);
        }
        prev_id = Some(blob_id);
        table.push((blob_id, ciphertext_len, hash));
    }

    let mut blobs = Vec::with_capacity(blob_count_usize);
    let mut sum = 0u64;
    for (blob_id, ciphertext_len, hash) in table {
        let blob_len_u64 = ciphertext_len
            .checked_add(NONCE_BYTES as u64)
            .ok_or(VaultError::MalformedBundle)?;
        let blob_len = usize::try_from(blob_len_u64).map_err(|_| VaultError::MalformedBundle)?;
        let blob = take_slice(bytes, &mut pos, blob_len)?;
        if sha256(blob) != hash {
            return Err(VaultError::BlobHashMismatch);
        }
        sum = sum
            .checked_add(blob_len_u64)
            .ok_or(VaultError::MalformedBundle)?;
        blobs.push(ArchiveBlob {
            blob_id,
            ciphertext_len,
            blob_sha256: hash,
            blob,
        });
    }
    if pos != bytes.len() {
        return Err(VaultError::MalformedBundle);
    }
    // Compute expected total from the fixed fields and checked blob lengths.
    let fixed = ARCHIVE_PREFIX_LEN
        .checked_add(header_len)
        .and_then(|v| v.checked_add(8))
        .and_then(|v| v.checked_add(manifest_len))
        .and_then(|v| v.checked_add(8))
        .and_then(|v| v.checked_add(table_len))
        .ok_or(VaultError::MalformedBundle)?;
    let expected = u64::try_from(fixed)
        .ok()
        .and_then(|v| v.checked_add(sum))
        .ok_or(VaultError::MalformedBundle)?;
    if expected != declared_total {
        return Err(VaultError::MalformedBundle);
    }

    Ok(ArchiveView {
        bundle_id,
        header_bytes,
        manifest_bytes,
        blobs,
    })
}

/// Fixed 90-byte split-part header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartHeader {
    /// Bundle ID; equals the archive's ID inside the payload.
    pub bundle_id: [u8; 16],
    /// 0-based index.
    pub part_index: u32,
    /// Total part count `1..=MAX_BUNDLE_PARTS`.
    pub part_count: u32,
    /// Byte offset of this payload in the archive.
    pub archive_offset: u64,
    /// Total archive length repeated in every part.
    pub archive_total_len: u64,
    /// Payload length in bytes; must be > 0.
    pub payload_len: u64,
    /// SHA-256 of the payload bytes.
    pub payload_sha256: [u8; 32],
}

/// A parsed part file with its verified payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartFile<'a> {
    /// Part header.
    pub header: PartHeader,
    /// Verified payload bytes.
    pub payload: &'a [u8],
}

impl PartHeader {
    /// Build and validate a part header for the given payload bytes.
    pub fn for_payload(
        bundle_id: [u8; 16],
        part_index: u32,
        part_count: u32,
        archive_offset: u64,
        archive_total_len: u64,
        payload: &[u8],
    ) -> Result<Self> {
        if payload.is_empty() {
            return Err(VaultError::MalformedBundle);
        }
        let payload_len = u64::try_from(payload.len()).map_err(|_| VaultError::LimitExceeded)?;
        let header = Self {
            bundle_id,
            part_index,
            part_count,
            archive_offset,
            archive_total_len,
            payload_len,
            payload_sha256: sha256(payload),
        };
        header.validate()?;
        Ok(header)
    }

    /// Validate all field constraints.
    pub fn validate(&self) -> Result<()> {
        if self.part_count == 0 || self.part_count > MAX_BUNDLE_PARTS {
            return Err(VaultError::MalformedBundle);
        }
        if self.part_index >= self.part_count {
            return Err(VaultError::InvalidPartSelection);
        }
        if self.payload_len == 0 {
            return Err(VaultError::MalformedBundle);
        }
        Ok(())
    }

    /// Encode the fixed 90-byte header.
    pub fn to_bytes(&self) -> [u8; PART_HEADER_LEN] {
        let mut out = [0u8; PART_HEADER_LEN];
        out[0..5].copy_from_slice(MAGIC);
        out[5] = OBJECT_TYPE_PART;
        out[6..8].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        out[8..10].copy_from_slice(&0u16.to_be_bytes());
        out[10..26].copy_from_slice(&self.bundle_id);
        out[26..30].copy_from_slice(&self.part_index.to_be_bytes());
        out[30..34].copy_from_slice(&self.part_count.to_be_bytes());
        out[34..42].copy_from_slice(&self.archive_offset.to_be_bytes());
        out[42..50].copy_from_slice(&self.archive_total_len.to_be_bytes());
        out[50..58].copy_from_slice(&self.payload_len.to_be_bytes());
        out[58..90].copy_from_slice(&self.payload_sha256);
        out
    }

    /// Parse a fixed 90-byte header and validate all fields including
    /// `part_index < part_count`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (header, _) = parse_part_header_inner(bytes, false).map_err(|e| match e {
            InnerPartError::UpdateRequired => VaultError::UpdateRequired,
            InnerPartError::Malformed => VaultError::MalformedBundle,
        })?;
        if header.part_index >= header.part_count {
            return Err(VaultError::InvalidPartSelection);
        }
        Ok(header)
    }
}

/// Parse a part file: exact file length `90 + payload_len`, header fields and
/// payload SHA-256 must all agree.
pub fn parse_part_file(bytes: &[u8]) -> Result<PartFile<'_>> {
    let header = PartHeader::parse(bytes)?;
    let payload = &bytes[PART_HEADER_LEN..];
    let expected_len =
        usize::try_from(header.payload_len).map_err(|_| VaultError::MalformedBundle)?;
    if payload.len() != expected_len {
        return Err(VaultError::MalformedBundle);
    }
    if sha256(payload) != header.payload_sha256 {
        return Err(VaultError::DamagedBundlePart);
    }
    Ok(PartFile { header, payload })
}

/// Encode one complete part file from header and payload, checking header
/// consistency.
pub fn encode_part_file(header: &PartHeader, payload: &[u8]) -> Result<Vec<u8>> {
    header.validate()?;
    if u64::try_from(payload.len()).ok() != Some(header.payload_len) {
        return Err(VaultError::MalformedBundle);
    }
    if sha256(payload) != header.payload_sha256 {
        return Err(VaultError::DamagedBundlePart);
    }
    let mut out = Vec::with_capacity(PART_HEADER_LEN + payload.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Split an archive into part files for the configured total part size.
/// `part_size` is the maximum total part file size, header included, and must
/// be in `MIN_PART_SIZE..=MAX_PART_SIZE`.
pub fn split_archive_into_parts(
    archive: &[u8],
    bundle_id: [u8; 16],
    part_size: u64,
) -> Result<Vec<Vec<u8>>> {
    if !(MIN_PART_SIZE..=MAX_PART_SIZE).contains(&part_size) {
        return Err(VaultError::MalformedBundle);
    }
    let capacity = part_size
        .checked_sub(PART_HEADER_LEN as u64)
        .ok_or(VaultError::MalformedBundle)?;
    if capacity == 0 {
        return Err(VaultError::MalformedBundle);
    }
    split_archive_with_capacity(archive, bundle_id, capacity)
}

fn split_archive_with_capacity(
    archive: &[u8],
    bundle_id: [u8; 16],
    capacity: u64,
) -> Result<Vec<Vec<u8>>> {
    if archive.is_empty() || capacity == 0 {
        return Err(VaultError::MalformedBundle);
    }
    let archive_len = u64::try_from(archive.len()).map_err(|_| VaultError::LimitExceeded)?;
    let part_count_u64 = archive_len
        .checked_add(capacity - 1)
        .ok_or(VaultError::LimitExceeded)?
        / capacity;
    if part_count_u64 == 0 || part_count_u64 > MAX_BUNDLE_PARTS as u64 {
        return Err(VaultError::LimitExceeded);
    }
    let part_count = u32::try_from(part_count_u64).map_err(|_| VaultError::LimitExceeded)?;
    let capacity_usize = usize::try_from(capacity).map_err(|_| VaultError::LimitExceeded)?;
    let mut parts = Vec::with_capacity(part_count as usize);
    let mut offset = 0usize;
    for index in 0..part_count {
        let end = offset.saturating_add(capacity_usize).min(archive.len());
        let payload = &archive[offset..end];
        let header = PartHeader::for_payload(
            bundle_id,
            index,
            part_count,
            offset as u64,
            archive_len,
            payload,
        )?;
        parts.push(encode_part_file(&header, payload)?);
        offset = end;
    }
    if offset != archive.len() {
        return Err(VaultError::MalformedBundle);
    }
    Ok(parts)
}

/// Conventional part file name used by export only.
pub fn part_file_name(bundle_id: &[u8; 16], part_index: u32, part_count: u32) -> String {
    format!(
        "drgv1-{}-part-{part_index:06}-of-{part_count:06}.drgpart",
        hex_lower(bundle_id)
    )
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// A selection problem found while interpreting user-selected part files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartSelectionIssue {
    /// A selected file is not a usable part (wrong magic/type/flags/fields).
    Unusable {
        /// Position in the caller-supplied selection.
        selection_index: usize,
    },
    /// A selected file uses a newer format version.
    UnsupportedVersion {
        /// Position in the caller-supplied selection.
        selection_index: usize,
    },
    /// Part index is outside `0..part_count`.
    OutOfRange {
        /// Header's part index.
        part_index: u32,
        /// Header's part count.
        part_count: u32,
    },
    /// A selected part belongs to a different bundle ID.
    MixedBundle {
        /// Position in the caller-supplied selection.
        selection_index: usize,
    },
    /// A selected part declares a different part count.
    MixedPartCount {
        /// Position in the caller-supplied selection.
        selection_index: usize,
    },
    /// A selected part declares a different archive total length.
    MixedArchiveLength {
        /// Position in the caller-supplied selection.
        selection_index: usize,
    },
    /// The same part index was selected more than once.
    DuplicateIndex {
        /// Duplicated part index.
        part_index: u32,
    },
    /// No selected part covers this index.
    MissingIndex {
        /// Missing part index.
        part_index: u32,
    },
    /// A selected part failed hash, offset or length checks.
    Damaged {
        /// Part index from its header.
        part_index: u32,
    },
    /// The assembled payload lengths do not equal `archive_total_len`.
    ArchiveLengthMismatch {
        /// Declared total.
        declared: u64,
        /// Sum of part payload lengths (or expected end offset).
        actual: u64,
    },
}

/// Result of interpreting a set of user-selected part files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartSelection {
    /// Assembled archive bytes when the selection is complete and valid.
    pub archive: Option<Vec<u8>>,
    /// All selection/header/hash/contiguity problems found.
    pub issues: Vec<PartSelectionIssue>,
    /// Reference bundle ID when at least one usable header was seen.
    pub bundle_id: Option<[u8; 16]>,
    /// Reference part count when at least one usable header was seen.
    pub part_count: Option<u32>,
    /// Reference archive total length when at least one usable header was seen.
    pub archive_total_len: Option<u64>,
}

impl PartSelection {
    /// True when exactly a complete valid part set was selected.
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty() && self.archive.is_some()
    }
}

/// Identify selected part files only by their own 90-byte headers and
/// assemble them in index order when complete. Never uses filenames or
/// directory listings, and never scans siblings.
pub fn assemble_selected_parts(files: &[&[u8]]) -> PartSelection {
    let mut issues: Vec<PartSelectionIssue> = Vec::new();
    let mut ref_meta: Option<([u8; 16], u32, u64)> = None;

    // (header, payload slice) for parts matching the reference metadata.
    let mut entries: BTreeMap<u32, (PartHeader, &[u8], bool)> = BTreeMap::new();

    for (selection_index, bytes) in files.iter().enumerate() {
        let parsed = parse_part_header_inner(bytes, false);
        let (header, payload) = match parsed {
            Ok((header, _)) => {
                let payload = &bytes[PART_HEADER_LEN..];
                match usize::try_from(header.payload_len) {
                    Ok(expected) if payload.len() == expected => (header, payload),
                    _ => {
                        issues.push(PartSelectionIssue::Unusable { selection_index });
                        continue;
                    }
                }
            }
            Err(InnerPartError::UpdateRequired) => {
                issues.push(PartSelectionIssue::UnsupportedVersion { selection_index });
                continue;
            }
            Err(InnerPartError::Malformed) => {
                issues.push(PartSelectionIssue::Unusable { selection_index });
                continue;
            }
        };

        if header.part_index >= header.part_count {
            issues.push(PartSelectionIssue::OutOfRange {
                part_index: header.part_index,
                part_count: header.part_count,
            });
            continue;
        }

        let meta = (
            header.bundle_id,
            header.part_count,
            header.archive_total_len,
        );
        let reference = match ref_meta {
            Some(reference) => reference,
            None => {
                ref_meta = Some(meta);
                meta
            }
        };
        if header.bundle_id != reference.0 {
            issues.push(PartSelectionIssue::MixedBundle { selection_index });
            continue;
        }
        if header.part_count != reference.1 {
            issues.push(PartSelectionIssue::MixedPartCount { selection_index });
            continue;
        }
        if header.archive_total_len != reference.2 {
            issues.push(PartSelectionIssue::MixedArchiveLength { selection_index });
            continue;
        }
        let damaged = sha256(payload) != header.payload_sha256;
        if entries.contains_key(&header.part_index) {
            issues.push(PartSelectionIssue::DuplicateIndex {
                part_index: header.part_index,
            });
            continue;
        }
        if damaged {
            issues.push(PartSelectionIssue::Damaged {
                part_index: header.part_index,
            });
        }
        entries.insert(header.part_index, (header, payload, damaged));
    }

    let (bundle_id, part_count, total) = match ref_meta {
        Some(meta) => meta,
        None => {
            return PartSelection {
                archive: None,
                issues,
                bundle_id: None,
                part_count: None,
                archive_total_len: None,
            };
        }
    };

    for index in 0..part_count {
        if !entries.contains_key(&index) {
            issues.push(PartSelectionIssue::MissingIndex { part_index: index });
        }
    }

    let mut expected_offset = 0u64;
    let mut overflowed = false;
    for index in 0..part_count {
        if let Some((header, _payload, _damaged)) = entries.get(&index) {
            if header.archive_offset != expected_offset {
                push_damaged(&mut issues, index);
            }
            match expected_offset.checked_add(header.payload_len) {
                Some(next) => expected_offset = next,
                None => {
                    overflowed = true;
                    push_damaged(&mut issues, index);
                    expected_offset = u64::MAX;
                }
            }
        }
    }
    if overflowed || expected_offset != total {
        issues.push(PartSelectionIssue::ArchiveLengthMismatch {
            declared: total,
            actual: expected_offset,
        });
    }

    let archive = if issues.is_empty() {
        // Only assemble after the selected payloads have been checked against
        // both their hashes and the declared total, so allocation is bounded
        // by bytes actually present.
        let total_usize = match usize::try_from(total) {
            Ok(v) => v,
            Err(_) => {
                issues.push(PartSelectionIssue::ArchiveLengthMismatch {
                    declared: total,
                    actual: expected_offset,
                });
                0
            }
        };
        if issues.is_empty() {
            let mut out = Vec::with_capacity(total_usize);
            for index in 0..part_count {
                if let Some((_header, payload, _damaged)) = entries.get(&index) {
                    out.extend_from_slice(payload);
                }
            }
            if out.len() == total_usize {
                Some(out)
            } else {
                issues.push(PartSelectionIssue::ArchiveLengthMismatch {
                    declared: total,
                    actual: out.len() as u64,
                });
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    PartSelection {
        archive,
        issues,
        bundle_id: Some(bundle_id),
        part_count: Some(part_count),
        archive_total_len: Some(total),
    }
}

fn push_damaged(issues: &mut Vec<PartSelectionIssue>, part_index: u32) {
    let issue = PartSelectionIssue::Damaged { part_index };
    if !issues.contains(&issue) {
        issues.push(issue);
    }
}

enum InnerPartError {
    UpdateRequired,
    Malformed,
}

/// Parse header fields; when `enforce_index` is false, `part_index >= part_count`
/// is returned rather than rejected so the selection reporter can include it.
fn parse_part_header_inner(
    bytes: &[u8],
    enforce_index: bool,
) -> core::result::Result<(PartHeader, bool), InnerPartError> {
    if bytes.len() < PART_HEADER_LEN {
        return Err(InnerPartError::Malformed);
    }
    if &bytes[0..5] != MAGIC || bytes[5] != OBJECT_TYPE_PART {
        return Err(InnerPartError::Malformed);
    }
    let version = u16::from_be_bytes([bytes[6], bytes[7]]);
    if version > FORMAT_VERSION {
        return Err(InnerPartError::UpdateRequired);
    }
    if version != FORMAT_VERSION {
        return Err(InnerPartError::Malformed);
    }
    let flags = u16::from_be_bytes([bytes[8], bytes[9]]);
    if flags != 0 {
        return Err(InnerPartError::Malformed);
    }
    let bundle_id: [u8; 16] = bytes[10..26]
        .try_into()
        .map_err(|_| InnerPartError::Malformed)?;
    let part_index = u32::from_be_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
    let part_count = u32::from_be_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    let archive_offset = u64::from_be_bytes(
        bytes[34..42]
            .try_into()
            .map_err(|_| InnerPartError::Malformed)?,
    );
    let archive_total_len = u64::from_be_bytes(
        bytes[42..50]
            .try_into()
            .map_err(|_| InnerPartError::Malformed)?,
    );
    let payload_len = u64::from_be_bytes(
        bytes[50..58]
            .try_into()
            .map_err(|_| InnerPartError::Malformed)?,
    );
    let payload_sha256: [u8; 32] = bytes[58..90]
        .try_into()
        .map_err(|_| InnerPartError::Malformed)?;

    if part_count == 0 || part_count > MAX_BUNDLE_PARTS || payload_len == 0 {
        return Err(InnerPartError::Malformed);
    }
    if enforce_index && part_index >= part_count {
        return Err(InnerPartError::Malformed);
    }
    Ok((
        PartHeader {
            bundle_id,
            part_index,
            part_count,
            archive_offset,
            archive_total_len,
            payload_len,
            payload_sha256,
        },
        true,
    ))
}

fn checked_add_usize(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b).ok_or(VaultError::LimitExceeded)
}

fn checked_mul_usize(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b).ok_or(VaultError::LimitExceeded)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or(VaultError::MalformedBundle)
}

fn read_u64_at(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let value = read_u64(bytes, *pos)?;
    *pos = pos.checked_add(8).ok_or(VaultError::MalformedBundle)?;
    Ok(value)
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).ok_or(VaultError::MalformedBundle)?;
    let slice = bytes.get(*pos..end).ok_or(VaultError::MalformedBundle)?;
    *pos = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn blob(seed: u8, len: usize) -> Vec<u8> {
        vec![seed; len]
    }

    #[test]
    fn archive_round_trip_and_hash_checks() {
        let header = vec![1u8; 64];
        let manifest = vec![2u8; 80];
        let b1 = blob(3, 40);
        let b2 = blob(4, 128);
        let archive = encode_archive_with_bundle_id(
            [9u8; 16],
            &header,
            &manifest,
            &[([2u8; 16], b2.as_slice()), ([1u8; 16], b1.as_slice())],
        )
        .unwrap();
        let view = parse_archive(&archive).unwrap();
        assert_eq!(view.bundle_id, [9u8; 16]);
        assert_eq!(view.header_bytes, header);
        assert_eq!(view.manifest_bytes, manifest);
        assert_eq!(view.blobs.len(), 2);
        assert_eq!(view.blobs[0].blob_id, [1u8; 16]);
        assert_eq!(view.blobs[1].blob_id, [2u8; 16]);

        let mut tampered = archive.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            parse_archive(&tampered).unwrap_err(),
            VaultError::BlobHashMismatch
        );
    }

    #[test]
    fn archive_rejects_unsorted_duplicate_and_trailing() {
        let header = vec![1u8; 64];
        let manifest = vec![2u8; 80];
        let b = blob(3, 40);
        // Duplicate blob IDs.
        assert!(matches!(
            encode_archive_with_bundle_id(
                [9u8; 16],
                &header,
                &manifest,
                &[([1u8; 16], b.as_slice()), ([1u8; 16], b.as_slice())],
            ),
            Err(VaultError::DuplicateBlob)
        ));
        let archive = encode_archive_with_bundle_id(
            [9u8; 16],
            &header,
            &manifest,
            &[([1u8; 16], b.as_slice())],
        )
        .unwrap();
        let mut trailing = archive.clone();
        trailing.push(0);
        assert!(parse_archive(&trailing).is_err());
        let mut version = archive.clone();
        version[7] = 2;
        assert_eq!(
            parse_archive(&version).unwrap_err(),
            VaultError::UpdateRequired
        );
    }

    #[test]
    fn parts_round_trip_with_custom_capacity() {
        let archive = vec![7u8; 100];
        let parts = split_archive_with_capacity(&archive, [5u8; 16], 30).unwrap();
        assert_eq!(parts.len(), 4);
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let selection = assemble_selected_parts(&refs);
        assert!(selection.is_ok(), "{selection:?}");
        assert_eq!(selection.archive.as_deref(), Some(archive.as_slice()));

        // Out of order selection still assembles by header index.
        let reordered = [refs[2], refs[0], refs[3], refs[1]];
        let selection = assemble_selected_parts(&reordered);
        assert!(selection.is_ok());
        assert_eq!(selection.archive.as_deref(), Some(archive.as_slice()));
    }

    #[test]
    fn selection_reports_missing_duplicate_mixed_out_of_range_damaged() {
        let archive = vec![7u8; 100];
        let parts = split_archive_with_capacity(&archive, [5u8; 16], 30).unwrap();
        assert_eq!(parts.len(), 4);
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();

        // Missing part.
        let sel = assemble_selected_parts(&[refs[0], refs[2], refs[3]]);
        assert!(
            sel.issues
                .contains(&PartSelectionIssue::MissingIndex { part_index: 1 })
        );
        assert!(sel.archive.is_none());

        // Duplicate index.
        let sel = assemble_selected_parts(&[refs[0], refs[0], refs[1], refs[2], refs[3]]);
        assert!(
            sel.issues
                .contains(&PartSelectionIssue::DuplicateIndex { part_index: 0 })
        );

        // Damaged payload.
        let mut damaged = parts[1].clone();
        *damaged.last_mut().unwrap() ^= 1;
        let sel = assemble_selected_parts(&[refs[0], &damaged, refs[2], refs[3]]);
        assert!(
            sel.issues
                .contains(&PartSelectionIssue::Damaged { part_index: 1 })
        );

        // Mixed bundle.
        let other = split_archive_with_capacity(&archive, [6u8; 16], 30).unwrap();
        let sel = assemble_selected_parts(&[refs[0], refs[1], refs[2], &other[3]]);
        assert!(
            sel.issues
                .iter()
                .any(|i| matches!(i, PartSelectionIssue::MixedBundle { .. }))
        );

        // Out-of-range index: craft a part whose header claims index >= count.
        let header = PartHeader {
            bundle_id: [5u8; 16],
            part_index: 7,
            part_count: 4,
            archive_offset: 0,
            archive_total_len: 100,
            payload_len: 10,
            payload_sha256: sha256(&[1u8; 10]),
        };
        assert!(encode_part_file(&header, &[1u8; 10]).is_err());
        let mut raw_bad = Vec::new();
        raw_bad.extend_from_slice(&header.to_bytes());
        raw_bad.extend_from_slice(&[1u8; 10]);
        let sel = assemble_selected_parts(&[refs[0], refs[1], refs[2], &raw_bad]);
        assert!(sel.issues.contains(&PartSelectionIssue::OutOfRange {
            part_index: 7,
            part_count: 4
        }));
    }
}
