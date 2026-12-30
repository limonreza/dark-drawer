#![forbid(unsafe_code)]

//! Typed manifest schema (`FORMAT.md` section 6).
//!
//! Every map uses integer keys. All fields are closed: unknown keys reject the
//! manifest. Folders and items are sorted ascending by ID; chunks are in
//! plaintext order by array position.

use std::collections::BTreeSet;

use zeroize::Zeroize;

use crate::crypto::keys::ThumbKey;
use crate::error::VaultError;
use crate::limits::{MAX_CHUNK_SIZE, MAX_FOLDER_DEPTH, MAX_FOLDERS, MAX_ITEMS, MIN_CHUNK_SIZE};

/// Top-level manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Must be 1.
    pub schema_version: u64,
    /// 1 on initial manifest; incremented once per committed batch.
    pub generation: u64,
    /// Folders, sorted ascending by `folder_id`.
    pub folders: Vec<Folder>,
    /// Items, sorted ascending by `file_id`.
    pub items: Vec<Item>,
}

/// A folder in the vault tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    /// Unique across folders; never equal to an item ID.
    pub folder_id: [u8; 16],
    /// Null for a top-level folder; otherwise an existing folder.
    pub parent_id: Option<[u8; 16]>,
    /// 1..=255 UTF-8 bytes; not exactly `.` or `..`; unique among siblings.
    pub name: String,
}

impl Drop for Folder {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

/// Kind of media item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Image = 1,
    Video = 2,
    Audio = 3,
    Other = 4,
}

impl TryFrom<u64> for ItemKind {
    type Error = crate::error::VaultError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(ItemKind::Image),
            2 => Ok(ItemKind::Video),
            3 => Ok(ItemKind::Audio),
            4 => Ok(ItemKind::Other),
            _ => Err(crate::error::VaultError::MalformedManifest),
        }
    }
}

/// Scrub mode for a media item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubMode {
    /// Mode A: metadata scrubbed.
    ModeA = 1,
    /// Mode B: original bytes preserved.
    ModeB = 2,
}

impl TryFrom<u64> for ScrubMode {
    type Error = crate::error::VaultError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(ScrubMode::ModeA),
            2 => Ok(ScrubMode::ModeB),
            _ => Err(crate::error::VaultError::MalformedManifest),
        }
    }
}

/// A media item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Unique across items; never equal to a folder ID.
    pub file_id: [u8; 16],
    /// Null for vault root; otherwise an existing folder.
    pub folder_id: Option<[u8; 16]>,
    /// Same name rules as folders; unique among items in the same folder.
    pub name: String,
    /// Lowercase `type/subtype`, 1..=127 ASCII bytes.
    pub mime: String,
    /// 1=image, 2=video, 3=audio, 4=other. Must agree with MIME top-level type.
    pub kind: ItemKind,
    /// Total plaintext bytes.
    pub size: u64,
    /// Plaintext bytes per chunk; `MIN_CHUNK_SIZE ..= MAX_CHUNK_SIZE`.
    pub chunk_size: u64,
    /// 0 when `size == 0`; otherwise `ceil(size/chunk_size)`.
    pub chunk_count: u64,
    /// Chunks in plaintext order; length exactly `chunk_count`.
    pub chunks: Vec<Chunk>,
    /// Random 256-bit FileKey for this item.
    pub file_key: [u8; 32],
    /// 1=Mode A scrubbed, 2=Mode B preserved_original.
    pub scrub: ScrubMode,
    /// Media duration if known; null for image/other.
    pub duration_ms: Option<u64>,
    /// Optional thumbnail.
    pub thumbnail: Option<Thumbnail>,
}

impl Drop for Item {
    fn drop(&mut self) {
        self.name.zeroize();
        self.mime.zeroize();
        self.file_key.zeroize();
    }
}

/// A chunk reference in an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Globally unique across every chunk and thumbnail.
    pub blob_id: [u8; 16],
    /// Exactly `P + 16` for the chunk's derived plaintext length `P`.
    pub ciphertext_len: u64,
    /// SHA-256 of the complete blob (`Nonce || Ciphertext`).
    pub blob_sha256: [u8; 32],
}

/// Thumbnail format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailFormat {
    Jpeg = 1,
    Png = 2,
    WebP = 3,
}

impl TryFrom<u64> for ThumbnailFormat {
    type Error = crate::error::VaultError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(ThumbnailFormat::Jpeg),
            2 => Ok(ThumbnailFormat::Png),
            3 => Ok(ThumbnailFormat::WebP),
            _ => Err(crate::error::VaultError::MalformedManifest),
        }
    }
}

/// A thumbnail reference.
#[derive(Clone, PartialEq, Eq)]
pub struct Thumbnail {
    /// Globally unique across every chunk and thumbnail.
    pub blob_id: [u8; 16],
    /// 1=JPEG, 2=PNG, 3=WebP.
    pub format: ThumbnailFormat,
    /// 1..=1 MiB plaintext bytes.
    pub plaintext_len: u64,
    /// Exactly `plaintext_len + 16`.
    pub ciphertext_len: u64,
    /// SHA-256 of the whole thumbnail blob.
    pub blob_sha256: [u8; 32],
    /// Random 256-bit ThumbKey; unique to this thumbnail.
    pub key: ThumbKey,
}

impl core::fmt::Debug for Thumbnail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Thumbnail")
            .field("blob_id", &self.blob_id)
            .field("format", &self.format)
            .field("plaintext_len", &self.plaintext_len)
            .field("ciphertext_len", &self.ciphertext_len)
            .field("blob_sha256", &self.blob_sha256)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Validation rules applied to a parsed manifest.
impl Manifest {
    /// Validate all cross-field rules and limits (`FORMAT.md` section 6.4).
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.schema_version > 1 {
            return Err(VaultError::UpdateRequired);
        }
        if self.schema_version != 1 {
            return Err(VaultError::MalformedManifest);
        }
        if self.folders.len() > MAX_FOLDERS as usize {
            return Err(VaultError::MalformedManifest);
        }
        if self.items.len() > MAX_ITEMS as usize {
            return Err(VaultError::MalformedManifest);
        }
        if self.generation == 0 {
            return Err(VaultError::MalformedManifest);
        }

        // Folder IDs are sorted ascending, so ordering enforces uniqueness and
        // parent lookups need no map allocation. Sibling sets borrow names.
        let mut folder_siblings: BTreeSet<(Option<[u8; 16]>, &str)> = BTreeSet::new();
        let mut prev_folder: Option<[u8; 16]> = None;
        for folder in &self.folders {
            if let Some(prev) = prev_folder
                && folder.folder_id <= prev
            {
                return Err(VaultError::MalformedManifest);
            }
            prev_folder = Some(folder.folder_id);

            validate_name(&folder.name)?;
            if !folder_siblings.insert((folder.parent_id, folder.name.as_str())) {
                return Err(VaultError::MalformedManifest);
            }
        }

        // Folder references exist, graph is acyclic, and depth <= 64.
        for folder in &self.folders {
            let mut visited: BTreeSet<[u8; 16]> = BTreeSet::new();
            visited.insert(folder.folder_id);
            let mut depth: u64 = 1;
            let mut current = folder.parent_id;
            while let Some(parent_id) = current {
                if depth >= MAX_FOLDER_DEPTH {
                    return Err(VaultError::MalformedManifest);
                }
                if !visited.insert(parent_id) {
                    return Err(VaultError::MalformedManifest);
                }
                let parent = self
                    .folders
                    .binary_search_by(|candidate| candidate.folder_id.cmp(&parent_id))
                    .ok()
                    .map(|index| &self.folders[index])
                    .ok_or(VaultError::MalformedManifest)?;
                depth += 1;
                current = parent.parent_id;
            }
        }

        // Items sorted ascending by file_id; unique; never equal to a folder ID.
        let mut item_siblings: BTreeSet<(Option<[u8; 16]>, &str)> = BTreeSet::new();
        let mut blob_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut prev_item: Option<[u8; 16]> = None;
        for item in &self.items {
            if self
                .folders
                .binary_search_by(|folder| folder.folder_id.cmp(&item.file_id))
                .is_ok()
            {
                return Err(VaultError::MalformedManifest);
            }
            if let Some(prev) = prev_item
                && item.file_id <= prev
            {
                return Err(VaultError::MalformedManifest);
            }
            prev_item = Some(item.file_id);

            if let Some(folder_id) = item.folder_id
                && self
                    .folders
                    .binary_search_by(|folder| folder.folder_id.cmp(&folder_id))
                    .is_err()
            {
                return Err(VaultError::MalformedManifest);
            }

            validate_name(&item.name)?;
            if !item_siblings.insert((item.folder_id, item.name.as_str())) {
                return Err(VaultError::MalformedManifest);
            }

            if !valid_mime(&item.mime) {
                return Err(VaultError::MalformedManifest);
            }

            // Kind must agree with MIME top-level type.
            let top = item.mime.split('/').next().unwrap_or("");
            let expected_kind = match top {
                "image" => ItemKind::Image,
                "video" => ItemKind::Video,
                "audio" => ItemKind::Audio,
                _ => ItemKind::Other,
            };
            if item.kind != expected_kind {
                return Err(VaultError::MalformedManifest);
            }

            // duration_ms is null for image/other; audio/video may be null.
            if matches!(item.kind, ItemKind::Image | ItemKind::Other) && item.duration_ms.is_some()
            {
                return Err(VaultError::MalformedManifest);
            }

            if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&item.chunk_size) {
                return Err(VaultError::MalformedManifest);
            }

            // Chunk layout rules (FORMAT.md section 5.2).
            if item.size == 0 {
                if item.chunk_count != 0 || !item.chunks.is_empty() {
                    return Err(VaultError::MalformedManifest);
                }
            } else {
                let expected_count =
                    crate::format::chunk::chunk_count_for_size(item.size, item.chunk_size)
                        .map_err(|_| VaultError::MalformedManifest)?;
                if item.chunk_count != expected_count {
                    return Err(VaultError::MalformedManifest);
                }
                if item.chunks.len() != item.chunk_count as usize {
                    return Err(VaultError::MalformedManifest);
                }
                for (index, chunk) in item.chunks.iter().enumerate() {
                    let expected_len = crate::format::chunk::chunk_plaintext_len(
                        item.size,
                        item.chunk_size,
                        index as u64,
                    )
                    .map_err(|_| VaultError::MalformedManifest)?;
                    let expected_ciphertext = expected_len
                        .checked_add(16)
                        .ok_or(VaultError::MalformedManifest)?;
                    if chunk.ciphertext_len != expected_ciphertext {
                        return Err(VaultError::MalformedManifest);
                    }
                }
            }

            // FileKeys are never reused by another item/blob/key.
            if !keys.insert(item.file_key) {
                return Err(VaultError::MalformedManifest);
            }

            // Thumbnail bounds and key uniqueness.
            if let Some(thumb) = &item.thumbnail {
                if thumb.plaintext_len == 0
                    || thumb.plaintext_len > crate::limits::MAX_THUMBNAIL_PLAINTEXT as u64
                {
                    return Err(VaultError::MalformedManifest);
                }
                let expected_ct = thumb
                    .plaintext_len
                    .checked_add(16)
                    .ok_or(VaultError::MalformedManifest)?;
                if thumb.ciphertext_len != expected_ct {
                    return Err(VaultError::MalformedManifest);
                }
                if !keys.insert(*thumb.key.as_bytes()) {
                    return Err(VaultError::MalformedManifest);
                }
                if !blob_ids.insert(thumb.blob_id) {
                    return Err(VaultError::MalformedManifest);
                }
            }

            // Collect chunk blob IDs for global uniqueness.
            for chunk in &item.chunks {
                if !blob_ids.insert(chunk.blob_id) {
                    return Err(VaultError::MalformedManifest);
                }
            }
        }

        Ok(())
    }
}

/// Validate item metadata fields that are independent of chunk contents.
pub(crate) fn validate_item_metadata(
    mime: &str,
    kind: ItemKind,
    duration_ms: Option<u64>,
    chunk_size: u64,
) -> Result<(), VaultError> {
    if !valid_mime(mime) {
        return Err(VaultError::MalformedManifest);
    }
    let top = mime.split('/').next().unwrap_or("");
    let expected_kind = match top {
        "image" => ItemKind::Image,
        "video" => ItemKind::Video,
        "audio" => ItemKind::Audio,
        _ => ItemKind::Other,
    };
    if kind != expected_kind {
        return Err(VaultError::MalformedManifest);
    }
    if matches!(kind, ItemKind::Image | ItemKind::Other) && duration_ms.is_some() {
        return Err(VaultError::MalformedManifest);
    }
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(VaultError::MalformedManifest);
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), VaultError> {
    crate::manifest::naming::validate_name(name).map_err(|_| VaultError::MalformedManifest)
}

/// RFC 6838 restricted-name `type/subtype`: lowercase ASCII, both parts
/// non-empty and starting alphanumeric, restricted charset, no parameters.
fn valid_mime(mime: &str) -> bool {
    if mime.is_empty() || mime.len() > 127 || !mime.is_ascii() {
        return false;
    }
    if mime != mime.to_ascii_lowercase() {
        return false;
    }
    let mut parts = mime.split('/');
    let (Some(top), Some(sub), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    valid_mime_part(top) && valid_mime_part(sub)
}

fn valid_mime_part(part: &str) -> bool {
    let bytes = part.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    rest.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
            )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::limits::MIN_CHUNK_SIZE;

    fn zero_id() -> [u8; 16] {
        [0u8; 16]
    }

    fn zero_key() -> [u8; 32] {
        [0u8; 32]
    }

    #[test]
    fn empty_manifest_validates() {
        let m = Manifest {
            schema_version: 1,
            generation: 1,
            folders: vec![],
            items: vec![],
        };
        assert!(m.validate().is_ok());
    }

    #[test]
    fn duplicate_folder_id_rejected() {
        let id = zero_id();
        let m = Manifest {
            schema_version: 1,
            generation: 1,
            folders: vec![
                Folder {
                    folder_id: id,
                    parent_id: None,
                    name: "a".to_string(),
                },
                Folder {
                    folder_id: id,
                    parent_id: None,
                    name: "b".to_string(),
                },
            ],
            items: vec![],
        };
        assert!(m.validate().is_err());
    }

    #[test]
    fn item_id_equal_folder_id_rejected() {
        let id = zero_id();
        let m = Manifest {
            schema_version: 1,
            generation: 1,
            folders: vec![Folder {
                folder_id: id,
                parent_id: None,
                name: "a".to_string(),
            }],
            items: vec![Item {
                file_id: id,
                folder_id: None,
                name: "a".to_string(),
                mime: "image/png".to_string(),
                kind: ItemKind::Image,
                size: 0,
                chunk_size: MIN_CHUNK_SIZE,
                chunk_count: 0,
                chunks: vec![],
                file_key: zero_key(),
                scrub: ScrubMode::ModeA,
                duration_ms: None,
                thumbnail: None,
            }],
        };
        assert!(m.validate().is_err());
    }

    #[test]
    fn dot_and_dotdot_names_rejected() {
        let bad = Item {
            file_id: [1u8; 16],
            folder_id: None,
            name: ".".to_string(),
            mime: "image/png".to_string(),
            kind: ItemKind::Image,
            size: 0,
            chunk_size: MIN_CHUNK_SIZE,
            chunk_count: 0,
            chunks: vec![],
            file_key: zero_key(),
            scrub: ScrubMode::ModeA,
            duration_ms: None,
            thumbnail: None,
        };
        let mut m = Manifest {
            schema_version: 1,
            generation: 1,
            folders: vec![],
            items: vec![bad],
        };
        assert!(m.validate().is_err());

        m.items[0].name = "..".to_string();
        assert!(m.validate().is_err());
    }
}
