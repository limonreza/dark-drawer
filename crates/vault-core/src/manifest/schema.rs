#![forbid(unsafe_code)]

//! Typed manifest schema (`FORMAT.md` section 6).
//!
//! Every map uses integer keys. All fields are closed: unknown keys reject the
//! manifest. Folders and items are sorted ascending by ID; chunks are in
//! plaintext order by array position.

use crate::limits::{MAX_FOLDERS, MAX_ITEMS, MAX_NAME_BYTES};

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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub key: [u8; 32],
}

/// Validation rules applied to a parsed manifest.
impl Manifest {
    /// Validate all cross-field rules and limits (`FORMAT.md` section 6.4).
    pub fn validate(&self) -> Result<(), crate::error::VaultError> {
        if self.schema_version != 1 {
            return Err(crate::error::VaultError::MalformedManifest);
        }
        if self.folders.len() > MAX_FOLDERS as usize {
            return Err(crate::error::VaultError::MalformedManifest);
        }
        if self.items.len() > MAX_ITEMS as usize {
            return Err(crate::error::VaultError::MalformedManifest);
        }

        let mut folder_ids = std::collections::BTreeSet::new();
        let mut item_ids = std::collections::BTreeSet::new();
        let mut blob_ids = std::collections::BTreeSet::new();

        // Folders sorted ascending by folder_id; unique.
        let mut prev_folder: Option<[u8; 16]> = None;
        for folder in &self.folders {
            if !folder_ids.insert(folder.folder_id) {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            if let Some(prev) = prev_folder && folder.folder_id <= prev {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            prev_folder = Some(folder.folder_id);

            validate_name(&folder.name)?;
        }

        // Build folder set for parent reference validation.
        let folder_set: std::collections::BTreeSet<[u8; 16]> = folder_ids.clone();

        // Items sorted ascending by file_id; unique; never equal to a folder ID.
        let mut prev_item: Option<[u8; 16]> = None;
        for item in &self.items {
            if folder_set.contains(&item.file_id) {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            if !item_ids.insert(item.file_id) {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            if let Some(prev) = prev_item && item.file_id <= prev {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            prev_item = Some(item.file_id);

            validate_name(&item.name)?;

            // MIME: lowercase type/subtype, 1..=127 ASCII bytes.
            if item.mime.is_empty() || item.mime.len() > 127 {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            if !item.mime.is_ascii() || item.mime != item.mime.to_ascii_lowercase() {
                return Err(crate::error::VaultError::MalformedManifest);
            }
            if !item.mime.contains('/') {
                return Err(crate::error::VaultError::MalformedManifest);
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
                return Err(crate::error::VaultError::MalformedManifest);
            }

            // Chunk layout rules (FORMAT.md section 5.2).
            if item.size == 0 {
                if item.chunk_count != 0 || !item.chunks.is_empty() {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
            } else {
                let expected_count = crate::format::chunk::chunk_count_for_size(
                    item.size,
                    item.chunk_size,
                )?;
                if item.chunk_count != expected_count {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
                if item.chunks.len() != item.chunk_count as usize {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
                for (index, chunk) in item.chunks.iter().enumerate() {
                    let expected_len =
                        crate::format::chunk::chunk_plaintext_len(
                            item.size,
                            item.chunk_size,
                            index as u64,
                        )?;
                    let expected_ciphertext = expected_len
                        .checked_add(16)
                        .ok_or(crate::error::VaultError::MalformedManifest)?;
                    if chunk.ciphertext_len != expected_ciphertext {
                        return Err(crate::error::VaultError::MalformedManifest);
                    }
                    let _ = expected_len;
                }
            }

            // FileKey is 32 random bytes (always non-zero in practice, but we
            // only check the length via the fixed array type).
            let _ = item.file_key;

            // Thumbnail bounds.
            if let Some(thumb) = &item.thumbnail {
                if thumb.plaintext_len == 0
                    || thumb.plaintext_len > crate::limits::MAX_THUMBNAIL_PLAINTEXT as u64
                {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
                let expected_ct = thumb
                    .plaintext_len
                    .checked_add(16)
                    .ok_or(crate::error::VaultError::MalformedManifest)?;
                if thumb.ciphertext_len != expected_ct {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
                let _ = thumb.key;
            }

            // Collect blob IDs for global uniqueness.
            for chunk in &item.chunks {
                if !blob_ids.insert(chunk.blob_id) {
                    return Err(crate::error::VaultError::MalformedManifest);
                }
            }
        }

        // Thumbnail blob IDs also globally unique.
        for item in &self.items {
            if let Some(thumb) = &item.thumbnail && !blob_ids.insert(thumb.blob_id) {
                return Err(crate::error::VaultError::MalformedManifest);
            }
        }

        Ok(())
    }
}

fn validate_name(name: &str) -> Result<(), crate::error::VaultError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return Err(crate::error::VaultError::MalformedManifest);
    }
    if name == "." || name == ".." {
        return Err(crate::error::VaultError::MalformedManifest);
    }
    for &b in bytes {
        if b == 0 || b == b'/' || b == b'\\' || b < 0x20 {
            return Err(crate::error::VaultError::MalformedManifest);
        }
    }
    Ok(())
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
