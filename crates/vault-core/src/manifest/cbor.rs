#![forbid(unsafe_code)]

//! Strict canonical CBOR codec for the manifest (`FORMAT.md` section 6.2).
//!
//! Decoding parses the closed schema directly from the bounded plaintext with
//! a single streaming pass, rejecting non-canonical primitives, map keys and
//! trailing bytes as it goes. Encoding writes canonical CBOR directly into a
//! pre-sized buffer. Neither path builds a generic CBOR value tree.

use crate::crypto::keys::ThumbKey;
use crate::error::{Result, VaultError};
use crate::limits::{
    MAX_CBOR_DEPTH, MAX_CHUNKS_PER_ITEM, MAX_FOLDERS, MAX_ITEMS, MAX_THUMBNAIL_PLAINTEXT,
};
use crate::manifest::schema::{
    Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat,
};

/// Decode and validate a manifest CBOR byte string.
///
/// Strict primitive decoding plus the closed schema and canonical map-key
/// order make any accepted input byte-for-byte canonical.
pub fn cbor_to_manifest(bytes: &[u8]) -> Result<Manifest> {
    match decode_strict(bytes) {
        Ok(manifest) => {
            if manifest.schema_version > 1 {
                return Err(VaultError::UpdateRequired);
            }
            if manifest.schema_version != 1 {
                return Err(VaultError::MalformedManifest);
            }
            manifest.validate()?;
            Ok(manifest)
        }
        Err(_) => {
            // A future schema may change shape or add fields, so the strict
            // decoder cannot accept it. Reproduce the reference decoder's
            // generic CBOR syntax pass and top-level version pre-check to
            // distinguish a newer schema from malformed input.
            if generic_reports_newer_schema(bytes) {
                Err(VaultError::UpdateRequired)
            } else {
                Err(VaultError::MalformedManifest)
            }
        }
    }
}

/// Structurally decode a canonical manifest without schema-version or
/// cross-field validation.
fn decode_strict(bytes: &[u8]) -> Result<Manifest> {
    let mut decoder = Decoder { bytes, pos: 0 };
    let manifest = decoder.read_manifest()?;
    if decoder.pos != bytes.len() {
        return Err(VaultError::MalformedManifest);
    }
    Ok(manifest)
}

/// Canonical CBOR byte length of one item entry (used for batch budget
/// estimates).
pub(crate) fn encoded_item_len(item: &Item) -> Result<usize> {
    item_len(item)
}

/// Encode a typed manifest into canonical CBOR bytes.
pub fn manifest_to_cbor_bytes(manifest: &Manifest) -> Result<Vec<u8>> {
    manifest.validate()?;
    let len = manifest_len(manifest)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| VaultError::MalformedManifest)?;
    write_manifest(&mut out, manifest);
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

// ── canonical encoder ──────────────────────────────────────────────────

fn prefix_len(n: u64) -> usize {
    if n < 24 {
        1
    } else if n <= u64::from(u8::MAX) {
        2
    } else if n <= u64::from(u16::MAX) {
        3
    } else if n <= u64::from(u32::MAX) {
        5
    } else {
        9
    }
}

fn add(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b).ok_or(VaultError::MalformedManifest)
}

fn bytes_len(bytes: &[u8]) -> Result<usize> {
    let n = u64::try_from(bytes.len()).map_err(|_| VaultError::MalformedManifest)?;
    add(prefix_len(n), bytes.len())
}

fn text_len(text: &str) -> Result<usize> {
    bytes_len(text.as_bytes())
}

fn opt_bytes_len<const N: usize>(value: &Option<[u8; N]>) -> usize {
    match value {
        Some(_) => prefix_len(N as u64) + N,
        None => 1,
    }
}

fn opt_u64_len(value: Option<u64>) -> usize {
    match value {
        Some(n) => prefix_len(n),
        None => 1,
    }
}

fn folder_len(folder: &Folder) -> Result<usize> {
    let mut total = prefix_len(3);
    total = add(total, prefix_len(1))?;
    total = add(total, bytes_len(&folder.folder_id)?)?;
    total = add(total, prefix_len(2))?;
    total = add(total, opt_bytes_len(&folder.parent_id))?;
    total = add(total, prefix_len(3))?;
    total = add(total, text_len(&folder.name)?)?;
    Ok(total)
}

fn chunk_len(chunk: &Chunk) -> Result<usize> {
    let mut total = prefix_len(3);
    total = add(total, prefix_len(1))?;
    total = add(total, bytes_len(&chunk.blob_id)?)?;
    total = add(total, prefix_len(2))?;
    total = add(total, prefix_len(chunk.ciphertext_len))?;
    total = add(total, prefix_len(3))?;
    total = add(total, bytes_len(&chunk.blob_sha256)?)?;
    Ok(total)
}

fn thumbnail_len(thumb: &Thumbnail) -> Result<usize> {
    let mut total = prefix_len(6);
    total = add(total, prefix_len(1))?;
    total = add(total, bytes_len(&thumb.blob_id)?)?;
    total = add(total, prefix_len(2))?;
    total = add(total, prefix_len(thumb.format as u64))?;
    total = add(total, prefix_len(3))?;
    total = add(total, prefix_len(thumb.plaintext_len))?;
    total = add(total, prefix_len(4))?;
    total = add(total, prefix_len(thumb.ciphertext_len))?;
    total = add(total, prefix_len(5))?;
    total = add(total, bytes_len(&thumb.blob_sha256)?)?;
    total = add(total, prefix_len(6))?;
    total = add(total, bytes_len(thumb.key.as_bytes())?)?;
    Ok(total)
}

fn opt_thumbnail_len(thumb: &Option<Thumbnail>) -> Result<usize> {
    match thumb {
        Some(t) => thumbnail_len(t),
        None => Ok(1),
    }
}

fn item_len(item: &Item) -> Result<usize> {
    let mut total = prefix_len(13);
    for key in 1..=13u64 {
        total = add(total, prefix_len(key))?;
        match key {
            1 => total = add(total, bytes_len(&item.file_id)?)?,
            2 => total = add(total, opt_bytes_len(&item.folder_id))?,
            3 => total = add(total, text_len(&item.name)?)?,
            4 => total = add(total, text_len(&item.mime)?)?,
            5 => total = add(total, prefix_len(item.kind as u64))?,
            6 => total = add(total, prefix_len(item.size))?,
            7 => total = add(total, prefix_len(item.chunk_size))?,
            8 => total = add(total, prefix_len(item.chunk_count))?,
            9 => {
                let n =
                    u64::try_from(item.chunks.len()).map_err(|_| VaultError::MalformedManifest)?;
                total = add(total, prefix_len(n))?;
                for chunk in &item.chunks {
                    total = add(total, chunk_len(chunk)?)?;
                }
            }
            10 => total = add(total, bytes_len(&item.file_key)?)?,
            11 => total = add(total, prefix_len(item.scrub as u64))?,
            12 => total = add(total, opt_u64_len(item.duration_ms))?,
            13 => total = add(total, opt_thumbnail_len(&item.thumbnail)?)?,
            _ => {}
        }
    }
    Ok(total)
}

fn folders_len(folders: &[Folder]) -> Result<usize> {
    let n = u64::try_from(folders.len()).map_err(|_| VaultError::MalformedManifest)?;
    let mut total = prefix_len(n);
    for folder in folders {
        total = add(total, folder_len(folder)?)?;
    }
    Ok(total)
}

fn items_len(items: &[Item]) -> Result<usize> {
    let n = u64::try_from(items.len()).map_err(|_| VaultError::MalformedManifest)?;
    let mut total = prefix_len(n);
    for item in items {
        total = add(total, item_len(item)?)?;
    }
    Ok(total)
}

fn manifest_len(manifest: &Manifest) -> Result<usize> {
    let mut total = prefix_len(4);
    total = add(total, prefix_len(1))?;
    total = add(total, prefix_len(manifest.schema_version))?;
    total = add(total, prefix_len(2))?;
    total = add(total, prefix_len(manifest.generation))?;
    total = add(total, prefix_len(3))?;
    total = add(total, folders_len(&manifest.folders)?)?;
    total = add(total, prefix_len(4))?;
    total = add(total, items_len(&manifest.items)?)?;
    Ok(total)
}

fn put_type_len(out: &mut Vec<u8>, major: u8, n: u64) {
    let base = major << 5;
    if n < 24 {
        out.push(base | (n as u8));
    } else if n <= u64::from(u8::MAX) {
        out.push(base | 24);
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(base | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(base | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn put_uint(out: &mut Vec<u8>, n: u64) {
    put_type_len(out, 0, n);
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_type_len(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    put_type_len(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

fn put_opt_bytes<const N: usize>(out: &mut Vec<u8>, value: &Option<[u8; N]>) {
    match value {
        Some(bytes) => put_bytes(out, bytes),
        None => out.push(0xf6),
    }
}

fn put_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(n) => put_uint(out, n),
        None => out.push(0xf6),
    }
}

fn put_folder(out: &mut Vec<u8>, folder: &Folder) {
    put_type_len(out, 5, 3);
    put_uint(out, 1);
    put_bytes(out, &folder.folder_id);
    put_uint(out, 2);
    put_opt_bytes(out, &folder.parent_id);
    put_uint(out, 3);
    put_text(out, &folder.name);
}

fn put_chunk(out: &mut Vec<u8>, chunk: &Chunk) {
    put_type_len(out, 5, 3);
    put_uint(out, 1);
    put_bytes(out, &chunk.blob_id);
    put_uint(out, 2);
    put_uint(out, chunk.ciphertext_len);
    put_uint(out, 3);
    put_bytes(out, &chunk.blob_sha256);
}

fn put_thumbnail(out: &mut Vec<u8>, thumb: &Thumbnail) {
    put_type_len(out, 5, 6);
    put_uint(out, 1);
    put_bytes(out, &thumb.blob_id);
    put_uint(out, 2);
    put_uint(out, thumb.format as u64);
    put_uint(out, 3);
    put_uint(out, thumb.plaintext_len);
    put_uint(out, 4);
    put_uint(out, thumb.ciphertext_len);
    put_uint(out, 5);
    put_bytes(out, &thumb.blob_sha256);
    put_uint(out, 6);
    put_bytes(out, thumb.key.as_bytes());
}

fn put_opt_thumbnail(out: &mut Vec<u8>, thumb: &Option<Thumbnail>) {
    match thumb {
        Some(t) => put_thumbnail(out, t),
        None => out.push(0xf6),
    }
}

fn put_item(out: &mut Vec<u8>, item: &Item) {
    put_type_len(out, 5, 13);
    put_uint(out, 1);
    put_bytes(out, &item.file_id);
    put_uint(out, 2);
    put_opt_bytes(out, &item.folder_id);
    put_uint(out, 3);
    put_text(out, &item.name);
    put_uint(out, 4);
    put_text(out, &item.mime);
    put_uint(out, 5);
    put_uint(out, item.kind as u64);
    put_uint(out, 6);
    put_uint(out, item.size);
    put_uint(out, 7);
    put_uint(out, item.chunk_size);
    put_uint(out, 8);
    put_uint(out, item.chunk_count);
    put_uint(out, 9);
    put_type_len(out, 4, item.chunks.len() as u64);
    for chunk in &item.chunks {
        put_chunk(out, chunk);
    }
    put_uint(out, 10);
    put_bytes(out, &item.file_key);
    put_uint(out, 11);
    put_uint(out, item.scrub as u64);
    put_uint(out, 12);
    put_opt_u64(out, item.duration_ms);
    put_uint(out, 13);
    put_opt_thumbnail(out, &item.thumbnail);
}

fn write_manifest(out: &mut Vec<u8>, manifest: &Manifest) {
    put_type_len(out, 5, 4);
    put_uint(out, 1);
    put_uint(out, manifest.schema_version);
    put_uint(out, 2);
    put_uint(out, manifest.generation);
    put_uint(out, 3);
    put_type_len(out, 4, manifest.folders.len() as u64);
    for folder in &manifest.folders {
        put_folder(out, folder);
    }
    put_uint(out, 4);
    put_type_len(out, 4, manifest.items.len() as u64);
    for item in &manifest.items {
        put_item(out, item);
    }
}

// ── canonical typed decoder ────────────────────────────────────────────

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn read_byte(&mut self) -> Result<u8> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or(VaultError::MalformedManifest)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_raw(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(VaultError::MalformedManifest)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(VaultError::MalformedManifest)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_be(&mut self, n: usize) -> Result<u64> {
        let bytes = self.read_raw(n)?;
        let mut value = 0u64;
        for &byte in bytes {
            value = (value << 8) | u64::from(byte);
        }
        Ok(value)
    }

    /// Read a canonical definite-length header (majors 0..=5).
    fn read_header(&mut self) -> Result<(u8, u64)> {
        let byte = self.read_byte()?;
        let major = byte >> 5;
        let additional = byte & 0x1f;
        let arg = match additional {
            0..=23 => u64::from(additional),
            24 => {
                let value = u64::from(self.read_byte()?);
                if value < 24 {
                    return Err(VaultError::MalformedManifest);
                }
                value
            }
            25 => {
                let value = self.read_be(2)?;
                if value < 0x100 {
                    return Err(VaultError::MalformedManifest);
                }
                value
            }
            26 => {
                let value = self.read_be(4)?;
                if value < 0x1_0000 {
                    return Err(VaultError::MalformedManifest);
                }
                value
            }
            27 => {
                let value = self.read_be(8)?;
                if value < 0x1_0000_0000 {
                    return Err(VaultError::MalformedManifest);
                }
                value
            }
            _ => return Err(VaultError::MalformedManifest),
        };
        Ok((major, arg))
    }

    fn read_uint(&mut self) -> Result<u64> {
        let (major, value) = self.read_header()?;
        if major == 0 {
            Ok(value)
        } else {
            Err(VaultError::MalformedManifest)
        }
    }

    fn read_expected_uint(&mut self, expected: u64) -> Result<()> {
        if self.read_uint()? == expected {
            Ok(())
        } else {
            Err(VaultError::MalformedManifest)
        }
    }

    fn read_len(&mut self, major: u8) -> Result<usize> {
        let (actual_major, value) = self.read_header()?;
        if actual_major != major {
            return Err(VaultError::MalformedManifest);
        }
        usize::try_from(value).map_err(|_| VaultError::MalformedManifest)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_len(2)?;
        self.read_raw(len)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self.read_bytes()?;
        if slice.len() != N {
            return Err(VaultError::MalformedManifest);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_text(&mut self, max_len: usize) -> Result<String> {
        let len = self.read_len(3)?;
        if len > max_len {
            return Err(VaultError::MalformedManifest);
        }
        let slice = self.read_raw(len)?;
        let text = std::str::from_utf8(slice).map_err(|_| VaultError::MalformedManifest)?;
        Ok(text.to_owned())
    }

    fn peek_null(&mut self) -> Result<bool> {
        if self.bytes.get(self.pos) == Some(&0xf6) {
            self.pos += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn read_opt_fixed<const N: usize>(&mut self) -> Result<Option<[u8; N]>> {
        if self.peek_null()? {
            Ok(None)
        } else {
            Ok(Some(self.read_fixed::<N>()?))
        }
    }

    fn read_opt_uint(&mut self) -> Result<Option<u64>> {
        if self.peek_null()? {
            Ok(None)
        } else {
            Ok(Some(self.read_uint()?))
        }
    }

    fn reserve_vec<T>(len: usize, limit: usize) -> Result<Vec<T>> {
        if len > limit {
            return Err(VaultError::MalformedManifest);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| VaultError::MalformedManifest)?;
        Ok(out)
    }

    fn read_manifest(&mut self) -> Result<Manifest> {
        if self.read_len(5)? != 4 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(1)?;
        let schema_version = self.read_uint()?;
        self.read_expected_uint(2)?;
        let generation = self.read_uint()?;
        self.read_expected_uint(3)?;
        let folder_count = self.read_len(4)?;
        let mut folders = Self::reserve_vec(folder_count, MAX_FOLDERS as usize)?;
        for _ in 0..folder_count {
            folders.push(self.read_folder()?);
        }
        self.read_expected_uint(4)?;
        let item_count = self.read_len(4)?;
        let mut items = Self::reserve_vec(item_count, MAX_ITEMS as usize)?;
        for _ in 0..item_count {
            items.push(self.read_item()?);
        }
        Ok(Manifest {
            schema_version,
            generation,
            folders,
            items,
        })
    }

    fn read_folder(&mut self) -> Result<Folder> {
        if self.read_len(5)? != 3 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(1)?;
        let folder_id = self.read_fixed::<16>()?;
        self.read_expected_uint(2)?;
        let parent_id = self.read_opt_fixed::<16>()?;
        self.read_expected_uint(3)?;
        let name = self.read_text(255)?;
        Ok(Folder {
            folder_id,
            parent_id,
            name,
        })
    }

    fn read_item(&mut self) -> Result<Item> {
        if self.read_len(5)? != 13 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(1)?;
        let file_id = self.read_fixed::<16>()?;
        self.read_expected_uint(2)?;
        let folder_id = self.read_opt_fixed::<16>()?;
        self.read_expected_uint(3)?;
        let name = self.read_text(255)?;
        self.read_expected_uint(4)?;
        let mime = self.read_text(127)?;
        self.read_expected_uint(5)?;
        let kind = ItemKind::try_from(self.read_uint()?)?;
        self.read_expected_uint(6)?;
        let size = self.read_uint()?;
        self.read_expected_uint(7)?;
        let chunk_size = self.read_uint()?;
        self.read_expected_uint(8)?;
        let chunk_count = self.read_uint()?;
        self.read_expected_uint(9)?;
        let chunks = self.read_chunks(chunk_count)?;
        self.read_expected_uint(10)?;
        let file_key = self.read_fixed::<32>()?;
        self.read_expected_uint(11)?;
        let scrub = ScrubMode::try_from(self.read_uint()?)?;
        self.read_expected_uint(12)?;
        let duration_ms = self.read_opt_uint()?;
        self.read_expected_uint(13)?;
        let thumbnail = self.read_opt_thumbnail()?;
        Ok(Item {
            file_id,
            folder_id,
            name,
            mime,
            kind,
            size,
            chunk_size,
            chunk_count,
            chunks,
            file_key,
            scrub,
            duration_ms,
            thumbnail,
        })
    }

    fn read_chunks(&mut self, chunk_count: u64) -> Result<Vec<Chunk>> {
        let count = self.read_len(4)?;
        if count > MAX_CHUNKS_PER_ITEM as usize
            || u64::try_from(count).map_err(|_| VaultError::MalformedManifest)? != chunk_count
        {
            return Err(VaultError::MalformedManifest);
        }
        let mut chunks = Self::reserve_vec(count, MAX_CHUNKS_PER_ITEM as usize)?;
        for _ in 0..count {
            chunks.push(self.read_chunk()?);
        }
        Ok(chunks)
    }

    fn read_chunk(&mut self) -> Result<Chunk> {
        if self.read_len(5)? != 3 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(1)?;
        let blob_id = self.read_fixed::<16>()?;
        self.read_expected_uint(2)?;
        let ciphertext_len = self.read_uint()?;
        self.read_expected_uint(3)?;
        let blob_sha256 = self.read_fixed::<32>()?;
        Ok(Chunk {
            blob_id,
            ciphertext_len,
            blob_sha256,
        })
    }

    fn read_opt_thumbnail(&mut self) -> Result<Option<Thumbnail>> {
        if self.peek_null()? {
            return Ok(None);
        }
        if self.read_len(5)? != 6 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(1)?;
        let blob_id = self.read_fixed::<16>()?;
        self.read_expected_uint(2)?;
        let format = ThumbnailFormat::try_from(self.read_uint()?)?;
        self.read_expected_uint(3)?;
        let plaintext_len = self.read_uint()?;
        if plaintext_len == 0 || plaintext_len > MAX_THUMBNAIL_PLAINTEXT as u64 {
            return Err(VaultError::MalformedManifest);
        }
        self.read_expected_uint(4)?;
        let ciphertext_len = self.read_uint()?;
        self.read_expected_uint(5)?;
        let blob_sha256 = self.read_fixed::<32>()?;
        self.read_expected_uint(6)?;
        let key_bytes = zeroize::Zeroizing::new(self.read_fixed::<32>()?);
        let key = ThumbKey::from_bytes(&key_bytes);
        Ok(Some(Thumbnail {
            blob_id,
            format,
            plaintext_len,
            ciphertext_len,
            blob_sha256,
            key,
        }))
    }
}

// ── newer-schema pre-check with reference CBOR semantics ──────────────

/// A generic scalar summary needed for the manifest version pre-check.
#[derive(Clone, Copy)]
enum GenericScalar {
    /// A CBOR value that `Value::Integer` converts to `u64`.
    Unsigned(u64),
    /// Any other value (negative integer, large integer tag, container,
    /// bytes, text, float, boolean, null, or an arbitrary tag).
    Other,
}

enum GenericHead {
    Unsigned(u64),
    Negative,
    Bytes(Option<usize>),
    Text(Option<usize>),
    Array(Option<usize>),
    Map(Option<usize>),
    Tag(u64),
    Float,
    Simple(u8),
    Break,
}

struct GenericParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> GenericParser<'a> {
    fn read_be(&mut self, n: usize) -> Option<u64> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        let mut value = 0u64;
        for &byte in slice {
            value = (value << 8) | u64::from(byte);
        }
        Some(value)
    }

    fn read_raw(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_head(&mut self) -> Option<GenericHead> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos += 1;
        let major = byte >> 5;
        let additional = byte & 0x1f;
        if (28..=30).contains(&additional) {
            return None;
        }
        if major == 7 {
            return match additional {
                0..=23 => Some(GenericHead::Simple(additional)),
                24 => Some(GenericHead::Simple(self.read_be(1)? as u8)),
                25 => {
                    self.read_be(2)?;
                    Some(GenericHead::Float)
                }
                26 => {
                    self.read_be(4)?;
                    Some(GenericHead::Float)
                }
                27 => {
                    self.read_be(8)?;
                    Some(GenericHead::Float)
                }
                31 => Some(GenericHead::Break),
                _ => None,
            };
        }
        let is_more = additional == 31;
        let arg = if is_more {
            None
        } else {
            Some(match additional {
                0..=23 => u64::from(additional),
                24 => self.read_be(1)?,
                25 => self.read_be(2)?,
                26 => self.read_be(4)?,
                27 => self.read_be(8)?,
                _ => return None,
            })
        };
        let length = || -> Option<Option<usize>> {
            if is_more {
                Some(None)
            } else {
                Some(Some(usize::try_from(arg?).ok()?))
            }
        };
        match major {
            0 => Some(GenericHead::Unsigned(arg?)),
            1 => {
                arg?;
                Some(GenericHead::Negative)
            }
            2 => Some(GenericHead::Bytes(length()?)),
            3 => Some(GenericHead::Text(length()?)),
            4 => Some(GenericHead::Array(length()?)),
            5 => Some(GenericHead::Map(length()?)),
            6 => Some(GenericHead::Tag(arg?)),
            _ => None,
        }
    }

    fn skip_segments(&mut self, text: bool, len: Option<usize>) -> Option<()> {
        if let Some(len) = len {
            let slice = self.read_raw(len)?;
            if text && std::str::from_utf8(slice).is_err() {
                return None;
            }
            return Some(());
        }
        // Reference decoder accepts nested indefinite bytes/text segments.
        let mut nested = 1usize;
        loop {
            let save = self.pos;
            match self.read_head()? {
                GenericHead::Break => {
                    if nested == 1 {
                        return Some(());
                    }
                    nested -= 1;
                }
                GenericHead::Bytes(Some(len)) if !text => {
                    self.read_raw(len)?;
                }
                GenericHead::Text(Some(len)) if text => {
                    let slice = self.read_raw(len)?;
                    if std::str::from_utf8(slice).is_err() {
                        return None;
                    }
                }
                GenericHead::Bytes(None) if !text => nested += 1,
                GenericHead::Text(None) if text => nested += 1,
                _ => {
                    self.pos = save;
                    return None;
                }
            }
        }
    }

    fn parse_value(&mut self, recurse: usize) -> Option<GenericScalar> {
        match self.read_head()? {
            GenericHead::Unsigned(value) => Some(GenericScalar::Unsigned(value)),
            GenericHead::Negative => Some(GenericScalar::Other),
            GenericHead::Bytes(len) => {
                self.skip_segments(false, len)?;
                Some(GenericScalar::Other)
            }
            GenericHead::Text(len) => {
                self.skip_segments(true, len)?;
                Some(GenericScalar::Other)
            }
            GenericHead::Array(len) => {
                if recurse == 0 {
                    return None;
                }
                self.parse_array(len, recurse - 1)?;
                Some(GenericScalar::Other)
            }
            GenericHead::Map(len) => {
                if recurse == 0 {
                    return None;
                }
                self.parse_map(len, recurse - 1)?;
                Some(GenericScalar::Other)
            }
            GenericHead::Tag(tag) => self.parse_tag(tag, recurse),
            GenericHead::Float => Some(GenericScalar::Other),
            GenericHead::Simple(20..=23) => Some(GenericScalar::Other),
            GenericHead::Simple(_) | GenericHead::Break => None,
        }
    }

    fn parse_array(&mut self, len: Option<usize>, recurse: usize) -> Option<()> {
        if let Some(len) = len {
            for _ in 0..len {
                self.parse_value(recurse)?;
            }
            return Some(());
        }
        loop {
            let save = self.pos;
            if matches!(self.read_head()?, GenericHead::Break) {
                return Some(());
            }
            self.pos = save;
            self.parse_value(recurse)?;
        }
    }

    fn parse_map(&mut self, len: Option<usize>, recurse: usize) -> Option<()> {
        if let Some(len) = len {
            for _ in 0..len {
                self.parse_value(recurse)?;
                self.parse_value(recurse)?;
            }
            return Some(());
        }
        loop {
            let save = self.pos;
            if matches!(self.read_head()?, GenericHead::Break) {
                return Some(());
            }
            self.pos = save;
            self.parse_value(recurse)?;
            self.parse_value(recurse)?;
        }
    }

    fn parse_tag(&mut self, tag: u64, recurse: usize) -> Option<GenericScalar> {
        let save = self.pos;
        let head = self.read_head()?;
        match (tag, head) {
            (2 | 3, GenericHead::Bytes(Some(len))) if len <= 16 => {
                let slice = self.read_raw(len)?;
                let mut raw = 0u128;
                for &byte in slice {
                    raw = (raw << 8) | u128::from(byte);
                }
                if tag == 2 {
                    if raw <= u128::from(u64::MAX) {
                        Some(GenericScalar::Unsigned(raw as u64))
                    } else {
                        Some(GenericScalar::Other)
                    }
                } else if raw > i128::MAX as u128 {
                    None
                } else {
                    Some(GenericScalar::Other)
                }
            }
            _ => {
                self.pos = save;
                if recurse == 0 {
                    return None;
                }
                self.parse_value(recurse - 1)?;
                Some(GenericScalar::Other)
            }
        }
    }
}

/// Return true exactly when the reference decoder would report
/// `UpdateRequired` for this input after its generic CBOR parse: the top level
/// is a map whose keys are strictly ascending non-negative u64 integers and
/// whose first key is 1 with a u64 integer value greater than 1.
fn generic_reports_newer_schema(bytes: &[u8]) -> bool {
    let mut parser = GenericParser { bytes, pos: 0 };
    let Ok(head) = parser.read_head().ok_or(()) else {
        return false;
    };
    let GenericHead::Map(len) = head else {
        return false;
    };
    let recurse = MAX_CBOR_DEPTH - 1;
    let mut prev_key: Option<u64> = None;
    let mut first_key: Option<u64> = None;
    let mut first_value: Option<GenericScalar> = None;

    let mut parse_entry = |parser: &mut GenericParser<'_>, index: usize| -> bool {
        let Some(GenericScalar::Unsigned(key)) = parser.parse_value(recurse) else {
            return false;
        };
        if let Some(last) = prev_key
            && key <= last
        {
            return false;
        }
        let Some(value) = parser.parse_value(recurse) else {
            return false;
        };
        if index == 0 {
            first_key = Some(key);
            first_value = Some(value);
        }
        prev_key = Some(key);
        true
    };

    match len {
        Some(len) => {
            for index in 0..len {
                if !parse_entry(&mut parser, index) {
                    return false;
                }
            }
        }
        None => {
            let mut index = 0usize;
            loop {
                let save = parser.pos;
                match parser.read_head() {
                    Some(GenericHead::Break) => break,
                    Some(_) => parser.pos = save,
                    None => return false,
                }
                if !parse_entry(&mut parser, index) {
                    return false;
                }
                index = index.saturating_add(1);
            }
        }
    };
    if parser.pos != bytes.len() {
        return false;
    }
    first_key == Some(1) && matches!(first_value, Some(GenericScalar::Unsigned(value)) if value > 1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn zero_key() -> [u8; 32] {
        [0u8; 32]
    }

    fn empty_manifest() -> Manifest {
        Manifest {
            schema_version: 1,
            generation: 1,
            folders: vec![],
            items: vec![],
        }
    }

    #[test]
    fn round_trip_empty_manifest() {
        let m = empty_manifest();
        let bytes = manifest_to_cbor_bytes(&m).unwrap();
        let decoded = cbor_to_manifest(&bytes).unwrap();
        assert_eq!(decoded, m);
    }

    #[test]
    fn round_trip_with_folder_and_item() {
        let mut m = empty_manifest();
        m.folders.push(Folder {
            folder_id: [1u8; 16],
            parent_id: None,
            name: "Vacation".to_string(),
        });
        m.items.push(Item {
            file_id: [2u8; 16],
            folder_id: Some([1u8; 16]),
            name: "photo.jpg".to_string(),
            mime: "image/jpeg".to_string(),
            kind: ItemKind::Image,
            size: 0,
            chunk_size: crate::limits::MIN_CHUNK_SIZE,
            chunk_count: 0,
            chunks: vec![],
            file_key: zero_key(),
            scrub: ScrubMode::ModeA,
            duration_ms: None,
            thumbnail: None,
        });
        let bytes = manifest_to_cbor_bytes(&m).unwrap();
        let decoded = cbor_to_manifest(&bytes).unwrap();
        assert_eq!(decoded, m);
    }

    #[test]
    fn unknown_key_rejected() {
        let bytes: Vec<u8> = vec![0xa1, 0x19, 0x00, 0x63, 0xf6];
        assert_eq!(
            cbor_to_manifest(&bytes).unwrap_err(),
            VaultError::MalformedManifest
        );
    }

    #[test]
    fn duplicate_key_rejected() {
        let bytes: Vec<u8> = vec![0xa2, 0x01, 0x01, 0x01, 0x02];
        assert_eq!(
            cbor_to_manifest(&bytes).unwrap_err(),
            VaultError::MalformedManifest
        );
    }

    #[test]
    fn keys_not_ascending_rejected() {
        let bytes: Vec<u8> = vec![0xa2, 0x02, 0x01, 0x01, 0x01];
        assert_eq!(
            cbor_to_manifest(&bytes).unwrap_err(),
            VaultError::MalformedManifest
        );
    }

    #[test]
    fn boolean_value_rejected() {
        let bytes: Vec<u8> = vec![0xa1, 0x01, 0xf5];
        assert_eq!(
            cbor_to_manifest(&bytes).unwrap_err(),
            VaultError::MalformedManifest
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let m = empty_manifest();
        let canonical = manifest_to_cbor_bytes(&m).unwrap();
        let mut with_trailing = canonical.clone();
        with_trailing.push(0x00);
        assert_eq!(
            cbor_to_manifest(&with_trailing).unwrap_err(),
            VaultError::MalformedManifest
        );
    }

    #[test]
    fn newer_schema_variants_report_update_required() {
        assert_eq!(
            cbor_to_manifest(&[0xa4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80]).unwrap_err(),
            VaultError::UpdateRequired
        );
        assert_eq!(
            cbor_to_manifest(&[0xa1, 0x01, 0x02]).unwrap_err(),
            VaultError::UpdateRequired
        );
        // Non-canonical integer for the newer version still reports update
        // required, matching the reference decoder's pre-check.
        assert_eq!(
            cbor_to_manifest(&[0xa4, 0x01, 0x18, 0x02, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80])
                .unwrap_err(),
            VaultError::UpdateRequired
        );
    }

    #[test]
    fn malformed_newer_schema_still_rejected() {
        assert_eq!(
            cbor_to_manifest(&[0xa2, 0x01, 0x02, 0x02, 0x01]).unwrap_err(),
            VaultError::UpdateRequired
        );
        assert_eq!(
            cbor_to_manifest(&[0xa2, 0x02, 0x01, 0x01, 0x02]).unwrap_err(),
            VaultError::MalformedManifest
        );
        let mut trailing = vec![0xa1, 0x01, 0x02];
        trailing.push(0);
        assert_eq!(
            cbor_to_manifest(&trailing).unwrap_err(),
            VaultError::MalformedManifest
        );
    }
}
