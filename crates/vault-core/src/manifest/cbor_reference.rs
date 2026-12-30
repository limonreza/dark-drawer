#![forbid(unsafe_code)]

//! Strict CBOR codec for the manifest (`FORMAT.md` section 6.2).
//!
//! Decoding parses into `ciborium::Value` with recursion limit 8, then validates
//! against the closed schema. Encoding builds `ciborium::Value` maps with
//! integer keys in ascending order and serializes through `ciborium`. A
//! byte-for-byte round-trip check rejects any non-canonical encoding.

use crate::crypto::keys::ThumbKey;
use crate::error::{Result, VaultError};
use crate::limits::MAX_CBOR_DEPTH;
use crate::manifest::schema::{
    Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat,
};
use ciborium::value::Integer;
use ciborium::{Value, de, ser};
use zeroize::Zeroizing;

/// Decode and validate a manifest CBOR byte string.
///
/// Performs: CBOR parse (recursion limit 8) → closed-schema validation → typed
/// conversion → re-encode → byte-for-byte canonical comparison.
pub fn cbor_to_manifest(bytes: &[u8]) -> Result<Manifest> {
    let value = parse_cbor(bytes)?;
    let manifest = value_to_manifest(&value)?;
    manifest.validate()?;
    let round_tripped = manifest_to_cbor_bytes(&manifest)?;
    if round_tripped != bytes {
        return Err(VaultError::MalformedManifest);
    }
    Ok(manifest)
}

/// Canonical CBOR byte length of one item entry (used for batch budget
/// estimates).
#[allow(dead_code)]
pub(crate) fn encoded_item_len(item: &Item) -> Result<usize> {
    let value = item_to_value(item)?;
    let bytes = value_to_bytes(&value)?;
    Ok(bytes.len())
}

/// Encode a typed manifest into canonical CBOR bytes.
pub fn manifest_to_cbor_bytes(manifest: &Manifest) -> Result<Vec<u8>> {
    manifest.validate()?;
    let value = manifest_to_value(manifest)?;
    value_to_bytes(&value)
}

/// Parse raw CBOR bytes into a `Value`, rejecting trailing bytes and excessive
/// nesting.
fn parse_cbor(bytes: &[u8]) -> Result<Value> {
    let mut reader = std::io::Cursor::new(bytes);
    let value: Value = de::from_reader_with_recursion_limit(&mut reader, MAX_CBOR_DEPTH)
        .map_err(|_| VaultError::MalformedManifest)?;
    let remaining = bytes.len() - reader.position() as usize;
    if remaining != 0 {
        return Err(VaultError::MalformedManifest);
    }
    Ok(value)
}

/// Serialize a `Value` to canonical CBOR bytes.
fn value_to_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ser::into_writer(value, &mut out).map_err(|_| VaultError::MalformedManifest)?;
    Ok(out)
}

/// Validate a `Value` against the closed manifest schema and convert to typed
/// structs.
fn value_to_manifest(value: &Value) -> Result<Manifest> {
    let map = req_map(value)?;
    let keys = map_keys_ascending(map)?;

    // The schema version is the first key in canonical order. Check it before
    // validating the rest so a future schema reports "update the app" rather
    // than a malformed-manifest error caused by unknown/new fields.
    if let Some((Value::Integer(key), first_value)) = map.first()
        && u64::try_from(*key).ok() == Some(1)
    {
        let first_schema = req_u64(first_value)?;
        if first_schema > 1 {
            return Err(VaultError::UpdateRequired);
        }
    }

    let mut schema_version: Option<u64> = None;
    let mut generation: Option<u64> = None;
    let mut folders: Option<Vec<Folder>> = None;
    let mut items: Option<Vec<Item>> = None;

    for (key, (_map_key, map_value)) in keys.iter().zip(map.iter()) {
        match key {
            1 => schema_version = Some(req_u64(map_value)?),
            2 => generation = Some(req_u64(map_value)?),
            3 => folders = Some(value_to_folders(req_array(map_value)?)?),
            4 => items = Some(value_to_items(req_array(map_value)?)?),
            _ => return Err(VaultError::MalformedManifest),
        }
    }

    let schema_version = schema_version.ok_or(VaultError::MalformedManifest)?;
    let generation = generation.ok_or(VaultError::MalformedManifest)?;
    let folders = folders.ok_or(VaultError::MalformedManifest)?;
    let items = items.ok_or(VaultError::MalformedManifest)?;

    if schema_version > 1 {
        return Err(VaultError::UpdateRequired);
    }
    if schema_version != 1 {
        return Err(VaultError::MalformedManifest);
    }

    Ok(Manifest {
        schema_version,
        generation,
        folders,
        items,
    })
}

/// Convert a `Manifest` back to a canonical `Value`.
fn manifest_to_value(manifest: &Manifest) -> Result<Value> {
    Ok(Value::Map(vec![
        (int_value(1), int_value(manifest.schema_version)),
        (int_value(2), int_value(manifest.generation)),
        (int_value(3), folders_to_value(&manifest.folders)?),
        (int_value(4), items_to_value(&manifest.items)?),
    ]))
}

fn int_value(n: u64) -> Value {
    Value::Integer(Integer::from(n))
}

fn folders_to_value(folders: &[Folder]) -> Result<Value> {
    folders
        .iter()
        .map(|f| {
            Ok(Value::Map(vec![
                (int_value(1), bytes_value(&f.folder_id)),
                (int_value(2), option_bytes_value(&f.parent_id)),
                (int_value(3), text_value(&f.name)),
            ]))
        })
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

fn items_to_value(items: &[Item]) -> Result<Value> {
    items
        .iter()
        .map(item_to_value)
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

fn item_to_value(item: &Item) -> Result<Value> {
    Ok(Value::Map(vec![
        (int_value(1), bytes_value(&item.file_id)),
        (int_value(2), option_bytes_value(&item.folder_id)),
        (int_value(3), text_value(&item.name)),
        (int_value(4), text_value(&item.mime)),
        (int_value(5), int_value(item.kind as u64)),
        (int_value(6), int_value(item.size)),
        (int_value(7), int_value(item.chunk_size)),
        (int_value(8), int_value(item.chunk_count)),
        (int_value(9), chunks_to_value(&item.chunks)?),
        (int_value(10), bytes_value(&item.file_key)),
        (int_value(11), int_value(item.scrub as u64)),
        (int_value(12), option_u64_value(item.duration_ms)),
        (int_value(13), option_thumbnail_value(&item.thumbnail)?),
    ]))
}

fn chunks_to_value(chunks: &[Chunk]) -> Result<Value> {
    chunks
        .iter()
        .map(|c| {
            Ok(Value::Map(vec![
                (int_value(1), bytes_value(&c.blob_id)),
                (int_value(2), int_value(c.ciphertext_len)),
                (int_value(3), bytes_value(&c.blob_sha256)),
            ]))
        })
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

fn option_thumbnail_value(thumb: &Option<Thumbnail>) -> Result<Value> {
    match thumb {
        Some(t) => Ok(Value::Map(vec![
            (int_value(1), bytes_value(&t.blob_id)),
            (int_value(2), int_value(t.format as u64)),
            (int_value(3), int_value(t.plaintext_len)),
            (int_value(4), int_value(t.ciphertext_len)),
            (int_value(5), bytes_value(&t.blob_sha256)),
            (int_value(6), bytes_value(t.key.as_bytes())),
        ])),
        None => Ok(Value::Null),
    }
}

fn bytes_value<const N: usize>(bytes: &[u8; N]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn option_bytes_value<const N: usize>(opt: &Option<[u8; N]>) -> Value {
    match opt {
        Some(b) => Value::Bytes(b.to_vec()),
        None => Value::Null,
    }
}

fn text_value(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn option_u64_value(opt: Option<u64>) -> Value {
    match opt {
        Some(n) => int_value(n),
        None => Value::Null,
    }
}

/// Extract a reference to a map's entries, rejecting non-maps.
fn req_map(value: &Value) -> Result<&[(Value, Value)]> {
    match value {
        Value::Map(entries) => Ok(entries),
        _ => Err(VaultError::MalformedManifest),
    }
}

/// Extract a reference to an array, rejecting non-arrays.
fn req_array(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(VaultError::MalformedManifest),
    }
}

/// Extract a u64 from a `Value`, rejecting non-integers and out-of-range values.
fn req_u64(value: &Value) -> Result<u64> {
    match value {
        Value::Integer(int) => u64::try_from(*int).map_err(|_| VaultError::MalformedManifest),
        _ => Err(VaultError::MalformedManifest),
    }
}

/// Extract a fixed-size byte array from a `Value`.
fn req_bytes<const N: usize>(value: &Value) -> Result<[u8; N]> {
    match value {
        Value::Bytes(bytes) => bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::MalformedManifest),
        _ => Err(VaultError::MalformedManifest),
    }
}

/// Extract a string slice from a `Value`.
fn req_str(value: &Value) -> Result<&str> {
    match value {
        Value::Text(s) => Ok(s),
        _ => Err(VaultError::MalformedManifest),
    }
}

/// Verify that all map keys are integers in strictly ascending order (no
/// duplicates). Returns the keys in order.
fn map_keys_ascending(map: &[(Value, Value)]) -> Result<Vec<u64>> {
    let mut keys = Vec::with_capacity(map.len());
    for (key, _) in map {
        let k = match key {
            Value::Integer(int) => {
                u64::try_from(*int).map_err(|_| VaultError::MalformedManifest)?
            }
            _ => return Err(VaultError::MalformedManifest),
        };
        if let Some(last) = keys.last()
            && k <= *last
        {
            return Err(VaultError::MalformedManifest);
        }
        keys.push(k);
    }
    Ok(keys)
}

fn value_to_folders(items: &[Value]) -> Result<Vec<Folder>> {
    items
        .iter()
        .map(|v| {
            let map = req_map(v)?;
            let keys = map_keys_ascending(map)?;
            let mut folder_id: Option<[u8; 16]> = None;
            let mut parent_id: Option<Option<[u8; 16]>> = None;
            let mut name: Option<String> = None;
            for (key, (_map_key, map_value)) in keys.iter().zip(map.iter()) {
                match key {
                    1 => folder_id = Some(req_bytes(map_value)?),
                    2 => {
                        parent_id = Some(match map_value {
                            Value::Null => None,
                            v => Some(req_bytes(v)?),
                        });
                    }
                    3 => name = Some(req_str(map_value)?.to_string()),
                    _ => return Err(VaultError::MalformedManifest),
                }
            }
            Ok(Folder {
                folder_id: folder_id.ok_or(VaultError::MalformedManifest)?,
                parent_id: parent_id.ok_or(VaultError::MalformedManifest)?,
                name: name.ok_or(VaultError::MalformedManifest)?,
            })
        })
        .collect()
}

fn value_to_items(items: &[Value]) -> Result<Vec<Item>> {
    items
        .iter()
        .map(|v| {
            let map = req_map(v)?;
            let keys = map_keys_ascending(map)?;
            let mut file_id: Option<[u8; 16]> = None;
            let mut folder_id: Option<Option<[u8; 16]>> = None;
            let mut name: Option<String> = None;
            let mut mime: Option<String> = None;
            let mut kind: Option<ItemKind> = None;
            let mut size: Option<u64> = None;
            let mut chunk_size: Option<u64> = None;
            let mut chunk_count: Option<u64> = None;
            let mut chunks: Option<Vec<Chunk>> = None;
            let mut file_key: Option<[u8; 32]> = None;
            let mut scrub: Option<ScrubMode> = None;
            let mut duration_ms: Option<Option<u64>> = None;
            let mut thumbnail: Option<Option<Thumbnail>> = None;
            for (key, (_map_key, map_value)) in keys.iter().zip(map.iter()) {
                match key {
                    1 => file_id = Some(req_bytes(map_value)?),
                    2 => {
                        folder_id = Some(match map_value {
                            Value::Null => None,
                            v => Some(req_bytes(v)?),
                        });
                    }
                    3 => name = Some(req_str(map_value)?.to_string()),
                    4 => mime = Some(req_str(map_value)?.to_string()),
                    5 => kind = Some(ItemKind::try_from(req_u64(map_value)?)?),
                    6 => size = Some(req_u64(map_value)?),
                    7 => chunk_size = Some(req_u64(map_value)?),
                    8 => chunk_count = Some(req_u64(map_value)?),
                    9 => chunks = Some(value_to_chunks(req_array(map_value)?)?),
                    10 => file_key = Some(req_bytes::<32>(map_value)?),
                    11 => scrub = Some(ScrubMode::try_from(req_u64(map_value)?)?),
                    12 => {
                        duration_ms = Some(match map_value {
                            Value::Null => None,
                            v => Some(req_u64(v)?),
                        });
                    }
                    13 => {
                        thumbnail = Some(match map_value {
                            Value::Null => None,
                            v => Some(value_to_thumbnail(req_map(v)?)?),
                        });
                    }
                    _ => return Err(VaultError::MalformedManifest),
                }
            }
            Ok(Item {
                file_id: file_id.ok_or(VaultError::MalformedManifest)?,
                folder_id: folder_id.ok_or(VaultError::MalformedManifest)?,
                name: name.ok_or(VaultError::MalformedManifest)?,
                mime: mime.ok_or(VaultError::MalformedManifest)?,
                kind: kind.ok_or(VaultError::MalformedManifest)?,
                size: size.ok_or(VaultError::MalformedManifest)?,
                chunk_size: chunk_size.ok_or(VaultError::MalformedManifest)?,
                chunk_count: chunk_count.ok_or(VaultError::MalformedManifest)?,
                chunks: chunks.ok_or(VaultError::MalformedManifest)?,
                file_key: file_key.ok_or(VaultError::MalformedManifest)?,
                scrub: scrub.ok_or(VaultError::MalformedManifest)?,
                duration_ms: duration_ms.ok_or(VaultError::MalformedManifest)?,
                thumbnail: thumbnail.ok_or(VaultError::MalformedManifest)?,
            })
        })
        .collect()
}

fn value_to_chunks(values: &[Value]) -> Result<Vec<Chunk>> {
    values
        .iter()
        .map(|v| {
            let map = req_map(v)?;
            let keys = map_keys_ascending(map)?;
            let mut blob_id: Option<[u8; 16]> = None;
            let mut ciphertext_len: Option<u64> = None;
            let mut blob_sha256: Option<[u8; 32]> = None;
            for (key, (_map_key, map_value)) in keys.iter().zip(map.iter()) {
                match key {
                    1 => blob_id = Some(req_bytes(map_value)?),
                    2 => ciphertext_len = Some(req_u64(map_value)?),
                    3 => blob_sha256 = Some(req_bytes::<32>(map_value)?),
                    _ => return Err(VaultError::MalformedManifest),
                }
            }
            Ok(Chunk {
                blob_id: blob_id.ok_or(VaultError::MalformedManifest)?,
                ciphertext_len: ciphertext_len.ok_or(VaultError::MalformedManifest)?,
                blob_sha256: blob_sha256.ok_or(VaultError::MalformedManifest)?,
            })
        })
        .collect()
}

fn value_to_thumbnail(map: &[(Value, Value)]) -> Result<Thumbnail> {
    let keys = map_keys_ascending(map)?;
    let mut blob_id: Option<[u8; 16]> = None;
    let mut format: Option<ThumbnailFormat> = None;
    let mut plaintext_len: Option<u64> = None;
    let mut ciphertext_len: Option<u64> = None;
    let mut blob_sha256: Option<[u8; 32]> = None;
    let mut thumb_key: Option<ThumbKey> = None;
    for (mk, (_map_key, map_value)) in keys.iter().zip(map.iter()) {
        match mk {
            1 => blob_id = Some(req_bytes(map_value)?),
            2 => format = Some(ThumbnailFormat::try_from(req_u64(map_value)?)?),
            3 => plaintext_len = Some(req_u64(map_value)?),
            4 => ciphertext_len = Some(req_u64(map_value)?),
            5 => blob_sha256 = Some(req_bytes::<32>(map_value)?),
            6 => {
                let bytes = Zeroizing::new(req_bytes::<32>(map_value)?);
                thumb_key = Some(ThumbKey::from_bytes(&bytes));
            }
            _ => return Err(VaultError::MalformedManifest),
        }
    }
    Ok(Thumbnail {
        blob_id: blob_id.ok_or(VaultError::MalformedManifest)?,
        format: format.ok_or(VaultError::MalformedManifest)?,
        plaintext_len: plaintext_len.ok_or(VaultError::MalformedManifest)?,
        ciphertext_len: ciphertext_len.ok_or(VaultError::MalformedManifest)?,
        blob_sha256: blob_sha256.ok_or(VaultError::MalformedManifest)?,
        key: thumb_key.ok_or(VaultError::MalformedManifest)?,
    })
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
        assert!(cbor_to_manifest(&bytes).is_err());
    }

    #[test]
    fn duplicate_key_rejected() {
        let bytes: Vec<u8> = vec![0xa2, 0x01, 0x01, 0x01, 0x02];
        assert!(cbor_to_manifest(&bytes).is_err());
    }

    #[test]
    fn keys_not_ascending_rejected() {
        let bytes: Vec<u8> = vec![0xa2, 0x02, 0x01, 0x01, 0x01];
        assert!(cbor_to_manifest(&bytes).is_err());
    }

    #[test]
    fn boolean_value_rejected() {
        let bytes: Vec<u8> = vec![0xa1, 0x01, 0xf5];
        assert!(cbor_to_manifest(&bytes).is_err());
    }

    #[test]
    fn trailing_bytes_rejected() {
        let m = empty_manifest();
        let canonical = manifest_to_cbor_bytes(&m).unwrap();
        let mut with_trailing = canonical.clone();
        with_trailing.push(0x00);
        assert!(cbor_to_manifest(&with_trailing).is_err());
    }
}
