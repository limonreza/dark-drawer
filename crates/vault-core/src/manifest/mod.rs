#![forbid(unsafe_code)]

//! Manifest layer: typed schema, strict CBOR codec, and AEAD envelope
//! (`FORMAT.md` section 6).

pub mod cbor;
#[cfg(any(test, feature = "reference-decoder"))]
pub mod cbor_reference;
pub mod envelope;
pub mod naming;
pub mod schema;

pub use cbor::{cbor_to_manifest, manifest_to_cbor_bytes};
pub use envelope::{open_manifest_file, seal_manifest_file, validate_manifest_framing};
pub use naming::{NameKind, allocate_name, allocate_name_with, validate_name};
pub use schema::{Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat};
