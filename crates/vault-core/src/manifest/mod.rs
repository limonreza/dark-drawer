#![forbid(unsafe_code)]

//! Manifest layer: typed schema, strict CBOR codec, and AEAD envelope
//! (`FORMAT.md` section 6).

pub mod cbor;
pub mod envelope;
pub mod schema;

pub use cbor::{cbor_to_manifest, manifest_to_cbor_bytes};
pub use envelope::{open_manifest_file, seal_manifest_file};
pub use schema::{
    Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat,
};
