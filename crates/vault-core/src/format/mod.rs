#![forbid(unsafe_code)]

//! Format primitives: headers, slots, chunk blobs, bundles and parts.

pub mod bundle;
pub mod chunk;
pub mod header;

pub use bundle::{
    ArchiveBlob, ArchiveView, PartFile, PartHeader, PartSelection, PartSelectionIssue,
    assemble_selected_parts, encode_archive, encode_archive_with_bundle_id, encode_part_file,
    parse_archive, parse_part_file, part_file_name, split_archive_into_parts,
};
pub use chunk::{
    SealedChunk, chunk_count_for_size, chunk_final_flag, chunk_plaintext_len, open_chunk,
    open_chunk_range, seal_chunk,
};
pub use header::{Header, HeaderCredential, Slot, SlotClass, UnlockedHeader, create_vault_header};
