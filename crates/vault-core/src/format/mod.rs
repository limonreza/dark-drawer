#![forbid(unsafe_code)]

//! Format primitives implemented in Phase 1: headers, slots and chunk blobs.

pub mod chunk;
pub mod header;

pub use chunk::{
    SealedChunk, chunk_count_for_size, chunk_final_flag, chunk_plaintext_len, open_chunk,
    open_chunk_range, seal_chunk,
};
pub use header::{Header, HeaderCredential, Slot, SlotClass, UnlockedHeader, create_vault_header};
