#![forbid(unsafe_code)]

//! Format limits from `FORMAT.md` section 3.

/// Maximum complete header size, including the trailing HeaderMAC.
pub const MAX_HEADER_BYTES: usize = 65_536;
/// Maximum number of slots in a header.
pub const MAX_SLOTS: usize = 16;
/// Maximum encoded slot size after its `u32` length prefix.
pub const MAX_SLOT_BYTES: usize = 4_096;

/// Minimum Argon2id memory cost in KiB.
pub const MIN_ARGON2_M_KIB: u32 = 19_456;
/// Maximum Argon2id memory cost in KiB.
pub const MAX_ARGON2_M_KIB: u32 = 1_048_576;
/// Minimum Argon2id time cost.
pub const MIN_ARGON2_T: u32 = 2;
/// Maximum Argon2id time cost.
pub const MAX_ARGON2_T: u32 = 10;
/// Minimum Argon2id parallelism cost.
pub const MIN_ARGON2_P: u32 = 1;
/// Maximum Argon2id parallelism cost.
pub const MAX_ARGON2_P: u32 = 4;

/// Default Argon2id memory cost in KiB (64 MiB).
pub const DEFAULT_ARGON2_M_KIB: u32 = 65_536;
/// Default Argon2id time cost.
pub const DEFAULT_ARGON2_T: u32 = 3;
/// Default Argon2id parallelism cost.
pub const DEFAULT_ARGON2_P: u32 = 1;

/// Maximum raw passphrase input in bytes before NFC normalization.
pub const MAX_PASSPHRASE_INPUT_BYTES: usize = 4_096;
/// Minimum passphrase length in Unicode scalar values after NFC.
pub const MIN_PASSPHRASE_SCALARS: usize = 12;
/// Maximum passphrase length in UTF-8 bytes after NFC.
pub const MAX_PASSPHRASE_BYTES: usize = 1_024;
/// Maximum raw recovery-phrase input in bytes before whitespace folding.
pub const MAX_RECOVERY_INPUT_BYTES: usize = 4_096;

/// Default chunk plaintext size (4 MiB).
pub const DEFAULT_CHUNK_SIZE: u64 = 4_194_304;
/// Minimum chunk plaintext size (64 KiB).
pub const MIN_CHUNK_SIZE: u64 = 65_536;
/// Maximum chunk plaintext size (64 MiB).
pub const MAX_CHUNK_SIZE: u64 = 67_108_864;
/// Maximum chunks per item.
pub const MAX_CHUNKS_PER_ITEM: u64 = 1_000_000;
/// Maximum thumbnail plaintext size (1 MiB).
pub const MAX_THUMBNAIL_PLAINTEXT: usize = 1_048_576;
/// Maximum complete manifest file size (64 MiB).
pub const MAX_MANIFEST_BYTES: usize = 67_108_864;

/// Maximum encoded name length in UTF-8 bytes.
pub const MAX_NAME_BYTES: usize = 255;

/// Format-limit maximum number of items per vault.
///
/// The application enforces 50,000 items until benchmarks justify raising its
/// own cap up to this format limit.
pub const MAX_ITEMS: u64 = 150_000;
/// Application-enforced item cap until the benchmark baseline justifies raising
/// it within the format limit.
pub const APPLICATION_MAX_ITEMS: usize = 50_000;
/// Maximum number of folders per vault.
pub const MAX_FOLDERS: u64 = 100_000;
/// Maximum folder nesting depth.
pub const MAX_FOLDER_DEPTH: u64 = 64;
/// Maximum CBOR nesting depth for the manifest.
pub const MAX_CBOR_DEPTH: usize = 8;

/// Maximum blobs in a bundle.
pub const MAX_BUNDLE_BLOBS: u64 = 1_000_000;
/// Maximum split-bundle parts.
pub const MAX_BUNDLE_PARTS: u32 = 999_999;
/// Minimum total part file size.
pub const MIN_PART_SIZE: u64 = 1_048_576;
/// Default total part file size in decimal bytes.
pub const DEFAULT_PART_SIZE: u64 = 1_900_000_000;
/// Maximum total part file size (1 TiB).
pub const MAX_PART_SIZE: u64 = 1_099_511_627_776;

/// Maximum XChaCha20-Poly1305 nonce length.
pub const NONCE_BYTES: usize = 24;
/// Poly1305 authentication tag length.
pub const TAG_BYTES: usize = 16;
/// Key length for all symmetric keys in v1.
pub const KEY_BYTES: usize = 32;
/// Slot wrap ciphertext length (32-byte wrapped MasterKey plus 16-byte tag).
pub const WRAPPED_KEY_BYTES: usize = KEY_BYTES + TAG_BYTES;
/// Slot salt length for v1.
pub const SLOT_SALT_BYTES: usize = 16;
/// Slot ID length for v1.
pub const ID_BYTES: usize = 16;
