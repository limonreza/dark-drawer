# Durgo architecture

Status: **Phase 5 in progress** (evolved from the Phase 0 record), updated 2027-01-02. `crates/vault-core` contains the Phase 1 primitives plus the manifest layer, local storage/bundles, unlocked session operations (including `read_range`), failure-injection/cross-process tests, Phase 2 golden fixtures and parser fuzz targets. `crates/vault-media` implements media detection, Mode A scrubbing/post-checks for JPEG/PNG/WebP/MP4/MOV/M4V/M4A/MP3 and Mode B consent/preservation, with synthetic fixtures and integration tests. `crates/vault-cli` provides the Phase 1/2 command-line front end plus Mode A default import and explicit Mode B consent flags (see `crates/vault-cli/README.md`). `crates/vault-ffi` provides the Phase 4 UniFFI boundary (see `crates/vault-ffi/README.md`); `crates/uniffi-bindgen` is the workspace binding-generator helper. `vault-core` gained `set_thumbnail` and an optional passphrase KDF memory budget for phone unlock refusal; no wire format changed. Phase 3 is tested on synthetic fixtures only and has not been tested on real phone files. Android Phase 5 screens (vault create/recover/unlock, gallery/import, playback, backup/verify/restore and credential change; see ADR 0028–0030) are implemented; other native shells are not started; biometric unlock remains proposed in ADR 0029. This document describes the workspace, module boundaries, storage behavior, dependencies and verification plan. It is subordinate to `FORMAT.md` (normative bytes; D6, D7 and D9 approved for Phase 1 and frozen at the end of Phase 2) and `THREAT_MODEL.md` (scope and residual risk). Decisions recorded as accepted in section 12 are settled; the Phase 2 baseline is recorded in ADR 0024 with the reference/CI machine confirmation still pending, and the Phase 3 `exifkit` approval is provisional in ADR 0026 (Phase 3 is not tested on real phone files).

## 1. Design constraints

- Local-first and serverless in v1. There is no account, telemetry, cloud SDK, remote service, network listener or HTTP stack. No loopback playback server exists in any phase.
- `vault-core` and `vault-media` both carry `#![forbid(unsafe_code)]`. Neither crate implements a cryptographic primitive or a TLS/HTTP stack.
- All vault, bundle, chunk and media bytes are hostile input. Parsers use bounds, checked arithmetic, explicit depth/count limits and fail-closed errors. No `unwrap()`/`expect()` on hostile data.
- No plaintext media, thumbnails, filenames or plaintext temporary files are written to disk. The only plaintext disk write is an explicit user export outside the vault, after a separate confirmation.
- No log line, error report or progress event contains a passphrase, key, recovery word, original filename, vault path, source path or destination path. Logs carry operation codes, counts, byte totals and non-sensitive IDs only where needed.
- Branding never enters the format. `DRGV1` and every `drgv1/...` domain string come from the format specification, not from `branding.toml`.

## 2. Proposed workspace tree

```text
Durgo/
├── Cargo.toml                     workspace, edition 2024, resolver 3, rust-version = 1.95
├── Cargo.lock                     committed; exact direct versions pinned in manifests
├── rust-toolchain.toml            1.100.1 with rustfmt and clippy
├── rustfmt.toml
├── deny.toml                      licenses, sources, advisories, duplicate policy
├── branding.toml                  only place DISPLAY_NAME/PACKAGE_ID/BUNDLE_ID/KEYRING_SERVICE live
├── LICENSE                        MPL-2.0 (to add in Phase 1)
├── README.md                      user-facing overview and build steps (Phase 1)
├── SECURITY.md                    private vulnerability reporting channel (Phase 1; channel still needed)
├── THREAT_MODEL.md
├── FORMAT.md
├── docs/
│   ├── ARCHITECTURE.md            this document
│   ├── MEDIA_SCRUBBING.md         per-format removal/keep rules
│   └── adr/                       decisions and changes to the Phase 0 draft
├── crates/
│   ├── vault-core/                crypto, format, manifest, adapters, session operations
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── crypto/            keys, KDF, AEAD, AAD, randomness, zeroization
│   │   │   ├── format/            header, slots, manifest envelope, blobs, bundles/parts
│   │   │   ├── manifest/          typed schema, strict CBOR validation/canonical encoder
│   │   │   ├── storage/           LocalVaultAdapter, ExportBundleAdapter, lock, atomic IO, GC
│   │   │   ├── session.rs         UnlockedVault, cancellation, import/export/verify/delete
│   │   │   └── error.rs           redacted error model
│   │   └── tests/                 vectors, negative fixtures, crash matrix, concurrency
│   ├── vault-media/               detection, scrubbers, post-checks; no keys, no disk writes
│   │   ├── src/{lib.rs, detect.rs, image.rs, isobmff.rs, mp3.rs}
│   │   └── tests/                 real-file fixtures and oracle comparisons
│   ├── vault-cli/                 clap front end, prompts, explicit export, paths and files (Phase 1/2 commands)
│   ├── vault-ffi/                 Phase 4 UniFFI surface; no business logic
│   └── vault-branding/            generated Rust constants/build helper; never hand edited
├── xtask/                         branding validation and native-file generation
├── fuzz/                          cargo-fuzz targets (nightly, separate lockfile)
├── android/                       Phase 5 native shell
├── ios/                           Phase 5 native shell
└── macos/                         Phase 5 native shell
```

`vault-branding` is generated by `xtask` from `branding.toml`; generated files are marked as generated and CI fails if regeneration changes them. Native shell resources are generated the same way. This keeps the editable source of branding in one file while allowing compile-time constants and platform manifests.

## 3. Crate responsibilities and dependency direction

```text
             vault-core  <──  vault-ffi  <──  native shells (Phase 5)
                 ▲                 ▲
                 │                 │
vault-media ── vault-cli ──────────┘
    │
    └────────────── vault-ffi (Mode A/B import preparation only)
                 ▲
             vault-branding (generated build-time constants)
```

- `vault-core` owns every key, every format parser and every commit. It knows nothing about files selected by the user, media decoding, UI prompts or platform shell APIs. Public operations take `Read`/`Write` streams or already-validated metadata and return redacted errors.
- `vault-media` owns media format detection and Mode A/B handling. It receives plaintext bytes, returns a scrubbed byte stream and a status (`scrubbed` or `preserved_original`), and never holds vault keys or touches the vault directory. It runs in the same process and is part of the trusted computing base when unlocked; the crate split is organization, not sandboxing.
- `vault-cli` owns argument parsing, terminal prompts (`rpassword` for secrets), explicit plaintext export destinations, source/destination path handling and user-facing text. It never prints paths or names in debug/trace output.
- `vault-ffi` owns only the UniFFI surface: byte-oriented passphrase/recovery input, opaque session handles, error code plus plain-language message, cancellation and lock. It has no network listener and no logging of arguments. Mobile shells call it directly; mobile playback receives decrypted byte ranges through this boundary and never opens a network port. For `import_file` it calls `vault-media::prepare` (the same Phase 3 Mode A/B code as the CLI); media parsing stays in `vault-media` and FFI contains no format logic.
- `vault-media` is not a dependency of `vault-core`, and `vault-core` does not depend on `vault-cli` or `vault-ffi`. `vault-ffi` depends on `vault-core` and (for import preparation only) `vault-media`.

### 3.1 `vault-core` module boundaries

| Module | Owns | Must not |
|---|---|---|
| `crypto` | MasterKey/FileKey/ThumbKey types, Argon2id slot derivation, HKDF/HMAC/SHA-256/XChaCha20-Poly1305 calls, AAD construction, CSPRNG bytes, zeroizing wrappers | expose raw key bytes through `Debug`/`Display`; accept an algorithm ID other than the pinned one |
| `format` | Byte-exact parse/encode of header, slot, manifest envelope, blob, bundle archive and part framing; limit constants | allocate from declared lengths before checking them; interpret an unknown algorithm as a default |
| `manifest` | Typed manifest, cross-field validation, strict CBOR decoder/encoder, canonical round-trip check | use a generic self-describing value in business logic; accept unknown keys |
| `storage` | `LocalVaultAdapter`, `ExportBundleAdapter`, writer lock, fsync/rename/no-replace primitives, staging, GC | decide manifest semantics; delete blobs before a manifest says they are unreferenced; write plaintext |
| `session` | Unlock state, slot selection, manifest authentication, operations (import/export/delete/verify/rekey), cancellation and privacy lock | release plaintext before AEAD verification; hold keys after lock; overwrite manifests on cancel |

### 3.2 StorageAdapter operations

The eight required operations are exposed as an object-safe adapter. The signatures below add length bounds and streaming so hostile files cannot force unbounded allocation; the method names are the required ones.

| Operation | Input / output | Semantics |
|---|---|---|
| `read_header` | none → bounded bytes | Read at most `MAX_HEADER_BYTES` plus one byte; reject oversize; return the complete object. |
| `write_header` | complete header bytes, verifier callback | Write temp, fsync, let the core verify HeaderMAC by reading the temp (no visible change yet), then atomically rename over `header.drg` and fsync the directory. Verification failure removes the temp file. |
| `read_manifest` | none → bounded bytes | Read at most `MAX_MANIFEST_BYTES` plus one byte; reject oversize. |
| `write_manifest` | complete manifest bytes, verifier callback | Write temp, fsync, let the core verify AEAD tag, canonical bytes and decoded state on the temp, then atomically rename over `manifest.drg` and fsync the directory. Verification failure removes the temp file. |
| `put_chunk` | blob ID, complete blob bytes | Create-new temp (`O_EXCL`), write, fsync, commit with a no-replace rename into `blobs/`, fsync `blobs/`. Must fail if the target ID already exists. The core then verifies by reading the blob back; a failed verification deletes the new blob. |
| `get_chunk` | blob ID, expected blob length → bytes | Read exactly `expected_len`; if the file is longer or shorter, return a length error without reading more than `expected_len + 1` bytes. The core still hashes and AEAD-opens the complete blob before slicing. |
| `delete_chunk` | blob ID | Explicit item deletion only, after the manifest commit removes that item; unlinks the named blob if present, already-absent is success; fsync `blobs/` happens in a batch. Never used by orphan GC: GC moves unreferenced blobs into quarantine. Never follows symlinks or recurses. |
| `list_chunks` | visitor callback of `(BlobId, kind)` | Stream directory entries to the caller; do not collect an unbounded `Vec`. Caller ignores/does not follow symlinks, directories and unrecognized names, and reports them rather than deleting. Used only after authentication and under the writer lock. |

`ExportBundleAdapter` is the write-side bundle adapter: it stages a folder, a single archive, or a part set in a sibling temporary directory/file, accepts only the current header, manifest and referenced blobs after hash verification, fsyncs every file and directory, verifies by reading back, and publishes with no-replace semantics. It never writes into an existing destination. A corresponding read-side bundle source parses one of the three forms and feeds import/verify.

`LocalVaultAdapter` also owns orphan quarantine moves and the separate user-confirmed `purge_quarantine`, outside the eight StorageAdapter methods. Neither is a manifest operation or available in read-only mode; bundle adapters never include `quarantine/`.

## 4. Key and plaintext lifetime

- `MasterKey` is a 32-byte zeroizing value created once from `getrandom`. It is never `Clone`, `Copy`, `Debug`, serialized, or stored in clear. `FileKey` and `ThumbKey` live only in the authenticated manifest and are zeroized when the manifest is replaced or the session locks.
- Unlock: parse header framing → validate KDF bounds and known-slot structure → derive the wrapping key for the requested slot → AEAD-unwrap MasterKey with slot AAD → derive `K_header_mac` → verify HeaderMAC in constant time. A failed AEAD open or HMAC zeroizes the candidate MasterKey.
- Manifest plaintext is held in a zeroizing buffer only while decoding. Decryption uses a new nonce and the AAD from the unlocked header. After the typed manifest is built, the plaintext buffer is zeroized; the typed manifest's keys and names are zeroized on replacement/lock.
- Chunks are processed one at a time. A `MAX_CHUNK_SIZE` (64 MiB) bounded buffer holds the ciphertext or plaintext; the default is 4 MiB. Any plaintext buffer is zeroized after sealing/verification and before reuse. Range reads authenticate the complete blob first, then slice the verified plaintext; the returned slice is the caller's responsibility once released.
- Passphrases/recovery phrases arrive as bytes at the FFI boundary, are validated as UTF-8, normalized to NFC, used, and zeroized. No passphrase is ever turned into a `String` that is formatted or logged. `secrecy` is not required; explicit zeroizing wrappers keep the data flow visible.
- OS, allocator, native shell and media-player copies cannot be guaranteed wiped. `zeroize` covers Durgo-owned memory only. Dependency-internal temporaries are called out in section 10.4.

## 5. Operation flows

### 5.1 Create vault

1. Generate vault ID, salts, nonces, MasterKey, recovery entropy and slot IDs from `getrandom`.
2. Build passphrase slot and recovery slot. Normalize the passphrase to NFC, enforce the length rules, run Argon2id with the default parameters, wrap MasterKey with slot AADs. The recovery mnemonic is displayed once (after the vault has been committed) and confirmation is required before completing UI flow. The mnemonic is never written to the vault.
3. Build the initial manifest (`schema_version=1`, `generation=1`, empty folders/items), encrypt it with a fresh nonce, build the header with both slots and its HeaderMAC.
4. Stage a sibling directory containing `header.drg`, `manifest.drg`, an empty `blobs/`, and an empty `.writer.lock`. fsync files and directories, verify by reading back and authenticating with the in-memory MasterKey, then atomically rename with no-replace to the requested destination. Existing destinations are never overwritten.
5. Keep the session unlocked only if the caller requested it; otherwise zeroize secrets and release the lock.

### 5.2 Import media into an existing vault

1. Unlock, authenticate header and manifest, take the writer lock for the session, and check for a newer format/schema or unknown read-only condition before mutation.
2. Sniff and scrub or preserve source according to the requested mode. Mode A supports JPEG/PNG/WebP, non-fragmented MP4/MOV/M4V/M4A and MP3 only; HEIC/HEIF/AVIF and FLAC are Mode B only in v1, and HEIC/HEIF/AVIF Mode B requires the dedicated location-data warning and explicit user consent. Mode A uses the streaming pipeline in `docs/MEDIA_SCRUBBING.md`; unsupported/unsafe cases fail before any manifest change. Mode B passes original bytes through and marks `scrub=2`.
3. Generate a random file ID and FileKey; stream source through the scrubber into the chunk sealer. For each sealed blob, generate a random blob ID, store with `put_chunk`, record ciphertext length and SHA-256 of `nonce || ciphertext`, and verify by reading the complete blob back, hashing it and AEAD-opening it (plaintext zeroized). Chunks are sealed as non-final until read-ahead proves EOF, as specified in `FORMAT.md` section 5.4.
4. Bulk imports use batched manifest commits (`FORMAT.md` section 6.6). For each batch, only after every chunk of every item in the batch is stored and verified, build one new manifest for the whole batch (all new items, next generation once), validate and encode it, encrypt with a fresh nonce, and commit via temp-write, fsync, read-back verification, rename and directory fsync. A cancel or error before this rename removes the batch's staged blobs/temp files and leaves the old manifest; no partial batch is visible. Name conflicts are auto-renamed as each incoming item is added.
5. Each batch rename is a separate commit. Failure, cancellation or lock between batches leaves earlier committed batches in place and reports how many items were committed; uncommitted staging is removed. After a successful commit no blob cleanup is needed for that batch. If a crash leaves orphans, they are quarantined only on a later authenticated session under the lock.

### 5.3 Delete item

1. Under the lock, authenticate the manifest, remove the batch's items, increment generation once per batch, validate/encode/encrypt and commit the new manifest atomically.
2. Only after the manifest commit returns success, unlink those items' chunk/thumbnail blobs (and fsync `blobs/`). A crash before the manifest commit leaves the items and blobs; a crash after leaves unreferenced blobs and no visible items; later GC quarantines those blobs. A cancel after the manifest rename reports the delete batch as committed; there is no rollback. Explicit deletion is the user confirmation for these blobs; it does not purge already quarantined data.

### 5.4 Passphrase and recovery-key operations

All three are header-only rewrites using the existing slot format and are refused when the header is read-only for unsupported slots. None rewrites the manifest, FileKeys or blobs; generation is unchanged.

1. **Passphrase change:** verify the current passphrase, unwrap MasterKey and verify the header HMAC. Build a new passphrase slot (new slot ID, salt, nonce, default Argon2id parameters), keep the recovery slot byte-for-byte, drop the old passphrase slot, recompute HeaderMAC and atomically replace the header. Warn that copies of the old header and old bundles still accept the old passphrase.
2. **Set a new passphrase with the recovery key alone:** verify the recovery slot without the old passphrase, unwrap MasterKey and verify HeaderMAC. Build a new passphrase slot the same way, remove the existing passphrase slot, keep the recovery slot byte-for-byte, recompute HeaderMAC and commit the header. Warn that the old passphrase no longer opens the current header but old copies/bundles still accept it; the recovery key is unchanged.
3. **Rotate the recovery key:** either a current passphrase or the current recovery key authorizes it. Generate fresh recovery entropy and mnemonic, build a new recovery slot (new slot ID, salt, nonce), keep the passphrase slot byte-for-byte, remove the old recovery slot, and require confirmation of several new words before recomputing HeaderMAC and committing the header. Cancel/failure leaves the old header. Warn that old copies/bundles still open with the old recovery key and that the current passphrase still works.

### 5.5 Export bundle

1. Under the lock, authenticate header and manifest; refuse if newer/unknown/read-only. Export is never a repair path for an unauthenticated or damaged vault.
2. Stage a sibling destination in the same parent directory. Folder form writes `header.drg`, `manifest.drg` and referenced blobs only. Archive form writes the section 8.2 layout; split form writes the section 8.3 part layout from a staged archive stream. Orphans, temp files and unreferenced blobs are never included.
3. For every blob read from the vault, check its manifest SHA-256 before including it; if any blob is missing or mismatched, abort, remove staging and leave any existing destination untouched.
4. fsync files/directories, read back and verify the staged artifact (framing and hashes at minimum; full AEAD verification may use the in-memory MasterKey), then publish with no-replace rename. If any part would exceed `MAX_BUNDLE_PARTS`, fail before creating the destination and report the part-size choice.

### 5.6 Import bundle (new vault)

1. Identify the source form from a folder, a single archive file or an explicit set of user-selected part files. Split parts are identified and ordered only by their own 90-byte headers; filenames, paths and sibling directory listings are never used and no sibling scan occurs. Before any crypto, validate bundle agreement, unique indices covering the header's count, contiguity, payload lengths, exact file lengths and payload hashes. Report every missing, duplicate, mismatched, invalid and damaged selection/index together; never guess with a scan.
2. Parse header/manifest clear framing under limits; validate every field. Unwrap MasterKey with the supplied credential (passphrase bytes or recovery words), verify HeaderMAC, decrypt/validate the manifest, and require the blob set to equal the manifest's references exactly (no missing, extra or duplicate entries).
3. Read every blob completely: verify manifest SHA-256, AEAD-open with its per-item key and AAD, zeroize plaintext. Only if every check passes, stage a complete new vault directory, fsync, verify, and commit with no-replace rename. The imported vault keeps its `vault_id`, header slots, MasterKey wrapping, manifest bytes, generation and ciphertexts unchanged.
4. Existing destination: fail before staging. Any error, cancellation or lock before the final rename removes staging and leaves the destination untouched. After commit the vault starts locked; the supplied credential is zeroized.
5. A bundle import never merges two vaults and never re-encrypts. Folder bundles have no clear bundle ID; archive/part bundles report `bundle_id`, vault ID and generation for diagnostics only.

### 5.7 Verify bundle

- **Full:** requires a credential; performs the entire import validation (including HeaderMAC, manifest AEAD and every blob AEAD open with zeroized plaintext) without writing a vault. Reports missing/damaged parts first, then object-level failure. It verifies authenticity, not freshness; see `THREAT_MODEL.md` section 3.3.
- **Quick:** no credential. Covers all three forms: folder clear framing/allowed files/exact lowercase blob naming; single archive framing/length/blob-table order, lengths and hashes/actual blob hashes; explicit selected parts (headers, `part_index < part_count`, count, contiguity, lengths, hashes, archive blob-table checks) plus header/manifest clear framing and folder naming in every form. It rejects disallowed files, cannot decrypt the manifest or check its semantics (or folder-bundle blob contents), and output always contains the "not tamper-proof, not unlocked" label. It must not claim the bundle is restorable.

### 5.8 Privacy lock and cancellation

- Each operation takes a cancellation token and checks it at chunk boundaries, between batches, before each durable commit, and before expensive KDF or manifest work. Cancellation before a batch's manifest/header rename or bundle publish removes that batch's staged files and returns `Cancelled`; committed state is unchanged. For a multi-batch operation, batches already committed remain and are reported (section 5.2).
- The rename of a manifest/header (committing one batch), or the no-replace publish of a new vault/bundle, is the linearization point. Once it succeeds, that batch/operation is committed and lock/cancel cannot undo it; the result reports that commit. A lock request that arrives before the rename prevents it.
- Privacy lock: set cancelled, wait for any in-flight operation to leave its current atomic primitive and clean up, remove staging/temp files, zeroize MasterKey, derived keys, FileKeys and the manifest, mark the session locked, and release the writer lock. Bytes already handed to a caller, UI, player or exported file cannot be recalled.
- Lock never garbage-collects or rewrites the manifest while an operation is in flight, and never runs before authentication.

### 5.9 Orphan cleanup

GC lists `blobs/` only after HeaderMAC and manifest AEAD verify, under the session lock and only when the vault is not read-only. A referenced blob ID is never touched. A regular lowercase `<id>.blob` not referenced by the authenticated manifest is moved by no-replace rename into the vault's `quarantine/` directory (creating it if absent; collision suffix `-<random>`); GC never unlinks it. Both directories are fsynced before reporting. A symlink/non-directory `quarantine`, symlinks, directories, wrong-case names and unrecognized entries are reported, not followed or recursively removed. Stale temp files matching Durgo's random staging pattern and abandoned Durgo-marked staging directories may still be deleted; they are not committed blobs.

Permanent quarantine deletion is a separate `purge_quarantine` operation, requiring an unlocked writable vault, writer lock and explicit user confirmation after showing entry count and bytes. It deletes only recognized regular quarantine files and fsyncs; GC, unlock, lock, cancellation and export never call it. `quarantine/` is excluded from bundles. GC cannot distinguish an orphan from a blob made unreferenced by rollback, which is why it quarantines rather than deletes.

## 6. Storage, atomicity and concurrency

- The local vault is a directory as specified in `FORMAT.md` section 7. `LocalVaultAdapter` is the only component that calls filesystem mutation APIs.
- `tempfile` creates staging files/directories and staging chunks in the destination directory with create-new semantics and random names containing no media name. Temp names may reveal only a generic Durgo prefix and random characters.
- `write_header`/`write_manifest` use: write temp → fsync file → read back and verify framing/hash/AEAD as applicable → rename over the fixed target name → fsync the vault directory. The previous manifest/header remains intact until the rename. Directory fsync failures abort and are reported; they are never ignored.
- `put_chunk` uses: temp file in `blobs/` → fsync file → rename to `<id>.blob` (rename must fail if target exists; if the filesystem cannot guarantee no-replace, check/refuse rather than overwrite) → fsync `blobs/`. The core then reads the whole blob back and verifies length, SHA-256 and AEAD before the manifest references it. A duplicate blob ID is an integrity error, not an overwrite.
- New-vault and bundle commits use a sibling staging directory/file plus fsync and a no-replace atomic rename. On Linux/Android this is `renameat2(RENAME_NOREPLACE)` semantics; on macOS/iOS the equivalent exclusive rename; these are reached through safe `rustix` wrappers inside `#![forbid(unsafe_code)]`. If the filesystem does not provide atomic no-replace behavior, the operation fails with a clear error rather than risk replacing an existing path. Windows is not a v1 target; supporting it later requires a reviewed safe wrapper or a platform crate outside the forbidding crate.
- Vault writer lock: `.writer.lock` is opened and exclusively locked with `fs4` (non-blocking). The lock is held for the whole unlocked session, so a second session/process gets "this vault is open in another operation" and performs no reads or writes. The OS releases the lock if the process dies; the file contains no secret and is never exported. `flock` is advisory and not a defense against a process that ignores it.
- Separate processes are the authoritative concurrency test; same-process lock tests supplement it. The writer lock does not protect against a rollback attacker (replacing files outside Durgo).
- `fsync` uses the strongest available file/directory sync. The format and tests treat a failed sync as an aborted commit.

## 7. FFI and native shells (Phase 4 implemented; Phase 5 Android screens implemented)

- `vault-ffi` exposes an opaque `Vault` session object, `CancelToken`, progress/recovery callbacks and a flat redacted error enum. Passphrases, recovery phrases, item names and returned plaintext travel as byte arrays, never as formatted strings in logs; Rust wraps secrets in zeroizing buffers. Error variants carry a stable code and a plain-language message; no path, name, credential or key is included. The implemented surface covers create/unlock (passphrase or recovery), passphrase change/reset, recovery rotation, lock, Mode A default / explicitly consented Mode B `import_file`, list/range read/delete, `set_thumbnail`/`get_thumbnail`, folder/archive/parts bundle export/import/verify, cancellation and byte-level import/export progress. Import and export check cancellation during bounded reads and staging writes before the commit point; progress callbacks are panic-contained. Everything is panic-contained at the boundary (`catch_unwind` maps any unexpected panic to `Internal`).
- FFI calls that can run long (unlock KDF, import, export, verify, GC) return a cancellation handle. The session serializes mutating operations and implements the privacy lock of section 5.8. Unlock may report a high-memory KDF refusal so the UI can offer the explicit retry allowed by the format; the format bounds themselves never change.
- Mobile playback calls a bounded range-read API (`read_range(item, offset, len)` or equivalent) that authenticates the affected chunks and returns bytes directly to the native player. No HTTP listener, loopback port or file URL containing plaintext is opened on any platform in any phase. The native player must accept the bytes in memory or through the platform's own secure mechanism; the player/OS copies are outside Durgo's zeroization guarantee.
- Platform hardening requirements for Phase 5: app-private storage, lock on background/inactivity, screenshot/app-switcher protection where available, no filenames in notifications, no automatic OS backup of vaults unless opted in, minimal exported components and URL schemes. The Android shell in `android/` implements app-private storage, lock/cancel on background, backup/device-transfer exclusion, no `INTERNET` permission (transitive Media3 network/wake permissions removed), no Play Services dependency, and release-only `FLAG_SECURE`; debug builds allow screenshots for testing. Its gallery/import group uses system pickers with no broad storage permission, Mode A scrubbing by default with explicit Mode B consent, byte-level progress and cancellation, in-memory decrypted thumbnails/viewing, confirmed vault-only deletion and never modifies originals. Provider inputs that cannot be reopened directly are staged in an unlinked app-private cache file containing only the original selected input (never decrypted vault media). Playback uses Media3 over in-memory authenticated range reads, and backup/verify/restore stages only encrypted bundle bytes under app-private storage with cleanup on completion/failure/startup; see ADR 0028, ADR 0030 and its addendum, and `THREAT_MODEL.md` section 3.13 for exact scope. Biometric unlock remains a proposal in ADR 0029; other platforms are not implemented.
- **Thumbnails come from the native shells.** A shell uses its platform image/video APIs to render an encoded JPEG/PNG/WebP thumbnail (≤ 1 MiB) in memory and passes the bytes through the FFI (for example a bounded `set_thumbnail` operation) to `vault-core`, which encrypts and stores it as a thumbnail blob. For Mode A items, the shell must generate it from the already-scrubbed plaintext, never from the unscrubbed original; for Mode B it may use the original bytes. The core never decodes thumbnails and no Rust thumbnail decoder is required. If the shell cannot generate one safely in memory, the item stores `thumbnail: null`. Thumbnails are optional in Phases 1–2 and in the CLI; platform decoder caches and player copies are outside Rust zeroization.

## 8. Implementation choices for the Phase 0 format

### 8.1 Manifest CBOR

- Production decoding and encoding are a direct strict streaming canonical CBOR codec in `vault-core::manifest::cbor` (ADR 0025). Decoding parses the closed manifest schema in one pass and rejects non-canonical primitives, map keys and trailing bytes; encoding validates the typed manifest and writes canonical definite-length CBOR directly into a pre-sized buffer. Neither path builds a generic CBOR value tree. The manifest is capped at 64 MiB plaintext and recursion/size limits are enforced during the pass.
- The manifest is validated as a closed schema by Durgo code (integer keys, allowed types, ranges, cross-field rules) before acceptance. Tags, floats, booleans, unknown keys, duplicate keys and wrong types are rejected. For a syntactically valid newer top-level schema (`schema_version > 1`) the decoder preserves `UpdateRequired` via a bounded generic syntax pre-check; otherwise the result is `MalformedManifest`.
- The direct encoder produces definite-length items and shortest integer encodings for the closed manifest schema. Golden CBOR vectors pin canonical bytes in Phase 2, and the differential fuzz target compares accepted output and errors with the reference decoder.
- The previous `ciborium =0.2.2` (Apache-2.0, MSRV 1.58) implementation is retained only as `manifest::cbor_reference`, enabled for tests or the optional `reference-decoder` feature. `ciborium` is an optional dependency enabled only by that feature and a dev-dependency for tests/fuzzing; default production builds do not compile or link it. It has no published independent audit found. The alternative `minicbor 2.3.1` (BlueOak-1.0.0, updated 2026-10-18) was considered; it is not used.

### 8.2 Randomness and secrets

- `getrandom 0.4.4` fills fixed-size arrays; failures abort. No userspace PRNG is linked in production. Test constants/fixtures never use the production RNG path.
- `chacha20poly1305 0.11.0` is used for all XChaCha20-Poly1305 operations; nonces are generated fresh per wrap/encryption, never derived or reused. The API's detached/attached encryption and tag verification are used so no plaintext is released before tag verification. XChaCha20-Poly1305 takes a 24-byte nonce and 32-byte key; no nonce counter exists anywhere.
- Argon2id uses `argon2 0.6.0` with algorithm `Argon2id`, version `0x13`, output 32 bytes and explicit `m_cost`, `t_cost`, `p_cost`. Bounds are checked in the format layer before allocating/calling the KDF. Runtime memory policy (desktop up to 1 GiB; phone budget 256 MiB by default with explicit retry up to the format limit) sits above the format and never changes bytes.
- Passphrase NFC normalization uses `unicode-normalization 0.1.26`, then a 1024-byte NFC UTF-8 cap and a 12-scalar minimum. NFD input is normalized once; no trimming/case folding.
- Recovery key: `bip39 3.0.0` with default `std` plus `zeroize` (implicit optional dependency feature), English word list only (do not enable `all-languages`). 24 words ↔ 256-bit entropy; checksum verified by the crate. `Mnemonic` is zeroized on drop with the feature. The crate's unzeroized parser-stack temporaries are an accepted limitation, documented in section 10.4 and `THREAT_MODEL.md` section 6.
- Constant-time equality comparisons (header MAC, hashes where not already checked by AEAD) use `subtle 2.6.1`.

### 8.3 Size and memory bounds

All `FORMAT.md` section 3 limits are enforced before allocation. `MAX_ITEMS` format limit is 150,000; the application enforces 50,000 until benchmarks justify raising it within that limit (with the 64 MiB manifest still a separate hard cap). In addition, implementation caps listing/iteration state rather than collecting it: `list_chunks` visits entries; bundle import/export processes blobs one at a time; manifest validation counts arrays as it walks them. `MAX_MANIFEST_BYTES` (64 MiB) is checked on the clear envelope before AEAD decryption; a 64 MiB ciphertext allocation is bounded and reused only within one operation.

Bulk mutations are implemented with batched manifest commits as required by `FORMAT.md` section 6.6: default target up to 1,000 changes, stopping before 16 MiB of canonical manifest plaintext growth within the batch (not the absolute manifest size, so large valid manifests can still batch) or 8 GiB of staged new blob data, whichever comes first (implementation budgets, not wire limits). A batch is committed once and increments `generation` once; earlier batches survive later failure/cancel and are reported. The 50,000-item (application cap) and 150,000-item (format limit) benchmarks in `FORMAT.md` section 11 are recorded in ADR 0024 (provisional Apple M4 baseline: 150,000 items open in 497 ms, 1,000-change batch in 11,913 ms with one commit, single-item commit in 629 ms, peak RSS 1,194 MiB, manifest 28,356,274 bytes); the application cap stays at 50,000 until the reference/CI machine is confirmed, and per-item manifest rewrite/fsync is a failure. The Step 4 direct manifest codec and commit-path reductions in ADR 0025 bring the 50,000-item per-operation profile peaks to 108,528 KiB open, 128,176 KiB list, 151,456 KiB for a 1,000-item batch add and 141,200 KiB for a single-item add, all below the 150 MiB target with no wire-format change.

## 9. Branding and configuration

Proposed `branding.toml` schema (values are placeholders; the real values must be supplied by the project owner before Phase 1/5):

```toml
display_name = "Durgo"                 # user-visible app name
package_id = "com.example.durgo"       # Android applicationId, reverse DNS
bundle_id = "com.example.durgo"        # Apple bundle identifier
keyring_service = "com.example.durgo"  # OS keychain service name, if/when used
```

- `xtask` parses and validates the file with `toml 1.2.3+spec-1.1.0` and `serde 1.0.230`; it generates `vault-branding` and native resource fragments. No source file hardcodes these four values.
- `DISPLAY_NAME`, `PACKAGE_ID`, `BUNDLE_ID`, `KEYRING_SERVICE` never appear in `FORMAT.md` bytes, domain strings, magic values, blob filenames or bundle names. The format remains valid if branding changes.
- The format's magic is always `DRGV1`, object/part names use `drgv1-...`, and domain strings start with `drgv1/`.

## 10. Dependency inventory (checked 2026-12-30)

Versions are the current stable releases found on crates.io on 2026-12-30. Direct dependencies are intended to be pinned exactly in `Cargo.toml` for the phase in which they are introduced, with `Cargo.lock` committed. Licenses and MSRVs below are the published crate metadata; `cargo deny` will re-check the resolved graph. Workspace MSRV is **Rust 1.95**.

### 10.1 `vault-core` (Phases 1–2)

| Crate | Version | License | MSRV | Purpose |
|---|---|---|---|---|
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | 1.85 | XChaCha20-Poly1305 for slots, manifest, chunks, thumbnails |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | 1.85 | Argon2id passphrase slot KDF (version `0x13`) |
| `hkdf` | 0.13.0 | MIT OR Apache-2.0 | 1.85 | Derive header-MAC, manifest and recovery wrapping keys |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 | 1.85 | Header MAC-SHA256 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | 1.88 | SHA-256 hashes and BIP39 checksum through dependencies |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | 1.85 | Zeroizing key/passphrase/plaintext wrappers and drop guards |
| `getrandom` | 0.4.4 | MIT OR Apache-2.0 | 1.85 | OS CSPRNG for keys, salts, nonces and IDs |
| `subtle` | 2.6.1 | BSD-3-Clause | — | Constant-time equality for MAC/hash comparisons |
| `unicode-normalization` | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | 1.36 | NFC normalization of passphrases |
| `bip39` | 3.0.0 | CC0-1.0 | — | English 24-word recovery key ↔ 256-bit entropy, checksum; `zeroize` feature |
| `ciborium` | 0.2.2 | Apache-2.0 | 1.58 | Optional `reference-decoder` feature and test dev-dependency only; reference decoder for differential fuzzing, not in default production builds |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | — | Lowercase hex for IDs and blob filenames (no secret logging) |
| `thiserror` | 2.0.24 | MIT OR Apache-2.0 | 1.77 | Structured error types |
| `fs4` | 1.1.1 | MIT OR Apache-2.0 | 1.75 | Advisory exclusive vault writer lock |
| `rustix` | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.65 | Safe wrappers for fsync, directory sync, exclusive/no-replace rename |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | 1.63 | Create-new staging files/directories with random names |

Transitive dependencies that need attention: `bip39` pulls `bitcoin_hashes 1.2.0` (CC0-1.0, MSRV 1.74.0) for SHA-256/checksum and (with `std`/`alloc`) `unicode-normalization`. When the optional reference-decoder feature or tests enable it, `ciborium` pulls `ciborium-ll 0.2.2` and `ciborium-io 0.2.2` (both Apache-2.0) and `serde` (MIT OR Apache-2.0); default production builds omit these. `argon2`/`chacha20poly1305` pull further RustCrypto crates (`digest`, `cipher`, `aead`, `poly1305`, `chacha20`, `blake2`, `password-hash` as applicable); `cargo deny` will inventory the resolved graph. Do not enable `argon2`'s `password-hash` convenience hashing path for vault keys; use the raw KDF output interface to keep the byte contract explicit.

### 10.2 `vault-media` (Phase 3)

| Crate | Version | License | MSRV | Purpose / status |
|---|---|---|---|---|
| `exifkit` | 0.3.0 | MIT | 1.95 | **Provisionally approved in ADR 0026** for JPEG/PNG/WebP metadata block listing, streaming removal and minimal-Exif orientation rewrite. `default-features = false`, features `std`, `jpeg`, `png`, `webp`; TIFF, CR3, JXL and **HEIF features are not enabled**. Pre-1.0; pin exactly. |
| `thiserror` | 2.0.24 | MIT OR Apache-2.0 | 1.77 | Scrub error types (shared version with core) |

Custom pure-Rust code in `vault-media`: ISO-BMFF box walker/filter for MP4/MOV/M4V/M4A, MP3 tag/trailer detection and MPEG frame-boundary validation. These are format parsers, not cryptographic primitives, and require fuzzing, fixture tests and fail-closed rules; the Phase 3 implementation includes synthetic fixtures and the seven media fuzz targets listed in section 11.3. HEIC/HEIF/AVIF and FLAC are **Mode B only in v1**; no HEIF item-graph parser, no FLAC parser and no HEIF/FLAC Mode A fuzz targets exist. `miniz_oxide` is not required because `exifkit`'s `inflate`/`png-legacy` features are not enabled for stripping (compressed PNG chunks are still removed as non-rendering blocks). TIFF, DNG/raw, JPEG XL, GIF, WAV/AIFF, Ogg/Opus and other formats are not Mode A supported in v1; they remain storable in Mode B.

### 10.3 CLI, FFI, tooling and tests

| Crate | Version | License | MSRV | Used by / purpose |
|---|---|---|---|---|
| `clap` | 4.6.10 | MIT OR Apache-2.0 | 1.85 | `vault-cli` and `xtask` argument parsing (derive feature) |
| `rpassword` | 8.0.0 | Apache-2.0 | 1.85 | `vault-cli` hidden terminal prompt; returned buffer zeroized |
| `uniffi` | 0.33.0 | MPL-2.0 | 1.82 | Phase 4 FFI and generated scaffolding; re-checked 2026-12-31 (stable 0.33.0, published 2026-11-25); `uniffi-bindgen` workspace helper uses the `cli` feature and `vault-ffi` links `vault-media` for import preparation only |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | 1.85 | `xtask` build-time branding parse only |
| `serde` | 1.0.230 | MIT OR Apache-2.0 | 1.71 | `xtask` branding deserialization only |
| `proptest` | 1.12.0 | MIT OR Apache-2.0 | 1.88 | Property tests for parsers, bounds and no-panic behavior (dev) |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | — | Test vectors/fixtures (dev only; production uses local lowercase-hex helpers) |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | 1.63 | Tests for staging/atomicity (already a core dependency) |
| `libfuzzer-sys` | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | — | `fuzz/` targets only; nightly toolchain, separate lockfile |

No HTTP server crate is selected or permitted: the loopback playback server is removed from all phases. `uniffi` and its bindgen tooling are Phase 4; UniFFI's generated scaffolding may contain `unsafe`, so the `forbid(unsafe_code)` rule applies to `vault-core` and `vault-media`, not automatically to generated FFI glue.

### 10.4 Published audit status and caveats

A published independent audit was found only for RustCrypto's `chacha20poly1305` family (NCC Group, 2020, no significant findings). That audit covered an earlier release, not necessarily `0.11.0`. **No published independent audit was found** for `argon2`, `hkdf`, `hmac`, `sha2`, `zeroize`, `bip39`, `bitcoin_hashes`, `getrandom`, `ciborium` (test/optional reference only), `exifkit`, `fs4`, `rustix`, `tempfile`, `subtle`, or the project-written ISO-BMFF and MP3 parsers. Popularity, download counts and maintenance activity are not audits. Durgo must not describe itself or its cryptography as independently audited. `exifkit` is provisionally approved for Phase 3 JPEG/PNG/WebP use by ADR 0026; it has no published independent audit.

Zeroization caveats and accepted limitations:
- `bip39 3.0.0` zeroizes its `Mnemonic` type when the `zeroize` feature is enabled, but its parser uses local stack arrays for word bits and entropy/checksum during parsing that are not explicitly zeroized by the crate. **This limitation is accepted** for v1. Durgo zeroizes its own phrase/entropy buffers and keeps the `Mnemonic` lifetime minimal, but cannot guarantee those dependency-stack temporaries are wiped. It is documented in `THREAT_MODEL.md` section 6; a project-owned BIP39 codec is not planned.
- `argon2`, `exifkit`, `ciborium` (in test/reference-decoder builds only) and the OS allocator may hold internal copies or temporary buffers outside Durgo's control. Chunk/plaintext buffers inside Durgo are zeroized; released bytes, OS copies, native-shell media caches and dependency internals are best-effort and documented in `THREAT_MODEL.md`.

## 11. Verification, fuzzing and CI

### 11.1 Required gates from Phase 1 onward

1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings` (with `unwrap_used`/`expect_used` denied or explicitly allowed only in tests/build scripts, never in hostile-input paths)
3. `cargo test` (workspace; integration, fixtures and unit tests)
4. `cargo deny check` (licenses, sources, advisories, bans)

Additionally: `cargo doc --no-deps` warnings check, `cargo test` under the pinned toolchain, and a no-network check for tests. Nightly fuzz smoke jobs are advisory for PRs and required for parser-touching changes once the fuzz targets exist. External oracle tests requiring `ffmpeg`/`ffprobe`/`exiftool` are a separate optional CI job; fixtures and precomputed expectations remain in the repo so the main suite does not download tools or media.

### 11.2 Test matrix mapped to requirements

| Area | Required tests |
|---|---|
| Crypto and format vectors | RFC/NIST/libsodium/BIP39 vectors; Durgo golden header, slots, AAD, manifest CBOR, chunk lengths `0,1,C-1,C,C+1,2C+1`, bundle folder/archive/parts with fixed test keys/nonces; every listed bit flip |
| Passphrase | NFC/NFD spellings unlock the same slot; length counted in Unicode scalars after NFC; 1024-byte cap; no trim/case folding; wrong credential and damaged wrapped key give same failure class |
| Header/slots | Remove, add, reorder, duplicate or alter a slot; alter KDF params/salt/nonce/alg IDs; HeaderMAC must fail before manifest access. Unsupported KDF/AEAD on one slot disables only that slot (never passed to crypto); another enabled credential reads/exports/verifies but every mutation is refused as read-only. Unknown slot type behaves the same; malformed enabled-slot parameters reject the header; unknown required alg fails closed |
| KDF bounds | `m_cost`/`t_cost`/`p_cost` at min/max and one outside each side; values rejected before allocation/Argon2; runtime mobile budget refusal and explicit retry are unit-tested above the format |
| Manifest CBOR | Canonical round-trip; non-shortest integer, indefinite lengths, duplicate/unsorted/unknown keys, tags/floats/bools, depth > 8, trailing bytes, oversize counts; all rejected before typed use |
| Chunks/blobs | Truncate/extend, nonce bit flip, tag/ciphertext bit flip, swap chunks, swap items, reorder manifest, wrong final flag/length/index, missing blob, extra blob; no slice released before authentication |
| Credential header rewrites | Passphrase change: slot replaced, recovery slot unchanged, header MAC updated; old header copy still opens with old passphrase. Recovery reset: no old passphrase required, passphrase slot replaced, recovery unchanged, old passphrase rejected by new header, old copies still accept it. Recovery rotation: new recovery works, old key rejected by new header, passphrase slot byte-for-byte unchanged, old header still opens with old key, cancel before confirmation leaves old header. No manifest/blob change or generation increment in any case |
| Versioning | Newer header/manifest/bundle version and unknown algorithm IDs: clear update message, no writes, no downgrade. Every released format fixture stays in CI |
| Concurrency | Two separate processes try to write the same vault, including a writer and exporter: exactly one holds `.writer.lock`; loser makes no changes. Lock is released on process exit/crash |
| Privacy lock/cancel | Cancel before commit removes staged files; lock mid-import zeroizes and discards staging; commit already linearized is reported as committed; no manifest/header corruption |
| Atomicity/crash | Inject failure at every step (temp write, fsync, read-back verify, rename, dir fsync) for header, manifest, chunk, new vault, archive and parts; old state remains openable; no partial visible object |
| Bundles/parts | Missing part, damaged header/payload hash, wrong index/count/offset/length, reordered parts, duplicate/mixed-bundle indices, extra/missing blob, wrong blob table, truncated archive, folder extra file/symlink/wrong case, destination already exists; selected parts are read by header even after arbitrary renaming, a conventional filename with bad header is rejected, no sibling directory listing occurs; report all missing/damaged/conflicting selections before crypto work |
| Names/auto-rename | `.` and `..` rejected as folder/item names; duplicate names resolve deterministically with ` (n)` from 2, folders append, items insert before the last extension (leading/trailing dot is not an extension), scalar-boundary truncation within 255 bytes and overflow fallback, caller order, occupied generated names, no normalization/case fold, invalid wanted names never repaired, existing names never changed; export shares item/folder namespace and destination case rules |
| Batching/scale | Generation increments once per batch, not per item; batch rollover at count/plaintext/blob budgets; multi-batch cancel/failure leaves earlier batches committed and reported; no per-item manifest rewrite/fsync in bulk import; 50,000-item and 150,000-item benchmarks recorded with wall time, RSS and batch counters before Phase 2 freeze; application cap 50,000 until justified within format limit 150,000 |
| GC/quarantine | Only after header and manifest authentication under lock; referenced blobs untouched; orphan moved (no link loss on simulated crash) into quarantine, never unlinked by GC; collision suffix; symlink/non-directory quarantine and unexpected entries reported; read-only refuses GC/purge; purge requires explicit confirmation and deletes only recognized entries |
| Paths/hostile FS | Exact traversal names (`.`/`..`), separators (`/`, `\`), NUL, control chars, overlong, invalid UTF-8, duplicate siblings; symlinks, directories in `blobs/`, non-regular files; rejected or reported, never followed or recursively deleted. Auto-rename never turns an invalid name into an accepted one |
| Media | Per-format fixtures for the Mode A formats (JPEG/PNG/WebP, MP4/MOV/M4V/M4A, MP3) with known metadata; oracle checks that removed fields are absent; fail-closed cases; malformed/truncated/oversize structures; no panic, no unbounded allocation, no temp files; NFC/NFD names handled in manifest. HEIC/HEIF/AVIF and FLAC tests cover detection, Mode A refusal, Mode B preservation and the HEIC location-data warning with explicit consent accept/decline. `exifkit` has synthetic fixture and oracle coverage; a real-phone-file run remains recommended when user-provided copies are available (ADR 0026) |
| Privacy | Instrumented import/export run asserts no plaintext temp files and that vault temp files contain only ciphertext/format bytes; logs captured and checked for absence of passphrases, names and paths |
| Dependency/CI | `cargo deny` license/source/advisory checks; `Cargo.lock` committed; update review for direct pins; signed release checklist and reproducible-build work (release phase) |
| FFI boundary | Rust integration tests exercise create/unlock/recovery rotation/passphrase change, Mode A default and Mode B/HEIC consent refusal, list/range read/delete, thumbnails, all bundle forms, cancellation, locking, malformed-ID/input errors and panic containment; uniFFI Swift/Kotlin bindings are generated and checked with available host toolchains. Real Android/iOS native shells, on-device runtime tests and full iOS XCFramework builds remain Phase 5/host-toolchain items (see `crates/vault-ffi/README.md` for exact tested/untested scope) |

### 11.3 Fuzz targets

`header`, `slot`, `manifest_envelope`, `manifest_cbor`, `manifest_cbor_diff` (differential decoder comparison against the test-only reference), `bundle_archive`, `bundle_part`, `bundle_folder`, `chunk_range`, `passphrase_nfc` (bounded-length property), and media targets `media_detect`, `jpeg`, `png`, `webp`, `isobmff`, `mp3_tags`, `mp3_frames`. Each target calls the same validation entry point used in production and asserts either a typed error or a well-formed result, never a panic or OOM beyond the configured limits. The Phase 2 targets, the differential decoder target, the seven Phase 3 media targets and their seed corpora live in `fuzz/` (separate lockfile, `libfuzzer-sys =0.4.13`, nightly cargo-fuzz); seeds are derived from the synthetic golden/fixture files, not personal media. There are no HEIF or FLAC Mode A parser targets because those paths do not exist in v1. The latest 610-second-per-target Phase 2 run, baseline comparison, target/seed changes and Step 4 differential result are recorded in [FUZZING.md](FUZZING.md).

## 12. Accepted decisions, conditions and remaining items

Accepted review decisions (2026-12-26):

1. **No loopback HTTP playback server** in any phase. No HTTP server dependency or listener is added; desktop and mobile playback use in-process bytes only.
2. **HEIC/HEIF/AVIF are Mode B only in v1**, with a dedicated location-data warning and explicit user consent. `exifkit`'s HEIF feature and the proposed HEIF guard are not used.
3. **FLAC Mode A is disabled in v1**; `flac-codec` is not adopted. FLAC is Mode B only.
4. **`bip39 3.0.0` with `zeroize`** is accepted; its unzeroized parser-stack temporaries are a documented limitation (`THREAT_MODEL.md` section 6).
5. **Workspace MSRV is Rust 1.95** (driven by `exifkit 0.3.0`).
6. **Thumbnails come from native shells** in memory; the core encrypts the supplied JPEG/PNG/WebP bytes. `thumbnail: null` is valid, and Phases 1–2/CLI may leave it null.
7. **`exifkit 0.3.0` is provisionally approved** for JPEG/PNG/WebP Mode A only after comparison with maintained alternatives; the comparison and provisional approval are recorded in ADR 0026. Phase 3 has **not** been tested on real phone files; final approval requires a real phone-file oracle run when user-provided copies are available; no personal media is committed.
8. **Recovery key alone can set a new passphrase** by a header-only rewrite (replaces the passphrase slot, keeps the recovery slot); old copies/bundles still accept the old passphrase.
9. **Recovery-key rotation** is a header-only rewrite authorized by either current credential, with new words confirmed before commit; old copies/bundles still open with the old recovery key.
10. **Unsupported slot algorithms disable only that slot.** A disabled or unknown slot makes an authenticated vault read-only; enabled credentials may read/export/full-verify, but every mutation is refused. Sections 4.2, 9 and 10 are aligned.
11. **`.` and `..` are rejected** as folder and item names.
12. **Orphan GC quarantines** unreferenced blobs in `quarantine/` and never unlinks them. Permanent purge is a separate explicit user-confirmed operation; explicit item deletion remains confirmation for that item's own blobs.
13. **Split-part import accepts user-selected files and identifies each by its 90-byte header**, not filename/path; export names remain conventions and no sibling directory is scanned.
14. **`MAX_ITEMS` is 150,000 as the format limit; the application enforces 50,000 until benchmarks justify raising it.** Bulk mutations require batched manifest commits (generation once per batch; earlier batches survive later failure) and both 50,000-item and 150,000-item benchmarks are required before Phase 2 freeze.
15. **Duplicate names are auto-renamed** with `" (n)"` from 2: folders append at the end; items insert before the last extension (a leading or trailing dot is not an extension), with the append-only fallback when the extension itself leaves no room; everything is scalar-boundary-truncated within 255 bytes. Existing names never change; exporters resolve the shared item/folder namespace.

Still pending from Phase 0:

1. **`FORMAT.md` and format-dependent proposals are approved for Phase 1:** D6, D7 and D9 were approved on 2026-12-26 and are expected to freeze at the end of Phase 2. Any change requires an ADR and regenerated affected vectors.
2. **Media docs:** the ISO-BMFF in-place zeroing design and residual leakage in `docs/MEDIA_SCRUBBING.md` sections 5.2–5.5 and 6.2 are implemented and accepted for Phase 3 (ADR 0026).
3. **Branding and security contact:** real values for `branding.toml` (display name, Android package ID, Apple bundle ID, keyring service) are needed before Phase 1/5, and the private vulnerability-reporting channel for `SECURITY.md` is needed before publishing the repository.
4. **Rust toolchain:** Rust 1.100.1 and `cargo-deny` are required for all Phase 1 gates and are installed for local verification.
5. **50,000-item and 150,000-item benchmarks:** initial baseline and provisional CI budgets are recorded in ADR 0024; confirm the reference/CI machine and validate budgets before Phase 2 freeze (D22/D24). The application cap remains 50,000 until then.
6. **Format freeze:** v1 format should not be declared frozen until Phase 2's negative tests, crash tests and fuzzing pass. Early v1 drafts may change only with updated `FORMAT.md`, ADRs and regenerated golden vectors.
