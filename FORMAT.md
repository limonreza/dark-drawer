# Durgo v1 format specification

Status: **Phase 1 implementation format**, updated 2026-12-26. `FORMAT.md` and records D6, D7 and D9 were approved for Phase 1 on 2026-12-26; the format remains expected to be frozen at the end of Phase 2. Any change must be recorded in `docs/adr/` and the affected test vectors regenerated.

The working codename **Durgo** is not part of the format. `DRGV1` and every `drgv1/...` domain string are fixed and must never be replaced by branding.

## 1. Conventions

- All integers are unsigned and big-endian unless stated otherwise.
- `u8`, `u16`, `u32`, `u64` mean 1, 2, 4 and 8 bytes.
- `bstr(N)` is a fixed byte string of N bytes. It is not length-prefixed in binary structures.
- `ID` is a 16-byte (128-bit) value generated from the OS CSPRNG. IDs are not derived from names, content, timestamps or counters. Hex display uses lowercase.
- All lengths, counts and offsets are checked with overflow-checked arithmetic. A value that cannot be satisfied by the actual input is rejected before allocation.
- All inputs are hostile: header, manifest, chunk, bundle, part and media files. No parser may panic, `unwrap`, `expect`, trust a length, or allocate an unbounded amount.
- Reserved fields and flags must be zero unless this document says otherwise. Unknown flags, trailing bytes after the described end, and non-canonical encodings are rejected.
- SHA-256, HMAC-SHA256, HKDF-SHA256, Argon2id and XChaCha20-Poly1305 are always used through reviewed library crates. Durgo does not implement cryptographic primitives.
- Passphrases are Unicode strings. Before any KDF use, the passphrase is normalized to Unicode NFC. Durgo counts Unicode scalar values after NFC for the minimum-length rule and limits the NFC UTF-8 byte length. Passphrases are never trimmed or case-folded.

### 1.1 Magic and object types

Every outer object starts with the five ASCII bytes `DRGV1` (`44 52 47 56 31`). One object-type byte follows:

| Type byte | Object | Section |
|---|---|---|
| `0x01` | Vault header | 4 |
| `0x02` | Manifest file | 6 |
| `0x03` | Single-file bundle archive | 8.2 |
| `0x04` | Split bundle part | 8.3 |

Chunk and thumbnail blobs are raw AEAD blobs (section 5). They carry no clear header.

### 1.2 Domain strings

Cryptographic domain strings are ASCII, lowercase and always start with `drgv1/`. They are never branded and never reused for another purpose.

| String | Use |
|---|---|
| `drgv1/header-mac-key` | HKDF info for the header HMAC key |
| `drgv1/manifest-key` | HKDF info for the manifest AEAD key |
| `drgv1/manifest-aead` | Manifest AEAD domain |
| `drgv1/chunk-aead` | File chunk AEAD domain |
| `drgv1/thumbnail-aead` | Thumbnail AEAD domain |
| `drgv1/slot/passphrase-aead` | Passphrase slot wrap domain |
| `drgv1/slot/recovery-aead` | Recovery slot wrap domain |
| `drgv1/slot/recovery-kek` | HKDF info for the recovery wrapping key |

### 1.3 Algorithm identifiers

Identifiers are `u16`; zero and unknown values are never interpreted as a default.

| ID | Algorithm | Parameters in v1 |
|---|---|---|
| `0x0001` | XChaCha20-Poly1305 | 256-bit key, 24-byte nonce, 16-byte tag |
| `0x0002` | Argon2id, version `0x13` (v1.3) | `m_cost` KiB, `t_cost`, `p_cost`; 16-byte salt; 32-byte output |
| `0x0003` | HKDF-SHA256 | 32-byte output unless stated |
| `0x0004` | SHA-256 | 32-byte digest |
| `0x0005` | HMAC-SHA256 | 32-byte tag |
| `0x0006` | BIP39 English, 24 words, 256-bit entropy | Recovery key encoding only |

### 1.4 AAD encoding

All AEAD associated data uses one unambiguous encoding:

```text
AAD(domain, fields) =
    u16(len(domain)) || domain || field_1 || field_2 || ... || field_n

field_i = u32(len(value_i)) || value_i
```

`domain` is ASCII. Every field, including fixed-width integers and empty values, is length-prefixed. Integers are encoded in their specified fixed width (for example `u64` as 8 bytes). Concatenating a different number or split of fields can therefore not produce the same bytes. The exact field lists are given with each object below.

## 2. Cryptographic profile

### 2.1 Randomness

MasterKey, recovery entropy, FileKey, thumbnail key, all salts, all nonces, and all IDs come directly from the operating system CSPRNG through `getrandom`. A failure to obtain randomness aborts the operation; there is no userspace fallback PRNG. Test vectors use fixed values only in test code and golden files, never in production paths.

### 2.2 Key hierarchy

```text
MasterKey (32 bytes, random per vault)
├── K_header_mac = HKDF-SHA256(ikm=MasterKey, salt=vault_id, info="drgv1/header-mac-key", L=32)
├── K_manifest   = HKDF-SHA256(ikm=MasterKey, salt=vault_id, info="drgv1/manifest-key",   L=32)
└── wrapped independently in each key slot
    ├── passphrase slot: K_slot = Argon2id(NFC(passphrase), salt, m, t, p, L=32)
    └── recovery slot:   K_slot = HKDF-SHA256(ikm=recovery_entropy, salt=slot_salt,
                                              info="drgv1/slot/recovery-kek", L=32)

Manifest plaintext (contains per-file secrets)
├── FileKey (32 random bytes per item)
└── ThumbKey (32 random bytes per thumbnail, if present)
```

- Slot wrapping: `wrapped = XChaCha20-Poly1305.Seal(K_slot, nonce, plaintext=MasterKey, aad=slot_aad)`. `wrapped` is 48 bytes: 32 bytes ciphertext plus the 16-byte tag.
- Manifest: `ciphertext = XChaCha20-Poly1305.Seal(K_manifest, nonce, plaintext=manifest_cbor, aad=manifest_aad)`.
- Chunk: `ciphertext = XChaCha20-Poly1305.Seal(FileKey, nonce, plaintext=chunk_plaintext, aad=chunk_aad)`.
- Thumbnail: `ciphertext = XChaCha20-Poly1305.Seal(ThumbKey, nonce, plaintext=thumbnail_bytes, aad=thumbnail_aad)`.
- A fresh random 24-byte nonce is generated for every wrap, every manifest write, every chunk and every thumbnail. Nonces are stored alongside the ciphertext and are never reused with a key.
- Key separation holds because each FileKey and ThumbKey is unique to its blob and because manifest and chunk operations use distinct keys and AAD domains.

### 2.3 Passphrase KDF

Argon2id defaults for newly created or changed passphrase slots:

- `m_cost = 65536` KiB (64 MiB), `t_cost = 3`, `p_cost = 1`
- version `0x13`, salt 16 random bytes, output length 32 bytes, no secret and no associated data.

Accepted range, checked on the raw header values before any allocation or Argon2 call:

- `m_cost`: 19,456 to 1,048,576 KiB inclusive (19 MiB to 1 GiB)
- `t_cost`: 2 to 10 inclusive
- `p_cost`: 1 to 4 inclusive

These are the format bounds. Runtime policy may add a device budget: on phone targets, parameters above 256 MiB are refused unless the user explicitly confirms a retry, still within the 1 GiB format bound. Desktop and CLI attempt up to 1 GiB. A refusal is a plain-language availability message and never modifies the header.

### 2.4 Recovery key

- Generate 256 bits of OS randomness and encode it as a 24-word English BIP39 mnemonic (256 entropy bits plus the 8-bit BIP39 checksum).
- Display it once after creation and confirm several words before finishing. Input is capped at 4,096 raw bytes, must contain only ASCII letters and ASCII whitespace, is folded to single ASCII spaces, and must parse as exactly 24 English words before the BIP39 checksum is verified. Non-ASCII input, other word counts, unknown words and checksum failures are rejected.
- The recovery slot stores only the salt, nonce and wrapped MasterKey. The mnemonic itself is never stored.
- Recovery entropy is used as HKDF input key material for the slot wrapping key (section 2.2).

### 2.5 Passphrase rules

- Input must be valid UTF-8 and is rejected before normalization if its raw byte length exceeds `MAX_PASSPHRASE_INPUT_BYTES` (4,096 bytes), so normalization work is bounded. NFC is applied once before counting, validation and Argon2id.
- Minimum: 12 Unicode scalar values in NFC form.
- Maximum: `MAX_PASSPHRASE_BYTES` (1,024) UTF-8 bytes in NFC form. A shorter raw input whose NFC form exceeds 1,024 bytes is rejected after bounded normalization.
- No trimming, no case folding, no replacement characters. NFD and NFC spellings of the same string therefore unlock the same slot.

## 3. Limit summary

All limits are format limits. A reader rejects a value outside these bounds. Platform runtime budgets may be stricter, never looser.

| Constant | Value |
|---|---|
| `MAX_HEADER_BYTES` | 65,536 bytes (whole header including MAC) |
| `MAX_SLOTS` | 16 |
| `MAX_SLOT_BYTES` | 4,096 bytes (slot bytes after its `u32` length) |
| `MIN_ARGON2_M_KIB` / `MAX_ARGON2_M_KIB` | 19,456 / 1,048,576 |
| `MIN_ARGON2_T` / `MAX_ARGON2_T` | 2 / 10 |
| `MIN_ARGON2_P` / `MAX_ARGON2_P` | 1 / 4 |
| `MAX_PASSPHRASE_INPUT_BYTES` | 4,096 raw UTF-8 bytes before NFC |
| Minimum passphrase | 12 Unicode scalar values after NFC |
| `MAX_PASSPHRASE_BYTES` | 1,024 UTF-8 bytes after NFC |
| `MAX_RECOVERY_INPUT_BYTES` | 4,096 raw bytes before whitespace folding |
| `DEFAULT_CHUNK_SIZE` | 4,194,304 bytes (4 MiB) |
| `MIN_CHUNK_SIZE` / `MAX_CHUNK_SIZE` | 65,536 / 67,108,864 bytes (64 KiB / 64 MiB) |
| `MAX_CHUNKS_PER_ITEM` | 1,000,000 |
| `MAX_THUMBNAIL_PLAINTEXT` | 1,048,576 bytes (1 MiB) |
| `MAX_MANIFEST_BYTES` | 67,108,864 bytes (whole manifest file) |
| `MAX_NAME_BYTES` | 255 UTF-8 bytes |
| `MAX_MIME_BYTES` | 127 ASCII bytes |
| `MAX_FOLDERS` / `MAX_ITEMS` | 100,000 / 150,000 |
| `MAX_FOLDER_DEPTH` | 64 |
| `MAX_CBOR_DEPTH` | 8 |
| `MAX_BUNDLE_BLOBS` | 1,000,000 |
| `MAX_BUNDLE_PARTS` | 999,999 |
| `MIN_PART_SIZE` | 1,048,576 bytes (total part file) |
| `DEFAULT_PART_SIZE` | 1,900,000,000 bytes (decimal, total part file) |
| `MAX_PART_SIZE` | 1,099,511,627,776 bytes (1 TiB) |

The format limit is **150,000 items** per vault. The application enforces **50,000 items** until benchmarks justify raising its own cap, up to 150,000; `MAX_ITEMS = 500,000` was not realistic even as a format limit. `MAX_FOLDERS = 100,000` is unchanged. The 64 MiB manifest and per-item chunk limits remain hard limits independent of the item count; a valid manifest must satisfy all of them. Bulk changes must use batched manifest commits (section 6.6), and both the 50,000-item application cap and the 150,000-item format cap are required benchmarks (section 11).

## 4. Vault header (`0x01`)

The header is clear text except for each slot's wrapped key. It reveals only the fields listed here.

```text
Header = Magic[5] || 0x01 || FormatVersion[u16] || BodyLen[u32] || Body[BodyLen] || HeaderMAC[32]

offset  size       field
0       5          Magic = "DRGV1"
5       1          ObjectType = 0x01
6       2          FormatVersion = 0x0001
8       4          BodyLen (N)
12      N          Body
12+N    32         HeaderMAC = HMAC-SHA256(K_header_mac, bytes[0 .. 12+N])
```

Total size is `44 + N` and must not exceed `MAX_HEADER_BYTES`. The MAC covers the magic, type, version, length and every byte of Body, including all slots.

### 4.1 Body

```text
offset  size  field
0       16    vault_id
16      2     manifest_alg      (0x0001 in v1)
18      2     chunk_alg         (0x0001 in v1)
20      2     thumbnail_alg     (0x0001 in v1)
22      2     header_mac_alg    (0x0005 in v1)
24      2     slot_count        (1 ..= 16)
26      ...   slot_count slots, each: SlotLen[u32] || SlotBytes[SlotLen]
```

`SlotLen` must be 1..=`MAX_SLOT_BYTES` and the slots must exactly fill the rest of Body. Slots have no padding.

### 4.2 Slot

```text
offset          size  field
0               2     slot_type
2               16    slot_id
18              2     kdf_alg
20              2     aead_alg
22              2     kdf_params_len
24              K     kdf_params
24+K            2     salt_len
26+K            S     salt
26+K+S          2     nonce_len
28+K+S          N     nonce
28+K+S+N        2     wrapped_len
30+K+S+N        W     wrapped_key
```

End of slot must equal `SlotLen`.

| slot_type | Meaning | kdf_alg | aead_alg | kdf_params | salt_len | nonce_len | wrapped_len |
|---|---|---|---|---|---|---|---|
| `0x0001` | Passphrase | `0x0002` | `0x0001` | 12 bytes: `m_cost u32 \|\| t_cost u32 \|\| p_cost u32` | 16 | 24 | 48 |
| `0x0002` | Recovery | `0x0003` | `0x0001` | empty (length 0) | 16 | 24 | 48 |
| other | Unknown future method | any | any | any | any | any | any |

V1 header policy:

- `slot_count` is 1..=16. Every `slot_id` is unique across all slots. A valid v1 header contains exactly one slot with `slot_type = 0x0001` (passphrase) and exactly one with `slot_type = 0x0002` (recovery). A slot is counted by its `slot_type` even when its algorithm pair is unsupported. A header missing either slot type, or with duplicate passphrase/recovery slot types, is malformed. Other slot types do not count as either required slot.
- A slot is **enabled** only when its `slot_type` is passphrase or recovery and its algorithm pair, lengths and parameters exactly match the supported row above. For an enabled passphrase slot the Argon2id bounds in section 2.3 also apply. An enabled slot with a mismatched length, wrong parameter count or out-of-range known KDF parameter makes the header malformed.
- A passphrase or recovery slot with any other `(kdf_alg, aead_alg)` pair — an unknown algorithm identifier or a known identifier used in an unsupported combination for that slot type — is **disabled**, not malformed. Its fields are skipped structurally using `kdf_params_len`, `salt_len`, `nonce_len` and `wrapped_len`, each bounded by `SlotLen`; it is never passed to a KDF or AEAD, its bytes are preserved, and it remains covered by the header HMAC. No algorithm-specific length or parameter rule is applied to a disabled slot.
- Unknown `slot_type` values are likewise structurally skipped by `SlotLen` and covered by the header HMAC. A disabled slot or an unknown slot type makes the vault **read-only** after a successful header authentication (section 10): no import, delete, rename, passphrase change/reset, recovery rotation, thumbnail write, GC quarantine/purge, manifest write or header rewrite is allowed. Enabled credentials may still read, export and fully verify if every algorithm needed for that work is known.
- A creation writes the passphrase slot first and the recovery slot second. A normal passphrase change replaces only the passphrase slot and keeps the recovery slot byte-for-byte. A recovery-key reset of the passphrase replaces only the passphrase slot and also keeps the recovery slot byte-for-byte. Recovery-key rotation replaces only the recovery slot and keeps the passphrase slot byte-for-byte (section 10).
- Randomized slot IDs, salts and nonces are generated fresh for each new or replaced slot. Every passphrase change/reset creates a new passphrase slot ID, salt and nonce and removes the old passphrase slot. Every recovery rotation creates a new recovery slot ID, salt, nonce and recovery entropy and removes the old recovery slot.

### 4.3 Slot AAD

```text
Passphrase slot:
AAD("drgv1/slot/passphrase-aead", [
    format_version:u16, vault_id, slot_type:u16, slot_id, kdf_alg:u16, aead_alg:u16,
    kdf_params (12 bytes: m_cost:u32, t_cost:u32, p_cost:u32),
    salt, nonce
])

Recovery slot:
AAD("drgv1/slot/recovery-aead", [
    format_version:u16, vault_id, slot_type:u16, slot_id, kdf_alg:u16, aead_alg:u16,
    kdf_params (empty), salt, nonce
])
```

Because AAD binds the KDF algorithm, cost parameters, salt, slot type, slot ID and vault ID, altering any of them makes the slot unwrap fail. The header HMAC additionally covers the complete slot list after a successful unwrap.

### 4.4 Unlock and header verification order

1. Read at most `MAX_HEADER_BYTES`; reject wrong magic, type, version, length mismatch, trailing bytes or malformed slot framing (including a field that does not fit inside its `SlotLen`). Do not run a KDF yet.
2. Classify every slot before any allocation proportional to an attacker-declared KDF cost. Enabled passphrase slots must satisfy the Argon2id bounds and the row lengths; enabled recovery slots must satisfy the row lengths. A bad value on an enabled slot makes the header malformed. Unsupported algorithm pairs are marked disabled and skipped structurally; they are never validated as enabled slots.
3. If the requested passphrase or recovery slot is disabled, return the update message for that method without deriving a key; another enabled slot may still be tried. For an enabled requested slot, derive `K_slot` and unwrap MasterKey with its AAD. Wrong passphrase/recovery key and tampered wrapped key both fail here with the same user-facing message: the credential is wrong or the header is damaged.
4. Derive `K_header_mac`; verify HeaderMAC over bytes `[0 .. 12+N]` in constant time.
5. Any HMAC failure zeroizes the candidate MasterKey and aborts. No manifest is read before this check.
6. Check header algorithms and the read-only condition (sections 9 and 10); only then derive `K_manifest` and read the manifest.

The HMAC is a key-confirmation and header-integrity check. It is not a password hash and does not replace Argon2id.

## 5. Chunk and thumbnail blobs

### 5.1 Blob layout

```text
Blob = Nonce[24] || Ciphertext[P+16]
Ciphertext = AEAD ciphertext of P plaintext bytes followed by the 16-byte Poly1305 tag
Total blob length = P + 40 bytes
```

Blobs carry no clear header, name, MIME type or length. Their filename or table entry is the random `blob_id`. The plaintext length `P` and the owning item, chunk index and final flag come from the authenticated manifest.

The manifest records, for every blob:

- `blob_id`: random 16-byte ID;
- `ciphertext_len = P + 16`;
- `blob_sha256 = SHA-256(Blob)`, where `Blob` is the complete `Nonce || Ciphertext` byte string.

Hashing the complete blob catches accidental corruption of the nonce before decryption. The hash is not a substitute for the AEAD tag: a wrong hash fails closed, and a recomputed hash still requires a valid tag.

### 5.2 Chunk plaintext layout

For an item with plaintext size `size`, chunk size `C` and `chunk_count = n`:

- `size == 0` means `n == 0`; there are no chunks and no AEAD operation.
- `size > 0` means `n = ceil(size / C)`, with `1 <= n <= MAX_CHUNKS_PER_ITEM`, `C` in the chunk-size bounds, and every value computed with checked arithmetic.
- Chunks are indexed `0 .. n-1` in plaintext order. Chunks `0 .. n-2` have plaintext length exactly `C` and final flag 0. Chunk `n-1` has final flag 1 and plaintext length `P_last = size - (n-1)*C`, which is 1..=C inclusive.
- A last chunk may be full-size: when `size` is a multiple of `C`, both flags in the manifest would not distinguish it, so the final-chunk flag in AAD is what binds that fact.

### 5.3 Chunk AAD

```text
AAD("drgv1/chunk-aead", [
    vault_id, file_id, chunk_index:u64, final_flag:u8, plaintext_len:u64
])
```

`final_flag` is exactly `0x00` or `0x01`; any other value is invalid. The version is bound by the `drgv1/` domain prefix. The chunk size is not in AAD because the manifest is authenticated and already determines it; plaintext length and index are in AAD and manifest.

### 5.4 Streaming seal rule

Sealing does not require the total size or chunk count in advance. The writer reads up to `C` bytes into a bounded buffer:

- If the buffer is full and more input exists, seal it with `final_flag=0`, index `i`.
- If EOF is reached with 1..=`C` bytes in the buffer, seal those bytes with `final_flag=1`, index `i`, and stop.
- If EOF is reached with 0 bytes and no chunk was produced, the item is empty (`size=0`, no chunks).
- If EOF is reached immediately after a full chunk was already sealed as non-final, the read-ahead must have detected EOF, so the writer never seals a non-final last chunk. Implementations read one byte or one probe chunk ahead, not after the fact.

Import never needs to re-read the source to learn the count. Each sealed chunk is written, fsynced and verified before the manifest becomes visible.

### 5.5 Chunk read rule

1. Validate the item and chunk index against the authenticated manifest; derive the expected plaintext length from section 5.2.
2. Read the complete blob (exactly `P + 40` bytes), never a prefix. Reject a size mismatch.
3. Compare `SHA-256(blob)` with `blob_sha256` in constant time.
4. Decrypt with the blob's nonce, the FileKey and the chunk AAD. Release no plaintext unless the tag verifies.
5. Only after authentication, return the requested slice. Range boundaries never cause a partial blob to be authenticated or a chunk to be skipped.

A blob from another item fails the FileKey/AAD check. Swapping two chunks of one item fails because `chunk_index` and usually `plaintext_len`/`final_flag` differ. Reordering in the manifest is impossible without the manifest key. Removing a chunk is detected as a missing blob or a manifest/chunk-count mismatch. Truncating or extending a blob fails the exact length or hash check.

### 5.6 Thumbnails

Thumbnails are single authenticated blobs, encrypted exactly like chunks under the manifest's `ThumbKey`:

```text
AAD("drgv1/thumbnail-aead", [
    vault_id, file_id, plaintext_len:u32, format:u8
])

format: 1 = JPEG, 2 = PNG, 3 = WebP
1 <= plaintext_len <= MAX_THUMBNAIL_PLAINTEXT
```

A thumbnail blob has the same `Nonce[24] || Ciphertext[P+16]` layout. The manifest stores `blob_id`, format, plaintext length, ciphertext length (`P+16`), `blob_sha256` and the 32-byte `ThumbKey`. Thumbnail plaintext is encoded image bytes generated by a native shell (the core never decodes it and never writes it in clear). A thumbnail is optional: `thumbnail: null` is valid. There is no chunking for thumbnails because of the 1 MiB bound.

## 6. Manifest (`0x02`)

### 6.1 File layout

```text
offset  size       field
0       5          Magic = "DRGV1"
5       1          ObjectType = 0x02
6       2          FormatVersion = 0x0001
8       2          Flags = 0x0000
10      24         Nonce (fresh CSPRNG bytes on every write)
34      L+16       Ciphertext (L bytes of CBOR plaintext plus 16-byte tag)

Total = 50 + L bytes, must be <= MAX_MANIFEST_BYTES.
```

`ManifestMAC`-style extra fields do not exist: authentication is the AEAD tag. The clear header fields are covered by AAD:

```text
AAD("drgv1/manifest-aead", [ format_version:u16, vault_id ])
```

The manifest's clear `FormatVersion` must equal the header's `FormatVersion`, and both must be supported. `Flags` must be zero. On every write a new nonce is drawn; the key stays `K_manifest`.

### 6.2 Deterministic CBOR profile

The plaintext is one CBOR data item, with no trailing bytes, using RFC 8949 deterministic encoding:

- preferred (shortest) integer and length encodings; no indefinite-length items;
- definite-length byte strings, text strings, arrays and maps only;
- maps use integer keys in strictly increasing numeric order, with no duplicate keys;
- no tags, floats, `undefined`, booleans or simple values; `null` is allowed only where the schema shows it;
- no unknown map keys and no non-canonical encodings.

Readers parse with a depth limit of 8, enforce all schema types, counts and limits before allocation, then reject anything that is not exactly the canonical encoding of a valid manifest (for example by re-encoding the validated typed value and comparing byte-for-byte). The manifest is decrypted only after the one-time `MAX_MANIFEST_BYTES` bound is checked; decrypted plaintext is held in zeroizing memory and dropped as soon as the typed manifest is built.

### 6.3 Schema

Keys are integers. Every map below is closed: an unrecognized key rejects the manifest.

Top-level map:

| Key | Name | Type | Rules |
|---|---|---|---|
| 1 | `schema_version` | uint | Must be 1. A higher value means "update the app"; no write is allowed. |
| 2 | `generation` | uint | 1..=2^64-1. Initial manifest is 1. Incremented by one on every committed manifest batch, not once per changed item (section 6.6). Diagnostics/conflict detection only, not rollback protection. |
| 3 | `folders` | array of folder maps | At most `MAX_FOLDERS`; sorted ascending by `folder_id` bytes. |
| 4 | `items` | array of item maps | At most `MAX_ITEMS`; sorted ascending by `file_id` bytes. |

Folder map:

| Key | Name | Type | Rules |
|---|---|---|---|
| 1 | `folder_id` | bstr(16) | Unique across folders. |
| 2 | `parent_id` | bstr(16) or null | Null for a top-level folder; otherwise an existing folder. No cycles; depth at most 64. |
| 3 | `name` | tstr | 1..=255 UTF-8 bytes; not exactly `.` or `..`; no NUL, `/`, `\` or C0/C1 control characters. Unique among siblings (same parent, including root) by exact code point sequence. |

Item map:

| Key | Name | Type | Rules |
|---|---|---|---|
| 1 | `file_id` | bstr(16) | Unique across items; never equal to a folder ID. |
| 2 | `folder_id` | bstr(16) or null | Null for vault root; otherwise an existing folder. |
| 3 | `name` | tstr | Same name rules as folders, including rejection of exact `.` and `..`. Unique among items in the same folder (root included). An item and a folder may share a name in the manifest; exporters disambiguate into one filesystem namespace (section 6.5). |
| 4 | `mime` | tstr | Lowercase `type/subtype` token, 1..=127 ASCII bytes, valid RFC 6838 token characters, no parameters. Unknown types use `application/octet-stream`. |
| 5 | `kind` | uint | 1=image, 2=video, 3=audio, 4=other. Must agree with the MIME top-level type (`image/`, `video/`, `audio/`; anything else is 4). |
| 6 | `size` | uint | Total plaintext bytes, 0..=u64 max, checked against chunk_count and chunk_size. |
| 7 | `chunk_size` | uint | `MIN_CHUNK_SIZE ..= MAX_CHUNK_SIZE` plaintext bytes. 4 MiB is written by default. |
| 8 | `chunk_count` | uint | 0 when `size == 0`; otherwise `ceil(size/chunk_size)` and `<= MAX_CHUNKS_PER_ITEM`. |
| 9 | `chunks` | array of chunk maps | Length exactly `chunk_count`, in plaintext order. |
| 10 | `file_key` | bstr(32) | Random 256-bit FileKey for this item; never reused by another item or blob. |
| 11 | `scrub` | uint | 1 = Mode A scrubbed, 2 = Mode B preserved_original. No other value. |
| 12 | `duration_ms` | uint or null | Media duration if known; null for image/other, and may be null for audio/video. Display only; never used for allocation or offsets. |
| 13 | `thumbnail` | map or null | Thumbnail map below, or null when none exists. |

Chunk map (position in the array is the chunk index):

| Key | Name | Type | Rules |
|---|---|---|---|
| 1 | `blob_id` | bstr(16) | Globally unique across every chunk and thumbnail in the manifest. |
| 2 | `ciphertext_len` | uint | Exactly `P + 16` for the chunk's derived plaintext length `P`. |
| 3 | `blob_sha256` | bstr(32) | SHA-256 of `Nonce || Ciphertext` (whole blob). |

Thumbnail map:

| Key | Name | Type | Rules |
|---|---|---|---|
| 1 | `blob_id` | bstr(16) | Globally unique across every chunk and thumbnail. |
| 2 | `format` | uint | 1=JPEG, 2=PNG, 3=WebP. |
| 3 | `plaintext_len` | uint | 1..=1 MiB. |
| 4 | `ciphertext_len` | uint | Exactly `plaintext_len + 16`. |
| 5 | `blob_sha256` | bstr(32) | SHA-256 of the whole thumbnail blob. |
| 6 | `key` | bstr(32) | Random 256-bit ThumbKey; unique to this thumbnail. |

V1 initial manifest: `schema_version=1`, `generation=1`, `folders=[]`, `items=[]`.

`generation` is inside the encrypted CBOR and is therefore not a freshness proof. A holder of a valid older manifest blob can replay it with its old generation number and old chunk references (section 13).

### 6.4 Cross-field validation

A manifest is accepted only if all of these hold, in addition to the field rules:

- every ID is unique in its namespace, and blob IDs are globally unique;
- every parent/folder reference exists, the folder graph is acyclic and depth <= 64;
- sibling names are unique as stated above;
- every item's `size`, `chunk_size`, `chunk_count`, `chunks` length and per-chunk `ciphertext_len` satisfy section 5.2;
- every thumbnail length and ciphertext length is in bounds;
- total folder count, item count, blob references and every byte count stay within the section 3 limits;
- A missing referenced blob does not prevent listing metadata. Any operation that needs that blob (range read, export, full verification, import) fails if it is absent. Import and full verification require every referenced blob to be present exactly once and reject extra blobs in archive/folder bundles.

### 6.5 Automatic renaming for duplicate names

A manifest never contains duplicate sibling names, and adding or importing one entry never renames an existing entry. The following allocation is used when adding, importing or moving an item or folder, and when an explicit rename targets an occupied name:

- The namespaces inside a vault are folders among folders with the same parent (root included), and items among items in the same folder (root included). An item and a folder are in separate namespaces inside the vault and may share a name.
- If the wanted name is not occupied in its namespace, it is kept unchanged.
- Otherwise try `n = 2, 3, ...` in order. Let `suffix` be the ASCII string `space + "(" + decimal(n) + ")"`, with no leading zeros in the decimal number. The suffix is never truncated and is inserted as follows, where all lengths are UTF-8 bytes and `MAX_NAME_BYTES` is 255:
  - **Folder:** append at the end. Form `candidate = prefix + suffix`, where `prefix` is the longest prefix of the wanted name ending on a Unicode scalar-value boundary such that `candidate` is at most 255 bytes.
  - **Item:** identify the item's extension separator as the last `.` that is neither the first code point nor the final code point of the wanted name (so a leading dot, as in `.hidden`, and a trailing dot are not an extension separator). If there is such a separator, let `stem` be the name before it and `extension` include that `.` through the end. When `suffix` plus `extension` fits in 255 bytes, form `candidate = stem_prefix + suffix + extension`, where `stem_prefix` is the longest prefix of `stem` ending on a Unicode scalar-value boundary such that the whole candidate is at most 255 bytes. If no such separator exists, or the suffix plus extension alone exceeds 255 bytes, apply the folder rule to the whole wanted name (the extension is not preserved).
- The first `n` whose candidate is not occupied in the namespace is selected. It must already satisfy the name rules above; the allocator never repairs an invalid wanted name.
- The selected candidate is added to the occupied set before the next incoming entry is considered. In a batch, incoming entries are processed in caller-provided order. Search terminates in at most one more attempt than the number of occupied names; the resulting name is returned/reported so the user sees the automatic rename.

Comparison is by exact Unicode code point sequence: no NFC/NFD normalization and no case folding. Prefix truncation is on Unicode scalar-value boundaries and never cuts UTF-8 bytes or splits a scalar value; ASCII-only names shorten by bytes. For example, if `photo.jpg` is occupied, the next one becomes `photo.jpg (2)` for a folder and `photo (2).jpg` for an item; an explicitly named `photo.jpg (2)` (folder) or `photo (2).jpg` (item) is treated as an ordinary wanted name, not parsed and incremented. Item `.hidden` has no extension and becomes `.hidden (2)`; `photo.tar.gz` becomes `photo.tar (2).gz`; `photo.` becomes `photo. (2)`.

On plaintext export, items and folders share one destination filesystem namespace. The exporter allocates names with the same rule: folders with the current parent are processed first in manifest order, then items in that folder in manifest order, and a wanted name is occupied if it is emitted already or collides with the destination filesystem's own case/normalization rules. Export auto-renames are reported. This keeps export deterministic for the manifest while never overwriting an existing directory entry.

### 6.6 Batched manifest commits

A single manifest commit may reflect any number of item and folder changes. `generation` increments by one per committed manifest batch, not once per changed record.

- Bulk mutations (importing many files, adding or moving many items, or deleting many items) MUST use batched commits: they stage and verify the new blobs for a batch, build and commit one new manifest for the whole batch, and only then remove the batch's explicitly deleted blobs. Rebuilding, encrypting, fsyncing and renaming the manifest once per item is non-conforming.
- Batch boundaries are chosen before the manifest commit from a documented resource budget for item changes and staged blob bytes. The default target is up to 1,000 item/folder changes, closing the batch before canonical manifest plaintext would exceed 16 MiB or staged new blob data would exceed 8 GiB, whichever comes first. A batch always contains at least one independently valid change. These are implementation budgets, not format limits; they may be tuned from benchmark results but must stay below the hard section 3 limits and bound memory/disk staging.
- Each batch commit is an atomic linearization point for all changes in that batch. A multi-batch operation is **not** all-or-nothing: failure, cancellation or lock between batches leaves every earlier committed batch in place and removes only uncommitted staging. The result and UI report how many items/folders were already committed. A single-item change is one batch. A bundle imported as a whole new vault (section 8.4) stages its complete vault and still commits once.
- New blobs staged for a batch that never commits become unreferenced after a crash or failure; later orphan GC quarantines them (section 7.4). A batch commit that would exceed any hard limit fails before its manifest rename.

## 7. Local vault storage

### 7.1 Directory layout

```text
<vault>/
├── header.drg              header object, section 4
├── manifest.drg            manifest object, section 6
├── blobs/
│   └── <32 lowercase hex>.blob   raw chunk/thumbnail blobs, section 5
├── quarantine/             optional; orphan blobs moved here by GC, never in bundles
│   └── <32 lowercase hex>[-<random lowercase hex>].blob
└── .writer.lock            empty advisory-lock file; never part of a bundle or manifest
```

`quarantine/` is created only when GC first moves an orphan blob and is omitted from exported and imported bundles. Its files are complete ciphertext blobs: the 32-hex prefix is the original `blob_id`; the optional `-<random>` suffix is added only when that name is already occupied, with fresh CSPRNG hex. Quarantine entries are not referenced by the manifest, are never restored or read as vault data, and are not part of a backup bundle.

The lock file is opened and exclusively locked with an OS advisory file lock (`fs4`) for the duration of any operation. The OS releases it if the process dies, so a crash cannot leave a stale lock. A second writer fails with "this vault is open in another operation" and makes no changes. This is a lock, not a security boundary against a process that ignores it.

Blob filenames are random IDs and reveal no original name, MIME type or media kind. Directory entries and timestamps are not hidden (section 12 of `THREAT_MODEL.md`).

### 7.2 Atomic commit primitives

All temporary files live in the destination directory, have random names that contain no media name, and are created with create-new semantics. `LocalVaultAdapter` owns fsync, rename and directory-sync behavior; the format layer never calls rename directly.

- **New blob:** write complete blob to `blobs/<id>.blob.tmp-<random>`, fsync the file, then commit with a no-replace rename to `blobs/<id>.blob` (an existing blob ID is never overwritten; the write fails), fsync the `blobs` directory. Then reopen/read the whole blob, check its length and `blob_sha256` against the value that will go into the manifest (and, for import, also AEAD-open it and zeroize the plaintext). Only then is the blob "verified".
- **Manifest commit:** after all new blobs for that batch are verified, serialize the one new manifest for the whole batch and encrypt it with a fresh nonce; write to `manifest.drg.tmp-<random>`, fsync the file, verify by reading back and checking length, format, AEAD tag and that the decoded manifest equals the new state; atomically rename over `manifest.drg`; fsync the vault directory. One batch is one rename and one generation increment.
- **Header commit:** write `header.drg.tmp-<random>`, fsync, verify by reading back and checking its HMAC with MasterKey, atomically rename over `header.drg`, fsync the vault directory.
- **New vault / import commit:** stage a complete new directory in the destination's parent filesystem (header, manifest, blobs, lock file). fsync every file and directory, then commit with an atomic no-replace directory rename to the destination. If the platform cannot provide no-replace semantics, the import fails rather than risk replacing an existing path. Never overwrite an existing vault or bundle.

`fsync` means the strongest available file/directory sync on the target (for example `F_FULLFSYNC` on macOS where supported). A reported failure aborts before the rename that would make the data visible.

### 7.3 Crash matrix

| Crash point | Visible state after reboot |
|---|---|
| During blob write | Old manifest; unreferenced `.tmp-*` file (staging cleanup). |
| After blob rename, before manifest commit | Old manifest; verified or partial blob is an orphan (later quarantined, not unlinked). |
| During new manifest temp write | Old manifest remains intact; temp deleted later. |
| After manifest rename, before directory fsync | Filesystem may show old or new manifest, both are complete authenticated objects; a new manifest includes its whole batch. |
| After a delete batch's manifest commit, before its blob unlinks | Deleted items are gone from the manifest; their still-present blobs are orphans and are later quarantined. |
| During header temp write (change/reset/rotation) | Old header remains intact. |
| After header rename | New header with its HMAC; old manifest still opens because MasterKey is unchanged. |
| During orphan GC quarantine rename | The blob is at either its `blobs/` or `quarantine/` path, never lost or duplicated by the rename. |
| During user-confirmed quarantine purge | Some already-confirmed quarantine entries may be removed; manifest, header and referenced blobs are untouched. |
| During new vault staging | Incomplete staging directory only, never the destination. |
| After new vault commit | Fully verified new vault. |

A crash never produces a visible partially written manifest or header. After any restart, cleanup and garbage collection run only after the header HMAC and manifest AEAD have been verified, and only under the writer lock. GC only moves orphan blobs into quarantine; only a separate user-confirmed purge permanently deletes them. Stale uncommitted temp/staging files matching Durgo's patterns are not committed blobs and may be removed without that confirmation.

### 7.4 Delete, orphan garbage collection and lock

- **Delete:** For each batch, increment generation once, remove the batch's items from the manifest, commit the manifest atomically, then unlink those items' chunk and thumbnail blobs (fsync the `blobs` directory after the batch). A crash before manifest commit leaves everything; a crash after leaves unreferenced blobs, which later orphan GC quarantines. An explicit user-requested item deletion is itself the confirmation for unlinking those items' own blobs; it does not permanently delete blobs already in quarantine.
- **Orphan GC:** after a successful unlock (header HMAC and manifest AEAD) and under the writer lock, list `blobs/`. A regular lowercase `<id>.blob` whose ID is not referenced by the authenticated manifest is an orphan. GC **never unlinks an orphan**. It moves each orphan into `quarantine/` (section 7.1): create the directory if absent; if `quarantine` exists as a non-directory or symlink, report it and do no moves. Use a no-replace rename to `quarantine/<id>.blob`, or to `<id>-<random>.blob` on a name collision, and fsync both directories before reporting. Symlinks, directories, wrong-case names and unexpected entries are reported, never followed or recursively deleted. Stale uncommitted temp/staging files matching Durgo's patterns may still be removed; they are not manifest-referenced blobs. GC must never run before successful authentication, because an unauthenticated manifest cannot prove which blobs are required. GC also cannot distinguish a genuine orphan from a blob made unreferenced by replaying an older valid manifest; quarantine is what keeps that rollback from turning into permanent blob deletion.
- **Permit quarantine retention:** quarantined blobs remain encrypted and can consume storage until purged. They are never included in a bundle, imported, listed as vault items or restored automatically.
- **Permanent quarantine purge:** separate from GC. It requires an unlocked, authenticated session, the writer lock, a writable (not read-only) vault and explicit user confirmation after showing the quarantine entry count and total bytes and stating that deletion is permanent. GC, unlock, lock, cancellation and bundle export never trigger it. Purge removes only regular files matching the quarantine naming scheme, reports and keeps anything else, and fsyncs `quarantine/`. Leaving the confirmation cancels with nothing deleted. In read-only mode purge, like every other mutation, is refused.
- **Privacy lock:** cancellation token is triggered; new work stops at the next chunk/boundary; in-flight operations finish their current atomic primitive or abort; staged but uncommitted blobs, temp manifests and staging directories are removed; the manifest, FileKeys, MasterKey and derived keys are zeroized; the session is marked locked. Bytes already released to the caller, exported plaintext files and the OS/UI copies cannot be recalled (section 13).
- **No conversion on lock:** locking never rolls back a committed manifest or rewrites data.

## 8. Bundles

A bundle contains only encrypted data: the header object, the manifest object and every blob referenced by the manifest. Orphans are never exported. A bundle can be a folder, one archive file, or one archive split into parts.

### 8.1 Folder bundle

```text
<bundle>/
├── header.drg
├── manifest.drg
└── blobs/
    └── <32 lowercase hex>.blob
```

- No extra files or directories are allowed in a bundle folder. Symlinks are rejected. Names are matched exactly, case-sensitively, with lowercase hex.
- Full import and full verify require the blob filename set to equal the set of blob IDs referenced by the manifest: missing entries, extras and wrong-case names are errors.
- Quick verify without a credential can validate header/manifest clear framing and blob file naming, and reject symlinks, directories and wrong-case names. It cannot know which blobs the encrypted manifest references, and a folder bundle has no clear per-blob hash table, so it cannot authenticate or check the expected contents of folder-bundle blobs. This limitation is always shown in quick-mode output.

### 8.2 Single-file bundle archive (`0x03`)

```text
offset  size  field
0       5     Magic = "DRGV1"
5       1     ObjectType = 0x03
6       2     FormatVersion = 0x0001
8       2     Flags = 0x0000
10      16    bundle_id (random per export)
26      8     archive_total_len
34      8     header_len
42      H     header_bytes (exactly one header object, section 4)
42+H    8     manifest_len
50+H    M     manifest_bytes (exactly one manifest object, section 6)
50+H+M  8     blob_count (0 ..= MAX_BUNDLE_BLOBS)
...     T     blob table, blob_count entries, sorted ascending by blob_id
...     B     blobs in the same order as the table

Blob table entry (56 bytes):
    16  blob_id
    8   ciphertext_len   (P + 16; does not include the 24-byte nonce)
    32  blob_sha256      (SHA-256 of the complete blob, Nonce || Ciphertext)
```

- `H <= MAX_HEADER_BYTES`, `M <= MAX_MANIFEST_BYTES`, blob IDs unique and sorted, `blob_count = 0` allowed only if a valid manifest has no blobs.
- Each blob on disk is exactly `24 + ciphertext_len` bytes. Total length is the sum of all preceding fields and blobs with checked arithmetic and must equal both `archive_total_len` and the actual input length. No trailing bytes are allowed.
- The archive format itself has no whole-archive keyed MAC. Its authentication comes from the header HMAC, manifest AEAD, per-blob SHA-256 and per-blob AEAD, all checked during full verification/import. Quick mode checks only framing and the unkeyed hashes; it is not tamper-proof.
- Export writes blobs in sorted `blob_id` order. It reads each blob, checks its manifest SHA-256, and only writes the verified bytes.

### 8.3 Split bundle parts (`0x04`)

Only a single-file archive is split. Splitting slices the archive byte stream into consecutive payloads; concatenating payloads in `part_index` order reproduces the archive exactly.

```text
Part header, fixed 90 bytes:
offset  size  field
0       5     Magic = "DRGV1"
5       1     ObjectType = 0x04
6       2     FormatVersion = 0x0001
8       2     Flags = 0x0000
10      16    bundle_id (same as the archive's bundle_id inside the payload)
26      4     part_index (0-based)
30      4     part_count (1 ..= MAX_BUNDLE_PARTS)
34      8     archive_offset (byte offset of this payload in the archive)
42      8     archive_total_len
50      8     payload_len
58      32    payload_sha256 = SHA-256(payload bytes)
90      payload_len  payload bytes
```

- Part file naming (export convention only): `drgv1-<bundle_id as 32 lowercase hex>-part-<part_index:06>-of-<part_count:06>.drgpart`. Indices and counts are zero-padded to six decimal digits, matching `MAX_BUNDLE_PARTS = 999999`. Import never uses the filename, path, extension or directory listing to identify a part.
- `payload_len > 0`. `part_count` is `1..= MAX_BUNDLE_PARTS` and `part_index < part_count`; any part with `part_index >= part_count` is rejected. For a valid complete set, offsets are contiguous: part 0 starts at 0; part `i>0` starts at the previous offset plus the previous payload length; the last part ends exactly at `archive_total_len`. `part_count` matches the count encoded in every header. All parts repeat the same `bundle_id` and `archive_total_len`.
- `part_size` is the maximum total file size of a part, header included. Capacity is `part_size - 90`. Newly exported parts 0..n-2 have exactly this capacity; the last part carries the remainder. `part_size` must be in `MIN_PART_SIZE..=MAX_PART_SIZE`. Default is 1,900,000,000 bytes, decimal.
- `part_count = ceil(archive_total_len / capacity)`. If that exceeds `MAX_BUNDLE_PARTS`, export fails and tells the user to choose a larger part size. The archive is never silently emitted with more parts than the configured count.
- Export to parts writes into a newly staged directory, fsyncs each part and the directory, and only then publishes the directory. Existing part files or directories are never overwritten. A part is complete only after its header, payload and payload hash agree.

**Selecting and identifying parts (import/verify):** the caller supplies an explicit set of user-selected files, for example from a system file picker or share sheet. The reader opens only those files, reads exactly up to the 90-byte part header from each and identifies it by that header, never by filename, extension, path or position in the selection. It does not scan sibling directories or request “the rest” by guessed names.

- Every selected file must parse as a supported `0x04` part header with `payload_len > 0` and exact file length `90 + payload_len`; a non-part, malformed, truncated, trailing-data or newer-version file is identified as an invalid/unusable selection and the operation fails with the update/repair message. Header fields are untrusted diagnostic metadata until full verification.
- Valid selected parts must all agree on `bundle_id`, `part_count` and `archive_total_len`. Parts from different bundles are reported and the user is asked to import them separately; mismatch is not resolved by picking one. There must be exactly one selected part for every `part_index` in `0..part_count-1`. Missing indices are reported as missing. Duplicate indices (even byte-identical duplicates) and any part with `part_index >= part_count` (including when no part 0 is selected or `part_count == 0`) are selection conflicts and abort. Part 0 being missing does not prevent reporting the missing/duplicate/out-of-range/damaged selection; it prevents parsing the archive until supplied.
- For the unique selected part at each index, validate `archive_offset`, contiguity, `archive_total_len`, `payload_len` and `payload_sha256` before assembling the archive stream. A payload hash or offset/length failure reports that specific selected part as damaged using its header's part index; a wrong or forged header is caught by the header mismatch/contiguity checks or later archive authentication. No header is trusted to authorize reading outside its own selected file.
- Names that happen to follow the export convention get no special treatment. A correctly headed part is accepted after any rename, and a file with a conventional name but invalid header is rejected. Export still writes the conventional names above; import does not require them.

Part hashes detect accidental corruption and are checked before parsing. They are unkeyed, so an attacker can recompute them; the header HMAC, manifest AEAD and blob AEAD remain the authentication. Replacing selected parts with an older valid part set for the same bundle is a rollback (section 13).

### 8.4 Export and import rules

- **Export:** under the writer lock, include exactly the header, current manifest and referenced blobs. Verify each blob's hash before including it. Output destination must not already exist; export never merges into or overwrites a file/directory. Folder, single archive and split archive are the three export modes.
- **Import needs a credential:** verifying "all hashes and AEAD tags" before commit requires MasterKey. `import_bundle` therefore takes the passphrase or recovery mnemonic (as bytes) in addition to the source and destination. It never commits on a promise of later verification.
- **Import flow:** identify the source form from a folder, one archive or selected archive/part files (parts grouped and ordered only by their headers, section 8.3), verify structure and all payload/part hashes, parse the embedded header and manifest, validate every object and limit, unwrap MasterKey, verify the header HMAC, decrypt the manifest, check that the blob table exactly equals the manifest's referenced blob set, then read every blob: verify SHA-256, AEAD-open with its FileKey/ThumbKey and AAD, and immediately zeroize the plaintext. Only if all checks pass, write the staged vault directory, fsync, and commit with no-replace rename. Wrong credential, missing/duplicate/mixed selected part, missing blob, extra blob, modified blob, bad manifest, and bad header all abort with the staging directory removed and the destination untouched.
- Import preserves `vault_id`, header slot list, MasterKey wrapping, manifest bytes, generation and all media bytes. It does not re-encrypt or merge. The committed vault starts locked; the import credential is used only for verification and is zeroized.
- **Full verify:** performs the same checks as import without writing a vault. **Quick verify:** without a credential, covers all three bundle forms: for a folder bundle it checks clear header/manifest framing, allowed files and exact lowercase blob naming; for a single-file archive it checks archive header/manifest framing, length, blob-table order/lengths/hashes and actual blob hashes; for explicitly selected part files it checks part headers, indices (`part_index < part_count`), count, contiguity, payload lengths and hashes, archive blob-table lengths/hashes against the actual archive blobs, and header/manifest clear framing and folder naming. For folder bundles it cannot check expected blob contents against the encrypted manifest. In every form it cannot decrypt the manifest or check its semantics; it is labelled not tamper-proof and never reports a bundle as authentic or restorable.

## 9. Versioning and migrations

- `FormatVersion` is a `u16` present in header, manifest file, bundle archive and bundle part. Chunks are versioned by the `drgv1/chunk-aead` domain and the header.
- A reader supports exactly the versions it knows. A newer version, a manifest `schema_version` above the supported value, or an unknown algorithm identifier needed for access returns "this vault/bundle was made by a newer version of the app; update the app". It never guesses, never writes and never downgrades a newer object in place.
- Unknown slot types and passphrase/recovery slots with an unsupported KDF/AEAD pair are structurally skipped and disabled for reading (sections 4.2 and 10). They do not make an otherwise parseable header malformed and are never discarded. If an enabled credential unlocks and verifies the header HMAC, content with known manifest/chunk algorithms may be read, exported and fully verified, but the vault is read-only: every mutation (including import, delete, rename, passphrase change/reset, recovery rotation, thumbnail write, GC quarantine/purge, manifest write or header rewrite) is refused with the update message. This policy does not apply when an unknown algorithm is needed for verification or reading; then no access is granted.
- Migrations, when introduced, write a complete new copy (new version fields/domains as specified by that migration), verify the new copy by reading every object back and authenticating it, fsync, and only then switch the directory pointer/name atomically. The old copy is retained until the switch succeeds. In-place rewrites are not migrations.
- CI keeps at least one vault and bundle fixture from every released format version and opens/verifies it with the current code. Released fixtures are append-only.
- `DRGV1` and existing `drgv1/...` domain strings are immutable. A new format version must define new version fields and domain strings; it must never change the meaning of a v1 byte sequence.

## 10. Unlock policy details

| Condition | Result |
|---|---|
| Wrong magic, object type, length, flags, trailing data, malformed slot framing | Reject as malformed; no KDF. |
| Enabled passphrase slot with out-of-range KDF parameters, or an enabled slot with wrong lengths/parameter count | Reject header as malformed before derivation; no write. |
| Requested passphrase or recovery slot is disabled (unsupported KDF/AEAD pair) | That method is unsupported; tell the user to update. It is not passed to any KDF/AEAD. Another enabled slot may still be tried. |
| Valid slot unwrap but header HMAC mismatch | Reject; zeroize candidate MasterKey. |
| Unknown header `header_mac_alg`, `manifest_alg`, `chunk_alg` or `thumbnail_alg` | Refuse vault access with update message. |
| An enabled credential unlocks and verifies the header HMAC, but the header contains any disabled passphrase/recovery slot or unknown slot type | Read, export and full verify are allowed if every algorithm actually needed is known. The vault is **read-only**: import, delete, rename, passphrase change, recovery-key passphrase reset, recovery rotation, thumbnail write, GC quarantine/purge, manifest write and header rewrite are all refused with the update message. |
| No enabled passphrase/recovery credential works | Refuse access before reading the manifest. Use the update message if the requested slot was disabled; otherwise use the same wrong-credential/header-damage message as section 4.4. |
| Header/manifest version newer than supported | Refuse access and writes; update the app. |

A header with only disabled credential slots may be structurally valid but offers no way to unwrap MasterKey in this app; it is unusable until the app is updated. Disabled and unknown slots are never dropped or rewritten by this reader.

All three credential operations below are header rewrites only. Each requires an unlocked, enabled, non-read-only vault, the writer lock, successful MasterKey unwrap and header HMAC verification, fresh random slot ID/salt/nonce and a fresh HeaderMAC. None rewrites the manifest, FileKeys or blobs; `generation` is unchanged.

- **Passphrase change:** with the current passphrase, build a new passphrase slot with the default Argon2id parameters, keep the recovery slot byte-for-byte, remove the old passphrase slot, and commit the header atomically. The UI must warn that copies of the old header, old vault snapshots and older bundles still accept the old passphrase; only a full re-encryption, which is not part of v1, would revoke them for current data.
- **Set/reset passphrase with the recovery key alone:** verify the recovery slot without asking for the old passphrase, unwrap MasterKey and verify the header HMAC. Build a new passphrase slot with a fresh slot ID, salt, nonce and the default Argon2id parameters, remove the existing passphrase slot (whether or not its passphrase is known), keep the recovery slot byte-for-byte, recompute HeaderMAC and commit the header atomically. The new passphrase must satisfy section 2.5. The UI must warn that the old passphrase no longer opens the current header but old header copies/snapshots and old bundles still accept it, and that the existing recovery key continues to open the vault.
- **Recovery key rotation:** either a current passphrase or the current recovery key authorizes rotation. Generate fresh 256-bit recovery entropy and its 24-word BIP39 mnemonic, build a new recovery slot with a fresh slot ID, salt and nonce, keep the passphrase slot byte-for-byte, remove the old recovery slot, recompute HeaderMAC and commit the header atomically. Display the new mnemonic once and require confirmation of several words **before** committing; cancellation or a failed confirmation leaves the old header and old recovery key in place. The mnemonic is never stored. The old recovery key no longer opens the new current header, but copies of the old header/snapshots and old bundles still open with it, and the current passphrase still opens because its slot, MasterKey and FileKeys are unchanged. Rotation is not a full re-encryption and cannot revoke old copies; a new vault/re-encryption is required for that.

## 11. Test vectors and conformance

Standards vectors to consume through the libraries:

- XChaCha20-Poly1305: draft-irtf-cfrg-xchacha / libsodium test vectors (including padding and empty plaintext), plus all-zero, one-byte, chunk-boundary and multi-chunk lengths.
- Argon2id v1.3: RFC 9106 vectors and additional parameter combinations within the section 3 bounds.
- HKDF-SHA256: RFC 5869; HMAC-SHA256: RFC 4231; SHA-256: FIPS 180-4 examples.
- BIP39: official English 256-bit entropy test vectors (24 words), plus invalid checksum and wrong-word-count cases.

Durgo-composed golden vectors (fixed keys, IDs, salts and nonces in test data only) must pin at least:

1. Header bytes, slot AAD and HeaderMAC for a known MasterKey, passphrase slot and recovery slot.
2. Recovery slot unwrap and passphrase slot unwrap independently.
3. Manifest bytes and CBOR for an empty vault and for a small vault with a folder, two items, a thumbnail and a multichunk item with a full final chunk.
4. Chunk blobs and AAD at plaintext lengths 0, 1, `C-1`, `C`, `C+1` and `2C+1`.
5. Bundle folder, single archive and split part bytes with fixed nonces/IDs.
6. Negative fixtures: wrong passphrase, altered/removed key slot, NFC/NFD equivalence, newer format version, out-of-range KDF parameters on an enabled slot, each bit flip, truncated/swapped chunks, missing part, damaged part, reordered parts and traversal names.
7. Recovery operations: header bytes for setting a new passphrase with the recovery key alone (old passphrase then rejected by the new header, old header still accepted), and for recovery-key rotation (new recovery slot accepted, old recovery key rejected by the new header, passphrase slot byte-for-byte unchanged, old header still accepted with the old recovery key). Cancel/failed mnemonic confirmation must leave the old header.
8. Unsupported slots: a header with one passphrase/recovery slot using an unknown or unsupported KDF/AEAD pair still parses, that slot is disabled, another enabled slot unlocks and verifies, and the vault is reported read-only; unknown slot types behave the same; bad values on enabled slots remain malformed.
9. Names, batching and parts: `.` and `..` rejected for both folders and items; deterministic automatic renames for collisions, repeated collisions, caller order, a 255-byte limit and multibyte truncation; selected split parts imported by header after arbitrary renaming, with missing, duplicate, mixed-bundle and invalid headers reported. A small manifest fixture shows one generation increment for a multi-change batch.

Golden files are generated once and reviewed; the production RNG is never seeded. Phase 1 adds vectors 1, 2, 4, 6 (crypto parts) and 7-8; Phase 2 adds manifest, batch, auto-rename, bundle, selected-part and traversal vectors plus 9's naming cases.

**Scale and batching benchmark:** before Phase 2 freeze, run and record a benchmark on a named reference machine for vault manifests with **50,000 items** (the application cap) and **150,000 items** (the format limit; only if records fit under the 64 MiB manifest cap), using one small chunk each, mixed folders/names, plus a thumbnail-bearing subset within limits: full unlock/decode/validate, list, one 1,000-change batch addition, and one single-item commit for each size that fits the hard limits. Record wall time, peak RSS and manifest bytes in an ADR. The test must assert that the bulk run used batched manifest commits (one rename and one generation increment per batch), not one commit per item, and that no operation re-serializes or fsyncs the manifest once per existing item. Numeric performance budgets and the justified application item cap (between 50,000 and 150,000) are set after the first recorded baseline and must be met in CI on the reference class.

## 12. Explicit non-guarantees of the format

- **Rollback/freshness:** no epoch, trusted counter or external witness is authenticated. An older valid header, manifest or bundle is cryptographically valid. The generation counter is diagnostic only. Because rollback can make valid newer blobs look unreferenced, orphan GC quarantines them instead of deleting them; see the threat model.
- **Old credentials and old copies:** passphrase change/reset and recovery rotation are header rewrites that leave MasterKey and FileKeys unchanged. Copies of an old header/snapshot and old bundles still accept the old passphrase, and a recovery key replaced by rotation still opens old header copies and old bundles. Set/reset with the recovery key removes the old passphrase from the current header; rotation removes the old recovery key from the current header, while the current passphrase remains valid. These operations do not revoke old copies; a new vault/full re-encryption is required for that.
- **Quarantine is not backup or erasure:** quarantined orphan blobs are ciphertext retained for later user-confirmed deletion. They are not referenced by the manifest, not included in bundles and not restored automatically. Explicit item deletion and user-confirmed quarantine purge permanently remove their target blobs; `fsync` cannot promise physical media erasure.
- **Metadata in Mode B:** preserved_original deliberately keeps original bytes, including all metadata. The manifest records `scrub=2`.
- **Content-derived metadata:** Mode A removes the metadata fields listed in `docs/MEDIA_SCRUBBING.md`; it cannot remove information burned into pixels, audio or video, nor every ICC descriptive string (the color profile is kept because rendering needs it).
- **Size and access-pattern leakage:** blob count, approximate file sizes, chunk count, vault activity timestamps, bundle/part sizes, part count and archive layout are visible to anyone who can see storage.
- **Plaintext after release:** once decrypted bytes are handed to a UI, media player, callback, exported file or another process, Rust zeroization cannot recall them. OS, language-runtime and media-player copies may persist. Zeroization is best effort in-process.
- **Availability:** corruption, deletion or truncation of header, manifest or blobs can prevent recovery; the format detects it, it does not repair it. Backups are bundles.
- **Secret sharing:** anyone holding a valid credential (passphrase or recovery mnemonic) has full access. There are no separate user identities or per-file permissions inside a vault.

## 13. Change control

While this is a Phase 0 draft, any change to a byte layout, domain string, AAD field list, KDF bound, canonical CBOR rule or import/export rule needs a matching update here and an ADR in `docs/adr/`. After v1 release, only additive, separately versioned semantics are allowed; existing v1 bytes keep their meaning forever, and every released format version keeps a fixture that CI opens.
