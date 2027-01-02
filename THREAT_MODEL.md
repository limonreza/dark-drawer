# Durgo threat model

Status: **Phase 1 implementation** (originally the Phase 0 draft), 2026-12-26. Applies to v1 (local-only vault, CLI, mobile native shells, bundles). Cloud upload is Phase 6 and out of scope here. This is a design document, not a claim that Durgo has been independently audited. It has not.

## 1. What Durgo protects

Durgo is a local-first, client-side encrypted vault for photos, videos and audio. It has no server, account, telemetry, network listener or loopback playback server in any phase. Keys and plaintext stay on the device; exported bundles contain only encrypted bytes.

### Assets

1. Media plaintext: photos, videos, audio, and the pixels/samples derived from them.
2. Sensitive metadata inside media: GPS/exact location, capture time, device make/model/serials, lens and editing history, embedded thumbnails, names, comments, IDs and tags.
3. Vault metadata: original filenames, folder tree, MIME types, durations, file sizes, thumbnail references, scrub mode and generation.
4. Secrets: passphrase, 24-word recovery key, MasterKey, FileKeys, thumbnail keys, derived wrapping/manifest/header-MAC keys, and decrypted manifest/plaintext buffers.
5. Availability and integrity of the vault and of backups (exported bundles).

### Security goals

- A person who obtains the encrypted vault or a bundle, but not a valid credential, learns no plaintext media, no original names and no file keys.
- Any modification, truncation, reordering, substitution, wrong chunk, wrong slot or unknown version is detected before affected plaintext is released, and before import commits.
- Mode A imports do not retain the listed metadata categories in the encrypted payloads. If safe scrubbing is not possible, import fails closed rather than silently storing unscrubbed bytes.
- No **decrypted vault content** (media, thumbnails, manifests or recovered files) is written to disk by Durgo; an explicit user export is the only plaintext vault write. Two narrowly scoped exceptions are documented in section 3.13: an unlinked app-private copy of a picked **original input** when a content-provider descriptor cannot be reopened, and encrypted bundle staging while exchanging backups through the system pickers.
- A crash or lock at any point leaves the previous or new committed vault state, never a partial manifest/header. Interrupted imports leave no destination vault.
- Passphrases, keys, filenames and paths never appear in logs, telemetry, error diagnostics sent elsewhere or progress events.

## 2. Trust boundaries and assumptions

**Trusted for v1:**

- The operating system CSPRNG, file system primitives (`fsync`, atomic rename/no-replace, advisory locks) and the device's process/memory isolation when the OS is uncompromised.
- The RustCrypto and other library crates are correct implementations of their primitives. Only `chacha20poly1305` has a published independent audit in the cryptography set; see `docs/ARCHITECTURE.md`.
- The local device is not compromised while the vault is unlocked.
- The user keeps the passphrase and recovery key separate from the vault and understands Mode B's warning.

**Not trusted:**

- Vault files, headers, manifests, chunks, bundles, split parts and bundle folder listings. They may be malformed, truncated, replayed or adversarial.
- Media files. Container structures, metadata blocks and tags are hostile input; parsers run in the same process as the keys.
- Bundles received from another person, cloud sync folders or file-sharing apps.
- Native shells and media players to the extent that they receive already-decrypted bytes by design. They are part of the trusted computing base when unlocked and are covered by platform hardening in Phase 5.

### Cryptographic profile in one paragraph

Per-vault random 256-bit MasterKey. Passphrase slots use Argon2id (64 MiB, 3 iterations, 1 lane by default; bounded 19 MiB-1 GiB, 2-10 iterations, 1-4 lanes) after NFC normalization; recovery slots use a random 256-bit BIP39 24-word key and HKDF-SHA256. XChaCha20-Poly1305 wraps MasterKey with slot-bound AAD. HKDF-SHA256 derives separate header-MAC and manifest keys from MasterKey. Each file gets a random 256-bit FileKey; each thumbnail gets its own random 256-bit key. Chunks are default 4 MiB and sealed with XChaCha20-Poly1305 and random 24-byte nonces; AAD binds vault ID, file ID, chunk index, final flag and plaintext length. The manifest is AEAD-encrypted deterministic CBOR with a fresh nonce per write. The header carries an HMAC-SHA256 keyed from MasterKey, covering the whole header including slots, rewritten on every header change. Exact bytes are in `FORMAT.md`.

## 3. Threat analysis

### 3.1 Stolen or lost device, vault locked

**Attacker capability:** Has the device or a copy of the vault/bundle files; can run offline guessing and inspect headers, file sizes, counts and timestamps. Cannot read process memory because the vault is locked (or the device is off).

**Mitigations:** All content and manifest data are AEAD-encrypted; header only exposes format/algorithm IDs, vault ID, KDF parameters, slot types/IDs and wrapped keys. Passphrase costs Argon2id memory/time. Recovery key has 256 bits of entropy. Keys are zeroized on lock. OS file-based encryption/full-disk encryption is an additional layer when the device is off.

**Residual risk:** Offline guessing of a weak passphrase remains possible; cost is set by Argon2id and the passphrase. File count, approximate sizes (chunk count times chunk size), activity times and bundle/part sizes leak. An attacker with a pre-unlock memory capture or a device seized while unlocked is covered under compromised device below. Renaming blobs does not hide sizes. Deleting a vault is a denial of service that encryption cannot prevent.

### 3.2 Tampered vault, bundle or part

**Attacker capability:** Can modify, truncate, replace, reorder or inject any clear file before import, export verification or unlock. Cannot break AEAD/HMAC. May also recompute unkeyed SHA-256 values and part hashes.

**Mitigations:** Header slot AAD binds version, vault ID, slot type/ID, algorithms, KDF parameters, salt and nonce. After unwrap, HMAC-SHA256 over the entire header detects slot addition/removal/reordering and any other header edit. Manifest AAD binds domain, format version and vault ID; AEAD detects edits. Each chunk/thumbnail is checked by length, whole-blob SHA-256 and AEAD with its own key and AAD. Manifest binds order, count and per-chunk hashes. Bundle archive length and blob set must match the manifest exactly; part payload hashes catch accidental corruption. All parsing is bounded, checked arithmetic and fail-closed.

**Residual risk:** Any modification can still cause denial of service (vault cannot open, item cannot be read, import aborts). A recomputed unkeyed hash does not fool full verification, but it can fool a quick check; quick mode is labelled non-tamper-proof. Attacker-chosen Argon2 parameters can cause memory/CPU pressure within the format bounds (section 3.8). Part filenames reveal part index/count and a random bundle ID, not media names or types.

### 3.3 Rolled-back vault or bundle

**Attacker capability:** Can replace the vault, manifest, header or bundle with an older *valid* copy (for example from a backup, sync version history or an old cloud upload), without knowing any key.

**What is and is not detected:** AEAD and HMAC prove authenticity, not freshness. An old header/manifest/chunk set is authentic and opens. The manifest `generation` and bundle `bundle_id` help diagnostics and conflict messages, but an attacker can choose the old generation and bundle ID too. Durgo does not keep a trusted external counter, transparency log or hardware monotonic counter in v1.

**Consequences:** Deleted or edited items can reappear. An old vault snapshot may be missing newer items. A bundle restored from an older backup is accepted. After a passphrase change or reset, old bundles and copies of the old header still open with the old passphrase; after recovery-key rotation, old copies still open with the old recovery key (section 3.6). A replayed old manifest can make valid newer blobs look unreferenced; orphan GC therefore quarantines them rather than deleting them (section 3.10). An attacker who can remove or replace the whole vault can also cause a fresh-looking empty vault or denial of service.

**Mitigation in v1:** Show vault ID, generation and, for bundles, bundle ID in verify/import output. Documentation and UI state that these are diagnostic, not proof against rollback. Orphan GC moves unreferenced blobs into `quarantine/` and never unlinks them; permanent quarantine deletion requires explicit user confirmation. Users who need freshness must compare IDs/generations with a record kept somewhere the attacker cannot rewrite (for example a written note) or use storage versioning that they control. Cryptographic rollback protection is a future design item, not a v1 property.

### 3.4 Malicious app on the same device

**Attacker capability:** A different app running as the same user on desktop, or a different sandboxed app on Android/iOS. It can read/write files it is permitted to reach, open malicious bundles/media, send intents/URLs, observe screen contents where the OS allows, and try to interact with Durgo's UI.

**Mitigations:** On mobile, rely on the OS app sandbox and app-private storage; lock on background/inactivity; block screenshots and app-switcher previews where the platform permits (Android `FLAG_SECURE`, iOS equivalents); no network listener or port on any platform; no loopback playback server exists in any phase; no exported Android components or URL schemes unless required; no filenames in notifications; vault excluded from automatic OS backup unless opted in. On all platforms, no telemetry, no logs of names/paths/secrets, random blob names, bundles contain ciphertext only, all bundle/media inputs are treated as hostile and fuzzed, imported vaults require a credential. Mode A prevents metadata in newly stored media from reaching other apps through Durgo.

**Residual risk:** Once the vault is unlocked in Durgo's process, a same-user desktop app with debug privileges, process-memory access, accessibility/input capture or screen recording can observe passphrases, keys, plaintext or decrypted output. No user-space application can defend its own process against a same-user attacker with those powers. Durgo can reduce the window with lock-on-background/inactivity, prompt surfaces for secrets and zeroization, but cannot close it. A malicious app can also delete/corrupt vault files (availability), or trick the user into importing a hostile bundle/media (handled as untrusted input). On mobile, root/jailbreak or a compromised OS moves the attacker to section 3.7. Native-shell players receive decrypted bytes by design and are part of the trusted computing base while unlocked.

### 3.5 Weak passphrase

**Attacker capability:** Obtains the vault/bundle and runs an offline dictionary or brute-force attack against the passphrase slot. Argon2 parameters and salt are public.

**Mitigations:** Minimum 12 Unicode scalar values after NFC; no silent truncation; max 1024 UTF-8 bytes; Argon2id defaults 64 MiB / 3 iterations / 1 lane; secure random salt; recovery key is independent and 256-bit. The UI should give strength feedback and recommend a long unique passphrase or a random multi-word phrase; it must not impose composition rules that encourage predictable patterns. NFC ensures NFD/NFC spellings unlock the same slot on every platform.

**Residual risk:** The length floor alone allows weak passphrases such as repeated characters. 64 MiB Argon2id is a moderate v1 default, not an impenetrable one; well-funded attackers can try many candidates. A weak passphrase is the most likely way an attacker with a stolen vault reads data. There is no server-side rate limit, online account lockout or password escrow. A forgotten passphrase can be replaced using the recovery key alone (section 3.6); if both passphrase and recovery key are lost, the vault cannot be recovered.

### 3.6 Changed or reset passphrase, rotated recovery key, old credentials and old copies

**Attacker capability:** Previously had the passphrase or recovery key, or stole an old header/bundle, and later gets current vault files or an old copy.

**Property:** All three v1 credential changes are header rewrites using the same `MasterKey`. Normal passphrase change replaces the passphrase slot and keeps recovery; setting a new passphrase with the recovery key alone replaces the passphrase slot and keeps recovery; recovery-key rotation replaces the recovery slot and keeps the passphrase slot. FileKeys, the manifest key and the header-MAC key are unchanged. Therefore old header copies/snapshots and old bundles still open with the old passphrase, and a recovery key replaced by rotation still opens old copies and old bundles. After a reset the old passphrase no longer opens the current header; after rotation the old recovery key no longer opens the current header. An attacker with an old header copy can combine it with current manifest/blobs because the content keys did not change. Only a full re-encryption with a new `MasterKey` and new FileKeys revokes old credentials for current data; old bundles remain readable by whoever has their credential.

**Mitigation in v1:** Explicit warnings before passphrase change/reset and recovery rotation, plus documentation. Rotation replaces the current recovery slot only after several words of the new mnemonic are confirmed; cancellation leaves the old header in place. If a passphrase or recovery key is known to be compromised, a header rewrite is not sufficient: the user must create a new vault/export or wait for a future full re-key feature (not v1). Resetting with recovery deliberately removes the old passphrase slot from the current header; rotating recovery deliberately removes the old recovery slot. Neither action revokes old copies.

### 3.7 Compromised device (out of scope)

Malware with kernel/root/jailbreak privileges, a compromised OS or firmware, hardware implants, cold-boot/RAM extraction, keyloggers, screen capture at OS level, malicious keyboard/IME, or an attacker who can observe the unlocked process is **out of scope**. Such an attacker can read keys and plaintext directly, alter the app or its outputs, and defeat lock/screenshot controls. No cryptography in this specification prevents that. Durgo limits damage with least privilege, mobile sandboxing and zeroization, but does not claim to defend against a compromised endpoint.

### 3.8 Hostile headers, KDF exhaustion and parser attacks

**Attacker capability:** Supplies a crafted header with huge declared counts or KDF costs, or a crafted manifest/bundle/media file. Memory-safety bugs in parsers run in the same process as keys.

**Mitigations:** Bounds are checked before allocation or Argon2. At most 16 slots, one known slot per type in v1, one Argon2 derivation per unlock attempt, header <=64 KiB, manifest <=64 MiB, chunk <=64 MiB, CBOR depth 8, checked arithmetic and no trailing bytes. Media parsers are pure Rust and memory safe as far as the language permits; C libraries are not used. Fuzz targets cover header, manifest, bundle archive, bundle part, bundle folder, JPEG, PNG, WebP, media-type detection, ISO-BMFF boxes and MP3 tags/trailers and MPEG frames. `#![forbid(unsafe_code)]` is set in `vault-core` and `vault-media`. Fail-closed behavior is tested with malformed inputs; no `unwrap`/`expect` on hostile data.

**Residual risk:** 1 GiB Argon2 memory is a format-legal demand. Desktop/CLI may attempt it and fail with an out-of-memory error; phone runtime refuses above a 256 MiB budget unless the user explicitly confirms, to avoid silent app kills. A 256 MiB allowed attempt or a 64 MiB manifest can still pressure low-memory devices. Logical parser bugs (wrong field stripped, metadata missed) are possible; this is why Phase 3 has fixture tests with ffmpeg/exiftool as external test oracles and post-strip checks. `exifkit` 0.3.0 is pre-1.0 and young and is only provisionally approved for JPEG/PNG/WebP; the custom ISO-BMFF and MP3 filters are project code; none has an independent security audit. A memory-safety bug in a parser is not contained by the crate boundary; the crate split is organization, not a sandbox.

### 3.9 Metadata leakage through Mode A, Mode B and unsupported formats

**Mode A:** Removes EXIF/GPS/XMP/IPTC, device serials, ID3/Vorbis tags and container timestamps as listed per format in `docs/MEDIA_SCRUBBING.md`; keeps only what is needed to render, including minimal orientation and color profile. In v1 it covers JPEG, PNG and WebP images; non-fragmented MP4/MOV/M4V/M4A video/audio containers; and MP3 audio. HEIC/HEIF/AVIF and FLAC are Mode B only in v1. Unsupported formats or unclassifiable structures fail closed with a prompt; never silently store unscrubbed bytes. No plaintext temp files; scrubbers stream into the encryptor. Thumbnails, when present, are generated by native shells in memory from scrubbed plaintext and encrypted by the core; `thumbnail: null` is valid.

**Residual risk:** Mode A cannot remove information that is part of the content (a face, a street sign, reflections, burned-in text, audio speech, a document in a photo, etc.). It does not re-encode pixels. Containers may keep rendering-required fields that hint at software/device family: `ftyp`/codec brands and configuration in MP4, codec/container structure in images, ICC color profiles (which can contain descriptive device strings), and the in-stream Xing/Info/VBRI/LAME encoder header in MP3. Those are listed in `docs/MEDIA_SCRUBBING.md`. Unreferenced bytes inside MP4 `mdat`/image sample data are not analysed. File names themselves remain in the encrypted manifest and are shown in the UI; they are not scrubbed from the original name. Mode B (`preserved_original`) intentionally keeps all bytes including metadata and is always marked in the manifest and UI. The warning must be explicit, and Mode B should not be the default. HEIC/HEIF/AVIF can contain GPS location, embedded thumbnails and auxiliary images; storing them requires the dedicated location-data warning and explicit user consent in section 5, and the original bytes remain inside the encrypted vault. Users sharing exported plaintext files outside Durgo leave this threat model.

### 3.10 Data loss, deletion and backup failure

**Attacker/cause:** User error, lost recovery words, disk failure, filesystem lying about durability, bug in commit order, power loss, cancellation at a bad time.

**Mitigations:** Recovery key confirmation at creation and before commit on rotation; plain warning that losing both passphrase and recovery key loses the data; create/import use staged directories and no-replace rename; chunk-first, verify, manifest-temp, fsync, rename, dir-fsync ordering; bulk changes use batched manifest commits with per-batch progress; delete updates manifest before removing blobs; orphan GC quarantines unreferenced blobs instead of unlinking and permanent purge requires explicit user confirmation; explicit export, split parts, full verify and quick verify; import never overwrites; tests inject failures at every commit step and after full wipe/restore.

**Residual risk:** Durgo v1 provides explicit user-initiated encrypted bundle export/verify/restore (folder, single archive and split parts, including an Android system-picker UI), but no automatic, cloud or scheduled backup. Losing a device or deleting the only vault loses data if the user did not keep a separate backup. The UI reminds the user to keep an exported backup outside the phone. `fsync`/rename can only be as honest as the OS and hardware. A bug in this new code can still lose or corrupt data; staged failure tests and external review are required before claiming production readiness. Old bundles may be opened with an old passphrase or old recovery key after a credential rewrite (section 3.6). A multi-batch bulk operation is not all-or-nothing: after failure or cancel, earlier committed batches remain and must be reported; only the uncommitted batch is discarded. Quarantine protects against some GC mistakes but consumes storage, is not a backup and is never exported in a bundle.

### 3.11 Transport, cloud and network (v1 scope)

There is no server or cloud upload in v1. Users move bundles with the system file picker/share sheet. A network attacker or storage provider sees ciphertext, part count/sizes, bundle ID and timing; all are accepted leakage except that bundle/part names contain no media names. Tampering in transit is detected on full verify/import. Phase 6 cloud targets are opt-in and out of scope for this document.

### 3.12 Supply chain and release

**Mitigations:** MPL-2.0 license; `Cargo.lock` committed; pinned direct dependency versions; `cargo deny` license/advisory/source checks in CI; dependency review for new crates; signed releases; work toward reproducible builds; no telemetry; private vulnerability reporting in `SECURITY.md` (to be added with the repository). Among the selected cryptography crates, only `chacha20poly1305` has a published independent audit found (NCC Group, 2020); it covered an earlier release, not necessarily `0.11.0`. No published independent audit was found for Argon2id, HKDF, HMAC, SHA-2, zeroize, BIP39, getrandom, CBOR, `exifkit` (provisionally approved) or the other dependencies; check `docs/ARCHITECTURE.md` for the current list.

**Residual risk:** A compromised or buggy dependency, build machine or signing key can break every guarantee. Durgo must never describe itself as audited, secure-certified or "military grade" unless an independent audit has actually happened. If an audit occurs, publish its scope and findings.

### 3.13 Android local staging, recency index and backup exchange

The Android shell never writes decrypted vault media or thumbnails to disk. It does use three local, app-private conveniences; all are inside the Android app sandbox (`/data/data/<id>/…`), excluded from OS backup (`allowBackup="false"` plus the backup/device-transfer rules), and never leave the device except the user's explicit backup export.

1. **Import source staging (plaintext original input only).** `Vault.import_file` takes a filesystem path, while system photo/file pickers return content URIs. When the picked descriptor is seekable and `/proc/self/fd/<fd>` can be reopened, that descriptor path is passed directly and no copy is made. When the provider refuses reopening (observed with scoped-storage DocumentsUI) or the descriptor is a non-seekable pipe, the **user-selected original bytes** are copied once to `cacheDir/durgo-import-*.tmp`, opened, and immediately unlinked; the unlinked `/proc/self/fd/<fd>` path is handed to the FFI. This is a copy of the original picked file, not decrypted vault content. The copy stops at the next 64 KiB boundary on cancel; the descriptor is closed on completion, error and cancel; and `cleanStaleImportFiles` deletes any remaining `durgo-import-*` at ViewModel start, so a crash/power loss leaves at most an orphaned app-private cache file until the next launch. The API 37 emulator's SELinux policy denies the alternative `memfd_create`+`/proc/self/fd` reopen for `untrusted_app`, which is why a cache file is used.

2. **Backup staging (encrypted bytes only).** Bundle export/verify/restore in `vault-ffi` is path-based and writes/reads the bundle layout atomically. SAF folder/document pickers return URIs without a usable filesystem path, so the Android shell stages bundles under `filesDir/backup-staging/<operation>-<timestamp>/`. Export stages the **encrypted** bundle produced by Rust and then copies it to the user-chosen SAF document/tree; verify/restore copies the picked archive/folder into staging (split parts are read through the FFI's explicit selected-parts input). This staging contains only ciphertext bundles — never decrypted media. On replace-restore the old vault is swapped out only after the staged new vault has been completely imported and authenticated; invalid or incomplete selections leave the old vault untouched. Staging is deleted in `finally` on success, error and cancel, and `BackupStorage.cleanStaleStaging` removes leftover operation directories at startup after a crash.

3. **Gallery recency index (random IDs + order only).** The vault manifest stores items sorted by random file ID and has no per-item added timestamp (adding one would be a wire-format change). To show newest imports first without changing the format, `GalleryRecencyStore` keeps, in app-private SharedPreferences (`durgo-gallery-ui`), only each item's random 16-byte file ID as hex plus a monotonic order number — never the item name, path, media bytes, passphrase or recovery words. It is not included in bundles/backups and is cleared on in-app wipe-and-replace. After a full device wipe or `pm clear`, the index is gone, so a restored gallery uses stable manifest order until new items are added on that device.

Residual risk: while the app is unlocked, a same-user process with debugging/root access (section 3.4/3.7) can read app-private files and the unlinked staging inode through `/proc`; the staging mitigations target accidental persistence and other apps, not a compromised endpoint. Provider/OS decoder caches remain outside Durgo's zeroization guarantee as noted in section 3.9.

## 4. Out of scope for v1

- Compromised device, OS, firmware, hardware, root/jailbreak, kernel malware, keyloggers, memory scraping, cold boot, hardware side channels and coercion of the user.
- Rollback/freshness against an attacker who can replace valid old vaults/bundles, and cryptographic protection of external freshness records.
- Plausible deniability, hidden volumes, duress credentials or multiple independent identities per vault.
- Multi-user access control, sharing, per-item permissions, server-side collaboration or account recovery.
- Merging two vaults; import always creates a new vault. Concurrent writers are refused by a lock.
- Passkeys, biometrics and hardware-token unlock (future key slot types; no v1 format).
- Antivirus-like detection of malicious media; decoding safety beyond memory-safe parsing and fail-closed behavior.
- Protecting plaintext after the user explicitly exports it or after decrypted bytes are handed to an OS media player. Exported files and UI/player copies are outside Durgo's control.
- Network servers and listeners. Durgo includes no loopback HTTP playback server, HTTP listener or network service in any phase. Mobile players receive decrypted bytes in-process through the FFI.
- Cloud upload, provider tokens and cloud-side sharing (Phase 6, opt-in). No cloud code is present in v1.

## 5. Required user-facing warnings

These are product requirements, not optional copy:

1. **At vault creation:** "If you lose both your passphrase and your recovery key, your vault cannot be recovered. Nobody can reset it for you." Confirm several recovery words before finishing.
2. **Mode B choice (all formats):** "This keeps the original file, including its metadata (for example GPS location, capture time and device details). That metadata will be inside your encrypted vault and will be restored on export. Continue only if you need the original bytes." Mode B items are marked `preserved_original`.
3. **HEIC/HEIF/AVIF Mode B consent:** "HEIC, HEIF and AVIF files are not scrubbed in this version. The original file will be stored unchanged, with all metadata including possible GPS location, embedded thumbnails, depth or gain maps and other auxiliary images. This metadata stays inside the encrypted vault and is restored on export. Store this file only if you accept that. Do you give explicit consent?" The app must record that the choice was an explicit user confirmation (not a default); declining stores nothing. This is in addition to the general Mode B warning.
4. **Unsupported Mode A format/structure:** "This file could not be scrubbed safely, so it was not stored. You can convert it outside Durgo, or choose Mode B after reading the metadata warning." HEIC/HEIF/AVIF and FLAC are Mode B only in v1; HEIC/HEIF/AVIF require warning 3 and explicit consent. No silent fallback.
5. **Passphrase change/reset:** "Changing or resetting your passphrase removes the old passphrase from the current vault header. Copies of old headers, backups or bundles still open with the old passphrase. To revoke old copies, a new vault is required in this version." A reset with the recovery key does not need or reveal the old passphrase and keeps the same recovery key.
6. **Rollback limit:** verification and generation/bundle IDs are diagnostics, not proof that a backup is the newest one.
7. **Quick verify:** "Quick check confirmed file structure and checksums, but did not unlock the vault. It cannot prove the backup was not altered or replaced." Full verify requires a credential.
8. **Metadata residual:** Mode A removes the listed metadata fields, not information visible in the photos/videos/audio themselves. HEIC/HEIF/AVIF and FLAC are stored unscrubbed via Mode B only.
9. **Thumbnail source:** "Thumbnails, when available, are generated by the native app in memory. For scrubbed items they come from the scrubbed version, never the unscrubbed original. `thumbnail: null` means no thumbnail exists."
10. **Lock/screenshot limits:** platform screenshot blocking is best-effort; rooted/jailbroken devices and compromised OSes are out of scope.
11. **Recovery-key rotation:** "Your new recovery words replace the old recovery key for this vault from now on. Copies of old headers, backups and older bundles still open with the old recovery key. Write down the new words and store them separately; if you lose them and your passphrase, this vault cannot be recovered." Confirmation of several new words is required before the header is replaced.

## 6. Decisions recorded and residual risks carried into later phases

- **No loopback playback server:** it is removed from all phases. No HTTP server dependency or listener is added; mobile and desktop playback use in-process decrypted byte ranges only.
- **HEIC/HEIF/AVIF are Mode B only in v1:** Mode A is disabled and `exifkit`'s HEIF feature is not enabled. Storing one requires the dedicated location-data warning and explicit user consent in section 5. All original metadata, embedded thumbnails, depth/gain maps and auxiliary images remain in the encrypted original.
- **FLAC is Mode B only in v1:** Mode A is disabled, `flac-codec` is not adopted and no FLAC frame parser is shipped. The original FLAC bytes are stored only through Mode B with the general warning.
- **`exifkit 0.3.0` is provisionally approved** for JPEG, PNG and WebP Mode A only. Before Phase 3 begins, compare alternatives and test it against a corpus of real phone camera files (with permission, no personal media committed). Final Phase 3 approval depends on those results.
- **BIP39 zeroization limitation is accepted:** `bip39 3.0.0` with its `zeroize` feature zeroizes its `Mnemonic` value, but the crate's parser uses stack temporaries it does not zeroize. Durgo zeroizes its own passphrase/entropy buffers and keeps the mnemonic lifetime minimal, but cannot guarantee those dependency-stack temporaries are wiped. This limitation is accepted and documented here and in `docs/ARCHITECTURE.md`.
- **MP4/MOV/M4V/M4A and MP3 Mode A are project-written filters.** MP4 mode replaces metadata boxes with same-size zeroed `free` boxes and zeroes timestamp/handler/visual sample-entry name fields in place; unknown boxes, fragmented/encrypted files, subtitle/chapter/timed-metadata tracks and unparseable sample entries fail closed. MP3 validates tag boundaries and the MPEG frame chain. Both need fixtures, playback tests, post-checks and fuzzing in Phase 3.
- **Thumbnails come from native shells.** Shells generate encoded JPEG/PNG/WebP thumbnails in memory from scrubbed plaintext (Mode A) or original plaintext (Mode B) and hand the bytes to the vault core for encryption; the core never decodes thumbnails. `thumbnail: null` is valid. Platform decoder caches and player copies are outside Durgo's zeroization guarantee.
- **Workspace MSRV is Rust 1.95.**
- **Recovery key is a full credential.** It can unlock, set a new passphrase alone (header-only rewrite) and authorize recovery-key rotation. Reset removes the old passphrase slot from the current header; rotation replaces only the recovery slot after the new words are confirmed. Neither revokes old header copies or old bundles.
- **Unsupported slot algorithms make the vault read-only, not the header malformed.** A slot with an unsupported KDF/AEAD pair is skipped, preserved and never passed to crypto; another enabled credential may read/export/verify, but every mutation is refused.
- **Orphan GC quarantines.** It never unlinks unreferenced blobs; permanent purge requires explicit user confirmation. Explicit item deletion unlinks that item's own blobs after the manifest commit; crash leftovers are later quarantined. Quarantine is ciphertext-only, local, not a bundle member and not a backup.
- **Bulk operations commit in batches and have realistic limits.** `MAX_ITEMS` is 150,000 as the format limit; the application enforces 50,000 until benchmarks justify raising its cap within that limit. Generation increments once per committed batch, and a multi-batch operation can partially complete (earlier batches remain and are reported). Both the 50,000-item and 150,000-item benchmarks are required before Phase 2 freeze.
- **Split-part import uses user-selected files identified by their headers, not filenames, and never scans siblings.** Export still uses the conventional names.
- **`.` and `..` are rejected names; duplicate names are auto-renamed deterministically** with `" (n)"` from n=2 on a scalar-boundary-safe, 255-byte-bounded base: folders append, and items insert before the last extension (a leading or trailing dot is not an extension); existing entries are never renamed, and exporters resolve the shared item/folder namespace.
- Passphrase change, recovery reset and recovery rotation do not revoke old header copies or old bundles. If this is unacceptable for v1, a full re-key feature is required before release.
- Format v1 should be frozen only after Phase 2 negative tests and fuzzing; any byte-layout change after release needs a new version and fixtures.
