# Vision gap analysis

Status: repository review against [`VISION.md`](VISION.md), 2027-01-02.

`VISION.md` is long-term product direction, not an implementation order. `FORMAT.md`, accepted ADRs and the current phase task take priority. Nothing below changes the v1 wire format, accepted decisions or current code.

## 1. Conflicts with what is already built

### Governance and precedence

- `VISION.md` calls itself the long-term source of truth and asks for a full audit before major work. The repository's binding rules are narrower: `FORMAT.md` is normative for bytes, accepted ADRs are settled, and the current Phase 5 task governs immediate work. This document is a gap review, not a new approval or a roadmap reset.
- `VISION.md` proposes a new phase sequence (0–8). The repository already uses Phase 1–5 for a different decomposition. Do not renumber or reinterpret existing phase records or ADRs.

### License

- The repository is licensed as a whole under **MPL-2.0** (`LICENSE`, workspace `license = "MPL-2.0"`, `deny.toml`, every crate manifest). `VISION.md` suggests Apache-2.0 for Rust libraries/CLI, CC BY 4.0 for documentation and proprietary commercial licensing for selected application modules ("open core").
- MPL-2.0 is file-level copyleft: modifications to MPL-covered files must remain MPL-2.0 and be source-available. Combining MPL files into a larger proprietary work is permitted, but the existing `crates/*` and current `android/` files cannot simply be relicensed without the copyright holders' consent. There is no per-directory split license or proprietary module in the repository today.
- Accepted ADR 0027 also approved `uniffi 0.33.0` (MPL-2.0), and `cargo deny` checks the current license policy. Any license change, split licensing, closed premium modules, billing or hosted-service terms is a separate owner/legal decision and ADR; do not infer it from `VISION.md`.

### Phases and current state

- The repository's phases are: Phase 1 security/format primitives, Phase 2 manifest/storage/bundles/scale, Phase 3 media scrubbing, Phase 4 FFI/CLI, Phase 5 Android shell and screens. Phase 5 already includes gallery/import, playback, encrypted backup export/verify/restore, and password/recovery screens (ADR 0028, 0030 and commits on the current branch).
- `VISION.md` puts playback/viewing in Phase 2, backup/recovery improvements in Phase 6, and secure transfer in Phase 5. Following its phase numbers literally would say backup and playback are "future" and would place "Phase 5" at device transfer. That contradicts the repository history. Treat the vision phases as a themed backlog after the current Phase 5, not as a replacement plan.
- `VISION.md` Phase 3 includes biometric unlock as an implementation item. ADR 0029 is still **Proposed** (optional Android strong-biometry wrapping only, no code). It must not be implemented from the vision text alone.
- `VISION.md` Phase 2 lists search/favorites/timeline/storage information that do not exist in the shell. The current gallery has Photos, Albums (existing vault folders), Files, thumbnails, viewer, playback and delete-vault-copy only.

### Serverless/no-network stance versus future online features

- Current project documents state there is no server, account, telemetry, network listener or HTTP stack "in any phase" (`README.md`, `docs/ARCHITECTURE.md`, `THREAT_MODEL.md`), and ADR D11 permanently forbids a loopback/HTTP playback server and requires in-process playback bytes.
- `VISION.md` adds optional local pairing/transfer (LAN discovery, invitations, streams), and later accounts, cloud adapters, sync, relay, hosted storage, sharing and billing. Those require network listeners or network permissions and a new threat model/ADR; they conflict with the current "in any phase" wording. The no-listener rule for **playback** is compatible and should remain. Do not add network permissions or listeners to the current offline shell.
- The current Android shell deliberately has no `INTERNET` permission and no Play Services. Optional future network features must remain opt-in and must not become a dependency for local vault functionality.

### Rollback protection and credential revocation

- `VISION.md` asks for rollback protection using a trusted state anchor/monotonic state/signed checkpoints, and describes key epochs/key renewal/revocation. `FORMAT.md` §6.3, §12 and D7 explicitly say the v1 `generation` is diagnostic only and there is **no rollback protection** beyond detection; passphrase change and recovery rotation are header-only, so old headers and old bundles still accept the old credentials. That limitation is already documented in the UI and ADR 0016/0017.
- Adding a trusted anchor or true re-keying/revocation would change the security model and format/protocol; it is not a bug fix for v1.

### Platform coverage and format assumptions

- `VISION.md` lists Android, iOS, macOS, Windows and Linux as target platforms. Current `docs/ARCHITECTURE.md` says Windows is not a v1 target (atomic no-replace needs a reviewed wrapper), and only the Android shell exists. `ios/`, `macos/` and desktop shells are placeholders/unstarted.
- Core cryptography and media handling already align with the vision's suggested direction: v1 uses `DRGV1`/`drgv1` identifiers, Argon2id defaults 64 MiB / 3 iterations / 1 lane, 24-word BIP39 recovery, XChaCha20-Poly1305, 4 MiB chunks, per-item FileKeys, AEAD-authenticated manifest, Mode A default with explicit Mode B consent, and original files are never modified or deleted. The vision's "suggested" algorithms are therefore not gaps for v1; changing any of them needs a new format version and ADR.
- `VISION.md`'s suggested Rust module list and crate names are aspirational. The actual workspace has fewer, dependency-directed crates (`vault-core`, `vault-media`, `vault-cli`, `vault-ffi`, `vault-branding`, `uniffi-bindgen`). Creating dozens of empty crates is unnecessary and conflicts with the existing modularity rule.

### Product/business expectations

- The "free core" list in `VISION.md` mostly matches what is being finished in Phase 5 (create/recover/unlock, import/export, view/manage, basic organization, basic recovery, portable encrypted bundles). Those must stay free and offline.
- Advanced paid/local Pro features, subscriptions, accounts, hosted infrastructure and proprietary UI modules do not exist and are not part of the current task. Any paywall or gating must not restrict access to existing local vault data or security-critical mechanisms, per the vision's own rule.

## 2. Features that need a format version 2 (or a new versioned format)

V1 manifests are a **closed schema**: unknown keys are rejected, `schema_version` must be 1, and `FORMAT.md` §9 says `DRGV1` and existing `drgv1/...` domain strings are immutable. After release, additive semantics need a new format version defining new version fields/domain strings plus a copy-and-verify migration. A separate new object/protocol may be versioned independently of the vault directory, but it still needs an ADR and fixtures. The following cannot be added silently to v1:

### Vault format v2 candidates

- **Persistent organization metadata:** favorites, added/imported timestamps, year/month/day timeline, user-created albums distinct from folders, tags, playlists, playback resume position, ratings, last-opened, custom sort order, hidden flags. V1 has only folder tree, name, MIME/kind, size, chunks, FileKey, `scrub`, `duration_ms` and thumbnail. Today's "Albums" are vault folders; "recently added" ordering is a device-local SharedPreferences index of random IDs (lost on wipe/restore/transfer, not in backups).
- **Hidden Folder inside the Main Vault:** hiding from search/recent/favorites/caches and optional additional authentication needs manifest-level support and possibly per-folder/per-item key protection. A separate hidden vault directory or decoy vault does **not** need a v2 vault format, but an in-vault hidden namespace does.
- **New credential/key-slot semantics:** device-specific key slots, PIN/pattern slots, hardware-backed or cross-platform biometric slots, per-item/per-folder keys, multi-recipient key wrapping, sharing/Shared Space key epochs, Ed25519 signed access policies and true re-keying/revocation. V1 knows only the passphrase and recovery slot types; an unknown slot type in a v1 header makes the vault read-only (D18). (ADR 0029's Android-only wrapping avoids a wire change, so biometrics do not inherently require v2 if implemented exactly as proposed.)
- **Rollback/freshness protection:** trusted monotonic anchors, authenticated checkpoints, signed backup checkpoints or epoch state. V1 explicitly has none and its generation counter is diagnostic only.
- **Per-item version history or persistent import/cleanup state:** v1 stores only the finished item and encryption status. Full import-state history or multiple versions of an item are new manifest/format semantics. (An operation's transient progress in the app UI is not format data.)
- **Cryptographic profile changes:** new algorithms, slot KDF/AEAD pairs, chunk AAD/domain changes, altered manifest schema fields or bundle/part framing. V1 bytes must keep their meaning forever; any new profile requires new version fields/domains and regenerated fixtures.
- **Signed or shared vault data:** versioned access policies, member roles/permissions and shared-space key rotation need new signed objects and likely a new vault/container format generation, not just a v1 manifest field.

### Separate new versioned formats (not necessarily vault v2)

- **Incremental backup, backup journal/history, per-file restore metadata, sync/version vectors and conflict state.** V1 bundles are complete encrypted vault exports (folder, single archive, split parts). Scheduling a full export can stay app-side; incremental backup/sync requires a new backup/journal format and is not expressible in v1 bundles. Restoring selected files from a v1 bundle can stay a UI feature over the existing bundle reader.
- **Secure transfer/pairing records:** device identities, invitation/session transcripts, transfer manifests, resume state and revocation lists need a new versioned protocol/format (and reviewed HPKE/Noise/Ed25519 libraries and a new threat model). They are separate from the vault format unless items are imported into a vault.
- **Persistent encrypted search or media index:** a rebuildable local index can stay outside the vault format (in memory or app-private encrypted cache). Only if the index must travel inside vaults/backups does it need a new format object.

## 3. What belongs in version 1 and what should wait

"Version 1" here means the current v1 format plus the current Phase 5 local Android scope, not the vision's Phase 1.

### Belongs in version 1 (finish current Phase 5, no new format)

- Complete the existing Phase 5 test matrix and verification: playback, backup/verify/restore, password/recovery screens, staging cleanup/documentation, rotation, small screens, large text, release build, screenshot blocking.
- Free local core already implemented or being finished: create/recover/unlock; password/recovery wording and flows; import via system pickers with Mode A default and explicit Mode B/HEIC/FLAC consent; byte progress/cancel; thumbnails/viewer; delete vault copy only; Photos/Albums/Files gallery with a single import action and always-visible lock; Media3 in-memory range playback; manual encrypted backup export (archive/folder/parts), quick/full verify and restore (fresh or wipe-and-replace); password change and recovery-word replacement with warnings that old copies still work.
- Security/platform baseline already chosen: app-private storage, no `INTERNET` permission, no Play Services, no automatic OS backup, lock on background/lock action, no playback server, no decrypted vault media or thumbnails on disk, release `FLAG_SECURE` (debug screenshots allowed for testing), original media never modified/deleted, no test media in the repo.
- Low-risk local conveniences that need no v2 format: in-memory filtering/search over manifest names/folders/MIME, empty/error states, basic sorting controls that only reorder displayed items, simple local UI polish, and more robust handling of existing flows. Multiple independent vaults could be managed without v2 (each is a separate v1 vault), but it is not required for v1 and should wait for a clear UX need.
- Keep the device-local recency index as documented (random IDs + order only; excluded from backups; reset on wipe/restore). Do not present it as a portable time attribute.

### Should wait until after v1

- **Privacy expansion:** Hidden Folder and extra-auth namespaces (need v2); Decoy Vault (separate vault, no v2, but security/UX design and testing needed); PIN/pattern slots (v2/key management design); biometric unlock only after ADR 0029 is approved (local wrapper, no v2); full Privacy Shield/Quick Hide/neutral preview/Quick Exit set beyond existing lock-on-background; secure notifications; platform-specific screen/clipboard hardening beyond current release flag.
- **Capture and automatic import:** CameraX/AVFoundation private capture, video/audio recording, camera-roll auto-import and WorkManager/background restrictions (camera capture could feed the existing import pipeline without a format change, but needs platform work and tests).
- **Richer media experience:** favorites, timeline/year-month-day, separate albums, playlists, background audio, resume playback, slideshow, pinch zoom, rotation, subtitles/track selection, media details, sorting/filtering beyond simple display, and persistent search indexes. Several need v2 metadata or new playback/session design.
- **Lightweight intelligence:** exact/perceptual duplicate detection, album suggestions, storage analysis, large-file/missing-corrupt detection and cleanup suggestions. Do not add large local AI models; any index/cache must respect the no-plaintext-leak rule.
- **Backup beyond manual:** scheduled/background backup, incremental backup, backup history, device-state sync, cloud provider adapters, Telegram consideration. Incremental/sync needs a new format; manual v1 bundles remain the foundation.
- **Pairing and secure transfer:** device identities, QR/manual code/nearby discovery/manual IP/USB invitations, copy/move/stream/import, pause/resume queues, revocation, direct phone-to-desktop transfer. Requires new protocol/format, network implementation, permissions, threat-model and ADR; conflicts with the current "no network listener in any phase" statement until that policy is deliberately revised.
- **Sync, sharing, online services and business model:** accounts, encrypted cloud storage, relay, sync, shared spaces, collaborative permissions, expiration/revocation, hosted backup, billing, open-core paid tiers and proprietary modules. These are later phases, require new formats/protocols/legal review, and must remain optional so the local vault works without them.
- **Other native platforms:** iOS/macOS/desktop shells, full iOS XCFramework build, Linux/Windows shells (Windows needs its own safe atomic-commit wrapper and platform tests), and HarmonyOS NEXT (see below).
- **Vision-wide roadmap items:** rewrite/replace working code, dozens of empty crates, marketing/security audit claims not backed by tests, or features that promise revoking already-downloaded plaintext.

## 4. HarmonyOS NEXT: only things that would make a later ArkTS app harder

No HarmonyOS code, toolchain setup or platform adapter is added now. `VISION.md` itself lists HarmonyOS as later/future research; the separate HarmonyOS NEXT direction makes it a first-class long-term target with a mandatory feasibility spike before commitment. Current constraints that could make a later ArkTS app harder:

- **UniFFI only generates Kotlin/Swift bindings today.** The shared `vault-ffi` crate uses `uniffi 0.33.0`; HarmonyOS ArkTS/ArkUI needs a HarmonyOS NDK C ABI plus a NAPI (or equivalent) bridge, and UniFFI has no verified ArkTS/NAPI generator here. Keeping the FFI surface simple (opaque handles, byte arrays, basic callbacks, redacted errors) and avoiding Android/JVM-specific types makes a bridge possible; relying on Kotlin/Swift binding features would add porting work. The Rust target triple and HarmonyOS NDK compilation for the crates are unverified.
- **Path-based file APIs are awkward in a sandboxed picker model.** `create_vault(destinationPath)`, `import_file(sourcePath)`, bundle export/import/verify paths and backup staging assume a filesystem path. ArkTS pickers/sandbox commonly provide URIs or file descriptors and may not allow reopening arbitrary paths; Android already needs unlinked staging copies for some providers. Future stream/fd/offset-based FFI operations would ease HarmonyOS (and other sandboxes), but must be an additive design in a later milestone, not a change to v1 now.
- **Platform assumptions in the Rust core need spike verification.** Atomic no-replace commits use `rustix`/`renameat2(RENAME_NOREPLACE)` semantics on Linux/Android; file locking uses `fs4`; randomness uses `getrandom`; there are `fsync`/rename assumptions. These must compile and behave correctly with the HarmonyOS kernel/filesystems. The Android-only `memfd`/SELinux workaround is already isolated in the shell and should not leak into `vault-core`.
- **Android services are not portable and must stay in the shell.** Android Keystore, `SharedPreferences`, SAF staging, Media3/ExoPlayer, WorkManager, Android manifests/permissions and `FLAG_SECURE` have no direct HarmonyOS equivalent. ADR 0029's device-local biometric wrapping and `GalleryRecencyStore`/`BackupStorage` are Android-specific adapters. A shared security mechanism should not be defined in terms of Android Keystore or Android Uri APIs if HarmonyOS later needs its own secure-storage, picker, playback and background-task adapters.
- **Packaging/ABI is separate work.** HarmonyOS ships native libraries in HAP/HAR modules with its own toolchain and ABI rules, not Android APK/ELF packaging; `.so` loading, page alignment, symbol export and UniFFI scaffolding need the feasibility spike. No Android APK, Kotlin library or Play Services dependency should be assumed or added to the shared core.
- **What is already favorable:** the shared Rust crates carry `#![forbid(unsafe_code)]` where required, have no Android dependencies, and keep format/crypto separate from UI. Preserve that boundary; add HarmonyOS-specific complexity only after the mandatory spike (DevEco Studio/SDK, minimal ArkTS app, Rust target build, ArkTS interoperability, crypto, secure storage and media access, documented API limits).
