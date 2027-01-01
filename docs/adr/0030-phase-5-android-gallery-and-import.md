# 0030 — Phase 5 Android gallery and import

- Status: Accepted for the Android gallery/import screen group (2027-01-02)
- Scope: Android shell only. No wire-format, crypto, parsing or FFI change.

## Context

The Android shell's first screen group (ADR 0028) ended at the unlocked
placeholder. The next group needs system photo/file import, default metadata
scrubbing with explicit Mode B consent, byte progress and cancellation, an
encrypted gallery with thumbnails, an in-memory viewer and confirmed deletion.
The device may be offline, has no broad storage permission, and the shell must
not write decrypted vault media or thumbnails to disk.

## Decision

- **System pickers only.** "Add photos" uses
  `ActivityResultContracts.PickMultipleVisualMedia` (photos and videos, limit
  20). "Add files" uses `ActivityResultContracts.OpenMultipleDocuments`. No
  storage/media permission is declared; the APK still contains no `INTERNET`,
  `ACCESS_NETWORK_STATE` or `WAKE_LOCK` permission and no Play Services
  dependency.
- **Picker and background lock.** `MainActivity.onStop` locks the vault and
  cancels work, except while an app-launched picker is legitimately in front
  (`onPickerLaunched`/`onPickerResult`). If the app resumes with the picker
  pending but no result (for example the user pressed Home from the picker),
  `onResume` locks it. Backgrounding during an import or from the gallery
  locks immediately, clears the gallery/viewer state and cancels the import.
- **Source staging for `Vault.importFile`.** The existing FFI accepts a source
  path. For a picker URI, the app opens a read-only `ParcelFileDescriptor`.
  If reopening `/proc/self/fd/<fd>` works (the Photo Picker path in local
  tests), that descriptor path is passed directly. When the provider refuses
  reopening (DocumentsUI on scoped storage) or the descriptor is a
  non-seekable pipe, the original picked bytes are staged in an app-private
  cache file that is opened and immediately unlinked before the import; the
  unlinked descriptor path is passed to FFI. Stale `durgo-import-*` files are
  removed at ViewModel start. This staging holds only the user-selected
  original input, never decrypted vault media, manifests or thumbnails; the
  cache file has no remaining directory entry after setup and is released on
  close. This is the single limited exception to ADR 0028's "no plaintext
  temporary files" wording, which remains true for decrypted vault content.
- **Metadata policy.** Imports call `ImportPolicy.Scrub` (Mode A) by default
  and fail closed. `MediaUnsupported`, `MediaUnsupportedFeature`,
  `MediaOrientationUnsupported` and `MediaLocationConsentRequired` open a
  risk dialog naming the file and explaining what remains in an original;
  HEIC/HEIF/AVIF and FLAC get specific wording. Only explicit confirmation
  retries with `ImportPolicy.PreserveOriginal(acceptMetadataWarning = true,
  acceptLocationDataConsent = true)`. Declining skips that file; malformed,
  limit-exceeded, I/O and other failures are not retried as Mode B. Mode B
  items are labelled **Original kept** in the gallery and viewer.
- **Progress and cancellation.** The import loop reports "Importing X of Y",
  passes the FFI `ProgressListener` byte counts (`completed`/`total`) to the
  UI, and exposes Cancel. Cancel stops local source staging at the next
  64 KiB chunk, cancels the FFI `CancelToken`, closes any open source
  descriptor and reports how many earlier files were already committed by the
  atomic per-file FFI import. Photo/file picker preview order and display
  names use the provider's bytes; Photo Picker may return synthetic names
  (for example `21.jpg`) because it does not expose original filenames
  without broad media permission.
- **Thumbnails stay encrypted and in memory.** After a successful import,
  image and video files are read back through authenticated
  `Vault.readRange` (so Mode A thumbnails come from the scrubbed stored
  plaintext), decoded in memory with `BitmapFactory` or a `MediaDataSource`
  backed by range reads, scaled, compressed to JPEG <= 1 MiB, and stored with
  `Vault.setThumbnail`. Audio and other files use a text placeholder. No
  thumbnail, decoded bitmap or media plaintext is written to disk. Thumbnails
  loaded from `getThumbnail` live only in ViewModel state and are cleared on
  lock/background.
- **Gallery, viewer, delete.** The gallery grid lists items from
  `Vault.listItems` with name, size and metadata status. Tapping an item opens
  an in-memory viewer (photos decoded from FFI range reads; video/audio
  playback is left for a later screen group). Delete requires a confirmation
  dialog and calls only `Vault.deleteItem`; it never deletes or modifies the
  original file or its URI. Deletion removes the could-not-be-undone copy from
  the vault and reports that the original was not changed.

## Alternatives considered

- Request broad storage/media permissions to read original files and names:
  rejected; system pickers grant only user-selected access.
- Copy every picked file to a persistent cache file: rejected because it
  leaves plaintext inputs on disk; staging is only used when the descriptor
  cannot be reopened or is non-seekable and is unlinked immediately.
- Copy via Android shared memory (`memfd_create`): rejected after
  `untrusted_app` SELinux denied reopening `/proc/self/fd/<memfd>` on the API
  37 emulator.
- Add an FFI import-from-descriptor API or new parsing crate: out of scope and
  would change the FFI/provider surface; the existing path-based FFI is reused.
- Retry other scrub failures as Mode B: rejected; malformed, limit-exceeded
  and I/O errors are reported as failures rather than offering to keep a
  potentially unreadable original.

## Consequences and security impact

- No crate, generated FFI surface, wire format, crypto or parsing change;
  existing Mode A/B, encryption, cancellation and range-read behavior is
  reused.
- Decrypted vault media, manifests and thumbnails are never written to disk;
  swapping, decoding, thumbnail compression and viewing stay in memory.
- The only plaintext staging is the original user-selected input when
  DocumentsUI cannot be reopened directly: it is written to app-private cache,
  opened, unlinked before import and closed on completion/cancel. A process
  crash could leave a stale file until the next app start cleanup; imported
  metadata-scrubbed vault content is still protected by vault encryption.
- The Android app gains gallery state, in-memory thumbnail decoding, picker
  lifecycle handling and a small source-staging helper. A future FFI function
  that accepts an open descriptor could remove the unlinked staging file for
  scoped-storage providers and the memory/disk copy cost.
- Large files selected through DocumentsUI incur one local copy before the
  streaming import. Directly reopenable descriptors avoid that copy.
- Photo Picker imports may show provider-synthetic numeric names; DocumentsUI
  imports keep their real filenames.

## Approval and impact

- Accepted for the Android gallery/import screen group (2027-01-02);
  implementation follows existing format/crypto decisions and adds no fixture
  or migration work. Biometric unlock remains separately proposed in ADR 0029.

## Verified locally (2027-01-02 emulator, debug build)

- `Medium_Phone_API_37.0` (arm64-v8a, API 37): clean vault created; Photo
  Picker imported a JPEG, HEIC and MP4 (HEIC consent accepted) with
  thumbnails from scrubbed bytes and **Original kept** badge; DocumentsUI
  imported real-named JPEG, PNG, MP4, TXT, HEIC, FLAC and 120/300 MiB test
  files. Scrubbable media showed **Metadata removed**; HEIC, FLAC and other
  unsupported files prompted before storing the original; declining FLAC
  added nothing; accepting TXT/HEIC/FLAC added **Original kept** items.
- Byte progress advanced during a 300 MiB import and Cancel stopped import
  with no vault item; leaving the app during another 300 MiB import locked
  the vault, cancelled the import and left no item after unlock. Cache/file checks
  after both showed no `durgo-import-*` staging file; app-process logcat
  contained no filename, path, URI or test password.
- Viewer showed a decrypted photo; video/file placeholders opened; confirmed
  delete removed the vault item with the notice that the original was not
  changed. SHA-256 hashes of all test originals under `/sdcard/Download/...`
  matched before and after all tests.
- `aapt2 dump permissions` on the debug APK lists only Durgo's own
  `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`, with no storage, network or
  wake-lock permission.
- Not verified: rotation, small-screen/large-text gallery, release-build
  screenshot blocking, non-arm64 devices, Android 24–29 staging fallback,
  providers other than the API 37 emulator Photo Picker/DocumentsUI, real
  phone media files, very large files/OOM behavior, metadata stripping on
  device beyond the Rust unit/integration tests, and playback for
  video/audio.
