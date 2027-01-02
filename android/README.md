# Durgo Android app

Phase 5 Android shell: create/recover/unlock a vault, import photos and files
through the system pickers, browse a tabbed encrypted gallery (**Photos**,
**Albums**, **Files**) with thumbnails, view photos, play encrypted video/audio
with Media3, delete vault copies, export/verify/restore encrypted backups
(folder, single file, split parts), and change the password or replace the 24
recovery words.

The app is Kotlin + Jetpack Compose with Media3 local-only playback. App ID and
display name come from [`../branding.toml`](../branding.toml). There is no
internet permission, no Google Play services dependency and no automatic OS
backup. Debug builds intentionally allow screenshots for testing; release
builds set `FLAG_SECURE`.

## Run in Android Studio (simple steps)

1. Install Android SDK Platform 37, NDK `30.0.16248370`, and Rust with the
   Android targets:
   ```sh
   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   cargo install cargo-ndk --version 4.1.2
   ```
2. Make sure Android Studio can find the NDK. Either set `ANDROID_NDK_HOME` to
   the NDK folder, install NDK 30 from SDK Manager, or put `ndk.dir=/path/to/ndk`
   in `android/local.properties` (created by Android Studio; not committed).
3. In Android Studio choose **Open** and select this `android/` folder (not the
   repository root). Let Gradle sync finish. The first sync/build downloads
   Gradle and AndroidX dependencies and compiles the Rust libraries; later
   builds are much faster.
4. Pick an emulator (for example the existing `Medium_Phone_API_37.0`) and
   press **Run** ▶.

Gradle automatically runs the Rust FFI host build, generates Kotlin UniFFI
bindings into `app/build/generated/uniffi`, and builds the Android
`libvault_ffi.so` libraries for `arm64-v8a`, `armeabi-v7a` and `x86_64` into
`app/build/generated/jniLibs`. Neither generated bindings nor native libraries
are committed.

## Command-line build

```sh
export ANDROID_HOME="$HOME/Library/Android/sdk"
export ANDROID_NDK_HOME="/path/to/android-ndk"   # optional if found in SDK/local.properties
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
cd android
./gradlew :app:assembleDebug
```

Install on a running emulator/device:

```sh
"$ANDROID_HOME/platform-tools/adb" install -r app/build/outputs/apk/debug/app-debug.apk
"$ANDROID_HOME/platform-tools/adb" shell am start -n com.yourdomain.durgo/.MainActivity
```

## First-run flow

1. Choose a password of at least 12 characters and confirm it, then tap
   **Create vault**.
2. Write down the 24 recovery words shown once, tick the confirmation box and
   tap **Confirm & finish**. Cancelling or leaving the app during this screen
   discards the pending vault.
3. The screen shows **Vault unlocked**. Tap **Lock vault** and unlock with the
   password. Switching apps or sending the app to the background locks it.
4. On the unlock screen, **Forgot password?** opens the recovery flow: enter
   the 24 recovery words and choose a new password.

## Import, gallery and viewing

- **Add photos** opens the Android Photo Picker for images and videos.
  **Add files** opens the system document picker. Durgo declares no storage,
  media or network permission and does not request broad file access.
  The Photo Picker may return provider-synthetic names (for example `21.jpg`)
  because it does not expose original filenames without broad media access;
  document-picker imports keep their real filenames.
- Imports use Mode A metadata scrubbing by default. If a file cannot be
  scrubbed safely (for example HEIC/HEIF/AVIF, FLAC or another unsupported
  format), Durgo explains what will remain and asks before storing the
  original. Declining skips that file. Mode B items are marked **Original
  kept**.
- Import progress shows the current file and transferred bytes, with a
  **Cancel** button. Cancelling stops at a file boundary or during the current
  file; files already committed remain in the vault.
- Thumbnails are created in memory from the stored encrypted item through
  authenticated FFI range reads, compressed to JPEG and stored encrypted in
  the vault. Decrypted media and thumbnails are never written to disk.
- Tapping a gallery item opens the viewer. Photos are decrypted in memory at a
  reduced size; video/audio show a placeholder until playback is implemented.
  **Delete** asks for confirmation and removes only the encrypted vault copy;
  the original file on the device is never deleted or modified.
- Opening a picker keeps the vault unlocked while the system picker is in
  front. Going to the background during an import or from the gallery locks
  the vault and cancels work. Returning with the picker abandoned (for example
  pressing Home from the picker) locks the vault.
- For provider descriptors that cannot be reopened directly (such as
  scoped-storage document providers) or non-seekable provider pipes, the
  original picked bytes are copied to an app-private cache file that is
  unlinked immediately after opening and passed to FFI by descriptor path.
  This staging file is only the user-selected original input, never decrypted
  vault media or thumbnails; stale `durgo-import-*` files are cleaned on app
  start.

## Playback

Tapping a video or audio item opens the Media3 player. A custom
`VaultDataSource`/`VaultDataSourceFactory` serves authenticated byte ranges
from `Vault.readRange` through an in-memory chunk window. There is no HTTP
server, no loopback listener and no decrypted media file on disk. The player
is released and the session locked when the app is backgrounded or **Lock** is
pressed.

## Gallery layout

The unlocked screen has three tabs and one **Add to vault** button:

- **Photos** — images and videos as a thumbnail grid, newest imports first
  (ordering is kept in a device-local index of random file IDs only; the vault
  wire format has no added timestamp).
- **Albums** — the vault's existing folders (read-only in this version; folders
  are created from the desktop/CLI or restored from a backup). Opening an album
  filters its items.
- **Files** — audio and other documents as a list.

**Lock** is always visible in the top bar. **Backup & restore** and
**Password & recovery** live in the `⋯` menu.

## Backup, verify and restore

`⋯ → Backup & restore` exports an encrypted bundle as one `.drg` file
(CreateDocument), a folder, or split parts with a selectable part size
(OpenDocumentTree). Export shows byte progress and can be cancelled; the app
reminds you to keep the backup outside the phone. **Quick check** needs no
secret; **Full verify** asks for the backup password or recovery words.
**Restore and replace this vault** warns before replacing the current vault.
The selected backup is imported into staging and fully authenticated first, so
a wrong password, damaged bundle or missing split part leaves the current
vault and session untouched; only then is the old vault swapped out.
After a full device wipe or `pm clear`, **Restore from backup** is also
available from the Create and Unlock screens. SAF URIs are staged as encrypted
bundles in app-private `files/backup-staging/` only for the operation and
removed afterwards (see `../THREAT_MODEL.md` §3.13 and ADR 0030 addendum).
All export/verify pickers mark a picker as pending before launch, so the
temporary DocumentsUI activity does not lock the vault; a cancelled picker
clears the flag, and leaving the picker through Home still locks on return.

## Password and recovery words

`⋯ → Password & recovery` changes the current password and can replace the 24
recovery words after password authorization. Both flows warn that older
backups and old header copies still open with the password/recovery words that
were current when they were made; only a future full re-key would revoke old
credentials for current data.

## Instrumented tests

`androidTest` runs on an emulator/device and covers the forgot-password flow,
Media3 range-source playback/seek/lock-release, backup export→verify→wipe→
restore, incomplete split-part restore preserving the current vault, password
change + recovery rotation, and stale staging cleanup:

```sh
./gradlew :app:connectedDebugAndroidTest
```

Manual checks on the API 37 emulator used the real DocumentsUI picker for
single-file, folder and split-part export → full verify → restore round trips,
including rejecting a missing split part and a restore with one part missing
while preserving the current vault. Gallery,
backup, viewer, player and security screens were also checked at 360×640 dp
(`wm size 720x1280`, density 320), at 150% and 200% font scale, and in
landscape rotation. The release build (signed with the debug key only for
local installation) sets `FLAG_SECURE`: `screencap` and the recents card show
a black window.

## Notes for developers

- Native libraries link with 16 KB page alignment via the Android target flags
  in `../.cargo/config.toml`. Verify with:
  ```sh
  llvm-readelf -l app/build/generated/jniLibs/arm64-v8a/libvault_ffi.so | grep LOAD
  ```
- Passwords and recovery words are passed to UniFFI as `ByteArray` and are
  never logged. The recovery mnemonic goes through the FFI `RecoveryConfirmer`
  callback and is only kept in memory for the confirmation screen.
- `KdfMemoryExceeded` from a high-memory vault is surfaced as an explicit
  "Retry anyway" dialog that retries with `allowHighMemoryKdf = true`.
- Do not add network, Play Services, plaintext-on-disk thumbnails, or
  `INTERNET` permission. Transitive Media3 `ACCESS_NETWORK_STATE` and
  `WAKE_LOCK` permissions are removed in the manifest.
