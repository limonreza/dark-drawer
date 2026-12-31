# 0028 — Phase 5 Android shell and first screen group

- Status: Accepted for the first Phase 5 screen group (2026-12-31)
- Context: Phase 5 starts with an Android-only native shell that uses
  `vault-ffi` through generated Kotlin/UniFFI bindings, stays offline, and
  delivers only the create-vault, recovery-words and unlock screens before
  further screen groups are reviewed.

## Decision

- The Android project lives in `android/` and uses Kotlin, Jetpack Compose and
  Media3. The application ID is the placeholder `com.yourdomain.durgo`;
  `branding.toml` is the source of truth for the display name (`Durgo`) and the
  placeholder package ID, read by Gradle at configuration time.
- Versions pinned on 2026-12-31 are stable releases published at least 14 days
  earlier: AGP 9.5.3 (2026-11-25), Gradle 9.9.4 (2026-12-10), Kotlin Compose
  compiler plugin 2.5.0 (2026-12-02), Compose BOM 2026.09.00 (2026-09-09;
  newer BOMs require compileSdk 37.1 while the installed SDK platform is
  37.0), core-ktx 1.19.1 (2026-09-23), lifecycle 2.11.1 (2026-11-19),
  activity-compose 1.13.0, Media3 1.11.1 (2026-09-11), coroutines 1.11.0
  (2026-05-07), JNA 5.19.1 (2026-06-12), and NDK 30.0.16248370. `minSdk` is
  24, `compileSdk` and `targetSdk` are 37.
- UniFFI Kotlin bindings and Android `libvault_ffi.so` libraries are build
  outputs, not committed. Gradle tasks build the host FFI library, generate
  bindings into `app/build/generated/uniffi`, and cross-compile
  `arm64-v8a`, `armeabi-v7a` and `x86_64` into
  `app/build/generated/jniLibs` with `cargo-ndk`.
- Android native libraries link with `-Wl,-z,max-page-size=16384` through
  `.cargo/config.toml`. Built libraries were checked with `llvm-readelf`:
  all `LOAD` segments report `Align 0x4000`.
- Security behavior in this screen group: `allowBackup="false"` plus backup
  and device-transfer exclusion rules; no `INTERNET` permission; transitive
  `ACCESS_NETWORK_STATE` and `WAKE_LOCK` permissions from Media3 are removed
  in the manifest; `FLAG_SECURE` is set in release builds (debug builds keep
  screenshots enabled for testing); `onStop` cancels in-flight work, clears
  passphrases, locks the vault and returns to the unlock/create screen; the
  vault lives only in app-private `files/vault`; passphrases and recovery
  words are passed as bytes and never logged.
- The recovery mnemonic is delivered through the FFI `RecoveryConfirmer`
  callback, shown once on screen, and the vault is only committed after the
  user confirms. Cancelling or backgrounding during the recovery screen
  discards the pending vault with no vault directory left behind.
- The unlock screen handles `KdfMemoryExceeded` with an explicit retry dialog
  and passes `allowHighMemoryKdf = true` only after the user confirms.
- No Google Play services dependency, no HTTP server/listener, no plaintext
  temporary files and no other platform shells are added.

## Verified scope (2026-12-31)

- `./gradlew :app:assembleDebug` succeeds; Gradle runs the Rust host build,
  binding generation and cargo-ndk build automatically.
- Emulator `Medium_Phone_API_37.0` (arm64-v8a, API 37, Play Store image used
  only as a test device) created a vault, displayed 24 recovery words,
  confirmed and finished creation, locked, showed a redacted wrong-passphrase
  error, unlocked with the passphrase, and locked on background.
- Cancelling the recovery screen on a cleared app removed all pending vault
  state; `files/vault` did not exist afterward.
- The APK declares only its own `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` and
  no `INTERNET`, `ACCESS_NETWORK_STATE` or `WAKE_LOCK` permission.
- `llvm-readelf` confirmed 16 KB `LOAD` alignment for the three built ABIs.
- Not verified yet: release-build screenshot blocking (no signed release
  install run), rotation, high-memory KDF retry dialog on a real high-memory
  vault, non-arm64 device execution, and all later screen groups (gallery,
  import, playback, backup/recovery, settings).
