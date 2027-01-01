# Durgo Android app

Phase 5 Android shell, first screen group: create a vault, show and confirm the
24 recovery words, lock, and unlock with the password. Gallery, import,
playback and backup screens are not part of this group yet.

The app is Kotlin + Jetpack Compose (Media3 is wired in for later local-only
playback). App ID and display name come from [`../branding.toml`](../branding.toml).
There is no internet permission, no Google Play services dependency and no
automatic OS backup. Debug builds intentionally allow screenshots for testing;
release builds set `FLAG_SECURE`.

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
