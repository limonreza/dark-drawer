# vault-ffi

Phase 4 UniFFI boundary for Durgo. This crate contains no format, crypto or
storage logic; it converts arguments, exposes cancellation/progress/confirmation
callbacks, contains panics and maps errors to stable redacted codes.

## Surface

- Namespace functions: `create_vault`, `unlock_with_passphrase`,
  `unlock_with_recovery_key`, `import_bundle`, `verify_bundle_quick`,
  `verify_bundle_full`.
- `Vault` object: `lock`, `is_locked`, `is_read_only`, `change_passphrase`,
  `reset_passphrase_with_recovery`, `rotate_recovery_key`, `import_file`,
  `list_items`, `list_folders`, `read_range`, `delete_item`, `set_thumbnail`,
  `get_thumbnail`, `export_bundle`.
- `CancelToken` object with sticky `cancel()` / `is_cancelled()`.
- Foreign traits `ProgressListener` (coarse phase/byte progress) and
  `RecoveryConfirmer` (receives a new recovery mnemonic once as bytes; returning
  `false` or an error cancels before commit).

Security properties enforced at this boundary:

- Passphrases, recovery phrases, item names and returned/chunk plaintext use
  byte arrays. Rust wraps credentials in zeroizing buffers and never logs
  arguments.
- `FfiError` is a flat error enum: the variant is the stable code and the
  message is plain language. No variant contains a path, name, credential or
  key. Unexpected panics are caught and returned as `Internal`.
- Mode A (`ImportPolicy::Scrub`) is the only default path and fails closed.
  Mode B requires `accept_metadata_warning: true`; HEIC/HEIF/AVIF additionally
  require `accept_location_data_consent: true` and otherwise fail with
  `MediaLocationConsentRequired`.
- Passphrase unlocks refuse a slot above the 256 MiB phone KDF budget with
  `KdfMemoryExceeded` unless the caller explicitly retries with
  `allow_high_memory_kdf: true`. Recovery unlocks use HKDF and are unaffected.
- No HTTP server, loopback listener, plaintext temp file or filename logging is
  added. `read_range` returns authenticated plaintext bytes in memory.
- `set_thumbnail` accepts only 1 byte..=1 MiB of shell-rendered JPEG/PNG/WebP
  bytes. The shell must render Mode A thumbnails from the scrubbed plaintext,
  never from the unscrubbed original.

## Generate bindings

Bindings are generated on demand and are not committed.

```sh
# Host library (use .so on Linux, libvault_ffi.dylib on macOS)
cargo build --release -p vault-ffi

cargo run -p uniffi-bindgen -- generate \
  --library target/release/libvault_ffi.dylib \
  --language swift --out-dir /tmp/durgo-bindings/swift

cargo run -p uniffi-bindgen -- generate \
  --library target/release/libvault_ffi.dylib \
  --language kotlin --out-dir /tmp/durgo-bindings/kotlin
```

The generated Swift output consists of `vault_ffi.swift`, `vault_ffiFFI.h` and
`vault_ffiFFI.modulemap`. The Kotlin output is
`uniffi/vault_ffi/vault_ffi.kt` and needs JNA at compile/runtime in the native
Android project.

## Native builds

Android shared libraries can be cross-compiled with the Android NDK and
`cargo-ndk` (NDK 30, `cargo-ndk 4.1.2`):

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o /tmp/durgo-jniLibs build --release -p vault-ffi
```

This produces `jniLibs/<abi>/libvault_ffi.so`.

iOS requires a full Xcode installation with the iOS SDK (not only the Command
Line Tools) and the Rust iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
cargo build --release --target aarch64-apple-ios -p vault-ffi
# Then package the device/simulator static libraries into an XCFramework
# with xcodebuild -create-xcframework in the Phase 5 iOS project.
```

## What was verified in Phase 4 (local tooling)

- `cargo test -p vault-ffi`: Rust integration tests call the exported Rust
  entry points directly and cover create/unlock with passphrase and recovery,
  recovery reset/rotation, passphrase change, Mode A/B consent refusal, HEIC
  location-data consent, list/read range/delete, thumbnail set/get, folder/
  archive/parts bundle export/verify/import, cancellation, locking, malformed
  inputs, KDF budget refusal and error redaction. These are Rust-side tests,
  not end-to-end foreign-language runtime tests.
- Swift bindings generated from the host `cdylib` type-check with Swift 6.4.4
  (`swiftc -typecheck -I <out-dir> vault_ffi.swift` after copying
  `vault_ffiFFI.modulemap` to `module.modulemap`).
- Kotlin bindings generated and compiled to a jar with `kotlinc 2.5.0`
  (OpenJDK 27) against JNA 5.19.1 (`kotlinc vault_ffi.kt -cp jna-5.19.1.jar`).
  The jar was not executed or loaded into an Android project in this phase.
- Android `libvault_ffi.so` was built for `arm64-v8a`, `armeabi-v7a` and
  `x86_64` with NDK 30 and `cargo-ndk 4.1.2`. `x86` was not built.

## Not tested in Phase 4

- Phase 4 itself did not include an Android Gradle project, JNI load test or
  device/emulator run. Phase 5's first Android screen group, binding generation
  and device run are tracked in [`../../android/README.md`](../../android/README.md)
  and ADR 0028.
- No iOS static-library/XCFramework build, simulator link or device run was
  possible without a full Xcode installation and iOS SDK on this machine.
- The generated Kotlin/Swift bindings were not executed from a native app in
  this phase; only generation, Swift type-check and Kotlin compilation were
  verified locally with the host library (the generated wrappers were not
  linked against the Android `.so` files).
- Import and export report real byte progress and check cancellation during
  bounded reads and staging writes (`import_items_with_progress`,
  `export_bundle_with_progress`); progress callbacks are panic-contained and
  a pre-commit cancel removes staged files.
