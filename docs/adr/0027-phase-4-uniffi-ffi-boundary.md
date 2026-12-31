# 0027 — Phase 4 UniFFI boundary and dependency approval

- Status: Accepted for Phase 4 (updated 2026-12-31)
- Context: Phase 4 needs a mobile-facing FFI surface for vault sessions,
  credential management, Mode A/B import, in-memory range reads, thumbnails and
  bundle operations without adding an HTTP listener or moving format/crypto
  logic out of `vault-core`.

## Decision

- Use `uniffi =0.33.0` (MPL-2.0, stable release published 2026-11-25; older than
  14 days at approval) for proc-macro scaffolding, errors, records, enums and
  foreign callback traits. The workspace also has a small `uniffi-bindgen`
  helper crate using `uniffi`'s `cli` feature to generate Swift/Kotlin
  bindings on demand; generated bindings are not committed.
- `crates/vault-ffi` owns only the boundary: byte-oriented credentials/names/
  plaintext, an opaque `Vault` object, `CancelToken`, coarse progress and
  recovery-confirmation callbacks, panic containment and a flat redacted
  `FfiError` enum.
- `import_file` calls `vault-media::prepare`, so the FFI binary links the same
  Phase 3 media scrubbing code as the CLI. Media parsing stays in
  `vault-media`; `vault-core` still does not depend on `vault-media`, and no
  business logic moves into `vault-ffi`.
- Add `UnlockedVault::set_thumbnail` and
  `UnlockedVault::open_vault_with_kdf_budget` (plus a redacted
  `KdfMemoryExceeded` core error) without changing any wire bytes.
  `vault-ffi` applies the 256 MiB D5 phone budget on passphrase unlock unless
  the caller explicitly retries with `allow_high_memory_kdf`.
- No HTTP server, loopback listener, plaintext temp file, logging of arguments
  or unzeroized Rust credential buffer is introduced.

## Consequences

- `#![forbid(unsafe_code)]` remains in `vault-core` and `vault-media`;
  UniFFI-generated scaffolding in `vault-ffi` may contain generated `unsafe`.
- `cargo deny check` passes with UniFFI's dependency tree and MPL-2.0 license.
- Rust integration tests cover the FFI logic, and Swift/Kotlin bindings are
  generated from the built library. Native Android/iOS shells, JNI runtime
  loading and full Xcode XCFramework builds remain Phase 5/host-toolchain
  items; exact local tested/untested scope is recorded in
  `crates/vault-ffi/README.md`.
