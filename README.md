# Durgo

Durgo is a local-first, client-side encrypted vault for photos, videos and audio. It has no server, account, telemetry, network listener or loopback playback server in any phase. Keys and plaintext stay on the device; exported bundles contain only encrypted bytes.

This repository is in **Phase 5** implementation. `crates/vault-core` contains the v1 cryptographic helpers, format, manifest, storage, bundle and unlocked-session operations with golden/negative/crash tests; `crates/vault-media` implements media detection and Mode A/B scrubbing for the v1 formats; `crates/vault-cli` is the command-line front end; and `crates/vault-ffi` exposes the UniFFI boundary for native shells (see [`crates/vault-ffi/README.md`](crates/vault-ffi/README.md)). The Android-only shell in [`android/`](android/README.md) implements the vault screens (create, recovery words, unlock), gallery/import, playback, backup/verify/restore and password/recovery screens; other platforms are not started. Phase 4 also added byte-level import/export progress and mid-operation cancellation.

Phase 3 has been tested on synthetic fixtures only and has **not been tested on real phone files**; the `exifkit` approval in ADR 0026 is therefore provisional. Local `test-media/` is ignored and must never be committed.

## Documentation

- [`FORMAT.md`](FORMAT.md) — normative v1 byte format and limits (D6, D7 and D9 approved for Phase 1; expected to freeze at the end of Phase 2).
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — assets, threats, residual risks and required user warnings.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — workspace, module boundaries, storage behavior and verification plan.
- [`docs/MEDIA_SCRUBBING.md`](docs/MEDIA_SCRUBBING.md) — per-format metadata removal and retention rules.
- [`docs/adr/`](docs/adr/) — accepted decisions and format amendments.
- [`crates/vault-cli/README.md`](crates/vault-cli/README.md) — CLI commands and consent rules.
- [`crates/vault-ffi/README.md`](crates/vault-ffi/README.md) — FFI surface, binding generation and native build status.

## Build and gates

Use the pinned Rust 1.100.1 toolchain (`rust-toolchain.toml`). All four gates must pass:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo doc --no-deps
```

The Android debug build check (requires the Rust targets, NDK and Android SDK described in [`android/README.md`](android/README.md)) is:

```sh
cd android && ./gradlew :app:assembleDebug
```

Phase 1 golden vectors live in `crates/vault-core/tests/fixtures/phase1/`. They use fixed public test-only keys, IDs, salts and nonces; production paths use only the operating system CSPRNG and never seed or inject fixed randomness. The fixture generator test is ignored by default and is intended to be run only when reviewing a deliberate vector update.

## License

Durgo is licensed under the Mozilla Public License 2.0. See [`LICENSE`](LICENSE).
