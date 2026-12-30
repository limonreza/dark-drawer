# Durgo

Durgo is a local-first, client-side encrypted vault for photos, videos and audio. It has no server, account, telemetry, network listener or loopback playback server in any phase. Keys and plaintext stay on the device; exported bundles contain only encrypted bytes.

This repository is in **Phase 1** implementation. `crates/vault-core` currently contains the reviewed cryptographic helpers, v1 header/slot format handling, chunk-blob primitives, header-only credential operations and Phase 1 golden/negative tests. Manifest, bundles, storage, media parsers, CLI, FFI and native shells remain for later approved phases.

## Documentation

- [`FORMAT.md`](FORMAT.md) — normative v1 byte format and limits (D6, D7 and D9 approved for Phase 1; expected to freeze at the end of Phase 2).
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — assets, threats, residual risks and required user warnings.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — workspace, module boundaries, storage behavior and verification plan.
- [`docs/MEDIA_SCRUBBING.md`](docs/MEDIA_SCRUBBING.md) — per-format metadata removal and retention rules.
- [`docs/adr/`](docs/adr/) — accepted decisions and format amendments.

## Build and gates

Use the pinned Rust 1.100.1 toolchain (`rust-toolchain.toml`). All four gates must pass:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

Phase 1 golden vectors live in `crates/vault-core/tests/fixtures/phase1/`. They use fixed public test-only keys, IDs, salts and nonces; production paths use only the operating system CSPRNG and never seed or inject fixed randomness. The fixture generator test is ignored by default and is intended to be run only when reviewing a deliberate vector update.

## License

Durgo is licensed under the Mozilla Public License 2.0. See [`LICENSE`](LICENSE).
