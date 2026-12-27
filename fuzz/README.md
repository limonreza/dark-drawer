# Fuzz targets

Phase 2 parser fuzz targets from `docs/ARCHITECTURE.md` section 11.3:
`header`, `slot`, `manifest_envelope`, `manifest_cbor`, `bundle_archive`,
`bundle_part`, `bundle_folder`, `chunk_range` and `passphrase_nfc`.

The crate uses its own lockfile and `libfuzzer-sys =0.4.13`; it is not a
workspace member. Run with a nightly toolchain and cargo-fuzz, for example:

```sh
cargo +nightly fuzz run manifest_cbor fuzz/seeds/manifest_cbor
```

`fuzz/seeds/` contains project-generated seeds derived from the Phase 1/2
golden fixtures. No personal media is used. These targets cover the format
parsers and bounded arithmetic only; media parser targets arrive with
`vault-media`.
