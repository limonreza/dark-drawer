# Phase 1 golden fixtures

`vectors.txt` holds the reviewed Phase 1 format vectors from `FORMAT.md` section 11: header bytes, slot AAD/HeaderMAC, independent slot unwrap inputs, reset/rotation headers, recovery mnemonic, and chunk blobs/AAD for plaintext lengths `1`, `C-1`, `C`, `C+1` and `2C+1` with `C = MIN_CHUNK_SIZE` (65,536 bytes). Zero-length items have no chunks or AEAD blob and are covered by negative tests.

All keys, IDs, salts, nonces and entropy in this directory are public test-only values. Production code uses `getrandom` only and never reads these files.

The fixture is deterministic and was generated once with:

```sh
cargo test --lib generate_phase1_fixtures -- --ignored
```

Regenerate only for a reviewed format change recorded in `docs/adr/`; review the resulting diff before committing. The fixture uses the minimum legal Argon2id parameters (`m=19456`, `t=2`, `p=1`) to keep tests fast while still exercising header classification and bounds; default production parameters (`65536`, `3`, `1`) are asserted separately.
