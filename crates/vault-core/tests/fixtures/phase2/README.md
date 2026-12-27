# Phase 2 golden fixtures

`vectors.txt` holds reviewed Phase 2 golden vectors from `FORMAT.md` section 11:
manifest CBOR and deterministic manifest envelopes for an empty vault and for a
small vault (one folder, two items, a thumbnail and a multi-chunk item with a
full final chunk, generation 3), single archive and split-part bundle bytes
with fixed bundle/blob IDs, folder-bundle component files, automatic-rename
outputs, and the batch generation marker.

All keys, IDs, salts and nonces in this directory are public test-only values.
Production code uses `getrandom` only and never reads these files.

The fixture is deterministic and is regenerated with:

```sh
cargo test --lib generate_phase2_fixtures -- --ignored
```

Regenerate only for a reviewed format change recorded in `docs/adr/`; review
the resulting diff before committing.
