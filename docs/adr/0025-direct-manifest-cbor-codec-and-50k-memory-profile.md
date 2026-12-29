# ADR 0025: Direct canonical manifest CBOR codec and 50,000-item memory profile

- Status: Accepted
- Date: 2026-12-29
- Implements: ADR 0024 follow-up; supersedes the `ciborium` production implementation portion of D9 without changing `FORMAT.md`

## Context

ADR 0024 recorded the Phase 2 scale baseline and required CI budgets. On the 50,000-item fixture the release build peaked at 244,896 KiB for open, 220,384 KiB for list, 310,448 KiB for a 1,000-item batch add and 312,240 KiB for a single-item add. Those peaks came mainly from the `ciborium::Value` CBOR tree, duplicated full-manifest state while committing, validation sets, and a second full decode after each commit.

The Step 4 acceptance target was a peak below 150 MiB (153,600 KiB) for the 50,000-item per-operation profile with no wire-format change. The implementation was free to change the in-memory codec and commit path, but `FORMAT.md` canonical CBOR bytes, domain strings and vectors had to remain unchanged.

## Decision

- Replace the production manifest encoder/decoder with a direct strict streaming canonical CBOR codec in `vault-core::manifest::cbor`. Decoding parses the closed manifest schema in one pass and rejects non-canonical primitives, map keys and trailing bytes; encoding validates the typed manifest and writes canonical definite-length CBOR directly into a pre-sized buffer. Neither path builds a generic CBOR value tree.
- Preserve the previous decoder under `manifest::cbor_reference`, compiled only for tests or with the optional `reference-decoder` feature. `ciborium =0.2.2` is an optional dependency enabled only by that feature and a dev-dependency for tests/fuzzing; default production builds do not compile or link it. The reference decoder is used only for differential fuzzing and never as a production fallback.
- In the strict decoder, preserve the previous `UpdateRequired` result for a well-formed top-level map with `schema_version > 1` by running a bounded generic CBOR syntax pre-check with the same reference semantics when the strict closed-schema decode fails; otherwise report `MalformedManifest`.
- Reduce memory in the manifest and commit paths:
  - `Manifest::validate` borrows sibling names for uniqueness checks, relies on sorted IDs instead of duplicate ID sets, and binary-searches folders for parent/existence checks.
  - `seal_manifest_file` consumes the zeroizing CBOR plaintext buffer so it is cleared and dropped before the sealed envelope is returned.
  - Bulk import accumulates new items in a sorted pending list and merges it into the manifest at commit time instead of cloning the full manifest; the old item buffer is released before encoding/sealing, and on failure/cancel the pending items are removed to restore the previous manifest.
  - Commit verification compares the written/staged manifest bytes and hashes rather than decoding another full manifest; open/create paths drop sealed bytes before decoding where possible.

## Differential fuzzing and verification

- Added `fuzz/fuzz_targets/manifest_cbor_diff.rs`, which compares the direct decoder and reference decoder on the same bytes (including exact error variants) and asserts byte equality when both accept, and also compares canonical re-encoding. The fuzz crate enables `reference-decoder`.
- Differential run: 6,353,744 executions in 241 seconds with 0 artifacts and a 1,390-file corpus. Three generic-precheck divergences found during the campaign were fixed before the final clean run.
- Phase 1/2 golden vectors and the full workspace test suite pass unchanged.

## 50,000-item memory profile

- Date: 2026-12-29
- Host: Apple M4 Mac mini (arm64, macOS), provisional reference host as in ADR 0024.
- Command: `cargo test -p vault-core --lib --release phase2_memory_profile_50k -- --ignored --nocapture`
- Fixture: the `phase2_memory_profile_50k` synthetic 50,000-item vault and the 1,000-item batch/single-add fixtures used by the profile test; open baseline is the child process before the measured operation, and RSS is sampled during the operation.

| Operation | Baseline (KiB) | Peak before Step 4 (KiB) | Peak after Step 4 (KiB) | Peak after Step 4 (MiB) | Delta after Step 4 (KiB) |
|---|---:|---:|---:|---:|---:|
| open 50,000 | 2,320 | 244,896 | 108,528 | 106.0 | 106,208 |
| list 50,000 | 108,480 | 220,384 | 128,176 | 125.2 | 19,696 |
| batch add 1,000 | 107,888 | 310,448 | 151,456 | 147.9 | 43,568 |
| single add 1 | 108,480 | 312,240 | 141,200 | 137.9 | 32,720 |

Every measured operation is below the 153,600 KiB (150 MiB) target. Values vary by roughly a few hundred KiB between runs due to allocator behavior.

## Alternatives considered

- **Keep `ciborium::Value` and only tune batching:** rejected; the tree and duplicate full-manifest copies dominated peak RSS, and the measured intermediate work still exceeded 150 MiB on add operations.
- **Remove the reference decoder after switching:** rejected; retaining it behind a test/feature flag enables differential fuzzing without shipping it in the default binary.
- **Add an undo journal to avoid retaining old state:** rejected as more complex and not needed once the in-memory merge and validation costs were reduced.
- **Change the manifest encoding or chunking format to reduce size:** rejected; Step 4 allows no wire-format change and `FORMAT.md` remains normative.

## Security consequences

No format, cryptographic or authentication change: the same canonical CBOR bytes are accepted and produced, and golden vectors remain unchanged. Removing the generic value tree reduces transient plaintext copies and heap exposure; the direct plaintext buffer is still zeroized. `ciborium` remains in the dependency graph only for tests and the optional differential-fuzz reference feature, with the same published-audit status noted in `ARCHITECTURE.md`.

## Compatibility and tests

No migration or fixture change. `FORMAT.md` is unchanged. The differential target is recorded in `docs/FUZZING.md`; the ignored memory profile remains `phase2_tests::phase2_memory_profile_50k`.
