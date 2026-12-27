# ADR 0024: Phase 2 scale benchmark baseline and provisional CI budgets

- Status: Accepted (baseline provisional until the reference/CI machine is confirmed)
- Date: 2026-12-27
- Implements: `FORMAT.md` section 11 and ADR 0022 (D22)

## Context

ADR 0022 and `FORMAT.md` section 11 require a recorded baseline for vaults with 50,000 items (application cap) and 150,000 items (format cap) before the Phase 2 freeze, including full unlock/decode/validate, listing, one 1,000-change batched addition and one single-item commit, with wall time, peak RSS, manifest bytes and batching counters. The run must prove that bulk import uses batched manifest commits and does not rewrite/fsync the manifest once per existing or new item.

## Recorded run

- Date: 2026-12-27
- Machine: Apple M4 Mac mini, 16 GiB RAM, arm64, macOS Darwin 27.3.0 (provisional reference host; project confirmation of the reference/CI machine remains an open item).
- Toolchain: Rust 1.95.0, release profile.
- Command: `cargo test --release --lib phase2_scale_benchmarks -- --ignored --nocapture`
- Fixture shape: synthetic manifest with 100 top-level folders, one small single-chunk item per record (mixed folder assignment), a PNG thumbnail on every 100th item; all records fit under `MAX_MANIFEST_BYTES`.
- The batch scenario starts from `total - 1,000` items and adds 1,000 items in one `import_items` call with the default `BatchPolicy` (1,000 changes, 16 MiB per-batch manifest growth, 8 GiB staged blobs). The single scenario starts from `total - 1` items and adds one item. Unlock includes Argon2id passphrase derivation with production default parameters.

| Items | Manifest file bytes (batch / single) | 1,000-change batch | Full unlock/decode/validate | List | Single-item commit | Peak RSS | Batch commits / generation | Single commits |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50,000 | 9,431,272 / 9,430,140 | 9,804 ms | 202 ms | 1 ms | 218 ms | 527,904 KiB (515 MiB) | 1 / +1 | 1 |
| 150,000 | 28,356,274 / 28,356,141 | 11,913 ms | 497 ms | 4 ms | 629 ms | 1,222,976 KiB (1,194 MiB) | 1 / +1 | 1 |

The test asserts one manifest commit and one generation increment for the 1,000-change batch, one manifest commit for the single-item commit, and that `manifest.drg` stays below the format limit. During the run an earlier budget interpretation compared the 16 MiB manifest target against the absolute manifest size, which forced one commit per item at 150,000 items (manifest ~28 MiB); the implementation now applies the 16 MiB target to canonical manifest plaintext growth within the batch, matching the batching requirement and the intended resource policy. No per-item manifest rewrite/fsync occurs.

## Decision

- Record the table above as the initial Phase 2 baseline. The 150,000-item format limit is usable within the 64 MiB manifest cap on this class of machine, but the application cap remains **50,000** until the reference/CI machine is confirmed and the provisional budgets below are validated there. Raising the cap is a separate product decision.
- Provisional CI budgets on the confirmed reference class (maximum, release build): for 50,000 items, unlock <= 1 s, list <= 100 ms, 1,000-change batch <= 20 s, single-item commit <= 1 s, peak RSS <= 1 GiB; for 150,000 items, unlock <= 2 s, list <= 100 ms, 1,000-change batch <= 25 s, single-item commit <= 1.5 s, peak RSS <= 2 GiB. A per-item manifest commit (batch commits > 1 for a 1,000-change request) is a hard failure regardless of wall time.
- Re-run the benchmark and revisit these budgets when the reference machine is formally named or hardware changes materially.

## Alternatives considered

- **Skip the 150,000-item run:** rejected; `FORMAT.md` section 11 requires both sizes before Phase 2 freeze.
- **Raise the application cap immediately:** rejected; one provisional host is not enough to commit to a higher cap without confirmed reference hardware and CI validation.
- **Measure only the batch commit, excluding staging:** rejected; the recorded wall time covers the whole import call (staging, encryption, blob fsyncs, manifest commit), which is what users observe.

## Security consequences

No format or cryptographic change. Batching at the format limit bounds memory and manifest rewrites; the 16 MiB target limits manifest growth per batch rather than refusing an already-large valid manifest, so a 28 MiB manifest can still receive a 1,000-item batch without degenerating to per-item commits. Peak RSS is dominated by the typed manifest, CBOR `Value` tree and validation sets (roughly 1.2 GiB for 150,000 items in this build), which CI budgets keep visible.

## Compatibility and tests

No wire change. The benchmark is the ignored `phase2_tests::phase2_scale_benchmarks` test and the assertions are part of the repository. The measurement uses project-generated synthetic records only; no personal media is involved.
