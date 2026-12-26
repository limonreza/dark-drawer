# ADR 0022: Realistic item limit, batched manifest commits and a 50,000-item benchmark

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 3, 6.3, 6.6, 7.2, 11 and 12

## Context

`MAX_ITEMS = 500,000` was not realistic even as a format limit. Ordinary item records, before adding many chunks, consume enough CBOR that the 64 MiB manifest cap binds far above a practical count. In addition, rewriting, encrypting, fsyncing and renaming the complete manifest after every imported item causes quadratic serialization work and one durable header-sized commit per file.

## Decision

- `MAX_ITEMS = 150,000` is the format limit. `MAX_FOLDERS = 100,000`, the 64 MiB manifest cap, per-item chunk limits and all other limits are unchanged and must all be satisfied; 150,000 is not an entitlement to exceed the byte cap. The application enforces its own 50,000-item cap until benchmarks justify raising it, up to the 150,000 format limit.
- A manifest commit may reflect a whole batch of item/folder changes, and `generation` increments once per committed batch, not once per changed item. Bulk mutations must use batched manifest commits: stage/verify the batch's new blobs, commit one new manifest for the batch, then unlink that batch's deleted blobs.
- Batch size is implementation policy constrained by the format limits. The default target is up to 1,000 changes, closing before canonical manifest plaintext exceeds 16 MiB or staged new blob bytes exceed 8 GiB, whichever comes first; a batch always contains one independently valid change. These budgets may be tuned from benchmark results.
- Each batch commit is its own atomic linearization point. Multi-batch operations are not all-or-nothing: earlier committed batches remain if a later batch fails/cancels/locks; callers and UI must report how many items/folders were already committed. Uncommitted staged blobs are cleaned up or, after a crash, later quarantined by GC. A bundle imported as a whole new vault still commits once.
- Before Phase 2 freeze, benchmark manifests with 50,000 items (application cap) and 150,000 items (format limit, if records fit within 64 MiB) on a named reference machine: full unlock/decode/validate, list, one 1,000-change batch commit, and one single-item commit. Record wall time, peak RSS and manifest bytes in an ADR; assert bulk runs actually batch (one rename/generation increment per batch) and never rewrite/fsync per existing item. Set CI performance budgets and any justified application cap between 50,000 and 150,000 from the recorded baseline.

## Alternatives considered

- **Keep 500,000:** rejected as an unrealistic promise that cannot fit typical manifests within 64 MiB.
- **Keep per-item commits:** rejected due to quadratic cost, fsync amplification and slow progress.
- **One giant all-or-nothing import:** rejected because staging and memory become unbounded and cancellation loses all progress.

## Security consequences

Batching changes user-visible atomicity: a partially completed bulk import is possible after failure/cancel, but every committed batch is intact and reported. It does not weaken per-item authentication or header/manifest integrity. The item cap bounds hostile manifest size and validation work. The 16 MiB/8 GiB targets are resource policy, not cryptographic limits.

## Compatibility and tests

The schema and byte layout do not change; only the item limit, application cap and required behavior change. Tests cover generation increment per batch, batch rollover at count/size targets, partial completion reporting, no per-item commit on bulk import, single-commit bundle import, enforcement of the application cap below the format cap, and both the 50,000-item and 150,000-item benchmarks recorded before Phase 2 freeze. Phase 2 adds manifest/storage tests.
