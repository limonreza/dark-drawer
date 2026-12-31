# Phase 2 fuzzing results

- Date: 2026-12-28
- Scope: the nine Phase 2 `cargo-fuzz` targets in `fuzz/` (`header`, `slot`,
  `manifest_envelope`, `manifest_cbor`, `bundle_archive`, `bundle_part`,
  `bundle_folder`, `chunk_range`, `passphrase_nfc`), plus the Step 4
  differential target `manifest_cbor_diff`.
- Toolchain: `cargo +nightly fuzz` with `libfuzzer-sys =0.4.13`.
- Host: Apple M4 Mac mini (arm64, macOS), same provisional reference host as
  ADR 0024.
- Run shape: all nine targets were built and then ran in parallel for 610
  seconds each with `-max_total_time=610 -print_final_stats=1
  -print_coverage=1`. Each target started from the repository seeds plus the
  expanded corpus retained from the earlier Phase 2 fuzz runs.
- Result: all nine processes exited `0`; the artifact directory was empty (no
  crashes, hangs, OOMs, or other artifacts).

## Coverage and executions

Coverage is libFuzzer's merged edge/feature counters (`cov` / `ft`) as printed
in the final status line. The baseline is the earlier Phase 2 run before the
Step 3 target/seed fixes.

| Target | Baseline cov / ft | Updated cov / ft | Executions in 610 s (updated) | Corpus (files / bytes) |
|---|---:|---:|---:|---:|
| `header` | 231 / 326 | 355 / 535 | 40,569,485 | 68 / 18Kb |
| `slot` | 121 / 167 | 173 / 246 | 43,915,151 | 34 / 1,722b |
| `manifest_envelope` | 399 / 584 | 399 / 584 | 27,263,918 | 17 / 10,079b |
| `manifest_cbor` | 1450 / 5294 | 1452 / 5317 | 16,099,112 | 970 / 176Kb |
| `bundle_archive` | 168 / 265 | 172 / 269 | 43,497,280 | 34 / 24Kb |
| `bundle_part` | 226 / 419 | 296 / 899 | 4,017,258 | 122 / 89Kb |
| `bundle_folder` | 102 / 110 | 678 / 1370 | 804,498 | 142 / 55Kb |
| `chunk_range` | 58 / 58 | 512 / 654 | 17,078,934 | 37 / 2,069b |
| `passphrase_nfc` | 676 / 3815 | 677 / 3843 | 25,979,961 | 534 / 217Kb |

The two previously trivial targets improved most:

- `bundle_folder` was previously a small wrapper around folder source open.
  It now builds temporary folder-bundle layouts from fuzz bytes and exercises
  valid full and empty layouts, missing header/manifest/expected blobs, extra
  entries, wrong-case blob names, symlinks, nested blob directories, broken
  headers and malformed manifests through `FolderBundleSource` and the quick
  verification path. Repository seeds were replaced with fixture-derived
  layouts covering those cases.
- `chunk_range` previously only exercised range arithmetic. It now exercises
  range validation, `seal_chunk` / `open_chunk` / `open_chunk_range`, valid and
  invalid offsets/lengths, wrong keys, wrong file/chunk IDs, wrong final flag,
  wrong plaintext length, blob hash mismatch and authentication failure.
  Repository seeds cover zero-size, minimum/maximum plaintext, multiple chunks
  and oversize chunk metadata.

## Differential manifest CBOR fuzzing (Step 4)

`manifest_cbor_diff` enables the optional `reference-decoder` feature on
`vault-core` and compares the direct strict canonical codec with the retained
`ciborium` reference decoder (ADR 0025). For each input it requires matching
accept/reject results, identical error variants, identical decoded manifests
and byte-identical canonical re-encoding.

- Date: 2026-12-29
- Command: `cargo +nightly fuzz run manifest_cbor_diff <corpus> -- -artifact_prefix=<dir>/`
- Result: 6,353,744 executions in 241 seconds, 0 artifacts, 1,390 corpus files.
- Three pre-check divergences for malformed/noncanonical newer-schema inputs
  were fixed during the campaign before this clean run. No wire-format change
  was made; golden vectors and the full test suite pass unchanged.

## Other target notes

Other targets inspected and updated where coverage was dominated by
unexercised public methods or unseeded branches:

- `bundle_part`: added split/reordered/duplicated/missing part assembly cases
  and added pair/duplicate seeds.
- `slot` and `header`: accessors and `to_bytes` / parse round-trips now run on
  accepted fuzz inputs, exercising the encode path as well as parsing.
- `manifest_envelope`, `manifest_cbor`, `bundle_archive` and
  `passphrase_nfc`: target bodies already cover their production entry points
  and remain bounded; their corpora were kept and continued from the earlier
  run. `manifest_cbor` and `passphrase_nfc` gained a small amount of continued
  coverage in this run.

## Commands

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo +nightly fuzz build
for t in header slot manifest_envelope manifest_cbor bundle_archive \
         bundle_part bundle_folder chunk_range passphrase_nfc; do
  cargo +nightly fuzz run "$t" "$CORPUS/$t" -- \
    -max_total_time=610 -print_final_stats=1 -print_coverage=1 \
    -artifact_prefix="$ARTIFACTS/$t-"
done
# Step 4 differential decoder target
cargo +nightly fuzz run manifest_cbor_diff "$CORPUS/manifest_cbor_diff" -- \
  -artifact_prefix="$ARTIFACTS/manifest_cbor_diff-"
```

Repository seeds live in `fuzz/seeds/<target>/`; they are derived from the
Phase 1/2 test fixtures and synthetic parser inputs, never personal media.


## Phase 3 media targets

Phase 3 adds `media_detect`, `jpeg`, `png`, `webp`, `isobmff`, `mp3_tags` and
`mp3_frames` under `fuzz/fuzz_targets/`, with seed corpora derived from the
synthetic fixtures under `crates/vault-media/tests/fixtures/` (never personal
media). The targets wrap fuzz bytes into minimal format headers where needed,
call `vault_media::prepare` in Mode A and assert that any accepted output
passes `validate_scrubbed_image` / `validate_clean_isobmff` /
`validate_clean_mp3`.

### Full Phase 3 campaign

- Date: 2026-12-31
- Toolchain: `cargo +nightly fuzz` with `libfuzzer-sys =0.4.13`.
- Run shape: all seven targets ran in parallel for 610 seconds each
  (`-max_total_time=610 -print_final_stats=1`), starting from copies of the
  repository seeds.
- Result: all seven processes exited `0`; no crashes, hangs, OOMs or other
  artifacts were produced. No code changes or regression tests were needed
  after the run.

| Target | Executed units in 611 s | Avg exec/s | New corpus units | Peak RSS |
|---|---:|---:|---:|---:|
| `media_detect` | 4,726,681 | 7,735 | 5,023 | 550 MiB |
| `jpeg` | 3,623,180 | 5,929 | 6,373 | 506 MiB |
| `png` | 5,380,819 | 8,806 | 762 | 481 MiB |
| `webp` | 5,614,180 | 9,188 | 664 | 527 MiB |
| `isobmff` | 20,739,710 | 33,943 | 872 | 868 MiB |
| `mp3_tags` | 20,488,193 | 33,532 | 533 | 419 MiB |
| `mp3_frames` | 19,086,437 | 31,238 | 962 | 435 MiB |

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo +nightly fuzz build
for t in media_detect jpeg png webp isobmff mp3_tags mp3_frames; do
  cargo +nightly fuzz run "$t" "$CORPUS/$t" -- \
    -max_total_time=610 -print_final_stats=1 -artifact_prefix="$ARTIFACTS/$t-"
done
```
