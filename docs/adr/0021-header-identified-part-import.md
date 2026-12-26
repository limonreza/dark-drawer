# ADR 0021: Split-part import uses user-selected files identified by header

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 8.3, 8.4 and 11

## Context

The draft expected parts in one directory with exact generated filenames and found siblings by scanning that directory. File pickers and share sheets often hand over selected files individually, users rename files, storage providers rename downloads, and sandboxed platforms may not allow directory scanning. A filename is attacker-controlled and must not identify or authorize a part.

## Decision

- Export keeps generating the conventional part filenames.
- Import and verify receive an explicit set of user-selected part files. Each file is identified only by reading its own 90-byte `0x04` header; filename, extension, path, selection position and sibling directory contents are not used. There is no sibling scan.
- Every selected file must have a supported header, `payload_len > 0` and exact length `90 + payload_len`. Non-parts, malformed/truncated/trailing-data files and newer versions are reported and abort the operation with the appropriate message.
- Valid selected parts must agree on `bundle_id`, `part_count` and `archive_total_len`, with exactly one part for every index `0..part_count-1`. Missing indices, duplicates (even byte-identical), out-of-range indices (`part_index >= part_count`), mixed bundles and damaged hashes/offsets are reported; the user is asked to import different bundles separately. Part 0 may be missing for reporting but archive parsing waits until it is supplied.
- Header fields are untrusted until full cryptographic verification. A forged header cannot authorize reads outside its own selected file; contiguity, payload hashes, archive framing, header HMAC, manifest AEAD and blob AEAD still enforce authenticity.

## Alternatives considered

- **Require exact filenames:** rejected; renamed but valid parts would be rejected and untrusted names would control import.
- **Scan the directory for the remaining parts:** rejected; poor fit for file pickers/sandboxes and can select unintended files.
- **Ignore unrelated selected files:** rejected; silently importing a subset hides selection errors. Report all conflicts instead.

## Security consequences

Filenames lose all authority and the importer reads only explicitly selected files. Renaming a part cannot redirect import or bypass checks. A valid part set can still be replayed as an older rollback; this ADR does not change freshness limits.

## Compatibility and tests

Part bytes and export naming do not change; only how import/verify finds parts changes. Tests cover renamed parts, conventional names with invalid headers, mixed bundles, duplicate/missing indices, `part_index >= part_count` out-of-range indices, non-part selections, trailing bytes and a spy proving no sibling directory listing occurs. Phase 2 adds bundle tests.
