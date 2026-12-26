# ADR 0023: Automatic renaming for duplicate folder/item names

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 6.3, 6.4 and 6.5

## Context

The manifest requires sibling folder names to be unique and item names within a folder to be unique, and permits an item and folder to share a name. It did not define what happens when an import/move/add supplies a duplicate, or when an exporter has to put both namespaces into one filesystem directory.

## Decision

Adding, importing, moving or explicitly renaming into an occupied name keeps the existing entry unchanged and automatically renames the incoming/renamed entry. Inside the vault, folders (same parent) and items (same folder) are separate namespaces.

Allocation: if the wanted name is free, keep it. Otherwise try `n = 2, 3, ...` and form the suffix `space + "(" + decimal(n) + ")"` (never truncated, no leading zeros). For folders, append the suffix to the longest whole-Unicode-scalar prefix of the wanted name that keeps the UTF-8 name at or below 255 bytes. For items, find the last `.` that is neither the first nor the final code point of the wanted name; that dot starts the extension. When `suffix + extension` fits in 255 bytes, insert the suffix before it and shorten only the preceding stem on a Unicode-scalar boundary so the whole name fits. If there is no such extension separator, or the suffix plus extension alone exceeds 255 bytes, apply the append-only rule to the whole wanted name. The allocator never repairs an invalid wanted name (for example `.` or `..`) and never parses existing numeric suffixes; `photo.jpg (2)` or `photo (2).jpg` is an ordinary folder/item name. Search terminates within occupied count + 2 attempts.

Comparison is exact code points: no NFC/NFD normalization or case folding. Truncation uses scalar boundaries, never bytes. On export, folders and items share one destination namespace: process folders with the current parent in manifest order, then that folder's items in manifest order (using the folder/item suffix placement above), and treat a name as occupied if already emitted or colliding under the destination filesystem's own case/normalization rules. Report every automatic rename.

## Alternatives considered

- **Reject duplicate names on import:** rejected; hostile/bad UX for common camera filenames and repeated exports.
- **Overwrite existing vault entries:** rejected; data loss.
- **Random suffix:** rejected; non-deterministic, harder to explain and test.
- **Append-only suffix for items too:** rejected; preserving a conventional extension is more useful to users for media files, while folder names have no extension semantics.

## Security consequences

Prevents silent overwrites and cross-namespace collisions on export while preserving existing manifest names. No normalization is applied, so canonically equivalent Unicode names remain distinct inside Durgo; the exporter must still check the destination filesystem's actual collision rules. Very long names may be truncated on a scalar boundary only.

## Compatibility and tests

No wire change; name validation adds rejection of `.` and `..` under ADR 0019. Tests cover first/repeated conflicts, occupied generated names, caller order, invalid wanted names, folder suffix at the end, item suffix before the last extension (`photo (2).jpg`, `photo.tar (2).gz`, `.hidden (2)`, `photo. (2)`), 255-byte ASCII and multibyte truncation, suffix+extension overflow fallback, no normalization/case folding, item+folder sharing in the manifest, and shared-namespace export with case-insensitive destination behavior. Phase 2 adds manifest/export tests.
