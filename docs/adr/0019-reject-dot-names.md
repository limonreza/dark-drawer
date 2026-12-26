# ADR 0019: Reject `.` and `..` as folder and item names

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` section 6.3

## Context

Manifest names already reject `/`, `\`, NUL and control characters, but `.` and `..` were allowed. Those exact names are directory traversal components on every supported filesystem and make safe export ambiguous.

## Decision

A folder or item name equal to exactly `.` or exactly `..` (two ASCII dot code points) is invalid. All other names permitted by the existing rules, including `.hidden`, `...`, `..photo` and `file.`, are unaffected. Validation happens before automatic renaming; automatic renaming never has to repair an invalid wanted name and its appended suffix cannot produce `.` or `..`.

## Alternatives considered

- **Sanitize on export:** rejected; the manifest would still hold a dangerous name and different exporters might sanitize differently.
- **Rename silently on import:** rejected; the user-facing name should not be changed merely because it is unsafe on disk.
- **Reject every name containing dots or leading dots:** rejected as unnecessarily breaking normal hidden-file names.

## Security consequences

Removes a class of path-traversal names at the format boundary, defense in depth beyond the exporter's path checks. It does not replace checks for separators, drive prefixes or symlinks.

## Compatibility and tests

Manifests containing `.` or `..` are rejected. Golden/negative fixtures cover both folder and item names for `.`, `..` and allowed dot-containing alternatives. No byte-layout change; Phase 2 vectors cover this rule.
