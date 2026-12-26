# ADR 0020: Orphan GC quarantines; permanent deletion is user-confirmed

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 7.1, 7.2, 7.3, 7.4 and 12

## Context

The draft let orphan GC unlink unreferenced blobs. A crash after a manifest commit, a bug, or a replayed older valid manifest can make valid blobs look unreferenced. Immediate unlink turns those situations into irreversible data loss. The format has no rollback protection, so GC classification is not proof that a blob is unwanted.

## Decision

- GC runs only after header HMAC and manifest AEAD verification and under the writer lock. A regular lowercase `blobs/<id>.blob` not referenced by the authenticated manifest is an orphan.
- GC never unlinks an orphan. It moves it by no-replace rename into an optional `quarantine/` directory in the same vault, named `<original id>.blob` or `<id>-<random>.blob` on collision, and fsyncs both directories. A non-directory/symlink quarantine, symlinks, directories, wrong-case names and unexpected entries are reported, never followed or recursively deleted.
- Quarantine is local-only: never part of a bundle/import, never referenced by the manifest, never listed as a vault item and never restored automatically. Quarantined blobs are still ciphertext.
- Permanent deletion of quarantine contents is a separate explicit operation requiring an unlocked, writable, authenticated session, the writer lock and user confirmation after showing entry count and bytes and stating that deletion is permanent. GC, unlock, lock, cancellation, bundle export and read-only mode never trigger or allow it.
- Explicit user-requested item deletion is itself confirmation to unlink that item's blobs after the manifest commit. If a crash leaves those blobs behind, later GC treats them as orphans and quarantines them rather than deleting them.
- Stale uncommitted temp/staging files matching Durgo's patterns are not committed blobs and may still be removed without purge confirmation.

## Alternatives considered

- **Keep immediate unlink:** rejected because rollback or a commit bug would cause permanent loss.
- **Delete quarantined blobs automatically after a retention period:** rejected; permanent deletion would not require user confirmation.
- **Never collect orphans:** rejected; storage would grow without bound.

## Security consequences

GC can no longer destroy valid data made orphan by rollback. Quarantine may retain deleted/rolled-back ciphertext and consume storage until purged, which users/UI must be told. It is not a backup and does not erase physical media; fsync only orders logical writes. Read-only vaults refuse quarantine/purge.

## Compatibility and tests

Adds only an optional vault directory, not a manifest/header/bundle byte change. Tests cover authenticated-only GC, move collisions, symlink/unexpected entries, crash during move, read-only refusal, confirmation cancel/accept for purge, and rollback making newer blobs orphan without deleting them. Phase 2 adds storage tests.
