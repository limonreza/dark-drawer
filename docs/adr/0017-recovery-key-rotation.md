# ADR 0017: Recovery key rotation

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 4.2, 4.4, 10, 11 and 12

## Context

Users need to replace a recovery key that is lost, exposed or simply old. v1 has one recovery slot in the header; replacing it is a header rewrite that keeps `MasterKey` and all encrypted content unchanged.

## Decision

Either a current passphrase or the current recovery key may authorize recovery-key rotation after a successful unwrap, `HeaderMAC` verification and read-only check.

Rotation:

1. generates fresh 256-bit recovery entropy and a new 24-word English BIP39 mnemonic;
2. builds a new recovery slot with a fresh random slot ID, 16-byte salt and 24-byte nonce, removes the old recovery slot and keeps the passphrase slot byte-for-byte;
3. displays the new mnemonic once and requires confirmation of several words **before** committing the new header; cancellation or failed confirmation leaves the old header and old recovery key in place;
4. recomputes `HeaderMAC`, commits only the header atomically, and never rewrites the manifest, FileKeys, chunks, thumbnails or `generation`.

The old recovery key no longer opens the new current header, but old header copies/snapshots and old bundles still open with it. The current passphrase still opens the current vault. Rotation is not a full re-encryption.

## Alternatives considered

- **Require the old recovery key to rotate:** rejected; a user who lost the old key but still knows the passphrase must be able to rotate.
- **Rewrap the same recovery entropy in a new slot:** rejected; it would not replace a compromised key.
- **Re-encrypt everything:** out of scope for v1 and cannot revoke old bundles anyway.

## Security consequences

Any current credential can rotate the recovery key; this is consistent with credentials being full vault access. If the old recovery key was compromised, the attacker may already have read data and can use old header copies after rotation. If the new mnemonic is lost and the passphrase is also forgotten, the vault is unrecoverable. The new slot's freshness and confirmation-before-commit are required to avoid replacing a working recovery key with an unconfirmed one.

## Compatibility and tests

Existing recovery slot encoding, AAD and `drgv1/slot/recovery-kek` are reused. Golden vectors cover the rotated header, new-key acceptance, old-key rejection by the new header, passphrase-slot byte identity, old-header acceptance with the old key and cancel-before-commit. Phase 1 adds these header tests.
