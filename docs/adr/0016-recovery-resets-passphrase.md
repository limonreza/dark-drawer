# ADR 0016: Recovery key can set a new passphrase

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 4.2, 4.4, 10, 11 and 12

## Context

The recovery key exists so the user can get back into a vault after forgetting the passphrase. Previously v1 only described changing the passphrase while supplying the old passphrase. That made the recovery key useful for reading/exporting but unable to restore normal passphrase access without a future full re-key.

## Decision

A valid recovery key alone may set a new passphrase for the vault. The operation:

1. verifies the recovery slot and unwraps `MasterKey`, then verifies `HeaderMAC`; it never asks for or derives from the old passphrase;
2. is refused while the vault is read-only for any reason;
3. builds a new passphrase slot with a fresh random slot ID, 16-byte salt and 24-byte nonce and the default Argon2id parameters; the new passphrase must meet section 2.5;
4. removes the existing passphrase slot, keeps the recovery slot byte-for-byte, recomputes `HeaderMAC` and commits only the header atomically;
5. never rewrites the manifest, FileKeys, chunks, thumbnails or `generation`.

The UI warns before/after the operation that the old passphrase no longer opens the current header, but old header copies, snapshots and old bundles still accept it. The existing recovery key still opens the current vault.

## Alternatives considered

- **Keep the old passphrase slot as well:** rejected; that would preserve access by a possibly forgotten/compromised passphrase in the current header and violate the single-passphrase-slot rule.
- **Require the old passphrase:** rejected; it defeats recovery after a forgotten passphrase.
- **Full re-encryption:** out of scope for v1; required if old copies must be revoked.

## Security consequences

The recovery key is a full vault credential and can replace the passphrase. Anyone holding it can reset the passphrase. Header-only rewrites cannot revoke old header copies or old bundles; only a new vault/full re-encryption could. No new cryptographic primitive or domain string is introduced.

## Compatibility and tests

This is a header-only operation using existing slot formats and AAD. Golden vectors cover the reset header, acceptance of the new passphrase, rejection of the old passphrase by the new header, and continued acceptance of the old header by the old passphrase. Phase 1 adds the header tests.
