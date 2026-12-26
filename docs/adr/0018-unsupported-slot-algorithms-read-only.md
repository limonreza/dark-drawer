# ADR 0018: Unsupported slot algorithms disable only that slot and make the vault read-only

- Status: Accepted
- Date: 2026-12-26
- Amends: `FORMAT.md` sections 4.2, 4.4, 9, 10 and 11

## Context

The draft was inconsistent. Section 4.2 treated a known passphrase/recovery slot with an unknown KDF or AEAD identifier as a malformed header, while section 10 allowed another known slot to be tried and described unknown algorithms on another slot as making the vault read-only. A newer app version may add a slot algorithm without changing the slot count or invalidating other credentials.

## Decision

- A passphrase/recovery slot with any KDF/AEAD pair other than its supported v1 pair is **disabled**, not malformed. It is structurally skipped using bounded length fields, never passed to a KDF or AEAD, preserved byte-for-byte and covered by the header HMAC. Unknown slot types are handled the same way.
- A slot is counted as passphrase or recovery by its `slot_type` even when its algorithm pair is unsupported. The v1 rule still requires exactly one slot of each type; duplicates or a missing type are malformed.
- An enabled passphrase slot with out-of-range Argon2id parameters, or any enabled slot whose lengths/parameter count do not match its supported row, remains malformed and is rejected before allocation or derivation.
- If any disabled slot or unknown slot type is present, an enabled credential may still unlock and verify `HeaderMAC`; read, export and full verify are allowed when all needed algorithms are known, but the vault is **read-only**. Every mutation is refused, including import, delete, rename, passphrase change/reset, recovery rotation, thumbnail write, GC quarantine/purge and any manifest/header write.

## Alternatives considered

- **Reject the whole header as malformed:** blocks access with an older app and gives a misleading damage message; also prevents treating another known slot as usable for read-only access.
- **Ignore unsupported slots and allow writes:** rejected; a write could drop, reorder or silently reinterpret bytes the current app does not understand.
- **Attempt unknown KDFs with envelope heuristics:** rejected; unknown parameters must not drive allocation or crypto.

## Security consequences

No unknown algorithm is ever executed. An attacker can only cause a denial of service or read-only state, not gain a default algorithm. Read-only mode prevents loss of slot data. A vault whose credential slots are all disabled is unusable until the app is updated. This policy does not grant access when an unknown header algorithm is needed to verify the header or read the manifest.

## Compatibility and tests

No wire bytes change. Tests cover one disabled slot with the other enabled, unknown slot types, read-only mutation refusals, malformed enabled-slot parameters, and all-credentials-disabled. Phase 1 adds header tests; Phase 2 adds read-only operation tests.
