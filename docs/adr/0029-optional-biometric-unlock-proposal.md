# 0029 — Optional Android biometric unlock (proposal)

- Status: Proposed; no code implemented
- Date: 2027-01-01
- Scope: Android shell only. No format, crypto or parsing-crate change.

## Context

The Android app currently unlocks with a password through the existing
`unlock_with_passphrase` FFI call. Users asked for optional fingerprint or
face unlock. The proposal must keep the vault readable by the existing format
and by every platform/CLI path using the password or 24 recovery words, use
strong biometrics only, avoid passkeys/cloud/Play Services, and keep all
biometric material on this device and out of backups.

## Decision (proposed)

- **Opt-in only.** Biometric unlock is off by default. It can be enabled only
  while the vault is unlocked and only after the user re-enters the current
  password. The password remains the primary credential; biometrics are never
  required to create, recover, export, change settings or erase the vault.
- **No wire-format change.** No slot, field or flag is added to
  `header.drg`, `manifest.drg`, bundles or the manifest. The existing
  passphrase slot remains the only authority for a password unlock. Biometric
  unlock is a local convenience that releases the current password to the
  existing `unlock_with_passphrase` FFI call, so the normal Argon2id KDF,
  header MAC, manifest verification and 256 MiB phone KDF budget/retry dialog
  still run unchanged.
- **What is protected and how.** On enrollment, the app generates one
  non-exportable Android Keystore AES-256-GCM key and encrypts the current
  password bytes with it:
  - Key generation uses
    `KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT | PURPOSE_DECRYPT)`,
    `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`,
    `setUserAuthenticationRequired(true)`,
    `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` (every use
    requires fresh strong-biometric authentication), and
    `setInvalidatedByBiometricEnrollment(true)`.
  - Where the device supports it, the key requests StrongBox and
    `setUnlockedDeviceRequired(true)`; failure to obtain those stronger
    properties is not silently downgraded to a weak biometric class. The
    UI reports whether the key is hardware-backed.
  - The ciphertext is a small local record in app-private, no-backup storage
    (`noBackupFilesDir`), with a random 96-bit GCM IV and AAD binding the app
    package, record version and the vault's random public vault ID. The
    password and key are never logged, never written elsewhere, and the
    plaintext password is zeroized in memory after the FFI call. The record
    is excluded from Android backup and device transfer by the existing
    `allowBackup=false` and data-extraction rules; Keystore keys are not
    backed up.
  - The app uses `BiometricPrompt` with
    `BiometricManager.Authenticators.BIOMETRIC_STRONG` only. It does not use
    `DEVICE_CREDENTIAL`, weak/face/fingerprint convenience classes, Android
    Credential Manager, passkeys, WebAuthn, Play Services or any network
    service.
- **Unlock flow.** On the unlock screen, if a valid local record and a strong
  biometric are available, show an optional biometric action. After a
  successful `BiometricPrompt`, decrypt the stored password in memory, call
  the existing `unlock_with_passphrase` FFI function, zeroize the plaintext
  immediately, and treat wrong-credential, read-only, cancellation and
  high-memory KDF results exactly like the password entry screen. The user
  can always choose "Use password instead"; failures never lock the user out.
- **Enrollment lifecycle and biometric changes.**
  - Changing the password, resetting it with recovery words, rotating the
    recovery key, importing/restoring a vault, or finding the stored password
    no longer opens the current header clears the local record and Keystore
    key; the user must re-enroll with the new password.
  - Enrolling a new fingerprint or face invalidates the Keystore key
    (`setInvalidatedByBiometricEnrollment(true)`). On
    `KeyPermanentlyInvalidatedException` the app deletes the record and key
    and falls back to the password screen, explaining that biometric unlock
    must be set up again. The same fallback applies if all biometrics are
    removed or the key is otherwise unusable.
  - A user cancellation or temporary `BiometricPrompt` lockout keeps the
    record for a later retry but never bypasses the prompt; the password
    screen remains available. An authentication failure does not delete the
    vault or recovery words.
  - Disabling biometric unlock deletes the record and Keystore key. Clearing
    app data, uninstalling the app or factory resetting the device destroys
    the key and record. If the vault directory is replaced, the vault-ID
    binding causes the old record to be discarded.
- **Password and recovery words still work.** Disabling biometrics, losing the
  sensor, expiring the key or restoring a vault elsewhere always leaves
  password unlock and the 24-word recovery reset intact. Recovery words are
  never stored for biometric use. An exported bundle contains no biometric
  material and opens normally with the password or recovery words elsewhere.

## FFI impact

No FFI change is required for the proposed flow: Android stores only the
Keystore-encrypted local record, and after biometric authentication calls the
existing `unlock_with_passphrase(vault_dir, password_bytes, ...)`. No Rust
crate, wire format, crypto primitive or parsing crate changes.

A future alternative could add FFI support for a Keystore-wrapped device key
that unwraps the MasterKey directly, avoiding a stored password copy. That
would add new FFI/crypto surface (and likely core support) even though it
could still avoid a wire-format change; it is out of scope for this proposal.

## Alternatives considered

- **Add a biometric key slot to the vault header:** rejected; changes the
  wire format and makes vaults device-bound, breaking portability/backups.
- **Store the MasterKey or slot key protected by Keystore:** rejected for this
  proposal because it requires a new device-key FFI/crypto path and binds the
  vault to one device; storing the password under a strong-biometric
  Keystore key reuses the reviewed unlock path and keeps the format portable.
- **Android app-level `BiometricPrompt` with `DEVICE_CREDENTIAL` or weak
  biometrics:** rejected; requirement is strong biometrics only, and the
  password already provides the fallback.
- **Passkeys/Credential Manager/cloud sync:** rejected; adds cloud/account
  dependencies and is not local-only.

## Security consequences and limits

- The convenience trades a device-bound, strong-biometric-gated encrypted
  copy of the password for faster unlock. Anyone who can pass strong
  biometric authentication on the unlocked device, or compromise the Android
  OS/Keystore while the user authenticates, can obtain the vault password;
  this is inherent to biometric unlock and is disabled by default.
- Biometrics are not a second factor and are not a recovery mechanism. Losing
  the device or biometrics never affects password or recovery-word access.
- Install-time backup exclusion plus Keystore non-exportability keeps the
  record off backups and other devices; a restored app has no usable record.
- No new dependency on Google Play services or the network is introduced.

## Migration and fixture impact

None. No `FORMAT.md`, fixture, test-vector, domain string or crate change is
part of this proposal. Implementation would need Android UI/Keystore tests,
including key invalidation after biometric enrollment, backup exclusion,
password/recovery fallback and no-plaintext-password-on-disk checks.
