#![allow(clippy::unwrap_used)]

use tempfile::TempDir;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::session::{Credential, UnlockedVault};

const PASS: &[u8] = b"correct horse battery staple";

#[test]
fn kdf_memory_budget_refusal_and_recovery_exemption() {
    let dir: TempDir = tempfile::Builder::new()
        .prefix("drgo-p4-")
        .tempdir()
        .unwrap();
    let vault_path = dir.path().join("vault");
    let created =
        UnlockedVault::create_vault(&vault_path, PASS, |_| true, true, &CancellationToken::new())
            .unwrap()
            .unwrap();
    created.lock();
    drop(created);

    let cancel = CancellationToken::new();
    // The default passphrase slot is 64 MiB, so a 1 MiB budget refuses before
    // attempting the KDF.
    assert_eq!(
        UnlockedVault::open_vault_with_kdf_budget(
            &vault_path,
            Credential::Passphrase(PASS),
            Some(1024),
            &cancel,
        )
        .unwrap_err(),
        VaultError::KdfMemoryExceeded
    );

    let exact = UnlockedVault::open_vault_with_kdf_budget(
        &vault_path,
        Credential::Passphrase(PASS),
        Some(64 * 1024),
        &cancel,
    )
    .unwrap();
    exact.lock();
    drop(exact);

    let unrestricted = UnlockedVault::open_vault_with_kdf_budget(
        &vault_path,
        Credential::Passphrase(PASS),
        None,
        &cancel,
    )
    .unwrap();
    unrestricted.lock();
    drop(unrestricted);

    // Recovery unlocks use HKDF, not Argon2, so the memory budget does not
    // apply. A wrong recovery key still returns the normal credential error.
    assert_eq!(
        UnlockedVault::open_vault_with_kdf_budget(
            &vault_path,
            Credential::Recovery(b"not a valid recovery phrase"),
            Some(1),
            &cancel,
        )
        .unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
}
