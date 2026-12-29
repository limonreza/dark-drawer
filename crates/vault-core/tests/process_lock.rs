#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::manifest::schema::Manifest;
use vault_core::manifest::{manifest_to_cbor_bytes, seal_manifest_file};
use vault_core::session::{Credential, UnlockedVault};
use zeroize::Zeroizing;

const PHASE1_FIXTURE: &str = include_str!("fixtures/phase1/vectors.txt");

fn fixture_bytes(key: &str) -> Vec<u8> {
    let value = PHASE1_FIXTURE
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
        .unwrap();
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn passphrase() -> Vec<u8> {
    fixture_bytes("passphrase_nfc")
}

fn write_fixture_vault(root: &Path) -> std::path::PathBuf {
    let vault_dir = root.join("vault");
    fs::create_dir(&vault_dir).unwrap();
    fs::create_dir(vault_dir.join("blobs")).unwrap();
    let header = fixture_bytes("header.bytes");
    let master_key: [u8; 32] = fixture_bytes("master_key").try_into().unwrap();
    let vault_id: [u8; 16] = fixture_bytes("vault_id").try_into().unwrap();
    let manifest = Manifest {
        schema_version: 1,
        generation: 1,
        folders: Vec::new(),
        items: Vec::new(),
    };
    let cbor = manifest_to_cbor_bytes(&manifest).unwrap();
    let sealed = seal_manifest_file(Zeroizing::new(cbor), &vault_id, &master_key).unwrap();
    fs::write(vault_dir.join("header.drg"), header).unwrap();
    fs::write(vault_dir.join("manifest.drg"), sealed).unwrap();
    vault_dir
}

#[test]
fn child_holds_lock() {
    let Ok(vault_dir) = std::env::var("DRGO_LOCK_CHILD_VAULT") else {
        return;
    };
    let ready = std::env::var("DRGO_LOCK_CHILD_READY").unwrap();
    let pass = passphrase();
    let vault = UnlockedVault::open_vault(
        Path::new(&vault_dir),
        Credential::Passphrase(&pass),
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(vault.generation().unwrap(), 1);
    fs::write(&ready, b"locked").unwrap();
    // Hold the writer lock until the parent kills this process.
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn second_process_sees_busy_and_lock_releases_on_exit() {
    let temp = TempDir::new().unwrap();
    let vault_dir = write_fixture_vault(temp.path());
    let header_before = fs::read(vault_dir.join("header.drg")).unwrap();
    let manifest_before = fs::read(vault_dir.join("manifest.drg")).unwrap();
    let ready = temp.path().join("child-ready");

    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--exact", "child_holds_lock", "--nocapture"])
        .env("DRGO_LOCK_CHILD_VAULT", &vault_dir)
        .env("DRGO_LOCK_CHILD_READY", &ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("child exited early: {status}");
        }
        assert!(Instant::now() < deadline, "child did not acquire the lock");
        std::thread::sleep(Duration::from_millis(20));
    }

    // A second process (this test process) is refused without modifying files.
    let pass = passphrase();
    let result = UnlockedVault::open_vault(
        &vault_dir,
        Credential::Passphrase(&pass),
        &CancellationToken::new(),
    );
    assert!(matches!(result, Err(VaultError::VaultBusy)));
    assert_eq!(
        fs::read(vault_dir.join("header.drg")).unwrap(),
        header_before
    );
    assert_eq!(
        fs::read(vault_dir.join("manifest.drg")).unwrap(),
        manifest_before
    );

    // Killing the lock holder releases the OS lock; the vault opens normally.
    child.kill().unwrap();
    let _ = child.wait().unwrap();
    let vault = UnlockedVault::open_vault(
        &vault_dir,
        Credential::Passphrase(&pass),
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(vault.generation().unwrap(), 1);
}
