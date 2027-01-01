#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use vault_ffi::{
    BundleFormat, BundleKindInfo, BundleSourceInput, CancelToken, FfiError, ImportPolicy,
    MediaKind, Progress, ProgressListener, ProgressPhase, RecoveryConfirmer, ScrubStatus,
    ThumbnailFormat, VaultCredential, create_vault, import_bundle, unlock_with_passphrase,
    unlock_with_recovery_key, verify_bundle_full, verify_bundle_quick,
};

const PASS: &[u8] = b"correct horse battery staple";
const NEW_PASS: &[u8] = b"another correct battery staple";

#[derive(Debug)]
struct Confirmer {
    answer: bool,
    seen: Mutex<Vec<Vec<u8>>>,
}

impl Confirmer {
    fn yes() -> Arc<Self> {
        Arc::new(Self {
            answer: true,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn no() -> Arc<Self> {
        Arc::new(Self {
            answer: false,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn mnemonic(&self) -> String {
        let seen = self.seen.lock().unwrap();
        String::from_utf8(seen.last().unwrap().clone()).unwrap()
    }
}

impl RecoveryConfirmer for Confirmer {
    fn confirm_recovery_key(&self, mnemonic: Vec<u8>) -> Result<bool, FfiError> {
        self.seen.lock().unwrap().push(mnemonic);
        Ok(self.answer)
    }
}

#[derive(Debug, Default)]
struct Collector {
    events: Mutex<Vec<Progress>>,
}

impl ProgressListener for Collector {
    fn on_progress(&self, progress: Progress) -> Result<(), FfiError> {
        self.events.lock().unwrap().push(progress);
        Ok(())
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vault-media/tests/fixtures")
        .join(name)
}

fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("drgo-ffi-")
        .tempdir()
        .unwrap()
}

fn new_vault(dir: &TempDir) -> (PathBuf, Arc<vault_ffi::Vault>, Arc<Confirmer>) {
    let vault_dir = dir.path().join("vault");
    let confirmer = Confirmer::yes();
    let vault = create_vault(
        vault_dir.to_string_lossy().into_owned(),
        PASS.to_vec(),
        confirmer.clone(),
        None,
        None,
    )
    .unwrap();
    (vault_dir, vault, confirmer)
}

#[test]
fn create_import_range_thumbnail_export_verify_import_delete_lock() {
    let dir = tempdir();
    let (vault_dir, vault, confirmer) = new_vault(&dir);
    assert!(!confirmer.mnemonic().is_empty());
    assert!(!vault.is_locked());

    let progress = Arc::new(Collector::default());
    let imported = vault
        .import_file(
            fixture_path("cover.jpg").to_string_lossy().into_owned(),
            b"holiday.jpg".to_vec(),
            None,
            ImportPolicy::Scrub,
            None,
            Some(progress.clone()),
        )
        .unwrap();
    assert_eq!(imported.file_id.len(), 16);
    assert_eq!(imported.name, b"holiday.jpg");
    assert!(!imported.renamed);
    assert!(imported.size > 0);
    assert!(imported.chunk_count >= 1);
    assert_eq!(
        progress.events.lock().unwrap().last().unwrap().phase,
        ProgressPhase::Importing
    );

    let items = vault.list_items(None).unwrap();
    assert_eq!(items.len(), 1);
    // A freshly created vault has no folders; the read-only listing maps cleanly.
    assert!(vault.list_folders(None).unwrap().is_empty());
    let info = &items[0];
    assert_eq!(info.file_id, imported.file_id);
    assert_eq!(info.name, b"holiday.jpg");
    assert_eq!(info.mime, "image/jpeg");
    assert_eq!(info.kind, MediaKind::Image);
    assert_eq!(info.scrub, ScrubStatus::ModeA);
    assert!(!info.has_thumbnail);

    let head = vault.read_range(info.file_id.clone(), 0, 16, None).unwrap();
    assert_eq!(head.len(), 16);
    assert_eq!(&head[..2], &[0xff, 0xd8]);
    let empty = vault.read_range(info.file_id.clone(), 0, 0, None).unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        vault
            .read_range(info.file_id.clone(), info.size, 1, None)
            .unwrap_err(),
        FfiError::MalformedChunk
    );

    let thumbnail = std::fs::read(fixture_path("cover.jpg")).unwrap();
    vault
        .set_thumbnail(
            info.file_id.clone(),
            ThumbnailFormat::Jpeg,
            thumbnail[..64.min(thumbnail.len())].to_vec(),
            None,
        )
        .unwrap();
    let fetched = vault
        .get_thumbnail(info.file_id.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(fetched.format, ThumbnailFormat::Jpeg);
    assert_eq!(fetched.data, thumbnail[..64.min(thumbnail.len())]);
    assert!(vault.list_items(None).unwrap()[0].has_thumbnail);

    let bundle_path = dir.path().join("export.drg");
    let export_progress = Arc::new(Collector::default());
    let exported = vault
        .export_bundle(
            bundle_path.to_string_lossy().into_owned(),
            BundleFormat::Archive,
            None,
            None,
            Some(export_progress.clone()),
        )
        .unwrap();
    assert_eq!(exported.format, BundleFormat::Archive);
    assert_eq!(exported.blob_count, 2);
    let export_events = export_progress.events.lock().unwrap();
    assert!(export_events.len() > 2);
    assert!(
        export_events
            .iter()
            .all(|event| event.phase == ProgressPhase::Exporting)
    );
    let last_export = export_events.last().unwrap();
    assert_eq!(last_export.completed, last_export.total.unwrap());

    let source = BundleSourceInput::ArchivePath {
        path: bundle_path.to_string_lossy().into_owned(),
    };
    let quick = verify_bundle_quick(source.clone(), None).unwrap();
    assert_eq!(quick.kind, BundleKindInfo::Archive);
    assert!(quick.label.contains("not") || quick.label.contains("Not"));
    let full = verify_bundle_full(
        source.clone(),
        VaultCredential::Passphrase {
            value: PASS.to_vec(),
        },
        None,
        None,
    )
    .unwrap();
    assert_eq!(full.items, 1);
    assert_eq!(full.blobs, 2);
    assert!(!full.read_only);

    let imported_dir = dir.path().join("imported-vault");
    let import_result = import_bundle(
        imported_dir.to_string_lossy().into_owned(),
        source,
        VaultCredential::Passphrase {
            value: PASS.to_vec(),
        },
        None,
        None,
    )
    .unwrap();
    assert_eq!(import_result.items, 1);
    assert_eq!(import_result.blobs, 2);

    let unlocked = unlock_with_passphrase(
        imported_dir.to_string_lossy().into_owned(),
        PASS.to_vec(),
        false,
        None,
        None,
    )
    .unwrap();
    assert_eq!(unlocked.list_items(None).unwrap().len(), 1);
    unlocked
        .delete_item(imported.file_id.clone(), None)
        .unwrap();
    assert!(unlocked.list_items(None).unwrap().is_empty());
    assert_eq!(
        unlocked
            .delete_item(imported.file_id.clone(), None)
            .unwrap_err(),
        FfiError::NotFound
    );

    let _ = vault_dir;
    vault.lock().unwrap();
    assert!(vault.is_locked());
    assert_eq!(vault.list_items(None).unwrap_err(), FfiError::Locked);
}

#[test]
fn recovery_unlock_reset_rotate_and_change_passphrase() {
    let dir = tempdir();
    let (vault_dir, vault, confirmer) = new_vault(&dir);
    let recovery = confirmer.mnemonic().into_bytes();
    vault.lock().unwrap();
    drop(vault);

    let opened = unlock_with_recovery_key(
        vault_dir.to_string_lossy().into_owned(),
        recovery.clone(),
        None,
        None,
    )
    .unwrap();
    opened
        .reset_passphrase_with_recovery(recovery.clone(), NEW_PASS.to_vec(), None)
        .unwrap();
    opened.lock().unwrap();
    drop(opened);

    assert_eq!(
        unlock_with_passphrase(
            vault_dir.to_string_lossy().into_owned(),
            PASS.to_vec(),
            false,
            None,
            None,
        )
        .unwrap_err(),
        FfiError::WrongCredentialOrDamagedHeader
    );
    let unlocked = unlock_with_passphrase(
        vault_dir.to_string_lossy().into_owned(),
        NEW_PASS.to_vec(),
        false,
        None,
        None,
    )
    .unwrap();

    let rotated = Confirmer::yes();
    unlocked
        .rotate_recovery_key(
            VaultCredential::Passphrase {
                value: NEW_PASS.to_vec(),
            },
            rotated.clone(),
            None,
        )
        .unwrap();
    let new_recovery = rotated.mnemonic().into_bytes();
    assert_ne!(new_recovery, recovery);

    unlocked
        .change_passphrase(NEW_PASS.to_vec(), PASS.to_vec(), None)
        .unwrap();
    unlocked.lock().unwrap();
    drop(unlocked);

    assert_eq!(
        unlock_with_recovery_key(
            vault_dir.to_string_lossy().into_owned(),
            recovery,
            None,
            None,
        )
        .unwrap_err(),
        FfiError::WrongCredentialOrDamagedHeader
    );
    let unlocked_new = unlock_with_recovery_key(
        vault_dir.to_string_lossy().into_owned(),
        new_recovery,
        None,
        None,
    )
    .unwrap();
    unlocked_new.lock().unwrap();
    drop(unlocked_new);

    let final_vault = unlock_with_passphrase(
        vault_dir.to_string_lossy().into_owned(),
        PASS.to_vec(),
        false,
        None,
        None,
    )
    .unwrap();
    final_vault.lock().unwrap();
}

#[test]
fn declining_mnemonic_creates_nothing_and_cancelled_tokens_fail_closed() {
    let dir = tempdir();
    let vault_dir = dir.path().join("declined");
    let error = create_vault(
        vault_dir.to_string_lossy().into_owned(),
        PASS.to_vec(),
        Confirmer::no(),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(error, FfiError::Cancelled);
    assert!(!vault_dir.exists());

    let (path, vault, _) = new_vault(&dir);
    let token = CancelToken::new();
    token.cancel();
    assert!(token.is_cancelled());
    assert_eq!(
        vault
            .import_file(
                fixture_path("cover.jpg").to_string_lossy().into_owned(),
                b"x.jpg".to_vec(),
                None,
                ImportPolicy::Scrub,
                Some(token.clone()),
                None,
            )
            .unwrap_err(),
        FfiError::Cancelled
    );
    vault.lock().unwrap();
    assert_eq!(
        unlock_with_passphrase(
            path.to_string_lossy().into_owned(),
            PASS.to_vec(),
            false,
            Some(token),
            None,
        )
        .unwrap_err(),
        FfiError::Cancelled
    );
}

#[test]
fn mode_a_and_mode_b_consent_rules_fail_closed() {
    let dir = tempdir();
    let (_, vault, _) = new_vault(&dir);

    assert_eq!(
        vault
            .import_file(
                fixture_path("image.heic").to_string_lossy().into_owned(),
                b"photo.heic".to_vec(),
                None,
                ImportPolicy::Scrub,
                None,
                None,
            )
            .unwrap_err(),
        FfiError::MediaUnsupported
    );
    assert_eq!(
        vault
            .import_file(
                fixture_path("image.heic").to_string_lossy().into_owned(),
                b"photo.heic".to_vec(),
                None,
                ImportPolicy::PreserveOriginal {
                    accept_metadata_warning: false,
                    accept_location_data_consent: true,
                },
                None,
                None,
            )
            .unwrap_err(),
        FfiError::ConsentRequired
    );
    assert_eq!(
        vault
            .import_file(
                fixture_path("image.heic").to_string_lossy().into_owned(),
                b"photo.heic".to_vec(),
                None,
                ImportPolicy::PreserveOriginal {
                    accept_metadata_warning: true,
                    accept_location_data_consent: false,
                },
                None,
                None,
            )
            .unwrap_err(),
        FfiError::MediaLocationConsentRequired
    );

    let heic = vault
        .import_file(
            fixture_path("image.heic").to_string_lossy().into_owned(),
            b"photo.heic".to_vec(),
            None,
            ImportPolicy::PreserveOriginal {
                accept_metadata_warning: true,
                accept_location_data_consent: true,
            },
            None,
            None,
        )
        .unwrap();
    let original = std::fs::read(fixture_path("image.heic")).unwrap();
    let stored = vault.read_range(heic.file_id, 0, heic.size, None).unwrap();
    assert_eq!(stored, original);
    assert_eq!(vault.list_items(None).unwrap()[0].scrub, ScrubStatus::ModeB);

    let jpg = vault
        .import_file(
            fixture_path("cover.jpg").to_string_lossy().into_owned(),
            b"original.jpg".to_vec(),
            None,
            ImportPolicy::PreserveOriginal {
                accept_metadata_warning: true,
                accept_location_data_consent: false,
            },
            None,
            None,
        )
        .unwrap();
    let original_jpg = std::fs::read(fixture_path("cover.jpg")).unwrap();
    let stored_jpg = vault.read_range(jpg.file_id, 0, jpg.size, None).unwrap();
    assert_eq!(stored_jpg, original_jpg);

    assert_eq!(
        vault
            .import_file(
                fixture_path("cover.jpg").to_string_lossy().into_owned(),
                b"bad-name.jpg".to_vec(),
                Some(vec![1, 2, 3]),
                ImportPolicy::Scrub,
                None,
                None,
            )
            .unwrap_err(),
        FfiError::InvalidInput
    );
    assert_eq!(
        vault
            .set_thumbnail(vec![0; 16], ThumbnailFormat::Jpeg, Vec::new(), None,)
            .unwrap_err(),
        FfiError::InvalidInput
    );
    assert_eq!(
        vault.read_range(vec![0; 15], 0, 1, None).unwrap_err(),
        FfiError::InvalidInput
    );
    assert_eq!(
        vault
            .import_file(
                fixture_path("cover.jpg").to_string_lossy().into_owned(),
                vec![0xff, 0xfe],
                None,
                ImportPolicy::Scrub,
                None,
                None,
            )
            .unwrap_err(),
        FfiError::InvalidInput
    );
}

#[test]
fn bundle_folder_and_parts_roundtrip_and_bad_part_errors() {
    let dir = tempdir();
    let (_, vault, _) = new_vault(&dir);
    vault
        .import_file(
            fixture_path("audio.mp3").to_string_lossy().into_owned(),
            b"song.mp3".to_vec(),
            None,
            ImportPolicy::Scrub,
            None,
            None,
        )
        .unwrap();

    let folder_bundle = dir.path().join("folder-bundle");
    vault
        .export_bundle(
            folder_bundle.to_string_lossy().into_owned(),
            BundleFormat::Folder,
            None,
            None,
            None,
        )
        .unwrap();
    let folder_source = BundleSourceInput::Folder {
        path: folder_bundle.to_string_lossy().into_owned(),
    };
    let quick = verify_bundle_quick(folder_source.clone(), None).unwrap();
    assert_eq!(quick.kind, BundleKindInfo::Folder);
    assert!(quick.bundle_id.is_none());
    let full = verify_bundle_full(
        folder_source,
        VaultCredential::RecoveryKey {
            value: b"not a real recovery key".to_vec(),
        },
        None,
        None,
    );
    assert_eq!(full.unwrap_err(), FfiError::InvalidRecoveryPhrase);

    let parts_dir = dir.path().join("parts-bundle");
    vault
        .export_bundle(
            parts_dir.to_string_lossy().into_owned(),
            BundleFormat::Parts,
            Some(1_048_576),
            None,
            None,
        )
        .unwrap();
    let mut parts: Vec<Vec<u8>> = std::fs::read_dir(&parts_dir)
        .unwrap()
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect();
    parts.sort();
    assert!(!parts.is_empty());
    let source = BundleSourceInput::SelectedParts {
        parts: parts.clone(),
    };
    assert_eq!(
        verify_bundle_quick(source, None).unwrap().kind,
        BundleKindInfo::Parts
    );
    assert!(matches!(
        verify_bundle_quick(BundleSourceInput::SelectedParts { parts: Vec::new() }, None),
        Err(FfiError::InvalidPartSelection | FfiError::MalformedBundle | FfiError::StorageIo)
    ));
    assert_eq!(
        vault
            .export_bundle(
                dir.path().join("bad-parts").to_string_lossy().into_owned(),
                BundleFormat::Parts,
                None,
                None,
                None,
            )
            .unwrap_err(),
        FfiError::InvalidInput
    );
    assert_eq!(
        vault
            .export_bundle(
                dir.path()
                    .join("too-small-parts")
                    .to_string_lossy()
                    .into_owned(),
                BundleFormat::Parts,
                Some(4096),
                None,
                None,
            )
            .unwrap_err(),
        FfiError::InvalidInput
    );
    assert_eq!(
        vault
            .export_bundle(
                folder_bundle.to_string_lossy().into_owned(),
                BundleFormat::Folder,
                None,
                None,
                None,
            )
            .unwrap_err(),
        FfiError::DestinationExists
    );
}

#[derive(Debug)]
struct PanickingConfirmer;

#[allow(clippy::panic)]
impl RecoveryConfirmer for PanickingConfirmer {
    fn confirm_recovery_key(&self, _mnemonic: Vec<u8>) -> Result<bool, FfiError> {
        panic!("test panic from foreign callback");
    }
}

#[derive(Debug)]
struct PanickingProgress;

#[allow(clippy::panic)]
impl ProgressListener for PanickingProgress {
    fn on_progress(&self, _progress: Progress) -> Result<(), FfiError> {
        panic!("test panic from progress callback");
    }
}

#[test]
fn panics_at_callback_boundary_are_contained_and_vault_drop_locks() {
    let dir = tempdir();
    let declined_path = dir.path().join("panic-vault");
    let error = create_vault(
        declined_path.to_string_lossy().into_owned(),
        PASS.to_vec(),
        Arc::new(PanickingConfirmer),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(error, FfiError::Cancelled);
    assert!(!declined_path.exists());

    let (vault_dir, vault, _) = new_vault(&dir);
    let imported = vault
        .import_file(
            fixture_path("cover.jpg").to_string_lossy().into_owned(),
            b"x.jpg".to_vec(),
            None,
            ImportPolicy::Scrub,
            None,
            Some(Arc::new(PanickingProgress)),
        )
        .unwrap();
    assert_eq!(imported.name, b"x.jpg");
    let items = vault.list_items(None).unwrap();
    assert_eq!(items.len(), 1);

    // Dropping the handle cancels/locks the underlying session.
    drop(vault);
    let reopened = unlock_with_passphrase(
        vault_dir.to_string_lossy().into_owned(),
        PASS.to_vec(),
        false,
        None,
        None,
    )
    .unwrap();
    reopened.lock().unwrap();
}
