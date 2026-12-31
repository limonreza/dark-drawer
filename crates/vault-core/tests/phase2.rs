#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;

use tempfile::TempDir;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::manifest::schema::{ItemKind, ScrubMode, ThumbnailFormat};
use vault_core::session::{
    BatchPolicy, BundleExportMode, BundleSource, Credential, ItemInput, ItemMetadata,
    ThumbnailInput, UnlockedVault,
};
use vault_core::storage::bundle::FolderBundleSource;

const PASS: &[u8] = b"correct horse battery staple";

fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("drgo-p2-")
        .tempdir()
        .unwrap()
}

fn create_vault(dir: &TempDir) -> UnlockedVault {
    let vault = dir.path().join("vault");
    UnlockedVault::create_vault(&vault, PASS, |_| true, true, &CancellationToken::new())
        .unwrap()
        .unwrap()
}

fn meta(name: &str, mime: &str, kind: ItemKind) -> ItemMetadata {
    ItemMetadata {
        folder_id: None,
        name: name.to_string(),
        mime: mime.to_string(),
        kind,
        scrub: ScrubMode::ModeB,
        duration_ms: None,
        chunk_size: None,
        thumbnail: None,
    }
}

fn list_dir_sorted(path: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn create_import_read_export_verify_import_round_trip() {
    let src_dir = tempdir();
    let vault = create_vault(&src_dir);

    let mut thumb = vec![0u8; 10];
    thumb.extend_from_slice(b"thumbbytes");
    let mut metadata = meta("photo.jpg", "image/jpeg", ItemKind::Image);
    metadata.thumbnail = Some(ThumbnailInput {
        format: ThumbnailFormat::Jpeg,
        plaintext: thumb.clone(),
    });
    let data = b"hello encrypted media world".to_vec();
    let imported = vault
        .import_item(
            &metadata,
            &mut Cursor::new(&data),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(imported.name, "photo.jpg");
    assert!(!imported.renamed);
    assert_eq!(imported.size, data.len() as u64);
    assert_eq!(imported.chunk_count, 1);
    assert!(imported.has_thumbnail);
    assert_eq!(vault.generation().unwrap(), 2);

    // Auto-rename duplicate name.
    let imported2 = vault
        .import_item(
            &metadata,
            &mut Cursor::new(&data),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(imported2.name, "photo (2).jpg");
    assert!(imported2.renamed);
    assert_eq!(vault.generation().unwrap(), 3);

    let read = vault
        .read_item_range(imported.file_id, 6, 9, &CancellationToken::new())
        .unwrap();
    assert_eq!(read.as_slice(), b"encrypted");
    let (fmt, got_thumb) = vault
        .read_thumbnail(imported.file_id, &CancellationToken::new())
        .unwrap()
        .unwrap();
    assert_eq!(fmt, ThumbnailFormat::Jpeg);
    assert_eq!(got_thumb.as_slice(), thumb.as_slice());

    // Export folder, archive, and parts.
    let folder_dest = src_dir.path().join("bundle-folder");
    let report = vault
        .export_bundle(
            &folder_dest,
            BundleExportMode::Folder,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(report.blob_count, 4); // 2 chunks + 2 thumbnails
    assert!(FolderBundleSource::open(&folder_dest).is_ok());

    let archive_dest = src_dir.path().join("bundle.drg");
    vault
        .export_bundle(
            &archive_dest,
            BundleExportMode::Archive,
            &CancellationToken::new(),
        )
        .unwrap();
    let parts_dest = src_dir.path().join("bundle-parts");
    vault
        .export_bundle(
            &parts_dest,
            BundleExportMode::Parts {
                part_size: 1_048_576,
            },
            &CancellationToken::new(),
        )
        .unwrap();
    let part_names = list_dir_sorted(&parts_dest);
    assert_eq!(part_names.len(), 1);
    let part_files: Vec<Vec<u8>> = part_names
        .iter()
        .map(|n| fs::read(parts_dest.join(n)).unwrap())
        .collect();
    let part_refs: Vec<&[u8]> = part_files.iter().map(|v| v.as_slice()).collect();

    // Quick and full verify for every form.
    for source in [
        BundleSource::Folder(&folder_dest),
        BundleSource::ArchivePath(&archive_dest),
        BundleSource::ArchiveBytes(&fs::read(&archive_dest).unwrap()),
        BundleSource::SelectedParts(&part_refs),
    ] {
        let quick = UnlockedVault::verify_bundle_quick(source).unwrap();
        assert!(quick.label.contains("NOT TAMPER-PROOF"));
        assert!(quick.label.contains("NOT UNLOCKED"));
        let full = UnlockedVault::verify_bundle_full(
            source,
            Credential::Passphrase(PASS),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(full.items, 2);
        assert_eq!(full.blobs, 4);
    }

    // Wrong credential fails full verification.
    let bad = UnlockedVault::verify_bundle_full(
        BundleSource::Folder(&folder_dest),
        Credential::Passphrase(b"wrong passphrase value"),
        &CancellationToken::new(),
    );
    assert!(matches!(
        bad,
        Err(VaultError::WrongCredentialOrDamagedHeader)
    ));

    // Destination exists is never overwritten.
    let exists = UnlockedVault::import_bundle(
        BundleSource::ArchivePath(&archive_dest),
        Credential::Passphrase(PASS),
        &folder_dest,
        &CancellationToken::new(),
    );
    assert!(matches!(exists, Err(VaultError::DestinationExists)));

    // Import archive as new vault, then unlock and verify contents.
    let imported_dest = src_dir.path().join("imported-vault");
    let import_report = UnlockedVault::import_bundle(
        BundleSource::ArchivePath(&archive_dest),
        Credential::Passphrase(PASS),
        &imported_dest,
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(import_report.items, 2);
    assert_eq!(import_report.blobs, 4);
    let reopened = UnlockedVault::open_vault(
        &imported_dest,
        Credential::Passphrase(PASS),
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(reopened.generation().unwrap(), 3);
    let read2 = reopened
        .read_item_range(
            imported.file_id,
            0,
            data.len() as u64,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(read2.as_slice(), data.as_slice());

    // Import selected parts works even with arbitrary renamed files.
    let renamed_dir = src_dir.path().join("renamed-parts");
    fs::create_dir(&renamed_dir).unwrap();
    let mut renamed_bytes = Vec::new();
    for (i, name) in part_names.iter().enumerate() {
        let bytes = fs::read(parts_dest.join(name)).unwrap();
        let dest = renamed_dir.join(format!("arbitrary-{i}.bin"));
        fs::write(&dest, &bytes).unwrap();
        renamed_bytes.push(bytes);
    }
    let renamed_refs: Vec<&[u8]> = renamed_bytes.iter().map(|v| v.as_slice()).collect();
    let parts_vault = src_dir.path().join("parts-vault");
    UnlockedVault::import_bundle(
        BundleSource::SelectedParts(&renamed_refs),
        Credential::Passphrase(PASS),
        &parts_vault,
        &CancellationToken::new(),
    )
    .unwrap();
    assert!(parts_vault.is_dir());
}

#[test]
fn folder_names_batch_generation_delete_and_partial_failure() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let c = CancellationToken::new();
    let root = vault.create_folder(None, "Albums", &c).unwrap();
    assert_eq!(root.name, "Albums");
    let dup = vault.create_folder(None, "Albums", &c).unwrap();
    assert_eq!(dup.name, "Albums (2)");
    assert!(dup.renamed);
    // Invalid names are rejected, never repaired.
    assert!(matches!(
        vault.create_folder(None, ".", &c),
        Err(VaultError::InvalidName)
    ));
    assert!(matches!(
        vault.create_folder(None, "..", &c),
        Err(VaultError::InvalidName)
    ));

    // Bulk import with max_changes = 2 -> 5 items = 3 generation increments.
    let gen_before = vault.generation().unwrap();
    let mut readers = [
        Cursor::new(vec![1u8, 2, 3]),
        Cursor::new(vec![4u8; 10]),
        Cursor::new(vec![5u8; 3]),
        Cursor::new(vec![6u8; 4]),
        Cursor::new(vec![7u8; 5]),
    ];
    let metas = [
        meta("a.jpg", "image/jpeg", ItemKind::Image),
        meta("b.jpg", "image/jpeg", ItemKind::Image),
        meta("c.jpg", "image/jpeg", ItemKind::Image),
        meta("d.jpg", "image/jpeg", ItemKind::Image),
        meta("e.jpg", "image/jpeg", ItemKind::Image),
    ];
    let mut inputs: Vec<ItemInput<'_>> = metas
        .into_iter()
        .zip(readers.iter_mut())
        .map(|(metadata, reader)| ItemInput { metadata, reader })
        .collect();
    let report = vault
        .import_items_with_policy(
            &mut inputs,
            &c,
            BatchPolicy {
                max_changes: 2,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(report.committed.len(), 5);
    assert!(report.failure.is_none());
    assert_eq!(vault.generation().unwrap(), gen_before + 3);
    assert_eq!(vault.manifest().unwrap().items.len(), 5);

    // Partial completion: policy max_changes=1; second item has invalid name.
    let mut reader_a = Cursor::new(vec![9u8; 4]);
    let mut reader_b = Cursor::new(vec![8u8; 4]);
    let mut inputs2 = vec![
        ItemInput {
            metadata: meta("ok.jpg", "image/jpeg", ItemKind::Image),
            reader: &mut reader_a,
        },
        ItemInput {
            metadata: meta("..", "image/jpeg", ItemKind::Image),
            reader: &mut reader_b,
        },
    ];
    let report2 = vault
        .import_items_with_policy(
            &mut inputs2,
            &c,
            BatchPolicy {
                max_changes: 1,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(report2.committed.len(), 1);
    assert!(matches!(report2.failure, Some(VaultError::InvalidName)));
    assert_eq!(vault.manifest().unwrap().items.len(), 6);

    // Delete in batches; generation increments once per batch.
    let ids: Vec<[u8; 16]> = vault
        .manifest()
        .unwrap()
        .items
        .iter()
        .map(|i| i.file_id)
        .collect();
    let gen_before_delete = vault.generation().unwrap();
    let del = vault
        .delete_items_with_policy(
            &ids,
            &c,
            BatchPolicy {
                max_changes: 4,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(del.committed, 6);
    assert_eq!(vault.generation().unwrap(), gen_before_delete + 2);
    assert!(vault.manifest().unwrap().items.is_empty());
}

#[test]
fn tamper_and_cancellation_and_lock() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let c = CancellationToken::new();
    let data = vec![42u8; 1000];
    let imported = vault
        .import_item(
            &meta("x.bin", "application/octet-stream", ItemKind::Other),
            &mut Cursor::new(&data),
            &c,
        )
        .unwrap();

    // Pre-cancelled import commits nothing and leaves no blobs.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let before_blobs = list_dir_sorted(&dir.path().join("vault/blobs"));
    assert!(matches!(
        vault.import_item(
            &meta("y.bin", "application/octet-stream", ItemKind::Other),
            &mut Cursor::new(&data),
            &cancel
        ),
        Err(VaultError::Cancelled)
    ));
    assert_eq!(
        before_blobs,
        list_dir_sorted(&dir.path().join("vault/blobs"))
    );

    // Export archive then tamper with a blob byte inside it.
    let archive = dir.path().join("b.drg");
    vault
        .export_bundle(&archive, BundleExportMode::Archive, &c)
        .unwrap();
    let mut bytes = fs::read(&archive).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let tampered = dir.path().join("tampered.drg");
    fs::write(&tampered, &bytes).unwrap();
    assert!(UnlockedVault::verify_bundle_quick(BundleSource::ArchivePath(&tampered)).is_err());
    assert!(
        UnlockedVault::verify_bundle_full(
            BundleSource::ArchivePath(&tampered),
            Credential::Passphrase(PASS),
            &c
        )
        .is_err()
    );

    // Lock zeroes state; operations fail with Locked.
    let token = vault.cancellation_token();
    vault.lock();
    assert!(vault.is_locked());
    assert!(matches!(vault.generation(), Err(VaultError::Locked)));
    assert!(matches!(
        vault.read_item_range(imported.file_id, 0, 10, &token),
        Err(VaultError::Locked)
    ));

    // Reopen works and file is intact.
    let reopened = UnlockedVault::open_vault(
        &dir.path().join("vault"),
        Credential::Passphrase(PASS),
        &CancellationToken::new(),
    )
    .unwrap();
    let got = reopened
        .read_item_range(imported.file_id, 0, 1000, &CancellationToken::new())
        .unwrap();
    assert_eq!(got.as_slice(), data.as_slice());
}

#[test]
fn gc_quarantine_and_purge_rules() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let c = CancellationToken::new();
    let blob_dir = dir.path().join("vault/blobs");
    let orphan_id = [0xabu8; 16];
    let orphan_name = "abababababababababababababababab.blob";
    fs::write(blob_dir.join(orphan_name), b"orphan").unwrap();
    let report = vault.garbage_collect(&c).unwrap();
    assert_eq!(report.quarantined, 1);
    assert!(!blob_dir.join(orphan_name).exists());
    assert!(
        dir.path()
            .join("vault/quarantine")
            .join(orphan_name)
            .exists()
    );
    let q = vault.quarantine_report().unwrap();
    assert_eq!(q.recognized_files, 1);
    assert_eq!(q.total_bytes, 6);
    // GC never deletes quarantine and a second GC does not touch it.
    assert_eq!(vault.garbage_collect(&c).unwrap().quarantined, 0);
    assert!(
        dir.path()
            .join("vault/quarantine")
            .join(orphan_name)
            .exists()
    );
    // Wrong confirmation does nothing.
    let bad_confirm = vault.purge_quarantine(
        vault_core::session::QuarantinePurgeConfirmation {
            confirm_permanent: false,
            expected_files: 1,
            expected_bytes: 6,
        },
        &c,
    );
    assert!(matches!(bad_confirm, Err(VaultError::Cancelled)));
    let _ = orphan_id;
    let removed = vault
        .purge_quarantine(
            vault_core::session::QuarantinePurgeConfirmation {
                confirm_permanent: true,
                expected_files: 1,
                expected_bytes: 6,
            },
            &c,
        )
        .unwrap();
    assert_eq!(removed, 1);
}

#[test]
fn read_range_slices_across_chunks_and_rejects_invalid_bounds() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let c = CancellationToken::new();
    let data: Vec<u8> = (0..130_000u32)
        .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
        .collect();
    let mut metadata = meta("range.bin", "application/octet-stream", ItemKind::Other);
    metadata.chunk_size = Some(65_536);
    let imported = vault
        .import_item(&metadata, &mut Cursor::new(&data), &c)
        .unwrap();
    assert_eq!(imported.chunk_count, 2);

    assert_eq!(
        vault
            .read_range(imported.file_id, 10, 25, &c)
            .unwrap()
            .as_slice(),
        &data[10..35]
    );
    assert_eq!(
        vault
            .read_range(imported.file_id, 65_500, 1000, &c)
            .unwrap()
            .as_slice(),
        &data[65_500..66_500]
    );
    assert!(
        vault
            .read_range(imported.file_id, 0, 0, &c)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        vault
            .read_range(imported.file_id, data.len() as u64, 0, &c)
            .unwrap()
            .as_slice(),
        &[] as &[u8]
    );
    assert!(matches!(
        vault.read_range(imported.file_id, data.len() as u64, 1, &c),
        Err(VaultError::MalformedChunk)
    ));
    assert!(matches!(
        vault.read_range(imported.file_id, u64::MAX, 2, &c),
        Err(VaultError::MalformedChunk)
    ));
    assert!(matches!(
        vault.read_range([0x55; 16], 0, 1, &c),
        Err(VaultError::NotFound)
    ));
}
