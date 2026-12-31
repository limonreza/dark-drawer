#![allow(clippy::unwrap_used)]

use std::io::Cursor;

use tempfile::TempDir;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::manifest::schema::{ItemKind, ScrubMode};
use vault_core::session::{BundleExportMode, ItemInput, ItemMetadata, UnlockedVault};

const PASS: &[u8] = b"correct horse battery staple";

fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("drgo-p5-")
        .tempdir()
        .unwrap()
}

fn create_vault(dir: &TempDir) -> UnlockedVault {
    let path = dir.path().join("vault");
    UnlockedVault::create_vault(&path, PASS, |_| true, true, &CancellationToken::new())
        .unwrap()
        .unwrap()
}

fn metadata(chunk_size: Option<u64>) -> ItemMetadata {
    ItemMetadata {
        folder_id: None,
        name: "big.bin".to_string(),
        mime: "application/octet-stream".to_string(),
        kind: ItemKind::Other,
        scrub: ScrubMode::ModeB,
        duration_ms: None,
        chunk_size,
        thumbnail: None,
    }
}

#[test]
fn import_reports_byte_progress_and_cancels_mid_read() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let data = vec![0x5au8; 300_000];
    let total = data.len() as u64;

    let mut events = Vec::new();
    let mut input = ItemInput {
        metadata: metadata(Some(65_536)),
        reader: &mut Cursor::new(&data),
    };
    let report = vault
        .import_items_with_progress(
            std::slice::from_mut(&mut input),
            &CancellationToken::new(),
            &mut |completed| events.push(completed),
        )
        .unwrap();
    assert!(report.failure.is_none());
    assert_eq!(report.committed.len(), 1);
    assert!(events.len() > 2);
    assert!(events.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(events.last().copied(), Some(total));

    let cancel = CancellationToken::new();
    let mut cancelled_events = Vec::new();
    let mut input = ItemInput {
        metadata: metadata(Some(65_536)),
        reader: &mut Cursor::new(&data),
    };
    let error = vault
        .import_items_with_progress(std::slice::from_mut(&mut input), &cancel, &mut |done| {
            cancelled_events.push(done);
            if done >= 100_000 {
                cancel.cancel();
            }
        })
        .unwrap_err();
    assert_eq!(error, VaultError::Cancelled);
    assert_eq!(vault.manifest().unwrap().items.len(), 1);
    assert!(
        cancelled_events
            .last()
            .is_some_and(|done| *done >= 100_000 && *done < total)
    );
}

#[test]
fn export_reports_byte_progress_and_cancels_mid_write() {
    let dir = tempdir();
    let vault = create_vault(&dir);
    let data = vec![0xa5u8; 1_572_864];
    let mut input = ItemInput {
        metadata: metadata(None),
        reader: &mut Cursor::new(&data),
    };
    let report = vault
        .import_items(std::slice::from_mut(&mut input), &CancellationToken::new())
        .unwrap();
    assert!(report.failure.is_none());

    let dest = dir.path().join("bundle.drg");
    let mut events: Vec<(u64, u64)> = Vec::new();
    vault
        .export_bundle_with_progress(
            &dest,
            BundleExportMode::Archive,
            &CancellationToken::new(),
            &mut |completed, total| events.push((completed, total)),
        )
        .unwrap();
    assert!(events.len() > 3);
    assert!(
        events
            .windows(2)
            .all(|pair| { pair[0].0 <= pair[1].0 && pair[0].1 == pair[1].1 && pair[0].1 > 0 })
    );
    let last = events.last().copied().unwrap();
    assert_eq!(last.0, last.1);

    let cancelled_dest = dir.path().join("cancelled.drg");
    let cancel = CancellationToken::new();
    let mut cancel_seen = Vec::new();
    let error = vault
        .export_bundle_with_progress(
            &cancelled_dest,
            BundleExportMode::Archive,
            &cancel,
            &mut |completed, total| {
                cancel_seen.push((completed, total));
                if completed > total / 2 {
                    cancel.cancel();
                }
            },
        )
        .unwrap_err();
    assert_eq!(error, VaultError::Cancelled);
    assert!(!cancelled_dest.exists());
    let last = cancel_seen.last().copied().unwrap();
    assert!(last.0 > last.1 / 2);
}
