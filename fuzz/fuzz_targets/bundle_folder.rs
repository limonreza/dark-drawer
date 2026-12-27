#![no_main]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use vault_core::storage::bundle::FolderBundleSource;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|data: &[u8]| {
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root: PathBuf = std::env::temp_dir().join(format!(
        "drgo-fuzz-folder-{}-{unique}",
        std::process::id()
    ));
    if fs::create_dir(&root).is_err() {
        return;
    }
    let split = data.len() / 2;
    let _ = fs::write(root.join("header.drg"), &data[..split]);
    let _ = fs::write(root.join("manifest.drg"), &data[split..]);
    let _ = fs::create_dir(root.join("blobs"));
    let _ = FolderBundleSource::open(&root);
    let _ = fs::remove_dir_all(&root);
});
