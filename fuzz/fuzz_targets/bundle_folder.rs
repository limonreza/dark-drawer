#![no_main]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vault_core::session::{BundleSource, UnlockedVault};
use vault_core::storage::bundle::FolderBundleSource;

fn temp_root() -> &'static PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        std::env::temp_dir().join(format!("drgo-fuzz-folder-{}", std::process::id()))
    })
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if data.len() < len {
        return None;
    }
    let (head, tail) = data.split_at(len);
    *data = tail;
    Some(head)
}

fn take_u16(data: &mut &[u8]) -> Option<usize> {
    let bytes: [u8; 2] = take(data, 2)?.try_into().ok()?;
    Some(usize::from(u16::from_le_bytes(bytes)))
}

fn hex_id(id: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(id.len() * 2);
    for byte in id {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn populate(root: &Path, data: &[u8], blob_lengths: &mut Vec<([u8; 16], usize)>) {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };

    if flags & 0x01 != 0
        && let Some(len) = take_u16(&mut rest)
        && let Some(bytes) = take(&mut rest, len)
    {
        let _ = fs::write(root.join("header.drg"), bytes);
    }
    if flags & 0x02 != 0
        && let Some(len) = take_u16(&mut rest)
        && let Some(bytes) = take(&mut rest, len)
    {
        let _ = fs::write(root.join("manifest.drg"), bytes);
    }

    if flags & 0x04 != 0 && fs::create_dir(root.join("blobs")).is_ok() {
        let count = take(&mut rest, 1)
            .and_then(|bytes| bytes.first().copied())
            .map_or(0, |byte| usize::from(byte & 0x07));
        for _ in 0..count {
            let Some(id_bytes) = take(&mut rest, 16) else {
                break;
            };
            let Ok(id): Result<[u8; 16], _> = id_bytes.try_into() else {
                break;
            };
            let Some(len) = take(&mut rest, 1).and_then(|b| b.first().copied()) else {
                break;
            };
            let Some(content) = take(&mut rest, usize::from(len)) else {
                break;
            };
            let path = root.join("blobs").join(format!("{}.blob", hex_id(&id)));
            let _ = fs::write(path, content);
            blob_lengths.push((id, usize::from(len)));
        }
    }

    if flags & 0x08 != 0 {
        let name = match take(&mut rest, 1)
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(0)
            % 4
        {
            0 => "extra.txt",
            1 => "HEADER.DRG",
            2 => "manifest.drg.bak",
            _ => "blobs",
        };
        let _ = fs::write(root.join(name), b"extra");
    }

    if flags & 0x20 != 0 {
        let _ = fs::create_dir_all(root.join("blobs").join("nested"));
    }

    if flags & 0x40 != 0 {
        let upper = format!("{}.blob", "AA".repeat(16));
        let _ = fs::write(root.join("blobs").join(upper), b"blob");
    }

    #[cfg(unix)]
    if flags & 0x10 != 0 {
        let _ = std::os::unix::fs::symlink("header.drg", root.join("link.drg"));
    }
}

fuzz_target!(|data: &[u8]| {
    let root = temp_root();
    let _ = fs::remove_dir_all(root);
    if fs::create_dir(root).is_err() {
        return;
    }

    let mut blob_lengths: Vec<([u8; 16], usize)> = Vec::new();
    populate(root, data, &mut blob_lengths);

    if let Ok(source) = FolderBundleSource::open(root) {
        let _ = source.header_bytes();
        let _ = source.manifest_bytes();
        for &id in source.blob_ids() {
            let exact = blob_lengths
                .iter()
                .find(|(candidate, _)| *candidate == id)
                .map_or(0, |(_, len)| *len);
            let _ = source.read_blob(&id, exact);
            let _ = source.read_blob(&id, exact.saturating_add(1));
            let _ = source.read_blob(&id, 0);
        }
        let _ = UnlockedVault::verify_bundle_quick(BundleSource::Folder(root));
    }

    let _ = fs::remove_dir_all(root);
});
