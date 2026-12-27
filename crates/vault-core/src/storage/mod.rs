#![forbid(unsafe_code)]

//! Local vault storage adapters (`FORMAT.md` section 7).
//!
//! `LocalVaultAdapter` owns the vault directory layout, writer lock, atomic
//! temp/fsync/rename commits, chunk staging, orphan quarantine and purge.

pub mod adapter;
pub mod bundle;

pub use adapter::{
    BlobEntry, LocalVaultAdapter, QuarantineReport, StorageAdapter, create_staging_dir,
    publish_no_replace,
};
pub use bundle::{
    BundleExportMode, ExportBundleAdapter, FolderBundleSource, OwnedArchive, OwnedArchiveBlob,
    SelectedPartsOutcome, open_selected_parts,
};
