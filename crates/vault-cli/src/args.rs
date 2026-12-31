#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "vault-cli", version, about = "Local encrypted vault CLI")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a new vault at an absent directory.
    Create { vault: PathBuf },
    /// Show vault ID, generation, read-only state and counts.
    Info {
        vault: PathBuf,
        /// Unlock with the 24-word recovery key instead of a passphrase.
        #[arg(long)]
        use_recovery: bool,
    },
    /// List folders and items in the authenticated manifest.
    List {
        vault: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Authenticate and decrypt every chunk and thumbnail without writing plaintext.
    VerifyVault {
        vault: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Create a folder.
    CreateFolder {
        vault: PathBuf,
        /// Folder name.
        name: String,
        /// Parent folder ID (hex); root when omitted.
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Move and/or rename a folder.
    MoveFolder {
        vault: PathBuf,
        /// Folder ID (32 lowercase hex characters).
        folder_id: String,
        /// New parent folder ID (hex); root when provided as "root".
        #[arg(long)]
        parent: Option<String>,
        /// New name.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Import one or more files. Scrubs metadata by default (Mode A).
    Import {
        vault: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Destination folder ID (hex); root when omitted.
        #[arg(long)]
        folder: Option<String>,
        /// Preserve the original bytes instead of scrubbing (Mode B).
        #[arg(long)]
        mode_b: bool,
        /// Confirm the Mode B warning that all metadata will be kept.
        #[arg(long)]
        accept_metadata_warning: bool,
        /// Give the dedicated HEIC/HEIF/AVIF location-data consent for Mode B.
        #[arg(long)]
        accept_heic_location_data: bool,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Move and/or rename an item.
    MoveItem {
        vault: PathBuf,
        /// Item ID (32 lowercase hex characters).
        file_id: String,
        /// New folder ID (hex); root when provided as "root".
        #[arg(long)]
        folder: Option<String>,
        /// New name.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Delete one or more items and their blobs.
    DeleteItems {
        vault: PathBuf,
        #[arg(required = true)]
        file_ids: Vec<String>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Explicitly export decrypted item bytes to a new file.
    ExportItem {
        vault: PathBuf,
        /// Item ID (32 lowercase hex characters).
        file_id: String,
        /// Explicit plaintext destination; must not already exist.
        output: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Explicitly export decrypted thumbnail bytes to a new file.
    ExportThumbnail {
        vault: PathBuf,
        file_id: String,
        output: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Export the authenticated vault as a folder, archive or split-part bundle.
    ExportBundle {
        vault: PathBuf,
        destination: PathBuf,
        #[arg(long, value_enum, default_value_t = BundleFormatArg::Archive)]
        format: BundleFormatArg,
        /// Maximum total size of one part file when --format=parts.
        #[arg(long)]
        part_size: Option<u64>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Verify a bundle. Quick mode needs no credential; full mode is the default.
    VerifyBundle {
        /// Folder or single archive path; mutually exclusive with --parts.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Explicitly selected part files; never scans sibling directories.
        #[arg(long, num_args = 1..)]
        parts: Vec<PathBuf>,
        /// Structural/unkeyed-hash check only (never claims authenticity).
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Import a bundle as a new vault at an absent destination.
    ImportBundle {
        /// New vault directory to create; must not already exist.
        destination: PathBuf,
        /// Folder or single archive path; mutually exclusive with --parts.
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, num_args = 1..)]
        parts: Vec<PathBuf>,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Change the passphrase using the current passphrase.
    ChangePassphrase { vault: PathBuf },
    /// Set a new passphrase using the current recovery key.
    ResetPassphrase { vault: PathBuf },
    /// Rotate the recovery key; confirmation of three new words is required.
    RotateRecovery {
        vault: PathBuf,
        /// Authorize rotation with the current recovery key instead of the passphrase.
        #[arg(long)]
        use_recovery: bool,
    },
    /// Move unreferenced blobs into quarantine (never deletes them).
    Gc {
        vault: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Inspect quarantine contents without modifying them.
    Quarantine {
        vault: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
    /// Permanently delete recognized quarantine files after explicit confirmation.
    PurgeQuarantine {
        vault: PathBuf,
        #[arg(long)]
        use_recovery: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum BundleFormatArg {
    Folder,
    Archive,
    Parts,
}
