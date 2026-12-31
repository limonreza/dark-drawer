#![forbid(unsafe_code)]

mod args;
mod prompt;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use vault_core::VaultError;
use vault_core::cancel::CancellationToken;
use vault_core::format::header::HeaderCredential;
use vault_core::manifest::schema::{ItemKind, Manifest, ScrubMode, ThumbnailFormat};
use vault_core::session::{
    BundleExportMode, BundleKind, BundleSource, Credential, ItemInput, ItemMetadata,
    QuarantinePurgeConfirmation, UnlockedVault,
};
use zeroize::Zeroizing;

use args::{BundleFormatArg, Cli, Command};
use prompt::{Prompter, confirm_mnemonic};

type CliResult<T> = Result<T, String>;

const DEFAULT_PART_SIZE: u64 = 1_900_000_000;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(io::stderr().lock(), "error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> CliResult<()> {
    let mut prompter = Prompter::new();
    let cancel = CancellationToken::new();
    match command {
        Command::Create { vault } => cmd_create(&vault, &mut prompter, &cancel),
        Command::Info {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_info(&vault)
        }
        Command::List {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_list(&vault)
        }
        Command::VerifyVault {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_verify_vault(&vault, &cancel)
        }
        Command::CreateFolder {
            vault,
            name,
            parent,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let parent = parent.as_deref().map(parse_id).transpose()?;
            let created = vault
                .create_folder(parent, &name, &cancel)
                .map_err(vault_error)?;
            print_line(format!(
                "folder {} name={}{}",
                hex(&created.folder_id),
                created.name,
                if created.renamed { " (renamed)" } else { "" }
            ))
        }
        Command::MoveFolder {
            vault,
            folder_id,
            parent,
            name,
            use_recovery,
        } => {
            let folder_id = parse_id(&folder_id)?;
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let manifest = vault.manifest().map_err(vault_error)?;
            let existing = manifest
                .folders
                .iter()
                .find(|folder| folder.folder_id == folder_id)
                .ok_or_else(|| VaultError::NotFound.to_string())?;
            let new_parent = resolve_parent(parent.as_deref(), existing.parent_id)?;
            let result = vault
                .move_folder(folder_id, new_parent, name.as_deref(), &cancel)
                .map_err(vault_error)?;
            print_line(format!(
                "moved folder name={}{}",
                result.name,
                if result.renamed { " (renamed)" } else { "" }
            ))
        }
        Command::Import {
            vault,
            files,
            folder,
            mode_b,
            accept_metadata_warning,
            accept_heic_location_data,
            use_recovery,
        } => {
            validate_import_consent(mode_b, accept_metadata_warning, accept_heic_location_data)?;
            let folder = folder.as_deref().map(parse_id).transpose()?;
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_import(
                &vault,
                &files,
                folder,
                mode_b,
                accept_heic_location_data,
                &cancel,
            )
        }
        Command::MoveItem {
            vault,
            file_id,
            folder,
            name,
            use_recovery,
        } => {
            let file_id = parse_id(&file_id)?;
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let manifest = vault.manifest().map_err(vault_error)?;
            let existing = manifest
                .items
                .iter()
                .find(|item| item.file_id == file_id)
                .ok_or_else(|| VaultError::NotFound.to_string())?;
            let new_folder = resolve_parent(folder.as_deref(), existing.folder_id)?;
            let result = vault
                .move_item(file_id, new_folder, name.as_deref(), &cancel)
                .map_err(vault_error)?;
            print_line(format!(
                "moved item name={}{}",
                result.name,
                if result.renamed { " (renamed)" } else { "" }
            ))
        }
        Command::DeleteItems {
            vault,
            file_ids,
            use_recovery,
        } => {
            let mut ids = Vec::with_capacity(file_ids.len());
            for id in &file_ids {
                ids.push(parse_id(id)?);
            }
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let report = vault.delete_items(&ids, &cancel).map_err(vault_error)?;
            print_line(format!("deleted items: {}", report.committed))?;
            if let Some(failure) = report.failure {
                return Err(format!(
                    "deleted {} item(s) before failure: {failure}",
                    report.committed
                ));
            }
            Ok(())
        }
        Command::ExportItem {
            vault,
            file_id,
            output,
            use_recovery,
        } => {
            let file_id = parse_id(&file_id)?;
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_export_item(&vault, file_id, &output, &cancel)
        }
        Command::ExportThumbnail {
            vault,
            file_id,
            output,
            use_recovery,
        } => {
            let file_id = parse_id(&file_id)?;
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            cmd_export_thumbnail(&vault, file_id, &output, &cancel)
        }
        Command::ExportBundle {
            vault,
            destination,
            format,
            part_size,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let mode = match format {
                BundleFormatArg::Folder => BundleExportMode::Folder,
                BundleFormatArg::Archive => BundleExportMode::Archive,
                BundleFormatArg::Parts => BundleExportMode::Parts {
                    part_size: part_size.unwrap_or(DEFAULT_PART_SIZE),
                },
            };
            let report = vault
                .export_bundle(&destination, mode, &cancel)
                .map_err(vault_error)?;
            print_line(format!(
                "exported {} bundle: blobs={} blob_bytes={} generation={}",
                kind_label(report.kind),
                report.blob_count,
                report.blob_bytes,
                report.generation
            ))
        }
        Command::VerifyBundle {
            path,
            parts,
            quick,
            use_recovery,
        } => {
            let source = choose_source(path, parts)?;
            if quick {
                let report = source.with_source(|src| {
                    UnlockedVault::verify_bundle_quick(src).map_err(vault_error)
                })?;
                print_line(format!(
                    "quick verify ok: kind={} bundle_id={} vault_id={}",
                    kind_label(report.kind),
                    optional_id(report.bundle_id),
                    optional_id(report.vault_id)
                ))?;
                print_line(report.label.to_string())
            } else {
                let credential = prompt_credential(&mut prompter, use_recovery)?;
                let report = source.with_source(|src| {
                    let cred = credential_for(use_recovery, &credential);
                    UnlockedVault::verify_bundle_full(src, cred, &cancel).map_err(vault_error)
                })?;
                print_line(format!(
                    "full verify ok: kind={} bundle_id={} vault_id={} generation={} folders={} items={} blobs={} read_only={}",
                    kind_label(report.kind),
                    optional_id(report.bundle_id),
                    hex(&report.vault_id),
                    report.generation,
                    report.folders,
                    report.items,
                    report.blobs,
                    report.read_only
                ))
            }
        }
        Command::ImportBundle {
            destination,
            path,
            parts,
            use_recovery,
        } => {
            let source = choose_source(path, parts)?;
            let credential = prompt_credential(&mut prompter, use_recovery)?;
            let report = source.with_source(|src| {
                let cred = credential_for(use_recovery, &credential);
                UnlockedVault::import_bundle(src, cred, &destination, &cancel).map_err(vault_error)
            })?;
            print_line(format!(
                "imported {} bundle: vault_id={} generation={} folders={} items={} blobs={}",
                kind_label(report.kind),
                hex(&report.vault_id),
                report.generation,
                report.folders,
                report.items,
                report.blobs
            ))
        }
        Command::ChangePassphrase { vault } => {
            let current = prompter.secret("Current passphrase: ")?;
            let session = open_session(&vault, false, &current, &cancel)?;
            let new = prompt_new_passphrase(&mut prompter)?;
            session
                .change_passphrase(current.as_bytes(), new.as_bytes(), &cancel)
                .map_err(vault_error)?;
            print_line(
                "passphrase changed; copies of the old header and old bundles still accept the old passphrase".into(),
            )
        }
        Command::ResetPassphrase { vault } => {
            let recovery = prompter.secret("Recovery key: ")?;
            let session = open_session(&vault, true, &recovery, &cancel)?;
            let new = prompt_new_passphrase(&mut prompter)?;
            session
                .reset_passphrase_with_recovery(recovery.as_bytes(), new.as_bytes(), &cancel)
                .map_err(vault_error)?;
            print_line(
                "passphrase set with the recovery key; old header copies and old bundles still accept the old passphrase".into(),
            )
        }
        Command::RotateRecovery {
            vault,
            use_recovery,
        } => {
            let credential = prompt_credential(&mut prompter, use_recovery)?;
            let session = open_session(&vault, use_recovery, &credential, &cancel)?;
            let header_credential = if use_recovery {
                HeaderCredential::Recovery(credential.as_bytes())
            } else {
                HeaderCredential::Passphrase(credential.as_bytes())
            };
            session
                .rotate_recovery(
                    header_credential,
                    |mnemonic| confirm_mnemonic(&mut prompter, mnemonic),
                    &cancel,
                )
                .map_err(vault_error)?;
            print_line(
                "recovery key rotated; copies of the old header and old bundles still accept the old recovery key".into(),
            )
        }
        Command::Gc {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let report = vault.garbage_collect(&cancel).map_err(vault_error)?;
            print_line(format!(
                "gc: quarantined={} unexpected_entries={} stale_temp_removed={}",
                report.quarantined, report.unexpected_entries, report.stale_temp_removed
            ))
        }
        Command::Quarantine {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let report = vault.quarantine_report().map_err(vault_error)?;
            print_line(format!(
                "quarantine: recognized_files={} total_bytes={} unexpected_entries={}",
                report.recognized_files, report.total_bytes, report.unexpected_entries
            ))
        }
        Command::PurgeQuarantine {
            vault,
            use_recovery,
        } => {
            let (vault, _cred) = unlock(&vault, use_recovery, &mut prompter, &cancel)?;
            let report = vault.quarantine_report().map_err(vault_error)?;
            print_line(format!(
                "quarantine: recognized_files={} total_bytes={} unexpected_entries={}",
                report.recognized_files, report.total_bytes, report.unexpected_entries
            ))?;
            let answer = prompter
                .line("Permanent deletion. Type DELETE to confirm permanent quarantine purge: ")?;
            let confirmation = QuarantinePurgeConfirmation {
                confirm_permanent: answer == "DELETE",
                expected_files: report.recognized_files,
                expected_bytes: report.total_bytes,
            };
            if answer != "DELETE" {
                return Err("purge cancelled; nothing was deleted".into());
            }
            let purged = vault
                .purge_quarantine(confirmation, &cancel)
                .map_err(vault_error)?;
            print_line(format!("purged quarantine files: {purged}"))
        }
    }
}

fn cmd_create(vault: &Path, prompter: &mut Prompter, cancel: &CancellationToken) -> CliResult<()> {
    let passphrase = prompt_new_passphrase(prompter)?;
    UnlockedVault::create_vault(
        vault,
        passphrase.as_bytes(),
        |mnemonic| confirm_mnemonic(prompter, mnemonic),
        false,
        cancel,
    )
    .map_err(vault_error)?;
    print_line("vault created".into())
}

fn cmd_info(vault: &UnlockedVault) -> CliResult<()> {
    let manifest = vault.manifest().map_err(vault_error)?;
    let read_only = vault.is_read_only().map_err(vault_error)?;
    let blobs = count_blobs(&manifest);
    print_line(format!(
        "vault_id={} generation={} read_only={} folders={} items={} blobs={}",
        hex(&vault.vault_id().map_err(vault_error)?),
        manifest.generation,
        read_only,
        manifest.folders.len(),
        manifest.items.len(),
        blobs
    ))
}

fn cmd_list(vault: &UnlockedVault) -> CliResult<()> {
    let manifest = vault.manifest().map_err(vault_error)?;
    let mut out = io::stdout().lock();
    for folder in &manifest.folders {
        writeln!(
            out,
            "folder {} parent={} name={}",
            hex(&folder.folder_id),
            optional_id(folder.parent_id),
            folder.name
        )
        .map_err(|_| "failed to write output".to_string())?;
    }
    for item in &manifest.items {
        writeln!(
            out,
            "item {} folder={} name={} mime={} kind={} scrub={} size={} chunks={} thumbnail={}",
            hex(&item.file_id),
            optional_id(item.folder_id),
            item.name,
            item.mime,
            kind_label_item(item.kind),
            scrub_label(item.scrub),
            item.size,
            item.chunk_count,
            if item.thumbnail.is_some() {
                "yes"
            } else {
                "no"
            }
        )
        .map_err(|_| "failed to write output".to_string())?;
    }
    out.flush()
        .map_err(|_| "failed to write output".to_string())
}

fn cmd_verify_vault(vault: &UnlockedVault, cancel: &CancellationToken) -> CliResult<()> {
    let manifest = vault.manifest().map_err(vault_error)?;
    let mut chunks = 0usize;
    let mut thumbnails = 0usize;
    for item in &manifest.items {
        for index in 0..item.chunk_count {
            let start = index
                .checked_mul(item.chunk_size)
                .ok_or_else(|| "manifest chunk arithmetic overflow".to_string())?;
            let remaining = item.size.saturating_sub(start);
            let length = remaining.min(item.chunk_size);
            let plain = vault
                .read_range(item.file_id, start, length, cancel)
                .map_err(vault_error)?;
            drop(plain);
            chunks += 1;
        }
        if let Some((_format, plain)) = vault
            .read_thumbnail(item.file_id, cancel)
            .map_err(vault_error)?
        {
            drop(plain);
            thumbnails += 1;
        }
    }
    print_line(format!(
        "vault verified: folders={} items={} chunks={} thumbnails={}",
        manifest.folders.len(),
        manifest.items.len(),
        chunks,
        thumbnails
    ))
}

const MODE_B_WARNING: &str = "This keeps the original file, including its metadata (for example GPS location, capture time and device details). That metadata will be inside your encrypted vault and will be restored on export. Continue only if you need the original bytes.";
const HEIC_LOCATION_WARNING: &str = "HEIC, HEIF and AVIF files are not scrubbed in this version. The original file will be stored unchanged, with all metadata including possible GPS location, embedded thumbnails, depth or gain maps and other auxiliary images. This metadata stays inside the encrypted vault and is restored on export. Store this file only if you accept that. Do you give explicit consent?";

fn validate_import_consent(
    mode_b: bool,
    accept_metadata_warning: bool,
    accept_heic_location_data: bool,
) -> CliResult<()> {
    if mode_b {
        if !accept_metadata_warning {
            return Err(format!(
                "Mode B keeps unscrubbed originals. Warning: {MODE_B_WARNING} Re-run with --accept-metadata-warning only if you accept this."
            ));
        }
        if accept_heic_location_data {
            let _ = writeln!(io::stderr().lock(), "warning: {HEIC_LOCATION_WARNING}");
        } else {
            let _ = writeln!(io::stderr().lock(), "warning: {MODE_B_WARNING}");
        }
    } else if accept_metadata_warning || accept_heic_location_data {
        return Err(
            "--accept-metadata-warning and --accept-heic-location-data are only valid with --mode-b; Mode A is the default"
                .to_string(),
        );
    }
    Ok(())
}

fn media_error_text(error: vault_media::MediaError) -> String {
    match error {
        vault_media::MediaError::LocationDataConsentRequired => format!(
            "{HEIC_LOCATION_WARNING} This file was not stored. Re-run with --mode-b --accept-metadata-warning --accept-heic-location-data only if you give explicit consent."
        ),
        vault_media::MediaError::UnsupportedModeA { format } => format!(
            "This file type ({format}) could not be scrubbed safely, so it was not stored. You can convert it outside Durgo, or choose Mode B after reading the metadata warning."
        ),
        vault_media::MediaError::UnsupportedFormat => "This file could not be scrubbed safely, so it was not stored. You can convert it outside Durgo, or choose Mode B after reading the metadata warning.".to_string(),
        other => format!("{other}. This file was not stored."),
    }
}

fn item_kind(kind: vault_media::MediaKind) -> ItemKind {
    match kind {
        vault_media::MediaKind::Image => ItemKind::Image,
        vault_media::MediaKind::Video => ItemKind::Video,
        vault_media::MediaKind::Audio => ItemKind::Audio,
        vault_media::MediaKind::Other => ItemKind::Other,
    }
}

fn cmd_import(
    vault: &UnlockedVault,
    files: &[PathBuf],
    folder: Option<[u8; 16]>,
    mode_b: bool,
    accept_heic_location_data: bool,
    cancel: &CancellationToken,
) -> CliResult<()> {
    let choice = if mode_b {
        vault_media::ImportChoice::PreserveOriginal {
            location_data_consent: accept_heic_location_data,
        }
    } else {
        vault_media::ImportChoice::Scrub
    };

    let mut metadata = Vec::with_capacity(files.len());
    let mut prepared = Vec::with_capacity(files.len());
    for (index, path) in files.iter().enumerate() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "input file name is not valid UTF-8".to_string())?
            .to_string();
        let file =
            File::open(path).map_err(|_| format!("input {}: failed to open file", index + 1))?;
        let item = vault_media::prepare(Box::new(file), choice)
            .map_err(|error| format!("input {}: {}", index + 1, media_error_text(error)))?;
        let scrub = match item.status {
            vault_media::ScrubStatus::Scrubbed => ScrubMode::ModeA,
            vault_media::ScrubStatus::PreservedOriginal => ScrubMode::ModeB,
        };
        metadata.push(ItemMetadata {
            folder_id: folder,
            name,
            mime: item.mime.to_string(),
            kind: item_kind(item.kind),
            scrub,
            duration_ms: None,
            chunk_size: None,
            thumbnail: None,
        });
        prepared.push(item);
    }

    let mut inputs: Vec<ItemInput<'_>> = Vec::with_capacity(files.len());
    for (meta, item) in metadata.into_iter().zip(prepared.iter_mut()) {
        inputs.push(ItemInput {
            metadata: meta,
            reader: item.reader(),
        });
    }
    let report = vault
        .import_items(&mut inputs, cancel)
        .map_err(vault_error)?;
    for item in &report.committed {
        print_line(format!(
            "imported {} name={}{} size={} chunks={}",
            hex(&item.file_id),
            item.name,
            if item.renamed { " (renamed)" } else { "" },
            item.size,
            item.chunk_count
        ))?;
    }
    if let Some(failure) = report.failure {
        return Err(format!(
            "imported {} item(s) before failure: {failure}",
            report.committed.len()
        ));
    }
    Ok(())
}

fn cmd_export_item(
    vault: &UnlockedVault,
    file_id: [u8; 16],
    output: &Path,
    cancel: &CancellationToken,
) -> CliResult<()> {
    let manifest = vault.manifest().map_err(vault_error)?;
    let item = manifest
        .items
        .iter()
        .find(|item| item.file_id == file_id)
        .ok_or_else(|| VaultError::NotFound.to_string())?;
    let size = item.size;
    let chunk_size = item.chunk_size;
    let mut file = create_new_output(output)?;
    let mut offset = 0u64;
    let result = (|| -> CliResult<()> {
        while offset < size {
            let remaining = size - offset;
            let length = remaining.min(chunk_size);
            let plain = vault
                .read_range(file_id, offset, length, cancel)
                .map_err(vault_error)?;
            file.write_all(&plain)
                .map_err(|_| "failed to write export file".to_string())?;
            drop(plain);
            offset += length;
        }
        file.sync_all()
            .map_err(|_| "failed to sync export file".to_string())?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(output);
        return Err(error);
    }
    print_line(format!("exported item bytes={size}"))
}

fn cmd_export_thumbnail(
    vault: &UnlockedVault,
    file_id: [u8; 16],
    output: &Path,
    cancel: &CancellationToken,
) -> CliResult<()> {
    let (format, plain) = vault
        .read_thumbnail(file_id, cancel)
        .map_err(vault_error)?
        .ok_or_else(|| "item has no thumbnail".to_string())?;
    let mut file = create_new_output(output)?;
    let result = file
        .write_all(&plain)
        .and_then(|()| file.sync_all())
        .map_err(|_| "failed to write export file".to_string());
    drop(file);
    let bytes = plain.len();
    drop(plain);
    if let Err(error) = result {
        let _ = fs::remove_file(output);
        return Err(error);
    }
    print_line(format!(
        "exported thumbnail format={} bytes={bytes}",
        thumbnail_label(format)
    ))
}

fn create_new_output(output: &Path) -> CliResult<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|_| "cannot create export destination (it must not already exist)".to_string())
}

fn unlock(
    vault: &Path,
    use_recovery: bool,
    prompter: &mut Prompter,
    cancel: &CancellationToken,
) -> CliResult<(UnlockedVault, Zeroizing<String>)> {
    let credential = prompt_credential(prompter, use_recovery)?;
    let session = open_session(vault, use_recovery, &credential, cancel)?;
    Ok((session, credential))
}

fn prompt_credential(prompter: &mut Prompter, use_recovery: bool) -> CliResult<Zeroizing<String>> {
    let label = if use_recovery {
        "Recovery key: "
    } else {
        "Passphrase: "
    };
    prompter.secret(label)
}

fn credential_for<'a>(use_recovery: bool, secret: &'a str) -> Credential<'a> {
    if use_recovery {
        Credential::Recovery(secret.as_bytes())
    } else {
        Credential::Passphrase(secret.as_bytes())
    }
}

fn open_session(
    vault: &Path,
    use_recovery: bool,
    credential: &str,
    cancel: &CancellationToken,
) -> CliResult<UnlockedVault> {
    UnlockedVault::open_vault(vault, credential_for(use_recovery, credential), cancel)
        .map_err(vault_error)
}

fn prompt_new_passphrase(prompter: &mut Prompter) -> CliResult<Zeroizing<String>> {
    let first = prompter.secret("New passphrase: ")?;
    let second = prompter.secret("Confirm new passphrase: ")?;
    if first.as_str() != second.as_str() {
        return Err("passphrases do not match".to_string());
    }
    Ok(first)
}

enum SourceInput {
    Path(PathBuf),
    Parts(Vec<Vec<u8>>),
}

impl SourceInput {
    fn with_source<T>(&self, f: impl FnOnce(BundleSource<'_>) -> CliResult<T>) -> CliResult<T> {
        match self {
            Self::Path(path) => {
                let is_dir = fs::symlink_metadata(path)
                    .map(|meta| meta.file_type().is_dir())
                    .unwrap_or(false);
                if is_dir {
                    f(BundleSource::Folder(path))
                } else {
                    f(BundleSource::ArchivePath(path))
                }
            }
            Self::Parts(parts) => {
                let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                f(BundleSource::SelectedParts(&refs))
            }
        }
    }
}

fn choose_source(path: Option<PathBuf>, parts: Vec<PathBuf>) -> CliResult<SourceInput> {
    match (path, parts.is_empty()) {
        (Some(_), false) => Err("choose either --path or --parts, not both".to_string()),
        (None, true) => Err("provide --path or --parts".to_string()),
        (Some(path), true) => Ok(SourceInput::Path(path)),
        (None, false) => {
            let mut loaded = Vec::with_capacity(parts.len());
            for path in parts {
                let bytes =
                    fs::read(&path).map_err(|_| "failed to read selected part file".to_string())?;
                loaded.push(bytes);
            }
            Ok(SourceInput::Parts(loaded))
        }
    }
}

fn resolve_parent(value: Option<&str>, current: Option<[u8; 16]>) -> CliResult<Option<[u8; 16]>> {
    match value {
        None => Ok(current),
        Some("root") => Ok(None),
        Some(id) => Ok(Some(parse_id(id)?)),
    }
}

fn parse_id(value: &str) -> CliResult<[u8; 16]> {
    let bytes = value.as_bytes();
    if bytes.len() != 32 {
        return Err("ID must be exactly 32 hexadecimal characters".to_string());
    }
    let mut out = [0u8; 16];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_digit(pair[0])
            .ok_or_else(|| "ID must contain only hexadecimal characters".to_string())?;
        let low = hex_digit(pair[1])
            .ok_or_else(|| "ID must contain only hexadecimal characters".to_string())?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn optional_id(id: Option<[u8; 16]>) -> String {
    id.map(|value| hex(&value))
        .unwrap_or_else(|| "root".to_string())
}

fn vault_error(error: VaultError) -> String {
    error.to_string()
}

fn print_line(line: String) -> CliResult<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .map_err(|_| "failed to write output".to_string())
}

fn count_blobs(manifest: &Manifest) -> usize {
    manifest
        .items
        .iter()
        .map(|item| item.chunks.len() + usize::from(item.thumbnail.is_some()))
        .sum()
}

fn kind_label(kind: BundleKind) -> &'static str {
    match kind {
        BundleKind::Folder => "folder",
        BundleKind::Archive => "archive",
        BundleKind::Parts => "parts",
    }
}

fn kind_label_item(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Image => "image",
        ItemKind::Video => "video",
        ItemKind::Audio => "audio",
        ItemKind::Other => "other",
    }
}

fn scrub_label(scrub: ScrubMode) -> &'static str {
    match scrub {
        ScrubMode::ModeA => "mode-a",
        ScrubMode::ModeB => "mode-b",
    }
}

fn thumbnail_label(format: ThumbnailFormat) -> &'static str {
    match format {
        ThumbnailFormat::Jpeg => "jpeg",
        ThumbnailFormat::Png => "png",
        ThumbnailFormat::WebP => "webp",
    }
}
