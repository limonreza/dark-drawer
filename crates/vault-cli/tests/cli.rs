#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_vault-cli");
const PASS1: &str = "correct horse battery staple";
const PASS2: &str = "a second long passphrase value";
const PASS3: &str = "a third long passphrase value";
const PASS4: &str = "a fourth long passphrase value";
const PASS5: &str = "a fifth long passphrase value";

fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("drgo-cli-")
        .tempdir()
        .unwrap()
}

fn spawn(args: &[&str]) -> Child {
    Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn run(args: &[&str], input: &str) -> Output {
    let mut child = spawn(args);
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn run_ok(args: &[&str], input: &str) -> String {
    let output = run(args, input);
    assert!(
        output.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run_err(args: &[&str], input: &str) -> String {
    let output = run(args, input);
    assert!(!output.status.success(), "command unexpectedly succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_with_recovery(
    args: &[&str],
    credential: &str,
    confirm_passphrase: bool,
) -> (String, String) {
    let mut child = spawn(args);
    let mut stdin = child.stdin.take().unwrap();
    if confirm_passphrase {
        write!(stdin, "{credential}\n{credential}\n").unwrap();
    } else {
        writeln!(stdin, "{credential}").unwrap();
    }
    stdin.flush().unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mnemonic;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "output ended before recovery key was shown");
        if let Some(rest) = line.strip_prefix("recovery_key: ") {
            mnemonic = rest.trim().to_string();
            break;
        }
    }
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    assert_eq!(words.len(), 24);
    write!(stdin, "{}\n{}\n{}\n", words[2], words[11], words[20]).unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "command failed\nstdout: {rest}\nstderr: {stderr}"
    );
    (mnemonic, rest)
}

fn ids_from(output: &str, prefix: &str) -> Vec<String> {
    output
        .lines()
        .filter(|line| line.starts_with(prefix))
        .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
        .collect()
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn write_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

#[test]
fn cli_end_to_end_phase1_and_phase2_features() {
    let dir = tempdir();
    let vault = dir.path().join("vault");
    let vault_s = path_str(&vault);

    let (mnemonic, rest) = run_with_recovery(&["create", vault_s], PASS1, true);
    assert!(rest.contains("vault created"));
    assert_eq!(mnemonic.split_whitespace().count(), 24);

    let folders = run_ok(&["create-folder", vault_s, "Photos"], &format!("{PASS1}\n"));
    let photo_folder = ids_from(&folders, "folder ").remove(0);
    assert!(folders.contains("name=Photos"));

    let top = run_ok(&["create-folder", vault_s, "Top"], &format!("{PASS1}\n"));
    let top_folder = ids_from(&top, "folder ").remove(0);

    let moved = run_ok(
        &[
            "move-folder",
            vault_s,
            &photo_folder,
            "--parent",
            &top_folder,
        ],
        &format!("{PASS1}\n"),
    );
    assert!(moved.contains("moved folder name=Photos"));

    let src = dir.path().join("photo.jpg");
    let data = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vault-media/tests/fixtures/cover.jpg"),
    )
    .unwrap();
    write_file(&src, &data);
    let imports = run_ok(
        &[
            "import",
            vault_s,
            path_str(&src),
            path_str(&src),
            "--folder",
            &photo_folder,
            "--mode-b",
            "--accept-metadata-warning",
        ],
        &format!("{PASS1}\n"),
    );
    let item_ids = ids_from(&imports, "imported ");
    assert_eq!(item_ids.len(), 2);
    assert!(imports.contains("name=photo.jpg"));
    assert!(imports.contains("name=photo (2).jpg (renamed)"));

    let rename = run_ok(
        &["move-item", vault_s, &item_ids[0], "--name", "renamed.jpg"],
        &format!("{PASS1}\n"),
    );
    assert!(rename.contains("moved item name=renamed.jpg"));

    let list = run_ok(&["list", vault_s], &format!("{PASS1}\n"));
    assert!(list.contains(&format!("folder {photo_folder}")));
    assert!(list.contains("name=Photos"));
    assert!(list.contains("name=renamed.jpg"));
    assert!(list.contains("name=photo (2).jpg"));
    assert!(list.contains("mime=image/jpeg"));
    assert!(list.contains("kind=image"));
    assert!(list.contains("scrub=mode-b"));

    let info = run_ok(&["info", vault_s], &format!("{PASS1}\n"));
    assert!(info.contains("folders=2"));
    assert!(info.contains("items=2"));
    assert!(info.contains("blobs=2"));

    let verify = run_ok(&["verify-vault", vault_s], &format!("{PASS1}\n"));
    assert!(verify.contains("vault verified: folders=2 items=2 chunks=2 thumbnails=0"));

    let exported = dir.path().join("exported.jpg");
    let export_out = run_ok(
        &["export-item", vault_s, &item_ids[0], path_str(&exported)],
        &format!("{PASS1}\n"),
    );
    assert!(export_out.contains(&format!("bytes={}", data.len())));
    assert_eq!(fs::read(&exported).unwrap(), data);
    let overwrite_err = run_err(
        &["export-item", vault_s, &item_ids[0], path_str(&exported)],
        &format!("{PASS1}\n"),
    );
    assert!(overwrite_err.contains("must not already exist"));
    assert_eq!(fs::read(&exported).unwrap(), data);

    let thumb_err = run_err(
        &[
            "export-thumbnail",
            vault_s,
            &item_ids[0],
            path_str(&dir.path().join("thumb.bin")),
        ],
        &format!("{PASS1}\n"),
    );
    assert!(thumb_err.contains("no thumbnail"));

    // Folder, archive and split-part bundle export, quick and full verify.
    let folder_bundle = dir.path().join("bundle-folder");
    let archive_bundle = dir.path().join("bundle.drg");
    let parts_bundle = dir.path().join("bundle-parts");
    let folder_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&folder_bundle),
            "--format",
            "folder",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(folder_out.contains("exported folder bundle: blobs=2"));
    let archive_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&archive_bundle),
            "--format",
            "archive",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(archive_out.contains("exported archive bundle: blobs=2"));
    let parts_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&parts_bundle),
            "--format",
            "parts",
            "--part-size",
            "1048576",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(parts_out.contains("exported parts bundle: blobs=2"));

    let quick_folder = run_ok(
        &[
            "verify-bundle",
            "--path",
            path_str(&folder_bundle),
            "--quick",
        ],
        "",
    );
    assert!(quick_folder.contains("NOT TAMPER-PROOF"));
    let quick_archive = run_ok(
        &[
            "verify-bundle",
            "--path",
            path_str(&archive_bundle),
            "--quick",
        ],
        "",
    );
    assert!(quick_archive.contains("kind=archive"));
    assert!(quick_archive.contains("NOT UNLOCKED"));

    let full_archive = run_ok(
        &["verify-bundle", "--path", path_str(&archive_bundle)],
        &format!("{PASS1}\n"),
    );
    assert!(full_archive.contains("full verify ok"));
    assert!(full_archive.contains("items=2"));
    assert!(full_archive.contains("blobs=2"));

    let mut part_paths = Vec::new();
    for entry in fs::read_dir(&parts_bundle).unwrap() {
        part_paths.push(entry.unwrap().path());
    }
    assert_eq!(part_paths.len(), 1);
    let mut part_args = vec!["verify-bundle".to_string(), "--parts".to_string()];
    for path in &part_paths {
        part_args.push(path_str(path).to_string());
    }
    part_args.push("--quick".to_string());
    let part_args_ref: Vec<&str> = part_args.iter().map(String::as_str).collect();
    let quick_parts = run_ok(&part_args_ref, "");
    assert!(quick_parts.contains("kind=parts"));

    let mut full_part_args = vec!["verify-bundle".to_string(), "--parts".to_string()];
    for path in &part_paths {
        full_part_args.push(path_str(path).to_string());
    }
    let full_part_args_ref: Vec<&str> = full_part_args.iter().map(String::as_str).collect();
    let full_parts = run_ok(&full_part_args_ref, &format!("{PASS1}\n"));
    assert!(full_parts.contains("full verify ok"));
    assert!(full_parts.contains("kind=parts"));

    // Import bundle into a new vault; destination must be absent.
    let imported_vault = dir.path().join("vault-imported");
    let import_out = run_ok(
        &[
            "import-bundle",
            path_str(&imported_vault),
            "--path",
            path_str(&archive_bundle),
        ],
        &format!("{PASS1}\n"),
    );
    assert!(import_out.contains("imported archive bundle"));
    assert!(import_out.contains("items=2"));
    let list2 = run_ok(&["list", path_str(&imported_vault)], &format!("{PASS1}\n"));
    assert!(list2.contains("name=renamed.jpg"));
    assert!(list2.contains("name=photo (2).jpg"));
    let duplicate_err = run_err(
        &[
            "import-bundle",
            path_str(&imported_vault),
            "--path",
            path_str(&archive_bundle),
        ],
        &format!("{PASS1}\n"),
    );
    assert!(duplicate_err.contains("already exists"));
    let wrong_pass = run_err(&["list", vault_s], "this is the wrong passphrase\n");
    assert!(wrong_pass.contains("wrong") || wrong_pass.contains("damaged"));

    // Delete one item and verify only the remaining one stays readable.
    let deleted = run_ok(
        &["delete-items", vault_s, &item_ids[1]],
        &format!("{PASS1}\n"),
    );
    assert!(deleted.contains("deleted items: 1"));
    let verify_after = run_ok(&["verify-vault", vault_s], &format!("{PASS1}\n"));
    assert!(verify_after.contains("items=1 chunks=1"));
    let missing_err = run_err(
        &[
            "export-item",
            vault_s,
            &item_ids[1],
            path_str(&dir.path().join("missing.bin")),
        ],
        &format!("{PASS1}\n"),
    );
    assert!(missing_err.contains("not found"));

    // Simulate an orphan ciphertext blob, then exercise GC, inspection and
    // explicit quarantine purge confirmation.
    let blobs_dir = vault.join("blobs");
    let existing_blob = fs::read_dir(&blobs_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let orphan = blobs_dir.join("11111111111111111111111111111111.blob");
    fs::copy(existing_blob, &orphan).unwrap();
    let gc = run_ok(&["gc", vault_s], &format!("{PASS1}\n"));
    assert!(gc.contains("quarantined=1"));
    let quarantine = run_ok(&["quarantine", vault_s], &format!("{PASS1}\n"));
    assert!(quarantine.contains("recognized_files=1"));
    let cancel_purge = run(&["purge-quarantine", vault_s], &format!("{PASS1}\nNO\n"));
    assert!(!cancel_purge.status.success());
    let still_there = run_ok(&["quarantine", vault_s], &format!("{PASS1}\n"));
    assert!(still_there.contains("recognized_files=1"));
    let purged = run_ok(
        &["purge-quarantine", vault_s],
        &format!("{PASS1}\nDELETE\n"),
    );
    assert!(purged.contains("purged quarantine files: 1"));
    let empty = run_ok(&["quarantine", vault_s], &format!("{PASS1}\n"));
    assert!(empty.contains("recognized_files=0"));
}

#[test]
fn cli_credential_rotation_and_recovery_flows() {
    let dir = tempdir();
    let vault = dir.path().join("vault");
    let vault_s = path_str(&vault);

    let (mnemonic1, _) = run_with_recovery(&["create", vault_s], PASS1, true);

    run_ok(
        &["change-passphrase", vault_s],
        &format!("{PASS1}\n{PASS2}\n{PASS2}\n"),
    );
    assert!(
        !run(&["list", vault_s], &format!("{PASS1}\n"))
            .status
            .success()
    );
    run_ok(&["list", vault_s], &format!("{PASS2}\n"));

    run_ok(
        &["reset-passphrase", vault_s],
        &format!("{mnemonic1}\n{PASS3}\n{PASS3}\n"),
    );
    assert!(
        !run(&["list", vault_s], &format!("{PASS2}\n"))
            .status
            .success()
    );
    run_ok(&["list", vault_s], &format!("{PASS3}\n"));

    let (mnemonic2, rest) = run_with_recovery(&["rotate-recovery", vault_s], PASS3, false);
    assert!(rest.contains("recovery key rotated"));
    assert_ne!(mnemonic1, mnemonic2);

    let old_recovery_err = run_err(
        &["reset-passphrase", vault_s],
        &format!("{mnemonic1}\n{PASS4}\n{PASS4}\n"),
    );
    assert!(old_recovery_err.contains("wrong") || old_recovery_err.contains("damaged"));

    run_ok(
        &["reset-passphrase", vault_s],
        &format!("{mnemonic2}\n{PASS4}\n{PASS4}\n"),
    );
    run_ok(&["list", vault_s], &format!("{PASS4}\n"));
    let verify_recovery = run_ok(
        &["verify-vault", vault_s, "--use-recovery"],
        &format!("{mnemonic2}\n"),
    );
    assert!(verify_recovery.contains("vault verified"));

    // Rotate again using the recovery key itself as the authorizing credential.
    let (mnemonic3, _) = run_with_recovery(
        &["rotate-recovery", vault_s, "--use-recovery"],
        &mnemonic2,
        false,
    );
    assert_ne!(mnemonic2, mnemonic3);
    run_ok(
        &["reset-passphrase", vault_s],
        &format!("{mnemonic3}\n{PASS5}\n{PASS5}\n"),
    );
    run_ok(&["list", vault_s], &format!("{PASS5}\n"));
}

fn item_id_by_name(list: &str, name: &str) -> String {
    list.lines()
        .find(|line| {
            line.starts_with("item ")
                && line
                    .split_whitespace()
                    .any(|token| token == format!("name={name}"))
        })
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap()
        .to_string()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    vault_core::crypto::aead::sha256(data)
}

#[test]
fn cli_exports_and_imports_all_bundle_kinds_and_negative_cases() {
    let dir = tempdir();
    let vault = dir.path().join("vault-source");
    let vault_s = path_str(&vault);

    let (mnemonic, _) = run_with_recovery(&["create", vault_s], PASS1, true);

    // Build deterministic test files: empty, small, and more than one default
    // 4 MiB chunk.
    let empty_data: &[u8] = &[];
    let mut small_data = Vec::with_capacity(1024);
    for i in 0..1024u32 {
        small_data.push((i.wrapping_mul(31) & 0xff) as u8);
    }
    let large_len = 4 * 1024 * 1024 + 12_345;
    let mut large_data = Vec::with_capacity(large_len);
    for i in 0..large_len {
        large_data.push((i.wrapping_mul(17).wrapping_add(i >> 8) & 0xff) as u8);
    }
    let originals: [(&str, &[u8]); 3] = [
        ("empty.bin", empty_data),
        ("small.bin", &small_data),
        ("large.bin", &large_data),
    ];
    let mut source_paths = Vec::new();
    for (name, data) in originals {
        let path = dir.path().join(name);
        write_file(&path, data);
        source_paths.push(path);
    }
    let import_args = vec![
        "import",
        vault_s,
        path_str(&source_paths[0]),
        path_str(&source_paths[1]),
        path_str(&source_paths[2]),
        "--mode-b",
        "--accept-metadata-warning",
    ];
    let imported = run_ok(&import_args, &format!("{PASS1}\n"));
    assert!(imported.contains("name=empty.bin"));
    assert!(imported.contains("name=small.bin"));
    assert!(imported.contains("name=large.bin"));
    assert!(imported.contains("size=0 chunks=0"));
    assert!(imported.contains("size=1024 chunks=1"));
    assert!(imported.contains(&format!("size={large_len} chunks=2")));

    let original_list = run_ok(&["list", vault_s], &format!("{PASS1}\n"));
    assert!(original_list.contains("name=empty.bin"));
    assert!(original_list.contains("name=small.bin"));
    assert!(original_list.contains("name=large.bin"));

    // Wrong passphrase is rejected.
    let wrong_pass = run_err(
        &["list", vault_s],
        "this is definitely not the right passphrase\n",
    );
    assert!(wrong_pass.contains("wrong") || wrong_pass.contains("damaged"));

    // Export folder, single-file archive and split-parts bundles.
    let folder_bundle = dir.path().join("bundle-folder");
    let archive_bundle = dir.path().join("bundle.drg");
    let parts_bundle = dir.path().join("bundle-parts");
    let folder_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&folder_bundle),
            "--format",
            "folder",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(folder_out.contains("exported folder bundle"));
    let archive_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&archive_bundle),
            "--format",
            "archive",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(archive_out.contains("exported archive bundle"));
    let parts_out = run_ok(
        &[
            "export-bundle",
            vault_s,
            path_str(&parts_bundle),
            "--format",
            "parts",
            "--part-size",
            "1048576",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(parts_out.contains("exported parts bundle"));

    let mut part_paths: Vec<_> = fs::read_dir(&parts_bundle)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    part_paths.sort();
    assert!(
        part_paths.len() > 1,
        "split bundle should have more than one part"
    );

    // Recovery reset changes the source vault credential.
    run_ok(
        &["reset-passphrase", vault_s],
        &format!("{mnemonic}\n{PASS2}\n{PASS2}\n"),
    );
    assert!(
        !run(&["list", vault_s], &format!("{PASS1}\n"))
            .status
            .success()
    );
    run_ok(&["list", vault_s], &format!("{PASS2}\n"));

    // Delete the source vault. All imported data now comes from the bundles.
    fs::remove_dir_all(&vault).unwrap();
    assert!(!vault.exists());

    // Import each bundle with the original credential recorded in its header
    // and verify every item by exported SHA-256.
    let bundle_cases: Vec<(&str, Vec<String>)> = vec![
        (
            "folder",
            vec!["--path".to_string(), path_str(&folder_bundle).to_string()],
        ),
        (
            "archive",
            vec!["--path".to_string(), path_str(&archive_bundle).to_string()],
        ),
        ("parts", {
            let mut args = vec!["--parts".to_string()];
            args.extend(part_paths.iter().map(|p| path_str(p).to_string()));
            args
        }),
    ];
    for (label, selection) in bundle_cases {
        let imported_vault = dir.path().join(format!("vault-from-{label}"));
        let mut args = vec![
            "import-bundle".to_string(),
            path_str(&imported_vault).to_string(),
        ];
        args.extend(selection);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let import_out = run_ok(&arg_refs, &format!("{PASS1}\n"));
        assert!(
            import_out.contains("items=3"),
            "bundle {label}: {import_out}"
        );

        let list = run_ok(&["list", path_str(&imported_vault)], &format!("{PASS1}\n"));
        let verify = run_ok(
            &["verify-vault", path_str(&imported_vault)],
            &format!("{PASS1}\n"),
        );
        assert!(
            verify.contains("items=3 chunks=3"),
            "bundle {label}: {verify}"
        );

        for (name, expected) in originals {
            let item_id = item_id_by_name(&list, name);
            let exported_path = dir.path().join(format!("out-{label}-{name}"));
            run_ok(
                &[
                    "export-item",
                    path_str(&imported_vault),
                    &item_id,
                    path_str(&exported_path),
                ],
                &format!("{PASS1}\n"),
            );
            let exported = fs::read(&exported_path).unwrap();
            assert_eq!(
                sha256(&exported),
                sha256(expected),
                "sha mismatch for {name} from {label} bundle"
            );
        }
    }

    // Missing part: omitting a middle part must fail import.
    let missing_part_vault = dir.path().join("vault-missing-part");
    let mut missing_args = vec![
        "import-bundle".to_string(),
        path_str(&missing_part_vault).to_string(),
        "--parts".to_string(),
    ];
    for (index, path) in part_paths.iter().enumerate() {
        if index == part_paths.len() / 2 {
            continue;
        }
        missing_args.push(path_str(path).to_string());
    }
    let missing_refs: Vec<&str> = missing_args.iter().map(String::as_str).collect();
    let _ = run_err(&missing_refs, &format!("{PASS1}\n"));

    // Damaged part: flip one payload byte in a copy of a middle part.
    let damaged_parts_dir = dir.path().join("damaged-parts");
    fs::create_dir(&damaged_parts_dir).unwrap();
    let damaged_index = part_paths.len() / 2;
    let mut damaged_part_paths = Vec::new();
    for (index, path) in part_paths.iter().enumerate() {
        let target = damaged_parts_dir.join(path.file_name().unwrap());
        let mut bytes = fs::read(path).unwrap();
        if index == damaged_index {
            let midpoint = bytes.len() / 2;
            bytes[midpoint] ^= 0xff;
        }
        fs::write(&target, &bytes).unwrap();
        damaged_part_paths.push(target);
    }
    let damaged_vault = dir.path().join("vault-damaged-part");
    let mut damaged_args = vec![
        "import-bundle".to_string(),
        path_str(&damaged_vault).to_string(),
        "--parts".to_string(),
    ];
    damaged_args.extend(damaged_part_paths.iter().map(|p| path_str(p).to_string()));
    let damaged_refs: Vec<&str> = damaged_args.iter().map(String::as_str).collect();
    let _ = run_err(&damaged_refs, &format!("{PASS1}\n"));

    let mut damaged_verify_args = vec!["verify-bundle".to_string(), "--parts".to_string()];
    damaged_verify_args.extend(damaged_part_paths.iter().map(|p| path_str(p).to_string()));
    let damaged_verify_refs: Vec<&str> = damaged_verify_args.iter().map(String::as_str).collect();
    let _ = run_err(&damaged_verify_refs, &format!("{PASS1}\n"));
}

#[test]
fn cli_phase3_mode_a_and_consent_flows() {
    let dir = tempdir();
    let vault = dir.path().join("vault");
    let vault_s = path_str(&vault);
    run_with_recovery(&["create", vault_s], PASS1, true);

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vault-media/tests/fixtures");
    let jpeg = dir.path().join("cover.jpg");
    fs::copy(fixtures.join("cover.jpg"), &jpeg).unwrap();
    let jpeg_s = path_str(&jpeg);

    // Mode A is the default and scrubs metadata without extra flags.
    let imported = run_ok(&["import", vault_s, jpeg_s], &format!("{PASS1}\n"));
    let ids = ids_from(&imported, "imported ");
    assert_eq!(ids.len(), 1);
    let list = run_ok(&["list", vault_s], &format!("{PASS1}\n"));
    assert!(list.contains("name=cover.jpg"));
    assert!(list.contains("mime=image/jpeg"));
    assert!(list.contains("kind=image"));
    assert!(list.contains("scrub=mode-a"));

    let exported = dir.path().join("cover-out.jpg");
    run_ok(
        &["export-item", vault_s, &ids[0], path_str(&exported)],
        &format!("{PASS1}\n"),
    );
    let out = fs::read(&exported).unwrap();
    assert!(!out.windows(14).any(|w| w == b"SECRET_ARTIST"));
    assert!(!out.windows(14).any(|w| w == b"SECRET_COMMENT"));

    // Unrecognized bytes fail closed in Mode A and are not stored.
    let blob = dir.path().join("blob.bin");
    write_file(&blob, b"not a recognized media format");
    let blob_s = path_str(&blob);
    let err = run_err(&["import", vault_s, blob_s], &format!("{PASS1}\n"));
    assert!(err.contains("could not be scrubbed"));

    // Mode B requires explicit agreement to the metadata warning.
    let err = run_err(
        &["import", vault_s, blob_s, "--mode-b"],
        &format!("{PASS1}\n"),
    );
    assert!(err.contains("--accept-metadata-warning"));
    let ok = run_ok(
        &[
            "import",
            vault_s,
            blob_s,
            "--mode-b",
            "--accept-metadata-warning",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(ok.contains("name=blob.bin"));
    let list = run_ok(&["list", vault_s], &format!("{PASS1}\n"));
    assert!(list.contains("name=blob.bin"));
    assert!(list.contains("mime=application/octet-stream"));
    assert!(list.contains("kind=other"));
    assert!(list.contains("scrub=mode-b"));

    // HEIC/HEIF/AVIF Mode B needs the dedicated location-data consent.
    let heic = dir.path().join("image.heic");
    fs::copy(fixtures.join("image.heic"), &heic).unwrap();
    let heic_s = path_str(&heic);
    let err = run_err(
        &[
            "import",
            vault_s,
            heic_s,
            "--mode-b",
            "--accept-metadata-warning",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(err.contains("HEIC"));
    let ok = run_ok(
        &[
            "import",
            vault_s,
            heic_s,
            "--mode-b",
            "--accept-metadata-warning",
            "--accept-heic-location-data",
        ],
        &format!("{PASS1}\n"),
    );
    assert!(ok.contains("name=image.heic"));
    let list = run_ok(&["list", vault_s], &format!("{PASS1}\n"));
    assert!(list.contains("name=image.heic"));
    assert!(list.contains("mime=image/heic"));

    // Consent flags are rejected with default Mode A.
    let err = run_err(
        &["import", vault_s, jpeg_s, "--accept-metadata-warning"],
        &format!("{PASS1}\n"),
    );
    assert!(err.contains("only valid with --mode-b"));
}
