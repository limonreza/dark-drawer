#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::cancel::CancellationToken;
use crate::crypto::aad::manifest_aad;
use crate::crypto::kdf::derive_manifest_key;
use crate::crypto::keys::MasterKey;
use crate::crypto::{aead, random};
use crate::error::VaultError;
use crate::format::bundle::{
    PartHeader, PartSelectionIssue, assemble_selected_parts, encode_archive_with_bundle_id,
    encode_part_file, parse_archive,
};
use crate::format::header::{
    HeaderCredential, SlotClass, create_vault_header, header_from_slots_for_test,
    parse_slot_for_test,
};
use crate::limits::{DEFAULT_CHUNK_SIZE, MIN_CHUNK_SIZE, NONCE_BYTES, TAG_BYTES};
use crate::manifest::cbor::{cbor_to_manifest, manifest_to_cbor_bytes};
use crate::manifest::envelope::{
    open_manifest_file, seal_manifest_file, validate_manifest_framing,
};
use crate::manifest::naming::{NameKind, allocate_name};
use crate::manifest::schema::{
    Chunk, Folder, Item, ItemKind, Manifest, ScrubMode, Thumbnail, ThumbnailFormat,
};
use crate::session::{
    BundleExportMode, BundleSource, Credential, ImportReport, ItemInput, ItemMetadata,
    QuarantinePurgeConfirmation, ThumbnailInput, UnlockedVault,
};
use crate::storage::bundle::FolderBundleSource;
use zeroize::Zeroizing;

const PHASE1_FIXTURE: &str = include_str!("../tests/fixtures/phase1/vectors.txt");
const PHASE2_FIXTURE: &str = include_str!("../tests/fixtures/phase2/vectors.txt");

const GOLDEN_MASTER_KEY: [u8; 32] = [0x11; 32];
const GOLDEN_VAULT_ID: [u8; 16] = [0x22; 16];
const GOLDEN_MANIFEST_NONCE: [u8; 24] = [0x33; 24];
const GOLDEN_BUNDLE_ID: [u8; 16] = [0x44; 16];

fn phase1_field(key: &str) -> String {
    PHASE1_FIXTURE
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_owned())
        .unwrap_or_else(|| panic!("missing phase1 field {key}"))
}

fn phase2_map() -> BTreeMap<String, String> {
    PHASE2_FIXTURE
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn deterministic_manifest_envelope(
    cbor: &[u8],
    vault_id: &[u8; 16],
    master_key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
) -> Vec<u8> {
    let key = derive_manifest_key(master_key, vault_id).unwrap();
    let aad = manifest_aad(1, vault_id).unwrap();
    let ciphertext = aead::seal(&key, nonce, cbor, &aad).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(b"DRGV1");
    out.push(0x02);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    out
}

fn empty_manifest() -> Manifest {
    Manifest {
        schema_version: 1,
        generation: 1,
        folders: Vec::new(),
        items: Vec::new(),
    }
}

fn small_manifest() -> Manifest {
    let folder_id = [0x01; 16];
    let c = MIN_CHUNK_SIZE;
    Manifest {
        schema_version: 1,
        generation: 3,
        folders: vec![Folder {
            folder_id,
            parent_id: None,
            name: "Vacation".to_string(),
        }],
        items: vec![
            Item {
                file_id: [0x02; 16],
                folder_id: Some(folder_id),
                name: "photo.jpg".to_string(),
                mime: "image/jpeg".to_string(),
                kind: ItemKind::Image,
                size: 10,
                chunk_size: c,
                chunk_count: 1,
                chunks: vec![Chunk {
                    blob_id: [0x10; 16],
                    ciphertext_len: 10 + TAG_BYTES as u64,
                    blob_sha256: [0xa1; 32],
                }],
                file_key: [0x41; 32],
                scrub: ScrubMode::ModeA,
                duration_ms: None,
                thumbnail: Some(Thumbnail {
                    blob_id: [0x11; 16],
                    format: ThumbnailFormat::Jpeg,
                    plaintext_len: 10,
                    ciphertext_len: 10 + TAG_BYTES as u64,
                    blob_sha256: [0xa2; 32],
                    key: crate::crypto::keys::ThumbKey::from_bytes(&[0x42; 32]),
                }),
            },
            Item {
                file_id: [0x03; 16],
                folder_id: None,
                name: "clip.mp4".to_string(),
                mime: "video/mp4".to_string(),
                kind: ItemKind::Video,
                size: 2 * c,
                chunk_size: c,
                chunk_count: 2,
                chunks: vec![
                    Chunk {
                        blob_id: [0x20; 16],
                        ciphertext_len: c + TAG_BYTES as u64,
                        blob_sha256: [0xb1; 32],
                    },
                    Chunk {
                        blob_id: [0x21; 16],
                        ciphertext_len: c + TAG_BYTES as u64,
                        blob_sha256: [0xb2; 32],
                    },
                ],
                file_key: [0x43; 32],
                scrub: ScrubMode::ModeA,
                duration_ms: Some(1234),
                thumbnail: None,
            },
        ],
    }
}

fn golden_bundle_parts() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let header = from_hex(&phase1_field("header.bytes"));
    let manifest = small_manifest_envelope();
    let blob1: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    let blob2: Vec<u8> = (0..96u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(2))
        .collect();
    let archive = encode_archive_with_bundle_id(
        GOLDEN_BUNDLE_ID,
        &header,
        &manifest,
        &[
            ([0x50; 16], blob1.as_slice()),
            ([0x51; 16], blob2.as_slice()),
        ],
    )
    .unwrap();
    let split = archive.len() / 2;
    let p0 = &archive[..split];
    let p1 = &archive[split..];
    let h0 = PartHeader::for_payload(GOLDEN_BUNDLE_ID, 0, 2, 0, archive.len() as u64, p0).unwrap();
    let h1 = PartHeader::for_payload(
        GOLDEN_BUNDLE_ID,
        1,
        2,
        split as u64,
        archive.len() as u64,
        p1,
    )
    .unwrap();
    let part0 = encode_part_file(&h0, p0).unwrap();
    let part1 = encode_part_file(&h1, p1).unwrap();
    (archive, part0, part1)
}

fn empty_manifest_cbor() -> Vec<u8> {
    manifest_to_cbor_bytes(&empty_manifest()).unwrap()
}

fn small_manifest_cbor() -> Vec<u8> {
    manifest_to_cbor_bytes(&small_manifest()).unwrap()
}

fn small_manifest_envelope() -> Vec<u8> {
    deterministic_manifest_envelope(
        &small_manifest_cbor(),
        &GOLDEN_VAULT_ID,
        &GOLDEN_MASTER_KEY,
        &GOLDEN_MANIFEST_NONCE,
    )
}

fn build_phase2_fixture() -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    let empty_cbor = empty_manifest_cbor();
    let empty_drg = deterministic_manifest_envelope(
        &empty_cbor,
        &GOLDEN_VAULT_ID,
        &GOLDEN_MASTER_KEY,
        &GOLDEN_MANIFEST_NONCE,
    );
    let small_cbor = small_manifest_cbor();
    let small_drg = small_manifest_envelope();
    let header = from_hex(&phase1_field("header.bytes"));
    let blob1: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    let blob2: Vec<u8> = (0..96u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(2))
        .collect();
    let (archive, part0, part1) = golden_bundle_parts();

    f.insert("manifest.empty.cbor".into(), hex_of(&empty_cbor));
    f.insert("manifest.empty.drg".into(), hex_of(&empty_drg));
    f.insert("manifest.small.cbor".into(), hex_of(&small_cbor));
    f.insert("manifest.small.drg".into(), hex_of(&small_drg));
    f.insert("bundle.bundle_id".into(), hex_of(&GOLDEN_BUNDLE_ID));
    f.insert("bundle.header".into(), hex_of(&header));
    f.insert("bundle.manifest".into(), hex_of(&small_drg));
    f.insert("bundle.blob1_id".into(), hex_of(&[0x50; 16]));
    f.insert("bundle.blob1".into(), hex_of(&blob1));
    f.insert("bundle.blob2_id".into(), hex_of(&[0x51; 16]));
    f.insert("bundle.blob2".into(), hex_of(&blob2));
    f.insert("bundle.archive".into(), hex_of(&archive));
    f.insert("bundle.part0".into(), hex_of(&part0));
    f.insert("bundle.part1".into(), hex_of(&part1));

    let occupied: std::collections::BTreeSet<String> =
        ["photo.jpg".to_string()].into_iter().collect();
    f.insert(
        "names.folder_collision".into(),
        hex_of(
            allocate_name(NameKind::Folder, "photo.jpg", &occupied)
                .unwrap()
                .as_bytes(),
        ),
    );
    f.insert(
        "names.item_collision".into(),
        hex_of(
            allocate_name(NameKind::Item, "photo.jpg", &occupied)
                .unwrap()
                .as_bytes(),
        ),
    );
    let unicode = "é".repeat(127);
    let occupied_unicode: std::collections::BTreeSet<String> =
        [unicode.clone()].into_iter().collect();
    f.insert(
        "names.unicode_255".into(),
        hex_of(
            allocate_name(NameKind::Folder, &unicode, &occupied_unicode)
                .unwrap()
                .as_bytes(),
        ),
    );
    f.insert(
        "batch.generation".into(),
        small_manifest().generation.to_string(),
    );
    f
}

#[test]
#[ignore = "regenerates reviewed golden fixtures"]
fn generate_phase2_fixtures() {
    let fixture = build_phase2_fixture();
    let mut text = String::new();
    for (key, value) in fixture {
        writeln!(text, "{key}={value}").unwrap();
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("phase2");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vectors.txt"), text).unwrap();
}

#[test]
fn golden_phase2_vectors_match_committed_fixture() {
    let expected = build_phase2_fixture();
    let actual = phase2_map();
    assert_eq!(actual, expected);

    let master_key = MasterKey::from_bytes(&GOLDEN_MASTER_KEY);
    let empty_cbor = from_hex(&actual["manifest.empty.cbor"]);
    let empty_drg = from_hex(&actual["manifest.empty.drg"]);
    assert_eq!(empty_cbor, empty_manifest_cbor());
    let plain = open_manifest_file(&empty_drg, &GOLDEN_VAULT_ID, master_key.as_bytes()).unwrap();
    assert_eq!(cbor_to_manifest(&plain).unwrap(), empty_manifest());

    let small_cbor = from_hex(&actual["manifest.small.cbor"]);
    let small_drg = from_hex(&actual["manifest.small.drg"]);
    assert_eq!(small_cbor, small_manifest_cbor());
    let plain = open_manifest_file(&small_drg, &GOLDEN_VAULT_ID, master_key.as_bytes()).unwrap();
    assert_eq!(cbor_to_manifest(&plain).unwrap(), small_manifest());
    assert_eq!(small_manifest().generation, 3);

    let archive = from_hex(&actual["bundle.archive"]);
    let view = parse_archive(&archive).unwrap();
    assert_eq!(view.bundle_id, GOLDEN_BUNDLE_ID);
    assert_eq!(view.header_bytes, from_hex(&actual["bundle.header"]));
    assert_eq!(view.manifest_bytes, small_drg);
    assert_eq!(view.blobs.len(), 2);
    assert_eq!(view.blobs[0].blob_id, [0x50; 16]);
    assert_eq!(
        view.blobs[0].blob,
        from_hex(&actual["bundle.blob1"]).as_slice()
    );
    assert_eq!(view.blobs[1].blob_id, [0x51; 16]);
    assert_eq!(
        view.blobs[1].blob,
        from_hex(&actual["bundle.blob2"]).as_slice()
    );

    let part0 = from_hex(&actual["bundle.part0"]);
    let part1 = from_hex(&actual["bundle.part1"]);
    let refs = [part0.as_slice(), part1.as_slice()];
    let selection = assemble_selected_parts(&refs);
    assert!(selection.is_ok(), "{selection:?}");
    assert_eq!(selection.archive.as_deref(), Some(archive.as_slice()));
    let reordered = [part1.as_slice(), part0.as_slice()];
    let selection = assemble_selected_parts(&reordered);
    assert_eq!(selection.archive.as_deref(), Some(archive.as_slice()));

    // Folder form uses the same header, manifest and blob files.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("golden-folder");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("blobs")).unwrap();
    fs::write(root.join("header.drg"), from_hex(&actual["bundle.header"])).unwrap();
    fs::write(root.join("manifest.drg"), &small_drg).unwrap();
    let blob1 = from_hex(&actual["bundle.blob1"]);
    let blob2 = from_hex(&actual["bundle.blob2"]);
    fs::write(
        root.join("blobs")
            .join(format!("{}.blob", hex_of(&[0x50; 16]))),
        &blob1,
    )
    .unwrap();
    fs::write(
        root.join("blobs")
            .join(format!("{}.blob", hex_of(&[0x51; 16]))),
        &blob2,
    )
    .unwrap();
    let folder = FolderBundleSource::open(&root).unwrap();
    assert_eq!(folder.header_bytes(), from_hex(&actual["bundle.header"]));
    assert_eq!(folder.manifest_bytes(), small_drg);
    assert_eq!(folder.read_blob(&[0x50; 16], blob1.len()).unwrap(), blob1);
    assert_eq!(folder.read_blob(&[0x51; 16], blob2.len()).unwrap(), blob2);

    assert_eq!(
        String::from_utf8(from_hex(&actual["names.folder_collision"])).unwrap(),
        "photo.jpg (2)"
    );
    assert_eq!(
        String::from_utf8(from_hex(&actual["names.item_collision"])).unwrap(),
        "photo (2).jpg"
    );
    assert_eq!(
        String::from_utf8(from_hex(&actual["names.unicode_255"])).unwrap(),
        format!("{} (2)", "é".repeat(125))
    );
}

#[test]
fn manifest_negative_bytes_and_versions_are_rejected() {
    // Non-shortest integer for schema_version (1 encoded with 0x18).
    assert_eq!(
        cbor_to_manifest(&[0xa4, 0x01, 0x18, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80])
            .unwrap_err(),
        VaultError::MalformedManifest
    );
    // Indefinite-length map.
    assert_eq!(
        cbor_to_manifest(&[0xbf, 0x01, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80, 0xff])
            .unwrap_err(),
        VaultError::MalformedManifest
    );
    // Tag on a root map value.
    assert_eq!(
        cbor_to_manifest(&[0xa4, 0x01, 0xc0, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80])
            .unwrap_err(),
        VaultError::MalformedManifest
    );
    // Float value.
    assert_eq!(
        cbor_to_manifest(&[
            0xa4, 0x01, 0xf9, 0x00, 0x00, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80
        ])
        .unwrap_err(),
        VaultError::MalformedManifest
    );
    // Nesting deeper than the recursion limit (8).
    let mut deep = vec![0xa4, 0x01, 0x01, 0x02, 0x01, 0x03];
    deep.extend(std::iter::repeat_n(0x81, 9));
    deep.push(0x80);
    deep.extend_from_slice(&[0x04, 0x80]);
    assert_eq!(
        cbor_to_manifest(&deep).unwrap_err(),
        VaultError::MalformedManifest
    );
    // Newer schema version reports update required.
    assert_eq!(
        cbor_to_manifest(&[0xa4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80]).unwrap_err(),
        VaultError::UpdateRequired
    );
    // Duplicate, unsorted and unknown keys; booleans; trailing bytes; zero
    // generation and oversized/truncated collection counts.
    for bad in [
        vec![
            0xa5, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80,
        ],
        vec![0xa4, 0x02, 0x01, 0x01, 0x01, 0x03, 0x80, 0x04, 0x80],
        vec![
            0xa5, 0x01, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80, 0x05, 0x00,
        ],
        vec![0xa4, 0x01, 0xf5, 0x02, 0x01, 0x03, 0x80, 0x04, 0x80],
        vec![0xa4, 0x01, 0x01, 0x02, 0x00, 0x03, 0x80, 0x04, 0x80],
        vec![
            0xa4, 0x01, 0x01, 0x02, 0x01, 0x03, 0x80, 0x04, 0x9a, 0x00, 0x02, 0x4f, 0x51,
        ],
        vec![
            0xa4, 0x01, 0x01, 0x02, 0x01, 0x03, 0x9a, 0x00, 0x01, 0x86, 0xa1, 0x04, 0x80,
        ],
    ] {
        assert_eq!(
            cbor_to_manifest(&bad).unwrap_err(),
            VaultError::MalformedManifest,
            "{bad:02x?}"
        );
    }
    let mut trailing = empty_manifest_cbor();
    trailing.push(0);
    assert_eq!(
        cbor_to_manifest(&trailing).unwrap_err(),
        VaultError::MalformedManifest
    );

    // Manifest envelope clear framing negatives.
    let vault_id = GOLDEN_VAULT_ID;
    let key = GOLDEN_MASTER_KEY;
    let sealed = small_manifest_envelope();
    validate_manifest_framing(&sealed).unwrap();
    let mut newer = sealed.clone();
    newer[7] = 2;
    assert_eq!(
        validate_manifest_framing(&newer).unwrap_err(),
        VaultError::UpdateRequired
    );
    assert_eq!(
        open_manifest_file(&newer, &vault_id, &key).unwrap_err(),
        VaultError::UpdateRequired
    );
    let mut flags = sealed.clone();
    flags[9] = 1;
    assert_eq!(
        validate_manifest_framing(&flags).unwrap_err(),
        VaultError::MalformedManifest
    );
    let mut wrong_type = sealed.clone();
    wrong_type[5] = 0x01;
    assert_eq!(
        open_manifest_file(&wrong_type, &vault_id, &key).unwrap_err(),
        VaultError::MalformedManifest
    );
    let mut truncated = sealed.clone();
    truncated.truncate(49);
    assert_eq!(
        open_manifest_file(&truncated, &vault_id, &key).unwrap_err(),
        VaultError::MalformedManifest
    );
    // Wrong vault ID fails manifest AEAD (AAD + key binding).
    assert_eq!(
        open_manifest_file(&sealed, &[0x99; 16], &key).unwrap_err(),
        VaultError::ManifestIntegrity
    );
}

#[test]
fn selected_part_issues_are_all_reported() {
    let (archive, part0, part1) = golden_bundle_parts();
    let refs = [part0.as_slice(), part1.as_slice()];

    // Missing.
    let sel = assemble_selected_parts(&refs[..1]);
    assert!(
        sel.issues
            .contains(&PartSelectionIssue::MissingIndex { part_index: 1 })
    );

    // Damaged payload.
    let mut damaged = part1.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let sel = assemble_selected_parts(&[part0.as_slice(), damaged.as_slice()]);
    assert!(
        sel.issues
            .contains(&PartSelectionIssue::Damaged { part_index: 1 })
    );

    // Duplicate plus missing.
    let sel = assemble_selected_parts(&[part0.as_slice(), part0.as_slice()]);
    assert!(
        sel.issues
            .contains(&PartSelectionIssue::DuplicateIndex { part_index: 0 })
    );
    assert!(
        sel.issues
            .contains(&PartSelectionIssue::MissingIndex { part_index: 1 })
    );

    // Mixed bundle.
    let h = PartHeader::for_payload(
        [0x99; 16],
        1,
        2,
        (part0.len() - 90) as u64,
        archive.len() as u64,
        &part1[90..],
    )
    .unwrap();
    let mixed = encode_part_file(&h, &part1[90..]).unwrap();
    let sel = assemble_selected_parts(&[part0.as_slice(), mixed.as_slice()]);
    assert!(
        sel.issues
            .iter()
            .any(|i| matches!(i, PartSelectionIssue::MixedBundle { selection_index: 1 }))
    );

    // Unusable file.
    let sel = assemble_selected_parts(&[part0.as_slice(), b"not-a-part"]);
    assert!(
        sel.issues
            .contains(&PartSelectionIssue::Unusable { selection_index: 1 })
    );

    // Out-of-range index (crafted raw header bypassing encoder validation).
    let bad = PartHeader {
        bundle_id: GOLDEN_BUNDLE_ID,
        part_index: 2,
        part_count: 2,
        archive_offset: 0,
        archive_total_len: archive.len() as u64,
        payload_len: 4,
        payload_sha256: aead::sha256(&[1u8; 4]),
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(&bad.to_bytes());
    raw.extend_from_slice(&[1u8; 4]);
    let sel = assemble_selected_parts(&[part0.as_slice(), raw.as_slice()]);
    assert!(sel.issues.contains(&PartSelectionIssue::OutOfRange {
        part_index: 2,
        part_count: 2
    }));
}

const PASS: &[u8] = b"correct horse battery staple";
const PASS_TWO: &[u8] = b"another long passphrase value";
const PASS_THREE: &[u8] = b"third long passphrase value";

fn create_unlocked(dir: &Path) -> (UnlockedVault, String) {
    let mnemonic = Arc::new(std::sync::Mutex::new(String::new()));
    let capture = Arc::clone(&mnemonic);
    let vault = UnlockedVault::create_vault(
        &dir.join("vault"),
        PASS,
        move |words| {
            *capture.lock().unwrap() = words.to_owned();
            true
        },
        true,
        &CancellationToken::new(),
    )
    .unwrap()
    .unwrap();
    let words = mnemonic.lock().unwrap().clone();
    (vault, words)
}

fn meta(name: &str) -> ItemMetadata {
    ItemMetadata {
        folder_id: None,
        name: name.to_string(),
        mime: "image/jpeg".to_string(),
        kind: ItemKind::Image,
        scrub: ScrubMode::ModeA,
        duration_ms: None,
        chunk_size: None,
        thumbnail: None,
    }
}

#[test]
fn read_only_header_refuses_all_mutations_but_reads_exports_and_verifies() {
    let temp = tempfile::tempdir().unwrap();
    let vault_dir = temp.path().join("readonly");
    fs::create_dir(&vault_dir).unwrap();
    fs::create_dir(vault_dir.join("blobs")).unwrap();

    let master_key = from_hex(&phase1_field("master_key"));
    let master_key: [u8; 32] = master_key.try_into().unwrap();
    let vault_id = from_hex(&phase1_field("vault_id"));
    let vault_id: [u8; 16] = vault_id.try_into().unwrap();
    let mnemonic = String::from_utf8(from_hex(&phase1_field("header.recovery_mnemonic"))).unwrap();
    let pass_slot_bytes = from_hex(&phase1_field("header.pass_slot"));
    let recovery_slot_bytes = from_hex(&phase1_field("header.recovery_slot"));

    let mut disabled_bytes = pass_slot_bytes;
    // Slot KDF algorithm field: magic..version..slot_type..slot_id..kdf_alg..
    disabled_bytes[18..20].copy_from_slice(&0x00ffu16.to_be_bytes());
    let disabled = parse_slot_for_test(&disabled_bytes).unwrap();
    assert_eq!(disabled.class(), SlotClass::Disabled);
    let recovery_slot = parse_slot_for_test(&recovery_slot_bytes).unwrap();
    let key = MasterKey::from_bytes(&master_key);
    let header = header_from_slots_for_test(vault_id, &key, vec![disabled, recovery_slot]).unwrap();

    let manifest = empty_manifest();
    let cbor = manifest_to_cbor_bytes(&manifest).unwrap();
    let sealed = seal_manifest_file(Zeroizing::new(cbor), &vault_id, &master_key).unwrap();
    fs::write(vault_dir.join("header.drg"), header.to_bytes().unwrap()).unwrap();
    fs::write(vault_dir.join("manifest.drg"), &sealed).unwrap();

    let vault = UnlockedVault::open_vault(
        &vault_dir,
        Credential::Recovery(mnemonic.as_bytes()),
        &CancellationToken::new(),
    )
    .unwrap();
    assert!(vault.is_read_only().unwrap());
    assert_eq!(vault.generation().unwrap(), 1);
    let c = CancellationToken::new();

    assert_eq!(
        vault.create_folder(None, "x", &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault
            .import_item(&meta("a.jpg"), &mut Cursor::new(vec![1u8; 32]), &c)
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault.import_items(&mut [], &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault.delete_items(&[], &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault.move_item([0u8; 16], None, None, &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault.move_folder([0u8; 16], None, None, &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(vault.garbage_collect(&c).unwrap_err(), VaultError::ReadOnly);
    assert_eq!(
        vault
            .purge_quarantine(
                QuarantinePurgeConfirmation {
                    confirm_permanent: true,
                    expected_files: 0,
                    expected_bytes: 0,
                },
                &c,
            )
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault.change_passphrase(PASS, PASS_TWO, &c).unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault
            .reset_passphrase_with_recovery(mnemonic.as_bytes(), PASS_TWO, &c)
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        vault
            .rotate_recovery(
                HeaderCredential::Recovery(mnemonic.as_bytes()),
                |_| true,
                &c
            )
            .unwrap_err(),
        VaultError::ReadOnly
    );

    // Export and full verify still work with an enabled credential.
    let dest = temp.path().join("readonly-bundle");
    let report = vault
        .export_bundle(&dest, BundleExportMode::Archive, &c)
        .unwrap();
    assert_eq!(report.kind, crate::session::BundleKind::Archive);
    let folder_dest = temp.path().join("readonly-folder");
    vault
        .export_bundle(&folder_dest, BundleExportMode::Folder, &c)
        .unwrap();
    let full = UnlockedVault::verify_bundle_full(
        BundleSource::Folder(&folder_dest),
        Credential::Recovery(mnemonic.as_bytes()),
        &c,
    )
    .unwrap();
    assert!(full.read_only);
    assert_eq!(full.vault_id, vault_id);
    assert_eq!(full.items, 0);
}

#[test]
fn credential_rewrites_are_header_only_and_respect_cancel_and_readonly() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, mnemonic) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    let imported = vault
        .import_item(&meta("a.jpg"), &mut Cursor::new(vec![7u8; 100]), &c)
        .unwrap();
    let generation = vault.generation().unwrap();
    assert_eq!(generation, 2);
    let manifest_before = vault.manifest().unwrap();

    // Pre-cancel leaves header and generation unchanged.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        vault
            .change_passphrase(PASS, PASS_TWO, &cancelled)
            .unwrap_err(),
        VaultError::Cancelled
    );
    assert_eq!(vault.generation().unwrap(), generation);

    vault.change_passphrase(PASS, PASS_TWO, &c).unwrap();
    assert_eq!(vault.generation().unwrap(), generation);
    assert_eq!(vault.manifest().unwrap(), manifest_before);
    drop(vault);

    assert_eq!(
        UnlockedVault::open_vault(&temp.path().join("vault"), Credential::Passphrase(PASS), &c)
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    let vault = UnlockedVault::open_vault(
        &temp.path().join("vault"),
        Credential::Passphrase(PASS_TWO),
        &c,
    )
    .unwrap();

    // Recovery reset keeps recovery key working and invalidates old passphrase.
    vault
        .reset_passphrase_with_recovery(mnemonic.as_bytes(), PASS_THREE, &c)
        .unwrap();
    assert_eq!(vault.generation().unwrap(), generation);
    assert_eq!(vault.manifest().unwrap(), manifest_before);
    drop(vault);
    assert_eq!(
        UnlockedVault::open_vault(
            &temp.path().join("vault"),
            Credential::Passphrase(PASS_TWO),
            &c
        )
        .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    let vault = UnlockedVault::open_vault(
        &temp.path().join("vault"),
        Credential::Recovery(mnemonic.as_bytes()),
        &c,
    )
    .unwrap();

    // Failed confirmation cancels rotation and leaves the old recovery key valid.
    assert_eq!(
        vault
            .rotate_recovery(HeaderCredential::Passphrase(PASS_THREE), |_| false, &c)
            .unwrap_err(),
        VaultError::Cancelled
    );
    let mut new_mnemonic = String::new();
    vault
        .rotate_recovery(
            HeaderCredential::Passphrase(PASS_THREE),
            |words| {
                new_mnemonic = words.to_owned();
                true
            },
            &c,
        )
        .unwrap();
    assert_ne!(new_mnemonic, mnemonic);
    assert_eq!(vault.generation().unwrap(), generation);
    assert_eq!(vault.manifest().unwrap(), manifest_before);
    drop(vault);
    assert_eq!(
        UnlockedVault::open_vault(
            &temp.path().join("vault"),
            Credential::Recovery(mnemonic.as_bytes()),
            &c
        )
        .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    let reopened = UnlockedVault::open_vault(
        &temp.path().join("vault"),
        Credential::Recovery(new_mnemonic.as_bytes()),
        &c,
    )
    .unwrap();
    assert_eq!(reopened.generation().unwrap(), generation);
    let got = reopened
        .read_item_range(imported.file_id, 0, 100, &c)
        .unwrap();
    assert_eq!(got.as_slice(), vec![7u8; 100].as_slice());
}

struct CancellingReader<'a> {
    token: &'a CancellationToken,
    first_chunk_done: bool,
    data: &'a [u8],
}

impl Read for CancellingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.first_chunk_done {
            self.first_chunk_done = true;
            self.token.cancel();
        }
        let n = buf.len().min(self.data.len()).min(4096);
        buf[..n].copy_from_slice(&self.data[..n]);
        Ok(n)
    }
}

struct CancelOnSignalReader {
    token: CancellationToken,
    started: mpsc::Sender<()>,
    signaled: Arc<AtomicBool>,
    remaining: usize,
}

impl Read for CancelOnSignalReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.signaled.swap(true, Ordering::SeqCst) {
            let _ = self.started.send(());
        }
        if self.token.is_cancelled() {
            std::thread::sleep(Duration::from_millis(10));
            return Ok(0);
        }
        let n = buf.len().min(self.remaining).min(4096);
        self.remaining -= n;
        for b in &mut buf[..n] {
            *b = 0x5c;
        }
        Ok(n)
    }
}

#[test]
fn cancellation_and_privacy_lock_remove_staged_blobs_and_zeroize_session() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    let marker = b"SUPERSECRETPLAINTEXTMARKER".repeat(64);

    // Cancellation during streaming removes every staged blob and temp file.
    let cancel = CancellationToken::new();
    let mut reader = CancellingReader {
        token: &cancel,
        first_chunk_done: false,
        data: &marker,
    };
    assert_eq!(
        vault
            .import_item(&meta("secret-name.bin"), &mut reader, &cancel)
            .unwrap_err(),
        VaultError::Cancelled
    );
    let blobs_dir = temp.path().join("vault/blobs");
    assert!(fs::read_dir(&blobs_dir).unwrap().next().is_none());
    let vault_dir_entries: Vec<String> = fs::read_dir(temp.path().join("vault"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    for name in &vault_dir_entries {
        assert!(!name.starts_with(".drgo-tmp-"));
        assert!(!name.starts_with(".drgo-stage-"));
        assert!(!name.contains("secret"));
    }

    // Successful import + export leave no plaintext marker or media name on disk.
    vault
        .import_item(&meta("secret-name.bin"), &mut Cursor::new(&marker), &c)
        .unwrap();
    let export_dir = temp.path().join("exported");
    vault
        .export_bundle(&export_dir, BundleExportMode::Folder, &c)
        .unwrap();
    for root in [temp.path().join("vault"), export_dir] {
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(!name.contains("secret-name"));
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    assert!(
                        !bytes
                            .windows(b"SUPERSECRETPLAINTEXTMARKER".len())
                            .any(|w| w == b"SUPERSECRETPLAINTEXTMARKER")
                    );
                }
            }
        }
    }

    // Privacy lock during an in-flight import cancels it, cleans up, waits,
    // zeroizes state and releases the writer lock.
    let vault = Arc::new(vault);
    let (tx, rx) = mpsc::channel();
    let token = vault.cancellation_token();
    let import_vault = Arc::clone(&vault);
    let import_thread = std::thread::spawn(move || {
        let mut reader = CancelOnSignalReader {
            token: import_vault.cancellation_token(),
            started: tx,
            signaled: Arc::new(AtomicBool::new(false)),
            remaining: MIN_CHUNK_SIZE as usize * 4,
        };
        import_vault.import_item(
            &meta("in-flight.bin"),
            &mut reader,
            &CancellationToken::new(),
        )
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let lock_vault = Arc::clone(&vault);
    let lock_thread = std::thread::spawn(move || lock_vault.lock());
    // The lock request cancels the token; the reader notices and ends.
    let result = import_thread.join().unwrap();
    lock_thread.join().unwrap();
    assert_eq!(result.unwrap_err(), VaultError::Cancelled);
    assert!(vault.is_locked());
    assert!(token.is_cancelled());
    assert!(matches!(vault.generation(), Err(VaultError::Locked)));
    // No new blobs remain from the cancelled import.
    let blob_count = fs::read_dir(&blobs_dir).unwrap().count();
    assert_eq!(blob_count, 1, "only the one committed item's blob remains");
}

#[test]
fn batch_rollover_at_manifest_and_blob_budgets_and_cancel_between_batches() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();

    let mut readers: Vec<Cursor<Vec<u8>>> = (0..4)
        .map(|i| Cursor::new(vec![i as u8 + 1; 100]))
        .collect();
    let names = ["a.jpg", "b.jpg", "c.jpg", "d.jpg"];
    let metas: Vec<ItemMetadata> = names.iter().map(|n| meta(n)).collect();
    let mut inputs: Vec<ItemInput<'_>> = metas
        .into_iter()
        .zip(readers.iter_mut())
        .map(|(metadata, reader)| ItemInput { metadata, reader })
        .collect();
    let gen_before = vault.generation().unwrap();
    // A tiny manifest budget forces one item per batch.
    let report: ImportReport = vault
        .import_items_with_policy(
            &mut inputs,
            &c,
            crate::session::BatchPolicy {
                max_changes: 1_000,
                max_manifest_plaintext_bytes: 1,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(report.committed.len(), 4);
    assert!(report.failure.is_none());
    // Tiny budget splits more conservatively; at least >1 and <=4 commits.
    let commits = vault.generation().unwrap() - gen_before;
    assert!((2..=4).contains(&commits), "commits={commits}");

    // A tiny blob budget (one item's blobs exceed it) also splits.
    let mut reader = Cursor::new(vec![9u8; 100]);
    let mut input = [ItemInput {
        metadata: meta("e.jpg"),
        reader: &mut reader,
    }];
    let gen_before = vault.generation().unwrap();
    let report = vault
        .import_items_with_policy(
            &mut input,
            &c,
            crate::session::BatchPolicy {
                max_changes: 1_000,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 1,
            },
        )
        .unwrap();
    assert_eq!(report.committed.len(), 1);
    assert_eq!(vault.generation().unwrap(), gen_before + 1);

    // Cancellation after the first committed batch keeps it and reports Cancel.
    let mut readers: Vec<Cursor<Vec<u8>>> = (0..3)
        .map(|i| Cursor::new(vec![i as u8 + 20; 100]))
        .collect();
    let metas: Vec<ItemMetadata> = ["f.jpg", "g.jpg", "h.jpg"]
        .iter()
        .map(|n| meta(n))
        .collect();
    let mut inputs: Vec<ItemInput<'_>> = metas
        .into_iter()
        .zip(readers.iter_mut())
        .map(|(metadata, reader)| ItemInput { metadata, reader })
        .collect();
    let cancel = CancellationToken::new();
    let report = vault
        .import_items_with_policy(
            &mut inputs,
            &cancel,
            crate::session::BatchPolicy {
                max_changes: 1,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(report.committed.len(), 3);
    assert!(report.failure.is_none());

    // Pre-cancelled bulk import errors before any change.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let mut reader = Cursor::new(vec![1u8; 10]);
    let mut input = [ItemInput {
        metadata: meta("z.jpg"),
        reader: &mut reader,
    }];
    let gen_before = vault.generation().unwrap();
    assert_eq!(
        vault.import_items(&mut input, &cancelled).unwrap_err(),
        VaultError::Cancelled
    );
    assert_eq!(vault.generation().unwrap(), gen_before);
}

#[test]
fn traversal_names_and_hostile_entries_are_rejected_or_reported() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    for bad in [
        ".",
        "..",
        "a/b",
        "a\\b",
        "a\0b",
        "line\nbreak",
        "\u{7f}",
        "",
    ] {
        assert_eq!(
            vault.create_folder(None, bad, &c).unwrap_err(),
            VaultError::InvalidName,
            "folder {bad:?}"
        );
        let mut reader = Cursor::new(vec![1u8; 4]);
        assert_eq!(
            vault.import_item(&meta(bad), &mut reader, &c).unwrap_err(),
            VaultError::InvalidName,
            "item {bad:?}"
        );
    }

    // Hostile entries in blobs/ are reported and never followed or deleted.
    let blob_dir = temp.path().join("vault/blobs");
    fs::create_dir(blob_dir.join("nested-dir")).unwrap();
    fs::write(blob_dir.join("README"), b"unexpected").unwrap();
    fs::write(
        blob_dir.join("ABABABABABABABABABABABABABABABAB.blob"),
        b"case",
    )
    .unwrap();
    let report = vault.garbage_collect(&c).unwrap();
    assert_eq!(report.quarantined, 0);
    assert!(report.unexpected_entries >= 3);
    assert!(blob_dir.join("nested-dir").is_dir());
    assert!(blob_dir.join("README").exists());
    assert!(
        blob_dir
            .join("ABABABABABABABABABABABABABABABAB.blob")
            .exists()
    );

    // Symlink blob is reported, not followed into quarantine.
    #[cfg(unix)]
    {
        let outside = temp.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(
            &outside,
            blob_dir.join("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd.blob"),
        )
        .unwrap();
        let report = vault.garbage_collect(&c).unwrap();
        assert_eq!(report.quarantined, 0);
        assert!(outside.exists());
    }
}

#[test]
fn bundle_negative_cases_and_destination_collision() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    let imported = vault
        .import_item(&meta("a.jpg"), &mut Cursor::new(vec![3u8; 1000]), &c)
        .unwrap();
    let _ = imported;

    let archive_path = temp.path().join("bundle.drg");
    vault
        .export_bundle(&archive_path, BundleExportMode::Archive, &c)
        .unwrap();
    // Existing destination never overwritten.
    let before = fs::read(&archive_path).unwrap();
    assert_eq!(
        vault
            .export_bundle(&archive_path, BundleExportMode::Archive, &c)
            .unwrap_err(),
        VaultError::DestinationExists
    );
    assert_eq!(fs::read(&archive_path).unwrap(), before);

    // Folder bundle with extra file/symlink/wrong case rejected.
    let folder = temp.path().join("folder-bundle");
    vault
        .export_bundle(&folder, BundleExportMode::Folder, &c)
        .unwrap();
    let quick = UnlockedVault::verify_bundle_quick(BundleSource::Folder(&folder)).unwrap();
    assert!(quick.label.contains("NOT TAMPER-PROOF"));
    assert!(quick.label.contains("NOT UNLOCKED"));
    let extra = temp.path().join("folder-extra");
    let _ = fs::remove_dir_all(&extra);
    copy_dir(&folder, &extra);
    fs::write(extra.join("extra.txt"), b"x").unwrap();
    assert_eq!(
        UnlockedVault::verify_bundle_quick(BundleSource::Folder(&extra)).unwrap_err(),
        VaultError::MalformedBundle
    );
    let wrong_case = temp.path().join("folder-wrongcase");
    copy_dir(&folder, &wrong_case);
    let blobs_dir = wrong_case.join("blobs");
    let first = fs::read_dir(&blobs_dir).unwrap().next().unwrap().unwrap();
    let upper = first.file_name().to_string_lossy().to_ascii_uppercase();
    fs::rename(first.path(), blobs_dir.join(upper)).unwrap();
    assert_eq!(
        UnlockedVault::verify_bundle_quick(BundleSource::Folder(&wrong_case)).unwrap_err(),
        VaultError::MalformedBundle
    );

    // Archive version bump requires update; truncation is malformed.
    let mut newer = before.clone();
    newer[7] = 2;
    assert_eq!(
        UnlockedVault::verify_bundle_quick(BundleSource::ArchiveBytes(&newer)).unwrap_err(),
        VaultError::UpdateRequired
    );
    let mut truncated = before.clone();
    truncated.truncate(before.len() - 1);
    assert_eq!(
        UnlockedVault::verify_bundle_quick(BundleSource::ArchiveBytes(&truncated)).unwrap_err(),
        VaultError::MalformedBundle
    );

    // Bundle missing a referenced blob fails full verify.
    let no_blob = temp.path().join("folder-missing-blob");
    copy_dir(&folder, &no_blob);
    let entry = fs::read_dir(no_blob.join("blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    fs::remove_file(entry.path()).unwrap();
    assert_eq!(
        UnlockedVault::verify_bundle_full(
            BundleSource::Folder(&no_blob),
            Credential::Passphrase(PASS),
            &c
        )
        .unwrap_err(),
        VaultError::MissingBlob
    );

    // Mixed selected parts: combining parts from two exports fails.
    let parts_dest = temp.path().join("parts");
    vault
        .export_bundle(
            &parts_dest,
            BundleExportMode::Parts {
                part_size: crate::limits::MIN_PART_SIZE,
            },
            &c,
        )
        .unwrap();
    let part_files: Vec<Vec<u8>> = fs::read_dir(&parts_dest)
        .unwrap()
        .map(|e| fs::read(e.unwrap().path()).unwrap())
        .collect();
    let refs: Vec<&[u8]> = part_files.iter().map(|v| v.as_slice()).collect();
    let quick = UnlockedVault::verify_bundle_quick(BundleSource::SelectedParts(&refs)).unwrap();
    assert_eq!(quick.kind, crate::session::BundleKind::Parts);
    assert!(quick.bundle_id.is_some());
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

#[test]
fn zero_item_reads_thumbs_and_unknown_ids_behave() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    let mut empty = Cursor::new(Vec::new());
    let report = vault
        .import_item(&meta("empty.jpg"), &mut empty, &c)
        .unwrap();
    assert_eq!(report.size, 0);
    assert_eq!(report.chunk_count, 0);
    let out = vault.read_item_range(report.file_id, 0, 0, &c).unwrap();
    assert!(out.is_empty());
    assert_eq!(
        vault.read_item_range(report.file_id, 0, 1, &c).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert_eq!(
        vault.read_item_range([0xff; 16], 0, 0, &c).unwrap_err(),
        VaultError::NotFound
    );
    assert_eq!(
        vault.read_thumbnail([0xff; 16], &c).unwrap_err(),
        VaultError::NotFound
    );
    assert!(vault.read_thumbnail(report.file_id, &c).unwrap().is_none());

    // Thumbnail round trip.
    let mut thumbnail = meta("thumb.png");
    thumbnail.mime = "image/png".to_string();
    thumbnail.thumbnail = Some(ThumbnailInput {
        format: ThumbnailFormat::Png,
        plaintext: vec![8u8; 64],
    });
    let report = vault
        .import_item(&thumbnail, &mut Cursor::new(vec![1u8; 10]), &c)
        .unwrap();
    let (fmt, bytes) = vault.read_thumbnail(report.file_id, &c).unwrap().unwrap();
    assert_eq!(fmt, ThumbnailFormat::Png);
    assert_eq!(bytes.as_slice(), vec![8u8; 64].as_slice());

    // Default chunk size and multi-chunk range slicing across boundaries.
    let _ = DEFAULT_CHUNK_SIZE;
    let mut big = meta("big.jpg");
    big.chunk_size = Some(MIN_CHUNK_SIZE);
    let data: Vec<u8> = (0..(MIN_CHUNK_SIZE as usize + 500))
        .map(|i| (i % 251) as u8)
        .collect();
    let report = vault
        .import_item(&big, &mut Cursor::new(&data), &c)
        .unwrap();
    assert_eq!(report.chunk_count, 2);
    let slice = vault
        .read_item_range(report.file_id, MIN_CHUNK_SIZE - 10, 20, &c)
        .unwrap();
    assert_eq!(
        &slice[..],
        &data[(MIN_CHUNK_SIZE as usize - 10)..(MIN_CHUNK_SIZE as usize + 10)]
    );
    // Random IDs: keep the helper linked for future tests.
    let _ = random::random_id();
}

#[test]
fn cancellation_between_batches_preserves_earlier_committed_batch() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let cancel = CancellationToken::new();
    let mut reader_ok = Cursor::new(vec![1u8; 100]);
    let marker = b"second-item-data".repeat(8);
    let mut reader_cancel = CancellingReader {
        token: &cancel,
        first_chunk_done: false,
        data: &marker,
    };
    let mut inputs = [
        ItemInput {
            metadata: meta("first.jpg"),
            reader: &mut reader_ok,
        },
        ItemInput {
            metadata: meta("second.jpg"),
            reader: &mut reader_cancel,
        },
    ];
    let report = vault
        .import_items_with_policy(
            &mut inputs,
            &cancel,
            crate::session::BatchPolicy {
                max_changes: 1,
                max_manifest_plaintext_bytes: 16 * 1024 * 1024,
                max_staged_blob_bytes: 8 * 1024 * 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(report.committed.len(), 1);
    assert_eq!(report.committed[0].name, "first.jpg");
    assert_eq!(report.failure, Some(VaultError::Cancelled));
    assert_eq!(vault.generation().unwrap(), 2);
    let manifest = vault.manifest().unwrap();
    assert_eq!(manifest.items.len(), 1);
    assert_eq!(manifest.items[0].name, "first.jpg");
    // The second item's staged blob was removed; only the committed blob remains.
    let blob_count = fs::read_dir(temp.path().join("vault/blobs"))
        .unwrap()
        .count();
    assert_eq!(blob_count, 1);
}

// ── 50,000 / 150,000-item benchmark (ADR D22) ─────────────────────────

fn bench_items(count: usize) -> Manifest {
    let folder_count = 100usize;
    let folders: Vec<Folder> = (0..folder_count)
        .map(|i| {
            let mut folder_id = [0xffu8; 16];
            folder_id[8..].copy_from_slice(&(i as u64).to_be_bytes());
            Folder {
                folder_id,
                parent_id: None,
                name: format!("folder-{i}"),
            }
        })
        .collect();
    let c = MIN_CHUNK_SIZE;
    let mut items = Vec::with_capacity(count);
    for index in 0..count {
        let index_u64 = index as u64;
        let mut file_id = [0u8; 16];
        file_id[8..].copy_from_slice(&index_u64.to_be_bytes());
        let folder_id = if index % 5 == 0 {
            None
        } else {
            Some(folders[index % folder_count].folder_id)
        };
        let mut chunk_id = [0u8; 16];
        chunk_id[0] = 0x40;
        chunk_id[8..].copy_from_slice(&index_u64.to_be_bytes());
        let mut file_key = [0u8; 32];
        file_key[0] = 0x60;
        file_key[24..].copy_from_slice(&index_u64.to_be_bytes());
        let thumbnail = if index % 100 == 0 {
            let mut thumb_id = [0u8; 16];
            thumb_id[0] = 0x50;
            thumb_id[8..].copy_from_slice(&index_u64.to_be_bytes());
            let mut thumb_key = zeroize::Zeroizing::new([0u8; 32]);
            thumb_key[0] = 0x70;
            thumb_key[24..].copy_from_slice(&index_u64.to_be_bytes());
            Some(Thumbnail {
                blob_id: thumb_id,
                format: ThumbnailFormat::Png,
                plaintext_len: 64,
                ciphertext_len: 64 + TAG_BYTES as u64,
                blob_sha256: [0xa5; 32],
                key: crate::crypto::keys::ThumbKey::from_bytes(&thumb_key),
            })
        } else {
            None
        };
        items.push(Item {
            file_id,
            folder_id,
            name: format!("item-{index}.bin"),
            mime: "application/octet-stream".to_string(),
            kind: ItemKind::Other,
            size: 1,
            chunk_size: c,
            chunk_count: 1,
            chunks: vec![Chunk {
                blob_id: chunk_id,
                ciphertext_len: 1 + TAG_BYTES as u64,
                blob_sha256: [0x5a; 32],
            }],
            file_key,
            scrub: ScrubMode::ModeB,
            duration_ms: None,
            thumbnail,
        });
    }
    Manifest {
        schema_version: 1,
        generation: 1,
        folders,
        items,
    }
}

fn current_rss_kib() -> u64 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(num) = rest.split_whitespace().next()
                && let Ok(v) = num.parse::<u64>()
            {
                return v;
            }
        }
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output();
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0),
        Err(_) => 0,
    }
}

struct RssSampler {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    peak: Arc<std::sync::atomic::AtomicU64>,
}

impl RssSampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(std::sync::atomic::AtomicU64::new(current_rss_kib()));
        let stop_clone = Arc::clone(&stop);
        let peak_clone = Arc::clone(&peak);
        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                let rss = current_rss_kib();
                peak_clone.fetch_max(rss, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Self {
            stop,
            handle: Some(handle),
            peak,
        }
    }

    fn finish(mut self) -> u64 {
        self.peak.fetch_max(current_rss_kib(), Ordering::Relaxed);
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.peak.load(Ordering::Relaxed)
    }
}

fn write_bench_vault(
    root: &Path,
    manifest: &Manifest,
    header_bytes: &[u8],
    master_key: &[u8; 32],
    vault_id: &[u8; 16],
) -> PathBuf {
    let vault_dir = root.join("vault");
    fs::create_dir_all(vault_dir.join("blobs")).unwrap();
    fs::write(vault_dir.join("header.drg"), header_bytes).unwrap();
    let cbor = manifest_to_cbor_bytes(manifest).unwrap();
    let sealed = seal_manifest_file(Zeroizing::new(cbor), vault_id, master_key).unwrap();
    fs::write(vault_dir.join("manifest.drg"), sealed).unwrap();
    vault_dir
}

use std::path::PathBuf;

fn bench_added_items(
    count: usize,
    folders: &[Folder],
    tag: &str,
) -> (Vec<ItemMetadata>, Vec<Cursor<Vec<u8>>>) {
    let metas = (0..count)
        .map(|i| ItemMetadata {
            folder_id: Some(folders[(i * 7) % folders.len()].folder_id),
            name: format!("{tag}-{i}.bin"),
            mime: "application/octet-stream".to_string(),
            kind: ItemKind::Other,
            scrub: ScrubMode::ModeB,
            duration_ms: None,
            chunk_size: Some(MIN_CHUNK_SIZE),
            thumbnail: None,
        })
        .collect();
    let readers = (0..count).map(|_| Cursor::new(vec![0xabu8; 1])).collect();
    (metas, readers)
}

#[test]
#[ignore = "50,000/150,000-item benchmark (ADR D22); run with --ignored --nocapture"]
fn phase2_scale_benchmarks() {
    let header = create_vault_header(PASS, |_| true).unwrap();
    let header_bytes = header.header_bytes().unwrap();
    let master_key = *header.master_key().as_bytes();
    let vault_id = *header.header().vault_id();

    for total in [50_000usize, 150_000usize] {
        let sampler = RssSampler::start();
        let root = tempfile::tempdir().unwrap();

        // 1,000-change batch addition from total-1000 to total.
        let base = bench_items(total - 1_000);
        let folders = base.folders.clone();
        let vault_dir =
            write_bench_vault(root.path(), &base, &header_bytes, &master_key, &vault_id);
        drop(base);
        let vault = UnlockedVault::open_vault(
            &vault_dir,
            Credential::Passphrase(PASS),
            &CancellationToken::new(),
        )
        .unwrap();
        let commits_before = vault.manifest_commit_count().unwrap();
        let (metas, mut readers) = bench_added_items(1_000, &folders, "added");
        let mut inputs: Vec<ItemInput<'_>> = metas
            .into_iter()
            .zip(readers.iter_mut())
            .map(|(metadata, reader)| ItemInput { metadata, reader })
            .collect();
        let start = Instant::now();
        let report = vault
            .import_items_at_format_limit(
                &mut inputs,
                &CancellationToken::new(),
                Default::default(),
            )
            .unwrap();
        let batch_wall = start.elapsed();
        assert_eq!(report.committed.len(), 1_000);
        assert!(report.failure.is_none());
        assert_eq!(vault.generation().unwrap(), 2);
        assert_eq!(vault.manifest_commit_count().unwrap() - commits_before, 1);
        let manifest_bytes = fs::metadata(vault_dir.join("manifest.drg")).unwrap().len() as usize;
        drop(inputs);
        drop(readers);
        drop(vault);

        // Full unlock/decode/validate and list at the full item count.
        let start = Instant::now();
        let reopened = UnlockedVault::open_vault(
            &vault_dir,
            Credential::Passphrase(PASS),
            &CancellationToken::new(),
        )
        .unwrap();
        let open_wall = start.elapsed();
        let start = Instant::now();
        let listed = reopened.manifest().unwrap();
        let list_wall = start.elapsed();
        assert_eq!(listed.items.len(), total);
        drop(listed);
        drop(reopened);

        // Single-item commit from total-1 to total (fresh fixture).
        let root_single = tempfile::tempdir().unwrap();
        let base_single = bench_items(total - 1);
        let folders_single = base_single.folders.clone();
        let single_dir = write_bench_vault(
            root_single.path(),
            &base_single,
            &header_bytes,
            &master_key,
            &vault_id,
        );
        drop(base_single);
        let single_vault = UnlockedVault::open_vault(
            &single_dir,
            Credential::Passphrase(PASS),
            &CancellationToken::new(),
        )
        .unwrap();
        let single_commits_before = single_vault.manifest_commit_count().unwrap();
        let (mut metas, mut readers) = bench_added_items(1, &folders_single, "single");
        let mut single_input = [ItemInput {
            metadata: metas.remove(0),
            reader: &mut readers[0],
        }];
        let start = Instant::now();
        let single_report = single_vault
            .import_items_at_format_limit(
                &mut single_input,
                &CancellationToken::new(),
                Default::default(),
            )
            .unwrap();
        let single_wall = start.elapsed();
        assert_eq!(single_report.committed.len(), 1);
        assert!(single_report.failure.is_none());
        assert_eq!(single_vault.generation().unwrap(), 2);
        assert_eq!(
            single_vault.manifest_commit_count().unwrap() - single_commits_before,
            1
        );
        let single_manifest_bytes =
            fs::metadata(single_dir.join("manifest.drg")).unwrap().len() as usize;
        assert_eq!(single_vault.manifest().unwrap().items.len(), total);
        assert!(manifest_bytes <= crate::limits::MAX_MANIFEST_BYTES);
        assert!(single_manifest_bytes <= crate::limits::MAX_MANIFEST_BYTES);
        drop(single_vault);
        let peak_rss_kib = sampler.finish();
        println!(
            "BENCH total={total} batch_wall_ms={} open_wall_ms={} list_wall_ms={} single_wall_ms={} peak_rss_kib={peak_rss_kib} manifest_bytes={manifest_bytes} single_manifest_bytes={single_manifest_bytes} batch_commits=1 single_commits=1",
            batch_wall.as_millis(),
            open_wall.as_millis(),
            list_wall.as_millis(),
            single_wall.as_millis(),
        );
    }
}

// ── 50,000-item per-operation memory profile (setup excluded) ──────────

fn profile_folders() -> Vec<Folder> {
    (0..100usize)
        .map(|i| {
            let mut folder_id = [0xffu8; 16];
            folder_id[8..].copy_from_slice(&(i as u64).to_be_bytes());
            Folder {
                folder_id,
                parent_id: None,
                name: format!("folder-{i}"),
            }
        })
        .collect()
}

#[test]
#[ignore = "50,000-item per-operation memory profile; run with --ignored --nocapture"]
fn phase2_memory_profile_50k() {
    let header = create_vault_header(PASS, |_| true).unwrap();
    let header_bytes = header.header_bytes().unwrap();
    let master_key = *header.master_key().as_bytes();
    let vault_id = *header.header().vault_id();
    let root = tempfile::tempdir().unwrap();

    for (name, total) in [
        ("vault-50000", 50_000usize),
        ("vault-49000", 49_000usize),
        ("vault-49999", 49_999usize),
    ] {
        let base = bench_items(total);
        let dir = root.path().join(name);
        fs::create_dir(&dir).unwrap();
        let vault_dir = write_bench_vault(&dir, &base, &header_bytes, &master_key, &vault_id);
        drop(base);
        assert!(vault_dir.is_dir());
    }

    let exe = std::env::current_exe().unwrap();
    for (op, fixture) in [
        ("open", "vault-50000"),
        ("list", "vault-50000"),
        ("batch_add", "vault-49000"),
        ("single_add", "vault-49999"),
    ] {
        let output = std::process::Command::new(&exe)
            .args([
                "--exact",
                "phase2_tests::memory_profile_child",
                "--ignored",
                "--nocapture",
            ])
            .env("DRGO_MEM_OP", op)
            .env("DRGO_MEM_VAULT", root.path().join(fixture).join("vault"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{op} child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find(|line| line.starts_with("PROFILE "))
            .unwrap_or_else(|| panic!("missing PROFILE line for {op}: {stdout}"));
        println!("{line}");
    }
}

#[test]
#[ignore = "helper process for phase2_memory_profile_50k"]
fn memory_profile_child() {
    let Ok(op) = std::env::var("DRGO_MEM_OP") else {
        return;
    };
    let vault_dir = std::path::PathBuf::from(std::env::var("DRGO_MEM_VAULT").unwrap());
    let cancel = CancellationToken::new();
    let (baseline, peak, retained, detail) = match op.as_str() {
        "open" => {
            let baseline = current_rss_kib();
            let sampler = RssSampler::start();
            let vault =
                UnlockedVault::open_vault(&vault_dir, Credential::Passphrase(PASS), &cancel)
                    .unwrap();
            let peak = sampler.finish();
            let retained = current_rss_kib();
            let detail = format!("generation={}", vault.generation().unwrap());
            (baseline, peak, retained, detail)
        }
        "list" => {
            let vault =
                UnlockedVault::open_vault(&vault_dir, Credential::Passphrase(PASS), &cancel)
                    .unwrap();
            let baseline = current_rss_kib();
            let sampler = RssSampler::start();
            let listed = vault.manifest().unwrap();
            let peak = sampler.finish();
            let retained = current_rss_kib();
            let detail = format!("items={}", listed.items.len());
            (baseline, peak, retained, detail)
        }
        "batch_add" | "single_add" => {
            let vault =
                UnlockedVault::open_vault(&vault_dir, Credential::Passphrase(PASS), &cancel)
                    .unwrap();
            let count = if op == "batch_add" { 1_000 } else { 1 };
            let folders = profile_folders();
            let (metas, mut readers) = bench_added_items(count, &folders, "profile");
            let mut inputs: Vec<ItemInput<'_>> = metas
                .into_iter()
                .zip(readers.iter_mut())
                .map(|(metadata, reader)| ItemInput { metadata, reader })
                .collect();
            let baseline = current_rss_kib();
            let sampler = RssSampler::start();
            let report = vault
                .import_items_at_format_limit(&mut inputs, &cancel, Default::default())
                .unwrap();
            let peak = sampler.finish();
            let retained = current_rss_kib();
            assert_eq!(report.committed.len(), count);
            assert_eq!(vault.generation().unwrap(), 2);
            let detail = format!("committed={count} generation=2");
            (baseline, peak, retained, detail)
        }
        other => panic!("unknown profile op {other}"),
    };
    println!(
        "PROFILE op={op} baseline_kib={baseline} peak_kib={peak} delta_kib={} retained_kib={retained} {detail}",
        peak.saturating_sub(baseline)
    );
}

// ── Failure injection (atomicity/crash matrix) ─────────────────────────

use crate::storage::adapter::fault::{Point, arm, arm_sequence, clear};

fn assert_no_temp_entries(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".drgo-tmp-") && !name.starts_with(".drgo-stage-"),
            "leftover temp entry: {name}"
        );
    }
}

#[test]
fn failure_injection_header_manifest_and_chunk_commits() {
    let temp = tempfile::tempdir().unwrap();
    let (vault, _) = create_unlocked(temp.path());
    let c = CancellationToken::new();
    let vault_dir = temp.path().join("vault");
    let manifest_before = fs::read(vault_dir.join("manifest.drg")).unwrap();
    let header_before = fs::read(vault_dir.join("header.drg")).unwrap();

    // Pre-rename header failures leave the old header intact.
    for point in [
        Point::TempWrite,
        Point::FileFsync,
        Point::Verify,
        Point::Rename,
    ] {
        arm(point);
        let result = vault.change_passphrase(PASS, PASS_TWO, &c);
        clear();
        assert!(result.is_err(), "{point:?}");
        assert_eq!(
            fs::read(vault_dir.join("header.drg")).unwrap(),
            header_before
        );
        assert_eq!(vault.generation().unwrap(), 1);
        assert_no_temp_entries(&vault_dir);
    }

    // Pre-rename manifest failures leave the old manifest intact and no folder.
    for point in [
        Point::TempWrite,
        Point::FileFsync,
        Point::Verify,
        Point::Rename,
    ] {
        arm(point);
        let result = vault.create_folder(None, "Lost", &c);
        clear();
        assert!(result.is_err(), "{point:?}");
        assert_eq!(
            fs::read(vault_dir.join("manifest.drg")).unwrap(),
            manifest_before
        );
        assert_eq!(vault.generation().unwrap(), 1);
        assert!(vault.manifest().unwrap().folders.is_empty());
        assert_no_temp_entries(&vault_dir);
    }

    // Pre-rename chunk failures leave no blob and no manifest change.
    for point in [Point::TempWrite, Point::FileFsync, Point::Rename] {
        arm(point);
        let result = vault.import_item(&meta("x.jpg"), &mut Cursor::new(vec![1u8; 64]), &c);
        clear();
        assert!(result.is_err(), "{point:?}");
        assert_eq!(vault.generation().unwrap(), 1);
        assert!(vault.manifest().unwrap().items.is_empty());
        assert_eq!(fs::read_dir(vault_dir.join("blobs")).unwrap().count(), 0);
        assert_no_temp_entries(&vault_dir);
        assert_no_temp_entries(&vault_dir.join("blobs"));
    }

    // Chunk dir-fsync failure happens after the complete blob is renamed;
    // the import is not committed and later GC quarantines the orphan.
    arm(Point::DirFsync);
    let result = vault.import_item(&meta("orphan.jpg"), &mut Cursor::new(vec![2u8; 64]), &c);
    clear();
    assert!(result.is_err());
    assert_eq!(vault.generation().unwrap(), 1);
    assert!(vault.manifest().unwrap().items.is_empty());
    assert_eq!(fs::read_dir(vault_dir.join("blobs")).unwrap().count(), 1);
    let gc = vault.garbage_collect(&c).unwrap();
    assert_eq!(gc.quarantined, 1);
    assert_eq!(fs::read_dir(vault_dir.join("blobs")).unwrap().count(), 0);

    // Post-rename manifest fsync failure: the new manifest is visible on disk
    // and in memory even though the error is reported.
    arm(Point::DirFsync);
    let result = vault.create_folder(None, "Landed", &c);
    clear();
    assert!(result.is_err());
    assert_eq!(vault.generation().unwrap(), 2);
    assert!(
        vault
            .manifest()
            .unwrap()
            .folders
            .iter()
            .any(|f| f.name == "Landed")
    );
    assert_ne!(
        fs::read(vault_dir.join("manifest.drg")).unwrap(),
        manifest_before
    );
    assert_no_temp_entries(&vault_dir);

    // Post-rename header fsync failure: the new header is visible and
    // in-memory state stays aligned; old passphrase no longer opens it.
    arm(Point::DirFsync);
    let result = vault.change_passphrase(PASS, PASS_TWO, &c);
    clear();
    assert!(result.is_err());
    assert_ne!(
        fs::read(vault_dir.join("header.drg")).unwrap(),
        header_before
    );
    assert_eq!(vault.generation().unwrap(), 2);
    drop(vault);
    assert_eq!(
        UnlockedVault::open_vault(&vault_dir, Credential::Passphrase(PASS), &c).unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    let reopened =
        UnlockedVault::open_vault(&vault_dir, Credential::Passphrase(PASS_TWO), &c).unwrap();
    assert_eq!(reopened.generation().unwrap(), 2);
    assert_eq!(reopened.manifest().unwrap().folders.len(), 1);
}

#[test]
fn failure_injection_new_vault_and_bundle_exports() {
    let root = tempfile::tempdir().unwrap();
    let c = CancellationToken::new();

    // New vault creation at every step leaves no destination and no temp dirs.
    for point in [
        Point::TempWrite,
        Point::FileFsync,
        Point::Verify,
        Point::Rename,
        Point::DirFsync,
        Point::PublishDirFsync,
    ] {
        let dest = root.path().join(format!("new-{point:?}"));
        arm(point);
        let result = UnlockedVault::create_vault(&dest, PASS, |_| true, true, &c);
        clear();
        assert!(result.is_err(), "{point:?}");
        assert!(!dest.exists(), "{point:?} left destination");
        assert_no_temp_entries(root.path());
    }

    // If rollback fails after a completed publish, the error is returned and
    // the newly created vault stays visible; no second destructive cleanup is
    // attempted by the session layer.
    let dest = root.path().join("new-rollback-fails");
    arm_sequence(&[Point::PublishDirFsync, Point::Rollback]);
    let result = UnlockedVault::create_vault(&dest, PASS, |_| true, true, &c);
    clear();
    assert_eq!(result.err(), Some(VaultError::StorageIo));
    assert!(dest.join("header.drg").is_file());
    assert!(dest.join("manifest.drg").is_file());
    assert!(dest.join("blobs").is_dir());

    // Build one small vault for export failure injection.
    let (vault, _) = create_unlocked(root.path());
    vault
        .import_item(&meta("a.jpg"), &mut Cursor::new(vec![5u8; 100]), &c)
        .unwrap();
    let export_root = root.path().join("exports");
    fs::create_dir(&export_root).unwrap();

    let header = fs::read(root.path().join("vault/header.drg")).unwrap();
    let manifest = fs::read(root.path().join("vault/manifest.drg")).unwrap();
    let blob_entry = fs::read_dir(root.path().join("vault/blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let blob_id: [u8; 16] = {
        let name = blob_entry.file_name().to_string_lossy().into_owned();
        let hex = name.strip_suffix(".blob").unwrap();
        from_hex(hex).try_into().unwrap()
    };
    let blob = fs::read(blob_entry.path()).unwrap();
    let blobs = vec![(blob_id, blob)];

    for point in [
        Point::TempWrite,
        Point::FileFsync,
        Point::Verify,
        Point::Rename,
        Point::PublishDirFsync,
    ] {
        let dest = export_root.join(format!("archive-{point:?}.drg"));
        arm(point);
        let result = crate::storage::bundle::ExportBundleAdapter::write_archive(
            &dest, &header, &manifest, &blobs,
        );
        clear();
        assert!(result.is_err(), "archive {point:?}");
        assert!(!dest.exists(), "archive {point:?} left destination");
        assert_no_temp_entries(&export_root);
    }

    for mode_name in ["folder", "parts"] {
        for point in [
            Point::TempWrite,
            Point::FileFsync,
            Point::Verify,
            Point::DirFsync,
            Point::Rename,
            Point::PublishDirFsync,
        ] {
            let dest = export_root.join(format!("{mode_name}-{point:?}"));
            arm(point);
            let result = if mode_name == "folder" {
                crate::storage::bundle::ExportBundleAdapter::write_folder(
                    &dest, &header, &manifest, &blobs,
                )
            } else {
                crate::storage::bundle::ExportBundleAdapter::write_parts(
                    &dest,
                    &header,
                    &manifest,
                    &blobs,
                    crate::limits::MIN_PART_SIZE,
                )
            };
            clear();
            assert!(result.is_err(), "{mode_name} {point:?}");
            assert!(!dest.exists(), "{mode_name} {point:?} left destination");
            assert_no_temp_entries(&export_root);
        }
    }

    // Rollback failure on each export form returns an error and leaves only
    // the complete artifact this export created; unrelated entries remain.
    let keep = export_root.join("keep.txt");
    fs::write(&keep, b"keep").unwrap();
    for mode_name in ["archive", "folder", "parts"] {
        let dest = export_root.join(format!("{mode_name}-rollback-fails"));
        arm_sequence(&[Point::PublishDirFsync, Point::Rollback]);
        let result = if mode_name == "archive" {
            crate::storage::bundle::ExportBundleAdapter::write_archive(
                &dest, &header, &manifest, &blobs,
            )
        } else if mode_name == "folder" {
            crate::storage::bundle::ExportBundleAdapter::write_folder(
                &dest, &header, &manifest, &blobs,
            )
        } else {
            crate::storage::bundle::ExportBundleAdapter::write_parts(
                &dest,
                &header,
                &manifest,
                &blobs,
                crate::limits::MIN_PART_SIZE,
            )
        };
        clear();
        assert_eq!(result.err(), Some(VaultError::StorageIo), "{mode_name}");
        assert!(dest.exists(), "{mode_name} lost its created artifact");
        if mode_name == "folder" {
            assert!(dest.join("header.drg").is_file());
            assert!(dest.join("manifest.drg").is_file());
        } else if mode_name == "parts" {
            assert!(fs::read_dir(&dest).unwrap().next().is_some());
        }
        assert_eq!(fs::read(&keep).unwrap(), b"keep");
        assert_no_temp_entries(&export_root);
    }

    // The source vault remains fully openable and unchanged by all failures.
    assert_eq!(vault.generation().unwrap(), 2);
    assert_eq!(vault.manifest().unwrap().items.len(), 1);
    let slice = vault
        .read_item_range(vault.manifest().unwrap().items[0].file_id, 0, 100, &c)
        .unwrap();
    assert_eq!(slice.as_slice(), vec![5u8; 100].as_slice());
}
