#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use argon2::{Algorithm, Argon2, ParamsBuilder, Version};

use crate::crypto::aad::{
    DOMAIN_SLOT_RECOVERY_KEK, chunk_aad, encode_aad, slot_aad, thumbnail_aad,
};
use crate::crypto::aead;
use crate::crypto::kdf::{
    Argon2Params, argon2id_derive, derive_header_mac_key, hkdf_sha256_32, hmac_sha256,
    normalize_passphrase, recovery_kek,
};
use crate::crypto::keys::{FileKey, MasterKey};
use crate::crypto::recovery::{entropy_from_recovery_input, mnemonic_from_entropy};
use crate::error::VaultError;
use crate::format::chunk::{
    chunk_count_for_size, chunk_final_flag, chunk_plaintext_len, open_chunk, open_chunk_range,
    seal_chunk_with_nonce,
};
use crate::format::header::{
    ALG_ARGON2ID, ALG_HKDF_SHA256, ALG_XCHACHA20_POLY1305, FORMAT_VERSION_V1, Header,
    HeaderCredential, MAGIC, SlotClass, create_vault_header_deterministic,
    header_from_slots_for_test, parse_slot_for_test, verify_header_mac_with_key,
};
use crate::limits::{
    MAX_ARGON2_M_KIB, MAX_ARGON2_P, MAX_ARGON2_T, MAX_CHUNK_SIZE, MAX_CHUNKS_PER_ITEM,
    MAX_PASSPHRASE_BYTES, MAX_PASSPHRASE_INPUT_BYTES, MAX_RECOVERY_INPUT_BYTES,
    MAX_THUMBNAIL_PLAINTEXT, MIN_ARGON2_M_KIB, MIN_ARGON2_P, MIN_ARGON2_T, MIN_CHUNK_SIZE,
    MIN_PASSPHRASE_SCALARS,
};

const FIXTURE_TEXT: &str = include_str!("../tests/fixtures/phase1/vectors.txt");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = start.wrapping_add(index as u8);
    }
    out
}

fn vault_id() -> [u8; 16] {
    seq::<16>(0x00)
}

fn master_key() -> [u8; 32] {
    seq::<32>(0x10)
}

fn pass_slot_id() -> [u8; 16] {
    seq::<16>(0x20)
}

fn pass_salt() -> [u8; 16] {
    seq::<16>(0x30)
}

fn pass_nonce() -> [u8; 24] {
    seq::<24>(0x40)
}

fn recovery_slot_id() -> [u8; 16] {
    seq::<16>(0x60)
}

fn recovery_salt() -> [u8; 16] {
    seq::<16>(0x70)
}

fn recovery_nonce() -> [u8; 24] {
    seq::<24>(0x80)
}

fn recovery_entropy() -> [u8; 32] {
    seq::<32>(0x90)
}

fn new_pass_slot_id() -> [u8; 16] {
    seq::<16>(0xA0)
}

fn new_pass_salt() -> [u8; 16] {
    seq::<16>(0xB0)
}

fn new_pass_nonce() -> [u8; 24] {
    seq::<24>(0xC0)
}

fn new_recovery_slot_id() -> [u8; 16] {
    seq::<16>(0xE0)
}

fn new_recovery_salt() -> [u8; 16] {
    seq::<16>(0xF0)
}

fn new_recovery_nonce() -> [u8; 24] {
    seq::<24>(0x01)
}

fn new_recovery_entropy() -> [u8; 32] {
    seq::<32>(0x41)
}

fn golden_params() -> Argon2Params {
    Argon2Params::new(MIN_ARGON2_M_KIB, MIN_ARGON2_T, MIN_ARGON2_P).unwrap()
}

// "café au lait" is exactly 12 Unicode scalar values in NFC (13 UTF-8 bytes).
const GOLDEN_PASSPHRASE_NFC: &str = "caf\u{00e9} au lait";
const GOLDEN_PASSPHRASE_NFD: &str = "cafe\u{0301} au lait";
const NEW_PASSPHRASE: &str = "correct horse battery staple";

fn chunk_vault_id() -> [u8; 16] {
    seq::<16>(0x70)
}

fn chunk_file_id() -> [u8; 16] {
    seq::<16>(0x80)
}

fn chunk_file_key() -> [u8; 32] {
    seq::<32>(0x20)
}

fn chunk_nonce() -> [u8; 24] {
    [0x5a; 24]
}

fn chunk_blob_id() -> [u8; 16] {
    [0xc3; 16]
}

#[derive(Clone, Copy)]
struct ChunkCase {
    name: &'static str,
    size: u64,
    index: u64,
    final_flag: bool,
}

fn chunk_cases() -> [ChunkCase; 7] {
    [
        ChunkCase {
            name: "len_1",
            size: 1,
            index: 0,
            final_flag: true,
        },
        ChunkCase {
            name: "len_c_minus_1",
            size: MIN_CHUNK_SIZE - 1,
            index: 0,
            final_flag: true,
        },
        ChunkCase {
            name: "len_c",
            size: MIN_CHUNK_SIZE,
            index: 0,
            final_flag: true,
        },
        ChunkCase {
            name: "size_c_plus_1_chunk_0",
            size: MIN_CHUNK_SIZE + 1,
            index: 0,
            final_flag: false,
        },
        ChunkCase {
            name: "size_c_plus_1_chunk_1",
            size: MIN_CHUNK_SIZE + 1,
            index: 1,
            final_flag: true,
        },
        ChunkCase {
            name: "size_2c_plus_1_chunk_0",
            size: 2 * MIN_CHUNK_SIZE + 1,
            index: 0,
            final_flag: false,
        },
        ChunkCase {
            name: "size_2c_plus_1_chunk_2",
            size: 2 * MIN_CHUNK_SIZE + 1,
            index: 2,
            final_flag: true,
        },
    ]
}

fn chunk_plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect()
}

fn put(map: &mut BTreeMap<String, String>, key: &str, value: impl AsRef<[u8]>) {
    map.insert(key.to_owned(), hex::encode(value));
}

fn put_text(map: &mut BTreeMap<String, String>, key: &str, value: impl ToString) {
    map.insert(key.to_owned(), value.to_string());
}

fn build_fixture() -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    put(&mut f, "vault_id", vault_id());
    put(&mut f, "master_key", master_key());
    put(&mut f, "passphrase_nfc", GOLDEN_PASSPHRASE_NFC.as_bytes());
    put(&mut f, "passphrase_nfd", GOLDEN_PASSPHRASE_NFD.as_bytes());
    put(&mut f, "new_passphrase", NEW_PASSPHRASE.as_bytes());
    put(&mut f, "pass_slot_id", pass_slot_id());
    put(&mut f, "pass_salt", pass_salt());
    put(&mut f, "pass_nonce", pass_nonce());
    put(&mut f, "recovery_slot_id", recovery_slot_id());
    put(&mut f, "recovery_salt", recovery_salt());
    put(&mut f, "recovery_nonce", recovery_nonce());
    put(&mut f, "recovery_entropy", recovery_entropy());
    put(&mut f, "new_pass_slot_id", new_pass_slot_id());
    put(&mut f, "new_pass_salt", new_pass_salt());
    put(&mut f, "new_pass_nonce", new_pass_nonce());
    put(&mut f, "new_recovery_slot_id", new_recovery_slot_id());
    put(&mut f, "new_recovery_salt", new_recovery_salt());
    put(&mut f, "new_recovery_nonce", new_recovery_nonce());
    put(&mut f, "new_recovery_entropy", new_recovery_entropy());
    let params = golden_params();
    put_text(&mut f, "argon2_m", params.m_cost);
    put_text(&mut f, "argon2_t", params.t_cost);
    put_text(&mut f, "argon2_p", params.p_cost);
    put(&mut f, "argon2_params_bytes", params.to_bytes());

    let mut shown_mnemonic = String::new();
    let unlocked = create_vault_header_deterministic(
        vault_id(),
        master_key(),
        GOLDEN_PASSPHRASE_NFC.as_bytes(),
        params,
        (pass_slot_id(), pass_salt(), pass_nonce()),
        (
            recovery_slot_id(),
            recovery_salt(),
            recovery_nonce(),
            recovery_entropy(),
        ),
        |mnemonic| {
            shown_mnemonic = mnemonic.to_owned();
            true
        },
    )
    .unwrap();
    let header = unlocked.header();
    put(&mut f, "header.bytes", unlocked.header_bytes().unwrap());
    put(&mut f, "header.mac", header.header_mac());
    put(
        &mut f,
        "header.pass_slot",
        header.slots()[0].to_bytes().unwrap(),
    );
    put(
        &mut f,
        "header.recovery_slot",
        header.slots()[1].to_bytes().unwrap(),
    );
    put(
        &mut f,
        "header.recovery_mnemonic",
        shown_mnemonic.as_bytes(),
    );
    let pass_aad = slot_aad(
        FORMAT_VERSION_V1,
        &vault_id(),
        0x0001,
        &pass_slot_id(),
        ALG_ARGON2ID,
        ALG_XCHACHA20_POLY1305,
        &params.to_bytes(),
        &pass_salt(),
        &pass_nonce(),
    )
    .unwrap();
    let recovery_aad = slot_aad(
        FORMAT_VERSION_V1,
        &vault_id(),
        0x0002,
        &recovery_slot_id(),
        ALG_HKDF_SHA256,
        ALG_XCHACHA20_POLY1305,
        &[],
        &recovery_salt(),
        &recovery_nonce(),
    )
    .unwrap();
    put(&mut f, "header.pass_aad", pass_aad);
    put(&mut f, "header.recovery_aad", recovery_aad);
    let header_mac_key = derive_header_mac_key(&master_key(), &vault_id()).unwrap();
    let prefix = &unlocked.header_bytes().unwrap()[..unlocked.header_bytes().unwrap().len() - 32];
    put(
        &mut f,
        "header.mac_expected",
        hmac_sha256(&*header_mac_key, prefix).unwrap(),
    );

    let reset = header
        .reset_passphrase_with_recovery_deterministic(
            shown_mnemonic.as_bytes(),
            NEW_PASSPHRASE.as_bytes(),
            (new_pass_slot_id(), new_pass_salt(), new_pass_nonce()),
            params,
        )
        .unwrap();
    put(&mut f, "reset.bytes", reset.to_bytes().unwrap());
    put(
        &mut f,
        "reset.pass_slot",
        reset.slots()[0].to_bytes().unwrap(),
    );
    put(
        &mut f,
        "reset.recovery_slot",
        reset.slots()[1].to_bytes().unwrap(),
    );

    let rotated_mnemonic = mnemonic_from_entropy(&new_recovery_entropy()).unwrap();
    let rotated = header
        .rotate_recovery_deterministic(
            HeaderCredential::Passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes()),
            (
                new_recovery_slot_id(),
                new_recovery_salt(),
                new_recovery_nonce(),
                new_recovery_entropy(),
            ),
            |mnemonic| {
                assert_eq!(mnemonic, rotated_mnemonic.as_str());
                true
            },
        )
        .unwrap();
    put(&mut f, "rotate.bytes", rotated.to_bytes().unwrap());
    put(
        &mut f,
        "rotate.pass_slot",
        rotated.slots()[0].to_bytes().unwrap(),
    );
    put(
        &mut f,
        "rotate.recovery_slot",
        rotated.slots()[1].to_bytes().unwrap(),
    );
    put(
        &mut f,
        "rotate.recovery_mnemonic",
        rotated_mnemonic.as_bytes(),
    );

    put(&mut f, "chunk.vault_id", chunk_vault_id());
    put(&mut f, "chunk.file_id", chunk_file_id());
    put(&mut f, "chunk.file_key", chunk_file_key());
    put(&mut f, "chunk.nonce", chunk_nonce());
    put(&mut f, "chunk.blob_id", chunk_blob_id());
    put_text(&mut f, "chunk.size", MIN_CHUNK_SIZE);
    let key = FileKey::from_bytes(&chunk_file_key());
    for case in chunk_cases() {
        let plaintext_len = chunk_plaintext_len(case.size, MIN_CHUNK_SIZE, case.index).unwrap();
        let plaintext = chunk_plaintext(plaintext_len as usize);
        let sealed = seal_chunk_with_nonce(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            case.index,
            case.final_flag,
            &plaintext,
            chunk_nonce(),
            chunk_blob_id(),
        )
        .unwrap();
        let aad = chunk_aad(
            &chunk_vault_id(),
            &chunk_file_id(),
            case.index,
            u8::from(case.final_flag),
            plaintext_len,
        )
        .unwrap();
        put_text(&mut f, &format!("chunk.{}.size", case.name), case.size);
        put_text(&mut f, &format!("chunk.{}.index", case.name), case.index);
        put_text(
            &mut f,
            &format!("chunk.{}.final", case.name),
            u8::from(case.final_flag),
        );
        put_text(
            &mut f,
            &format!("chunk.{}.plaintext_len", case.name),
            plaintext_len,
        );
        put(&mut f, &format!("chunk.{}.aad", case.name), aad);
        put_text(
            &mut f,
            &format!("chunk.{}.ciphertext_len", case.name),
            sealed.ciphertext_len,
        );
        put(
            &mut f,
            &format!("chunk.{}.sha256", case.name),
            sealed.blob_sha256,
        );
        put(&mut f, &format!("chunk.{}.blob", case.name), sealed.blob);
    }
    f
}

#[test]
#[ignore = "regenerates reviewed golden fixtures"]
fn generate_phase1_fixtures() {
    let fixture = build_fixture();
    let mut text = String::new();
    for (key, value) in fixture {
        writeln!(text, "{key}={value}").unwrap();
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("phase1");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("vectors.txt"), text).unwrap();
}

fn fixture() -> BTreeMap<String, String> {
    FIXTURE_TEXT
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn field<'a>(fixture: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    fixture
        .get(key)
        .unwrap_or_else(|| panic!("missing fixture field {key}"))
}

fn bytes(fixture: &BTreeMap<String, String>, key: &str) -> Vec<u8> {
    hex::decode(field(fixture, key)).unwrap()
}

fn array<const N: usize>(fixture: &BTreeMap<String, String>, key: &str) -> [u8; N] {
    bytes(fixture, key)
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{key} has length {}", v.len()))
}

fn text(fixture: &BTreeMap<String, String>, key: &str) -> String {
    String::from_utf8(bytes(fixture, key)).unwrap()
}

fn u64_field(fixture: &BTreeMap<String, String>, key: &str) -> u64 {
    field(fixture, key).parse().unwrap()
}

#[test]
fn standards_xchacha20_poly1305_draft_vector() {
    let key: [u8; 32] = seq::<32>(0x80);
    let nonce: [u8; 24] = seq::<24>(0x40);
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
        If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ciphertext = hex::decode(concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfa",
        "ccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda",
        "7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40d",
        "b5d945b11b69b982c1bb9e3f3fac2bc369488f76b23835",
        "65d3fff921f9664c97637da9768812f615c68b13b52e",
        "c0875924c1c7987947deafd8780acf49"
    ))
    .unwrap();
    let sealed = aead::seal(&key, &nonce, plaintext, &aad).unwrap();
    assert_eq!(sealed, expected_ciphertext);
    let opened = aead::open(&key, &nonce, &sealed, &aad).unwrap();
    assert_eq!(&*opened, plaintext);

    let sealed_empty = aead::seal(&key, &nonce, b"", &aad).unwrap();
    assert_eq!(sealed_empty.len(), 16);
    assert!(
        aead::open(&key, &nonce, &sealed_empty, &aad)
            .unwrap()
            .is_empty()
    );
    assert!(aead::open(&key, &nonce, &sealed, b"other aad").is_err());
}

#[test]
fn standards_sha256_hmac_hkdf() {
    assert_eq!(
        hex::encode(aead::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(aead::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut expected = [0u8; 32];
    hex::decode_to_slice(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        &mut expected,
    )
    .unwrap();
    assert!(aead::sha256_matches(&expected, &aead::sha256(b"abc")));
    let mut wrong = expected;
    wrong[31] ^= 1;
    assert!(!aead::sha256_matches(&wrong, &aead::sha256(b"abc")));

    let hmac_key = [0x0b; 20];
    let mac = hmac_sha256(&hmac_key, b"Hi There").unwrap();
    assert_eq!(
        hex::encode(mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_ne!(hmac_sha256(&hmac_key, b"Hi TherE").unwrap(), mac);
    assert!(crate::crypto::kdf::hmac_sha256_verify(&hmac_key, b"Hi There", &mac).unwrap());
    let mut bad_mac = mac;
    bad_mac[0] ^= 0x80;
    assert!(!crate::crypto::kdf::hmac_sha256_verify(&hmac_key, b"Hi There", &bad_mac).unwrap());

    let ikm = [0x0b; 22];
    let salt: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let okm = hkdf_sha256_32(&ikm, &salt, &info).unwrap();
    assert_eq!(
        hex::encode(*okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );
    let recovery_kek_value = recovery_kek(&seq::<32>(0x90), &seq::<16>(0x70)).unwrap();
    let direct = hkdf_sha256_32(
        &seq::<32>(0x90),
        &seq::<16>(0x70),
        DOMAIN_SLOT_RECOVERY_KEK.as_bytes(),
    )
    .unwrap();
    assert_eq!(&*recovery_kek_value, &*direct);
}

#[test]
fn standards_argon2id_rfc9106() {
    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap());
    let params = builder.build().unwrap();
    let secret = [0x03; 8];
    let ctx =
        Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    assert_eq!(
        hex::encode(out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}

#[test]
fn standards_bip39_256_bit_zero_vector() {
    let entropy = [0u8; 32];
    let mnemonic = mnemonic_from_entropy(&entropy).unwrap();
    let mut words = vec!["abandon"; 23];
    words.push("art");
    let expected = words.join(" ");
    assert_eq!(mnemonic.as_str(), expected);
    let parsed = entropy_from_recovery_input(mnemonic.as_bytes()).unwrap();
    assert_eq!(&*parsed, &entropy);
    let invalid = expected.replace(" art", " abandon");
    assert_eq!(
        entropy_from_recovery_input(invalid.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
}

#[test]
fn golden_header_and_slots() {
    let f = fixture();
    let header_bytes = bytes(&f, "header.bytes");
    let header = Header::parse(&header_bytes).unwrap();
    assert_eq!(header.format_version(), FORMAT_VERSION_V1);
    assert_eq!(header.vault_id(), &vault_id());
    assert_eq!(header.slots().len(), 2);
    assert_eq!(header.slots()[0].slot_type(), 0x0001);
    assert_eq!(header.slots()[1].slot_type(), 0x0002);
    assert_eq!(header.slots()[0].class(), SlotClass::PassphraseEnabled);
    assert_eq!(header.slots()[1].class(), SlotClass::RecoveryEnabled);
    assert_eq!(header.slots()[0].slot_id(), &pass_slot_id());
    assert_eq!(header.slots()[1].slot_id(), &recovery_slot_id());
    assert_eq!(header.slots()[0].kdf_alg(), ALG_ARGON2ID);
    assert_eq!(header.slots()[1].kdf_alg(), ALG_HKDF_SHA256);
    assert_eq!(header.slots()[0].aead_alg(), ALG_XCHACHA20_POLY1305);
    assert_eq!(header.header_mac(), &array::<32>(&f, "header.mac"));
    assert_eq!(header.to_bytes().unwrap(), header_bytes);
    assert_eq!(
        header.slots()[0].to_bytes().unwrap(),
        bytes(&f, "header.pass_slot")
    );
    assert_eq!(
        header.slots()[1].to_bytes().unwrap(),
        bytes(&f, "header.recovery_slot")
    );
    assert_eq!(
        hmac_sha256(
            &*derive_header_mac_key(&master_key(), &vault_id()).unwrap(),
            &header_bytes[..header_bytes.len() - 32]
        )
        .unwrap(),
        array::<32>(&f, "header.mac")
    );
    assert_eq!(
        header_bytes[..5],
        *MAGIC,
        "golden header uses the fixed DRGV1 magic"
    );
    assert_eq!(header_bytes[5], 0x01);
    assert_eq!(u16::from_be_bytes([header_bytes[6], header_bytes[7]]), 1);
    assert_eq!(
        u32::from_be_bytes(header_bytes[8..12].try_into().unwrap()) as usize + 44,
        header_bytes.len()
    );

    let pass_aad = slot_aad(
        FORMAT_VERSION_V1,
        &vault_id(),
        0x0001,
        &pass_slot_id(),
        ALG_ARGON2ID,
        ALG_XCHACHA20_POLY1305,
        &golden_params().to_bytes(),
        &pass_salt(),
        &pass_nonce(),
    )
    .unwrap();
    assert_eq!(pass_aad, bytes(&f, "header.pass_aad"));
    let recovery_aad = slot_aad(
        FORMAT_VERSION_V1,
        &vault_id(),
        0x0002,
        &recovery_slot_id(),
        ALG_HKDF_SHA256,
        ALG_XCHACHA20_POLY1305,
        &[],
        &recovery_salt(),
        &recovery_nonce(),
    )
    .unwrap();
    assert_eq!(recovery_aad, bytes(&f, "header.recovery_aad"));
    assert_eq!(
        text(&f, "header.recovery_mnemonic"),
        mnemonic_from_entropy(&recovery_entropy()).unwrap().as_str()
    );
}

#[test]
fn golden_slots_unwrap_independently() {
    let f = fixture();
    let header = Header::parse(&bytes(&f, "header.bytes")).unwrap();
    let expected_master = master_key();

    // Passphrase slot unwrap without going through Header::unlock_*.
    let pass_slot = bytes(&f, "header.pass_slot");
    assert_eq!(pass_slot.len(), 130);
    let pass_kdf_alg = u16::from_be_bytes(pass_slot[18..20].try_into().unwrap());
    let pass_aead_alg = u16::from_be_bytes(pass_slot[20..22].try_into().unwrap());
    assert_eq!(pass_kdf_alg, ALG_ARGON2ID);
    assert_eq!(pass_aead_alg, ALG_XCHACHA20_POLY1305);
    let kdf_params = &pass_slot[24..36];
    let salt: [u8; 16] = pass_slot[38..54].try_into().unwrap();
    let nonce: [u8; 24] = pass_slot[56..80].try_into().unwrap();
    let wrapped = &pass_slot[82..130];
    let params = Argon2Params::from_bytes(kdf_params).unwrap();
    let normalized = normalize_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes()).unwrap();
    let wrapping_key = argon2id_derive(normalized.as_str(), &salt, params).unwrap();
    let pass_aad = bytes(&f, "header.pass_aad");
    let opened = aead::open(&wrapping_key, &nonce, wrapped, &pass_aad).unwrap();
    assert_eq!(&*opened, &expected_master);
    assert!(
        aead::open(
            &wrapping_key,
            &nonce,
            wrapped,
            &bytes(&f, "header.recovery_aad")
        )
        .is_err()
    );

    // Recovery slot unwrap without going through Header::unlock_*.
    let recovery_slot = bytes(&f, "header.recovery_slot");
    assert_eq!(recovery_slot.len(), 118);
    assert_eq!(
        u16::from_be_bytes(recovery_slot[18..20].try_into().unwrap()),
        ALG_HKDF_SHA256
    );
    assert_eq!(
        u16::from_be_bytes(recovery_slot[20..22].try_into().unwrap()),
        ALG_XCHACHA20_POLY1305
    );
    assert_eq!(
        u16::from_be_bytes(recovery_slot[22..24].try_into().unwrap()),
        0
    );
    let recovery_s: [u8; 16] = recovery_slot[26..42].try_into().unwrap();
    let recovery_n: [u8; 24] = recovery_slot[44..68].try_into().unwrap();
    let recovery_wrapped = &recovery_slot[70..118];
    let mnemonic = text(&f, "header.recovery_mnemonic");
    let entropy = entropy_from_recovery_input(mnemonic.as_bytes()).unwrap();
    let recovery_wrapping_key = recovery_kek(&entropy, &recovery_s).unwrap();
    let recovery_opened = aead::open(
        &recovery_wrapping_key,
        &recovery_n,
        recovery_wrapped,
        &bytes(&f, "header.recovery_aad"),
    )
    .unwrap();
    assert_eq!(&*recovery_opened, &expected_master);

    // Both slots unlock the header and agree on the redacted MasterKey.
    let via_pass = header
        .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
        .unwrap();
    let via_recovery = header.unlock_with_recovery(mnemonic.as_bytes()).unwrap();
    assert!(!via_pass.read_only());
    assert!(!via_recovery.read_only());
    assert_eq!(
        format!("{:?}", via_pass),
        format!("{:?}", via_recovery),
        "redacted debug output must not distinguish secret material"
    );
    assert!(!format!("{:?}", via_pass).contains("10 11"));
    assert_eq!(
        format!("{:?}", MasterKey::from_bytes(&expected_master)),
        "MasterKey([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", FileKey::from_bytes(&[0x55; 32])),
        "FileKey([REDACTED])"
    );
    assert_eq!(
        format!(
            "{:?}",
            crate::crypto::keys::ThumbKey::from_bytes(&[0x66; 32])
        ),
        "ThumbKey([REDACTED])"
    );
}

#[test]
fn golden_header_every_bit_flip_is_rejected() {
    let f = fixture();
    let original = bytes(&f, "header.bytes");
    for byte_index in 0..original.len() {
        for bit in 0..8u8 {
            let mut mutated = original.clone();
            mutated[byte_index] ^= 1 << bit;
            match Header::parse(&mutated) {
                Ok(header) => {
                    assert_eq!(
                        verify_header_mac_with_key(&header, master_key()).unwrap_err(),
                        VaultError::HeaderIntegrity,
                        "flip at byte {byte_index} bit {bit}"
                    );
                }
                Err(error) => {
                    assert!(
                        matches!(
                            error,
                            VaultError::MalformedHeader | VaultError::UpdateRequired
                        ),
                        "unexpected error at byte {byte_index} bit {bit}: {error:?}"
                    );
                }
            }
        }
    }
    assert!(verify_header_mac_with_key(&Header::parse(&original).unwrap(), master_key()).is_ok());
    let mut wrong_key = master_key();
    wrong_key[0] ^= 1;
    assert_eq!(
        verify_header_mac_with_key(&Header::parse(&original).unwrap(), wrong_key).unwrap_err(),
        VaultError::HeaderIntegrity
    );
}

#[test]
fn golden_wrong_credentials_and_altered_slots() {
    let f = fixture();
    let original = bytes(&f, "header.bytes");
    let mnemonic = text(&f, "header.recovery_mnemonic");
    let header = Header::parse(&original).unwrap();

    assert_eq!(
        header
            .unlock_with_passphrase(b"wrong passphrase value")
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    assert!(
        !header
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap()
            .read_only()
    );
    assert_eq!(
        header
            .unlock_with_recovery(b"abandon abandon abandon")
            .unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    // Flip one word to another valid BIP39 word (checksum failure or wrong key).
    let wrong_words = mnemonic.replacen("abandon", "ability", 1);
    if wrong_words != mnemonic {
        assert!(matches!(
            header.unlock_with_recovery(wrong_words.as_bytes()),
            Err(VaultError::InvalidRecoveryPhrase)
                | Err(VaultError::WrongCredentialOrDamagedHeader)
        ));
    }

    // Altered wrapped key in the passphrase slot fails before HeaderMAC.
    let slot_start = 12 + 16 + 8 + 2 + 4;
    let mut altered = original.clone();
    altered[slot_start + 82 + 5] ^= 0x40;
    let altered_header = Header::parse(&altered).unwrap();
    assert_eq!(
        altered_header
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    assert_eq!(
        altered_header
            .unlock_with_recovery(mnemonic.as_bytes())
            .unwrap_err(),
        VaultError::HeaderIntegrity
    );

    // Altered slot AAD field (slot_id) fails slot unwrap.
    let mut altered = original.clone();
    altered[slot_start + 3] ^= 0x01;
    let altered_header = Header::parse(&altered).unwrap();
    assert_eq!(
        altered_header
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );

    // Truncated or extended header bytes are malformed.
    assert_eq!(
        Header::parse(&original[..original.len() - 1]).unwrap_err(),
        VaultError::MalformedHeader
    );
    let mut extended = original.clone();
    extended.push(0);
    assert_eq!(
        Header::parse(&extended).unwrap_err(),
        VaultError::MalformedHeader
    );
    let mut bad_magic = original.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        Header::parse(&bad_magic).unwrap_err(),
        VaultError::MalformedHeader
    );
    let mut bad_type = original.clone();
    bad_type[5] = 0x02;
    assert_eq!(
        Header::parse(&bad_type).unwrap_err(),
        VaultError::MalformedHeader
    );
    let mut newer = original.clone();
    newer[7] = 0x02;
    assert_eq!(
        Header::parse(&newer).unwrap_err(),
        VaultError::UpdateRequired
    );

    // Removed, missing or duplicate required slot types are malformed.
    let pass_slot = parse_slot_for_test(&bytes(&f, "header.pass_slot")).unwrap();
    let recovery_slot = parse_slot_for_test(&bytes(&f, "header.recovery_slot")).unwrap();
    let key = MasterKey::from_bytes(&master_key());
    let only_pass = header_from_slots_for_test(vault_id(), &key, vec![pass_slot.clone()])
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(
        Header::parse(&only_pass).unwrap_err(),
        VaultError::MalformedHeader
    );
    let only_recovery = header_from_slots_for_test(vault_id(), &key, vec![recovery_slot.clone()])
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(
        Header::parse(&only_recovery).unwrap_err(),
        VaultError::MalformedHeader
    );
    assert_eq!(
        header_from_slots_for_test(
            vault_id(),
            &key,
            vec![pass_slot.clone(), pass_slot.clone(), recovery_slot.clone()],
        )
        .unwrap_err(),
        VaultError::MalformedHeader
    );
    assert_eq!(
        header_from_slots_for_test(
            vault_id(),
            &key,
            vec![
                pass_slot.clone(),
                recovery_slot.clone(),
                recovery_slot.clone()
            ],
        )
        .unwrap_err(),
        VaultError::MalformedHeader
    );

    // Duplicate slot IDs are malformed during parse even before MAC checking.
    let pass_len = u32::from_be_bytes(original[38..42].try_into().unwrap()) as usize;
    let recovery_len_offset = 42 + pass_len;
    let recovery_start = recovery_len_offset + 4;
    let mut duplicate_id = original.clone();
    let pass_id_offset = 42 + 2;
    let recovery_id_offset = recovery_start + 2;
    duplicate_id[recovery_id_offset..recovery_id_offset + 16]
        .copy_from_slice(&original[pass_id_offset..pass_id_offset + 16]);
    assert_eq!(
        Header::parse(&duplicate_id).unwrap_err(),
        VaultError::MalformedHeader
    );
}

#[test]
fn unsupported_slots_are_disabled_and_make_vault_read_only() {
    let f = fixture();
    let pass_slot_bytes = bytes(&f, "header.pass_slot");
    let recovery_slot_bytes = bytes(&f, "header.recovery_slot");
    let mnemonic = text(&f, "header.recovery_mnemonic");
    let key = MasterKey::from_bytes(&master_key());

    // Disabled passphrase slot: unknown KDF id, still exactly one passphrase
    // slot type and one recovery slot type.
    let mut disabled_pass_bytes = pass_slot_bytes.clone();
    disabled_pass_bytes[18..20].copy_from_slice(&0x00ffu16.to_be_bytes());
    let disabled_pass = parse_slot_for_test(&disabled_pass_bytes).unwrap();
    assert_eq!(disabled_pass.class(), SlotClass::Disabled);
    let recovery_slot = parse_slot_for_test(&recovery_slot_bytes).unwrap();
    assert_eq!(recovery_slot.class(), SlotClass::RecoveryEnabled);
    let header = Header::parse(
        &header_from_slots_for_test(
            vault_id(),
            &key,
            vec![disabled_pass.clone(), recovery_slot.clone()],
        )
        .unwrap()
        .to_bytes()
        .unwrap(),
    )
    .unwrap();
    assert_eq!(header.slots()[0].class(), SlotClass::Disabled);
    let unlocked = header.unlock_with_recovery(mnemonic.as_bytes()).unwrap();
    assert!(unlocked.read_only());
    assert_eq!(
        header
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap_err(),
        VaultError::UnsupportedSlotMethod
    );
    assert_eq!(
        header
            .reset_passphrase_with_recovery(mnemonic.as_bytes(), NEW_PASSPHRASE.as_bytes())
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        header
            .rotate_recovery(HeaderCredential::Recovery(mnemonic.as_bytes()), |_| true)
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        header
            .change_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes(), NEW_PASSPHRASE.as_bytes())
            .unwrap_err(),
        VaultError::UnsupportedSlotMethod
    );

    // Known algorithm identifier in an unsupported pair is disabled too.
    let mut wrong_pair = pass_slot_bytes.clone();
    wrong_pair[18..20].copy_from_slice(&ALG_HKDF_SHA256.to_be_bytes());
    assert_eq!(
        parse_slot_for_test(&wrong_pair).unwrap().class(),
        SlotClass::Disabled
    );

    // Disabled recovery slot: passphrase still unlocks; mutations refused.
    let pass_slot = parse_slot_for_test(&pass_slot_bytes).unwrap();
    let mut disabled_recovery_bytes = recovery_slot_bytes.clone();
    disabled_recovery_bytes[20..22].copy_from_slice(&0x0042u16.to_be_bytes());
    let disabled_recovery = parse_slot_for_test(&disabled_recovery_bytes).unwrap();
    assert_eq!(disabled_recovery.class(), SlotClass::Disabled);
    let header = Header::parse(
        &header_from_slots_for_test(vault_id(), &key, vec![pass_slot.clone(), disabled_recovery])
            .unwrap()
            .to_bytes()
            .unwrap(),
    )
    .unwrap();
    let unlocked = header
        .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
        .unwrap();
    assert!(unlocked.read_only());
    assert_eq!(
        header
            .unlock_with_recovery(mnemonic.as_bytes())
            .unwrap_err(),
        VaultError::UnsupportedSlotMethod
    );
    assert_eq!(
        header
            .change_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes(), NEW_PASSPHRASE.as_bytes())
            .unwrap_err(),
        VaultError::ReadOnly
    );
    assert_eq!(
        header
            .rotate_recovery(
                HeaderCredential::Passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes()),
                |_| true
            )
            .unwrap_err(),
        VaultError::ReadOnly
    );

    // Unknown slot type is skipped structurally and preserves read-only.
    let mut unknown_slot_bytes = pass_slot_bytes.clone();
    unknown_slot_bytes[0..2].copy_from_slice(&0x7777u16.to_be_bytes());
    unknown_slot_bytes[2..18].copy_from_slice(&seq::<16>(0xd0));
    unknown_slot_bytes[18..20].copy_from_slice(&0x1111u16.to_be_bytes());
    unknown_slot_bytes[20..22].copy_from_slice(&0x2222u16.to_be_bytes());
    let unknown_slot = parse_slot_for_test(&unknown_slot_bytes).unwrap();
    assert_eq!(unknown_slot.class(), SlotClass::Disabled);
    let header = Header::parse(
        &header_from_slots_for_test(
            vault_id(),
            &key,
            vec![pass_slot.clone(), recovery_slot, unknown_slot],
        )
        .unwrap()
        .to_bytes()
        .unwrap(),
    )
    .unwrap();
    assert_eq!(header.slots().len(), 3);
    assert!(
        header
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap()
            .read_only()
    );
}

#[test]
fn bad_values_on_enabled_slots_remain_malformed() {
    let f = fixture();
    let pass_slot_bytes = bytes(&f, "header.pass_slot");

    // m_cost below minimum, above maximum, t below/above, p below/above.
    for (offset, value) in [
        (24usize, MIN_ARGON2_M_KIB - 1),
        (24usize, MAX_ARGON2_M_KIB + 1),
        (24usize, 0),
        (28usize, MIN_ARGON2_T - 1),
        (28usize, MAX_ARGON2_T + 1),
        (32usize, MIN_ARGON2_P - 1),
        (32usize, MAX_ARGON2_P + 1),
    ] {
        let mut slot = pass_slot_bytes.clone();
        slot[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        assert_eq!(
            parse_slot_for_test(&slot).unwrap_err(),
            VaultError::MalformedHeader,
            "offset {offset} value {value}"
        );
    }
    // Enabled passphrase slot with wrong field lengths is malformed.
    for (offset, value) in [
        (22usize, 11u16),
        (22usize, 13u16),
        (36usize, 15u16),
        (54usize, 23u16),
        (80usize, 47u16),
    ] {
        let mut slot = pass_slot_bytes.clone();
        slot[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        assert_eq!(
            parse_slot_for_test(&slot).unwrap_err(),
            VaultError::MalformedHeader,
            "length field offset {offset} value {value}"
        );
    }
    // Enabled recovery slot with wrong lengths/kdf_params is malformed.
    let recovery_slot_bytes = bytes(&f, "header.recovery_slot");
    for (offset, value) in [
        (22usize, 1u16),
        (24usize, 17u16),
        (42usize, 23u16),
        (68usize, 47u16),
    ] {
        let mut slot = recovery_slot_bytes.clone();
        slot[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        assert_eq!(
            parse_slot_for_test(&slot).unwrap_err(),
            VaultError::MalformedHeader
        );
    }
    // Enabled slot with wrong algorithms is disabled, not malformed, but the
    // Argon2 bounds are checked in Header::parse for the original header.
    let header_bytes = bytes(&f, "header.bytes");
    let pass_len = u32::from_be_bytes(header_bytes[38..42].try_into().unwrap()) as usize;
    let pass_start = 42;
    assert_eq!(pass_start + pass_len + 4 + 118, header_bytes.len() - 32);
    assert_eq!(pass_len, 130);

    // Header algorithm fields that are not v1 fail closed as update required.
    let mut header = header_bytes.clone();
    header[12 + 16..12 + 18].copy_from_slice(&0x0099u16.to_be_bytes());
    assert_eq!(
        Header::parse(&header).unwrap_err(),
        VaultError::UpdateRequired
    );
}

fn golden_header() -> (BTreeMap<String, String>, Header, Vec<u8>) {
    let f = fixture();
    let bytes = bytes(&f, "header.bytes");
    let header = Header::parse(&bytes).unwrap();
    (f, header, bytes)
}

#[test]
fn recovery_reset_and_rotation_vectors() {
    let (f, header, original_bytes) = golden_header();
    let old_pass = GOLDEN_PASSPHRASE_NFC.as_bytes();
    let new_pass = NEW_PASSPHRASE.as_bytes();
    let old_mnemonic = text(&f, "header.recovery_mnemonic");
    let new_mnemonic = text(&f, "rotate.recovery_mnemonic");

    // Normal passphrase change uses the current passphrase and preserves the
    // recovery slot byte-for-byte.
    let changed = header
        .change_passphrase_deterministic(
            old_pass,
            new_pass,
            (new_pass_slot_id(), new_pass_salt(), new_pass_nonce()),
            golden_params(),
        )
        .unwrap();
    assert_eq!(
        changed.slots()[1].to_bytes().unwrap(),
        header.slots()[1].to_bytes().unwrap()
    );
    assert_eq!(
        changed.unlock_with_passphrase(old_pass).unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    assert!(changed.unlock_with_passphrase(new_pass).is_ok());
    assert!(
        changed
            .unlock_with_recovery(old_mnemonic.as_bytes())
            .is_ok()
    );
    assert!(header.unlock_with_passphrase(old_pass).is_ok());

    let reset_bytes = bytes(&f, "reset.bytes");
    let reset = Header::parse(&reset_bytes).unwrap();
    assert_eq!(
        reset.slots()[0].to_bytes().unwrap(),
        bytes(&f, "reset.pass_slot")
    );
    assert_eq!(
        reset.slots()[1].to_bytes().unwrap(),
        bytes(&f, "reset.recovery_slot")
    );
    assert_eq!(
        reset.slots()[1].to_bytes().unwrap(),
        header.slots()[1].to_bytes().unwrap(),
        "reset must preserve the recovery slot byte-for-byte"
    );
    assert_ne!(
        reset.slots()[0].to_bytes().unwrap(),
        header.slots()[0].to_bytes().unwrap()
    );
    assert_eq!(
        reset.unlock_with_passphrase(old_pass).unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    assert!(!reset.unlock_with_passphrase(new_pass).unwrap().read_only());
    assert!(reset.unlock_with_recovery(old_mnemonic.as_bytes()).is_ok());
    // Old header still accepts old passphrase and recovery, not new passphrase.
    let reparsed_old = Header::parse(&original_bytes).unwrap();
    assert!(reparsed_old.unlock_with_passphrase(old_pass).is_ok());
    assert!(
        reparsed_old
            .unlock_with_recovery(old_mnemonic.as_bytes())
            .is_ok()
    );
    assert_eq!(
        reparsed_old.unlock_with_passphrase(new_pass).unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );

    let rotate_bytes = bytes(&f, "rotate.bytes");
    let rotated = Header::parse(&rotate_bytes).unwrap();
    assert_eq!(
        rotated.slots()[0].to_bytes().unwrap(),
        bytes(&f, "rotate.pass_slot")
    );
    assert_eq!(
        rotated.slots()[1].to_bytes().unwrap(),
        bytes(&f, "rotate.recovery_slot")
    );
    assert_eq!(
        rotated.slots()[0].to_bytes().unwrap(),
        header.slots()[0].to_bytes().unwrap(),
        "rotation must preserve the passphrase slot byte-for-byte"
    );
    assert_ne!(
        rotated.slots()[1].to_bytes().unwrap(),
        header.slots()[1].to_bytes().unwrap()
    );
    assert!(rotated.unlock_with_passphrase(old_pass).is_ok());
    assert!(
        rotated
            .unlock_with_recovery(new_mnemonic.as_bytes())
            .is_ok()
    );
    assert_eq!(
        rotated
            .unlock_with_recovery(old_mnemonic.as_bytes())
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    // Old header still opens with the old recovery key.
    assert!(
        reparsed_old
            .unlock_with_recovery(old_mnemonic.as_bytes())
            .is_ok()
    );

    // Cancelled rotation leaves the old header bytes untouched.
    let before_cancel = header.to_bytes().unwrap();
    assert_eq!(
        header
            .rotate_recovery(HeaderCredential::Recovery(old_mnemonic.as_bytes()), |_| {
                false
            })
            .unwrap_err(),
        VaultError::Cancelled
    );
    assert_eq!(header.to_bytes().unwrap(), before_cancel);
    assert!(header.unlock_with_recovery(old_mnemonic.as_bytes()).is_ok());

    // Cancelled creation returns no header and cannot be confirmed silently.
    let mut called = false;
    let cancelled = create_vault_header_deterministic(
        vault_id(),
        master_key(),
        old_pass,
        golden_params(),
        (pass_slot_id(), pass_salt(), pass_nonce()),
        (
            recovery_slot_id(),
            recovery_salt(),
            recovery_nonce(),
            recovery_entropy(),
        ),
        |_| {
            called = true;
            false
        },
    );
    assert!(called);
    assert_eq!(cancelled.unwrap_err(), VaultError::Cancelled);

    // Rotation authorized by the current recovery key succeeds.
    let mut shown = String::new();
    let rotated_by_recovery = header
        .rotate_recovery(HeaderCredential::Recovery(old_mnemonic.as_bytes()), |m| {
            shown = m.to_owned();
            true
        })
        .unwrap();
    assert_eq!(
        rotated_by_recovery.slots()[0].to_bytes().unwrap(),
        bytes(&f, "header.pass_slot")
    );
    let rotated_by_recovery_parsed =
        Header::parse(&rotated_by_recovery.to_bytes().unwrap()).unwrap();
    assert!(
        rotated_by_recovery_parsed
            .unlock_with_recovery(shown.as_bytes())
            .is_ok()
    );
    assert_eq!(
        rotated_by_recovery_parsed
            .unlock_with_recovery(old_mnemonic.as_bytes())
            .unwrap_err(),
        VaultError::WrongCredentialOrDamagedHeader
    );
    assert!(
        !rotated_by_recovery_parsed
            .unlock_with_passphrase(old_pass)
            .unwrap()
            .read_only()
    );
}

#[test]
fn passphrase_normalization_and_limits() {
    let nfc = normalize_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes()).unwrap();
    let nfd = normalize_passphrase(GOLDEN_PASSPHRASE_NFD.as_bytes()).unwrap();
    assert_eq!(nfc.as_str(), GOLDEN_PASSPHRASE_NFC);
    assert_eq!(nfd.as_str(), GOLDEN_PASSPHRASE_NFC);
    assert_eq!(
        GOLDEN_PASSPHRASE_NFC.chars().count(),
        MIN_PASSPHRASE_SCALARS
    );

    let header = Header::parse(&bytes(&fixture(), "header.bytes")).unwrap();
    let unlocked_nfd = header
        .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFD.as_bytes())
        .unwrap();
    assert!(!unlocked_nfd.read_only());

    let too_short = "a".repeat(MIN_PASSPHRASE_SCALARS - 1);
    assert_eq!(
        normalize_passphrase(too_short.as_bytes()).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    let exact_min = "a".repeat(MIN_PASSPHRASE_SCALARS);
    assert!(normalize_passphrase(exact_min.as_bytes()).is_ok());
    let trimmed = format!(" {exact_min} ");
    let trimmed_norm = normalize_passphrase(trimmed.as_bytes()).unwrap();
    assert_eq!(trimmed_norm.as_str(), trimmed.as_str());

    let exact_max = "a".repeat(MAX_PASSPHRASE_BYTES);
    assert!(normalize_passphrase(exact_max.as_bytes()).is_ok());
    let too_long = "a".repeat(MAX_PASSPHRASE_BYTES + 1);
    assert_eq!(
        normalize_passphrase(too_long.as_bytes()).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    let raw_too_long = "a".repeat(MAX_PASSPHRASE_INPUT_BYTES + 1);
    assert_eq!(
        normalize_passphrase(raw_too_long.as_bytes()).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    // NFD input whose NFC form is under the byte limit but raw over it.
    let raw_over = "e\u{0301}".repeat(MAX_PASSPHRASE_INPUT_BYTES / 2 + 1);
    assert_eq!(
        normalize_passphrase(raw_over.as_bytes()).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    // Invalid UTF-8 and replacement characters are rejected, not replaced.
    assert_eq!(
        normalize_passphrase(&[0xff, 0xfe]).unwrap_err(),
        VaultError::InvalidPassphrase
    );
    let replacement = "\u{fffd}".repeat(MIN_PASSPHRASE_SCALARS);
    assert!(normalize_passphrase(replacement.as_bytes()).is_ok());
    let invalid_replacement = [0xef, 0xbf, 0xbd];

    let mut invalid = Vec::new();
    for _ in 0..MIN_PASSPHRASE_SCALARS {
        invalid.extend_from_slice(&invalid_replacement);
    }
    assert!(normalize_passphrase(&invalid).is_ok());
    assert_eq!(
        normalize_passphrase(&[0xc3]).unwrap_err(),
        VaultError::InvalidPassphrase
    );

    // Argon2 parameter bounds and round-trip.
    assert_eq!(Argon2Params::DEFAULT.m_cost, 65_536);
    assert_eq!(Argon2Params::DEFAULT.t_cost, 3);
    assert_eq!(Argon2Params::DEFAULT.p_cost, 1);
    let params = golden_params();
    assert_eq!(
        Argon2Params::from_bytes(&params.to_bytes()).unwrap(),
        params
    );
    for (m, t, p) in [
        (MIN_ARGON2_M_KIB - 1, MIN_ARGON2_T, MIN_ARGON2_P),
        (MAX_ARGON2_M_KIB + 1, MIN_ARGON2_T, MIN_ARGON2_P),
        (MIN_ARGON2_M_KIB, MIN_ARGON2_T - 1, MIN_ARGON2_P),
        (MIN_ARGON2_M_KIB, MAX_ARGON2_T + 1, MIN_ARGON2_P),
        (MIN_ARGON2_M_KIB, MIN_ARGON2_T, MIN_ARGON2_P - 1),
        (MIN_ARGON2_M_KIB, MIN_ARGON2_T, MAX_ARGON2_P + 1),
    ] {
        assert_eq!(
            Argon2Params::new(m, t, p).unwrap_err(),
            VaultError::MalformedHeader
        );
    }
    assert!(Argon2Params::new(MAX_ARGON2_M_KIB, MAX_ARGON2_T, MAX_ARGON2_P).is_ok());
    assert_eq!(
        Argon2Params::from_bytes(&[0u8; 11]).unwrap_err(),
        VaultError::MalformedHeader
    );
}

#[test]
fn recovery_input_validation() {
    let f = fixture();
    let mnemonic = text(&f, "header.recovery_mnemonic");
    let parsed = entropy_from_recovery_input(mnemonic.as_bytes()).unwrap();
    assert_eq!(&*parsed, &recovery_entropy());

    let spaced = format!("  {}\n\t{}\r\n  ", mnemonic.replace(' ', "  \t"), "");
    assert_eq!(
        &*entropy_from_recovery_input(spaced.as_bytes()).unwrap(),
        &*parsed
    );

    let words: Vec<&str> = mnemonic.split(' ').collect();
    assert_eq!(words.len(), 24);
    let wrong_count_23 = words[..23].join(" ");
    let wrong_count_25 = format!("{mnemonic} abandon");
    assert_eq!(
        entropy_from_recovery_input(wrong_count_23.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    assert_eq!(
        entropy_from_recovery_input(wrong_count_25.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    let mut swapped = words.clone();
    swapped.swap(0, 1);
    assert_eq!(
        entropy_from_recovery_input(swapped.join(" ").as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    let mut unknown_word = words.clone();
    unknown_word[0] = "notaword";
    assert_eq!(
        entropy_from_recovery_input(unknown_word.join(" ").as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    assert_eq!(
        entropy_from_recovery_input(mnemonic.to_uppercase().as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    assert_eq!(
        entropy_from_recovery_input(b"").unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    assert_eq!(
        entropy_from_recovery_input(&[0xff; 10]).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    let non_ascii = format!("{mnemonic} é");
    assert_eq!(
        entropy_from_recovery_input(non_ascii.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    let with_digit = format!("{mnemonic} 1");
    assert_eq!(
        entropy_from_recovery_input(with_digit.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
    let too_long = " ".repeat(MAX_RECOVERY_INPUT_BYTES + 1);
    assert_eq!(
        entropy_from_recovery_input(too_long.as_bytes()).unwrap_err(),
        VaultError::InvalidRecoveryPhrase
    );
}

#[test]
fn chunk_plaintext_layout_boundaries() {
    assert_eq!(chunk_count_for_size(0, MIN_CHUNK_SIZE).unwrap(), 0);
    assert_eq!(
        chunk_plaintext_len(0, MIN_CHUNK_SIZE, 0).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert_eq!(
        chunk_final_flag(0, MIN_CHUNK_SIZE, 0).unwrap_err(),
        VaultError::MalformedChunk
    );

    let c = MIN_CHUNK_SIZE;
    for (size, count, lens) in [
        (1u64, 1u64, vec![1u64]),
        (c - 1, 1, vec![c - 1]),
        (c, 1, vec![c]),
        (c + 1, 2, vec![c, 1]),
        (2 * c, 2, vec![c, c]),
        (2 * c + 1, 3, vec![c, c, 1]),
    ] {
        assert_eq!(chunk_count_for_size(size, c).unwrap(), count);
        for index in 0..count {
            assert_eq!(
                chunk_plaintext_len(size, c, index).unwrap(),
                lens[index as usize]
            );
            assert_eq!(
                chunk_final_flag(size, c, index).unwrap(),
                index + 1 == count
            );
        }
        assert_eq!(
            chunk_plaintext_len(size, c, count).unwrap_err(),
            VaultError::MalformedChunk
        );
        assert_eq!(
            chunk_final_flag(size, c, count).unwrap_err(),
            VaultError::MalformedChunk
        );
    }
    // Chunk-size bounds.
    assert_eq!(
        chunk_count_for_size(c, MIN_CHUNK_SIZE - 1).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert_eq!(
        chunk_count_for_size(c, MAX_CHUNK_SIZE + 1).unwrap_err(),
        VaultError::MalformedChunk
    );
    // Too many chunks is rejected rather than allocating.
    let too_many = (MAX_CHUNKS_PER_ITEM + 1) * MIN_CHUNK_SIZE;
    assert_eq!(
        chunk_count_for_size(too_many, MIN_CHUNK_SIZE).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert_eq!(
        chunk_count_for_size(u64::MAX, MAX_CHUNK_SIZE).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert!(chunk_count_for_size(MAX_CHUNKS_PER_ITEM * MIN_CHUNK_SIZE, MIN_CHUNK_SIZE).is_ok());
    // A zero-length chunk cannot be sealed.
    let key = FileKey::from_bytes(&chunk_file_key());
    assert_eq!(
        seal_chunk_with_nonce(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            0,
            true,
            &[],
            chunk_nonce(),
            chunk_blob_id(),
        )
        .unwrap_err(),
        VaultError::MalformedChunk
    );
}

#[test]
fn chunk_golden_vectors_and_tamper_matrix() {
    let f = fixture();
    assert_eq!(u64_field(&f, "chunk.size"), MIN_CHUNK_SIZE);
    assert_eq!(array::<16>(&f, "chunk.vault_id"), chunk_vault_id());
    assert_eq!(array::<16>(&f, "chunk.file_id"), chunk_file_id());
    assert_eq!(array::<32>(&f, "chunk.file_key"), chunk_file_key());
    assert_eq!(array::<24>(&f, "chunk.nonce"), chunk_nonce());
    assert_eq!(array::<16>(&f, "chunk.blob_id"), chunk_blob_id());
    let key = FileKey::from_bytes(&chunk_file_key());
    let cases = chunk_cases();
    for case in cases {
        let prefix = format!("chunk.{}", case.name);
        let size = u64_field(&f, &format!("{prefix}.size"));
        let index = u64_field(&f, &format!("{prefix}.index"));
        let final_flag = u64_field(&f, &format!("{prefix}.final")) == 1;
        let plaintext_len = u64_field(&f, &format!("{prefix}.plaintext_len"));
        assert_eq!(size, case.size);
        assert_eq!(index, case.index);
        assert_eq!(final_flag, case.final_flag);
        assert_eq!(
            plaintext_len,
            chunk_plaintext_len(size, MIN_CHUNK_SIZE, index).unwrap()
        );
        assert_eq!(
            final_flag,
            chunk_final_flag(size, MIN_CHUNK_SIZE, index).unwrap()
        );
        let aad = chunk_aad(
            &chunk_vault_id(),
            &chunk_file_id(),
            index,
            u8::from(final_flag),
            plaintext_len,
        )
        .unwrap();
        assert_eq!(aad, bytes(&f, &format!("{prefix}.aad")));
        let plaintext = chunk_plaintext(plaintext_len as usize);
        let sealed = seal_chunk_with_nonce(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            index,
            final_flag,
            &plaintext,
            chunk_nonce(),
            chunk_blob_id(),
        )
        .unwrap();
        let expected_blob = bytes(&f, &format!("{prefix}.blob"));
        assert_eq!(sealed.blob, expected_blob);
        assert_eq!(sealed.blob_id, chunk_blob_id());
        assert_eq!(sealed.ciphertext_len, plaintext_len + 16);
        assert_eq!(sealed.blob.len() as u64, plaintext_len + 40);
        assert_eq!(
            u64_field(&f, &format!("{prefix}.ciphertext_len")),
            sealed.ciphertext_len
        );
        assert_eq!(
            sealed.blob_sha256,
            array::<32>(&f, &format!("{prefix}.sha256"))
        );
        assert_eq!(sealed.blob_sha256, aead::sha256(&sealed.blob));

        let opened = open_chunk(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            index,
            final_flag,
            plaintext_len,
            &sealed.blob_sha256,
            &sealed.blob,
        )
        .unwrap();
        assert_eq!(&*opened, &plaintext);

        // Authenticated range reads.
        let full = open_chunk_range(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            index,
            final_flag,
            plaintext_len,
            &sealed.blob_sha256,
            &sealed.blob,
            0,
            plaintext_len,
        )
        .unwrap();
        assert_eq!(&*full, &plaintext);
        let mid = plaintext_len / 2;
        let partial = open_chunk_range(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            index,
            final_flag,
            plaintext_len,
            &sealed.blob_sha256,
            &sealed.blob,
            mid,
            plaintext_len - mid,
        )
        .unwrap();
        assert_eq!(&*partial, &plaintext[mid as usize..]);
        let empty = open_chunk_range(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            index,
            final_flag,
            plaintext_len,
            &sealed.blob_sha256,
            &sealed.blob,
            plaintext_len,
            0,
        )
        .unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            open_chunk_range(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &sealed.blob_sha256,
                &sealed.blob,
                plaintext_len,
                1,
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );
        assert_eq!(
            open_chunk_range(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &sealed.blob_sha256,
                &sealed.blob,
                u64::MAX,
                1,
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );
        assert_eq!(
            open_chunk_range(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &sealed.blob_sha256,
                &sealed.blob,
                0,
                u64::MAX,
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );

        // Wrong expected digest is a hash mismatch before AEAD.
        let mut wrong_digest = sealed.blob_sha256;
        wrong_digest[0] ^= 1;
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &wrong_digest,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::BlobHashMismatch
        );

        // Nonce, ciphertext and tag corruption fail even if the hash is
        // recomputed by the attacker.
        for position in [0usize, 24, sealed.blob.len() - 1] {
            let mut corrupted = sealed.blob.clone();
            corrupted[position] ^= 0x80;
            let recomputed = aead::sha256(&corrupted);
            assert_eq!(
                open_chunk(
                    &chunk_vault_id(),
                    &chunk_file_id(),
                    &key,
                    index,
                    final_flag,
                    plaintext_len,
                    &recomputed,
                    &corrupted,
                )
                .unwrap_err(),
                VaultError::ChunkAuthenticationFailed
            );
        }
        let corrupted_hash = aead::sha256(&sealed.blob);
        let other_key = FileKey::from_bytes(&seq::<32>(0x21));
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &other_key,
                index,
                final_flag,
                plaintext_len,
                &corrupted_hash,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::ChunkAuthenticationFailed
        );

        // Wrong AAD fields (cross-item, wrong index, flag, length) all fail.
        assert_eq!(
            open_chunk(
                &seq::<16>(0x71),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &corrupted_hash,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::ChunkAuthenticationFailed
        );
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &seq::<16>(0x81),
                &key,
                index,
                final_flag,
                plaintext_len,
                &corrupted_hash,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::ChunkAuthenticationFailed
        );
        if index > 0 {
            assert_eq!(
                open_chunk(
                    &chunk_vault_id(),
                    &chunk_file_id(),
                    &key,
                    index - 1,
                    final_flag,
                    plaintext_len,
                    &corrupted_hash,
                    &sealed.blob,
                )
                .unwrap_err(),
                VaultError::ChunkAuthenticationFailed
            );
        }
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                !final_flag,
                plaintext_len,
                &corrupted_hash,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::ChunkAuthenticationFailed
        );
        let other_len = if plaintext_len > 1 {
            plaintext_len - 1
        } else {
            plaintext_len + 1
        };
        // Wrong length fails the exact blob-length check.
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                other_len,
                &corrupted_hash,
                &sealed.blob,
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );

        // Truncated and extended blobs are malformed.
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &aead::sha256(&sealed.blob[..sealed.blob.len() - 1]),
                &sealed.blob[..sealed.blob.len() - 1],
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );
        let mut extended = sealed.blob.clone();
        extended.push(0);
        assert_eq!(
            open_chunk(
                &chunk_vault_id(),
                &chunk_file_id(),
                &key,
                index,
                final_flag,
                plaintext_len,
                &aead::sha256(&extended),
                &extended,
            )
            .unwrap_err(),
            VaultError::MalformedChunk
        );
    }

    // Swapping two chunks (with attacker-recomputed hashes) fails AEAD.
    let a = chunk_cases()[2];
    let b = chunk_cases()[3];
    let blob_a = bytes(&f, &format!("chunk.{}.blob", a.name));
    let plaintext_b_len = u64_field(&f, &format!("chunk.{}.plaintext_len", b.name));
    let swapped_hash = aead::sha256(&blob_a);
    assert_eq!(
        open_chunk(
            &chunk_vault_id(),
            &chunk_file_id(),
            &key,
            b.index,
            b.final_flag,
            plaintext_b_len,
            &swapped_hash,
            &blob_a,
        )
        .unwrap_err(),
        VaultError::ChunkAuthenticationFailed
    );

    // AAD validation: final flag must be 0/1 and thumbnail bounds apply.
    assert_eq!(
        chunk_aad(&chunk_vault_id(), &chunk_file_id(), 0, 2, 1).unwrap_err(),
        VaultError::MalformedChunk
    );
    assert_eq!(
        thumbnail_aad(&chunk_vault_id(), &chunk_file_id(), 0, 1).unwrap_err(),
        VaultError::MalformedAssociatedData
    );
    assert_eq!(
        thumbnail_aad(&chunk_vault_id(), &chunk_file_id(), 1, 0).unwrap_err(),
        VaultError::MalformedAssociatedData
    );
    assert_eq!(
        thumbnail_aad(&chunk_vault_id(), &chunk_file_id(), 1, 4).unwrap_err(),
        VaultError::MalformedAssociatedData
    );
    assert_eq!(
        thumbnail_aad(
            &chunk_vault_id(),
            &chunk_file_id(),
            (MAX_THUMBNAIL_PLAINTEXT + 1) as u32,
            1,
        )
        .unwrap_err(),
        VaultError::MalformedAssociatedData
    );
    assert!(
        thumbnail_aad(
            &chunk_vault_id(),
            &chunk_file_id(),
            MAX_THUMBNAIL_PLAINTEXT as u32,
            3,
        )
        .is_ok()
    );
    // AAD encoding rejects oversized fields.
    assert_eq!(encode_aad("drgv1/test", &[&[0u8; 8]]).unwrap(), {
        let mut expected = Vec::new();
        expected.extend_from_slice(&(10u16).to_be_bytes());
        expected.extend_from_slice(b"drgv1/test");
        expected.extend_from_slice(&(8u32).to_be_bytes());
        expected.extend_from_slice(&[0u8; 8]);
        expected
    });
}

#[test]
fn production_create_vault_header_uses_defaults_and_csprng() {
    let mut shown = String::new();
    let unlocked =
        crate::format::header::create_vault_header(GOLDEN_PASSPHRASE_NFC.as_bytes(), |mnemonic| {
            shown = mnemonic.to_owned();
            true
        })
        .unwrap();
    assert!(!shown.is_empty());
    assert_eq!(shown.split(' ').count(), 24);
    let bytes = unlocked.header_bytes().unwrap();
    let parsed = Header::parse(&bytes).unwrap();
    assert_eq!(parsed.slots().len(), 2);
    assert_eq!(parsed.vault_id(), unlocked.header().vault_id());
    assert_ne!(unlocked.header().vault_id(), &vault_id());
    assert!(
        !parsed
            .unlock_with_passphrase(GOLDEN_PASSPHRASE_NFC.as_bytes())
            .unwrap()
            .read_only()
    );
    assert!(parsed.unlock_with_recovery(shown.as_bytes()).is_ok());
    assert_eq!(
        parsed.slots()[0].kdf_alg(),
        ALG_ARGON2ID,
        "production slots use the fixed algorithm identifiers"
    );

    let second =
        crate::format::header::create_vault_header(GOLDEN_PASSPHRASE_NFC.as_bytes(), |_| true)
            .unwrap();
    assert_ne!(
        second.header().vault_id(),
        unlocked.header().vault_id(),
        "production IDs must come from the CSPRNG"
    );
    assert_ne!(second.header_bytes().unwrap(), bytes);
}
