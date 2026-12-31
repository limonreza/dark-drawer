#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use vault_media::{ImportChoice, ScrubStatus, prepare, validate_clean_isobmff};

fuzz_target!(|data: &[u8]| {
    if data.len() > (1 << 20) {
        return;
    }
    // Valid minimal ftyp (major isom, compatible isom) followed by fuzzed boxes.
    let mut input = Vec::with_capacity(20 + data.len());
    input.extend_from_slice(&[0, 0, 0, 20]);
    input.extend_from_slice(b"ftyp");
    input.extend_from_slice(b"isom");
    input.extend_from_slice(&[0, 0, 0, 0]);
    input.extend_from_slice(b"isom");
    input.extend_from_slice(data);
    if let Ok(mut prepared) = prepare(Box::new(Cursor::new(input)), ImportChoice::Scrub) {
        assert_eq!(prepared.status, ScrubStatus::Scrubbed);
        let mut out = Vec::new();
        if prepared.reader().read_to_end(&mut out).is_ok() {
            assert!(validate_clean_isobmff(&out).is_ok());
        }
    }
});
