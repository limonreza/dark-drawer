#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use vault_media::{ImportChoice, ScrubStatus, prepare, validate_clean_mp3};

fuzz_target!(|data: &[u8]| {
    if data.len() > (1 << 20) {
        return;
    }
    // MPEG-1 Layer III, 128 kbps, 44.1 kHz sync header followed by frame data.
    let mut input = Vec::with_capacity(4 + data.len());
    input.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    input.extend_from_slice(data);
    if let Ok(mut prepared) = prepare(Box::new(Cursor::new(input)), ImportChoice::Scrub) {
        assert_eq!(prepared.status, ScrubStatus::Scrubbed);
        let mut out = Vec::new();
        if prepared.reader().read_to_end(&mut out).is_ok() {
            assert!(validate_clean_mp3(&out).is_ok());
        }
    }
    // Also validate raw fuzz bytes through the exported post-check directly.
    let _ = validate_clean_mp3(data);
});
