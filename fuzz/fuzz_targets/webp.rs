#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use vault_media::{
    ImportChoice, MediaFormat, ScrubStatus, prepare, validate_scrubbed_image,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > (1 << 20) {
        return;
    }
    let mut input = Vec::with_capacity(12 + data.len());
    input.extend_from_slice(b"RIFF");
    input.extend_from_slice(&((4 + data.len()) as u32).to_le_bytes());
    input.extend_from_slice(b"WEBP");
    input.extend_from_slice(data);
    if let Ok(mut prepared) = prepare(Box::new(Cursor::new(input)), ImportChoice::Scrub) {
        assert_eq!(prepared.format, MediaFormat::WebP);
        assert_eq!(prepared.status, ScrubStatus::Scrubbed);
        let mut out = Vec::new();
        if prepared.reader().read_to_end(&mut out).is_ok() {
            assert!(validate_scrubbed_image(MediaFormat::WebP, &out).is_ok());
        }
    }
});
