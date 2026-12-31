#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_media::{ImportChoice, detect, prepare};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if data.len() > (1 << 20) {
        return;
    }
    let format = detect(data);
    let _ = format.mode_a_supported();
    let _ = format.requires_location_consent();
    let _ = format.label();
    // Detection must agree with the full preparation path for small inputs.
    if let Ok(prepared) = prepare(Box::new(Cursor::new(data.to_vec())), ImportChoice::Scrub) {
        assert_eq!(prepared.format, format);
    }
});
