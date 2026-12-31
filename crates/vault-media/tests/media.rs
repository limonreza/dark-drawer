#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use vault_media::{
    ImportChoice, MediaError, MediaFormat, ScrubStatus, detect, prepare, validate_clean_isobmff,
    validate_clean_mp3, validate_scrubbed_image,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(path).unwrap()
}

fn run_prepare(
    data: Vec<u8>,
    choice: ImportChoice,
) -> Result<(MediaFormat, ScrubStatus, Vec<u8>), MediaError> {
    let mut prepared = prepare(Box::new(std::io::Cursor::new(data)), choice)?;
    let format = prepared.format;
    let status = prepared.status;
    let mut out = Vec::new();
    prepared.reader().read_to_end(&mut out).unwrap();
    Ok((format, status, out))
}

fn scrub(data: Vec<u8>) -> Vec<u8> {
    let (_, status, out) = run_prepare(data, ImportChoice::Scrub).unwrap();
    assert_eq!(status, ScrubStatus::Scrubbed);
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn first_audio_frame_offset(data: &[u8]) -> usize {
    let mut offset = 0usize;
    if data.starts_with(b"ID3") {
        let size = ((data[6] as usize) << 21)
            | ((data[7] as usize) << 14)
            | ((data[8] as usize) << 7)
            | data[9] as usize;
        offset = 10 + size;
        if data[5] & 0x10 != 0 {
            offset += 10;
        }
    }
    offset
}

#[test]
fn detects_fixtures_by_magic_bytes() {
    let cases = [
        ("cover.jpg", MediaFormat::Jpeg),
        ("cover.png", MediaFormat::Png),
        ("cover.webp", MediaFormat::WebP),
        ("video.mp4", MediaFormat::Mp4),
        ("video.mov", MediaFormat::Mov),
        ("video.m4v", MediaFormat::M4v),
        ("audio.m4a", MediaFormat::M4a),
        ("audio.mp3", MediaFormat::Mp3),
        ("audio.flac", MediaFormat::Flac),
        ("image.heic", MediaFormat::Heic),
        ("image.heif", MediaFormat::Heif),
        ("image.avif", MediaFormat::Avif),
    ];
    for (name, expected) in cases {
        let data = fixture(name);
        assert_eq!(detect(&data[..data.len().min(4096)]), expected, "{name}");
    }
    assert_eq!(detect(b""), MediaFormat::Other);
    assert_eq!(detect(b"\x89PNG\r\n\x1a\n"), MediaFormat::Png);
    assert_eq!(detect(b"RIFF\0\0\0\0WEBP"), MediaFormat::WebP);
    assert_eq!(detect(b"not media"), MediaFormat::Other);
}

#[test]
fn rejects_disagreeing_isobmff_brands() {
    let mut bytes = fixture("video.mp4");
    // major isom, compatible brand replaced with heic -> unsupported.
    let pos = bytes.windows(4).position(|w| w == b"isom").unwrap();
    let compatible = bytes[pos + 4..].windows(4).position(|w| w == b"avc1");
    assert!(compatible.is_some());
    let at = pos + 4 + compatible.unwrap();
    bytes[at..at + 4].copy_from_slice(b"heic");
    assert_eq!(detect(&bytes[..bytes.len().min(4096)]), MediaFormat::Other);
    assert!(matches!(
        run_prepare(bytes, ImportChoice::Scrub),
        Err(MediaError::UnsupportedModeA { .. })
    ));
}

#[test]
fn scrubs_images_and_removes_metadata() {
    for name in ["cover.jpg", "cover.png", "cover.webp"] {
        let original = fixture(name);
        let format = detect(&original);
        let out = scrub(original.clone());
        validate_scrubbed_image(format, &out).unwrap();
        for secret in [
            b"SECRET_ARTIST".as_slice(),
            b"SECRET_COMMENT".as_slice(),
            b"SECRET_XMP".as_slice(),
            b"Exif".as_slice(),
        ] {
            if secret == b"Exif" && name == "cover.png" {
                // PNG image data may contain arbitrary compressed bytes, but
                // there should be no eXIf chunk type.
                assert!(!out.windows(4).any(|w| w == b"eXIf"), "{name}");
                continue;
            }
            if secret == b"Exif" {
                // Header text can appear in compressed image data rarely; the
                // structural checks above are authoritative.
                continue;
            }
            assert!(!contains(&out, secret), "{name} leaked {secret:?}");
        }
        // No GPS IFD marker text/coordinates survive in metadata containers.
        assert!(!contains(&out, b"GPS"), "{name}");
    }
}

#[test]
fn preserves_only_minimal_orientation_block() {
    for name in ["oriented.jpg", "oriented.png", "oriented.webp"] {
        let original = fixture(name);
        let format = detect(&original);
        let out = scrub(original);
        validate_scrubbed_image(format, &out).unwrap();
        assert!(!contains(&out, b"SECRET_ARTIST"), "{name}");
        assert!(!contains(&out, b"GPS"), "{name}");
        // Orientation 6 must remain parseable.
        let blocks = exifkit::container::blocks(&out).unwrap();
        let exif: Vec<_> = blocks
            .iter()
            .filter(|b| b.kind == exifkit::container::BlockKind::Exif)
            .collect();
        assert_eq!(exif.len(), 1, "{name}");
    }
}

#[test]
fn scrubs_isobmff_without_moving_bytes() {
    for name in ["video.mp4", "video.mov", "video.m4v", "audio.m4a"] {
        let original = fixture(name);
        let format = detect(&original);
        let out = scrub(original);
        assert_eq!(out.len(), fixture(name).len(), "{name} changed length");
        validate_clean_isobmff(&out).unwrap();
        for secret in [
            b"SECRET_TITLE".as_slice(),
            b"SECRET_ARTIST".as_slice(),
            b"SECRET_ALBUM".as_slice(),
            b"SECRET_COMMENT".as_slice(),
        ] {
            assert!(!contains(&out, secret), "{name} leaked {secret:?}");
        }
        assert!(
            !out.windows(4)
                .any(|w| w == b"udta" || w == b"meta" || w == b"ilst"),
            "{name} still has metadata box names"
        );
        assert!(format.label().len() > 1);
    }
}

#[test]
fn scrubs_mp3_tags_and_keeps_frames() {
    let original = fixture("audio.mp3");
    let out = scrub(original.clone());
    validate_clean_mp3(&out).unwrap();
    assert!(out.len() < original.len());
    assert!(!out.starts_with(b"ID3"));
    assert!(!contains(&out, b"SECRET_TITLE"));
    assert!(!contains(&out, b"SECRET_ARTIST"));
    assert!(!out[out.len() - 128..].starts_with(b"TAG"));
    // The first audio frame from the source survives byte-for-byte.
    let first_frame = first_audio_frame_offset(&original);
    assert_eq!(
        &out[..16.min(out.len())],
        &original[first_frame..first_frame + 16.min(out.len())]
    );
}

#[test]
fn rejects_mode_a_for_mode_b_only_and_unsupported_formats() {
    for name in ["image.heic", "image.heif", "image.avif", "audio.flac"] {
        let format = detect(&fixture(name));
        let error = run_prepare(fixture(name), ImportChoice::Scrub).unwrap_err();
        assert!(
            matches!(error, MediaError::UnsupportedModeA { format: label } if !label.is_empty()),
            "{name}: {error:?}"
        );
        assert!(!format.mode_a_supported());
    }
    let error = run_prepare(b"not media at all".to_vec(), ImportChoice::Scrub).unwrap_err();
    assert!(matches!(error, MediaError::UnsupportedModeA { .. }));
}

#[test]
fn heic_family_mode_b_requires_dedicated_consent_and_preserves_bytes() {
    for name in ["image.heic", "image.heif", "image.avif"] {
        let original = fixture(name);
        let denied = run_prepare(
            original.clone(),
            ImportChoice::PreserveOriginal {
                location_data_consent: false,
            },
        )
        .unwrap_err();
        assert_eq!(denied, MediaError::LocationDataConsentRequired);
        let (format, status, out) = run_prepare(
            original.clone(),
            ImportChoice::PreserveOriginal {
                location_data_consent: true,
            },
        )
        .unwrap();
        assert_eq!(format, detect(&original));
        assert_eq!(status, ScrubStatus::PreservedOriginal);
        assert_eq!(out, original);
    }
}

#[test]
fn flac_and_unknown_mode_b_preserve_original_bytes() {
    for data in [fixture("audio.flac"), b"random bytes".to_vec(), Vec::new()] {
        let (_, status, out) = run_prepare(
            data.clone(),
            ImportChoice::PreserveOriginal {
                location_data_consent: false,
            },
        )
        .unwrap();
        assert_eq!(status, ScrubStatus::PreservedOriginal);
        assert_eq!(out, data);
    }
}

fn box_bytes(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

#[test]
fn isobmff_fail_closed_cases() {
    // Truncated box.
    let mut truncated = fixture("video.mp4");
    truncated.truncate(truncated.len() - 3);
    assert!(run_prepare(truncated, ImportChoice::Scrub).is_err());

    // Unknown UUID box.
    let mut with_uuid = fixture("video.mp4");
    with_uuid.extend_from_slice(&box_bytes(b"uuid", &[7u8; 32]));
    assert!(matches!(
        run_prepare(with_uuid, ImportChoice::Scrub),
        Err(MediaError::UnsupportedFeature { .. })
    ));

    // Fragmented top-level box.
    let mut fragmented = fixture("video.mp4");
    fragmented.extend_from_slice(&box_bytes(b"moof", &[0u8; 16]));
    assert!(matches!(
        run_prepare(fragmented, ImportChoice::Scrub),
        Err(MediaError::UnsupportedFeature { .. })
    ));

    // Trailing junk.
    let mut trailing = fixture("video.mp4");
    trailing.extend_from_slice(b"junk");
    assert!(run_prepare(trailing, ImportChoice::Scrub).is_err());

    // Size-to-EOF on a non-final box.
    let mut bad_size = fixture("video.mp4");
    let first_size = u32::from_be_bytes(bad_size[0..4].try_into().unwrap());
    assert!(first_size > 8);
    bad_size[0..4].copy_from_slice(&0u32.to_be_bytes());
    assert!(run_prepare(bad_size, ImportChoice::Scrub).is_err());
}

#[test]
fn mp3_fail_closed_cases() {
    let original = fixture("audio.mp3");
    // Trailing junk.
    let mut junk = original.clone();
    junk.extend_from_slice(b"not a tag");
    assert!(run_prepare(junk, ImportChoice::Scrub).is_err());

    // Huge claimed ID3 size.
    let mut huge = original.clone();
    huge[6] = 0x7f;
    huge[7] = 0x7f;
    huge[8] = 0x7f;
    huge[9] = 0x7f;
    assert!(matches!(
        run_prepare(huge, ImportChoice::Scrub),
        Err(MediaError::LimitExceeded) | Err(MediaError::Malformed)
    ));

    // Free-format bitrate (bitrate index 0) in an otherwise valid frame.
    let start = first_audio_frame_offset(&original);
    let mut free_format = original[start..].to_vec();
    free_format[2] &= 0x0f;
    assert!(matches!(
        run_prepare(free_format, ImportChoice::Scrub),
        Err(MediaError::UnsupportedFeature { .. })
    ));

    // Truncated audio frame.
    let mut truncated = original[start..original.len() - 128].to_vec();
    truncated.truncate(truncated.len().saturating_sub(10));
    assert!(run_prepare(truncated, ImportChoice::Scrub).is_err());
}

#[test]
fn post_check_validators_reject_dirty_inputs() {
    assert!(validate_clean_isobmff(&fixture("video.mp4")).is_err());
    assert!(validate_clean_mp3(&fixture("audio.mp3")).is_err());
    for name in ["cover.jpg", "cover.png", "cover.webp"] {
        let data = fixture(name);
        let format = detect(&data);
        assert!(validate_scrubbed_image(format, &data).is_err(), "{name}");
    }
    let clean = scrub(fixture("video.mp4"));
    assert!(validate_clean_isobmff(&clean).is_ok());
    let clean_mp3 = scrub(fixture("audio.mp3"));
    assert!(validate_clean_mp3(&clean_mp3).is_ok());
}

#[test]
fn scrubs_animated_images_and_preserves_rendering_chunks() {
    for name in ["animated.png", "animated.webp"] {
        let original = fixture(name);
        let format = detect(&original);
        let out = scrub(original);
        validate_scrubbed_image(format, &out).unwrap();
        for secret in [
            b"SECRET_ARTIST".as_slice(),
            b"SECRET_COMMENT".as_slice(),
            b"SECRET_XMP".as_slice(),
            b"GPS".as_slice(),
        ] {
            assert!(!contains(&out, secret), "{name} leaked {secret:?}");
        }
        if name.ends_with(".png") {
            assert!(out.windows(4).any(|w| w == b"acTL"), "{name} lost acTL");
            assert!(out.windows(4).any(|w| w == b"fcTL"), "{name} lost fcTL");
            assert!(out.windows(4).any(|w| w == b"fdAT"), "{name} lost fdAT");
            assert!(!out.windows(4).any(|w| w == b"eXIf"), "{name} kept eXIf");
        } else {
            assert!(out.windows(4).any(|w| w == b"ANIM"), "{name} lost ANIM");
            assert!(out.windows(4).any(|w| w == b"ANMF"), "{name} lost ANMF");
            assert!(!out.windows(4).any(|w| w == b"EXIF"), "{name} kept EXIF");
        }
    }
}

#[test]
fn image_fail_closed_and_trailing_bytes() {
    for name in ["cover.jpg", "cover.png", "cover.webp"] {
        let original = fixture(name);
        let mut truncated = original.clone();
        truncated.truncate(truncated.len() / 2);
        assert!(
            run_prepare(truncated, ImportChoice::Scrub).is_err(),
            "{name} accepted truncated input"
        );

        let mut trailing = original;
        trailing.extend_from_slice(b"SECRET_TRAILING_BYTES");
        let out = scrub(trailing);
        assert!(!contains(&out, b"SECRET_TRAILING_BYTES"), "{name}");
        validate_scrubbed_image(detect(&out), &out).unwrap();
    }

    // A WebP with an unknown chunk inside an animation frame fails closed.
    let mut animated = fixture("animated.webp");
    let anmf = animated.windows(4).position(|w| w == b"ANMF").unwrap();
    let frame_data_len_at = anmf + 4;
    let frame_data_len = u32::from_le_bytes(
        animated[frame_data_len_at..frame_data_len_at + 4]
            .try_into()
            .unwrap(),
    );
    let frame_data_start = anmf + 8 + 16;
    let frame_end = anmf + 8 + frame_data_len as usize;
    assert!(frame_data_start < frame_end);
    // Replace the first byte of the inner frame chunk type with JUNK so the
    // frame walker sees an unsupported child chunk.
    animated[frame_data_start..frame_data_start + 4].copy_from_slice(b"JUNK");
    assert!(matches!(
        run_prepare(animated, ImportChoice::Scrub),
        Err(MediaError::UnsupportedFeature { .. }) | Err(MediaError::Malformed)
    ));
}
