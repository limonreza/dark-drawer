//! Pure-Rust MP3 tag/trailer scanner and MPEG audio frame validator.

use std::io::{BufReader, Read, SeekFrom};

use crate::plan::{SegmentPlan, SegmentView};
use crate::{MediaError, ReadSeek, read_vec_at};

const MAX_TAG_BYTES: u64 = 64 << 20;

fn is_synchsafe(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 4 || bytes.iter().any(|&b| b & 0x80 != 0) {
        return None;
    }
    Some(
        (u32::from(bytes[0]) << 21)
            | (u32::from(bytes[1]) << 14)
            | (u32::from(bytes[2]) << 7)
            | u32::from(bytes[3]),
    )
}

fn strip_leading_id3(source: &mut dyn ReadSeek, len: u64) -> Result<u64, MediaError> {
    let mut offset = 0u64;
    loop {
        if offset == len {
            return Ok(offset);
        }
        let remaining = len - offset;
        if remaining < 10 {
            return Ok(offset);
        }
        let header = read_vec_at(source, offset, 10)?;
        if &header[0..3] != b"ID3" {
            return Ok(offset);
        }
        let major = header[3];
        let minor = header[4];
        if minor == 0xFF || !(2..=4).contains(&major) {
            return Err(MediaError::UnsupportedFeature {
                what: "ID3v2 version",
            });
        }
        let flags = header[5];
        let allowed = match major {
            2 => 0xC0,
            3 => 0xE0,
            4 => 0xF0,
            _ => 0,
        };
        if flags & !allowed != 0 {
            return Err(MediaError::UnsupportedFeature {
                what: "ID3v2 flags",
            });
        }
        let size = u64::from(is_synchsafe(&header[6..10]).ok_or(MediaError::Malformed)?);
        let footer = major == 4 && flags & 0x10 != 0;
        let total = 10u64
            .checked_add(size)
            .and_then(|v| v.checked_add(if footer { 10 } else { 0 }))
            .ok_or(MediaError::LimitExceeded)?;
        if total > MAX_TAG_BYTES || total > remaining {
            return Err(MediaError::LimitExceeded);
        }
        if footer {
            if size < 4 {
                return Err(MediaError::Malformed);
            }
            let footer_bytes = read_vec_at(source, offset + total - 10, 10)?;
            if &footer_bytes[0..3] != b"3DI"
                || footer_bytes[3] != major
                || footer_bytes[4] != minor
                || footer_bytes[5] != flags
                || footer_bytes[6..10] != header[6..10]
            {
                return Err(MediaError::Malformed);
            }
        }
        offset += total;
    }
}

fn id3v2_footer_at_end(source: &mut dyn ReadSeek, end: u64) -> Result<Option<u64>, MediaError> {
    if end < 20 {
        return Ok(None);
    }
    let footer = read_vec_at(source, end - 10, 10)?;
    if &footer[0..3] != b"3DI" {
        return Ok(None);
    }
    let major = footer[3];
    let minor = footer[4];
    let flags = footer[5];
    if minor == 0xFF || major != 4 || flags & 0x10 == 0 || flags & !0xF0 != 0 {
        return Err(MediaError::Malformed);
    }
    let size = u64::from(is_synchsafe(&footer[6..10]).ok_or(MediaError::Malformed)?);
    let total = 10u64
        .checked_add(size)
        .and_then(|v| v.checked_add(10))
        .ok_or(MediaError::LimitExceeded)?;
    if total > MAX_TAG_BYTES || total > end {
        return Err(MediaError::LimitExceeded);
    }
    let start = end - total;
    let header = read_vec_at(source, start, 10)?;
    if &header[0..3] != b"ID3"
        || header[3] != major
        || header[4] != minor
        || header[5] != flags
        || header[6..10] != footer[6..10]
    {
        return Err(MediaError::Malformed);
    }
    Ok(Some(start))
}

fn strip_id3v1(source: &mut dyn ReadSeek, mut end: u64) -> Result<u64, MediaError> {
    if end >= 128 {
        let tag = read_vec_at(source, end - 128, 3)?;
        if &tag[0..3] == b"TAG" {
            end -= 128;
            if end >= 227 {
                let ext = read_vec_at(source, end - 227, 4)?;
                if &ext[0..4] == b"TAG+" {
                    end -= 227;
                }
            }
        }
    }
    Ok(end)
}

fn strip_apev2(source: &mut dyn ReadSeek, end: u64) -> Result<Option<u64>, MediaError> {
    if end < 32 {
        return Ok(None);
    }
    let footer = read_vec_at(source, end - 32, 32)?;
    if &footer[0..8] != b"APETAGEX" {
        return Ok(None);
    }
    let version = u32::from_le_bytes([footer[8], footer[9], footer[10], footer[11]]);
    if version != 1000 && version != 2000 {
        return Err(MediaError::UnsupportedFeature {
            what: "APEv2 version",
        });
    }
    let size = u64::from(u32::from_le_bytes([
        footer[12], footer[13], footer[14], footer[15],
    ]));
    let flags = u32::from_le_bytes([footer[20], footer[21], footer[22], footer[23]]);
    if !(32..=MAX_TAG_BYTES).contains(&size) || size > end {
        return Err(MediaError::LimitExceeded);
    }
    let mut start = end - size;
    if flags & 0x8000_0000 != 0 {
        if start < 32 {
            return Err(MediaError::Malformed);
        }
        let header = read_vec_at(source, start - 32, 32)?;
        if &header[0..8] != b"APETAGEX"
            || u32::from_le_bytes([header[8], header[9], header[10], header[11]]) != version
            || u32::from_le_bytes([header[12], header[13], header[14], header[15]]) != size as u32
        {
            return Err(MediaError::Malformed);
        }
        start -= 32;
    }
    Ok(Some(start))
}

fn strip_lyrics3(source: &mut dyn ReadSeek, end: u64) -> Result<Option<u64>, MediaError> {
    if end < 15 {
        return Ok(None);
    }
    let footer = read_vec_at(source, end - 9, 9)?;
    if &footer[0..9] != b"LYRICS200" {
        return Ok(None);
    }
    let size_bytes = read_vec_at(source, end - 15, 6)?;
    if !size_bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(MediaError::Malformed);
    }
    let mut size = 0u64;
    for b in and_digits(&size_bytes) {
        size = size
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b)))
            .ok_or(MediaError::LimitExceeded)?;
    }
    if size > MAX_TAG_BYTES {
        return Err(MediaError::LimitExceeded);
    }
    // Lyrics3 v2 size counts all bytes after "LYRICSBEGIN", excluding the
    // final 15-byte size+marker. Accept either convention only when the
    // marker is present at the computed start.
    let candidates = [
        end.checked_sub(15).and_then(|v| v.checked_sub(size)),
        end.checked_sub(26).and_then(|v| v.checked_sub(size)),
    ];
    for candidate in candidates.into_iter().flatten() {
        if candidate + 11 <= end {
            let marker = read_vec_at(source, candidate, 11)?;
            if &marker[0..11] == b"LYRICSBEGIN" {
                return Ok(Some(candidate));
            }
        }
    }
    Err(MediaError::Malformed)
}

fn and_digits(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes.iter().map(|b| b - b'0')
}

fn strip_trailing_tags(source: &mut dyn ReadSeek, mut end: u64) -> Result<u64, MediaError> {
    loop {
        let before = end;
        if let Some(next) = strip_apev2(source, end)? {
            end = next;
        }
        if let Some(next) = strip_lyrics3(source, end)? {
            end = next;
        }
        if let Some(next) = id3v2_footer_at_end(source, end)? {
            end = next;
        }
        end = strip_id3v1(source, end)?;
        if end == before {
            return Ok(end);
        }
        if end == 0 {
            return Ok(end);
        }
    }
}

fn bitrate_kbps(version: u8, layer: u8, index: u8) -> Option<u32> {
    // version: 0 = MPEG2.5, 2 = MPEG2, 3 = MPEG1
    // layer: 1 = Layer III, 2 = Layer II, 3 = Layer I
    const V1_L1: [u32; 16] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0,
    ];
    const V1_L2: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0,
    ];
    const V1_L3: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const V2_L1: [u32; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0,
    ];
    const V2_L23: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    let idx = usize::from(index);
    let value = if version == 3 {
        match layer {
            3 => V1_L1[idx],
            2 => V1_L2[idx],
            1 => V1_L3[idx],
            _ => 0,
        }
    } else {
        match layer {
            3 => V2_L1[idx],
            2 | 1 => V2_L23[idx],
            _ => 0,
        }
    };
    if value == 0 { None } else { Some(value) }
}

fn sample_rate(version: u8, index: u8) -> Option<u32> {
    let base = match index {
        0 => 44_100,
        1 => 48_000,
        2 => 32_000,
        _ => return None,
    };
    match version {
        3 => Some(base),
        2 => Some(base / 2),
        0 => Some(base / 4),
        _ => None,
    }
}

fn frame_length(header: &[u8; 4], remaining: u64) -> Result<u64, MediaError> {
    if header[0] != 0xFF || header[1] & 0xE0 != 0xE0 {
        return Err(MediaError::Malformed);
    }
    let version = (header[1] >> 3) & 0x03;
    let layer = (header[1] >> 1) & 0x03;
    if version == 1 || layer == 0 {
        return Err(MediaError::UnsupportedFeature {
            what: "MPEG version or layer",
        });
    }
    if header[2] & 0xF0 == 0xF0 || header[2] & 0x0C == 0x0C {
        return Err(MediaError::Malformed);
    }
    let bitrate_index = header[2] >> 4;
    let sample_index = (header[2] >> 2) & 0x03;
    if bitrate_index == 0 {
        return Err(MediaError::UnsupportedFeature {
            what: "MP3 free-format bitrate",
        });
    }
    if bitrate_index == 15 {
        return Err(MediaError::Malformed);
    }
    let kbps = bitrate_kbps(version, layer, bitrate_index).ok_or(MediaError::Malformed)?;
    let sr = sample_rate(version, sample_index).ok_or(MediaError::Malformed)?;
    let padding = u64::from((header[2] >> 1) & 1);
    let bitrate = u64::from(kbps) * 1000;
    let sr = u64::from(sr);
    let len = match layer {
        3 => ((12 * bitrate / sr) + padding) * 4,
        2 => (144 * bitrate / sr) + padding,
        1 => {
            if version == 3 {
                (144 * bitrate / sr) + padding
            } else {
                (72 * bitrate / sr) + padding
            }
        }
        _ => return Err(MediaError::Malformed),
    };
    if len < 4 {
        return Err(MediaError::Malformed);
    }
    if len > remaining {
        return Err(MediaError::Malformed);
    }
    Ok(len)
}

/// Validate that `start..end` is a complete MPEG audio frame chain.
pub(crate) fn validate_frames(
    source: &mut dyn ReadSeek,
    start: u64,
    end: u64,
) -> Result<usize, MediaError> {
    if end < start {
        return Err(MediaError::Malformed);
    }
    source
        .seek(SeekFrom::Start(start))
        .map_err(|_| MediaError::Io)?;
    let mut reader = BufReader::with_capacity(64 * 1024, &mut *source);
    let mut pos = start;
    let mut frames = 0usize;
    while pos < end {
        let remaining = end - pos;
        let mut header = [0u8; 4];
        reader
            .read_exact(&mut header)
            .map_err(|_| MediaError::Malformed)?;
        let len = frame_length(&header, remaining)?;
        // Skip the rest of the frame without buffering it all.
        let skip = len - 4;
        let mut left = skip;
        let mut scratch = [0u8; 4096];
        while left > 0 {
            let want = usize::try_from(left.min(scratch.len() as u64)).unwrap_or(scratch.len());
            reader
                .read_exact(&mut scratch[..want])
                .map_err(|_| MediaError::Malformed)?;
            left -= want as u64;
        }
        pos = pos.checked_add(len).ok_or(MediaError::LimitExceeded)?;
        frames = frames.checked_add(1).ok_or(MediaError::LimitExceeded)?;
        if frames > 20_000_000 {
            return Err(MediaError::LimitExceeded);
        }
    }
    if pos != end {
        return Err(MediaError::Malformed);
    }
    Ok(frames)
}

pub(crate) fn plan(source: &mut dyn ReadSeek, len: u64) -> Result<SegmentPlan, MediaError> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let audio_start = strip_leading_id3(source, len)?;
    let audio_end = strip_trailing_tags(source, len)?;
    if audio_start > audio_end {
        return Err(MediaError::Malformed);
    }
    let frames = validate_frames(source, audio_start, audio_end)?;
    if frames == 0 {
        return Err(MediaError::Malformed);
    }
    let mut plan = SegmentPlan::default();
    plan.push_copy(audio_start, audio_end - audio_start);
    {
        let mut view = SegmentView::new(&mut *source, &plan);
        validate_clean_mp3_source(&mut view, plan.out_len)?;
    }
    Ok(plan)
}

fn validate_clean_mp3_source(source: &mut dyn ReadSeek, len: u64) -> Result<(), MediaError> {
    if len < 4 {
        return Err(MediaError::Malformed);
    }
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let start = strip_leading_id3(source, len)?;
    if start != 0 {
        return Err(MediaError::Malformed);
    }
    let end = strip_trailing_tags(source, len)?;
    if end != len {
        return Err(MediaError::Malformed);
    }
    let _ = validate_frames(source, 0, len)?;
    Ok(())
}

/// Post-check: the bytes must be exactly a complete MP3 frame chain with no
/// leading or trailing tags.
pub fn validate_clean_mp3(bytes: &[u8]) -> Result<(), MediaError> {
    if crate::detect::detect(bytes) != crate::MediaFormat::Mp3 {
        return Err(MediaError::Malformed);
    }
    let mut cursor = std::io::Cursor::new(bytes);
    validate_clean_mp3_source(&mut cursor, bytes.len() as u64)
}
