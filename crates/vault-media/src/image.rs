//! JPEG, PNG and WebP Mode A scrubbing using `exifkit` block listing plus
//! Durgo's streaming rewrite, orientation check and post-check.

use std::io::{Seek, SeekFrom};

use exifkit::container::{BlockKind, blocks_from};
use exifkit::tag::{ORIENTATION, Orientation};
use exifkit::{Exif, ExifReader, ExifWriter, ImageDataScan, Limits};

use crate::plan::{SegmentPlan, SegmentView};
use crate::{MediaError, MediaFormat, ReadSeek, be_u16, be_u32, read_vec_at};

fn tight_limits() -> Limits {
    Limits::DEFAULT
        .max_metadata(1 << 20)
        .max_alloc(Some(16 << 20))
        .max_depth(8)
        .max_ifds(64)
        .max_entries(4096)
        .max_sub_ifds(16)
}

fn map_exif_error(error: exifkit::Error) -> MediaError {
    match error {
        exifkit::Error::LimitExceeded(_) | exifkit::Error::TooLarge { .. } => {
            MediaError::LimitExceeded
        }
        exifkit::Error::Unsupported { .. } => MediaError::UnsupportedFeature {
            what: "image container feature",
        },
        _ => MediaError::Malformed,
    }
}

fn requested_orientation(source: &mut dyn ReadSeek) -> Result<Option<Orientation>, MediaError> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let reader = ExifReader::new()
        .strict(true)
        .load_thumbnail(false)
        .scan_image_data(ImageDataScan::Never)
        .limits(tight_limits());
    let result = reader.read_from(&mut *source);
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let (exif, _) = match result {
        Ok(value) => value,
        Err(exifkit::Error::NoExif) => return Ok(None),
        Err(exifkit::Error::UnknownFormat) => return Err(MediaError::Malformed),
        Err(error) => return Err(map_exif_error(error)),
    };
    let orientation: Option<Orientation> =
        exif.get(ORIENTATION).map_err(|_| MediaError::Malformed)?;
    match orientation {
        None | Some(Orientation::Normal) => Ok(None),
        Some(other @ Orientation::MirrorHorizontal)
        | Some(other @ Orientation::Rotate180)
        | Some(other @ Orientation::MirrorVertical)
        | Some(other @ Orientation::MirrorHorizontalRotate270)
        | Some(other @ Orientation::Rotate90)
        | Some(other @ Orientation::MirrorHorizontalRotate90)
        | Some(other @ Orientation::Rotate270) => Ok(Some(other)),
        Some(_) => Err(MediaError::OrientationUnsupported),
    }
}

/// Build a fresh TIFF block containing only the Orientation tag and verify it.
fn minimal_orientation_block(orientation: Orientation) -> Result<Vec<u8>, MediaError> {
    let mut fresh = Exif::new();
    fresh
        .set(ORIENTATION, orientation)
        .map_err(|_| MediaError::OrientationUnsupported)?;
    let tiff = ExifWriter::new()
        .preserve_unreferenced(false)
        .encode(&fresh)
        .map_err(|_| MediaError::OrientationUnsupported)?;
    let (decoded, _) = ExifReader::new()
        .strict(true)
        .load_thumbnail(false)
        .decode(&tiff)
        .map_err(|_| MediaError::OrientationUnsupported)?;
    let entries: Vec<_> = decoded.entries().collect();
    let only_orientation = entries.len() == 1
        && entries
            .first()
            .is_some_and(|(_, entry)| entry.tag() == ORIENTATION);
    let decoded_orientation: Option<Orientation> = decoded
        .get(ORIENTATION)
        .map_err(|_| MediaError::OrientationUnsupported)?;
    if !only_orientation || decoded_orientation != Some(orientation) {
        return Err(MediaError::OrientationUnsupported);
    }
    Ok(tiff)
}

fn range_valid(start: u64, end: u64, len: u64) -> Result<(u64, u64), MediaError> {
    if start >= end || end > len {
        return Err(MediaError::Malformed);
    }
    Ok((start, end))
}

#[derive(Debug, Default)]
struct ImageEdits {
    removals: Vec<(u64, u64)>,
    replacements: Vec<(u64, u64, Vec<u8>)>,
    insertions: Vec<(u64, Vec<u8>)>,
}

impl ImageEdits {
    fn remove(&mut self, start: u64, end: u64) {
        if start < end {
            self.removals.push((start, end));
        }
    }

    fn replace(&mut self, start: u64, end: u64, bytes: Vec<u8>) {
        self.replacements.push((start, end, bytes));
    }

    fn insert(&mut self, at: u64, bytes: Vec<u8>) {
        self.insertions.push((at, bytes));
    }

    fn build(mut self, source_len: u64) -> Result<SegmentPlan, MediaError> {
        // Merge/validate metadata removals.
        self.removals.sort_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in self.removals.drain(..) {
            let (start, end) = range_valid(start, end, source_len)?;
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                if end <= last.1 {
                    continue;
                }
                return Err(MediaError::Malformed);
            }
            merged.push((start, end));
        }
        self.replacements.sort_by_key(|r| r.0);
        for window in self.replacements.windows(2) {
            if window[0].1 > window[1].0 {
                return Err(MediaError::Malformed);
            }
        }
        for (start, end, bytes) in &self.replacements {
            range_valid(*start, *end, source_len)?;
            if bytes.len() as u64 != end - start {
                return Err(MediaError::Malformed);
            }
            if merged.iter().any(|(rs, re)| start < re && rs < end) {
                return Err(MediaError::Malformed);
            }
        }
        self.insertions.sort_by_key(|i| i.0);
        for (at, _) in &self.insertions {
            if *at > source_len {
                return Err(MediaError::Malformed);
            }
            if merged.iter().any(|(s, e)| *at > *s && *at < *e) {
                return Err(MediaError::Malformed);
            }
            if self
                .replacements
                .iter()
                .any(|(s, e, _)| *at > *s && *at < *e)
            {
                return Err(MediaError::Malformed);
            }
        }

        // Merge overlapping insertions at the same point while preserving order.
        let mut plan = SegmentPlan::default();
        let mut ri = 0usize;
        let mut pi = 0usize;
        let mut ii = 0usize;
        let mut cursor = 0u64;
        while cursor < source_len || ii < self.insertions.len() {
            while ii < self.insertions.len() && self.insertions[ii].0 == cursor {
                plan.push_bytes(&self.insertions[ii].1);
                ii += 1;
            }
            if cursor >= source_len {
                break;
            }
            let next_remove = merged.get(ri).map(|&(s, e)| (s, e));
            let next_replace = self.replacements.get(pi).map(|(s, e, b)| (*s, *e, b));
            let next_insert = self.insertions.get(ii).map(|(at, _)| *at);
            let next_start = match (
                next_remove.map(|r| r.0),
                next_replace.map(|r| r.0),
                next_insert,
            ) {
                (Some(a), Some(b), Some(c)) => a.min(b).min(c),
                (Some(a), Some(b), None) => a.min(b),
                (Some(a), None, Some(c)) => a.min(c),
                (None, Some(b), Some(c)) => b.min(c),
                (Some(a), None, None) => a,
                (None, Some(b), None) => b,
                (None, None, Some(c)) => c,
                (None, None, None) => source_len,
            };
            let next_start = next_start.min(source_len);
            if cursor < next_start {
                plan.push_copy(cursor, next_start - cursor);
                cursor = next_start;
                continue;
            }
            if let Some((s, e)) = next_remove
                && s == cursor
            {
                cursor = e;
                ri += 1;
                continue;
            }
            if let Some((s, e, bytes)) = next_replace
                && s == cursor
            {
                plan.push_bytes(bytes);
                cursor = e;
                pi += 1;
                continue;
            }
            return Err(MediaError::Malformed);
        }
        Ok(plan)
    }
}

fn validate_plan_output(
    source: &mut dyn ReadSeek,
    format: MediaFormat,
    plan: &SegmentPlan,
    expected: Option<Orientation>,
) -> Result<(), MediaError> {
    let mut view = SegmentView::new(source, plan);
    view.seek(SeekFrom::Start(0)).map_err(|_| MediaError::Io)?;
    let blocks = blocks_from(&mut view).map_err(map_exif_error)?;
    let mut exif_blocks = 0usize;
    for block in &blocks {
        if block.kind.is_rendering() {
            continue;
        }
        if block.kind == BlockKind::Exif {
            exif_blocks += 1;
            if exif_blocks > 1 {
                return Err(MediaError::Malformed);
            }
            continue;
        }
        return Err(MediaError::Malformed);
    }
    match expected {
        None => {
            if exif_blocks != 0 {
                return Err(MediaError::Malformed);
            }
        }
        Some(orientation) => {
            if exif_blocks != 1 || orientation == Orientation::Normal {
                return Err(MediaError::Malformed);
            }
            view.seek(SeekFrom::Start(0)).map_err(|_| MediaError::Io)?;
            let reader = ExifReader::new()
                .strict(true)
                .load_thumbnail(false)
                .scan_image_data(ImageDataScan::Never)
                .limits(tight_limits());
            let (exif, _) = reader.read_from(&mut view).map_err(map_exif_error)?;
            let entries: Vec<_> = exif.entries().collect();
            if entries.len() != 1
                || entries
                    .first()
                    .is_none_or(|(_, entry)| entry.tag() != ORIENTATION)
            {
                return Err(MediaError::Malformed);
            }
            let found: Option<Orientation> =
                exif.get(ORIENTATION).map_err(|_| MediaError::Malformed)?;
            if found != Some(orientation) {
                return Err(MediaError::Malformed);
            }
        }
    }
    let _ = format;
    Ok(())
}

fn plan_image(
    source: &mut dyn ReadSeek,
    len: u64,
    format: MediaFormat,
) -> Result<SegmentPlan, MediaError> {
    if len == 0 {
        return Err(MediaError::Malformed);
    }
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let blocks = blocks_from(&mut *source).map_err(map_exif_error)?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    for block in &blocks {
        if block.range.end > len || block.range.start > block.range.end {
            return Err(MediaError::Malformed);
        }
    }
    let orientation = requested_orientation(source)?;
    let tiff = match orientation {
        None => None,
        Some(value) => Some(minimal_orientation_block(value)?),
    };

    let mut edits = ImageEdits::default();
    match format {
        MediaFormat::Jpeg => {
            let mut jfif_end = None;
            for block in &blocks {
                if block.kind == BlockKind::Jfif {
                    jfif_end = Some(block.range.end);
                }
                if block.kind == BlockKind::JfifThumbnail {
                    let start = block.range.start;
                    let end = block.range.end;
                    range_valid(start, end, len)?;
                    if start < 16 {
                        return Err(MediaError::Malformed);
                    }
                    let length_at = start - 16;
                    let size_at = start - 2;
                    edits.replace(length_at, length_at + 2, 16u16.to_be_bytes().to_vec());
                    edits.replace(size_at, end, vec![0, 0]);
                } else if !block.kind.is_rendering() {
                    edits.remove(block.range.start, block.range.end);
                }
            }
            if let Some(tiff) = tiff {
                if tiff.len() > 65_527 {
                    return Err(MediaError::OrientationUnsupported);
                }
                let segment_payload = 6u64
                    .checked_add(tiff.len() as u64)
                    .ok_or(MediaError::LimitExceeded)?;
                let segment_len = 2u64
                    .checked_add(segment_payload)
                    .ok_or(MediaError::LimitExceeded)?;
                let segment_len_u16 =
                    u16::try_from(segment_len).map_err(|_| MediaError::OrientationUnsupported)?;
                let mut exif_segment = Vec::with_capacity(usize::from(segment_len_u16));
                exif_segment.extend_from_slice(&[0xFF, 0xE1]);
                exif_segment.extend_from_slice(&segment_len_u16.to_be_bytes());
                exif_segment.extend_from_slice(b"Exif\0\0");
                exif_segment.extend_from_slice(&tiff);
                let at = jfif_end.unwrap_or(2);
                if at > len {
                    return Err(MediaError::Malformed);
                }
                edits.insert(at, exif_segment);
            }
        }
        MediaFormat::Png => {
            for block in &blocks {
                if !block.kind.is_rendering() {
                    edits.remove(block.range.start, block.range.end);
                }
            }
            if let Some(tiff) = tiff {
                let header = read_vec_at(source, 8, 8)?;
                let ihdr_len = u64::from(be_u32(&header[0..4]));
                if &header[4..8] != b"IHDR" {
                    return Err(MediaError::Malformed);
                }
                let insert_at = 8u64
                    .checked_add(12)
                    .and_then(|v| v.checked_add(ihdr_len))
                    .ok_or(MediaError::Malformed)?;
                if insert_at > len {
                    return Err(MediaError::Malformed);
                }
                let chunk = png_chunk(b"eXIf", &tiff)?;
                edits.insert(insert_at, chunk);
            }
        }
        MediaFormat::WebP => {
            plan_webp(source, len, tiff.as_deref(), &mut edits)?;
        }
        _ => return Err(MediaError::UnsupportedFormat),
    }
    let plan = edits.build(len)?;
    validate_plan_output(source, format, &plan, orientation)?;
    Ok(plan)
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Result<Vec<u8>, MediaError> {
    let len = u32::try_from(data.len()).map_err(|_| MediaError::LimitExceeded)?;
    let total = 12usize
        .checked_add(data.len())
        .ok_or(MediaError::LimitExceeded)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| MediaError::LimitExceeded)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32_init();
    crc = crc32_update(crc, kind);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&crc32_final(crc).to_be_bytes());
    Ok(out)
}

fn crc32_init() -> u32 {
    0xFFFF_FFFF
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn crc32_final(crc: u32) -> u32 {
    !crc
}

const FLAG_XMP: u8 = 0x04;
const FLAG_EXIF: u8 = 0x08;
const FLAG_ALPHA: u8 = 0x10;
const FLAG_ICC: u8 = 0x20;

struct WebPChunk {
    kind: [u8; 4],
    start: u64,
    data_start: u64,
    end: u64,
    data_len: u64,
}

fn plan_webp(
    source: &mut dyn ReadSeek,
    len: u64,
    tiff: Option<&[u8]>,
    edits: &mut ImageEdits,
) -> Result<(), MediaError> {
    let header = read_vec_at(source, 0, 12)?;
    if &header[0..4] != b"RIFF" || &header[8..12] != b"WEBP" {
        return Err(MediaError::Malformed);
    }
    let riff_size = u64::from(u32::from_le_bytes([
        header[4], header[5], header[6], header[7],
    ]));
    let riff_end = riff_size.checked_add(8).ok_or(MediaError::Malformed)?;
    if riff_end < 12 || riff_end > len {
        return Err(MediaError::Malformed);
    }
    let mut chunks: Vec<WebPChunk> = Vec::new();
    let mut at = 12u64;
    while at < riff_end {
        if riff_end - at < 8 {
            return Err(MediaError::Malformed);
        }
        let h = read_vec_at(source, at, 8)?;
        let kind: [u8; 4] = h[0..4].try_into().map_err(|_| MediaError::Malformed)?;
        let data_len = u64::from(u32::from_le_bytes([h[4], h[5], h[6], h[7]]));
        let data_start = at.checked_add(8).ok_or(MediaError::Malformed)?;
        let data_end = data_start
            .checked_add(data_len)
            .ok_or(MediaError::Malformed)?;
        if data_end > riff_end {
            return Err(MediaError::Malformed);
        }
        let padded_end = data_end
            .checked_add(data_len & 1)
            .ok_or(MediaError::Malformed)?;
        if padded_end > riff_end {
            return Err(MediaError::Malformed);
        }
        chunks.push(WebPChunk {
            kind,
            start: at,
            data_start,
            end: padded_end,
            data_len,
        });
        at = padded_end;
    }
    if at != riff_end || chunks.is_empty() {
        return Err(MediaError::Malformed);
    }

    let mut vp8x_index = None;
    let mut has_iccp = false;
    let mut has_anim = false;
    let mut has_anmf = false;
    let mut has_bitstream = false;
    for (index, chunk) in chunks.iter().enumerate() {
        match &chunk.kind {
            b"VP8X" => {
                if vp8x_index.is_some() || index != 0 {
                    return Err(MediaError::Malformed);
                }
                if chunk.data_len != 10 {
                    return Err(MediaError::Malformed);
                }
                vp8x_index = Some(index);
            }
            b"ICCP" => has_iccp = true,
            b"ANIM" => {
                if chunk.data_len != 6 {
                    return Err(MediaError::Malformed);
                }
                has_anim = true;
            }
            b"ANMF" => {
                if chunk.data_len < 16 {
                    return Err(MediaError::Malformed);
                }
                validate_anmf(source, chunk)?;
                has_anmf = true;
            }
            b"VP8 " | b"VP8L" => has_bitstream = true,
            b"ALPH" => {}
            _ => {}
        }
    }
    if has_iccp && vp8x_index.is_none() {
        return Err(MediaError::Malformed);
    }
    if (has_anim || has_anmf) && (vp8x_index.is_none() || !has_anim || !has_anmf) {
        return Err(MediaError::Malformed);
    }
    if !has_bitstream && !has_anmf {
        return Err(MediaError::Malformed);
    }

    let mut first_kept_bitstream: Option<&WebPChunk> = None;
    for chunk in &chunks {
        if first_kept_bitstream.is_none() && matches!(&chunk.kind, b"VP8 " | b"VP8L") {
            first_kept_bitstream = Some(chunk);
        }
    }

    // Build the replacement VP8X payload if present, and add one when an
    // orientation Exif chunk has to be carried by a formerly simple WebP.
    let mut generated_vp8x: Option<Vec<u8>> = None;
    if let Some(index) = vp8x_index {
        let chunk = &chunks[index];
        let original = read_vec_at(source, chunk.data_start, 10)?;
        let mut flags = original[0] & !(FLAG_EXIF | FLAG_XMP | FLAG_ICC);
        if has_iccp {
            flags |= FLAG_ICC;
        }
        if tiff.is_some() {
            flags |= FLAG_EXIF;
        }
        let mut payload = original;
        payload[0] = flags;
        generated_vp8x = Some(webp_chunk_bytes(b"VP8X", &payload));
    } else if tiff.is_some() {
        let first = first_kept_bitstream.ok_or(MediaError::Malformed)?;
        let (width, height, alpha) = webp_canvas(source, first)?;
        if width == 0 || height == 0 || width > 16_777_216 || height > 16_777_216 {
            return Err(MediaError::Malformed);
        }
        let flags = FLAG_EXIF | if alpha { FLAG_ALPHA } else { 0 };
        let mut payload = vec![flags, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let w = (width - 1).to_le_bytes();
        let h = (height - 1).to_le_bytes();
        payload[4..7].copy_from_slice(&w[0..3]);
        payload[7..10].copy_from_slice(&h[0..3]);
        generated_vp8x = Some(webp_chunk_bytes(b"VP8X", &payload));
    }

    let mut output_chunk_bytes: u64 = 0;
    let mut last_kept_end: u64 = 12;
    for (index, chunk) in chunks.iter().enumerate() {
        match &chunk.kind {
            b"VP8X" => {
                let bytes = generated_vp8x.as_ref().ok_or(MediaError::Malformed)?;
                if bytes.len() as u64 != chunk.end - chunk.start {
                    return Err(MediaError::Malformed);
                }
                output_chunk_bytes = output_chunk_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or(MediaError::LimitExceeded)?;
                edits.replace(chunk.start, chunk.end, bytes.clone());
                last_kept_end = chunk.end;
            }
            b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP" => {
                output_chunk_bytes = output_chunk_bytes
                    .checked_add(chunk.end - chunk.start)
                    .ok_or(MediaError::LimitExceeded)?;
                last_kept_end = chunk.end;
            }
            _ => {
                edits.remove(chunk.start, chunk.end);
            }
        }
        let _ = index;
    }
    if riff_end < len {
        edits.remove(riff_end, len);
    }
    if vp8x_index.is_none()
        && let Some(bytes) = &generated_vp8x
    {
        output_chunk_bytes = output_chunk_bytes
            .checked_add(bytes.len() as u64)
            .ok_or(MediaError::LimitExceeded)?;
        edits.insert(12, bytes.clone());
    }
    if let Some(tiff) = tiff {
        let chunk_bytes = webp_chunk_bytes(b"EXIF", tiff);
        output_chunk_bytes = output_chunk_bytes
            .checked_add(chunk_bytes.len() as u64)
            .ok_or(MediaError::LimitExceeded)?;
        edits.insert(last_kept_end, chunk_bytes);
    }

    let total_riff_size = 4u64
        .checked_add(output_chunk_bytes)
        .ok_or(MediaError::LimitExceeded)?;
    let total_riff_size_u32 =
        u32::try_from(total_riff_size).map_err(|_| MediaError::LimitExceeded)?;
    if total_riff_size_u32 == u32::MAX {
        return Err(MediaError::LimitExceeded);
    }
    let mut riff_header = Vec::with_capacity(12);
    riff_header.extend_from_slice(b"RIFF");
    riff_header.extend_from_slice(&total_riff_size_u32.to_le_bytes());
    riff_header.extend_from_slice(b"WEBP");
    edits.replace(0, 12, riff_header);
    Ok(())
}

fn validate_anmf(source: &mut dyn ReadSeek, chunk: &WebPChunk) -> Result<(), MediaError> {
    let mut at = chunk
        .data_start
        .checked_add(16)
        .ok_or(MediaError::Malformed)?;
    let end = chunk
        .data_start
        .checked_add(chunk.data_len)
        .ok_or(MediaError::Malformed)?;
    let mut has_frame_bitstream = false;
    while at < end {
        if end - at < 8 {
            return Err(MediaError::Malformed);
        }
        let h = read_vec_at(source, at, 8)?;
        let kind: [u8; 4] = h[0..4].try_into().map_err(|_| MediaError::Malformed)?;
        let len = u64::from(u32::from_le_bytes([h[4], h[5], h[6], h[7]]));
        let data_start = at.checked_add(8).ok_or(MediaError::Malformed)?;
        let data_end = data_start.checked_add(len).ok_or(MediaError::Malformed)?;
        let padded_end = data_end.checked_add(len & 1).ok_or(MediaError::Malformed)?;
        if padded_end > end {
            return Err(MediaError::Malformed);
        }
        match &kind {
            b"ALPH" => {}
            b"VP8 " | b"VP8L" => has_frame_bitstream = true,
            _ => {
                return Err(MediaError::UnsupportedFeature {
                    what: "unsupported chunk inside animated WebP frame",
                });
            }
        }
        at = padded_end;
    }
    if at != end || !has_frame_bitstream {
        return Err(MediaError::Malformed);
    }
    Ok(())
}

fn webp_chunk_bytes(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let padded = data.len() + (data.len() & 1);
    let mut out = Vec::with_capacity(8 + padded);
    out.extend_from_slice(kind);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    if data.len() & 1 == 1 {
        out.push(0);
    }
    out
}

fn webp_canvas(
    source: &mut dyn ReadSeek,
    chunk: &WebPChunk,
) -> Result<(u32, u32, bool), MediaError> {
    match &chunk.kind {
        b"VP8 " => {
            if chunk.data_len < 10 {
                return Err(MediaError::Malformed);
            }
            let bytes = read_vec_at(source, chunk.data_start, 10)?;
            if bytes[0] & 1 != 0 || bytes[3..6] != [0x9D, 0x01, 0x2A] {
                return Err(MediaError::Malformed);
            }
            let width = u32::from(be_u16(&bytes[6..8]) & 0x3FFF);
            let height = u32::from(be_u16(&bytes[8..10]) & 0x3FFF);
            Ok((width, height, false))
        }
        b"VP8L" => {
            if chunk.data_len < 5 {
                return Err(MediaError::Malformed);
            }
            let bytes = read_vec_at(source, chunk.data_start, 5)?;
            if bytes[0] != 0x2F {
                return Err(MediaError::Malformed);
            }
            let packed = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
            let width = (packed & 0x3FFF) + 1;
            let height = ((packed >> 14) & 0x3FFF) + 1;
            Ok((width, height, (packed >> 28) & 1 == 1))
        }
        _ => Err(MediaError::Malformed),
    }
}

/// Plan the output for an image source. Public within crate for `prepare`.
pub(crate) fn plan(
    source: &mut dyn ReadSeek,
    len: u64,
    format: MediaFormat,
) -> Result<SegmentPlan, MediaError> {
    plan_image(source, len, format)
}

/// Post-check: a scrubbed image may contain only rendering blocks, plus at most
/// one minimal Orientation-only Exif block.
pub fn validate_scrubbed_image(format: MediaFormat, bytes: &[u8]) -> Result<(), MediaError> {
    if !matches!(
        format,
        MediaFormat::Jpeg | MediaFormat::Png | MediaFormat::WebP
    ) {
        return Err(MediaError::UnsupportedFormat);
    }
    let blocks = exifkit::container::blocks(bytes).map_err(map_exif_error)?;
    let mut exif_blocks = 0usize;
    for block in &blocks {
        if block.kind.is_rendering() {
            continue;
        }
        if block.kind == BlockKind::Exif {
            exif_blocks += 1;
            if exif_blocks > 1 {
                return Err(MediaError::Malformed);
            }
            continue;
        }
        return Err(MediaError::Malformed);
    }
    if exif_blocks == 1 {
        let (exif, _) = ExifReader::new()
            .strict(true)
            .load_thumbnail(false)
            .limits(tight_limits())
            .read(bytes)
            .map_err(map_exif_error)?;
        let entries: Vec<_> = exif.entries().collect();
        if entries.len() != 1
            || entries
                .first()
                .is_none_or(|(_, entry)| entry.tag() != ORIENTATION)
        {
            return Err(MediaError::Malformed);
        }
        let orientation: Option<Orientation> =
            exif.get(ORIENTATION).map_err(|_| MediaError::Malformed)?;
        if orientation.is_none() || orientation == Some(Orientation::Normal) {
            return Err(MediaError::Malformed);
        }
    }
    Ok(())
}
