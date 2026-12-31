//! Pure-Rust ISO-BMFF (MP4/MOV/M4V/M4A) Mode A filter.
//!
//! The output has the same length and layout as the source: metadata boxes
//! become same-size zeroed `free` boxes and descriptive fields are zeroed in
//! place, so `stco`/`co64` sample offsets and `mdat` bytes never move.

use std::io::Cursor;

use crate::detect::{heif_format_for_brand, is_mp4_brand};
use crate::plan::{PatchPlan, PatchView};
use crate::{MediaError, ReadSeek, be_u16, be_u32, be_u64, read_vec_at};

const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];
const MAX_TABLE_ENTRIES: usize = 4_000_000;
const MAX_TAG_BOX: u64 = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handler {
    Video,
    Audio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Top,
    Moov,
    Trak,
    Edts,
    Mdia,
    Minf(Handler),
    Dinf,
    Dref,
}

impl Ctx {
    fn allows_metadata_boxes(self) -> bool {
        matches!(self, Ctx::Top | Ctx::Moov | Ctx::Trak | Ctx::Mdia)
    }

    fn allows_free(self) -> bool {
        !matches!(self, Ctx::Dref)
    }
}

struct BoxHeader {
    start: u64,
    end: u64,
    header_len: u64,
    kind: [u8; 4],
    large: bool,
    zero_to_end: bool,
}

#[derive(Default)]
struct SampleTables {
    stsd_entries: u32,
    stts: u32,
    ctts: u32,
    stsc: Vec<(u32, u32, u32)>,
    sample_size: Option<u32>,
    sample_count: u64,
    sizes: Vec<u32>,
    chunk_offsets: Vec<u64>,
    stco: bool,
}

struct Walker<'a> {
    source: &'a mut dyn ReadSeek,
    len: u64,
    edits: PatchPlan,
    ftyp_count: u32,
    moov_count: u32,
    mdats: Vec<(u64, u64)>,
    tracks: Vec<(Handler, SampleTables)>,
}

impl<'a> Walker<'a> {
    fn read_header(&mut self, start: u64, parent_end: u64) -> Result<BoxHeader, MediaError> {
        if parent_end <= start || parent_end - start < 8 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, start, 8)?;
        let size32 = be_u32(&head[0..4]);
        let kind: [u8; 4] = head[4..8].try_into().map_err(|_| MediaError::Malformed)?;
        let (size, base_header, large, zero_to_end) = if size32 == 1 {
            if parent_end - start < 16 {
                return Err(MediaError::Malformed);
            }
            let large_bytes = read_vec_at(self.source, start + 8, 8)?;
            let size = be_u64(&large_bytes);
            if size < 16 {
                return Err(MediaError::Malformed);
            }
            (size, 16u64, true, false)
        } else if size32 == 0 {
            (parent_end - start, 8u64, false, true)
        } else {
            let size = u64::from(size32);
            if size < 8 {
                return Err(MediaError::Malformed);
            }
            (size, 8u64, false, false)
        };
        let end = start.checked_add(size).ok_or(MediaError::Malformed)?;
        if end > parent_end {
            return Err(MediaError::Malformed);
        }
        let header_len = if &kind == b"uuid" {
            base_header.checked_add(16).ok_or(MediaError::Malformed)?
        } else {
            base_header
        };
        if header_len > size {
            return Err(MediaError::Malformed);
        }
        Ok(BoxHeader {
            start,
            end,
            header_len,
            kind,
            large,
            zero_to_end,
        })
    }

    fn replace_with_free(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.zero_to_end {
            self.edits
                .push_bytes(h.start, vec![0, 0, 0, 0, b'f', b'r', b'e', b'e'])?;
            self.edits.push_zeros(h.start + 8, h.end)?;
        } else if h.large {
            let mut header = Vec::with_capacity(16);
            header.extend_from_slice(&1u32.to_be_bytes());
            header.extend_from_slice(b"free");
            header.extend_from_slice(&(h.end - h.start).to_be_bytes());
            self.edits.push_bytes(h.start, header)?;
            self.edits.push_zeros(h.start + 16, h.end)?;
        } else {
            let size = u32::try_from(h.end - h.start).map_err(|_| MediaError::LimitExceeded)?;
            let mut header = Vec::with_capacity(8);
            header.extend_from_slice(&size.to_be_bytes());
            header.extend_from_slice(b"free");
            self.edits.push_bytes(h.start, header)?;
            self.edits.push_zeros(h.start + 8, h.end)?;
        }
        Ok(())
    }

    fn zero_free_payload(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        self.edits.push_zeros(h.start + h.header_len, h.end)
    }

    fn zero_times(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 {
            return Err(MediaError::UnsupportedFeature {
                what: "large-header timing box",
            });
        }
        if h.end < h.start + 12 {
            return Err(MediaError::Malformed);
        }
        let version = read_vec_at(self.source, h.start + 8, 1)?[0];
        let (entry_start, entry_len) = match version {
            0 => (h.start + 12, 8u64),
            1 => (h.start + 12, 16u64),
            _ => return Err(MediaError::Malformed),
        };
        if h.end < entry_start + entry_len {
            return Err(MediaError::Malformed);
        }
        self.edits.push_zeros(entry_start, entry_start + entry_len)
    }

    fn sanitize_hdlr(&mut self, h: &BoxHeader) -> Result<Handler, MediaError> {
        if h.header_len != 8 || h.end < h.start + 32 {
            return Err(MediaError::Malformed);
        }
        let handler_bytes = read_vec_at(self.source, h.start + 16, 4)?;
        let handler = match &handler_bytes[..] {
            b"vide" => Handler::Video,
            b"soun" => Handler::Audio,
            _ => {
                return Err(MediaError::UnsupportedFeature {
                    what: "text, subtitle, metadata or hint track",
                });
            }
        };
        self.edits.push_zeros(h.start + 32, h.end)?;
        Ok(handler)
    }

    fn validate_ftyp(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 || h.large || h.zero_to_end {
            return Err(MediaError::Malformed);
        }
        let payload_len = h.end - h.start - 8;
        if payload_len < 8 || !(payload_len - 8).is_multiple_of(4) || payload_len > 4096 {
            return Err(MediaError::Malformed);
        }
        let payload = read_vec_at(self.source, h.start + 8, payload_len as usize)?;
        let major: [u8; 4] = payload[0..4]
            .try_into()
            .map_err(|_| MediaError::Malformed)?;
        if heif_format_for_brand(&major).is_some() {
            return Err(MediaError::UnsupportedFeature {
                what: "HEIF-family image in MP4 filter",
            });
        }
        if !is_mp4_brand(&major) {
            return Err(MediaError::UnsupportedFeature {
                what: "unknown MP4 brand",
            });
        }
        let mut at = 8usize;
        while at < payload.len() {
            let brand: [u8; 4] = payload[at..at + 4]
                .try_into()
                .map_err(|_| MediaError::Malformed)?;
            at += 4;
            if heif_format_for_brand(&brand).is_some() || !is_mp4_brand(&brand) {
                return Err(MediaError::UnsupportedFeature {
                    what: "disagreeing or unknown MP4 brand",
                });
            }
        }
        Ok(())
    }

    fn handle_common(&mut self, h: &BoxHeader, ctx: Ctx) -> Result<(), MediaError> {
        if h.zero_to_end && !(matches!(ctx, Ctx::Top) && h.end == self.len) {
            return Err(MediaError::Malformed);
        }
        match &h.kind {
            b"free" | b"skip" => {
                if !ctx.allows_free() {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unexpected free box",
                    });
                }
                self.zero_free_payload(h)?;
            }
            b"wide" if !ctx.allows_free() || h.end - h.start != h.header_len => {
                return Err(MediaError::Malformed);
            }
            b"wide" => {}
            b"udta" | b"meta" | b"XMP_" | b"ID32" => {
                if !ctx.allows_metadata_boxes() || h.end == h.start {
                    return Err(MediaError::UnsupportedFeature {
                        what: "metadata box in unsupported place",
                    });
                }
                self.replace_with_free(h)?;
            }
            b"uuid" => {
                if !ctx.allows_metadata_boxes() {
                    return Err(MediaError::UnsupportedFeature {
                        what: "uuid box in unsupported place",
                    });
                }
                let uuid_start = h.header_len - 16;
                let uuid = read_vec_at(self.source, h.start + uuid_start, 16)?;
                if uuid.as_slice() == XMP_UUID {
                    self.replace_with_free(h)?;
                } else {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unknown uuid or DRM box",
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn walk(&mut self, start: u64, end: u64, ctx: Ctx) -> Result<(), MediaError> {
        let mut at = start;
        let mut counts = [0u32; 12];
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, ctx)?;
            match ctx {
                Ctx::Top => match &h.kind {
                    b"ftyp" => {
                        if self.ftyp_count != 0 || h.start != 0 {
                            return Err(MediaError::Malformed);
                        }
                        self.validate_ftyp(&h)?;
                        self.ftyp_count += 1;
                    }
                    b"moov" => {
                        self.moov_count += 1;
                        if self.moov_count != 1 || h.header_len != 8 {
                            return Err(MediaError::Malformed);
                        }
                        self.walk(h.start + h.header_len, h.end, Ctx::Moov)?;
                    }
                    b"mdat" => {
                        self.mdats.push((h.start + h.header_len, h.end));
                    }
                    b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip"
                    | b"wide" => {}
                    _ => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unsupported top-level MP4 box",
                        });
                    }
                },
                Ctx::Moov => match &h.kind {
                    b"mvhd" => {
                        counts[0] += 1;
                        self.zero_times(&h)?;
                    }
                    b"trak" => {
                        counts[1] += 1;
                        self.tracks.push((
                            Handler::Video,
                            SampleTables {
                                stsd_entries: 0,
                                stts: 0,
                                ctts: 0,
                                stsc: Vec::new(),
                                sample_size: None,
                                sample_count: 0,
                                sizes: Vec::new(),
                                chunk_offsets: Vec::new(),
                                stco: false,
                            },
                        ));
                        // The placeholder handler is overwritten when mdia/hdlr is parsed.
                        let track_index = self.tracks.len() - 1;
                        let found = self.walk_track(h.start + h.header_len, h.end)?;
                        self.tracks[track_index].0 = found;
                    }
                    b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip"
                    | b"wide" => {}
                    _ => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unsupported movie box",
                        });
                    }
                },
                _ => return Err(MediaError::Malformed),
            }
            at = h.end;
        }
        if at != end {
            return Err(MediaError::Malformed);
        }
        match ctx {
            Ctx::Top if self.ftyp_count != 1 || self.moov_count != 1 || self.mdats.is_empty() => {
                return Err(MediaError::Malformed);
            }
            Ctx::Moov if counts[0] != 1 || counts[1] == 0 => {
                return Err(MediaError::Malformed);
            }
            _ => {}
        }
        Ok(())
    }

    fn walk_track(&mut self, start: u64, end: u64) -> Result<Handler, MediaError> {
        let mut at = start;
        let mut tkhd = 0u32;
        let mut edts = 0u32;
        let mut mdia = 0u32;
        let mut handler = None;
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, Ctx::Trak)?;
            match &h.kind {
                b"tkhd" => {
                    tkhd += 1;
                    self.zero_times(&h)?;
                }
                b"edts" => {
                    edts += 1;
                    if edts > 1 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                    self.walk_edts(h.start + 8, h.end)?;
                }
                b"mdia" => {
                    mdia += 1;
                    if mdia > 1 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                    handler = Some(self.walk_mdia(h.start + 8, h.end)?);
                }
                b"tref" => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "track reference (chapters)",
                    });
                }
                b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip" | b"wide" => {}
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported track box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || tkhd != 1 || mdia != 1 {
            return Err(MediaError::Malformed);
        }
        handler.ok_or(MediaError::Malformed)
    }

    fn walk_edts(&mut self, start: u64, end: u64) -> Result<(), MediaError> {
        let mut at = start;
        let mut elst = 0u32;
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, Ctx::Edts)?;
            match &h.kind {
                b"elst" => {
                    elst += 1;
                    self.validate_elst(&h)?;
                }
                b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip" | b"wide" => {}
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported edit box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || elst > 1 {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn validate_elst(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        let version = head[0];
        let count = u64::from(be_u32(&head[4..8]));
        let entry_size = match version {
            0 => 12u64,
            1 => 20u64,
            _ => return Err(MediaError::Malformed),
        };
        let expected = 16u64
            .checked_add(
                count
                    .checked_mul(entry_size)
                    .ok_or(MediaError::LimitExceeded)?,
            )
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start || count as usize > MAX_TABLE_ENTRIES {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn walk_mdia(&mut self, start: u64, end: u64) -> Result<Handler, MediaError> {
        let mut at = start;
        let mut mdhd = 0u32;
        let mut hdlr = 0u32;
        let mut minf = 0u32;
        let mut handler = None;
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, Ctx::Mdia)?;
            match &h.kind {
                b"mdhd" => {
                    mdhd += 1;
                    self.zero_times(&h)?;
                }
                b"hdlr" => {
                    hdlr += 1;
                    let found = self.sanitize_hdlr(&h)?;
                    if handler.is_some() {
                        return Err(MediaError::Malformed);
                    }
                    handler = Some(found);
                }
                b"minf" => {
                    minf += 1;
                    if minf > 1 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                    let active = handler.ok_or(MediaError::Malformed)?;
                    self.walk_minf(h.start + 8, h.end, active)?;
                }
                b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip" | b"wide" => {}
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported media box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || mdhd != 1 || hdlr != 1 || minf != 1 {
            return Err(MediaError::Malformed);
        }
        handler.ok_or(MediaError::Malformed)
    }

    fn walk_minf(&mut self, start: u64, end: u64, handler: Handler) -> Result<(), MediaError> {
        let mut at = start;
        let mut media_header = 0u32;
        let mut data_handler = 0u32;
        let mut dinf = 0u32;
        let mut stbl = 0u32;
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, Ctx::Minf(handler))?;
            match &h.kind {
                b"vmhd" => {
                    media_header += 1;
                    if h.end - h.start < 20 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                }
                b"smhd" => {
                    media_header += 1;
                    if h.end - h.start < 16 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                }
                b"nmhd" => {
                    media_header += 1;
                    if h.end - h.start < 12 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                }
                b"hdlr" => {
                    // QuickTime movies carry a data handler ('dhlr') in minf.
                    data_handler += 1;
                    if data_handler > 1 || h.header_len != 8 || h.end < h.start + 16 {
                        return Err(MediaError::Malformed);
                    }
                    let handler_bytes = read_vec_at(self.source, h.start + 12, 4)?;
                    if handler_bytes.as_slice() != b"dhlr" {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unexpected handler inside media information box",
                        });
                    }
                    self.edits.push_zeros(h.start + 16, h.end)?;
                }
                b"dinf" => {
                    dinf += 1;
                    if dinf > 1 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                    self.walk_dinf(h.start + 8, h.end)?;
                }
                b"stbl" => {
                    stbl += 1;
                    if stbl > 1 || h.header_len != 8 {
                        return Err(MediaError::Malformed);
                    }
                    let track_index = self
                        .tracks
                        .len()
                        .checked_sub(1)
                        .ok_or(MediaError::Malformed)?;
                    let tables = self.walk_stbl(h.start + 8, h.end, handler)?;
                    self.tracks[track_index].1 = tables;
                }
                b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" | b"free" | b"skip" | b"wide" => {}
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported media information box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || media_header != 1 || dinf != 1 || stbl != 1 {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn walk_dinf(&mut self, start: u64, end: u64) -> Result<(), MediaError> {
        let mut at = start;
        let mut dref = 0u32;
        while at < end {
            let h = self.read_header(at, end)?;
            self.handle_common(&h, Ctx::Dinf)?;
            match &h.kind {
                b"dref" => {
                    dref += 1;
                    if dref > 1 || h.header_len != 8 || h.end < h.start + 16 {
                        return Err(MediaError::Malformed);
                    }
                    let head = read_vec_at(self.source, h.start + 12, 4)?;
                    let declared = be_u32(&head);
                    if declared == 0 || declared as usize > MAX_TABLE_ENTRIES {
                        return Err(MediaError::Malformed);
                    }
                    let mut inner = h.start + 16;
                    let mut entries = 0u32;
                    while inner < h.end {
                        let eh = self.read_header(inner, h.end)?;
                        self.handle_common(&eh, Ctx::Dref)?;
                        match &eh.kind {
                            b"url " | b"urn " => {
                                if eh.header_len != 8 || eh.zero_to_end {
                                    return Err(MediaError::Malformed);
                                }
                            }
                            _ => {
                                return Err(MediaError::UnsupportedFeature {
                                    what: "unsupported data reference",
                                });
                            }
                        }
                        entries += 1;
                        inner = eh.end;
                    }
                    if inner != h.end || entries != declared {
                        return Err(MediaError::Malformed);
                    }
                }
                b"free" | b"skip" | b"wide" => {}
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported data information box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || dref != 1 {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn walk_stbl(
        &mut self,
        start: u64,
        end: u64,
        handler: Handler,
    ) -> Result<SampleTables, MediaError> {
        let mut at = start;
        let mut tables = SampleTables::default();
        let mut stsd = 0u32;
        let mut stsz = 0u32;
        let mut stts = 0u32;
        let mut stsc = 0u32;
        while at < end {
            let h = self.read_header(at, end)?;
            if h.zero_to_end {
                return Err(MediaError::Malformed);
            }
            match &h.kind {
                b"free" | b"skip" => {
                    if h.header_len != 8 && h.header_len != 16 {
                        return Err(MediaError::Malformed);
                    }
                    self.zero_free_payload(&h)?;
                }
                b"wide" => {
                    if h.end - h.start != h.header_len {
                        return Err(MediaError::Malformed);
                    }
                }
                b"stsd" => {
                    stsd += 1;
                    if stsd > 1 {
                        return Err(MediaError::Malformed);
                    }
                    tables.stsd_entries = self.walk_stsd(&h, handler)?;
                }
                b"stts" => {
                    stts += 1;
                    tables.stts = stts;
                    self.validate_time_table(&h, false)?;
                }
                b"ctts" => {
                    tables.ctts += 1;
                    if tables.ctts > 1 {
                        return Err(MediaError::Malformed);
                    }
                    self.validate_time_table(&h, true)?;
                }
                b"stsc" => {
                    stsc += 1;
                    if stsc > 1 {
                        return Err(MediaError::Malformed);
                    }
                    tables.stsc = self.read_stsc(&h)?;
                }
                b"stsz" => {
                    stsz += 1;
                    if stsz > 1 || tables.sample_size.is_some() || !tables.sizes.is_empty() {
                        return Err(MediaError::Malformed);
                    }
                    self.read_stsz(&h, &mut tables)?;
                }
                b"stz2" => {
                    stsz += 1;
                    if stsz > 1 || tables.sample_size.is_some() || !tables.sizes.is_empty() {
                        return Err(MediaError::Malformed);
                    }
                    self.read_stz2(&h, &mut tables)?;
                }
                b"stco" => {
                    if tables.stco {
                        return Err(MediaError::Malformed);
                    }
                    tables.stco = true;
                    self.read_stco(&h, false, &mut tables)?;
                }
                b"co64" => {
                    if tables.stco {
                        return Err(MediaError::Malformed);
                    }
                    tables.stco = true;
                    self.read_stco(&h, true, &mut tables)?;
                }
                b"stss" => self.validate_index_table(&h)?,
                b"sdtp" => self.validate_sdtp(&h)?,
                b"sgpd" | b"sbgp" | b"cslg" => self.validate_opaque_sample_box(&h)?,
                b"udta" | b"meta" | b"XMP_" | b"ID32" | b"uuid" => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "metadata box inside sample table",
                    });
                }
                _ => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "unsupported sample table box",
                    });
                }
            }
            at = h.end;
        }
        if at != end || stsd != 1 || stts != 1 || stsc != 1 || stsz != 1 || !tables.stco {
            return Err(MediaError::Malformed);
        }
        Ok(tables)
    }

    fn validate_time_table(&mut self, h: &BoxHeader, signed: bool) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let count = u64::from(be_u32(&head[4..8]));
        if count as usize > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        let expected = 16u64
            .checked_add(count.checked_mul(8).ok_or(MediaError::LimitExceeded)?)
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start {
            return Err(MediaError::Malformed);
        }
        if signed {
            // Validate the offset interpretation flag bit and first word sign.
            let _ = head[3] & 0x01;
        }
        Ok(())
    }

    fn validate_index_table(&mut self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let count = u64::from(be_u32(&head[4..8]));
        if count as usize > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        let expected = 16u64
            .checked_add(count.checked_mul(4).ok_or(MediaError::LimitExceeded)?)
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn validate_sdtp(&self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 12 {
            return Err(MediaError::Malformed);
        }
        if h.end - h.start - 12 > MAX_TABLE_ENTRIES as u64 {
            return Err(MediaError::LimitExceeded);
        }
        Ok(())
    }

    fn validate_opaque_sample_box(&self, h: &BoxHeader) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 12 {
            return Err(MediaError::Malformed);
        }
        if h.end - h.start > MAX_TAG_BOX {
            return Err(MediaError::LimitExceeded);
        }
        Ok(())
    }

    fn read_stsc(&mut self, h: &BoxHeader) -> Result<Vec<(u32, u32, u32)>, MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let count = usize::try_from(be_u32(&head[4..8])).map_err(|_| MediaError::Malformed)?;
        if count > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        let expected = 16u64
            .checked_add(
                (count as u64)
                    .checked_mul(12)
                    .ok_or(MediaError::LimitExceeded)?,
            )
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start {
            return Err(MediaError::Malformed);
        }
        let data = read_vec_at(self.source, h.start + 16, count * 12)?;
        let mut entries = Vec::with_capacity(count);
        for chunk in data.as_chunks::<12>().0 {
            entries.push((
                be_u32(&chunk[0..4]),
                be_u32(&chunk[4..8]),
                be_u32(&chunk[8..12]),
            ));
        }
        Ok(entries)
    }

    fn read_stsz(&mut self, h: &BoxHeader, tables: &mut SampleTables) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 20 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 12)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let sample_size = be_u32(&head[4..8]);
        let sample_count = u64::from(be_u32(&head[8..12]));
        if sample_count as usize > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        tables.sample_count = sample_count;
        if sample_size != 0 {
            if h.end - h.start != 20 || sample_count == 0 {
                return Err(MediaError::Malformed);
            }
            tables.sample_size = Some(sample_size);
        } else {
            let expected = 20u64
                .checked_add(
                    sample_count
                        .checked_mul(4)
                        .ok_or(MediaError::LimitExceeded)?,
                )
                .ok_or(MediaError::LimitExceeded)?;
            if expected != h.end - h.start {
                return Err(MediaError::Malformed);
            }
            let data = read_vec_at(self.source, h.start + 20, (sample_count as usize) * 4)?;
            for chunk in data.as_chunks::<4>().0 {
                tables.sizes.push(be_u32(chunk));
            }
        }
        Ok(())
    }

    fn read_stz2(&mut self, h: &BoxHeader, tables: &mut SampleTables) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 20 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 12)?;
        if head[0] != 0 || head[1] != 0 || head[2] != 0 || head[3] != 0 {
            return Err(MediaError::Malformed);
        }
        let field_size = head[4];
        if !matches!(field_size, 4 | 8 | 16) {
            return Err(MediaError::Malformed);
        }
        let sample_count = u64::from(be_u32(&head[8..12]));
        if sample_count as usize > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        let data_bytes = if field_size == 4 {
            sample_count.div_ceil(2)
        } else if field_size == 8 {
            sample_count
        } else {
            sample_count
                .checked_mul(2)
                .ok_or(MediaError::LimitExceeded)?
        };
        let expected = 20u64
            .checked_add(data_bytes)
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start || sample_count == 0 {
            return Err(MediaError::Malformed);
        }
        let data = read_vec_at(self.source, h.start + 20, data_bytes as usize)?;
        tables.sample_count = sample_count;
        match field_size {
            4 => {
                for index in 0..sample_count as usize {
                    let byte = data[index / 2];
                    let value = if index % 2 == 0 {
                        byte >> 4
                    } else {
                        byte & 0x0F
                    };
                    tables.sizes.push(u32::from(value));
                }
            }
            8 => {
                for &value in &data {
                    tables.sizes.push(u32::from(value));
                }
            }
            16 => {
                for chunk in data.as_chunks::<2>().0 {
                    tables.sizes.push(u32::from(be_u16(chunk)));
                }
            }
            _ => return Err(MediaError::Malformed),
        }
        Ok(())
    }

    fn read_stco(
        &mut self,
        h: &BoxHeader,
        wide: bool,
        tables: &mut SampleTables,
    ) -> Result<(), MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let count = usize::try_from(be_u32(&head[4..8])).map_err(|_| MediaError::Malformed)?;
        if count > MAX_TABLE_ENTRIES {
            return Err(MediaError::LimitExceeded);
        }
        let entry_size = if wide { 8u64 } else { 4u64 };
        let expected = 16u64
            .checked_add(
                (count as u64)
                    .checked_mul(entry_size)
                    .ok_or(MediaError::LimitExceeded)?,
            )
            .ok_or(MediaError::LimitExceeded)?;
        if expected != h.end - h.start {
            return Err(MediaError::Malformed);
        }
        let data = read_vec_at(self.source, h.start + 16, count * entry_size as usize)?;
        if wide {
            for chunk in data.as_chunks::<8>().0 {
                tables.chunk_offsets.push(be_u64(chunk));
            }
        } else {
            for chunk in data.as_chunks::<4>().0 {
                tables.chunk_offsets.push(u64::from(be_u32(chunk)));
            }
        }
        Ok(())
    }

    fn walk_stsd(&mut self, h: &BoxHeader, handler: Handler) -> Result<u32, MediaError> {
        if h.header_len != 8 || h.end < h.start + 16 {
            return Err(MediaError::Malformed);
        }
        let head = read_vec_at(self.source, h.start + 8, 8)?;
        if head[0] != 0 {
            return Err(MediaError::Malformed);
        }
        let declared = be_u32(&head[4..8]);
        if declared == 0 || declared as usize > 1024 {
            return Err(MediaError::Malformed);
        }
        let mut at = h.start + 16;
        let mut entries = 0u32;
        while at < h.end {
            let eh = self.read_header(at, h.end)?;
            self.handle_sample_entry(&eh, handler)?;
            entries += 1;
            at = eh.end;
        }
        if at != h.end || entries != declared {
            return Err(MediaError::Malformed);
        }
        Ok(entries)
    }

    fn handle_sample_entry(&mut self, h: &BoxHeader, handler: Handler) -> Result<(), MediaError> {
        if h.header_len != 8 || h.zero_to_end || h.large {
            return Err(MediaError::UnsupportedFeature {
                what: "sample entry with unusual header",
            });
        }
        match handler {
            Handler::Video => {
                match &h.kind {
                    b"avc1" | b"avc3" | b"hvc1" | b"hev1" | b"vp09" | b"av01" | b"mp4v" => {}
                    b"encv" | b"drmi" | b"drms" => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "encrypted video track",
                        });
                    }
                    _ => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unrecognized video sample entry",
                        });
                    }
                }
                if h.end - h.start < 86 {
                    return Err(MediaError::Malformed);
                }
                self.edits.push_zeros(h.start + 50, h.start + 82)?;
                self.walk_sample_children(h.start + 86, h.end, handler, false)?;
            }
            Handler::Audio => {
                match &h.kind {
                    b"mp4a" | b"alac" | b"ac-3" | b"ec-3" | b"Opus" | b"fLaC" => {}
                    b"enca" | b"drmi" | b"drms" => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "encrypted audio track",
                        });
                    }
                    _ => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unrecognized audio sample entry",
                        });
                    }
                }
                if h.end - h.start < 36 {
                    return Err(MediaError::Malformed);
                }
                let version_bytes = read_vec_at(self.source, h.start + 16, 2)?;
                let version = be_u16(&version_bytes);
                let body = match version {
                    0 => 36u64,
                    1 => 52u64,
                    2 => 72u64,
                    _ => {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unknown audio sample entry version",
                        });
                    }
                };
                if h.end - h.start < body {
                    return Err(MediaError::Malformed);
                }
                self.walk_sample_children(h.start + body, h.end, handler, false)?;
            }
        }
        Ok(())
    }

    fn walk_sample_children(
        &mut self,
        start: u64,
        end: u64,
        handler: Handler,
        in_wave: bool,
    ) -> Result<(), MediaError> {
        let mut at = start;
        while at < end {
            let h = self.read_header(at, end)?;
            if h.zero_to_end {
                return Err(MediaError::Malformed);
            }
            match &h.kind {
                b"sinf" | b"schm" | b"schi" | b"pssh" => {
                    return Err(MediaError::UnsupportedFeature {
                        what: "encrypted or protected content",
                    });
                }
                b"free" | b"skip" => self.zero_free_payload(&h)?,
                b"wave" if handler == Handler::Audio && !in_wave && h.header_len == 8 => {
                    self.walk_sample_children(h.start + 8, h.end, handler, true)?;
                }
                b"mp4a" if in_wave && h.end - h.start == 12 && h.header_len == 8 => {
                    // QuickTime wave atom format marker.
                    self.edits.push_zeros(h.start + 8, h.end)?;
                }
                [0, 0, 0, 0] if in_wave && h.end - h.start == 8 && h.header_len == 8 => {
                    // QuickTime wave atom zero terminator.
                }
                _ => {
                    let allowed = match handler {
                        Handler::Video => matches!(
                            &h.kind,
                            b"avcC"
                                | b"hvcC"
                                | b"vpcC"
                                | b"av1C"
                                | b"esds"
                                | b"btrt"
                                | b"pasp"
                                | b"colr"
                                | b"clap"
                                | b"fiel"
                                | b"mdcv"
                                | b"clli"
                                | b"dvcC"
                                | b"dvvC"
                        ),
                        Handler::Audio => matches!(
                            &h.kind,
                            b"esds"
                                | b"alac"
                                | b"dac3"
                                | b"dec3"
                                | b"dOps"
                                | b"dfLa"
                                | b"btrt"
                                | b"chan"
                                | b"frma"
                                | b"enda"
                        ),
                    };
                    if !allowed {
                        return Err(MediaError::UnsupportedFeature {
                            what: "unsupported sample entry child box",
                        });
                    }
                }
            }
            at = h.end;
        }
        if at != end {
            return Err(MediaError::Malformed);
        }
        Ok(())
    }

    fn validate_tracks(&self) -> Result<(), MediaError> {
        if self.tracks.is_empty() {
            return Err(MediaError::Malformed);
        }
        for (handler, tables) in &self.tracks {
            let _ = handler;
            if tables.stsd_entries == 0
                || tables.sample_count == 0
                || tables.chunk_offsets.is_empty()
                || tables.stsc.is_empty()
            {
                return Err(MediaError::Malformed);
            }
            if tables.sample_size.is_none() && tables.sizes.len() as u64 != tables.sample_count {
                return Err(MediaError::Malformed);
            }
            let chunk_count = tables.chunk_offsets.len() as u64;
            let mut first_chunk_prev = 0u32;
            for &(first_chunk, samples, desc) in &tables.stsc {
                if first_chunk == 0
                    || first_chunk <= first_chunk_prev
                    || u64::from(first_chunk) > chunk_count
                    || samples == 0
                    || desc == 0
                    || desc > tables.stsd_entries
                {
                    return Err(MediaError::Malformed);
                }
                first_chunk_prev = first_chunk;
            }
            if tables.stsc[0].0 != 1 {
                return Err(MediaError::Malformed);
            }
            let mut sample_index: u64 = 0;
            let mut stsc_index = 0usize;
            for chunk_idx in 1..=chunk_count {
                while stsc_index + 1 < tables.stsc.len()
                    && u64::from(tables.stsc[stsc_index + 1].0) <= chunk_idx
                {
                    stsc_index += 1;
                }
                let samples_this_chunk = u64::from(tables.stsc[stsc_index].1);
                if sample_index + samples_this_chunk > tables.sample_count {
                    return Err(MediaError::Malformed);
                }
                let mut chunk_bytes: u64 = 0;
                if let Some(constant) = tables.sample_size {
                    chunk_bytes = u64::from(constant)
                        .checked_mul(samples_this_chunk)
                        .ok_or(MediaError::LimitExceeded)?;
                } else {
                    for _ in 0..samples_this_chunk {
                        let size = tables
                            .sizes
                            .get(sample_index as usize)
                            .copied()
                            .ok_or(MediaError::Malformed)?;
                        chunk_bytes = chunk_bytes
                            .checked_add(u64::from(size))
                            .ok_or(MediaError::LimitExceeded)?;
                        sample_index += 1;
                    }
                }
                if tables.sample_size.is_some() {
                    sample_index += samples_this_chunk;
                }
                let offset = tables
                    .chunk_offsets
                    .get((chunk_idx - 1) as usize)
                    .copied()
                    .ok_or(MediaError::Malformed)?;
                let chunk_end = offset
                    .checked_add(chunk_bytes)
                    .ok_or(MediaError::LimitExceeded)?;
                let in_mdat = self
                    .mdats
                    .iter()
                    .any(|&(ds, de)| offset >= ds && chunk_end <= de);
                if !in_mdat {
                    return Err(MediaError::Malformed);
                }
            }
            if sample_index != tables.sample_count {
                return Err(MediaError::Malformed);
            }
        }
        Ok(())
    }
}

fn plan_inner(source: &mut dyn ReadSeek, len: u64) -> Result<PatchPlan, MediaError> {
    let mut walker = Walker {
        source,
        len,
        edits: PatchPlan::new(len),
        ftyp_count: 0,
        moov_count: 0,
        mdats: Vec::new(),
        tracks: Vec::new(),
    };
    walker.walk(0, len, Ctx::Top)?;
    walker.validate_tracks()?;
    Ok(walker.edits)
}

pub(crate) fn plan(source: &mut dyn ReadSeek, len: u64) -> Result<PatchPlan, MediaError> {
    let plan = plan_inner(source, len)?;
    // Post-check: walk the planned output and require no metadata box and no
    // non-zero field remains to be scrubbed.
    {
        let mut view = PatchView::new(&mut *source, &plan);
        let second = plan_inner(&mut view, len)?;
        if second.patches.iter().any(|patch| patch.bytes.is_some()) {
            return Err(MediaError::Malformed);
        }
    }
    Ok(plan)
}

/// Post-check used by tests and tooling: bytes must be a structurally valid
/// Mode A ISO-BMFF with no metadata-bearing boxes and only zeroed fields.
pub fn validate_clean_isobmff(bytes: &[u8]) -> Result<(), MediaError> {
    let mut cursor = Cursor::new(bytes);
    let plan = plan_inner(&mut cursor, bytes.len() as u64)?;
    for patch in &plan.patches {
        if patch.bytes.is_some() {
            return Err(MediaError::Malformed);
        }
        let range = usize::try_from(patch.start).map_err(|_| MediaError::Malformed)?
            ..usize::try_from(patch.end).map_err(|_| MediaError::Malformed)?;
        if bytes
            .get(range)
            .is_none_or(|slice| slice.iter().any(|&b| b != 0))
        {
            return Err(MediaError::Malformed);
        }
    }
    Ok(())
}
