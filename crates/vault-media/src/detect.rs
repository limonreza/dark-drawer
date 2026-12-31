//! Magic-byte detection and classification.

use crate::{be_u32, be_u64};

/// Detected media format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaFormat {
    Jpeg,
    Png,
    WebP,
    Heic,
    Heif,
    Avif,
    Mp4,
    Mov,
    M4v,
    M4a,
    Mp3,
    Flac,
    Other,
}

/// Manifest media kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Image,
    Video,
    Audio,
    Other,
}

impl MediaFormat {
    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::WebP => "image/webp",
            Self::Heic => "image/heic",
            Self::Heif => "image/heif",
            Self::Avif => "image/avif",
            Self::Mp4 => "video/mp4",
            Self::Mov => "video/quicktime",
            Self::M4v => "video/x-m4v",
            Self::M4a => "audio/mp4",
            Self::Mp3 => "audio/mpeg",
            Self::Flac => "audio/flac",
            Self::Other => "application/octet-stream",
        }
    }

    pub(crate) fn kind(self) -> MediaKind {
        match self {
            Self::Jpeg | Self::Png | Self::WebP | Self::Heic | Self::Heif | Self::Avif => {
                MediaKind::Image
            }
            Self::Mp4 | Self::Mov | Self::M4v => MediaKind::Video,
            Self::M4a | Self::Mp3 | Self::Flac => MediaKind::Audio,
            Self::Other => MediaKind::Other,
        }
    }

    /// Whether Mode A supports this detected format in v1.
    pub fn mode_a_supported(self) -> bool {
        matches!(
            self,
            Self::Jpeg
                | Self::Png
                | Self::WebP
                | Self::Mp4
                | Self::Mov
                | Self::M4v
                | Self::M4a
                | Self::Mp3
        )
    }

    /// HEIC/HEIF/AVIF Mode B requires the dedicated location-data consent.
    pub fn requires_location_consent(self) -> bool {
        matches!(self, Self::Heic | Self::Heif | Self::Avif)
    }

    /// Human-readable format category used in plain-language errors.
    pub fn label(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
            Self::WebP => "WebP",
            Self::Heic => "HEIC",
            Self::Heif => "HEIF",
            Self::Avif => "AVIF",
            Self::Mp4 => "MP4",
            Self::Mov => "QuickTime MOV",
            Self::M4v => "M4V",
            Self::M4a => "M4A/MP4 audio",
            Self::Mp3 => "MP3",
            Self::Flac => "FLAC",
            Self::Other => "unrecognized file",
        }
    }
}

/// Classify by magic bytes only. Extension and caller MIME are ignored.
pub fn detect(prefix: &[u8]) -> MediaFormat {
    if prefix.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return MediaFormat::Jpeg;
    }
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        return MediaFormat::Png;
    }
    if prefix.len() >= 12 && &prefix[0..4] == b"RIFF" && &prefix[8..12] == b"WEBP" {
        return MediaFormat::WebP;
    }
    if prefix.starts_with(b"fLaC") {
        return MediaFormat::Flac;
    }
    if prefix.starts_with(b"ID3") {
        return MediaFormat::Mp3;
    }
    if looks_like_mpeg_frame(prefix) {
        return MediaFormat::Mp3;
    }
    if let Some(format) = detect_isobmff(prefix) {
        return format;
    }
    MediaFormat::Other
}

pub(crate) fn heif_format_for_brand(brand: &[u8; 4]) -> Option<MediaFormat> {
    match brand {
        b"avif" | b"avis" => Some(MediaFormat::Avif),
        b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" => Some(MediaFormat::Heic),
        b"mif1" | b"mif2" | b"mif3" | b"msf1" => Some(MediaFormat::Heif),
        _ => None,
    }
}

fn detect_isobmff(prefix: &[u8]) -> Option<MediaFormat> {
    if prefix.len() < 16 || &prefix[4..8] != b"ftyp" {
        return None;
    }
    let size32 = be_u32(&prefix[0..4]);
    let (size, payload_start) = if size32 == 1 {
        if prefix.len() < 24 {
            return Some(MediaFormat::Other);
        }
        let size64 = be_u64(&prefix[8..16]);
        if !(24..=4096).contains(&size64) {
            return Some(MediaFormat::Other);
        }
        (size64, 16usize)
    } else if size32 == 0 {
        return Some(MediaFormat::Other);
    } else {
        let Ok(size) = usize::try_from(size32) else {
            return Some(MediaFormat::Other);
        };
        if !(16..=4096).contains(&size) {
            return Some(MediaFormat::Other);
        }
        (size as u64, 8usize)
    };
    let major_start = payload_start;
    let major: [u8; 4] = prefix.get(major_start..major_start + 4)?.try_into().ok()?;
    if let Some(fmt) = heif_format_for_brand(&major) {
        return Some(fmt);
    }
    let mp4_major = match &major {
        b"qt  " => MediaFormat::Mov,
        b"M4A " => MediaFormat::M4a,
        b"M4V " => MediaFormat::M4v,
        b"isom" | b"iso2" | b"iso3" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"avc1" => {
            MediaFormat::Mp4
        }
        _ => return Some(MediaFormat::Other),
    };
    let ftyp_end = usize::try_from(size).ok()?;
    let end = ftyp_end.min(prefix.len());
    // Compatible brands start after the 8-byte major+minor payload fields.
    let brands_start = payload_start.checked_add(8)?;
    if brands_start > end {
        return Some(MediaFormat::Other);
    }
    if ftyp_end > prefix.len() {
        // Prefix was truncated before the whole ftyp; detection cannot prove
        // the compatible list is safe. The walker re-validates the full box.
        return Some(mp4_major);
    }
    let mut at = brands_start;
    while at + 4 <= ftyp_end {
        let brand: [u8; 4] = prefix[at..at + 4].try_into().ok()?;
        at += 4;
        if heif_format_for_brand(&brand).is_some() || !is_mp4_brand(&brand) {
            return Some(MediaFormat::Other);
        }
    }
    if at != ftyp_end {
        return Some(MediaFormat::Other);
    }
    Some(mp4_major)
}

pub(crate) fn is_mp4_brand(brand: &[u8; 4]) -> bool {
    matches!(
        brand,
        b"isom"
            | b"iso2"
            | b"iso3"
            | b"iso4"
            | b"iso5"
            | b"iso6"
            | b"mp41"
            | b"mp42"
            | b"avc1"
            | b"M4V "
            | b"M4A "
            | b"qt  "
    )
}

fn looks_like_mpeg_frame(prefix: &[u8]) -> bool {
    if prefix.len() < 4 {
        return false;
    }
    let b1 = prefix[1];
    if prefix[0] != 0xFF || (b1 & 0xE0) != 0xE0 {
        return false;
    }
    let version = (b1 >> 3) & 0x03;
    let layer = (b1 >> 1) & 0x03;
    version != 1 && layer != 0
}
