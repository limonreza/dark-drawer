#![forbid(unsafe_code)]

//! Durgo media detection, metadata scrubbing and post-checks.
//!
//! This crate never holds vault keys and never writes plaintext to disk. It
//! turns a seekable plaintext source into a bounded, pull-based output reader
//! according to `docs/MEDIA_SCRUBBING.md` and `THREAT_MODEL.md`.

use std::io::{Read, Seek, SeekFrom};

mod detect;
mod image;
mod isobmff;
mod mp3;
mod plan;

pub use detect::{MediaFormat, MediaKind, detect};
pub use image::validate_scrubbed_image;
pub use isobmff::validate_clean_isobmff;
pub use mp3::validate_clean_mp3;

/// A seekable plaintext source.
pub trait ReadSeek: Read + Seek {}

impl<T: Read + Seek + ?Sized> ReadSeek for T {}

/// Plain-language media errors. They never include file names or paths.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum MediaError {
    /// The format is not in the v1 Mode A list.
    #[error(
        "this file type ({format}) cannot be scrubbed in this version; convert it outside Durgo or choose Mode B after reading the metadata warning"
    )]
    UnsupportedModeA {
        /// Detected format label.
        format: &'static str,
    },
    /// The file could not be identified as a supported Mode A format.
    #[error(
        "this file could not be scrubbed safely, so it was not stored; convert it outside Durgo or choose Mode B after reading the metadata warning"
    )]
    UnsupportedFormat,
    /// A supported format used a construct the fail-closed scrubber refuses.
    #[error("this file uses an unsupported feature ({what}) and cannot be scrubbed safely")]
    UnsupportedFeature {
        /// Short static category.
        what: &'static str,
    },
    /// The container is malformed or truncated.
    #[error("the media file is malformed or truncated")]
    Malformed,
    /// A declared extent or count exceeded a safe bound.
    #[error("the media file exceeds a safe size or structure limit")]
    LimitExceeded,
    /// A non-default orientation could not be preserved safely.
    #[error(
        "this image has a non-default orientation that could not be preserved safely; rotate or export it outside Durgo first"
    )]
    OrientationUnsupported,
    /// HEIC/HEIF/AVIF Mode B needs the dedicated location-data consent.
    #[error(
        "HEIC, HEIF and AVIF files are not scrubbed in this version and need explicit consent after the location-data warning before the original is stored"
    )]
    LocationDataConsentRequired,
    /// Storage I/O failed without exposing details.
    #[error("a media read failed")]
    Io,
}

/// Requested import handling. Mode B exists only as an explicit variant, so
/// unscrubbed bytes are never stored by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportChoice {
    /// Mode A: scrub metadata, fail closed if that is not possible.
    Scrub,
    /// Mode B: preserve original bytes after explicit consent. HEIC/HEIF/AVIF
    /// additionally need `location_data_consent = true`.
    PreserveOriginal {
        /// Dedicated location-data warning consent for HEIC/HEIF/AVIF.
        location_data_consent: bool,
    },
}

/// Resulting scrub status stored in the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubStatus {
    /// Mode A bytes leave the scrubber.
    Scrubbed,
    /// Original bytes are preserved unchanged.
    PreservedOriginal,
}

/// Prepared media ready to stream into `vault-core`.
pub struct Prepared {
    /// Detected format.
    pub format: MediaFormat,
    /// Detected MIME type.
    pub mime: &'static str,
    /// Detected media kind.
    pub kind: MediaKind,
    /// Mode A or Mode B outcome.
    pub status: ScrubStatus,
    /// Plaintext bytes that will be emitted.
    pub size: u64,
    reader: Box<dyn Read>,
}

impl Prepared {
    /// Borrow the bounded output stream.
    pub fn reader(&mut self) -> &mut dyn Read {
        &mut self.reader
    }
}

/// Sniff, validate and prepare a source for import.
///
/// The source is only read to inspect headers/metadata and validate the
/// structure; output bytes are pulled lazily from the returned reader.
pub fn prepare(
    mut source: Box<dyn ReadSeek>,
    choice: ImportChoice,
) -> Result<Prepared, MediaError> {
    let len = source.seek(SeekFrom::End(0)).map_err(|_| MediaError::Io)?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| MediaError::Io)?;
    let prefix_len = usize::try_from(len.min(4096)).unwrap_or(4096);
    let mut prefix = vec![0u8; prefix_len];
    read_exact_at(&mut *source, 0, &mut prefix)?;
    let format = detect(&prefix);
    let mime = format.mime();
    let kind = format.kind();

    match choice {
        ImportChoice::Scrub => {
            if !format.mode_a_supported() {
                return Err(MediaError::UnsupportedModeA {
                    format: format.label(),
                });
            }
            let (reader, size) = match format {
                MediaFormat::Jpeg | MediaFormat::Png | MediaFormat::WebP => {
                    let plan = image::plan(&mut *source, len, format)?;
                    let size = plan.out_len;
                    (
                        Box::new(plan::SegmentReader::new(source, plan)) as Box<dyn Read>,
                        size,
                    )
                }
                MediaFormat::Mp4 | MediaFormat::Mov | MediaFormat::M4v | MediaFormat::M4a => {
                    let plan = isobmff::plan(&mut *source, len)?;
                    let size = plan.len;
                    (
                        Box::new(plan::PatchReader::new(source, plan)) as Box<dyn Read>,
                        size,
                    )
                }
                MediaFormat::Mp3 => {
                    let plan = mp3::plan(&mut *source, len)?;
                    let size = plan.out_len;
                    (
                        Box::new(plan::SegmentReader::new(source, plan)) as Box<dyn Read>,
                        size,
                    )
                }
                _ => {
                    return Err(MediaError::UnsupportedModeA {
                        format: format.label(),
                    });
                }
            };
            Ok(Prepared {
                format,
                mime,
                kind,
                status: ScrubStatus::Scrubbed,
                size,
                reader,
            })
        }
        ImportChoice::PreserveOriginal {
            location_data_consent,
        } => {
            if format.requires_location_consent() && !location_data_consent {
                return Err(MediaError::LocationDataConsentRequired);
            }
            source
                .seek(SeekFrom::Start(0))
                .map_err(|_| MediaError::Io)?;
            Ok(Prepared {
                format,
                mime,
                kind,
                status: ScrubStatus::PreservedOriginal,
                size: len,
                reader: source,
            })
        }
    }
}

pub(crate) fn read_exact_at(
    source: &mut dyn ReadSeek,
    offset: u64,
    buf: &mut [u8],
) -> Result<(), MediaError> {
    source
        .seek(SeekFrom::Start(offset))
        .map_err(|_| MediaError::Io)?;
    source.read_exact(buf).map_err(|_| MediaError::Io)
}

pub(crate) fn read_vec_at(
    source: &mut dyn ReadSeek,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, MediaError> {
    let mut buf = vec![0u8; len];
    read_exact_at(source, offset, &mut buf)?;
    Ok(buf)
}

pub(crate) fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

pub(crate) fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(crate) fn be_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}
