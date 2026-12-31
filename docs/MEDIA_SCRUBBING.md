# Durgo media scrubbing policy (Phase 0 policy)

Status: **Phase 3 implementation** (evolved from the Phase 0 policy), updated 2026-12-30. `crates/vault-media` implements Mode A scrubbing and post-checks for JPEG/PNG/WebP, MP4/MOV/M4V/M4A and MP3, Mode B preservation with HEIC/HEIF/AVIF location-data consent gating, and detection/classification for all formats listed below. `crates/vault-cli` wires Mode A by default and explicit Mode B consent flags. Phase 3 has been tested on synthetic fixtures only and is **not tested on real phone files**; `exifkit` approval remains provisional. This document defines what Mode A promises per format, which code/library is responsible, what is removed or kept, and where v1 must fail closed. It is subordinate to `THREAT_MODEL.md` and complements `FORMAT.md`; any change to a promised removal category needs an ADR and new fixtures.

## 1. Modes and v1 scope

- **Mode A (`scrub=1`, scrubbed):** import succeeds only if the complete media stream is understood well enough to remove the listed metadata and the post-check passes. Unknown formats, brands, boxes, tags, ambiguous offsets or missing capabilities are rejected with a plain-language error. They are never stored as Mode A silently. The user may then convert the file outside Durgo or explicitly choose Mode B.
- **Mode B (`scrub=2`, `preserved_original`):** the original file bytes are encrypted unchanged, including all metadata. The UI must show the Mode B warning (`THREAT_MODEL.md` section 5) and mark the item. Mode B is available for any file regardless of format, with `kind` derived from MIME and `mime` falling back to `application/octet-stream` only when no type is known. **HEIC/HEIF/AVIF additionally require the dedicated location-data warning and explicit user consent** (`THREAT_MODEL.md` section 5 warning 3).
- **v1 Mode A formats:** JPEG, PNG and WebP images; non-fragmented MP4/MOV/M4V (video) and M4A/MP4 audio containers; and MP3 audio, each subject to the fail-closed rules below. **HEIC/HEIF/AVIF and FLAC are Mode B only in v1; their Mode A paths are disabled.**
- **No plaintext staging:** every Mode A pipeline reads plaintext from the source, emits scrubbed bytes to the chunk encryptor, and writes only ciphertext to vault staging. No plaintext media, thumbnail, name or temporary file is written to disk. Thumbnails, when present, are generated in memory by the native shell from scrubbed plaintext and encrypted by the core (section 9).

The metadata target is user/device/editing metadata in standard containers and tags. Durgo does not promise to detect information that is part of the content itself (faces, text in the scene, reflections, speech, burned-in overlays) or arbitrary steganographic payload hidden in audio/video sample data. Mode A removes the fields listed here and fails closed on unrecognized metadata-bearing structures.

## 2. Detection and classification

1. Detect by magic bytes/container signatures, not by filename extension or caller-supplied MIME. Extension/MIME can be wrong or hostile.
2. Map the detected format to `kind` and `mime`: image (`image/jpeg`, `image/png`, `image/webp`, `image/heic`, `image/heif`, `image/avif`) with top-level `image/`; video (`video/mp4`, `video/quicktime`, `video/x-m4v`) with `video/`; audio (`audio/mp4` for M4A, `audio/mpeg`, `audio/flac`) with `audio/`; everything else `kind=4` (`other`).
3. ISO-BMFF files share box syntax. `ftyp` brands classify HEIF-family images (`heic`, `heix`, `hevc`, `hevx`, `mif1`, `msf1`, `avif`, `avis`; Mode B only in v1, section 4.2), MP4/MOV/M4A (`isom`, `iso2`–`iso6`, `mp41`, `mp42`, `avc1`, `M4V `, `M4A `, `qt  ` and compatible QuickTime brands), or unsupported. HEIF-family images are never passed to the MP4/MOV filter. An MP4/MOV/M4A file whose brands disagree (for example a HEIF major brand with an unrecognized compatible brand) is unsupported for Mode A and fails closed.
4. A format listed as Mode A supported still fails closed if the concrete file contains an unsupported construct (section 4.3, 5.4, 6). Detection is not a promise that every file of that type is scrubbable. HEIC/HEIF/AVIF and FLAC are classified for Mode B storage only.
5. The original filename is not evidence of type or safety and is stored only as an opaque manifest name subject to the name rules in `FORMAT.md`. It is never used as a filesystem path in the vault or bundle.

## 3. Format, library and removal summary

| Kind / detected format | Mode A component | Removed in Mode A | Kept for rendering/playback | Status and caveats |
|---|---|---|---|---|
| JPEG (`image/jpeg`) | `exifkit 0.3.0` block listing and streaming block removal, with Durgo post-check and orientation rewrite | Exif (including GPS, capture time, device/lens/owner data, MakerNotes, embedded Exif thumbnail), all duplicate Exif blocks, XMP and Extended XMP, IPTC/Photoshop APP13, MPF and all trailer/secondary images, JFIF/ JFXX embedded thumbnails, COM comments, other APP*n* metadata, unknown application segments, trailing bytes after EOI | SOI and image segments, quantization/Huffman/scan data, APP0 JFIF (thumbnail removed, size patched), APP14 Adobe (CMYK/YCCK rendering), APP2 ICC profile. Minimal fresh Exif carrying only Orientation when needed (section 4.1). | Supported; provisional `exifkit` approval is recorded in ADR 0026 (section 12). Exif rewrite must be a fresh model; never write back the original Exif block. |
| PNG (`image/png`) | `exifkit 0.3.0` + post-check + orientation rewrite | `eXIf`, legacy raw-profile Exif/XMP/IPTC, `tEXt`/`zTXt`/`iTXt` (names, comments, software, XMP, hidden text), `tIME`, non-rendering ancillary chunks (including unknown ancillary chunks), trailing bytes after `IEND` | `IHDR`, `PLTE`, `IDAT`, `IEND`, rendering chunks `tRNS`, `gAMA`, `cHRM`, `sRGB`, `sBIT`, `bKGD`, `pHYs`, `cICP`, `mDCv`, `cLLi`, animation `acTL`/`fcTL`/`fdAT`, and `iCCP` ICC profile. Minimal fresh `eXIf` for Orientation only when needed. | Supported for still images and APNG; provisional `exifkit` approval is recorded in ADR 0026. |
| WebP (`image/webp`) | `exifkit 0.3.0` + post-check + orientation rewrite | `EXIF`, XMP, unknown/non-rendering chunks, trailing data after the RIFF payload, embedded thumbnail data inside removed metadata | `VP8X`, `VP8 `/`VP8L` image chunks, `ALPH`, `ANIM`/`ANMF`, `ICCP` ICC profile. Minimal fresh `EXIF` Orientation-only block when needed. | Supported for still and animated WebP; provisional `exifkit` approval is recorded in ADR 0026. |
| HEIC/HEIF/AVIF (`image/heic`, `image/heif`, `image/avif`) | **None in v1 — Mode A disabled.** `exifkit`'s HEIF feature and any HEIF item-graph parser are not enabled. | Nothing is removed. Mode B stores the original bytes and all metadata. | All original bytes via Mode B, including Exif/XMP/GPS, embedded thumbnails, depth/gain maps, auxiliary images, color profiles and the container transforms. | **Mode B only in v1.** Requires the dedicated location-data warning and explicit user consent (`THREAT_MODEL.md` section 5 warning 3); declining stores nothing. |
| MP4 / QuickTime MOV / M4V (`video/mp4`, `video/quicktime`, `video/x-m4v`) | Durgo pure-Rust ISO-BMFF filter plus validator (custom code, fuzzed) | `udta` and `meta` (iTunes `ilst`, tags, cover art, chapter names, freeform atoms), XMP `uuid` and `XMP_` boxes, `ID32` (ID3 in MP4), unknown metadata `uuid` boxes fail closed, timestamps zeroed in `mvhd`/`tkhd`/`mdhd`, `hdlr` display names zeroed, visual sample-entry `compressorname` zeroed, `free`/`skip` payloads zeroed in place | `ftyp`, `moov` timing/track/sample tables, edit lists, video/audio sample entries and codec configuration, `mdat` sample bytes, `mvhd`/`tkhd`/`mdhd` durations/timescales/language, container geometry/transform | Supported for ordinary non-fragmented video/audio-only files after Phase 3 tests. Fragmented, encrypted, subtitle/text, chapter/timed-metadata, hint or unknown tracks fail closed (section 4.3). |
| M4A and MP4 audio (`audio/mp4`) | Same Durgo ISO-BMFF filter and validator | Same as video: `udta`/`meta`/`ilst` tags and cover art, XMP/`XMP_`, `ID32`, creation/modification times, `hdlr` names, `compressorname` if present, `free`/`skip` payload zeroed | Audio track/sample tables, `mdat` AAC/ALAC samples, `esds`/codec configuration, timing/duration, `ftyp`, required geometry/format boxes | Supported for non-fragmented, non-encrypted audio-only MP4/M4A with only an audio track. Extra metadata/text/chapter tracks fail closed. |
| MP3 (`audio/mpeg`) | Durgo pure-Rust tag/trailer scanner and MPEG audio frame validator | ID3v2 tags at start or end (all frames: artist/title/album/comment/lyrics/APIC cover art/PRIV/private frames/GEOB/user text and unknowns), ID3v1/1.1, ID3v1 extended `TAG+`, APEv2, Lyrics3 v2, any unrecognized trailing bytes (fail closed) | MPEG audio frames unchanged, including any Xing/Info/VBRI/LAME header frame inside the audio stream | Supported for Layer I/II/III MPEG-1/2/2.5 constant-bitrate and recognized Xing/Info frames after Phase 3 tests. Free-format bitrate, broken frame chains and unrecognized trailers fail closed. The in-stream encoder header is kept and may reveal encoder/settings. |
| FLAC (`audio/flac`) | **None in v1 — Mode A disabled.** No FLAC parser dependency is added; `flac-codec` is not adopted. | Nothing is removed. Mode B stores the original bytes and all metadata. | All original bytes via Mode B, including `VORBIS_COMMENT`, `PICTURE`, `APPLICATION`, `CUESHEET`, padding, ID3v2, ID3v1/APE tags and any trailing data. | **Mode B only in v1**, with the general Mode B warning. |

Formats not supported for Mode A in v1 (Mode B still stores the original bytes after the user accepts the applicable warning and consent): HEIC/HEIF/AVIF and FLAC (Mode B only, section 1), TIFF/DNG and other raw formats, JPEG XL, GIF, WAV/AIFF, Ogg Vorbis/Opus, ADTS AAC, MIDI, 3GP/QuickTime variants with unsupported brands, and any file that is not positively detected as one of the Mode A rows above. These are not "partially scrubbed"; Mode A rejects them.

## 4. Images: `exifkit` policy and constraints

### 4.1 Generic image flow

1. Open the source as a bounded, seekable stream. `exifkit` may read headers/blocks with its own limits; Durgo additionally caps total item size and rejects structures whose declared extents exceed the actual source or whose allocation/count limits are not bounded.
2. Inspect display orientation and listed blocks before stripping. Keep only blocks for which `BlockKind::is_rendering()` is true. This removes Exif, XMP, IPTC/Photoshop, comments, text chunks, timestamps, unknown metadata chunks and trailers as listed above. Duplicate Exif blocks are never kept.
3. `retain_blocks_stream` copies the image payload through in bounded chunks. The destination is the encryptor or an in-memory bounded adapter, never a plaintext file.
4. Orientation policy:
   - If no rotation/flip is needed (Orientation absent or 1), emit no Exif.
   - If a non-default display orientation is encoded in Exif (values 2–8), the pixels themselves are left unchanged. For JPEG/PNG/WebP the scrubber must leave a **fresh minimal Exif block containing only the Orientation tag** (TIFF header plus that one entry), using `exifkit`'s writer or a reviewed format-specific streaming inserter. A fresh model is required: do not call the writer with the original Exif as source, because its minimal-diff behavior preserves MakerNotes/unreferenced bytes by default. If a fresh Orientation-only block cannot be inserted and verified for that exact format, non-default orientation fails closed with a clear message (the user can rotate/export the image externally first).
   - The minimal Orientation block is the only Exif data Mode A retains. Post-check verifies that it parses and contains only the expected Orientation tag and no other IFD entries/thumbnails.
5. Post-check: after writing, run block listing again on the output (from the encrypted-verified stream or a second pass) and require every remaining block to be rendering or the one allowed Orientation block. Any unexpected block aborts the import and discards staged chunks.

### 4.2 HEIC/HEIF/AVIF: Mode B only in v1

HEIC/HEIF/AVIF are not Mode A supported in v1. `exifkit`'s `heif` feature and any HEIF item-graph parser are not enabled, and no Mode A claims are made for these files. They can contain GPS location, Exif/XMP, embedded thumbnails, depth or gain maps and other auxiliary images that would all need careful removal; v1 does not attempt that.

Mode B stores the original bytes unchanged in the encrypted vault. The UI must show the dedicated location-data warning and obtain explicit user consent before storing the file (`THREAT_MODEL.md` section 5 warning 3). Declining stores nothing. This rule also applies to HEIC/HEIF/AVIF received from other apps, shared with Durgo or selected in a batch: each item needs the warning and explicit consent, and batch import must not apply a blanket silent default.

### 4.3 Image failure cases

Malformed/truncated JPEG/PNG/WebP containers, cyclic or overlapping metadata structures, extents beyond EOF, unsupported feature variants, items shared with rendering data where removal is refused by `exifkit`, replacement/insertion errors, and post-check mismatches all fail closed before manifest commit. HEIC/HEIF/AVIF are rejected for Mode A at detection and offered only through the Mode B consent flow.

## 5. ISO-BMFF: MP4, MOV, M4V and M4A (custom filter)

This section covers MP4/MOV/M4V video and M4A/MP4 audio only. HEIC/HEIF/AVIF images are Mode B only in v1 (section 4.2) and are not accepted by this filter.

### 5.1 Why a custom filter

`exifkit` is used for JPEG/PNG/WebP image blocks only. No selected third-party crate provides the required fail-closed box-level scrubbing for MP4/MOV/M4V/M4A while preserving sample offsets. `vault-media` therefore implements a pure-Rust, `#![forbid(unsafe_code)]` box walker and streaming filter. It is fuzzed and fixture-tested; it is project code, not an audited library.

### 5.2 Preserve offsets, destroy metadata content

The filter never changes a box's total size or any sample-table offset. Instead it replaces a metadata-bearing box in place with a `free` box of exactly the same size and zeroes the entire former payload. For fields inside boxes that must remain, it zeroes only the descriptive bytes in place. Therefore `stco`/`co64` offsets, `mdat` positions and movie layout remain valid without rewriting offset tables. "Removed" in the table means the bytes are zeroed/replaced; no original metadata survives in the file.

- `udta`: replace the whole box with same-size `free` (top level, inside `moov`, `trak` or `mdia`).
- `meta`: replace the whole box with same-size `free` wherever it occurs at top level or inside `moov`/`trak`. The walker must not descend into it.
- `uuid`: the XMP UUID `BE7ACFCB-97A9-42E8-9C71-999491E3AFAC` is replaced by `free`. Any other `uuid` in `moov`/`trak`/top level is unknown and causes fail-closed behavior (DRM/protection UUIDs therefore reject Mode A). `XMP_` and `ID32` boxes are replaced by `free`.
- `free`/`skip`: keep the box header but zero the payload. `wide` (no payload) is kept.
- Timestamps: in `mvhd`, `tkhd` and `mdhd`, set `creation_time` and `modification_time` to zero, both version 0 (two 32-bit fields after version/flags) and version 1 (two 64-bit fields). Keep timescale, duration, language, matrix, dimensions, volume and next-track-ID.
- Handler names: in every `hdlr`, zero the name bytes after the 24-byte FullBox header, keeping `handler_type` and the box size. A handler name is never needed to decode.
- Visual sample-entry `compressorname`: for video sample entries inside `stsd`, set the 32-byte compressorname field to zero (length byte 0, remaining 31 bytes zero). Depth and the rest of the entry are kept. Audio sample entries do not carry this field. Encrypted or unrecognized sample entries fail closed.
- `mdat` sample bytes are copied unchanged. No box containing codec configuration that is needed for decoding is modified except as stated above.

### 5.3 Known playback/stream structure kept

`ftyp` (major/compatible brands), `mvhd` (sanitized), `trak`/`tkhd` (sanitized), `edts`/`elst`, `mdia`/`mdhd` (sanitized)/`hdlr` (name zeroed), `minf`, `vmhd`/`smhd`/`nmhd`, `dinf`/`dref`, `stbl` (`stsd` with sample-entry name zeroed, `stts`, `stsc`, `stsz`/`stz2`, `stco`/`co64`, `stss`, `sdtp`, `sgpd`/`sbgp`, `cslg`), codec configuration boxes required by the entry (`avcC`, `hvcC`, `vpcC`, `av1C`, `esds`, `dac3`, `dec3`, `alac` and similar known configurations), and `mdat`. Explicit allowlists of accepted boxes are pinned in code and tests; anything not in the allowlist inside the movie tree fails closed.

### 5.4 Fail-closed conditions for Mode A ISO-BMFF

- Fragmented files: `moof`, `mvex`, `mfra`, `styp`, `sidx`, `ssix`, `prft` or other fragmented/streaming structures.
- Encrypted/protected content: sample entries such as `encv`/`enca`/`drms`/`drmi`, `sinf`, `schm`/`schi`, `pssh`, or DRM `uuid` boxes.
- Any track whose media handler is not `vide` or `soun` (text, subtitle, chapter, timed metadata, hint, etc.); any `tref` track reference (including chapter references); extra metadata tracks or timed metadata sample entries.
- Unsupported/unknown top-level or movie-tree boxes, trailing bytes after the final box, overlapping/invalid box sizes, boxes extending past EOF, size 0 used for a non-final box, missing/duplicate mandatory movie headers, or a structure the walker cannot prove safe.
- `cmov` compressed movies, `junk`/unknown padding boxes, malformed `hdlr`/`stsd`, or any `udta`/`meta`-like box that the box walker cannot fully skip.
- Sample-entry/`stsd` structures the filter cannot parse far enough to zero `compressorname` and check encryption status.

These files can still be stored with Mode B after the user accepts the metadata warning. In particular, synthetic FFmpeg-generated MP4/MOV files pass fixture/oracle checks, but iPhone/Android normal camera MP4/MOV files have not been tested on real device media; that claim is not made until real-file fixtures and playback tests are run locally with user-provided copies.

### 5.5 Residual leakage in Mode A ISO-BMFF

- `ftyp` major and compatible brands, sample-entry fourcc codes and codec configuration reveal codec/container capabilities and possibly device/software family. They are kept because players need them; they are not user identifiers by themselves.
- `mdat` is copied byte-for-byte. Unreferenced bytes or padding inside `mdat`, and encoder-specific bitstream fields (for example SEI NAL units in H.264/HEVC), are not analysed or rewritten; they can reveal encoder settings or carry arbitrary data. Removing those requires decoding/re-encoding and is out of scope.
- Free-space replacement leaves a visible pattern of zeroed `free` boxes where metadata used to be. It does not reveal the removed values.

## 6. MP3 (custom filter)

### 6.1 Removed

- All ID3v2 tags at the start of the file (including consecutive tags), regardless of frames: text/user frames, comments, lyrics, attached pictures, private/geob frames, unknown frames. Durgo parses the tag header/size (ID3v2.2/2.3/2.4 synchsafe sizes, footer flag) and skips/strips the whole tag without needing to understand its frames; malformed sizes/flags fail closed.
- ID3v1 and ID3v1.1 (`TAG`, 128 bytes), extended ID3v1 (`TAG+`, 227 bytes), APEv2 tags (header/footer/items), Lyrics3 v2, and ID3v2 tags appended at the end where recognized.
- Any trailing bytes that are not a recognized tag and do not belong to a valid MPEG frame chain: fail closed, never keep as "maybe audio".

### 6.2 Kept

- MPEG audio frames are copied byte-for-byte after the leading tags are stripped, including the first frame. Durgo validates the MPEG frame chain (sync, version, layer, bitrate, sample rate, padding, computed frame length, next sync) without re-encoding; free-format bitrate and unresolvable version/layer/bitrate combinations fail closed.
- The Xing/Info/VBRI/LAME header frame, when present, is part of the audio frame chain and is kept. It can contain encoder name/version and settings, so Mode A does not promise to remove encoder fingerprints from MP3 audio. This is explicitly residual, not an overlooked metadata tag.

Post-check re-runs the scanner and requires exactly: zero or more audio frames forming a complete chain, with no leading/trailing tag or unclassified byte. No audio frames are written to disk in plaintext.

## 7. FLAC: Mode A disabled in v1

FLAC Mode A is disabled in v1. No FLAC metadata-block stripping and no FLAC frame-boundary validation are promised; `flac-codec` is not adopted and no FLAC parser dependency is added. FLAC detection exists only to classify the file as `audio/flac` and route it to Mode B.

Mode B stores the original FLAC bytes unchanged, including `VORBIS_COMMENT`, `PICTURE`, `APPLICATION`, `CUESHEET`, padding, ID3v2/ID3v1/APE tags and any trailing data, after the general Mode B warning. A request for Mode A on a FLAC file must fail closed with the unsupported-Mode-A message before any manifest change; it must never quietly store the file as Mode A. No FLAC fixtures are part of the Mode A oracle/fuzz suite because no Mode A path exists; tests cover classification, Mode A rejection and Mode B byte-for-byte preservation.

## 8. Unsupported formats and interface expectations

- The CLI/FFI must offer a clear per-file Mode A failure that names the detected format/situation in plain language without exposing internal paths, and offer: convert/re-export externally, or explicitly choose Mode B after the warning. Batch import reports exactly which inputs failed Mode A and why; it does not silently import them as Mode B.
- A file with unknown metadata or a format not in section 3 can always be stored via Mode B. It is marked `preserved_original` in the manifest and indicated in the UI. HEIC/HEIF/AVIF storage requires the dedicated location-data warning and explicit user consent; FLAC uses the general Mode B warning.
- Mode A requests for HEIC/HEIF/AVIF or FLAC fail with the plain unsupported-Mode-A error; they never fall back silently. The UI may then offer the applicable Mode B flow.
- Exported plaintext files are outside Durgo's control and retain whatever metadata the stored item has. Mode A exports carry only the kept fields (for example the minimal Orientation block); Mode B exports are byte-identical originals with all their metadata.

## 9. Thumbnails

- The manifest supports at most one authenticated thumbnail per item (`format` JPEG/PNG/WebP, `plaintext_len <= 1 MiB`, own random `ThumbKey`). `thumbnail: null` is valid and is the default when no shell supplies a thumbnail; Phases 1–2 do not require thumbnail generation.
- **Thumbnails come from the native shells.** Each shell uses its platform's image/video APIs to generate an encoded JPEG/PNG/WebP thumbnail in memory (≤ 1 MiB) and passes the bytes through the FFI to `vault-core`, which encrypts them as a thumbnail blob (section 6 of `FORMAT.md`). The core never decodes thumbnails and no Rust image/video thumbnail library is required.
- For Mode A items, the thumbnail must be rendered from the scrubbed plaintext, never from the original before scrubbing. For Mode B items it may be rendered from the original bytes, which may visually contain content but the thumbnail itself carries no metadata. If the shell cannot generate one safely in memory, it supplies none (`thumbnail: null`).
- No thumbnail is written unencrypted to disk. Platform decoder caches, native player copies and OS thumbnail caches are outside Durgo's zeroization guarantee; `THREAT_MODEL.md` section 3.4 treats native shells as trusted while unlocked.

## 10. Limits, errors and post-checks

- Implementations reject declared sizes/counts/extents that exceed the actual source or configured bounds before allocating. Image `exifkit` block/metadata limits are tightened where its API permits; total source size is stored as the item `size` (u64) but the scrubber's working memory is bounded to headers/metadata plus stream buffers, not the whole file.
- Errors use plain-language categories: unsupported format, unsupported feature (fragmented/encrypted/text track/timed metadata), malformed file, metadata could not be removed safely, could not preserve orientation, file changed/truncated during import, explicit consent required (HEIC/HEIF/AVIF). A failure after some chunks were staged deletes those staged blobs/temp files; no manifest change is committed.
- Every Mode A scrubber has a post-check that re-parses its own output and confirms the kept/removed lists. A post-check failure aborts import. The post-check is defense in depth, not a substitute for correct removal.

## 11. Testing and fuzzing plan (Phase 3)

- Fixtures: small synthetic files for each Mode A row and each fail-closed condition, generated with `ffmpeg`/`exiftool`/tagging tools in a fixture-generation script (external tools only at fixture generation/test-oracle time, never runtime). Include iPhone/Android-shaped MOV/MP4, M4A with cover art, VBR MP3 with ID3v2.4/APIC, JPEG/PNG/WebP with GPS, XMP, comments and embedded thumbnails, and files with non-default orientation. Also include HEIC/HEIF/AVIF and FLAC samples used only to test detection, the Mode A refusal, the Mode B preservation path and the HEIC consent gate. Fixture licensing/provenance must be recorded; no personal media.
- Before Phase 3 begins, compare `exifkit` with alternatives and test it on real phone camera JPEG/PNG/WebP files (with permission; no personal files committed). Record results in an ADR; final Phase 3 approval for `exifkit` depends on that review.
- Oracle checks (optional CI job requiring the tools): run `exiftool`/`ffprobe` on original and scrubbed output and assert removed tags are absent; decode/play checked files with `ffmpeg` or a platform player; verify duration, frame count, dimensions and audio/video sync are unchanged. Normal CI uses precomputed expectations without external tools.
- Structural checks without external tools: `exifkit::container::blocks` on output (only rendering + allowed Orientation); custom ISO-BMFF post-validator; MP3 frame/tag validator. Output must be byte-identical outside the documented changed regions; for ISO-BMFF all non-`free` offsets remain valid.
- Fuzz targets: `media_detect`, `jpeg`, `png`, `webp`, `isobmff`, `mp3_tags`, `mp3_frames`. Targets enforce bounded input size and assert no panic/OOM and no acceptance of a structure that the post-check would reject. There are no HEIF or FLAC Mode A parser targets because those Mode A paths do not exist in v1.
- Specific negative cases: truncated tag/box, huge declared box/tag size, looped/overlapping box extents, multiple/duplicate metadata boxes, unusual brands, `mdat` before `moov` and faststart layout, 32-bit and 64-bit box sizes, size-to-EOF not final, `uuid` boxes of unknown type, encrypted sample entries, subtitle/chapter/timed-metadata tracks, HEIF-family brands sent to the MP4/MOV filter, ID3 tag with huge synchsafe size, ID3v2 at end, APE + ID3v1 combinations, free-format MP3 and trailing junk. Separate gate tests cover HEIC/HEIF/AVIF and FLAC Mode A refusal, HEIC consent decline/accept and Mode B byte-for-byte preservation of originals.

## 12. Recorded decisions and remaining review items

Recorded review decisions (2026-12-26):

1. No loopback HTTP playback server in any phase; no HTTP server dependency. Playback uses in-process bytes from the FFI.
2. HEIC/HEIF/AVIF are Mode B only in v1, with a dedicated location-data warning and explicit user consent. `exifkit`'s HEIF feature and the proposed HEIF item-graph guard are not used.
3. FLAC Mode A is disabled in v1; `flac-codec` is not adopted. FLAC is Mode B only.
4. `bip39 3.0.0` with `zeroize` is used; its unzeroized parser stack temporaries are an accepted, documented limitation.
5. Workspace MSRV is Rust 1.95.
6. Thumbnails come from native shells in memory; `thumbnail: null` is valid.
7. `exifkit 0.3.0` is provisionally approved for JPEG/PNG/WebP only after comparison with maintained alternatives (ADR 0026). Synthetic fixtures and ExifTool/FFprobe/FFmpeg oracle checks pass; real phone files were not available, so Phase 3 is **not tested on real phone files** and final approval awaits a real phone-file oracle run.

Phase 3 implementation notes:

1. The ISO-BMFF design in sections 5.2–5.4 is implemented in `crates/vault-media/src/isobmff.rs` with same-size zeroed `free` replacement, in-place timestamp/`hdlr` name/visual `compressorname` zeroing, QuickTime `wave` handling and fail-closed conditions; tests assert same-length output, no surviving metadata secrets, FFprobe metadata/duration equivalence on synthetic fixtures and post-check rejection of dirty input.
2. The residual leakage in section 5.5 and section 6.2 is accepted for v1 Mode A (`ftyp`/codec configuration, in-stream MP3 encoder header, unanalysed `mdat` bytes) and is documented in ADR 0026 and the threat model context.
3. `vault-media` exposes `prepare`, `detect`, `MediaError`, `validate_scrubbed_image`, `validate_clean_isobmff` and `validate_clean_mp3`; fuzz targets `media_detect`, `jpeg`, `png`, `webp`, `isobmff`, `mp3_tags` and `mp3_frames` live under `fuzz/`.
