//! Pure-Rust MediaTek `logo.bin` / `logo.img` unpacker and bit-exact repacker.
//!
//! Supports both MTK `mkimg_part` (multi-part container starting with magic
//! `0x58881688`, preserving `cert1`/`cert2` and extended headers) and `flat`
//! (`LOGO` at offset `0x08`) formats.
//!
//! Every image slot with detected BGRA dimensions is exported/imported as an
//! 8-bit RGBA PNG (using pure-Rust PNG framing with `flate2` + `crc32fast`).
//! Unmodified slots reuse their original compressed `.zlib` blob from
//! `config/<stem>/orig_z/` verbatim so a no-edit unpack/repack produces a
//! byte-for-byte identical image (identical SHA-256), even when host zlib
//! differs from the device build's zlib version.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use rayon::prelude::*;

use crate::fs_utils::sha256_file_hex;
use crate::json::JsonValue;
use crate::{Error, Result};

/// MediaTek partition header magic (`MKIMG` / `part_hdr_t`).
pub const MTK_PART_MAGIC: u32 = 0x5888_1688;
const FLAT_HEADER_SIZE: usize = 512;
const PART_HEADER_SIZE: usize = 512;
const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

/// Summary of an unpacked logo image.
#[derive(Debug, Clone)]
pub struct LogoUnpackReport {
    pub variant: String,
    pub chunk_count: usize,
    pub png_count: usize,
    pub part_count: usize,
    pub elapsed: Duration,
}

/// Summary of a repacked logo image.
#[derive(Debug, Clone)]
pub struct LogoRepackReport {
    pub variant: String,
    pub out_path: std::path::PathBuf,
    pub size_bytes: u64,
    pub chunk_count: usize,
    pub reused_chunks: usize,
    pub recompressed_chunks: usize,
    pub certs_may_be_invalid: bool,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
struct LogoChunkMeta {
    index: u32,
    file: String,
    z_file: String,
    exported_sha256: String,
    offset: u32,
    compressed_size: u32,
    uncompressed_size: u64,
    width: Option<u32>,
    height: Option<u32>,
}

#[derive(Debug, Clone)]
struct LogoPartMeta {
    index: usize,
    name: String,
    data_size: u64,
    align_size: u32,
    image_type: u32,
    is_list_end: u32,
    header_hex: String,
    part_file: Option<String>,
}

#[derive(Debug, Clone)]
struct LogoMetadata {
    variant: String,
    original_ext: String,
    header_size: u32,
    header_hex: Option<String>,
    chunks: Vec<LogoChunkMeta>,
    parts: Vec<LogoPartMeta>,
    logo_part_index: Option<usize>,
    trailer_file: Option<String>,
}

struct ParsedLogo {
    meta: LogoMetadata,
    chunk_raws: Vec<Vec<u8>>,
    chunk_zblobs: Vec<Vec<u8>>,
    part_datas: Vec<Vec<u8>>,
    trailer: Vec<u8>,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::InvalidFormat("invalid odd-length hex string".into()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::InvalidFormat(format!("invalid hex byte 0x{b:02x}"))),
    }
}

const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

fn decompress_zlib(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| Error::InvalidFormat(format!("failed to decompress zlib logo chunk: {e}")))?;
    Ok(out)
}

fn compress_zlib(data: &[u8], level: Compression) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), level);
    encoder.write_all(data)?;
    encoder
        .finish()
        .map_err(|e| Error::InvalidFormat(format!("failed to compress zlib logo chunk: {e}")))
}

fn sanitize_part_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "part".into() } else { s }
}

/// Returns `true` if `path` looks like a MediaTek `logo.bin` / `logo.img`.
pub fn is_logo_image(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 520];
    let Ok(n) = f.read(&mut head) else {
        return false;
    };
    if n < 12 {
        return false;
    }
    let first = read_u32_le(&head, 0);
    if first == MTK_PART_MAGIC {
        if n < 40 {
            return false;
        }
        let name_bytes = &head[8..40];
        let end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        return name_bytes[..end].eq_ignore_ascii_case(b"logo");
    }
    head[8..12].eq_ignore_ascii_case(b"LOGO")
}

/// Returns `true` if `config_dir` contains a logo metadata file (`logo.json`).
pub fn is_logo_config_dir(config_dir: &Path) -> bool {
    config_dir.join("logo.json").is_file()
}

type ParsedChunks = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<LogoChunkMeta>);

/// Parse chunk table `[count][total_size][offsets[count]][zlib blobs...]`.
fn parse_chunk_payload(payload: &[u8]) -> Result<ParsedChunks> {
    if payload.len() < 8 {
        return Err(Error::InvalidFormat("logo payload too small".into()));
    }
    let count = read_u32_le(payload, 0);
    let total_size = read_u32_le(payload, 4);
    if count == 0 || count > 4096 {
        return Err(Error::InvalidFormat(format!("invalid logo chunk count {count}")));
    }
    let map_end = 8usize
        .checked_add(count as usize * 4)
        .ok_or_else(|| Error::InvalidFormat("logo offset map overflow".into()))?;
    if map_end > payload.len()
        || total_size as usize > payload.len()
        || (total_size as usize) < map_end
    {
        return Err(Error::InvalidFormat(format!(
            "invalid logo payload sizes: count={count} total={total_size} payload={}",
            payload.len()
        )));
    }

    let mut offsets = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        offsets.push(read_u32_le(payload, 8 + i * 4));
    }

    let decoded = (0..count as usize)
        .into_par_iter()
        .map(|i| {
            let start = offsets[i] as usize;
            let end = if i + 1 < count as usize {
                offsets[i + 1] as usize
            } else {
                total_size as usize
            };
            if start < map_end || end < start || end > total_size as usize {
                return Err(Error::InvalidFormat(format!(
                    "invalid logo chunk {i} range {start}..{end}"
                )));
            }
            let zblob = payload[start..end].to_vec();
            let raw = decompress_zlib(&zblob)
                .map_err(|e| Error::InvalidFormat(format!("chunk {i}: {e}")))?;
            let meta = LogoChunkMeta {
                index: i as u32,
                file: format!("chunk_{i:02}.bgra"),
                z_file: format!("orig_z/chunk_{i:02}.zlib"),
                exported_sha256: String::new(),
                offset: offsets[i],
                compressed_size: zblob.len() as u32,
                uncompressed_size: raw.len() as u64,
                width: None,
                height: None,
            };
            Ok((raw, zblob, meta))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut raws = Vec::with_capacity(decoded.len());
    let mut zblobs = Vec::with_capacity(decoded.len());
    let mut metas = Vec::with_capacity(decoded.len());
    for (raw, zblob, meta) in decoded {
        raws.push(raw);
        zblobs.push(zblob);
        metas.push(meta);
    }
    Ok((raws, zblobs, metas))
}

fn parse_part_header(header: &[u8], index: usize) -> Result<(String, u64, u32, u32, u32)> {
    if header.len() < 80 {
        return Err(Error::InvalidFormat(format!(
            "logo part header {index} too small"
        )));
    }
    let magic = read_u32_le(header, 0);
    if magic != MTK_PART_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid logo part magic 0x{magic:08x} at part {index}"
        )));
    }
    let data_size = u64::from(read_u32_le(header, 4));
    let name = {
        let bytes = &header[8..40];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let is_legacy_ff = read_u32_le(header, 48) == u32::MAX && read_u32_le(header, 68) == u32::MAX;
    let (full_size, align_size, image_type, is_list_end) = if is_legacy_ff {
        (data_size, 1u32, 0u32, 1u32)
    } else {
        let image_type = read_u32_le(header, 60);
        let is_list_end = read_u32_le(header, 64);
        let align_size = read_u32_le(header, 68);
        let data_size_ext = u64::from(read_u32_le(header, 72));
        (
            data_size | (data_size_ext << 32),
            align_size,
            image_type,
            is_list_end,
        )
    };
    Ok((name, full_size, align_size, image_type, is_list_end))
}

fn parse_logo_bytes(data: &[u8], original_ext: String) -> Result<ParsedLogo> {
    if data.len() < 12 {
        return Err(Error::InvalidFormat(
            "image too small to be a MediaTek logo".into(),
        ));
    }
    if read_u32_le(data, 0) == MTK_PART_MAGIC {
        return parse_part_logo(data, original_ext);
    }
    if data[8..12].eq_ignore_ascii_case(b"LOGO") {
        return parse_flat_logo(data, original_ext);
    }
    Err(Error::InvalidFormat(
        "unrecognized MediaTek logo header".into(),
    ))
}

fn parse_flat_logo(data: &[u8], original_ext: String) -> Result<ParsedLogo> {
    if data.len() < FLAT_HEADER_SIZE + 8 {
        return Err(Error::InvalidFormat("flat logo image too small".into()));
    }
    let header = data[..FLAT_HEADER_SIZE].to_vec();
    let total = read_u32_le(data, FLAT_HEADER_SIZE + 4);
    let payload_end = FLAT_HEADER_SIZE
        .checked_add(total as usize)
        .ok_or_else(|| Error::InvalidFormat("logo payload size overflow".into()))?;
    if payload_end > data.len() {
        return Err(Error::InvalidFormat(format!(
            "flat logo payload {payload_end} exceeds image size {}",
            data.len()
        )));
    }
    let (chunk_raws, chunk_zblobs, chunks) =
        parse_chunk_payload(&data[FLAT_HEADER_SIZE..payload_end])?;
    let trailer = data[payload_end..].to_vec();
    let meta = LogoMetadata {
        variant: "flat".into(),
        original_ext,
        header_size: FLAT_HEADER_SIZE as u32,
        header_hex: Some(hex_encode(&header)),
        chunks,
        parts: Vec::new(),
        logo_part_index: None,
        trailer_file: if trailer.is_empty() {
            None
        } else {
            Some("trailer.bin".into())
        },
    };
    Ok(ParsedLogo {
        meta,
        chunk_raws,
        chunk_zblobs,
        part_datas: Vec::new(),
        trailer,
    })
}

fn parse_part_logo(data: &[u8], original_ext: String) -> Result<ParsedLogo> {
    let mut parts_meta = Vec::new();
    let mut part_datas = Vec::new();
    let mut offset = 0usize;
    let mut logo_part_index = None;
    let mut logo_chunks_meta = Vec::new();
    let mut logo_chunk_raws = Vec::new();
    let mut logo_chunk_zblobs = Vec::new();

    for index in 0..64usize {
        if offset + PART_HEADER_SIZE > data.len() {
            break;
        }
        let header = &data[offset..offset + PART_HEADER_SIZE];
        let (name, data_size, align_size, image_type, is_list_end) =
            parse_part_header(header, index)?;
        if data_size > u32::MAX as u64 {
            return Err(Error::InvalidFormat(format!(
                "logo part '{name}' exceeds 4 GiB"
            )));
        }
        let data_offset = offset + PART_HEADER_SIZE;
        let data_end = data_offset
            .checked_add(data_size as usize)
            .ok_or_else(|| Error::InvalidFormat(format!("logo part '{name}' size overflow")))?;
        if data_end > data.len() {
            return Err(Error::InvalidFormat(format!(
                "logo part '{name}' exceeds image size"
            )));
        }
        let part_data = data[data_offset..data_end].to_vec();
        let mut part_file = None;

        if name.eq_ignore_ascii_case("logo") && logo_part_index.is_none() {
            let (raws, zblobs, chunks) = parse_chunk_payload(&part_data)?;
            logo_part_index = Some(index);
            logo_chunk_raws = raws;
            logo_chunk_zblobs = zblobs;
            logo_chunks_meta = chunks;
        } else {
            part_file = Some(format!(
                "parts/part_{index:02}_{}.bin",
                sanitize_part_name(&name)
            ));
        }

        parts_meta.push(LogoPartMeta {
            index,
            name,
            data_size,
            align_size,
            image_type,
            is_list_end,
            header_hex: hex_encode(header),
            part_file,
        });
        part_datas.push(part_data);
        offset = data_offset + align_up(data_size, u64::from(align_size.max(1))) as usize;
        if is_list_end != 0 || offset <= data_offset {
            break;
        }
    }

    if logo_part_index.is_none() {
        return Err(Error::InvalidFormat(
            "MTK logo image has no 'logo' partition".into(),
        ));
    }

    let trailer = if offset < data.len() {
        data[offset..].to_vec()
    } else {
        Vec::new()
    };
    let meta = LogoMetadata {
        variant: "mkimg_part".into(),
        original_ext,
        header_size: PART_HEADER_SIZE as u32,
        header_hex: None,
        chunks: logo_chunks_meta,
        parts: parts_meta,
        logo_part_index,
        trailer_file: if trailer.is_empty() {
            None
        } else {
            Some("trailer.bin".into())
        },
    };
    Ok(ParsedLogo {
        meta,
        chunk_raws: logo_chunk_raws,
        chunk_zblobs: logo_chunk_zblobs,
        part_datas,
        trailer,
    })
}

fn score_candidate_dim(data: &[u8], w: usize, h: usize) -> f64 {
    let stride = w * 4;
    let mut diff: u64 = 0;
    let mut samples: u64 = 0;
    let step_y = (h / 120).max(1);
    let mut y = 0usize;
    while y + 1 < h {
        let r1 = &data[y * stride..(y + 1) * stride];
        let r2 = &data[(y + 1) * stride..(y + 2) * stride];
        for x in (0..stride).step_by(4) {
            diff += (r1[x] as i32 - r2[x] as i32).unsigned_abs() as u64;
            diff += (r1[x + 1] as i32 - r2[x + 1] as i32).unsigned_abs() as u64;
            diff += (r1[x + 2] as i32 - r2[x + 2] as i32).unsigned_abs() as u64;
            samples += 3;
        }
        y += step_y;
    }
    if samples == 0 {
        f64::MAX
    } else {
        diff as f64 / samples as f64
    }
}

fn byte_diversity(data: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut count = 0usize;
    for &b in data.iter().step_by(16) {
        if !seen[b as usize] {
            seen[b as usize] = true;
            count += 1;
        }
    }
    count
}

fn candidate_dims_for_size(byte_len: usize) -> Vec<(usize, usize)> {
    if !byte_len.is_multiple_of(4) {
        return Vec::new();
    }
    let px = byte_len / 4;
    if px < 192 {
        return Vec::new();
    }
    let (min_w, min_h, max_w, max_h) = if px >= 360 * 360 {
        (360, 360, 2160, 3840)
    } else if px >= 240 {
        (19, 12, 1440, 3200)
    } else {
        (8, 4, 1440, 3200)
    };
    let mut cands = Vec::new();
    for w in min_w..=px.min(max_w) {
        if !px.is_multiple_of(w) {
            continue;
        }
        let h = px / w;
        if h >= min_h && h <= max_h {
            cands.push((w, h));
        }
    }
    if cands.is_empty() {
        for w in 8..=px.min(max_w) {
            if px.is_multiple_of(w) {
                let h = px / w;
                if h >= 4 && h <= max_h {
                    cands.push((w, h));
                    break;
                }
            }
        }
    }
    cands
}

fn detect_logo_dimensions(chunk_raws: &[Vec<u8>]) -> Vec<Option<(u32, u32)>> {
    let mut by_size: HashMap<usize, Vec<&[u8]>> = HashMap::new();
    for raw in chunk_raws {
        by_size.entry(raw.len()).or_default().push(raw.as_slice());
    }
    let mut group_default: HashMap<usize, Option<(u32, u32)>> =
        HashMap::with_capacity(by_size.len());
    for (&sz, group) in &by_size {
        let cands = candidate_dims_for_size(sz);
        if cands.is_empty() {
            group_default.insert(sz, None);
            continue;
        }
        if cands.len() == 1 {
            group_default.insert(sz, Some((cands[0].0 as u32, cands[0].1 as u32)));
            continue;
        }
        // Group consensus: every chunk of the same byte size shares one frame
        // geometry. Vote across non-blank samples (using normalized row-delta
        // score) so a few symmetric frames cannot flip the whole group (e.g.
        // 2160x1200 vs 1080x2400).
        let active: Vec<&[u8]> = group
            .iter()
            .copied()
            .filter(|d| byte_diversity(d) > 1)
            .collect();
        let samples = if active.is_empty() {
            group.as_slice()
        } else {
            active.as_slice()
        };
        let per_sample: Vec<(Option<usize>, Vec<f64>)> = samples
            .par_iter()
            .map(|sample| {
                let mut scores = Vec::with_capacity(cands.len());
                let mut sample_best: Option<(f64, usize)> = None;
                for (i, &(w, h)) in cands.iter().enumerate() {
                    let s = score_candidate_dim(sample, w, h);
                    scores.push(s);
                    if sample_best.is_none_or(|(bs, _)| s < bs) {
                        sample_best = Some((s, i));
                    }
                }
                (sample_best.map(|(_, i)| i), scores)
            })
            .collect();
        let mut votes = vec![0usize; cands.len()];
        let mut total_scores = vec![0.0f64; cands.len()];
        for (winner, scores) in per_sample {
            for (i, s) in scores.into_iter().enumerate() {
                total_scores[i] += s;
            }
            if let Some(idx) = winner {
                votes[idx] += 1;
            }
        }
        let mut best: Option<(usize, f64, usize, usize)> = None;
        for (i, &(w, h)) in cands.iter().enumerate() {
            let v = votes[i];
            let sum = total_scores[i];
            if best.is_none_or(|(bv, bsum, _, _)| v > bv || (v == bv && sum < bsum)) {
                best = Some((v, sum, w, h));
            }
        }
        group_default.insert(sz, best.map(|(_, _, w, h)| (w as u32, h as u32)));
    }

    // Detect 1-row fill lines whose pixel count equals the width of a
    // multi-row asset in the same logo (e.g. a 224x1 line next to 224x12 waves).
    let detected_widths: Vec<u32> = group_default
        .values()
        .flatten()
        .filter(|&&(w, h)| h > 1 && w >= 64)
        .map(|&(w, _)| w)
        .collect();
    for (&sz, dim) in &mut group_default {
        if !sz.is_multiple_of(4) {
            continue;
        }
        let px = sz / 4;
        if let Some(&w) = detected_widths.iter().find(|&&w| w as usize == px) {
            *dim = Some((w, 1));
        }
    }

    chunk_raws.iter().map(|raw| group_default[&raw.len()]).collect()
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(tag);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

fn encode_bgra_png(bgra: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    let expected = w * h * 4;
    if bgra.len() != expected {
        return Err(Error::InvalidFormat(format!(
            "BGRA length {} does not match {width}x{height} ({expected} bytes)",
            bgra.len()
        )));
    }
    let mut raw_scanlines = Vec::with_capacity(h * (1 + w * 4));
    for y in 0..h {
        raw_scanlines.push(0); // filter: None
        let row = &bgra[y * w * 4..(y + 1) * w * 4];
        for px in row.as_chunks::<4>().0 {
            raw_scanlines.push(px[2]); // R
            raw_scanlines.push(px[1]); // G
            raw_scanlines.push(px[0]); // B
            raw_scanlines.push(px[3]); // A
        }
    }
    let idat = compress_zlib(&raw_scanlines, Compression::fast())?;
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    let mut png = Vec::with_capacity(8 + 25 + 12 + idat.len() + 12);
    png.extend_from_slice(&PNG_SIG);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let (a, b, c) = (i32::from(a), i32::from(b), i32::from(c));
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn decode_png_to_bgra(png: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    if png.len() < 8 || png[..8] != PNG_SIG {
        return Err(Error::InvalidFormat("invalid PNG signature".into()));
    }
    let mut pos = 8usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut plte: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let tag = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| Error::InvalidFormat("PNG chunk length overflow".into()))?;
        if data_end + 4 > png.len() {
            return Err(Error::InvalidFormat("truncated PNG chunk".into()));
        }
        let chunk_data = &png[data_start..data_end];
        match tag {
            b"IHDR" => {
                if chunk_data.len() != 13 {
                    return Err(Error::InvalidFormat("invalid PNG IHDR length".into()));
                }
                width = u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]) as usize;
                height = u32::from_be_bytes([
                    chunk_data[4],
                    chunk_data[5],
                    chunk_data[6],
                    chunk_data[7],
                ]) as usize;
                bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                let interlace = chunk_data[12];
                if interlace != 0 {
                    return Err(Error::InvalidFormat(
                        "interlaced PNG is not supported; please re-save as non-interlaced".into(),
                    ));
                }
                let valid = matches!(
                    (color_type, bit_depth),
                    (0, 1 | 2 | 4 | 8 | 16)
                        | (2, 8 | 16)
                        | (3, 1 | 2 | 4 | 8)
                        | (4, 8 | 16)
                        | (6, 8 | 16)
                );
                if !valid {
                    return Err(Error::InvalidFormat(format!(
                        "unsupported PNG (depth={bit_depth}, color_type={color_type})"
                    )));
                }
            }
            b"PLTE" => {
                if !chunk_data.len().is_multiple_of(3) {
                    return Err(Error::InvalidFormat("invalid PNG PLTE length".into()));
                }
                plte.clear();
                for rgb in chunk_data.as_chunks::<3>().0 {
                    plte.push(*rgb);
                }
            }
            b"tRNS" => {
                trns = chunk_data.to_vec();
            }
            b"IDAT" => idat.extend_from_slice(chunk_data),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if width == 0 || height == 0 || idat.is_empty() {
        return Err(Error::InvalidFormat("PNG missing IHDR or IDAT".into()));
    }
    if color_type == 3 && plte.is_empty() {
        return Err(Error::InvalidFormat(
            "indexed PNG is missing PLTE palette chunk".into(),
        ));
    }

    if color_type != 6 || bit_depth != 8 {
        let mode = match color_type {
            0 => "grayscale",
            2 => "RGB",
            3 => "indexed/palette",
            4 => "grayscale+alpha",
            6 => "RGBA",
            _ => "unknown",
        };
        tracing::info!(
            color_mode = mode,
            bit_depth,
            width,
            height,
            "auto-converting PNG to 8-bit BGRA"
        );
    }

    let channels: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => unreachable!(),
    };
    let bits_per_pixel = channels * usize::from(bit_depth);
    let filter_bpp = bits_per_pixel.div_ceil(8).max(1);
    let stride = (width * bits_per_pixel).div_ceil(8);
    let raw = decompress_zlib(&idat)?;
    if raw.len() != height * (1 + stride) {
        return Err(Error::InvalidFormat(format!(
            "unexpected PNG scanline length {} (expected {})",
            raw.len(),
            height * (1 + stride)
        )));
    }

    let read_packed = |row: &[u8], x: usize, depth: u8| -> u8 {
        let d = usize::from(depth);
        let ppb = 8 / d;
        let byte = row[x / ppb];
        let shift = (ppb - 1 - (x % ppb)) * d;
        let mask = (1u8 << d) - 1;
        (byte >> shift) & mask
    };
    let scale_gray = |v: u8, depth: u8| -> u8 {
        match depth {
            1 => if v != 0 { 255 } else { 0 },
            2 => v * 85,
            4 => v * 17,
            _ => v,
        }
    };

    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut bgra = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        let row = &raw[y * (1 + stride)..(y + 1) * (1 + stride)];
        let filter = row[0];
        let src = &row[1..];
        for i in 0..stride {
            let left = if i >= filter_bpp { cur[i - filter_bpp] } else { 0 };
            let up = prev[i];
            let up_left = if i >= filter_bpp {
                prev[i - filter_bpp]
            } else {
                0
            };
            cur[i] = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(left),
                2 => src[i].wrapping_add(up),
                3 => src[i].wrapping_add((((u16::from(left)) + (u16::from(up))) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(left, up, up_left)),
                other => {
                    return Err(Error::InvalidFormat(format!(
                        "unsupported PNG scanline filter {other}"
                    )));
                }
            };
        }

        match (color_type, bit_depth) {
            (6, 8) => {
                for px in cur.as_chunks::<4>().0 {
                    bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
                }
            }
            (6, 16) => {
                for px in cur.as_chunks::<8>().0 {
                    bgra.extend_from_slice(&[px[4], px[2], px[0], px[6]]);
                }
            }
            (2, 8) => {
                let key = if trns.len() >= 6 {
                    Some((trns[1], trns[3], trns[5]))
                } else {
                    None
                };
                for px in cur.as_chunks::<3>().0 {
                    let a = if key == Some((px[0], px[1], px[2])) {
                        0
                    } else {
                        255
                    };
                    bgra.extend_from_slice(&[px[2], px[1], px[0], a]);
                }
            }
            (2, 16) => {
                let key = if trns.len() >= 6 {
                    Some((
                        u16::from_be_bytes([trns[0], trns[1]]),
                        u16::from_be_bytes([trns[2], trns[3]]),
                        u16::from_be_bytes([trns[4], trns[5]]),
                    ))
                } else {
                    None
                };
                for px in cur.as_chunks::<6>().0 {
                    let r16 = u16::from_be_bytes([px[0], px[1]]);
                    let g16 = u16::from_be_bytes([px[2], px[3]]);
                    let b16 = u16::from_be_bytes([px[4], px[5]]);
                    let a = if key == Some((r16, g16, b16)) { 0 } else { 255 };
                    bgra.extend_from_slice(&[px[4], px[2], px[0], a]);
                }
            }
            (4, 8) => {
                for px in cur.as_chunks::<2>().0 {
                    let g = px[0];
                    bgra.extend_from_slice(&[g, g, g, px[1]]);
                }
            }
            (4, 16) => {
                for px in cur.as_chunks::<4>().0 {
                    let g = px[0];
                    bgra.extend_from_slice(&[g, g, g, px[2]]);
                }
            }
            (0, 8) => {
                let key = if trns.len() >= 2 { Some(trns[1]) } else { None };
                for &g in &cur {
                    let a = if key == Some(g) { 0 } else { 255 };
                    bgra.extend_from_slice(&[g, g, g, a]);
                }
            }
            (0, 16) => {
                let key = if trns.len() >= 2 {
                    Some(u16::from_be_bytes([trns[0], trns[1]]))
                } else {
                    None
                };
                for px in cur.as_chunks::<2>().0 {
                    let g16 = u16::from_be_bytes([px[0], px[1]]);
                    let g = px[0];
                    let a = if key == Some(g16) { 0 } else { 255 };
                    bgra.extend_from_slice(&[g, g, g, a]);
                }
            }
            (0, d @ (1 | 2 | 4)) => {
                let key = if trns.len() >= 2 {
                    Some(trns[1])
                } else {
                    None
                };
                for x in 0..width {
                    let v = read_packed(&cur, x, d);
                    let g = scale_gray(v, d);
                    let a = if key == Some(v) { 0 } else { 255 };
                    bgra.extend_from_slice(&[g, g, g, a]);
                }
            }
            (3, d @ (1 | 2 | 4 | 8)) => {
                for x in 0..width {
                    let idx = if d == 8 {
                        cur[x] as usize
                    } else {
                        read_packed(&cur, x, d) as usize
                    };
                    let rgb = plte.get(idx).copied().ok_or_else(|| {
                        Error::InvalidFormat(format!(
                            "indexed PNG palette index {idx} out of bounds ({})",
                            plte.len()
                        ))
                    })?;
                    let a = trns.get(idx).copied().unwrap_or(255);
                    bgra.extend_from_slice(&[rgb[2], rgb[1], rgb[0], a]);
                }
            }
            _ => unreachable!(),
        }
        prev.copy_from_slice(&cur);
    }
    Ok((bgra, width as u32, height as u32))
}

fn build_chunk_payload(chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    let count = chunks.len() as u32;
    let start = 8usize
        .checked_add(chunks.len() * 4)
        .ok_or_else(|| Error::InvalidFormat("logo offset map overflow".into()))?;
    let total_size = chunks.iter().try_fold(start, |acc, c| {
        acc.checked_add(c.len())
            .ok_or_else(|| Error::InvalidFormat("logo payload size overflow".into()))
    })?;
    if total_size > u32::MAX as usize {
        return Err(Error::InvalidFormat("logo payload exceeds 4 GiB".into()));
    }
    let mut out = vec![0u8; total_size];
    out[0..4].copy_from_slice(&count.to_le_bytes());
    out[4..8].copy_from_slice(&(total_size as u32).to_le_bytes());
    let mut pos = start;
    for (i, chunk) in chunks.iter().enumerate() {
        out[8 + i * 4..12 + i * 4].copy_from_slice(&(pos as u32).to_le_bytes());
        out[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }
    Ok(out)
}

fn set_part_data_size(header_hex: &str, new_size: u32) -> Result<Vec<u8>> {
    let mut header = hex_decode(header_hex)?;
    if header.len() < PART_HEADER_SIZE {
        return Err(Error::InvalidFormat(format!(
            "invalid stored logo part header size {}",
            header.len()
        )));
    }
    header[4..8].copy_from_slice(&new_size.to_le_bytes());
    if read_u32_le(&header, 48) != u32::MAX {
        header[72..76].copy_from_slice(&0u32.to_le_bytes());
    }
    Ok(header)
}

fn meta_to_json(meta: &LogoMetadata) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("format".into(), JsonValue::String("mtk_logo".into()));
    root.insert("variant".into(), JsonValue::String(meta.variant.clone()));
    root.insert(
        "original_ext".into(),
        JsonValue::String(meta.original_ext.clone()),
    );
    root.insert(
        "header_size".into(),
        JsonValue::Number(u64::from(meta.header_size)),
    );
    root.insert(
        "header_hex".into(),
        match &meta.header_hex {
            Some(h) => JsonValue::String(h.clone()),
            None => JsonValue::Null,
        },
    );
    root.insert(
        "logo_part_index".into(),
        match meta.logo_part_index {
            Some(i) => JsonValue::Number(i as u64),
            None => JsonValue::Null,
        },
    );
    root.insert(
        "trailer_file".into(),
        match &meta.trailer_file {
            Some(t) => JsonValue::String(t.clone()),
            None => JsonValue::Null,
        },
    );

    let chunks = meta
        .chunks
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("index".into(), JsonValue::Number(u64::from(c.index)));
            m.insert("file".into(), JsonValue::String(c.file.clone()));
            m.insert("z_file".into(), JsonValue::String(c.z_file.clone()));
            m.insert(
                "exported_sha256".into(),
                JsonValue::String(c.exported_sha256.clone()),
            );
            m.insert("offset".into(), JsonValue::Number(u64::from(c.offset)));
            m.insert(
                "compressed_size".into(),
                JsonValue::Number(u64::from(c.compressed_size)),
            );
            m.insert(
                "uncompressed_size".into(),
                JsonValue::Number(c.uncompressed_size),
            );
            m.insert(
                "width".into(),
                match c.width {
                    Some(w) => JsonValue::Number(u64::from(w)),
                    None => JsonValue::Null,
                },
            );
            m.insert(
                "height".into(),
                match c.height {
                    Some(h) => JsonValue::Number(u64::from(h)),
                    None => JsonValue::Null,
                },
            );
            JsonValue::Object(m)
        })
        .collect();
    root.insert("chunks".into(), JsonValue::Array(chunks));

    let parts = meta
        .parts
        .iter()
        .map(|p| {
            let mut m = BTreeMap::new();
            m.insert("index".into(), JsonValue::Number(p.index as u64));
            m.insert("name".into(), JsonValue::String(p.name.clone()));
            m.insert("data_size".into(), JsonValue::Number(p.data_size));
            m.insert(
                "align_size".into(),
                JsonValue::Number(u64::from(p.align_size)),
            );
            m.insert(
                "image_type".into(),
                JsonValue::Number(u64::from(p.image_type)),
            );
            m.insert(
                "is_list_end".into(),
                JsonValue::Number(u64::from(p.is_list_end)),
            );
            m.insert("header_hex".into(), JsonValue::String(p.header_hex.clone()));
            m.insert(
                "part_file".into(),
                match &p.part_file {
                    Some(f) => JsonValue::String(f.clone()),
                    None => JsonValue::Null,
                },
            );
            JsonValue::Object(m)
        })
        .collect();
    root.insert("parts".into(), JsonValue::Array(parts));
    JsonValue::Object(root)
}

fn json_req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| Error::InvalidFormat(format!("logo.json missing string field '{key}'")))
}

fn json_req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| Error::InvalidFormat(format!("logo.json missing numeric field '{key}'")))
}

fn json_opt_str(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    obj.get(key).and_then(JsonValue::as_str).map(String::from)
}

fn json_opt_u32(obj: &BTreeMap<String, JsonValue>, key: &str) -> Option<u32> {
    obj.get(key).and_then(JsonValue::as_u64).map(|v| v as u32)
}

fn meta_from_json(text: &str) -> Result<LogoMetadata> {
    let val = JsonValue::parse(text)?;
    let root = val
        .as_object()
        .ok_or_else(|| Error::InvalidFormat("logo.json root must be an object".into()))?;
    let variant = json_req_str(root, "variant")?.to_string();
    let original_ext = json_opt_str(root, "original_ext").unwrap_or_else(|| "bin".into());
    let header_size = json_req_u64(root, "header_size")? as u32;
    let header_hex = json_opt_str(root, "header_hex");
    let logo_part_index = root
        .get("logo_part_index")
        .and_then(JsonValue::as_u64)
        .map(|v| v as usize);
    let trailer_file = json_opt_str(root, "trailer_file");

    let chunks_arr = root
        .get("chunks")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::InvalidFormat("logo.json missing 'chunks' array".into()))?;
    let mut chunks = Vec::with_capacity(chunks_arr.len());
    for item in chunks_arr {
        let obj = item
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("logo.json chunk entry must be an object".into()))?;
        chunks.push(LogoChunkMeta {
            index: json_req_u64(obj, "index")? as u32,
            file: json_req_str(obj, "file")?.to_string(),
            z_file: json_req_str(obj, "z_file")?.to_string(),
            exported_sha256: json_req_str(obj, "exported_sha256")?.to_string(),
            offset: json_req_u64(obj, "offset")? as u32,
            compressed_size: json_req_u64(obj, "compressed_size")? as u32,
            uncompressed_size: json_req_u64(obj, "uncompressed_size")?,
            width: json_opt_u32(obj, "width"),
            height: json_opt_u32(obj, "height"),
        });
    }

    let parts_arr = root
        .get("parts")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::InvalidFormat("logo.json missing 'parts' array".into()))?;
    let mut parts = Vec::with_capacity(parts_arr.len());
    for item in parts_arr {
        let obj = item
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("logo.json part entry must be an object".into()))?;
        parts.push(LogoPartMeta {
            index: json_req_u64(obj, "index")? as usize,
            name: json_req_str(obj, "name")?.to_string(),
            data_size: json_req_u64(obj, "data_size")?,
            align_size: json_req_u64(obj, "align_size")? as u32,
            image_type: json_req_u64(obj, "image_type")? as u32,
            is_list_end: json_req_u64(obj, "is_list_end")? as u32,
            header_hex: json_req_str(obj, "header_hex")?.to_string(),
            part_file: json_opt_str(obj, "part_file"),
        });
    }

    Ok(LogoMetadata {
        variant,
        original_ext,
        header_size,
        header_hex,
        chunks,
        parts,
        logo_part_index,
        trailer_file,
    })
}

/// Read `original_ext` (e.g. `"bin"` or `"img"`) from `<config_dir>/logo.json`.
pub fn read_logo_original_ext(config_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(config_dir.join("logo.json")).ok()?;
    let val = JsonValue::parse(&text).ok()?;
    val.as_object()
        .and_then(|o| o.get("original_ext"))
        .and_then(JsonValue::as_str)
        .map(String::from)
}

/// Unpack a MediaTek `logo.bin` / `logo.img` into `extracted_dir` (PNG chunks)
/// and `config_dir` (`logo.json`, `orig_z/*.zlib`, `parts/*.bin`, `trailer.bin`).
pub fn unpack_logo(
    image_path: &Path,
    extracted_dir: &Path,
    config_dir: &Path,
) -> Result<LogoUnpackReport> {
    let start = Instant::now();
    let data = fs::read(image_path)?;
    let original_ext = image_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin")
        .to_string();
    let mut parsed = parse_logo_bytes(&data, original_ext)?;

    let orig_z_dir = config_dir.join("orig_z");
    fs::create_dir_all(extracted_dir)?;
    fs::create_dir_all(&orig_z_dir)?;

    let dims = detect_logo_dimensions(&parsed.chunk_raws);
    let results = parsed
        .chunk_raws
        .par_iter()
        .zip(parsed.chunk_zblobs.par_iter())
        .enumerate()
        .map(|(i, (raw, zblob))| {
            let z_rel = format!("orig_z/chunk_{i:02}.zlib");
            fs::write(config_dir.join(&z_rel), zblob)?;
            if let Some((w, h)) = dims[i] {
                let png = encode_bgra_png(raw, w, h)?;
                let file = format!("chunk_{i:02}.png");
                let out_path = extracted_dir.join(&file);
                fs::write(&out_path, &png)?;
                let sha = sha256_file_hex(&out_path)?;
                Ok((file, z_rel, sha, Some((w, h))))
            } else {
                let file = format!("chunk_{i:02}.bgra");
                let out_path = extracted_dir.join(&file);
                fs::write(&out_path, raw)?;
                let sha = sha256_file_hex(&out_path)?;
                Ok((file, z_rel, sha, None))
            }
        })
        .collect::<Result<Vec<_>>>()?;

    let mut png_count = 0usize;
    for (i, (file, z_rel, sha, dim)) in results.into_iter().enumerate() {
        parsed.meta.chunks[i].file = file;
        parsed.meta.chunks[i].z_file = z_rel;
        parsed.meta.chunks[i].exported_sha256 = sha;
        if let Some((w, h)) = dim {
            parsed.meta.chunks[i].width = Some(w);
            parsed.meta.chunks[i].height = Some(h);
            png_count += 1;
        }
    }

    if let Some(trailer_rel) = &parsed.meta.trailer_file {
        fs::write(config_dir.join(trailer_rel), &parsed.trailer)?;
    }

    if parsed.meta.variant == "mkimg_part" {
        for (idx, part) in parsed.meta.parts.iter().enumerate() {
            if let Some(part_rel) = &part.part_file {
                let full_path = config_dir.join(part_rel);
                if let Some(parent) = full_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&full_path, &parsed.part_datas[idx])?;
            }
        }
    }

    let meta_json = meta_to_json(&parsed.meta).to_pretty_string();
    fs::write(config_dir.join("logo.json"), meta_json)?;

    Ok(LogoUnpackReport {
        variant: parsed.meta.variant,
        chunk_count: parsed.meta.chunks.len(),
        png_count,
        part_count: parsed.meta.parts.len(),
        elapsed: start.elapsed(),
    })
}

/// Repack `extracted_dir` + `config_dir` back into a MediaTek logo image.
///
/// Unmodified chunks reuse their stored `orig_z/chunk_XX.zlib` blob verbatim,
/// guaranteeing an identical SHA-256 when no chunks were edited.
pub fn repack_logo(
    extracted_dir: &Path,
    config_dir: &Path,
    out_path: &Path,
) -> Result<LogoRepackReport> {
    let start = Instant::now();
    let meta_text = fs::read_to_string(config_dir.join("logo.json"))?;
    let meta = meta_from_json(&meta_text)?;

    let built = meta
        .chunks
        .par_iter()
        .map(|chunk| {
            let file_path = extracted_dir.join(&chunk.file);
            let cur_sha = sha256_file_hex(&file_path)?;
            let z_path = config_dir.join(&chunk.z_file);
            if cur_sha == chunk.exported_sha256 && z_path.is_file() {
                let blob = fs::read(&z_path)?;
                return Ok((blob, true));
            }
            let file_bytes = fs::read(&file_path)?;
            let raw = if file_bytes.starts_with(&PNG_SIG) {
                let (bgra, got_w, got_h) = decode_png_to_bgra(&file_bytes)?;
                if let (Some(exp_w), Some(exp_h)) = (chunk.width, chunk.height)
                    && (got_w != exp_w || got_h != exp_h)
                {
                    return Err(Error::InvalidFormat(format!(
                        "{} dimension mismatch: got {got_w}x{got_h}, expected {exp_w}x{exp_h}",
                        chunk.file
                    )));
                }
                bgra
            } else {
                file_bytes
            };
            if raw.len() != chunk.uncompressed_size as usize {
                return Err(Error::InvalidFormat(format!(
                    "{} raw size mismatch: got {} bytes, expected {} bytes",
                    chunk.file,
                    raw.len(),
                    chunk.uncompressed_size
                )));
            }
            let blob = compress_zlib(&raw, Compression::best())?;
            Ok((blob, false))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut reused_chunks = 0usize;
    let mut recompressed_chunks = 0usize;
    let mut zblobs = Vec::with_capacity(built.len());
    for (blob, reused) in built {
        if reused {
            reused_chunks += 1;
        } else {
            recompressed_chunks += 1;
        }
        zblobs.push(blob);
    }

    let payload = build_chunk_payload(&zblobs)?;
    let trailer = match &meta.trailer_file {
        Some(rel) => fs::read(config_dir.join(rel))?,
        None => Vec::new(),
    };

    let bytes = match meta.variant.as_str() {
        "flat" => {
            let header_hex = meta
                .header_hex
                .as_deref()
                .ok_or_else(|| Error::InvalidFormat("flat logo.json missing header_hex".into()))?;
            let header = hex_decode(header_hex)?;
            if header.len() != FLAT_HEADER_SIZE {
                return Err(Error::InvalidFormat(format!(
                    "invalid stored flat logo header length {}",
                    header.len()
                )));
            }
            let mut out = Vec::with_capacity(header.len() + payload.len() + trailer.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&payload);
            out.extend_from_slice(&trailer);
            out
        }
        "mkimg_part" => {
            let logo_part_index = meta.logo_part_index.ok_or_else(|| {
                Error::InvalidFormat("mkimg_part logo.json missing logo_part_index".into())
            })?;
            let mut out = Vec::new();
            for part in &meta.parts {
                if part.index == logo_part_index {
                    let header = set_part_data_size(&part.header_hex, payload.len() as u32)?;
                    out.extend_from_slice(&header);
                    out.extend_from_slice(&payload);
                    let align = u64::from(part.align_size.max(1));
                    let pad = align_up(payload.len() as u64, align) as usize - payload.len();
                    out.resize(out.len() + pad, 0);
                } else {
                    let rel = part.part_file.as_deref().ok_or_else(|| {
                        Error::InvalidFormat(format!("logo part {} missing part_file", part.index))
                    })?;
                    let data = fs::read(config_dir.join(rel))?;
                    let header = set_part_data_size(&part.header_hex, data.len() as u32)?;
                    out.extend_from_slice(&header);
                    out.extend_from_slice(&data);
                    let align = u64::from(part.align_size.max(1));
                    let pad = align_up(data.len() as u64, align) as usize - data.len();
                    out.resize(out.len() + pad, 0);
                }
            }
            out.extend_from_slice(&trailer);
            out
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported logo variant '{other}'"
            )));
        }
    };

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut writer = BufWriter::new(File::create(out_path)?);
    writer.write_all(&bytes)?;
    writer.flush()?;

    let has_certs = meta
        .parts
        .iter()
        .any(|p| p.name.to_ascii_lowercase().starts_with("cert"));
    let certs_may_be_invalid = has_certs && recompressed_chunks > 0;
    if certs_may_be_invalid {
        tracing::warn!(
            recompressed = recompressed_chunks,
            "logo chunks were edited; existing cert1/cert2 signatures will no longer match"
        );
    }

    Ok(LogoRepackReport {
        variant: meta.variant,
        out_path: out_path.to_path_buf(),
        size_bytes: bytes.len() as u64,
        chunk_count: meta.chunks.len(),
        reused_chunks,
        recompressed_chunks,
        certs_may_be_invalid,
        elapsed: start.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_work(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mkimg_part_png_roundtrip_bit_exact_and_edit() {
        let work = temp_work("opreker_logo_part_png");
        let w = 40usize;
        let h = 30usize;
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                bgra[off] = (x * 6) as u8;
                bgra[off + 1] = (y * 8) as u8;
                bgra[off + 2] = 200;
                bgra[off + 3] = 255;
            }
        }
        // Compress with Compression::fast() to prove repack reuses original zlib blob verbatim.
        let z0 = compress_zlib(&bgra, Compression::fast()).unwrap();
        let payload = build_chunk_payload(&[z0]).unwrap();

        let make_header = |name: &str, size: usize, image_type: u32, end: u32| {
            let mut hdr = vec![0xFFu8; 512];
            hdr[0..4].copy_from_slice(&MTK_PART_MAGIC.to_le_bytes());
            hdr[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            hdr[8..40].fill(0);
            hdr[8..8 + name.len()].copy_from_slice(name.as_bytes());
            hdr[48..52].copy_from_slice(&0x5889_1689u32.to_le_bytes());
            hdr[60..64].copy_from_slice(&image_type.to_le_bytes());
            hdr[64..68].copy_from_slice(&end.to_le_bytes());
            hdr[68..72].copy_from_slice(&16u32.to_le_bytes());
            hdr[72..76].copy_from_slice(&0u32.to_le_bytes());
            hdr
        };

        let cert = vec![0x5Au8; 40];
        let mut image = Vec::new();
        image.extend_from_slice(&make_header("logo", payload.len(), 0, 0));
        image.extend_from_slice(&payload);
        image.resize(align_up(image.len() as u64, 16) as usize, 0);
        image.extend_from_slice(&make_header("cert1", cert.len(), 0x0200_0000, 1));
        image.extend_from_slice(&cert);
        image.resize(align_up(image.len() as u64, 16) as usize, 0);

        let img_path = work.join("logo.bin");
        fs::write(&img_path, &image).unwrap();
        assert!(is_logo_image(&img_path));

        let orig_sha = sha256_file_hex(&img_path).unwrap();
        let extracted = work.join("extracted/logo");
        let config = work.join("config/logo");
        let report = unpack_logo(&img_path, &extracted, &config).unwrap();
        assert_eq!(report.variant, "mkimg_part");
        assert_eq!(report.chunk_count, 1);
        assert_eq!(report.png_count, 1);
        assert_eq!(report.part_count, 2);
        assert!(extracted.join("chunk_00.png").is_file());

        // No-edit repack must match original SHA-256 bit-for-bit.
        let repacked = work.join("repacked.bin");
        let rr = repack_logo(&extracted, &config, &repacked).unwrap();
        assert_eq!(rr.reused_chunks, 1);
        assert_eq!(rr.recompressed_chunks, 0);
        assert!(!rr.certs_may_be_invalid);
        assert_eq!(sha256_file_hex(&repacked).unwrap(), orig_sha);

        // Edit PNG and repack.
        let mut edited_bgra = bgra;
        edited_bgra[0] = 42;
        edited_bgra[2] = 99;
        let edited_png = encode_bgra_png(&edited_bgra, w as u32, h as u32).unwrap();
        fs::write(extracted.join("chunk_00.png"), edited_png).unwrap();

        let edited_out = work.join("edited.bin");
        let er = repack_logo(&extracted, &config, &edited_out).unwrap();
        assert_eq!(er.reused_chunks, 0);
        assert_eq!(er.recompressed_chunks, 1);
        assert!(er.certs_may_be_invalid);

        let parsed = parse_logo_bytes(&fs::read(&edited_out).unwrap(), "bin".into()).unwrap();
        assert_eq!(parsed.chunk_raws[0], edited_bgra);
        assert_eq!(parsed.part_datas[1], cert);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn flat_logo_roundtrip_bit_exact() {
        let work = temp_work("opreker_logo_flat");
        let mut header = vec![0u8; 512];
        header[8..12].copy_from_slice(b"LOGO");
        let chunk = vec![0x33u8; 64]; // too small for PNG -> .bgra fallback
        let z0 = compress_zlib(&chunk, Compression::default()).unwrap();
        let payload = build_chunk_payload(&[z0]).unwrap();
        let mut image = Vec::new();
        image.extend_from_slice(&header);
        image.extend_from_slice(&payload);
        image.extend_from_slice(&[0u8; 5]);

        let img_path = work.join("logo.img");
        fs::write(&img_path, &image).unwrap();
        assert!(is_logo_image(&img_path));

        let orig_sha = sha256_file_hex(&img_path).unwrap();
        let extracted = work.join("extracted/logo");
        let config = work.join("config/logo");
        unpack_logo(&img_path, &extracted, &config).unwrap();
        assert!(extracted.join("chunk_00.bgra").is_file());

        let repacked = work.join("repacked.img");
        repack_logo(&extracted, &config, &repacked).unwrap();
        assert_eq!(sha256_file_hex(&repacked).unwrap(), orig_sha);

        let _ = fs::remove_dir_all(&work);
    }
}
