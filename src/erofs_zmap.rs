//! Pure-Rust EROFS `z_erofs` VLE extent mapper and LZ4 block decompressor.
//!
//! Supports:
//! - `EROFS_INODE_FLAT_COMPRESSION_LEGACY` (layout `1`): 8-byte VLE indexes.
//! - `EROFS_INODE_FLAT_COMPRESSION` (layout `3`): compact 4B/2B VLE packs
//!   (including `Z_EROFS_ADVISE_COMPACTED_2B` and `lz4_0padding`).
//! - `PLAIN`, `HEAD1`, `NONHEAD`, and `CBLKCNT` multi-block pclusters (`BIG_PCLUSTER`).

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;

use crate::erofs::{ErofsSuperblock, ParsedInode};
use crate::{Error, Result};

pub const EROFS_INODE_FLAT_PLAIN: u16 = 0;
pub const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;
pub const EROFS_INODE_FLAT_INLINE: u16 = 2;
pub const EROFS_INODE_FLAT_COMPRESSION: u16 = 3;

const Z_EROFS_ADVISE_COMPACTED_2B: u16 = 0x0001;
const Z_EROFS_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
const Z_EROFS_ADVISE_BIG_PCLUSTER_2: u16 = 0x0004;

const Z_EROFS_VLE_CLUSTER_TYPE_PLAIN: u8 = 0;
const Z_EROFS_VLE_CLUSTER_TYPE_HEAD1: u8 = 1;
const Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD: u8 = 2;
const Z_EROFS_VLE_CLUSTER_TYPE_HEAD2: u8 = 3;

const Z_EROFS_VLE_DI_CLUSTER_TYPE_BITS: u32 = 2;
const Z_EROFS_VLE_DI_CLUSTER_TYPE_BIT: u32 = 0;
const Z_EROFS_VLE_DI_D0_CBLKCNT: u16 = 1 << 11;

const EROFS_FEATURE_INCOMPAT_ZERO_PADDING: u32 = 0x0000_0001;
const MAX_IN_MEMORY_COMPRESSED_SIZE: u64 = 512 * 1024 * 1024;
const MAX_PCLUSTER_DECOMP_SIZE: usize = 4 * 1024 * 1024;

/// One decoded logical cluster mapping returned by `z_erofs_map_blocks`.
#[derive(Debug, Clone, Copy)]
struct MappedExtent {
    /// Physical start offset in bytes within the EROFS image.
    pa: u64,
    /// Physical length in bytes (multiple of `block_size`).
    plen: u64,
    /// Logical start offset in bytes within the file.
    la: u64,
    /// Logical length in bytes.
    llen: u64,
    /// `true` if the pcluster is compressed (LZ4), `false` if stored plain.
    compressed: bool,
}

/// Reusable scratch buffers held per worker thread to avoid per-block allocations.
pub struct ZScratch {
    comp_buf: Vec<u8>,
    decomp_buf: Vec<u8>,
    raw_buf: Vec<u8>,
}

impl Default for ZScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl ZScratch {
    pub fn new() -> Self {
        Self {
            comp_buf: Vec::new(),
            decomp_buf: Vec::new(),
            raw_buf: Vec::new(),
        }
    }
}

struct ZMapHeader {
    /// Byte offset where the first extent index / compact pack begins.
    extent_base: u64,
    advise: u16,
    lcluster_bits: u32,
    lcluster_size: u64,
    compacted_4b_initial: u64,
    compacted_2b: u64,
    is_legacy: bool,
    zero_padding: bool,
}

/// Read an entire compressed EROFS regular file into a `Vec<u8>`.
pub(crate) fn read_compressed_file(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<Vec<u8>> {
    if inode.size > MAX_IN_MEMORY_COMPRESSED_SIZE {
        return Err(Error::InvalidFormat(format!(
            "compressed inode size {} exceeds in-memory limit {MAX_IN_MEMORY_COMPRESSED_SIZE}",
            inode.size
        )));
    }
    let cap = usize::try_from(inode.size)
        .map_err(|_| Error::InvalidFormat("compressed inode size exceeds usize".into()))?;
    let mut out = Vec::with_capacity(cap);
    let mut scratch = ZScratch::new();
    extract_compressed_to_writer(file, sb, inode_off, inode, &mut out, &mut scratch)?;
    Ok(out)
}

/// Stream a compressed EROFS regular file into `writer` using reusable `scratch` buffers.
pub(crate) fn extract_compressed_to_writer(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
    writer: &mut impl Write,
    scratch: &mut ZScratch,
) -> Result<u64> {
    if inode.size == 0 {
        return Ok(0);
    }
    let hdr = read_zmap_header(file, sb, inode_off, inode)?;
    let mut pos = 0u64;
    let file_size = inode.size;

    while pos < file_size {
        let ext = map_blocks(file, sb, &hdr, file_size, pos)?;
        let slice_start = pos.saturating_sub(ext.la) as usize;
        let remain_file = file_size - pos;
        let avail_logical = ext.llen.saturating_sub(pos - ext.la);
        let to_write = remain_file.min(avail_logical) as usize;

        if ext.plen > 0 {
            if scratch.comp_buf.len() < ext.plen as usize {
                scratch.comp_buf.resize(ext.plen as usize, 0);
            }
            let comp_slice = &mut scratch.comp_buf[..ext.plen as usize];
            file.read_exact_at(comp_slice, ext.pa)?;

            if !ext.compressed {
                let end = slice_start
                    .saturating_add(to_write)
                    .min(comp_slice.len());
                if slice_start >= end {
                    return Err(Error::InvalidFormat(format!(
                        "plain extent slice out of range at la={} (start={slice_start}, end={end}, plen={})",
                        ext.la, ext.plen
                    )));
                }
                writer.write_all(&comp_slice[slice_start..end])?;
                pos += (end - slice_start) as u64;
                continue;
            }

            let src = if hdr.zero_padding {
                let first_nz = comp_slice
                    .iter()
                    .position(|&b| b != 0)
                    .unwrap_or(comp_slice.len());
                &comp_slice[first_nz..]
            } else {
                comp_slice
            };

            let need_decomp = (slice_start.saturating_add(to_write)).max(
                usize::try_from(ext.llen).map_err(|_| {
                    Error::InvalidFormat(format!(
                        "pcluster decompressed length overflow at la={}",
                        ext.la
                    ))
                })?,
            );
            if need_decomp > MAX_PCLUSTER_DECOMP_SIZE {
                return Err(Error::InvalidFormat(format!(
                    "pcluster decompressed size {need_decomp} exceeds limit {MAX_PCLUSTER_DECOMP_SIZE} at la={}",
                    ext.la
                )));
            }
            if scratch.decomp_buf.len() < need_decomp {
                scratch.decomp_buf.resize(need_decomp, 0);
            }
            let written = lz4_flex::block::decompress_into(src, &mut scratch.decomp_buf)
                .map_err(|err| {
                    Error::InvalidFormat(format!(
                        "lz4 decompress failed at la={} pa={} plen={}: {err}",
                        ext.la, ext.pa, ext.plen
                    ))
                })?;
            let end = (slice_start + to_write).min(written);
            if slice_start >= end {
                return Err(Error::InvalidFormat(format!(
                    "short lz4 output at la={} (got {written}, need > {slice_start})",
                    ext.la
                )));
            }
            writer.write_all(&scratch.decomp_buf[slice_start..end])?;
            pos += (end - slice_start) as u64;
        } else {
            // Hole / zero-filled extent.
            if scratch.raw_buf.len() < to_write {
                scratch.raw_buf.resize(to_write, 0);
            } else {
                scratch.raw_buf[..to_write].fill(0);
            }
            writer.write_all(&scratch.raw_buf[..to_write])?;
            pos += to_write as u64;
        }
    }

    Ok(pos)
}

fn read_zmap_header(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<ZMapHeader> {
    let blkszbits = sb.block_size.trailing_zeros();
    let is_legacy = inode.layout == EROFS_INODE_FLAT_COMPRESSION_LEGACY;
    let base_hdr_off = (inode_off + inode.inode_size + inode.xattr_size + 7) & !7;
    let zero_padding = sb.feature_incompat & EROFS_FEATURE_INCOMPAT_ZERO_PADDING != 0;

    if is_legacy {
        let lcluster_size = 1u64
            .checked_shl(blkszbits)
            .ok_or_else(|| Error::InvalidFormat("invalid EROFS blkszbits for zmap".into()))?;
        return Ok(ZMapHeader {
            // Per mkfs.erofs Layout 1: 8B pad + 8B z_erofs_map_header before lcn 0.
            extent_base: base_hdr_off + 16,
            advise: 0,
            lcluster_bits: blkszbits,
            lcluster_size,
            compacted_4b_initial: 0,
            compacted_2b: 0,
            is_legacy: true,
            zero_padding,
        });
    }

    let mut hdr = [0u8; 8];
    file.read_exact_at(&mut hdr, base_hdr_off)?;
    let advise = u16::from_le_bytes([hdr[4], hdr[5]]);
    let algo_byte = hdr[6];
    let algo_head1 = algo_byte & 0x0f;
    let algo_head2 = (algo_byte >> 4) & 0x0f;
    if algo_head1 != 0 || algo_head2 != 0 {
        return Err(Error::InvalidFormat(format!(
            "unsupported EROFS compression algorithm (head1={algo_head1}, head2={algo_head2})"
        )));
    }
    let clusterbits = blkszbits + u32::from(hdr[7] & 0x07);
    let lcluster_size = 1u64
        .checked_shl(clusterbits)
        .ok_or_else(|| Error::InvalidFormat(format!("invalid z_erofs clusterbits={clusterbits}")))?;
    let extent_base = base_hdr_off + 8;
    let total_lclusters = inode.size.div_ceil(lcluster_size);

    let (compacted_4b_initial, compacted_2b) = if advise & Z_EROFS_ADVISE_COMPACTED_2B != 0 {
        let mut c4_init = (32 - (extent_base % 32)) / 4;
        if c4_init == 32 / 4 {
            c4_init = 0;
        }
        if c4_init > total_lclusters {
            c4_init = 0;
        }
        let c2b = (total_lclusters - c4_init) & !15u64;
        (c4_init, c2b)
    } else {
        (0, 0)
    };

    Ok(ZMapHeader {
        extent_base,
        advise,
        lcluster_bits: clusterbits,
        lcluster_size,
        compacted_4b_initial,
        compacted_2b,
        is_legacy: false,
        zero_padding,
    })
}

fn map_blocks(
    file: &File,
    sb: &ErofsSuperblock,
    hdr: &ZMapHeader,
    file_size: u64,
    pos: u64,
) -> Result<MappedExtent> {
    let blksz = u64::from(sb.block_size);
    let total_lclusters = file_size.div_ceil(hdr.lcluster_size);
    let start_lcn = pos / hdr.lcluster_size;
    let start_ofs = pos % hdr.lcluster_size;

    // Look back from start_lcn to find the HEAD cluster covering `pos`.
    let mut lcn = start_lcn;
    let head_type: u8;
    let head_ofs: u64;
    let head_blkaddr: u32;
    let mut cblkcnt: u32 = 1;

    loop {
        let (ltype, cofs_or_d0, blkaddr) = load_lcluster(file, hdr, lcn)?;
        match ltype {
            Z_EROFS_VLE_CLUSTER_TYPE_PLAIN
            | Z_EROFS_VLE_CLUSTER_TYPE_HEAD1
            | Z_EROFS_VLE_CLUSTER_TYPE_HEAD2 => {
                // If this head starts *after* pos on the initial lcn, step back one lcluster.
                if lcn == start_lcn && u64::from(cofs_or_d0) > start_ofs && lcn > 0 {
                    lcn -= 1;
                    continue;
                }
                head_type = ltype;
                head_ofs = u64::from(cofs_or_d0);
                head_blkaddr = blkaddr;
                // Check next lcluster for BIG_PCLUSTER CBLKCNT (compressed block count).
                if hdr.advise & (Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2) != 0
                    && lcn + 1 < total_lclusters
                    && let Ok((ntype, nd0, _)) = load_lcluster(file, hdr, lcn + 1)
                    && ntype == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD
                    && nd0 & Z_EROFS_VLE_DI_D0_CBLKCNT != 0
                {
                    cblkcnt = u32::from(nd0 & !Z_EROFS_VLE_DI_D0_CBLKCNT);
                }
                break;
            }
            Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD => {
                let d0 = if cofs_or_d0 & Z_EROFS_VLE_DI_D0_CBLKCNT != 0 {
                    1u64
                } else {
                    u64::from(cofs_or_d0).max(1)
                };
                if d0 > lcn {
                    return Err(Error::InvalidFormat(format!(
                        "invalid NONHEAD delta0={d0} at lcn={lcn}"
                    )));
                }
                lcn -= d0;
            }
            other => {
                return Err(Error::InvalidFormat(format!(
                    "unknown z_erofs lcluster type {other} at lcn={lcn}"
                )));
            }
        }
    }

    let la = lcn * hdr.lcluster_size + head_ofs;

    // Scan forward to find the next HEAD cluster (or EOF) to compute `llen`.
    let mut end_la = file_size;
    let mut scan = lcn + 1;
    while scan < total_lclusters {
        let (ntype, ncofs, _) = load_lcluster(file, hdr, scan)?;
        if matches!(
            ntype,
            Z_EROFS_VLE_CLUSTER_TYPE_PLAIN
                | Z_EROFS_VLE_CLUSTER_TYPE_HEAD1
                | Z_EROFS_VLE_CLUSTER_TYPE_HEAD2
        ) {
            end_la = (scan * hdr.lcluster_size + u64::from(ncofs)).min(file_size);
            break;
        }
        scan += 1;
    }

    let llen = end_la.saturating_sub(la).max(1);
    let compressed = head_type != Z_EROFS_VLE_CLUSTER_TYPE_PLAIN;
    let pa = u64::from(head_blkaddr) * blksz;
    let plen = if compressed {
        u64::from(cblkcnt.max(1)) * blksz
    } else {
        llen.div_ceil(blksz) * blksz
    };

    Ok(MappedExtent {
        pa,
        plen,
        la,
        llen,
        compressed,
    })
}

/// Returns `(lcluster_type, clusterofs_or_delta0, blkaddr)` for logical cluster `lcn`.
fn load_lcluster(file: &File, hdr: &ZMapHeader, lcn: u64) -> Result<(u8, u16, u32)> {
    if hdr.is_legacy {
        let off = hdr.extent_base + lcn * 8;
        let mut buf = [0u8; 8];
        file.read_exact_at(&mut buf, off)?;
        let advise = u16::from_le_bytes([buf[0], buf[1]]);
        let ltype = ((advise >> Z_EROFS_VLE_DI_CLUSTER_TYPE_BIT)
            & ((1 << Z_EROFS_VLE_DI_CLUSTER_TYPE_BITS) - 1)) as u8;
        if ltype == Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD {
            // For legacy NONHEAD, delta[0] lives in di_u (bytes 4..6).
            let delta0 = u16::from_le_bytes([buf[4], buf[5]]);
            return Ok((ltype, delta0, 0));
        }
        let clusterofs = u16::from_le_bytes([buf[2], buf[3]]);
        let blkaddr = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        return Ok((ltype, clusterofs, blkaddr));
    }

    if lcn < hdr.compacted_4b_initial {
        return load_compacted_4b(file, hdr.extent_base, lcn, hdr.lcluster_bits);
    }
    if lcn < hdr.compacted_4b_initial + hdr.compacted_2b {
        let base = hdr.extent_base + hdr.compacted_4b_initial * 4;
        return load_compacted_2b(file, base, lcn - hdr.compacted_4b_initial, hdr.lcluster_bits);
    }
    let base = hdr.extent_base + hdr.compacted_4b_initial * 4 + hdr.compacted_2b * 2;
    let rel = lcn - hdr.compacted_4b_initial - hdr.compacted_2b;
    load_compacted_4b(file, base, rel, hdr.lcluster_bits)
}

/// Decode one entry from a compacted 4-byte pack (8 bytes covering 2 lclusters:
/// two 16-bit `lo` entries followed by the pack's starting `u32 blkaddr`).
fn load_compacted_4b(
    file: &File,
    base: u64,
    rel_lcn: u64,
    lcluster_bits: u32,
) -> Result<(u8, u16, u32)> {
    let pack_idx = rel_lcn / 2;
    let in_pack = (rel_lcn % 2) as usize;
    let mut pack = [0u8; 8];
    file.read_exact_at(&mut pack, base + pack_idx * 8)?;
    let start_blkaddr = u32::from_le_bytes([pack[4], pack[5], pack[6], pack[7]]);
    decode_compact_entry(&pack[..4], 16, in_pack, start_blkaddr, lcluster_bits)
}

/// Decode one entry from a compacted 2-byte pack (32 bytes covering 16 lclusters).
fn load_compacted_2b(
    file: &File,
    base: u64,
    rel_lcn: u64,
    lcluster_bits: u32,
) -> Result<(u8, u16, u32)> {
    let pack_idx = rel_lcn / 16;
    let in_pack = (rel_lcn % 16) as usize;
    let mut pack = [0u8; 32];
    file.read_exact_at(&mut pack, base + pack_idx * 32)?;
    let start_blkaddr = u32::from_le_bytes([pack[28], pack[29], pack[30], pack[31]]);
    let encodebits = ((32 - 4) * 8) / 16; // 14 bits per entry
    decode_compact_entry(&pack[..28], encodebits, in_pack, start_blkaddr, lcluster_bits)
}

fn decode_compact_entry(
    bits_buf: &[u8],
    encodebits: usize,
    in_pack: usize,
    start_blkaddr: u32,
    lcluster_bits: u32,
) -> Result<(u8, u16, u32)> {
    if lcluster_bits >= encodebits as u32 || lcluster_bits >= 16 {
        return Err(Error::InvalidFormat(format!(
            "invalid compact z_erofs lcluster_bits={lcluster_bits} for encodebits={encodebits}"
        )));
    }
    // Extract `in_pack`-th `encodebits`-wide little-endian value from `bits_buf`.
    let read_val = |idx: usize| -> u16 {
        let bit_pos = idx * encodebits;
        let byte_pos = bit_pos / 8;
        let shift = bit_pos % 8;
        let mut raw = 0u32;
        for b in 0..3 {
            if let Some(&byte) = bits_buf.get(byte_pos + b) {
                raw |= u32::from(byte) << (b * 8);
            }
        }
        ((raw >> shift) & ((1u32 << encodebits) - 1)) as u16
    };

    let lo = read_val(in_pack);
    let ltype = (lo >> lcluster_bits) as u8;
    let val = lo & ((1u16 << lcluster_bits) - 1);

    // Per Linux fs/erofs/zmap.c, `start_blkaddr` is the blkaddr BEFORE this pack's first
    // HEAD/PLAIN cluster (so each HEAD/PLAIN in `0..=in_pack` increments it by 1).
    let mut blkaddr = start_blkaddr;
    if ltype != Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD {
        for prev in 0..=in_pack {
            let plo = read_val(prev);
            let ptype = (plo >> lcluster_bits) as u8;
            if ptype != Z_EROFS_VLE_CLUSTER_TYPE_NONHEAD {
                blkaddr = blkaddr.wrapping_add(1);
            }
        }
    }
    Ok((ltype, val, blkaddr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erofs::{read_inode, read_superblock};
    use std::path::Path;

    #[test]
    fn decode_x670_system_build_prop_matches_dump_erofs() {
        let img = Path::new(env!("CARGO_MANIFEST_DIR")).join("workspace/x670/system_a.img");
        if !img.is_file() {
            return;
        }
        let file = File::open(&img).unwrap();
        let sb = read_superblock(&file).unwrap();
        let (off, inode) = read_inode(&file, &sb, 659).unwrap();
        let data = read_compressed_file(&file, &sb, off, &inode).unwrap();
        assert_eq!(data.len(), inode.size as usize);
        let text = String::from_utf8_lossy(&data);
        assert!(text.starts_with("####################################\n# from generate-common-build-props"));
    }

    #[test]
    fn decode_x670_large_compressed_files_exact_match() {
        let img = Path::new(env!("CARGO_MANIFEST_DIR")).join("workspace/x670/system_a.img");
        if !img.is_file() {
            return;
        }
        let file = File::open(&img).unwrap();
        let sb = read_superblock(&file).unwrap();
        for (nid, expected_path) in [
            (659u64, "/system/build.prop"),
            (23757906u64, "/system/lib64/libandroid_runtime.so"),
            (14599296u64, "/system/framework/services.jar"),
        ] {
            let (off, inode) = read_inode(&file, &sb, nid).unwrap();
            let got = read_compressed_file(&file, &sb, off, &inode).unwrap();
            let want = std::process::Command::new("dump.erofs")
                .arg(format!("--path={expected_path}"))
                .arg("--cat")
                .arg(&img)
                .output()
                .unwrap();
            assert!(want.status.success(), "dump.erofs failed for {expected_path}");
            assert_eq!(got.len(), want.stdout.len(), "len mismatch for {expected_path}");
            assert_eq!(got, want.stdout, "content mismatch for {expected_path}");
        }
    }
}
