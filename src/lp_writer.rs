//! Fast pure-Rust Android `super.img` (LP v10.2) packer (`lpmake` replacement).
//!
//! Uses Linux `copy_file_range()` (instant CoW reflink on btrfs/xfs, zero-copy in kernel
//! space on ext4) and `rayon` parallel writes to disjoint output offsets — typically
//! 10–100x faster than single-threaded `lpmake`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::fs_utils::Sha256;
use crate::lp::{LP_METADATA_HEADER_MAGIC, LP_SECTOR_SIZE, LP_METADATA_GEOMETRY_MAGIC};
use crate::sparse::SPARSE_MAGIC;
use crate::{Error, Result};

const BLOCK_SIZE: u64 = 4096;
const ALIGN_BYTES: u64 = 1024 * 1024; // 1 MiB
const FIRST_LOGICAL_SECTOR: u64 = ALIGN_BYTES / LP_SECTOR_SIZE; // 2048
const GEOM_OFFSET: u64 = 4096;
const GEOM_BACKUP_OFFSET: u64 = 8192;
const META_BASE_OFFSET: u64 = 12288;
const GEOM_STRUCT_SIZE: usize = 52;
const HDR_V1_2_SIZE: usize = 256;
const LP_PARTITION_ATTR_READONLY: u32 = 0x1;
const LP_HEADER_FLAG_VIRTUAL_AB_DEVICE: u32 = 0x1;
const SPARSE_CHUNK_RAW: u16 = 0xCAC1;
const SPARSE_CHUNK_DONT_CARE: u16 = 0xCAC3;
const SPARSE_RAW_MAX_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB per chunk (fastboot friendly)

/// Configuration for [`pack_super`].
#[derive(Debug, Clone)]
pub struct PackSuperOptions {
    pub device_size: u64,
    pub super_name: String,
    pub metadata_max_size: u32,
    pub metadata_slots: u32,
    pub virtual_ab: bool,
    pub sparse: bool,
    pub include_empty_b: bool,
    pub groups: Vec<(String, u64)>,
    pub partitions: Vec<SuperPartSpec>,
    pub out_path: PathBuf,
}

/// One logical partition entry to pack into `super.img`.
#[derive(Debug, Clone)]
pub struct SuperPartSpec {
    pub name: String,
    pub group: String,
    pub image: Option<PathBuf>,
    pub size_bytes: u64,
    pub readonly: bool,
}

/// Summary returned after [`pack_super`].
#[derive(Debug, Clone)]
pub struct PackSuperReport {
    pub out_path: PathBuf,
    pub out_file_bytes: u64,
    pub used_bytes: u64,
    pub partition_count: usize,
    pub sparse_chunks: usize,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
struct PlacedPart {
    spec: SuperPartSpec,
    group_idx: u32,
    first_extent_idx: u32,
    num_extents: u32,
    start_byte: u64,
}

/// Build an Android `super.img` (LP v10.2) in pure Rust.
pub fn pack_super(opts: &PackSuperOptions) -> Result<PackSuperReport> {
    let start = Instant::now();
    if opts.device_size == 0 || !opts.device_size.is_multiple_of(BLOCK_SIZE) {
        return Err(Error::InvalidFormat(format!(
            "device_size ({}) must be a positive multiple of {BLOCK_SIZE}",
            opts.device_size
        )));
    }
    if opts.metadata_slots == 0 {
        return Err(Error::InvalidFormat("metadata_slots must be >= 1".into()));
    }

    // Build groups table: group[0] is always "default" with max_size=0.
    let mut groups: Vec<(String, u64)> = vec![("default".to_string(), 0)];
    if opts.groups.is_empty() {
        let max_group = opts.device_size.saturating_sub(2 * ALIGN_BYTES);
        groups.push(("main_a".to_string(), max_group));
        groups.push(("main_b".to_string(), max_group));
    } else {
        for (gname, gmax) in &opts.groups {
            if gname != "default" && !groups.iter().any(|(n, _)| n == gname) {
                groups.push((gname.clone(), *gmax));
            }
        }
    }

    // Expand partitions (optionally appending empty *_b slots for A/B).
    let mut parts_in = opts.partitions.clone();
    if opts.include_empty_b {
        let mut with_b = Vec::with_capacity(parts_in.len() * 2);
        let existing: std::collections::HashSet<String> =
            parts_in.iter().map(|p| p.name.clone()).collect();
        for p in parts_in {
            let b_name = p.name.strip_suffix("_a").map(|base| format!("{base}_b"));
            let b_group = if let Some(base) = p.group.strip_suffix("_a") {
                let candidate = format!("{base}_b");
                if groups.iter().any(|(n, _)| n == &candidate) {
                    candidate
                } else if groups.iter().any(|(n, _)| n == "main_b") {
                    "main_b".to_string()
                } else {
                    "default".to_string()
                }
            } else if groups.iter().any(|(n, _)| n == "main_b") {
                "main_b".to_string()
            } else {
                "default".to_string()
            };
            with_b.push(p);
            if let Some(bn) = b_name
                && !existing.contains(&bn)
            {
                with_b.push(SuperPartSpec {
                    name: bn,
                    group: b_group,
                    image: None,
                    size_bytes: 0,
                    readonly: true,
                });
            }
        }
        parts_in = with_b;
    }

    // Place extents at 1 MiB alignment starting at `first_logical_sector` (1 MiB).
    let mut cur_byte = FIRST_LOGICAL_SECTOR * LP_SECTOR_SIZE;
    let mut placed = Vec::with_capacity(parts_in.len());
    let mut extents: Vec<(u64, u64)> = Vec::new(); // (num_sectors, start_sector)
    let mut group_used: Vec<u64> = vec![0; groups.len()];

    for mut spec in parts_in {
        if let Some(ref img) = spec.image {
            let meta = fs::metadata(img)?;
            spec.size_bytes = meta.len();
            if !spec.size_bytes.is_multiple_of(LP_SECTOR_SIZE) {
                return Err(Error::InvalidFormat(format!(
                    "partition image {} size ({}) is not 512-byte aligned",
                    img.display(),
                    spec.size_bytes
                )));
            }
        }
        let group_idx = if spec.group.is_empty() || spec.group == "default" {
            0
        } else {
            groups
                .iter()
                .position(|(n, _)| n == &spec.group)
                .ok_or_else(|| {
                    Error::InvalidFormat(format!(
                        "partition '{}' references unknown group '{}'",
                        spec.name, spec.group
                    ))
                })?
        };
        let used = group_used[group_idx]
            .checked_add(spec.size_bytes)
            .ok_or_else(|| Error::InvalidFormat("group size overflow".into()))?;
        let group_max = groups[group_idx].1;
        if group_max > 0 && used > group_max {
            return Err(Error::InvalidFormat(format!(
                "group '{}' exceeded max_size ({used} > {group_max} bytes) adding partition '{}'",
                groups[group_idx].0, spec.name
            )));
        }
        group_used[group_idx] = used;

        let first_extent_idx = extents.len() as u32;
        let (num_extents, start_byte) = if spec.size_bytes > 0 {
            let start_b = cur_byte;
            let n_sec = spec.size_bytes / LP_SECTOR_SIZE;
            let s_sec = start_b / LP_SECTOR_SIZE;
            extents.push((n_sec, s_sec));
            let next = start_b
                .checked_add(spec.size_bytes)
                .ok_or_else(|| Error::InvalidFormat("super partition offset overflow".into()))?;
            cur_byte = checked_align_up(next, ALIGN_BYTES)?;
            (1u32, start_b)
        } else {
            (0u32, 0u64)
        };
        placed.push(PlacedPart {
            spec,
            group_idx: group_idx as u32,
            first_extent_idx,
            num_extents,
            start_byte,
        });
    }

    if cur_byte > opts.device_size {
        return Err(Error::InvalidFormat(format!(
            "total aligned partitions ({cur_byte} bytes) exceed super device_size ({} bytes)",
            opts.device_size
        )));
    }

    // Build LP geometry + v10.2 header + tables.
    let geom_block = build_geometry(opts.metadata_max_size, opts.metadata_slots, BLOCK_SIZE as u32);
    let tables = build_tables(
        &placed,
        &extents,
        &groups,
        &opts.super_name,
        opts.device_size,
    )?;
    let header_block = build_header_v1_2(
        &tables,
        placed.len() as u32,
        extents.len() as u32,
        groups.len() as u32,
        if opts.virtual_ab {
            LP_HEADER_FLAG_VIRTUAL_AB_DEVICE
        } else {
            0
        },
    );

    let mut meta_slot = Vec::with_capacity(opts.metadata_max_size as usize);
    meta_slot.extend_from_slice(&header_block);
    meta_slot.extend_from_slice(&tables);
    if meta_slot.len() > opts.metadata_max_size as usize {
        return Err(Error::InvalidFormat(format!(
            "LP metadata ({} bytes) exceeds metadata_max_size ({})",
            meta_slot.len(),
            opts.metadata_max_size
        )));
    }
    meta_slot.resize(opts.metadata_max_size as usize, 0);

    // Prepare metadata region (0 .. first 1 MiB) in memory: primary slots followed by backup slots.
    let single_slots_bytes = u64::from(opts.metadata_max_size)
        .checked_mul(u64::from(opts.metadata_slots))
        .ok_or_else(|| Error::InvalidFormat("LP metadata slot size overflow".into()))?;
    let total_slots_bytes = single_slots_bytes
        .checked_mul(2)
        .ok_or_else(|| Error::InvalidFormat("LP metadata total size overflow".into()))?;
    let meta_end = META_BASE_OFFSET
        .checked_add(total_slots_bytes)
        .ok_or_else(|| Error::InvalidFormat("LP metadata end offset overflow".into()))?;
    if meta_end > ALIGN_BYTES {
        return Err(Error::InvalidFormat(
            "LP primary + backup metadata slots exceed 1 MiB first_logical_sector".into(),
        ));
    }
    let meta_region_len = checked_align_up(meta_end, BLOCK_SIZE)?;
    let mut meta_region = vec![0u8; meta_region_len as usize];
    meta_region[GEOM_OFFSET as usize..GEOM_OFFSET as usize + geom_block.len()]
        .copy_from_slice(&geom_block);
    meta_region[GEOM_BACKUP_OFFSET as usize..GEOM_BACKUP_OFFSET as usize + geom_block.len()]
        .copy_from_slice(&geom_block);
    for slot in 0..opts.metadata_slots {
        let primary_off = META_BASE_OFFSET as usize + slot as usize * opts.metadata_max_size as usize;
        meta_region[primary_off..primary_off + meta_slot.len()].copy_from_slice(&meta_slot);
        let backup_off = META_BASE_OFFSET as usize
            + single_slots_bytes as usize
            + slot as usize * opts.metadata_max_size as usize;
        meta_region[backup_off..backup_off + meta_slot.len()].copy_from_slice(&meta_slot);
    }

    if let Some(parent) = opts.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let sparse_chunks = if opts.sparse {
        write_sparse_super(&opts.out_path, opts.device_size, &meta_region, &placed)?
    } else {
        write_raw_super(&opts.out_path, opts.device_size, &meta_region, &placed)?
    };

    let out_file_bytes = fs::metadata(&opts.out_path)?.len();
    Ok(PackSuperReport {
        out_path: opts.out_path.clone(),
        out_file_bytes,
        used_bytes: cur_byte,
        partition_count: placed.len(),
        sparse_chunks,
        elapsed: start.elapsed(),
    })
}

fn write_raw_super(
    out_path: &Path,
    device_size: u64,
    meta_region: &[u8],
    placed: &[PlacedPart],
) -> Result<usize> {
    let out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out_path)?;
    out.set_len(device_size)?;
    out.write_all_at(meta_region, 0)?;

    let copy_jobs: Vec<(&Path, u64, u64)> = placed
        .iter()
        .filter_map(|p| p.spec.image.as_deref().map(|img| (img, p.start_byte, p.spec.size_bytes)))
        .filter(|&(_, _, sz)| sz > 0)
        .collect();

    copy_jobs.par_iter().try_for_each(|&(img, dst_off, sz)| -> Result<()> {
        let src = File::open(img)?;
        copy_span_fast(&src, &out, 0, dst_off, sz)?;
        Ok(())
    })?;
    Ok(0)
}

#[derive(Clone, Copy)]
enum SparseOp<'a> {
    Meta,
    DontCare { blocks: u32 },
    RawSlice {
        img: &'a Path,
        src_off: u64,
        len: u64,
        blocks: u32,
        out_data_off: u64,
    },
}

fn write_sparse_super(
    out_path: &Path,
    device_size: u64,
    meta_region: &[u8],
    placed: &[PlacedPart],
) -> Result<usize> {
    // Plan all sparse chunks upfront so every RAW chunk has a disjoint output file offset!
    let mut ops: Vec<SparseOp<'_>> = Vec::new();
    let mut out_pos: u64 = 28; // sparse file header
    let mut logical_pos: u64 = 0;

    // Chunk 0: metadata region (covers offset 0 .. meta_region.len()).
    let meta_blocks = (meta_region.len() as u64 / BLOCK_SIZE) as u32;
    ops.push(SparseOp::Meta);
    out_pos += 12 + meta_region.len() as u64;
    logical_pos += meta_region.len() as u64;

    for p in placed {
        let Some(ref img) = p.spec.image else {
            continue;
        };
        if p.spec.size_bytes == 0 {
            continue;
        }
        if p.start_byte > logical_pos {
            let gap = p.start_byte - logical_pos;
            let gap_blocks = (gap / BLOCK_SIZE) as u32;
            if gap_blocks > 0 {
                ops.push(SparseOp::DontCare { blocks: gap_blocks });
                out_pos += 12;
                logical_pos += u64::from(gap_blocks) * BLOCK_SIZE;
            }
        }
        let mut src_off = 0u64;
        let mut rem = p.spec.size_bytes;
        while rem > 0 {
            let take = rem.min(SPARSE_RAW_MAX_BYTES);
            let padded_take = align_up(take, BLOCK_SIZE);
            let blocks = (padded_take / BLOCK_SIZE) as u32;
            ops.push(SparseOp::RawSlice {
                img: img.as_path(),
                src_off,
                len: take,
                blocks,
                out_data_off: out_pos + 12,
            });
            out_pos += 12 + padded_take;
            logical_pos += padded_take;
            src_off += take;
            rem -= take;
        }
    }

    if device_size > logical_pos {
        let tail_blocks = ((device_size - logical_pos) / BLOCK_SIZE) as u32;
        if tail_blocks > 0 {
            ops.push(SparseOp::DontCare { blocks: tail_blocks });
            out_pos += 12;
        }
    }

    let total_chunks = ops.len() as u32;
    let total_blocks = (device_size / BLOCK_SIZE) as u32;

    let out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(out_path)?;
    out.set_len(out_pos)?;

    // Write sparse file header (28 bytes).
    let mut sh = [0u8; 28];
    sh[0..4].copy_from_slice(&SPARSE_MAGIC.to_le_bytes());
    sh[4..6].copy_from_slice(&1u16.to_le_bytes()); // major_version
    sh[6..8].copy_from_slice(&0u16.to_le_bytes()); // minor_version
    sh[8..10].copy_from_slice(&28u16.to_le_bytes()); // file_hdr_sz
    sh[10..12].copy_from_slice(&12u16.to_le_bytes()); // chunk_hdr_sz
    sh[12..16].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    sh[16..20].copy_from_slice(&total_blocks.to_le_bytes());
    sh[20..24].copy_from_slice(&total_chunks.to_le_bytes());
    sh[24..28].copy_from_slice(&0u32.to_le_bytes()); // image_checksum
    out.write_all_at(&sh, 0)?;

    // Write all chunk headers sequentially into memory offsets, and collect parallel copy jobs.
    let mut hdr_pos = 28u64;
    let mut copy_jobs = Vec::new();
    for op in &ops {
        let mut ch = [0u8; 12];
        match *op {
            SparseOp::Meta => {
                let tsz = 12 + meta_region.len() as u32;
                ch[0..2].copy_from_slice(&SPARSE_CHUNK_RAW.to_le_bytes());
                ch[4..8].copy_from_slice(&meta_blocks.to_le_bytes());
                ch[8..12].copy_from_slice(&tsz.to_le_bytes());
                out.write_all_at(&ch, hdr_pos)?;
                out.write_all_at(meta_region, hdr_pos + 12)?;
                hdr_pos += u64::from(tsz);
            }
            SparseOp::DontCare { blocks } => {
                ch[0..2].copy_from_slice(&SPARSE_CHUNK_DONT_CARE.to_le_bytes());
                ch[4..8].copy_from_slice(&blocks.to_le_bytes());
                ch[8..12].copy_from_slice(&12u32.to_le_bytes());
                out.write_all_at(&ch, hdr_pos)?;
                hdr_pos += 12;
            }
            SparseOp::RawSlice {
                img,
                src_off,
                len,
                blocks,
                out_data_off,
            } => {
                let payload_sz = u64::from(blocks) * BLOCK_SIZE;
                let tsz = 12 + payload_sz as u32;
                ch[0..2].copy_from_slice(&SPARSE_CHUNK_RAW.to_le_bytes());
                ch[4..8].copy_from_slice(&blocks.to_le_bytes());
                ch[8..12].copy_from_slice(&tsz.to_le_bytes());
                out.write_all_at(&ch, hdr_pos)?;
                copy_jobs.push((img, src_off, out_data_off, len));
                hdr_pos += u64::from(tsz);
            }
        }
    }

    // Parallel zero-copy kernel `copy_file_range()` across all RAW chunks simultaneously!
    copy_jobs.par_iter().try_for_each(|&(img, src_off, dst_off, len)| -> Result<()> {
        let src = File::open(img)?;
        copy_span_fast(&src, &out, src_off, dst_off, len)?;
        Ok(())
    })?;

    Ok(total_chunks as usize)
}

fn copy_span_fast(src: &File, dst: &File, mut src_off: u64, mut dst_off: u64, mut remaining: u64) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        unsafe extern "C" {
            fn copy_file_range(
                fd_in: i32,
                off_in: *mut i64,
                fd_out: i32,
                off_out: *mut i64,
                len: usize,
                flags: u32,
            ) -> isize;
        }
        let fd_in = src.as_raw_fd();
        let fd_out = dst.as_raw_fd();
        while remaining > 0 {
            let mut off_in = src_off as i64;
            let mut off_out = dst_off as i64;
            let want = remaining.min(128 * 1024 * 1024) as usize;
            // SAFETY: both fds are open and valid; offset pointers reference initialized stack i64s.
            let n = unsafe { copy_file_range(fd_in, &mut off_in, fd_out, &mut off_out, want, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(38 | 18 | 22 | 95)) {
                    break; // fallback below
                }
                return Err(Error::Io(err));
            }
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "copy_file_range returned 0 early",
                )));
            }
            let n = n as u64;
            src_off += n;
            dst_off += n;
            remaining -= n;
        }
    }

    if remaining > 0 {
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        while remaining > 0 {
            let take = (remaining as usize).min(buf.len());
            src.read_exact_at(&mut buf[..take], src_off)?;
            dst.write_all_at(&buf[..take], dst_off)?;
            src_off += take as u64;
            dst_off += take as u64;
            remaining -= take as u64;
        }
    }
    Ok(())
}

fn build_geometry(metadata_max_size: u32, metadata_slot_count: u32, logical_block_size: u32) -> [u8; GEOM_STRUCT_SIZE] {
    let mut g = [0u8; GEOM_STRUCT_SIZE];
    g[0..4].copy_from_slice(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes());
    g[4..8].copy_from_slice(&(GEOM_STRUCT_SIZE as u32).to_le_bytes());
    // bytes 8..40: SHA-256 checksum with bytes 8..40 zeroed.
    g[40..44].copy_from_slice(&metadata_max_size.to_le_bytes());
    g[44..48].copy_from_slice(&metadata_slot_count.to_le_bytes());
    g[48..52].copy_from_slice(&logical_block_size.to_le_bytes());
    let sum = Sha256::digest(&g);
    g[8..40].copy_from_slice(&sum);
    g
}

fn build_tables(
    placed: &[PlacedPart],
    extents: &[(u64, u64)],
    groups: &[(String, u64)],
    super_name: &str,
    device_size: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    // 1. partitions (52 bytes each)
    for p in placed {
        let mut e = [0u8; 52];
        write_fixed_name(&mut e[0..36], &p.spec.name, "partition")?;
        let attrs = if p.spec.readonly { LP_PARTITION_ATTR_READONLY } else { 0 };
        e[36..40].copy_from_slice(&attrs.to_le_bytes());
        e[40..44].copy_from_slice(&p.first_extent_idx.to_le_bytes());
        e[44..48].copy_from_slice(&p.num_extents.to_le_bytes());
        e[48..52].copy_from_slice(&p.group_idx.to_le_bytes());
        out.extend_from_slice(&e);
    }
    // 2. extents (24 bytes each)
    for &(num_sectors, start_sector) in extents {
        let mut e = [0u8; 24];
        e[0..8].copy_from_slice(&num_sectors.to_le_bytes());
        e[8..12].copy_from_slice(&0u32.to_le_bytes()); // LP_TARGET_TYPE_LINEAR
        e[12..20].copy_from_slice(&start_sector.to_le_bytes());
        e[20..24].copy_from_slice(&0u32.to_le_bytes()); // target_source = dev[0]
        out.extend_from_slice(&e);
    }
    // 3. groups (48 bytes each)
    for (gname, gmax) in groups {
        let mut g = [0u8; 48];
        write_fixed_name(&mut g[0..36], gname, "group")?;
        g[36..40].copy_from_slice(&0u32.to_le_bytes()); // flags
        g[40..48].copy_from_slice(&gmax.to_le_bytes());
        out.extend_from_slice(&g);
    }
    // 4. block_devices (64 bytes, single `super` device)
    let mut d = [0u8; 64];
    d[0..8].copy_from_slice(&FIRST_LOGICAL_SECTOR.to_le_bytes());
    d[8..12].copy_from_slice(&(ALIGN_BYTES as u32).to_le_bytes());
    d[12..16].copy_from_slice(&0u32.to_le_bytes()); // alignment_offset
    d[16..24].copy_from_slice(&device_size.to_le_bytes());
    write_fixed_name(&mut d[24..60], super_name, "block device")?;
    d[60..64].copy_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&d);
    Ok(out)
}

fn build_header_v1_2(
    tables: &[u8],
    part_count: u32,
    ext_count: u32,
    group_count: u32,
    flags: u32,
) -> [u8; HDR_V1_2_SIZE] {
    let mut h = [0u8; HDR_V1_2_SIZE];
    h[0..4].copy_from_slice(&LP_METADATA_HEADER_MAGIC.to_le_bytes());
    h[4..6].copy_from_slice(&10u16.to_le_bytes()); // major
    h[6..8].copy_from_slice(&2u16.to_le_bytes()); // minor (10.2)
    h[8..12].copy_from_slice(&(HDR_V1_2_SIZE as u32).to_le_bytes());
    // 12..44: header_checksum (zeroed while computing)
    h[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
    let tables_sum = Sha256::digest(tables);
    h[48..80].copy_from_slice(&tables_sum);

    let p_off = 0u32;
    let e_off = p_off + part_count * 52;
    let g_off = e_off + ext_count * 24;
    let d_off = g_off + group_count * 48;

    write_desc(&mut h[80..92], p_off, part_count, 52);
    write_desc(&mut h[92..104], e_off, ext_count, 24);
    write_desc(&mut h[104..116], g_off, group_count, 48);
    write_desc(&mut h[116..128], d_off, 1, 64);
    h[128..132].copy_from_slice(&flags.to_le_bytes());

    let hdr_sum = Sha256::digest(&h);
    h[12..44].copy_from_slice(&hdr_sum);
    h
}

fn write_desc(dst: &mut [u8], offset: u32, num_entries: u32, entry_size: u32) {
    dst[0..4].copy_from_slice(&offset.to_le_bytes());
    dst[4..8].copy_from_slice(&num_entries.to_le_bytes());
    dst[8..12].copy_from_slice(&entry_size.to_le_bytes());
}

fn write_fixed_name(dst: &mut [u8], name: &str, kind: &str) -> Result<()> {
    let bytes = name.as_bytes();
    let max_len = dst.len().saturating_sub(1);
    if bytes.len() > max_len {
        return Err(Error::InvalidFormat(format!(
            "LP {kind} name '{name}' exceeds {max_len} bytes ({} bytes)",
            bytes.len()
        )));
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

#[inline]
fn align_up(v: u64, align: u64) -> u64 {
    v.div_ceil(align) * align
}

#[inline]
fn checked_align_up(v: u64, align: u64) -> Result<u64> {
    v.div_ceil(align)
        .checked_mul(align)
        .ok_or_else(|| Error::InvalidFormat("alignment overflow".into()))
}

/// Parse decimal or `0x`-prefixed hexadecimal byte size.
pub fn parse_size_arg(s: &str) -> Result<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| Error::InvalidFormat(format!("invalid hex size '{s}'")))
    } else {
        s.parse::<u64>()
            .map_err(|_| Error::InvalidFormat(format!("invalid size '{s}'")))
    }
}

/// Convenience helper for writing a byte slice cleanly with `Write`.
#[allow(dead_code)]
fn _unused_write_check(_: &mut impl Write) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lp::LpMetadata;
    use crate::sparse::ImageMap;

    #[test]
    fn pack_super_writes_primary_and_backup_slots() {
        let dir = std::env::temp_dir().join(format!("opreker_lpw_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let part_img = dir.join("vendor_a.img");
        fs::write(&part_img, vec![0xAB; 4096]).unwrap();
        let out_img = dir.join("super.img");

        let max_size = 65536u32;
        let slots = 2u32;
        let opts = PackSuperOptions {
            device_size: 4 * 1024 * 1024,
            super_name: "super".into(),
            metadata_max_size: max_size,
            metadata_slots: slots,
            virtual_ab: true,
            sparse: false,
            include_empty_b: true,
            groups: vec![("qti_a".into(), 2 * 1024 * 1024), ("qti_b".into(), 2 * 1024 * 1024)],
            partitions: vec![SuperPartSpec {
                name: "vendor_a".into(),
                group: "qti_a".into(),
                image: Some(part_img),
                size_bytes: 0,
                readonly: true,
            }],
            out_path: out_img.clone(),
        };

        pack_super(&opts).unwrap();

        let data = fs::read(&out_img).unwrap();
        let p0 = META_BASE_OFFSET as usize;
        let p1 = p0 + max_size as usize;
        let b0 = p0 + (slots * max_size) as usize;
        let b1 = b0 + max_size as usize;

        assert_eq!(&data[p0..p0 + 4], &LP_METADATA_HEADER_MAGIC.to_le_bytes());
        assert_eq!(&data[p0..p0 + max_size as usize], &data[p1..p1 + max_size as usize]);
        assert_eq!(&data[p0..p0 + max_size as usize], &data[b0..b0 + max_size as usize]);
        assert_eq!(&data[p0..p0 + max_size as usize], &data[b1..b1 + max_size as usize]);

        // Round-trip parse and verify checksums pass.
        let mut f = File::open(&out_img).unwrap();
        let map = ImageMap::parse(&mut f).unwrap();
        let lp = LpMetadata::parse(&f, &map).unwrap();
        assert_eq!(lp.partitions.len(), 2);
        assert_eq!(lp.partitions[0].name, "vendor_a");
        assert_eq!(lp.partitions[1].name, "vendor_b");
        assert_eq!(lp.partitions[1].group_index, 2); // qti_b

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_super_enforces_group_limits_unknown_group_and_name_length() {
        let dir = std::env::temp_dir().join(format!("opreker_lpw_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let part_img = dir.join("p.img");
        fs::write(&part_img, vec![0u8; 8192]).unwrap();
        let base = PackSuperOptions {
            device_size: 4 * 1024 * 1024,
            super_name: "super".into(),
            metadata_max_size: 65536,
            metadata_slots: 1,
            virtual_ab: false,
            sparse: false,
            include_empty_b: false,
            groups: vec![("small_a".into(), 4096)],
            partitions: vec![],
            out_path: dir.join("super.img"),
        };

        // Group max_size exceeded
        let mut o1 = base.clone();
        o1.partitions.push(SuperPartSpec {
            name: "p_a".into(),
            group: "small_a".into(),
            image: Some(part_img.clone()),
            size_bytes: 0,
            readonly: true,
        });
        assert!(pack_super(&o1).is_err());

        // Unknown group
        let mut o2 = base.clone();
        o2.partitions.push(SuperPartSpec {
            name: "p_a".into(),
            group: "nonexistent".into(),
            image: Some(part_img.clone()),
            size_bytes: 0,
            readonly: true,
        });
        assert!(pack_super(&o2).is_err());

        // Partition name > 35 bytes
        let mut o3 = base;
        o3.groups = vec![("big_a".into(), 2 * 1024 * 1024)];
        o3.partitions.push(SuperPartSpec {
            name: "a".repeat(36),
            group: "big_a".into(),
            image: Some(part_img),
            size_bytes: 0,
            readonly: true,
        });
        assert!(pack_super(&o3).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
