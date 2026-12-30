//! Pure-Rust EROFS image writer (uncompressed & parallel `rayon` LZ4 `lz4_0padding`).
//!
//! Emits a kernel-5.4+ compatible EROFS image with:
//! - Superblock CRC32C (`sb_csum`) + `mtime` (+ `lz4_0padding` when compressed)
//! - Compact (32-byte) or extended (64-byte) inodes
//! - Inline extended attributes (`security.selinux`, etc.)
//! - Sorted flat-plain directory blocks (`EROFS_INODE_FLAT_PLAIN`)
//! - Flat-plain or parallel LZ4-compressed regular files (`EROFS_INODE_FLAT_COMPRESSION_LEGACY`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use tracing::info;

use crate::erofs::{EROFS_SUPER_MAGIC, EROFS_SUPER_OFFSET, ImageMeta};
use crate::progress::{byte_bar, spinner};
use crate::repack::{RepackOptions, RepackReport, ResolvedEntry, collect_rootfs_entries, resolve_entry_meta};
use crate::{Error, Result};

const BLOCK_SIZE: u64 = 4096;
const BLOCK_SIZE_USIZE: usize = 4096;
const BLKSZBITS: u8 = 12;
const META_BLKADDR: u32 = 1;
const COPY_BUF_SIZE: usize = 4 * 1024 * 1024;

const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
const EROFS_FEATURE_COMPAT_MTIME: u32 = 0x0000_0002;
const EROFS_FEATURE_INCOMPAT_ZERO_PADDING: u32 = 0x0000_0001;

const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;

const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_SYMLINK: u8 = 7;

const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

struct PlannedEntry {
    logical_path: String,
    parent_path: String,
    name: String,
    full_path: PathBuf,
    kind: String,
    meta: ResolvedEntry,
    file_size: u64,
    symlink_target: Vec<u8>,
    xattr_ibody: Vec<u8>,
    use_extended_inode: bool,
    inode_size: u64,
    nid: u64,
    ino: u32,
    nlink: u32,
    raw_blkaddr: u32,
    layout: u16,
    z_index_bytes: Vec<u8>,
    dir_blocks: Vec<[u8; BLOCK_SIZE_USIZE]>,
}

/// Write an uncompressed EROFS image purely in Rust from `rootfs_dir` + `meta_path`.
pub fn repack_erofs_pure(
    rootfs_dir: &Path,
    meta_path: &Path,
    opts: &RepackOptions,
) -> Result<RepackReport> {
    repack_erofs_inner(rootfs_dir, meta_path, opts, false)
}

/// Write an LZ4-compressed (`lz4_0padding`, Layout `1`) EROFS image purely in Rust using `rayon`.
pub fn repack_erofs_lz4_pure(
    rootfs_dir: &Path,
    meta_path: &Path,
    opts: &RepackOptions,
) -> Result<RepackReport> {
    repack_erofs_inner(rootfs_dir, meta_path, opts, true)
}

fn repack_erofs_inner(
    rootfs_dir: &Path,
    meta_path: &Path,
    opts: &RepackOptions,
    compress: bool,
) -> Result<RepackReport> {
    let start = Instant::now();
    if !meta_path.is_file() {
        return Err(Error::InvalidFormat(format!(
            "missing meta.json at {}",
            meta_path.display()
        )));
    }
    if !rootfs_dir.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "missing rootfs directory at {}",
            rootfs_dir.display()
        )));
    }

    let meta = ImageMeta::from_json_file(meta_path)?;
    if let Some(parent) = opts.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let scan_pb = spinner("scanning rootfs and planning EROFS layout");
    let mut disk_entries = Vec::new();
    collect_rootfs_entries(rootfs_dir, Path::new(""), &mut disk_entries)?;
    disk_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut planned = Vec::with_capacity(disk_entries.len() + 1);
    let mut children_by_dir: HashMap<String, Vec<usize>> = HashMap::new();
    let mut seen_paths = HashSet::with_capacity(disk_entries.len() + 1);
    let mut preserved_entries = 0usize;
    let mut added_entries = 0usize;
    let mut auto_labeled = Vec::new();

    // Root directory MUST be first so its nid is 0 (always fits u16 root_nid).
    seen_paths.insert("/".to_string());
    let (root_meta, root_existed) =
        resolve_entry_meta(&meta, "/", "dir", rootfs_dir, opts.auto_selinux);
    if root_existed {
        preserved_entries += 1;
    } else {
        added_entries += 1;
    }
    let root_xattrs = build_xattr_ibody(&root_meta)?;
    planned.push(PlannedEntry {
        logical_path: "/".into(),
        parent_path: "/".into(),
        name: String::new(),
        full_path: rootfs_dir.to_path_buf(),
        kind: "dir".into(),
        use_extended_inode: needs_extended_inode(0, &root_meta, meta.superblock.build_time),
        inode_size: 32,
        meta: root_meta,
        file_size: 0,
        symlink_target: Vec::new(),
        xattr_ibody: root_xattrs,
        nid: 0,
        ino: 1,
        nlink: 2,
        raw_blkaddr: 0,
        layout: EROFS_INODE_FLAT_PLAIN,
        z_index_bytes: Vec::new(),
        dir_blocks: Vec::new(),
    });

    for (rel_path, full_path, kind) in disk_entries {
        let logical_path = format!("/{rel_path}");
        seen_paths.insert(logical_path.clone());

        let (resolved, existed) =
            resolve_entry_meta(&meta, &logical_path, &kind, &full_path, opts.auto_selinux);
        if existed {
            preserved_entries += 1;
        } else {
            added_entries += 1;
            let ctx = resolved.selinux.clone().unwrap_or_default();
            let perm = format!("{:04o} {}:{}", resolved.mode, resolved.uid, resolved.gid);
            auto_labeled.push((logical_path.clone(), perm, ctx));
        }

        let (parent_path, name) = split_parent_name(&logical_path);
        let (file_size, symlink_target) = match kind.as_str() {
            "symlink" => {
                let target = fs::read_link(&full_path)?;
                let bytes = target.as_os_str().as_encoded_bytes().to_vec();
                (bytes.len() as u64, bytes)
            }
            "file" => (fs::metadata(&full_path)?.len(), Vec::new()),
            _ => (0, Vec::new()),
        };

        let xattr_ibody = build_xattr_ibody(&resolved)?;
        let idx = planned.len();
        children_by_dir
            .entry(parent_path.clone())
            .or_default()
            .push(idx);

        let use_ext = needs_extended_inode(file_size, &resolved, meta.superblock.build_time);
        let layout = if compress && kind == "file" && file_size >= BLOCK_SIZE {
            EROFS_INODE_FLAT_COMPRESSION_LEGACY
        } else {
            EROFS_INODE_FLAT_PLAIN
        };
        planned.push(PlannedEntry {
            logical_path,
            parent_path,
            name,
            full_path,
            kind,
            meta: resolved,
            file_size,
            symlink_target,
            xattr_ibody,
            use_extended_inode: use_ext,
            inode_size: if use_ext { 64 } else { 32 },
            nid: 0,
            ino: (idx + 1) as u32,
            nlink: 1,
            raw_blkaddr: 0,
            layout,
            z_index_bytes: Vec::new(),
            dir_blocks: Vec::new(),
        });
    }

    // Compute directory nlink counts (2 + number of subdirectories).
    let mut dir_index_by_path: HashMap<String, usize> = HashMap::with_capacity(planned.len());
    for (idx, entry) in planned.iter().enumerate() {
        if entry.kind == "dir" {
            dir_index_by_path.insert(entry.logical_path.clone(), idx);
        }
    }
    let dir_indices: Vec<usize> = planned
        .iter()
        .enumerate()
        .filter_map(|(i, e)| (e.kind == "dir").then_some(i))
        .collect();
    for dir_idx in dir_indices {
        let mut nlink = 2u32;
        if let Some(children) = children_by_dir.get(&planned[dir_idx].logical_path) {
            for &cidx in children {
                if planned[cidx].kind == "dir" {
                    nlink = nlink
                        .checked_add(1)
                        .ok_or_else(|| Error::InvalidFormat("directory nlink overflow".into()))?;
                }
            }
        }
        planned[dir_idx].nlink = nlink;
        if nlink > u16::MAX as u32 {
            planned[dir_idx].use_extended_inode = true;
            planned[dir_idx].inode_size = 64;
        }
    }

    // Pass 1: assign sequential NIDs inside metadata zone starting at block 1.
    // For compressed Layout 1 files, reserve the exact 8-byte-aligned VLE index size upfront.
    let mut meta_cursor = 0u64;
    for entry in &mut planned {
        debug_assert!(meta_cursor.is_multiple_of(32));
        entry.nid = meta_cursor / 32;
        let isz = if entry.use_extended_inode { 64 } else { 32 };
        entry.inode_size = isz;
        let base_len = isz + entry.xattr_ibody.len() as u64;
        let extra = if entry.layout == EROFS_INODE_FLAT_COMPRESSION_LEGACY {
            let aligned = align_up(base_len, 8) - base_len;
            let n_lclusters = entry.file_size.div_ceil(BLOCK_SIZE);
            // Linux Z_EROFS_FULL_INDEX_ALIGN: 8B align pad + 8B z_erofs_map_header + n * 8B VLE index.
            aligned + 16 + n_lclusters * 8
        } else {
            0
        };
        let total_inode_bytes = align_up(base_len + extra, 32);
        meta_cursor = meta_cursor
            .checked_add(total_inode_bytes)
            .ok_or_else(|| Error::InvalidFormat("metadata size overflow".into()))?;
    }

    let meta_blocks = meta_cursor.div_ceil(BLOCK_SIZE);
    let data_start_block = u64::from(META_BLKADDR) + meta_blocks;

    // Pass 2: build sorted directory blocks now that all NIDs are assigned.
    for dir_idx in 0..planned.len() {
        if planned[dir_idx].kind != "dir" {
            continue;
        }
        let self_nid = planned[dir_idx].nid;
        let parent_nid = dir_index_by_path
            .get(&planned[dir_idx].parent_path)
            .map(|&pi| planned[pi].nid)
            .unwrap_or(self_nid);

        let mut dirents: Vec<(Vec<u8>, u64, u8)> = Vec::new();
        dirents.push((b".".to_vec(), self_nid, EROFS_FT_DIR));
        dirents.push((b"..".to_vec(), parent_nid, EROFS_FT_DIR));
        if let Some(children) = children_by_dir.get(&planned[dir_idx].logical_path) {
            for &cidx in children {
                let c = &planned[cidx];
                let ft = match c.kind.as_str() {
                    "dir" => EROFS_FT_DIR,
                    "symlink" => EROFS_FT_SYMLINK,
                    _ => EROFS_FT_REG_FILE,
                };
                dirents.push((c.name.as_bytes().to_vec(), c.nid, ft));
            }
        }
        dirents.sort_by(|a, b| a.0.cmp(&b.0));

        let (blocks, total_size) = pack_dir_blocks(&dirents)?;
        planned[dir_idx].dir_blocks = blocks;
        planned[dir_idx].file_size = total_size;
        let use_ext = planned[dir_idx].nlink > u16::MAX as u32
            || needs_extended_inode(
                total_size,
                &planned[dir_idx].meta,
                meta.superblock.build_time,
            );
        if use_ext != planned[dir_idx].use_extended_inode {
            return Err(Error::InvalidFormat(format!(
                "directory '{}' grew past compact inode limit",
                planned[dir_idx].logical_path
            )));
        }
    }

    // Pass 3: write data zone (seek past reserved block 0 + metadata zone), streaming
    // compressed files in parallel batches via rayon, then write superblock + metadata at offset 0.
    let out_file = File::create(&opts.out_path)?;
    let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, out_file);
    writer.seek(SeekFrom::Start(data_start_block * BLOCK_SIZE))?;

    let total_file_bytes: u64 = planned
        .iter()
        .filter(|e| e.kind == "file")
        .map(|e| e.file_size)
        .sum();
    scan_pb.finish_and_clear();
    let label = opts
        .out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repack");
    let pb = byte_bar(total_file_bytes, label);

    let mut cur_block = data_start_block;
    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let zero_block = [0u8; BLOCK_SIZE_USIZE];
    let scan_elapsed = start.elapsed();
    let pool = if compress {
        Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(opts.jobs.max(1))
                .build()
                .map_err(|err| Error::InvalidFormat(format!("failed to build rayon pool: {err}")))?,
        )
    } else {
        None
    };

    let use_hc = opts
        .compressor
        .as_deref()
        .is_some_and(|c| c.starts_with("lz4hc"));
    let hc_attempts = if use_hc {
        // Balance compression ratio vs speed for pure-Rust repack.
        16usize
    } else {
        0usize
    };
    let mut comp_indices: Vec<usize> = planned
        .iter()
        .enumerate()
        .filter_map(|(i, e)| (e.layout == EROFS_INODE_FLAT_COMPRESSION_LEGACY).then_some(i))
        .collect();
    // LPT scheduling: start largest files first so tail latency stays flat across all cores.
    comp_indices.sort_by_key(|&i| std::cmp::Reverse(planned[i].file_size));

    // Write non-compressed entries (dirs, symlinks, small/plain files) upfront.
    for entry in &mut planned {
        match entry.kind.as_str() {
            "dir" => {
                if !entry.dir_blocks.is_empty() {
                    entry.raw_blkaddr = u32::try_from(cur_block).map_err(|_| {
                        Error::InvalidFormat("EROFS image exceeds 16 TiB block limit".into())
                    })?;
                    for blk in &entry.dir_blocks {
                        writer.write_all(blk)?;
                    }
                    cur_block += entry.dir_blocks.len() as u64;
                }
            }
            "symlink" => {
                if !entry.symlink_target.is_empty() {
                    entry.raw_blkaddr = u32::try_from(cur_block).map_err(|_| {
                        Error::InvalidFormat("EROFS image exceeds 16 TiB block limit".into())
                    })?;
                    writer.write_all(&entry.symlink_target)?;
                    let rem = entry.symlink_target.len() % BLOCK_SIZE_USIZE;
                    if rem != 0 {
                        writer.write_all(&zero_block[..BLOCK_SIZE_USIZE - rem])?;
                    }
                    cur_block += entry.symlink_target.len().div_ceil(BLOCK_SIZE_USIZE) as u64;
                }
            }
            _ if entry.layout == EROFS_INODE_FLAT_COMPRESSION_LEGACY => {}
            _ => {
                if entry.file_size > 0 {
                    entry.raw_blkaddr = u32::try_from(cur_block).map_err(|_| {
                        Error::InvalidFormat("EROFS image exceeds 16 TiB block limit".into())
                    })?;
                    let mut f = File::open(&entry.full_path)?;
                    let mut remaining = entry.file_size;
                    while remaining > 0 {
                        let want = remaining.min(copy_buf.len() as u64) as usize;
                        let n = f.read(&mut copy_buf[..want])?;
                        if n == 0 {
                            pb.finish_and_clear();
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("file shrank while repacking: {}", entry.logical_path),
                            )
                            .into());
                        }
                        writer.write_all(&copy_buf[..n])?;
                        pb.inc(n as u64);
                        remaining -= n as u64;
                    }
                    let rem = (entry.file_size % BLOCK_SIZE) as usize;
                    if rem != 0 {
                        writer.write_all(&zero_block[..BLOCK_SIZE_USIZE - rem])?;
                    }
                    cur_block += entry.file_size.div_ceil(BLOCK_SIZE);
                }
            }
        }
    }

    let write_plain_elapsed = start.elapsed();
    // Stream compressed files from rayon workers through a bounded channel so disk writes
    // overlap with compression, all CPU cores stay busy (no batch barriers), and RSS stays bounded.
    if let Some(pool_ref) = pool.as_ref()
        && !comp_indices.is_empty()
    {
        let comp_jobs: Vec<(usize, PathBuf)> = comp_indices
            .iter()
            .map(|&i| (i, planned[i].full_path.clone()))
            .collect();
        let chan_cap = (opts.jobs.max(1) * 2).min(32);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(usize, CompressedFileData)>>(chan_cap);
        let cancelled = AtomicBool::new(false);
        let cancel_ref = &cancelled;
        let mut write_result: Result<()> = Ok(());
        std::thread::scope(|s| {
            let producer = s.spawn(move || {
                pool_ref.install(|| {
                    comp_jobs.par_iter().for_each(|(i, p)| {
                        if cancel_ref.load(Ordering::Relaxed) {
                            return;
                        }
                        let res = fs::read(p).map_err(Error::Io).map(|bytes| {
                            let cdata = if bytes.len() >= 2 * 1024 * 1024 {
                                compress_file_vle_lz4_parallel(&bytes, use_hc, hc_attempts)
                            } else {
                                with_thread_scratch(use_hc, hc_attempts, |hc_state, tmp| {
                                    compress_file_vle_lz4(&bytes, hc_state, tmp)
                                })
                            };
                            (*i, cdata)
                        });
                        if tx.send(res).is_err() {
                            cancel_ref.store(true, Ordering::Relaxed);
                        }
                    });
                });
            });

            while let Ok(msg) = rx.recv() {
                if write_result.is_err() {
                    continue;
                }
                let step: Result<()> = (|| {
                    let (entry_idx, cdata) = msg?;
                    let base_blkaddr = u32::try_from(cur_block).map_err(|_| {
                        Error::InvalidFormat("EROFS image exceeds 16 TiB block limit".into())
                    })?;
                    let entry = &mut planned[entry_idx];
                    let z_idx =
                        build_legacy_z_index(entry.file_size, &cdata.extents, base_blkaddr);
                    for chunk in &cdata.blocks {
                        writer.write_all(chunk)?;
                    }
                    let pclusters = (cdata.total_block_bytes / BLOCK_SIZE_USIZE) as u32;
                    cur_block += u64::from(pclusters);
                    entry.raw_blkaddr = pclusters; // compressed_blocks
                    entry.z_index_bytes = z_idx;
                    pb.inc(entry.file_size);
                    Ok(())
                })();
                if step.is_err() {
                    cancel_ref.store(true, Ordering::Relaxed);
                    write_result = step;
                }
            }
            let _ = producer.join();
        });
        if let Some(err) = write_result.err() {
            return Err(err);
        }
    }
    let compress_elapsed = start.elapsed();

    let total_blocks = u32::try_from(cur_block)
        .map_err(|_| Error::InvalidFormat("EROFS total block count exceeds u32".into()))?;
    writer.flush()?;
    let mut inner = writer
        .into_inner()
        .map_err(|err| Error::Io(err.into_error()))?;
    let final_size = inner.seek(SeekFrom::End(0))?;

    // Seek back and write block 0 (superblock) + metadata zone.
    inner.seek(SeekFrom::Start(0))?;
    let mut head_writer = BufWriter::with_capacity(COPY_BUF_SIZE, inner);
    let root_nid = u16::try_from(planned[0].nid)
        .map_err(|_| Error::InvalidFormat("root NID exceeds u16".into()))?;
    let feat_incompat = if compress {
        EROFS_FEATURE_INCOMPAT_ZERO_PADDING
    } else {
        0
    };
    let sb_block = build_superblock_block(
        root_nid,
        planned.len() as u64,
        meta.superblock.build_time,
        total_blocks,
        &meta.superblock.uuid,
        &meta.superblock.volume_name,
        feat_incompat,
    )?;
    head_writer.write_all(&sb_block)?;

    let mut written_meta = 0u64;
    for entry in &planned {
        let encoded = encode_inode(entry, meta.superblock.build_time);
        head_writer.write_all(&encoded)?;
        written_meta += encoded.len() as u64;
        let pad = align_up(written_meta, 32) - written_meta;
        if pad > 0 {
            head_writer.write_all(&vec![0u8; pad as usize])?;
            written_meta += pad;
        }
    }
    let meta_pad = (meta_blocks * BLOCK_SIZE) - written_meta;
    if meta_pad > 0 {
        head_writer.write_all(&vec![0u8; meta_pad as usize])?;
    }
    head_writer.flush()?;
    pb.finish_and_clear();

    let removed_entries = meta
        .entries
        .keys()
        .filter(|p| !seen_paths.contains(*p))
        .count();

    let elapsed = start.elapsed();
    info!(
        out = %opts.out_path.display(),
        size_bytes = final_size,
        preserved = preserved_entries,
        added = added_entries,
        removed = removed_entries,
        scan_ms = scan_elapsed.as_millis() as u64,
        plain_ms = write_plain_elapsed.saturating_sub(scan_elapsed).as_millis() as u64,
        compress_ms = compress_elapsed.saturating_sub(write_plain_elapsed).as_millis() as u64,
        elapsed_ms = elapsed.as_millis() as u64,
        "repacked EROFS image (pure-rust)"
    );

    Ok(RepackReport {
        out_path: opts.out_path.clone(),
        size_bytes: final_size,
        preserved_entries,
        added_entries,
        removed_entries,
        auto_labeled,
        elapsed,
    })
}

struct CompressedExtent {
    la: u64,
    blk_offset: u32,
    compressed: bool,
}

struct CompressedFileData {
    /// One or more contiguous 4 KiB-aligned pcluster buffers (avoids re-copying huge files).
    blocks: Vec<Vec<u8>>,
    total_block_bytes: usize,
    extents: Vec<CompressedExtent>,
}

/// Run `f` with a thread-local reusable `Lz4HcState` and scratch buffer (zero per-file/chunk alloc).
fn with_thread_scratch<R>(
    use_hc: bool,
    hc_attempts: usize,
    f: impl FnOnce(Option<&mut crate::lz4hc::Lz4HcState>, &mut [u8]) -> R,
) -> R {
    use std::cell::RefCell;
    thread_local! {
        static SCRATCH: RefCell<(Option<crate::lz4hc::Lz4HcState>, Vec<u8>)> =
            const { RefCell::new((None, Vec::new())) };
    }
    SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.1.len() < 32 * 1024 + 512 {
            guard.1.resize(32 * 1024 + 512, 0);
        }
        if use_hc {
            if guard.0.is_none() {
                guard.0 = Some(crate::lz4hc::Lz4HcState::new(hc_attempts));
            }
            let (hc, tmp) = &mut *guard;
            f(hc.as_mut(), tmp)
        } else {
            f(None, &mut guard.1)
        }
    })
}

/// Compress large files (`>= 2 MiB`) in parallel 1 MiB independent chunks via rayon
/// so single giant APKs (100–550 MB) saturate all CPU cores instead of stalling on one thread.
fn compress_file_vle_lz4_parallel(
    data: &[u8],
    use_hc: bool,
    hc_attempts: usize,
) -> CompressedFileData {
    const CHUNK_BYTES: usize = 1024 * 1024;
    let chunk_results: Vec<(usize, CompressedFileData)> = data
        .par_chunks(CHUNK_BYTES)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let cdata = with_thread_scratch(use_hc, hc_attempts, |hc_state, tmp| {
                compress_file_vle_lz4(chunk, hc_state, tmp)
            });
            (chunk_idx, cdata)
        })
        .collect();

    let total_block_bytes: usize = chunk_results.iter().map(|(_, c)| c.total_block_bytes).sum();
    let total_extents: usize = chunk_results.iter().map(|(_, c)| c.extents.len()).sum();
    let mut blocks = Vec::with_capacity(chunk_results.len());
    let mut extents = Vec::with_capacity(total_extents);
    let mut blk_offset_base = 0u32;

    for (chunk_idx, c) in chunk_results {
        let la_base = (chunk_idx * CHUNK_BYTES) as u64;
        for ext in c.extents {
            extents.push(CompressedExtent {
                la: la_base + ext.la,
                blk_offset: blk_offset_base + ext.blk_offset,
                compressed: ext.compressed,
            });
        }
        blk_offset_base += (c.total_block_bytes / BLOCK_SIZE_USIZE) as u32;
        blocks.extend(c.blocks);
    }

    CompressedFileData {
        blocks,
        total_block_bytes,
        extents,
    }
}

/// Compress a file into variable-length input extents packed into fixed 4 KiB LZ4 `lz4_0padding`
/// physical blocks (pclusters). Uses single-pass warm hash-chain `Lz4HcState` when `hc` is `Some`
/// (zero binary search), otherwise `lz4_flex` fast LZ4. Falls back to `PLAIN` for incompressible chunks.
fn compress_file_vle_lz4(
    data: &[u8],
    hc: Option<&mut crate::lz4hc::Lz4HcState>,
    tmp: &mut [u8],
) -> CompressedFileData {
    let mut blocks = Vec::with_capacity(data.len().div_ceil(BLOCK_SIZE_USIZE) * BLOCK_SIZE_USIZE);
    let mut extents = Vec::with_capacity(data.len().div_ceil(BLOCK_SIZE_USIZE));
    let mut pos = 0usize;
    let total = data.len();

    if let Some(state) = hc {
        state.reset();
        let mut indexed_up_to = 0usize;
        let pbuf = &mut tmp[..BLOCK_SIZE_USIZE];
        while pos < total {
            let blk_offset = (blocks.len() / BLOCK_SIZE_USIZE) as u32;
            let (mut is_comp, mut consumed, clen) =
                state.compress_pcluster(data, pos, &mut indexed_up_to, pbuf);
            // Linux 4.19 z_erofs_lz4_decompress checks `ret == outputsize` where `outputsize`
            // is rounded up to the end of the final 4 KiB cluster on EOF extents (not clamped
            // to i_size). Never emit a compressed EOF extent whose decompressed length is
            // shorter than `page_end - pos`: store the tail as PLAIN instead.
            let page_end = (pos + consumed).div_ceil(BLOCK_SIZE_USIZE) * BLOCK_SIZE_USIZE;
            if is_comp && pos + consumed == total && (pos + consumed) < page_end {
                is_comp = false;
                consumed = (total - pos).min(BLOCK_SIZE_USIZE);
            }
            let start = blocks.len();
            blocks.resize(start + BLOCK_SIZE_USIZE, 0);
            let blk = &mut blocks[start..start + BLOCK_SIZE_USIZE];
            if is_comp && clen <= BLOCK_SIZE_USIZE {
                let pad = BLOCK_SIZE_USIZE - clen;
                blk[pad..].copy_from_slice(&pbuf[..clen]);
                extents.push(CompressedExtent {
                    la: pos as u64,
                    blk_offset,
                    compressed: true,
                });
            } else {
                blk[..consumed].copy_from_slice(&data[pos..pos + consumed]);
                extents.push(CompressedExtent {
                    la: pos as u64,
                    blk_offset,
                    compressed: false,
                });
            }
            pos += consumed;
        }
        return CompressedFileData {
            total_block_bytes: blocks.len(),
            blocks: vec![blocks],
            extents,
        };
    }

    while pos < total {
        let remain = total - pos;
        let first_try = remain.min(BLOCK_SIZE_USIZE);
        let blk_offset = (blocks.len() / BLOCK_SIZE_USIZE) as u32;

        // Fast check: if 4 KiB doesn't shrink below 4 KiB, store as PLAIN immediately.
        let base_ok = lz4_flex::block::compress_into(&data[pos..pos + first_try], tmp)
            .ok()
            .filter(|&n| n < BLOCK_SIZE_USIZE);

        let Some(base_clen) = base_ok else {
            let start = blocks.len();
            blocks.resize(start + BLOCK_SIZE_USIZE, 0);
            blocks[start..start + first_try].copy_from_slice(&data[pos..pos + first_try]);
            extents.push(CompressedExtent {
                la: pos as u64,
                blk_offset,
                compressed: false,
            });
            pos += first_try;
            continue;
        };

        // Grow input window greedily as long as compressed output fits inside one 4 KiB pcluster.
        let mut best_in = first_try;
        let mut best_clen = base_clen;
        let mut best_bytes = tmp[..base_clen].to_vec();

        if remain > BLOCK_SIZE_USIZE {
            let max_in = remain.min(24 * 1024);
            let mut lo = BLOCK_SIZE_USIZE + 1;
            let mut hi = max_in;
            let mut probe = (BLOCK_SIZE_USIZE * 2).min(max_in);
            while probe <= max_in {
                if let Ok(clen) = lz4_flex::block::compress_into(&data[pos..pos + probe], tmp)
                    && clen <= BLOCK_SIZE_USIZE
                {
                    best_in = probe;
                    best_clen = clen;
                    best_bytes.clear();
                    best_bytes.extend_from_slice(&tmp[..clen]);
                    lo = probe + 1;
                    if probe == max_in {
                        break;
                    }
                    probe = (probe * 2).min(max_in);
                } else {
                    hi = probe - 1;
                    break;
                }
            }
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                if let Ok(clen) = lz4_flex::block::compress_into(&data[pos..pos + mid], tmp)
                    && clen <= BLOCK_SIZE_USIZE
                {
                    best_in = mid;
                    best_clen = clen;
                    best_bytes.clear();
                    best_bytes.extend_from_slice(&tmp[..clen]);
                    lo = mid + 1;
                } else if mid == 0 {
                    break;
                } else {
                    hi = mid - 1;
                }
            }
        }

        // Linux 4.19 EOF safety: avoid compressed tail shorter than final 4 KiB cluster.
        let page_end = (pos + best_in).div_ceil(BLOCK_SIZE_USIZE) * BLOCK_SIZE_USIZE;
        if pos + best_in == total && (pos + best_in) < page_end {
            let plain_len = (total - pos).min(BLOCK_SIZE_USIZE);
            let start = blocks.len();
            blocks.resize(start + BLOCK_SIZE_USIZE, 0);
            blocks[start..start + plain_len].copy_from_slice(&data[pos..pos + plain_len]);
            extents.push(CompressedExtent {
                la: pos as u64,
                blk_offset,
                compressed: false,
            });
            pos += plain_len;
            continue;
        }

        // lz4_0padding: right-align compressed bytes inside the 4 KiB block with leading zeros.
        let start = blocks.len();
        blocks.resize(start + BLOCK_SIZE_USIZE, 0);
        let pad = BLOCK_SIZE_USIZE - best_clen;
        blocks[start + pad..start + BLOCK_SIZE_USIZE].copy_from_slice(&best_bytes[..best_clen]);
        extents.push(CompressedExtent {
            la: pos as u64,
            blk_offset,
            compressed: true,
        });
        pos += best_in;
    }

    CompressedFileData {
        total_block_bytes: blocks.len(),
        blocks: vec![blocks],
        extents,
    }
}

/// Build the 16-byte legacy prefix (8B align/pad + 8B `z_erofs_map_header`) + `n_lclusters * 8` VLE index.
fn build_legacy_z_index(file_size: u64, extents: &[CompressedExtent], base_blkaddr: u32) -> Vec<u8> {
    let n_lclusters = file_size.div_ceil(BLOCK_SIZE) as usize;
    let mut out = Vec::with_capacity(16 + n_lclusters * 8);
    // Per mkfs.erofs Layout 1 (FLAT_COMPRESSION_LEGACY): 8B pad + 8B z_erofs_map_header before lcn 0.
    out.extend_from_slice(&[0u8; 16]);

    let mut ext_idx = 0usize;
    for lcn in 0..n_lclusters {
        let lcn_start = (lcn as u64) * BLOCK_SIZE;
        let lcn_end = lcn_start + BLOCK_SIZE;

        // Advance to the first extent that starts inside [lcn_start, lcn_end).
        while ext_idx < extents.len() && extents[ext_idx].la < lcn_start {
            ext_idx += 1;
        }
        if ext_idx < extents.len() && extents[ext_idx].la < lcn_end {
            debug_assert!(
                ext_idx + 1 >= extents.len() || extents[ext_idx + 1].la >= lcn_end,
                "multiple z_erofs extents start within lcluster [{lcn_start}, {lcn_end})"
            );
            let ext = &extents[ext_idx];
            let advise: u16 = if ext.compressed { 1 } else { 0 }; // HEAD1=1, PLAIN=0
            let clusterofs = (ext.la - lcn_start) as u16;
            let blkaddr = base_blkaddr + ext.blk_offset;
            out.extend_from_slice(&advise.to_le_bytes());
            out.extend_from_slice(&clusterofs.to_le_bytes());
            out.extend_from_slice(&blkaddr.to_le_bytes());
            ext_idx += 1;
        } else {
            // NONHEAD: per Linux struct z_erofs_lcluster_index, delta[0] lives in di_u (bytes 4..6)
            // and delta[1] in bytes 6..8; di_clusterofs (bytes 2..4) is 0.
            let prev_head_lcn = if ext_idx > 0 {
                (extents[ext_idx - 1].la / BLOCK_SIZE) as usize
            } else {
                0
            };
            let next_head_lcn = if ext_idx < extents.len() {
                (extents[ext_idx].la / BLOCK_SIZE) as usize
            } else {
                n_lclusters
            };
            let delta0 = (lcn - prev_head_lcn) as u16;
            let delta1 = next_head_lcn.saturating_sub(lcn) as u16;
            let advise: u16 = 2; // NONHEAD
            out.extend_from_slice(&advise.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // di_clusterofs = 0
            out.extend_from_slice(&delta0.to_le_bytes()); // di_u.delta[0]
            out.extend_from_slice(&delta1.to_le_bytes()); // di_u.delta[1]
        }
    }
    out
}

fn build_superblock_block(
    root_nid: u16,
    inos: u64,
    build_time: u64,
    blocks: u32,
    uuid_str: &str,
    volume_name: &str,
    feature_incompat: u32,
) -> Result<[u8; BLOCK_SIZE_USIZE]> {
    let mut blk = [0u8; BLOCK_SIZE_USIZE];
    let sb = &mut blk[EROFS_SUPER_OFFSET as usize..EROFS_SUPER_OFFSET as usize + 128];

    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
    // sb[4..8] checksum filled after populating block.
    let compat = EROFS_FEATURE_COMPAT_SB_CHKSUM | EROFS_FEATURE_COMPAT_MTIME;
    sb[8..12].copy_from_slice(&compat.to_le_bytes());
    sb[12] = BLKSZBITS;
    sb[13] = 0; // sb_extslots
    sb[14..16].copy_from_slice(&root_nid.to_le_bytes());
    sb[16..24].copy_from_slice(&inos.to_le_bytes());
    sb[24..32].copy_from_slice(&build_time.to_le_bytes());
    sb[32..36].copy_from_slice(&0u32.to_le_bytes()); // build_time_nsec
    sb[36..40].copy_from_slice(&blocks.to_le_bytes());
    sb[40..44].copy_from_slice(&META_BLKADDR.to_le_bytes());
    sb[44..48].copy_from_slice(&0u32.to_le_bytes()); // xattr_blkaddr (inline only)
    let uuid_bytes = parse_uuid(uuid_str);
    sb[48..64].copy_from_slice(&uuid_bytes);
    let vol_bytes = volume_name.as_bytes();
    let vlen = vol_bytes.len().min(16);
    sb[64..64 + vlen].copy_from_slice(&vol_bytes[..vlen]);
    sb[80..84].copy_from_slice(&feature_incompat.to_le_bytes());
    if feature_incompat & EROFS_FEATURE_INCOMPAT_ZERO_PADDING != 0 {
        // Set lz4_max_distance = 65535 (required for kernel lz4_0padding compatibility).
        sb[84..86].copy_from_slice(&65535u16.to_le_bytes());
    }

    let csum = crc32c_raw(&blk[EROFS_SUPER_OFFSET as usize..]);
    blk[EROFS_SUPER_OFFSET as usize + 4..EROFS_SUPER_OFFSET as usize + 8]
        .copy_from_slice(&csum.to_le_bytes());
    Ok(blk)
}

fn encode_inode(entry: &PlannedEntry, build_time: u64) -> Vec<u8> {
    let ftype_bits = match entry.kind.as_str() {
        "dir" => S_IFDIR,
        "symlink" => S_IFLNK,
        _ => S_IFREG,
    };
    let mode = (ftype_bits | (entry.meta.mode & 0o7777)) as u16;
    let xattr_icount = xattr_icount_for_len(entry.xattr_ibody.len());
    let ver = if entry.use_extended_inode {
        EROFS_INODE_LAYOUT_EXTENDED
    } else {
        EROFS_INODE_LAYOUT_COMPACT
    };
    let i_format = ver | (entry.layout << 1);

    let mut out = Vec::with_capacity(entry.inode_size as usize + entry.xattr_ibody.len());
    if !entry.use_extended_inode {
        let mut buf = [0u8; 32];
        buf[0..2].copy_from_slice(&i_format.to_le_bytes());
        buf[2..4].copy_from_slice(&xattr_icount.to_le_bytes());
        buf[4..6].copy_from_slice(&mode.to_le_bytes());
        buf[6..8].copy_from_slice(&(entry.nlink as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&(entry.file_size as u32).to_le_bytes());
        buf[16..20].copy_from_slice(&entry.raw_blkaddr.to_le_bytes());
        buf[20..24].copy_from_slice(&entry.ino.to_le_bytes());
        buf[24..26].copy_from_slice(&(entry.meta.uid as u16).to_le_bytes());
        buf[26..28].copy_from_slice(&(entry.meta.gid as u16).to_le_bytes());
        out.extend_from_slice(&buf);
    } else {
        let mut buf = [0u8; 64];
        let mtime = if entry.meta.mtime == 0 {
            build_time
        } else {
            entry.meta.mtime
        };
        buf[0..2].copy_from_slice(&i_format.to_le_bytes());
        buf[2..4].copy_from_slice(&xattr_icount.to_le_bytes());
        buf[4..6].copy_from_slice(&mode.to_le_bytes());
        buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // reserved
        buf[8..16].copy_from_slice(&entry.file_size.to_le_bytes());
        buf[16..20].copy_from_slice(&entry.raw_blkaddr.to_le_bytes());
        buf[20..24].copy_from_slice(&entry.ino.to_le_bytes());
        buf[24..28].copy_from_slice(&entry.meta.uid.to_le_bytes());
        buf[28..32].copy_from_slice(&entry.meta.gid.to_le_bytes());
        buf[32..40].copy_from_slice(&mtime.to_le_bytes());
        buf[40..44].copy_from_slice(&0u32.to_le_bytes()); // mtime_nsec
        buf[44..48].copy_from_slice(&entry.nlink.to_le_bytes());
        out.extend_from_slice(&buf);
    }

    out.extend_from_slice(&entry.xattr_ibody);
    if !entry.z_index_bytes.is_empty() {
        let aligned = align_up(out.len() as u64, 8) as usize;
        if aligned > out.len() {
            out.resize(aligned, 0);
        }
        out.extend_from_slice(&entry.z_index_bytes);
    }
    out
}

fn build_xattr_ibody(meta: &ResolvedEntry) -> Result<Vec<u8>> {
    let mut entries: Vec<(u8, Vec<u8>, Vec<u8>)> = Vec::new();
    if let Some(ctx) = &meta.selinux {
        entries.push((6, b"selinux".to_vec(), ctx.as_bytes().to_vec()));
    }
    let sorted: BTreeMap<&String, &String> = meta.xattrs.iter().collect();
    for (k, v) in sorted {
        let (idx, suffix) = split_xattr_prefix(k);
        let val = decode_xattr_value(v);
        entries.push((idx, suffix.as_bytes().to_vec(), val));
    }

    if entries.is_empty() {
        return Ok(Vec::new());
    }

    // 12-byte erofs_xattr_ibody_header followed by 4-byte aligned entries.
    let mut body = vec![0u8; 12];
    for (idx, name, val) in entries {
        let name_len = u8::try_from(name.len()).map_err(|_| {
            Error::InvalidFormat(format!(
                "EROFS xattr name too long ({} > {})",
                name.len(),
                u8::MAX
            ))
        })?;
        let val_len = u16::try_from(val.len()).map_err(|_| {
            Error::InvalidFormat(format!(
                "EROFS xattr value too long ({} > {})",
                val.len(),
                u16::MAX
            ))
        })?;
        body.push(name_len);
        body.push(idx);
        body.extend_from_slice(&val_len.to_le_bytes());
        body.extend_from_slice(&name);
        body.extend_from_slice(&val);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
    }
    Ok(body)
}

fn pack_dir_blocks(dirents: &[(Vec<u8>, u64, u8)]) -> Result<(Vec<[u8; BLOCK_SIZE_USIZE]>, u64)> {
    let mut blocks = Vec::new();
    let mut i = 0usize;

    while i < dirents.len() {
        let mut blk = [0u8; BLOCK_SIZE_USIZE];
        let mut end = i;
        let mut names_len = 0usize;

        while end < dirents.len() {
            let count = end - i + 1;
            let next_names = names_len + dirents[end].0.len();
            if count * 12 + next_names > BLOCK_SIZE_USIZE {
                break;
            }
            names_len = next_names;
            end += 1;
        }
        if end == i {
            return Err(Error::InvalidFormat(format!(
                "EROFS dirent too large for single block ({} bytes)",
                12 + dirents[i].0.len()
            )));
        }

        let count = end - i;
        let mut name_cursor = count * 12;
        for (j, (name, nid, ftype)) in dirents[i..end].iter().enumerate() {
            let d = &mut blk[j * 12..(j + 1) * 12];
            d[0..8].copy_from_slice(&nid.to_le_bytes());
            d[8..10].copy_from_slice(&(name_cursor as u16).to_le_bytes());
            d[10] = *ftype;
            d[11] = 0;
            blk[name_cursor..name_cursor + name.len()].copy_from_slice(name);
            name_cursor += name.len();
        }

        blocks.push(blk);
        i = end;
    }

    let total_size = if blocks.is_empty() {
        0
    } else {
        // Compute logical size up to end of last name in last block.
        let last = blocks.last().expect("non-empty blocks");
        let first_nameoff = u16::from_le_bytes([last[8], last[9]]) as usize;
        let count = first_nameoff / 12;
        let last_name_start = if count > 0 {
            u16::from_le_bytes([last[(count - 1) * 12 + 8], last[(count - 1) * 12 + 9]]) as usize
        } else {
            0
        };
        let last_name_len = dirents
            .last()
            .map(|(n, _, _)| n.len())
            .unwrap_or(0);
        ((blocks.len() - 1) * BLOCK_SIZE_USIZE + last_name_start + last_name_len) as u64
    };

    Ok((blocks, total_size))
}

fn needs_extended_inode(size: u64, meta: &ResolvedEntry, build_time: u64) -> bool {
    size > u64::from(u32::MAX)
        || meta.uid > u16::MAX as u32
        || meta.gid > u16::MAX as u32
        || (meta.mtime != 0 && meta.mtime != build_time)
}

fn xattr_icount_for_len(len: usize) -> u16 {
    if len == 0 {
        0
    } else {
        (1 + (len - 12).div_ceil(4)) as u16
    }
}

fn split_parent_name(logical_path: &str) -> (String, String) {
    match logical_path.rfind('/') {
        Some(0) => ("/".into(), logical_path[1..].into()),
        Some(idx) => (logical_path[..idx].into(), logical_path[idx + 1..].into()),
        None => ("/".into(), logical_path.into()),
    }
}

fn split_xattr_prefix(key: &str) -> (u8, &str) {
    if let Some(rest) = key.strip_prefix("user.") {
        (1, rest)
    } else if key == "system.posix_acl_access" {
        (2, "")
    } else if key == "system.posix_acl_default" {
        (3, "")
    } else if let Some(rest) = key.strip_prefix("trusted.") {
        (4, rest)
    } else if let Some(rest) = key.strip_prefix("lustre.") {
        (5, rest)
    } else if let Some(rest) = key.strip_prefix("security.") {
        (6, rest)
    } else {
        (0, key)
    }
}

fn decode_xattr_value(val: &str) -> Vec<u8> {
    if let Some(hex) = val.strip_prefix("0x")
        && hex.len().is_multiple_of(2)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let pair = std::str::from_utf8(&bytes[i..i + 2]).unwrap_or("00");
            out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
            i += 2;
        }
        return out;
    }
    val.as_bytes().to_vec()
}

fn parse_uuid(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut out = [0u8; 16];
    if hex.len() == 32 {
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
    }
    out
}

/// Raw CRC32C (Castagnoli) without final inversion, matching EROFS `erofs_crc32c`.
pub(crate) fn crc32c_raw(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[inline]
fn align_up(val: u64, align: u64) -> u64 {
    val.div_ceil(align) * align
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_known_erofs_convention() {
        // Known check: CRC32C of "123456789" with final XOR is 0xE3069283,
        // so raw (without final XOR) is 0xE3069283 ^ 0xFFFFFFFF = 0x1CF96D7C.
        assert_eq!(crc32c_raw(b"123456789"), 0x1CF9_6D7C);
    }

    #[test]
    fn pack_dir_blocks_sorts_and_computes_exact_size() {
        let dirents = vec![
            (b".".to_vec(), 0, EROFS_FT_DIR),
            (b"..".to_vec(), 0, EROFS_FT_DIR),
            (b"etc".to_vec(), 5, EROFS_FT_DIR),
        ];
        let (blocks, size) = pack_dir_blocks(&dirents).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(size, (3 * 12 + 1 + 2 + 3) as u64);
    }

    #[test]
    fn pack_dir_blocks_rejects_oversized_dirent() {
        let dirents = vec![(vec![b'a'; BLOCK_SIZE_USIZE], 1, EROFS_FT_REG_FILE)];
        assert!(pack_dir_blocks(&dirents).is_err());
    }

    #[test]
    fn build_xattr_ibody_rejects_oversized_name_or_value() {
        let mut meta = ResolvedEntry {
            uid: 0,
            gid: 0,
            mode: 0o644,
            mtime: 0,
            selinux: None,
            xattrs: BTreeMap::new(),
        };
        meta.xattrs.insert(format!("user.{}", "x".repeat(256)), "ok".into());
        assert!(build_xattr_ibody(&meta).is_err());

        meta.xattrs.clear();
        meta.xattrs.insert("user.big".into(), "y".repeat(u16::MAX as usize + 1));
        assert!(build_xattr_ibody(&meta).is_err());
    }
}
