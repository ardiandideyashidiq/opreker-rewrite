//! Pure-Rust ext2/ext3/ext4 metadata scanner and parallel rootless unpacker.
//!
//! Implements the Linux kernel ext4 on-disk layout:
//! - Superblock (`0xEF53` at offset `1024`)
//! - 32-byte and 64-byte block group descriptors
//! - Classic and large inodes (`i_extra_isize`, 32-bit UID/GID, 48-bit `i_file_acl`)
//! - Extent B-trees (`0xF30A`, depth `0..=5`, unwritten extents, holes)
//! - Legacy direct / single / double / triple indirect block maps
//! - Fast symlinks (inline in `i_block[0..60]`)
//! - Directory entries (`ext4_dir_entry_2`, skipping checksum tail `0xDE`)
//! - Inline (`ibody`) and external block extended attributes (`security.selinux`, etc.)
//!
//! Writes the same `meta.json` format as [`crate::erofs`] with `"format": "ext4"`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use tracing::{debug, info, warn};

use crate::erofs::{ErofsSuperblock, FsEntryMeta, ImageMeta, infer_mount_point};
use crate::progress::spinner;
use crate::{Error, Result};

/// Offset of the ext2/3/4 superblock within an image file.
pub const EXT4_SUPER_OFFSET: u64 = 1024;
/// Offset of `s_magic` relative to the start of the superblock.
pub const EXT4_MAGIC_REL_OFFSET: u64 = 0x38;
/// ext2/3/4 superblock magic (`0xEF53`, little-endian).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;

/// Root directory inode number in ext2/3/4.
const EXT4_ROOT_INO: u32 = 2;
/// Standard legacy inode size.
const EXT4_GOOD_OLD_INODE_SIZE: usize = 128;
/// Extent header magic (`0xF30A`).
const EXT4_EXT_MAGIC: u16 = 0xF30A;
/// Extended attribute block/ibody magic (`0xEA020000`).
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;

/// Feature incompat flags.
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;

/// Inode flags.
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

/// Directory entry checksum tail file_type sentinel.
const EXT4_FT_DIR_CSUM: u8 = 0xDE;

/// POSIX file mode masks.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;

/// Parsed ext4 superblock and group descriptor table.
#[derive(Debug, Clone)]
pub struct Ext4Superblock {
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub first_data_block: u32,
    pub block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub desc_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub build_time: u64,
    pub uuid: String,
    pub volume_name: String,
    pub is_64bit: bool,
    pub group_inode_tables: Vec<u64>,
}

/// Statistics returned after unpacking an ext4 image.
#[derive(Debug, Clone)]
pub struct Ext4UnpackReport {
    pub image_path: PathBuf,
    pub out_dir: PathBuf,
    pub entry_count: usize,
    pub mount_point: String,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
struct Ext4Inode {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    flags: u32,
    file_acl: u64,
    i_block: [u8; 60],
    ibody_xattr: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Extent {
    logical: u32,
    len: u32,
    physical: u64,
    unwritten: bool,
}

struct ExtractTask {
    path: String,
    inode: Ext4Inode,
    kind: &'static str,
}

/// Returns `true` if `path` looks like an ext2/ext3/ext4 image (`0xEF53` at offset `0x438`).
pub fn is_ext4_image(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    if file
        .read_exact_at(&mut magic, EXT4_SUPER_OFFSET + EXT4_MAGIC_REL_OFFSET)
        .is_err()
    {
        return false;
    }
    u16::from_le_bytes(magic) == EXT4_SUPER_MAGIC
}

/// Parse the ext4 superblock and block group descriptor table.
pub fn read_superblock(file: &File) -> Result<Ext4Superblock> {
    let mut raw = [0u8; 1024];
    file.read_exact_at(&mut raw, EXT4_SUPER_OFFSET)?;

    let magic = read_u16_le(&raw, 0x38);
    if magic != EXT4_SUPER_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid ext4 superblock magic: 0x{magic:04x} (expected 0x{EXT4_SUPER_MAGIC:04x})"
        )));
    }

    let inodes_count = read_u32_le(&raw, 0x00);
    let blocks_count_lo = read_u32_le(&raw, 0x04);
    let first_data_block = read_u32_le(&raw, 0x14);
    let log_block_size = read_u32_le(&raw, 0x18);
    if log_block_size > 6 {
        return Err(Error::InvalidFormat(format!(
            "unsupported ext4 s_log_block_size: {log_block_size}"
        )));
    }
    let block_size = 1024u32 << log_block_size;
    let blocks_per_group = read_u32_le(&raw, 0x20);
    let inodes_per_group = read_u32_le(&raw, 0x28);
    if blocks_per_group == 0 || inodes_per_group == 0 {
        return Err(Error::InvalidFormat(
            "invalid ext4 superblock: zero blocks/inodes per group".into(),
        ));
    }

    let wtime = u64::from(read_u32_le(&raw, 0x30));
    let rev_level = read_u32_le(&raw, 0x4C);
    let inode_size = if rev_level >= 1 {
        read_u16_le(&raw, 0x58).max(EXT4_GOOD_OLD_INODE_SIZE as u16)
    } else {
        EXT4_GOOD_OLD_INODE_SIZE as u16
    };

    let feature_compat = read_u32_le(&raw, 0x5C);
    let feature_incompat = read_u32_le(&raw, 0x60);
    let feature_ro_compat = read_u32_le(&raw, 0x64);
    let is_64bit = (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;

    let raw_desc_size = read_u16_le(&raw, 0xFE);
    let desc_size = if is_64bit && raw_desc_size >= 32 {
        raw_desc_size
    } else {
        32
    };

    let blocks_count_hi = if is_64bit {
        read_u32_le(&raw, 0x150)
    } else {
        0
    };
    let blocks_count = (u64::from(blocks_count_hi) << 32) | u64::from(blocks_count_lo);

    let mkfs_time = u64::from(read_u32_le(&raw, 0x10C));
    let build_time = if mkfs_time != 0 { mkfs_time } else { wtime };

    let uuid = format_uuid(&raw[0x68..0x78]);
    let vol_raw = &raw[0x78..0x88];
    let vol_end = vol_raw.iter().position(|&b| b == 0).unwrap_or(vol_raw.len());
    let volume_name = String::from_utf8_lossy(&vol_raw[..vol_end]).into_owned();

    // Group descriptor table immediately follows the superblock block.
    let file_len = file.metadata()?.len();
    let gdt_block = if block_size == 1024 { 2u64 } else { 1u64 };
    let gdt_off = gdt_block
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| Error::InvalidFormat("ext4 GDT offset overflow".into()))?;
    let num_groups_u64 = blocks_count
        .saturating_sub(u64::from(first_data_block))
        .div_ceil(u64::from(blocks_per_group));
    let dsz = usize::from(desc_size);
    let gdt_len_u64 = num_groups_u64
        .checked_mul(dsz as u64)
        .ok_or_else(|| Error::InvalidFormat("ext4 GDT size overflow".into()))?;
    let gdt_end = gdt_off
        .checked_add(gdt_len_u64)
        .ok_or_else(|| Error::InvalidFormat("ext4 GDT end overflow".into()))?;
    if gdt_end > file_len {
        return Err(Error::InvalidFormat(format!(
            "ext4 group descriptor table ({num_groups_u64} groups, {gdt_len_u64} bytes) exceeds image size ({file_len} bytes)"
        )));
    }
    let num_groups = usize::try_from(num_groups_u64)
        .map_err(|_| Error::InvalidFormat("ext4 group count exceeds platform usize".into()))?;
    let mut gdt_buf = vec![0u8; gdt_len_u64 as usize];
    file.read_exact_at(&mut gdt_buf, gdt_off)?;

    let mut group_inode_tables = Vec::with_capacity(num_groups);
    for g in 0..num_groups {
        let off = g * dsz;
        let lo = u64::from(read_u32_le(&gdt_buf, off + 0x08));
        let hi = if is_64bit && dsz >= 0x2C {
            u64::from(read_u32_le(&gdt_buf, off + 0x28))
        } else {
            0
        };
        group_inode_tables.push((hi << 32) | lo);
    }

    Ok(Ext4Superblock {
        inodes_count,
        blocks_count,
        first_data_block,
        block_size,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        feature_compat,
        feature_incompat,
        feature_ro_compat,
        build_time,
        uuid,
        volume_name,
        is_64bit,
        group_inode_tables,
    })
}

/// Unpack an ext2/ext3/ext4 image into `rootfs_dir` and write metadata to `meta_path`
/// purely in Rust with `rayon` parallel extraction.
pub fn unpack_ext4(
    image_path: &Path,
    rootfs_dir: &Path,
    meta_path: &Path,
) -> Result<Ext4UnpackReport> {
    let start = Instant::now();
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;

    let pb = spinner(&format!(
        "scanning ext4 metadata for {}",
        image_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
    ));

    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut tasks = Vec::new();
    walk_dir(
        &file,
        &sb,
        EXT4_ROOT_INO,
        "/",
        &mut visited,
        &mut entries,
        &mut tasks,
    )?;
    debug!(entries = entries.len(), "scanned ext4 metadata");

    let default_selinux = infer_default_selinux(&entries);
    let mount_point = infer_mount_point(image_path);
    let meta = ImageMeta {
        format: "ext4".into(),
        source_image: image_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image.img")
            .into(),
        mount_point: mount_point.clone(),
        compressor: "none".into(),
        superblock: ErofsSuperblock {
            block_size: sb.block_size,
            blocks: sb.blocks_count.min(u64::from(u32::MAX)) as u32,
            inos: u64::from(sb.inodes_count),
            root_nid: u64::from(EXT4_ROOT_INO),
            meta_blkaddr: 0,
            xattr_blkaddr: 0,
            build_time: sb.build_time,
            feature_compat: sb.feature_compat,
            feature_incompat: sb.feature_incompat,
            uuid: sb.uuid.clone(),
            volume_name: sb.volume_name.clone(),
        },
        default_selinux,
        entries,
    };

    if rootfs_dir.exists() {
        fs::remove_dir_all(rootfs_dir)?;
    }
    fs::create_dir_all(rootfs_dir)?;

    pb.set_message(format!(
        "extracting {} entries from {} (pure-rust ext4 rayon)",
        meta.entries.len(),
        image_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
    ));

    // Phase 1: create directories sequentially so parallel writes never race parent creation.
    let mut file_tasks = Vec::new();
    let mut symlink_tasks = Vec::new();
    for task in tasks {
        match task.kind {
            "dir" => {
                if task.path != "/" {
                    fs::create_dir_all(rootfs_dir.join(task.path.trim_start_matches('/')))?;
                }
            }
            "symlink" => symlink_tasks.push(task),
            "file" => file_tasks.push(task),
            _ => {}
        }
    }

    // Phase 2: create symlinks sequentially.
    for task in symlink_tasks {
        let dest = rootfs_dir.join(task.path.trim_start_matches('/'));
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let target_bytes = read_symlink_bytes(&file, &sb, &task.inode)?;
        let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
        let _ = fs::remove_file(&dest);
        std::os::unix::fs::symlink(target_os, &dest)?;
    }

    // Phase 3: extract regular files in parallel via rayon (lock-free pread64 on shared File).
    let file_ref = &file;
    let sb_ref = &sb;
    let root_ref = rootfs_dir;
    file_tasks.par_iter().try_for_each(|task| -> Result<()> {
        let dest = root_ref.join(task.path.trim_start_matches('/'));
        extract_regular_file(file_ref, sb_ref, &task.inode, &dest)
    })?;

    if let Some(parent) = meta_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(meta_path, meta.to_json().to_pretty_string())?;

    pb.finish_and_clear();
    let elapsed = start.elapsed();
    info!(
        image = %image_path.display(),
        entries = meta.entries.len(),
        mount_point = %mount_point,
        elapsed_ms = elapsed.as_millis() as u64,
        "unpacked ext4 image (pure-rust)"
    );

    Ok(Ext4UnpackReport {
        image_path: image_path.to_path_buf(),
        out_dir: rootfs_dir.to_path_buf(),
        entry_count: meta.entries.len(),
        mount_point,
        elapsed,
    })
}

/// Extract a single file or directory `logical_path` from an ext4 image into `out_dir`
/// without unpacking the entire image.
pub fn dump_ext4_path(image_path: &Path, logical_path: &str, out_dir: &Path) -> Result<PathBuf> {
    let norm = if logical_path.starts_with('/') {
        logical_path.trim_end_matches('/').to_string()
    } else {
        format!("/{}", logical_path.trim_end_matches('/'))
    };
    let norm = if norm.is_empty() {
        "/".to_string()
    } else {
        norm
    };
    let rel = norm.trim_start_matches('/');
    let dest = out_dir.join(rel);

    let pb = spinner(&format!("dumping {norm} (ext4)"));
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;
    let ino = resolve_path_ino(&file, &sb, &norm)?;
    let inode = read_inode(&file, &sb, ino)?;

    match inode.mode & S_IFMT {
        S_IFDIR => {
            let mut visited = HashSet::new();
            dump_dir_recursive(&file, &sb, ino, &dest, &mut visited)?;
        }
        S_IFLNK => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let target_bytes = read_symlink_bytes(&file, &sb, &inode)?;
            let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
            let _ = fs::remove_file(&dest);
            std::os::unix::fs::symlink(target_os, &dest)?;
        }
        S_IFREG => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            extract_regular_file(&file, &sb, &inode, &dest)?;
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "cannot dump special ext4 entry {norm} (mode type 0o{other:o})"
            )));
        }
    }

    pb.finish_and_clear();
    debug!(path = %norm, dest = %dest.display(), "dumped ext4 path (pure-rust)");
    Ok(dest)
}

fn read_inode(file: &File, sb: &Ext4Superblock, ino: u32) -> Result<Ext4Inode> {
    if ino == 0 || ino > sb.inodes_count {
        return Err(Error::InvalidFormat(format!(
            "ext4 inode {ino} out of range (1..={})",
            sb.inodes_count
        )));
    }
    let idx = (ino - 1) as usize;
    let group = idx / (sb.inodes_per_group as usize);
    let offset_in_group = idx % (sb.inodes_per_group as usize);
    let table_blk = *sb.group_inode_tables.get(group).ok_or_else(|| {
        Error::InvalidFormat(format!(
            "ext4 block group {group} missing for inode {ino}"
        ))
    })?;
    let table_off = block_byte_offset(sb, table_blk)?;
    let inode_rel_off = (offset_in_group as u64)
        .checked_mul(u64::from(sb.inode_size))
        .ok_or_else(|| Error::InvalidFormat("ext4 inode offset overflow".into()))?;
    let off = table_off
        .checked_add(inode_rel_off)
        .ok_or_else(|| Error::InvalidFormat("ext4 inode byte offset overflow".into()))?;

    let mut raw = vec![0u8; usize::from(sb.inode_size)];
    file.read_exact_at(&mut raw, off)?;

    let mode = u32::from(read_u16_le(&raw, 0x00));
    let uid_lo = u32::from(read_u16_le(&raw, 0x02));
    let size_lo = u64::from(read_u32_le(&raw, 0x04));
    let mtime = u64::from(read_u32_le(&raw, 0x10));
    let gid_lo = u32::from(read_u16_le(&raw, 0x18));
    let flags = read_u32_le(&raw, 0x20);
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[0x28..0x64]);
    let file_acl_lo = u64::from(read_u32_le(&raw, 0x68));
    let size_hi = if (mode & S_IFMT) == S_IFREG {
        u64::from(read_u32_le(&raw, 0x6C))
    } else {
        0
    };
    let file_acl_hi = u64::from(read_u16_le(&raw, 0x76));
    let uid_hi = u32::from(read_u16_le(&raw, 0x78));
    let gid_hi = u32::from(read_u16_le(&raw, 0x7A));
    let extra_isize = if raw.len() >= EXT4_GOOD_OLD_INODE_SIZE + 2 {
        read_u16_le(&raw, 0x80)
    } else {
        0
    };
    let extra_start = EXT4_GOOD_OLD_INODE_SIZE + usize::from(extra_isize);
    let ibody_xattr = if extra_start + 4 < raw.len() {
        raw[extra_start..].to_vec()
    } else {
        Vec::new()
    };

    Ok(Ext4Inode {
        mode,
        uid: (uid_hi << 16) | uid_lo,
        gid: (gid_hi << 16) | gid_lo,
        size: (size_hi << 32) | size_lo,
        mtime,
        flags,
        file_acl: (file_acl_hi << 32) | file_acl_lo,
        i_block,
        ibody_xattr,
    })
}

fn walk_dir(
    file: &File,
    sb: &Ext4Superblock,
    ino: u32,
    logical_path: &str,
    visited: &mut HashSet<u32>,
    entries: &mut BTreeMap<String, FsEntryMeta>,
    tasks: &mut Vec<ExtractTask>,
) -> Result<()> {
    if !visited.insert(ino) {
        return Ok(());
    }
    let inode = read_inode(file, sb, ino)?;
    let (selinux, xattrs) = read_xattrs(file, sb, &inode)?;
    entries.insert(
        logical_path.to_string(),
        FsEntryMeta {
            path: logical_path.to_string(),
            kind: "dir".into(),
            uid: inode.uid,
            gid: inode.gid,
            mode: inode.mode,
            mtime: inode.mtime,
            selinux,
            xattrs,
        },
    );
    tasks.push(ExtractTask {
        path: logical_path.to_string(),
        inode: inode.clone(),
        kind: "dir",
    });

    for (name, child_ino) in read_dir_entries(file, sb, &inode)? {
        let child_path = if logical_path == "/" {
            format!("/{name}")
        } else {
            format!("{logical_path}/{name}")
        };
        let child_inode = read_inode(file, sb, child_ino)?;
        match child_inode.mode & S_IFMT {
            S_IFDIR => {
                walk_dir(file, sb, child_ino, &child_path, visited, entries, tasks)?;
            }
            S_IFLNK => {
                let (selinux, xattrs) = read_xattrs(file, sb, &child_inode)?;
                entries.insert(
                    child_path.clone(),
                    FsEntryMeta {
                        path: child_path.clone(),
                        kind: "symlink".into(),
                        uid: child_inode.uid,
                        gid: child_inode.gid,
                        mode: child_inode.mode,
                        mtime: child_inode.mtime,
                        selinux,
                        xattrs,
                    },
                );
                tasks.push(ExtractTask {
                    path: child_path,
                    inode: child_inode,
                    kind: "symlink",
                });
            }
            S_IFREG => {
                let (selinux, xattrs) = read_xattrs(file, sb, &child_inode)?;
                entries.insert(
                    child_path.clone(),
                    FsEntryMeta {
                        path: child_path.clone(),
                        kind: "file".into(),
                        uid: child_inode.uid,
                        gid: child_inode.gid,
                        mode: child_inode.mode,
                        mtime: child_inode.mtime,
                        selinux,
                        xattrs,
                    },
                );
                tasks.push(ExtractTask {
                    path: child_path,
                    inode: child_inode,
                    kind: "file",
                });
            }
            other => {
                let kind = match other {
                    S_IFCHR => "char",
                    S_IFBLK => "block",
                    S_IFIFO => "fifo",
                    S_IFSOCK => "sock",
                    _ => "other",
                };
                let (selinux, xattrs) = read_xattrs(file, sb, &child_inode)?;
                entries.insert(
                    child_path.clone(),
                    FsEntryMeta {
                        path: child_path,
                        kind: kind.into(),
                        uid: child_inode.uid,
                        gid: child_inode.gid,
                        mode: child_inode.mode,
                        mtime: child_inode.mtime,
                        selinux,
                        xattrs,
                    },
                );
            }
        }
    }
    Ok(())
}

fn resolve_path_ino(file: &File, sb: &Ext4Superblock, logical_path: &str) -> Result<u32> {
    if logical_path == "/" {
        return Ok(EXT4_ROOT_INO);
    }
    let mut cur_ino = EXT4_ROOT_INO;
    for part in logical_path.trim_start_matches('/').split('/') {
        if part.is_empty() {
            continue;
        }
        let inode = read_inode(file, sb, cur_ino)?;
        let entries = read_dir_entries(file, sb, &inode)?;
        let Some((_, child_ino)) = entries.into_iter().find(|(n, _)| n == part) else {
            return Err(Error::PartitionNotFound(format!(
                "path not found in ext4 image: {logical_path}"
            )));
        };
        cur_ino = child_ino;
    }
    Ok(cur_ino)
}

fn dump_dir_recursive(
    file: &File,
    sb: &Ext4Superblock,
    ino: u32,
    dest_dir: &Path,
    visited: &mut HashSet<u32>,
) -> Result<()> {
    if !visited.insert(ino) {
        return Ok(());
    }
    fs::create_dir_all(dest_dir)?;
    let inode = read_inode(file, sb, ino)?;
    for (name, child_ino) in read_dir_entries(file, sb, &inode)? {
        let child_dest = dest_dir.join(&name);
        let child_inode = read_inode(file, sb, child_ino)?;
        match child_inode.mode & S_IFMT {
            S_IFDIR => dump_dir_recursive(file, sb, child_ino, &child_dest, visited)?,
            S_IFLNK => {
                let target_bytes = read_symlink_bytes(file, sb, &child_inode)?;
                let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
                let _ = fs::remove_file(&child_dest);
                std::os::unix::fs::symlink(target_os, &child_dest)?;
            }
            S_IFREG => extract_regular_file(file, sb, &child_inode, &child_dest)?,
            _ => {}
        }
    }
    Ok(())
}

fn read_dir_entries(file: &File, sb: &Ext4Superblock, inode: &Ext4Inode) -> Result<Vec<(String, u32)>> {
    let data = read_inode_bytes(file, sb, inode, 64 * 1024 * 1024)?;
    let blksz = sb.block_size as usize;
    let mut out = Vec::new();
    let mut blk_start = 0usize;

    while blk_start < data.len() {
        let blk_end = (blk_start + blksz).min(data.len());
        let mut pos = blk_start;
        while pos + 8 <= blk_end {
            let child_ino = read_u32_le(&data, pos);
            let rec_len = usize::from(read_u16_le(&data, pos + 4));
            let name_len = usize::from(data[pos + 6]);
            let file_type = data[pos + 7];

            if rec_len < 8 || pos + rec_len > blk_end {
                break;
            }
            if child_ino != 0 && file_type != EXT4_FT_DIR_CSUM && name_len > 0 && pos + 8 + name_len <= pos + rec_len {
                let raw_name = &data[pos + 8..pos + 8 + name_len];
                if raw_name.contains(&b'/') || raw_name.contains(&0) {
                    return Err(Error::InvalidFormat(format!(
                        "ext4 directory entry contains invalid path character: {:?}",
                        String::from_utf8_lossy(raw_name)
                    )));
                }
                let name = String::from_utf8_lossy(raw_name).into_owned();
                if name != "." && name != ".." {
                    out.push((name, child_ino));
                }
            }
            pos += rec_len;
        }
        blk_start += blksz;
    }
    Ok(out)
}

fn read_symlink_bytes(file: &File, sb: &Ext4Superblock, inode: &Ext4Inode) -> Result<Vec<u8>> {
    if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
        return Err(Error::InvalidFormat(
            "ext4 inline data (EXT4_INLINE_DATA_FL) is not yet supported".into(),
        ));
    }
    if inode.size <= 60 && (inode.flags & EXT4_EXTENTS_FL) == 0 {
        Ok(inode.i_block[..inode.size as usize].to_vec())
    } else {
        read_inode_bytes(file, sb, inode, 4096)
    }
}

fn read_inode_bytes(
    file: &File,
    sb: &Ext4Superblock,
    inode: &Ext4Inode,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let img_max = sb
        .blocks_count
        .checked_mul(u64::from(sb.block_size))
        .unwrap_or(max_bytes)
        .min(max_bytes);
    if inode.size > img_max {
        return Err(Error::InvalidFormat(format!(
            "ext4 inode size ({}) exceeds safety limit ({img_max})",
            inode.size
        )));
    }
    let mut out = Vec::with_capacity(inode.size as usize);
    write_inode_data(file, sb, inode, &mut out)?;
    Ok(out)
}

fn extract_regular_file(file: &File, sb: &Ext4Superblock, inode: &Ext4Inode, dest: &Path) -> Result<()> {
    let out_file = File::create(dest)?;
    let buf_cap = (inode.size as usize).clamp(4096, 256 * 1024);
    let mut writer = BufWriter::with_capacity(buf_cap, out_file);
    write_inode_data(file, sb, inode, &mut writer)?;
    writer.flush()?;
    let perm_mode = (inode.mode & 0o777) | 0o600;
    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(perm_mode));
    Ok(())
}

fn block_byte_offset(sb: &Ext4Superblock, blk: u64) -> Result<u64> {
    if blk >= sb.blocks_count {
        return Err(Error::InvalidFormat(format!(
            "ext4 block {blk} out of bounds (blocks_count={})",
            sb.blocks_count
        )));
    }
    blk.checked_mul(u64::from(sb.block_size))
        .ok_or_else(|| Error::InvalidFormat("ext4 block byte offset overflow".into()))
}

fn write_inode_data<W: Write>(
    file: &File,
    sb: &Ext4Superblock,
    inode: &Ext4Inode,
    writer: &mut W,
) -> Result<()> {
    if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
        return Err(Error::InvalidFormat(
            "ext4 inline data (EXT4_INLINE_DATA_FL) is not yet supported".into(),
        ));
    }
    if inode.size == 0 {
        return Ok(());
    }
    let blksz = u64::from(sb.block_size);
    let total_blocks = inode.size.div_ceil(blksz);
    let mut remaining = inode.size;

    if (inode.flags & EXT4_EXTENTS_FL) != 0 {
        let mut extents = Vec::new();
        collect_extents(file, sb, &inode.i_block, 0, &mut extents)?;
        extents.sort_by_key(|e| e.logical);

        let mut cur_logical = 0u64;
        let copy_buf_len = (inode.size as usize).clamp(4096, 256 * 1024);
        let mut buf = vec![0u8; copy_buf_len];
        for ext in extents {
            let ext_start = u64::from(ext.logical);
            if ext_start < cur_logical {
                return Err(Error::InvalidFormat(format!(
                    "overlapping ext4 extents at logical block {ext_start} (cursor at {cur_logical})"
                )));
            }
            if ext_start > cur_logical {
                let hole_bytes = (ext_start - cur_logical)
                    .checked_mul(blksz)
                    .ok_or_else(|| Error::InvalidFormat("ext4 hole size overflow".into()))?;
                let n = hole_bytes.min(remaining);
                write_zeros(writer, n, &mut buf)?;
                remaining -= n;
                cur_logical = ext_start;
                if remaining == 0 {
                    break;
                }
            }
            let ext_bytes = u64::from(ext.len)
                .checked_mul(blksz)
                .ok_or_else(|| Error::InvalidFormat("ext4 extent byte length overflow".into()))?;
            let n = ext_bytes.min(remaining);
            if ext.unwritten || ext.physical == 0 {
                write_zeros(writer, n, &mut buf)?;
            } else {
                let phys_off = block_byte_offset(sb, ext.physical)?;
                copy_range(file, phys_off, n, writer, &mut buf)?;
            }
            remaining -= n;
            cur_logical = cur_logical
                .checked_add(u64::from(ext.len))
                .ok_or_else(|| Error::InvalidFormat("ext4 logical cursor overflow".into()))?;
            if remaining == 0 {
                break;
            }
        }
        if remaining > 0 {
            write_zeros(writer, remaining, &mut buf)?;
        }
    } else {
        let mut buf = vec![0u8; blksz as usize];
        for logical in 0..total_blocks {
            let want = remaining.min(blksz) as usize;
            let phys = resolve_legacy_block(file, sb, &inode.i_block, logical)?;
            if phys == 0 {
                buf[..want].fill(0);
            } else {
                let phys_off = block_byte_offset(sb, phys)?;
                file.read_exact_at(&mut buf[..want], phys_off)?;
            }
            writer.write_all(&buf[..want])?;
            remaining -= want as u64;
        }
    }
    Ok(())
}

fn collect_extents(
    file: &File,
    sb: &Ext4Superblock,
    node: &[u8],
    depth_guard: u16,
    out: &mut Vec<Extent>,
) -> Result<()> {
    if depth_guard > 8 || node.len() < 12 {
        return Err(Error::InvalidFormat("corrupt ext4 extent tree".into()));
    }
    let eh_magic = read_u16_le(node, 0x00);
    if eh_magic != EXT4_EXT_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid ext4 extent header magic: 0x{eh_magic:04x}"
        )));
    }
    let entries = usize::from(read_u16_le(node, 0x02));
    let depth = read_u16_le(node, 0x06);

    if depth == 0 {
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                break;
            }
            let logical = read_u32_le(node, off);
            let raw_len = read_u16_le(node, off + 4);
            let (len, unwritten) = if raw_len > 32768 {
                (u32::from(raw_len - 32768), true)
            } else {
                (u32::from(raw_len), false)
            };
            let start_hi = u64::from(read_u16_le(node, off + 6));
            let start_lo = u64::from(read_u32_le(node, off + 8));
            out.push(Extent {
                logical,
                len,
                physical: (start_hi << 32) | start_lo,
                unwritten,
            });
        }
    } else {
        let mut child_buf = vec![0u8; sb.block_size as usize];
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                break;
            }
            let leaf_lo = u64::from(read_u32_le(node, off + 4));
            let leaf_hi = u64::from(read_u16_le(node, off + 8));
            let leaf_blk = (leaf_hi << 32) | leaf_lo;
            let leaf_off = block_byte_offset(sb, leaf_blk)?;
            file.read_exact_at(&mut child_buf, leaf_off)?;
            collect_extents(file, sb, &child_buf, depth_guard + 1, out)?;
        }
    }
    Ok(())
}

fn resolve_legacy_block(
    file: &File,
    sb: &Ext4Superblock,
    i_block: &[u8; 60],
    logical: u64,
) -> Result<u64> {
    let ptrs_per_blk = u64::from(sb.block_size / 4);
    if logical < 12 {
        return Ok(u64::from(read_u32_le(i_block, (logical as usize) * 4)));
    }
    let idx = logical - 12;
    if idx < ptrs_per_blk {
        let ind = u64::from(read_u32_le(i_block, 12 * 4));
        return read_indirect_ptr(file, sb, ind, idx);
    }
    let idx = idx - ptrs_per_blk;
    let dind_cap = ptrs_per_blk * ptrs_per_blk;
    if idx < dind_cap {
        let dind = u64::from(read_u32_le(i_block, 13 * 4));
        let ind = read_indirect_ptr(file, sb, dind, idx / ptrs_per_blk)?;
        return read_indirect_ptr(file, sb, ind, idx % ptrs_per_blk);
    }
    let idx = idx - dind_cap;
    let tind = u64::from(read_u32_le(i_block, 14 * 4));
    let dind = read_indirect_ptr(file, sb, tind, idx / dind_cap)?;
    let rem = idx % dind_cap;
    let ind = read_indirect_ptr(file, sb, dind, rem / ptrs_per_blk)?;
    read_indirect_ptr(file, sb, ind, rem % ptrs_per_blk)
}

fn read_indirect_ptr(file: &File, sb: &Ext4Superblock, table_blk: u64, index: u64) -> Result<u64> {
    if table_blk == 0 {
        return Ok(0);
    }
    let base = block_byte_offset(sb, table_blk)?;
    let entry_off = index
        .checked_mul(4)
        .and_then(|d| base.checked_add(d))
        .ok_or_else(|| Error::InvalidFormat("ext4 indirect pointer offset overflow".into()))?;
    let mut b = [0u8; 4];
    file.read_exact_at(&mut b, entry_off)?;
    Ok(u64::from(u32::from_le_bytes(b)))
}

fn read_xattrs(
    file: &File,
    sb: &Ext4Superblock,
    inode: &Ext4Inode,
) -> Result<(Option<String>, BTreeMap<String, String>)> {
    let mut selinux = None;
    let mut xattrs = BTreeMap::new();

    // 1. Inline (ibody) extended attributes reused from `read_inode`.
    if inode.ibody_xattr.len() >= 4 && read_u32_le(&inode.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
        parse_xattr_region(
            &inode.ibody_xattr[4..],
            &inode.ibody_xattr[4..],
            &mut selinux,
            &mut xattrs,
        );
    }

    // 2. External extended attribute block.
    if inode.file_acl != 0 {
        let acl_off = block_byte_offset(sb, inode.file_acl)?;
        let mut blk = vec![0u8; sb.block_size as usize];
        file.read_exact_at(&mut blk, acl_off)?;
        if blk.len() >= 32 && read_u32_le(&blk, 0) == EXT4_XATTR_MAGIC {
            parse_xattr_region(&blk[32..], &blk, &mut selinux, &mut xattrs);
        }
    }

    Ok((selinux, xattrs))
}

fn parse_xattr_region(
    entries_buf: &[u8],
    value_base: &[u8],
    selinux: &mut Option<String>,
    xattrs: &mut BTreeMap<String, String>,
) {
    let mut pos = 0usize;
    while pos.checked_add(16).is_some_and(|e| e <= entries_buf.len()) {
        let name_len = usize::from(entries_buf[pos]);
        let name_index = entries_buf[pos + 1];
        let value_offs = usize::from(read_u16_le(entries_buf, pos + 2));
        let value_inum = read_u32_le(entries_buf, pos + 4);
        let value_size = read_u32_le(entries_buf, pos + 8) as usize;

        if name_len == 0 && name_index == 0 && value_offs == 0 && value_inum == 0 {
            break;
        }
        let name_start = pos + 16;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        if name_end > entries_buf.len() {
            break;
        }
        let prefix = match name_index {
            1 => "user.",
            2 => "system.posix_acl_access",
            3 => "system.posix_acl_default",
            4 => "trusted.",
            6 => "security.",
            7 => "system.",
            _ => "",
        };
        let raw_name = String::from_utf8_lossy(&entries_buf[name_start..name_end]);
        let full_name = format!("{prefix}{raw_name}");

        if value_inum != 0 {
            warn!(xattr = %full_name, value_inum, "skipping ext4 EA-inode xattr (not yet implemented)");
        } else if let Some(val_end) = value_offs.checked_add(value_size)
            && val_end <= value_base.len()
        {
            let raw_val = &value_base[value_offs..val_end];

            if full_name == "security.selinux" {
                let trimmed = raw_val
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(raw_val, |i| &raw_val[..i]);
                let ctx = String::from_utf8_lossy(trimmed).into_owned();
                if !ctx.is_empty() {
                    *selinux = Some(ctx);
                }
            } else if let Ok(s) = std::str::from_utf8(raw_val) {
                xattrs.insert(full_name, s.trim_end_matches('\0').to_string());
            } else {
                debug!(xattr = %full_name, len = raw_val.len(), "skipping non-UTF-8 ext4 xattr");
            }
        }
        let Some(next_pos) = name_end.checked_add(3).map(|v| v & !3) else {
            break;
        };
        pos = next_pos;
    }
}

fn copy_range<W: Write>(
    file: &File,
    mut src_off: u64,
    mut rem: u64,
    writer: &mut W,
    buf: &mut [u8],
) -> Result<()> {
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..want], src_off)?;
        writer.write_all(&buf[..want])?;
        src_off += want as u64;
        rem -= want as u64;
    }
    Ok(())
}

fn write_zeros<W: Write>(writer: &mut W, mut rem: u64, buf: &mut [u8]) -> Result<()> {
    buf.fill(0);
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        writer.write_all(&buf[..want])?;
        rem -= want as u64;
    }
    Ok(())
}

fn infer_default_selinux(entries: &BTreeMap<String, FsEntryMeta>) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in entries.values() {
        if let Some(ctx) = entry.selinux.as_deref() {
            *counts.entry(ctx).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(ctx, _)| ctx.to_string())
        .unwrap_or_else(|| "u:object_r:system_file:s0".into())
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn format_uuid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_dir_entry(blk: &mut [u8], off: usize, ino: u32, name: &[u8], file_type: u8, rec_len: u16) {
        put_u32(blk, off, ino);
        put_u16(blk, off + 4, rec_len);
        blk[off + 6] = name.len() as u8;
        blk[off + 7] = file_type;
        blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
    }

    fn build_minimal_ext4() -> Vec<u8> {
        let blksz = 4096usize;
        let inosz = 256usize;
        let total_blocks = 16usize;
        let mut img = vec![0u8; total_blocks * blksz];

        // Block 0: padding (1024) + superblock (1024).
        let sb = &mut img[1024..2048];
        put_u32(sb, 0x00, 16); // s_inodes_count
        put_u32(sb, 0x04, total_blocks as u32); // s_blocks_count_lo
        put_u32(sb, 0x14, 0); // s_first_data_block
        put_u32(sb, 0x18, 2); // s_log_block_size -> 4096
        put_u32(sb, 0x20, 32768); // s_blocks_per_group
        put_u32(sb, 0x28, 16); // s_inodes_per_group
        put_u16(sb, 0x38, EXT4_SUPER_MAGIC);
        put_u32(sb, 0x4C, 1); // s_rev_level = dynamic
        put_u16(sb, 0x58, inosz as u16); // s_inode_size
        put_u32(sb, 0x60, 0x0042); // filetype | extents
        sb[0x78..0x84].copy_from_slice(b"test_vendor\0");

        // Block 1: group descriptor 0 -> inode table at block 2.
        let gdt = &mut img[blksz..blksz + 32];
        put_u32(gdt, 0x08, 2);

        // Helper for inode slice inside block 2.
        let inode_off = |ino: u32| 2 * blksz + ((ino - 1) as usize) * inosz;

        // Root inode (2): directory with extent pointing to block 4.
        {
            let i = &mut img[inode_off(2)..inode_off(2) + inosz];
            put_u16(i, 0x00, (S_IFDIR | 0o755) as u16);
            put_u32(i, 0x04, blksz as u32);
            put_u32(i, 0x20, EXT4_EXTENTS_FL);
            put_u16(i, 0x28, EXT4_EXT_MAGIC);
            put_u16(i, 0x2A, 1); // eh_entries
            put_u16(i, 0x2C, 4); // eh_max
            put_u16(i, 0x2E, 0); // eh_depth
            put_u32(i, 0x34, 0); // ee_block
            put_u16(i, 0x38, 1); // ee_len
            put_u16(i, 0x3A, 0); // ee_start_hi
            put_u32(i, 0x3C, 4); // ee_start_lo
            put_u16(i, 0x80, 32); // i_extra_isize
        }

        // Inode 11: regular file "build.prop" with extent pointing to block 5 + inline selinux xattr.
        let content = b"ro.vendor.test=1\n";
        img[5 * blksz..5 * blksz + content.len()].copy_from_slice(content);
        {
            let i = &mut img[inode_off(11)..inode_off(11) + inosz];
            put_u16(i, 0x00, (S_IFREG | 0o644) as u16);
            put_u32(i, 0x04, content.len() as u32);
            put_u32(i, 0x20, EXT4_EXTENTS_FL);
            put_u16(i, 0x28, EXT4_EXT_MAGIC);
            put_u16(i, 0x2A, 1);
            put_u16(i, 0x2C, 4);
            put_u16(i, 0x2E, 0);
            put_u32(i, 0x34, 0);
            put_u16(i, 0x38, 1);
            put_u16(i, 0x3A, 0);
            put_u32(i, 0x3C, 5);
            put_u16(i, 0x80, 32); // i_extra_isize

            // Inline xattr at offset 160 (128 + 32): magic + entry("security.selinux") + value.
            let xbase = 160usize;
            put_u32(i, xbase, EXT4_XATTR_MAGIC);
            let ebase = xbase + 4;
            let ctx = b"u:object_r:vendor_file:s0\0";
            let val_offs = 32u16; // relative to ebase
            i[ebase] = 7; // len("selinux")
            i[ebase + 1] = 6; // EXT4_XATTR_INDEX_SECURITY
            put_u16(i, ebase + 2, val_offs);
            put_u32(i, ebase + 4, 0); // e_value_inum
            put_u32(i, ebase + 8, ctx.len() as u32);
            i[ebase + 16..ebase + 23].copy_from_slice(b"selinux");
            i[ebase + val_offs as usize..ebase + val_offs as usize + ctx.len()].copy_from_slice(ctx);
        }

        // Inode 12: fast symlink "link" -> "build.prop".
        let target = b"build.prop";
        {
            let i = &mut img[inode_off(12)..inode_off(12) + inosz];
            put_u16(i, 0x00, (S_IFLNK | 0o777) as u16);
            put_u32(i, 0x04, target.len() as u32);
            i[0x28..0x28 + target.len()].copy_from_slice(target);
        }

        // Block 4: root directory entries.
        let dir = &mut img[4 * blksz..5 * blksz];
        write_dir_entry(dir, 0, 2, b".", 2, 12);
        write_dir_entry(dir, 12, 2, b"..", 2, 12);
        write_dir_entry(dir, 24, 11, b"build.prop", 1, 20);
        write_dir_entry(dir, 44, 12, b"link", 7, (blksz - 44) as u16);

        img
    }

    #[test]
    fn ext4_unpack_and_dump_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("opreker_ext4_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let img_path = tmp.join("vendor_a.img");
        fs::write(&img_path, build_minimal_ext4()).unwrap();
        assert!(is_ext4_image(&img_path));

        let rootfs = tmp.join("extracted/vendor_a");
        let meta_path = tmp.join("config/vendor_a/meta.json");
        let report = unpack_ext4(&img_path, &rootfs, &meta_path).unwrap();
        assert_eq!(report.entry_count, 3);
        assert_eq!(report.mount_point, "/vendor");

        let extracted = fs::read_to_string(rootfs.join("build.prop")).unwrap();
        assert_eq!(extracted, "ro.vendor.test=1\n");

        let link_target = fs::read_link(rootfs.join("link")).unwrap();
        assert_eq!(link_target, Path::new("build.prop"));

        let meta_json = fs::read_to_string(&meta_path).unwrap();
        assert!(meta_json.contains("\"format\": \"ext4\""));
        assert!(meta_json.contains("u:object_r:vendor_file:s0"));

        let dump_dir = tmp.join("dump");
        let dumped = dump_ext4_path(&img_path, "/build.prop", &dump_dir).unwrap();
        assert_eq!(fs::read_to_string(dumped).unwrap(), "ro.vendor.test=1\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ext4_rejects_path_traversal_and_inline_data() {
        let tmp = std::env::temp_dir().join(format!("opreker_ext4_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. Directory entry with '/' must be rejected.
        let mut img = build_minimal_ext4();
        let dir = &mut img[4 * 4096..5 * 4096];
        write_dir_entry(dir, 24, 11, b"bad/name", 1, 20);
        let p_trav = tmp.join("trav.img");
        fs::write(&p_trav, &img).unwrap();
        let f = File::open(&p_trav).unwrap();
        let sb = read_superblock(&f).unwrap();
        let root_inode = read_inode(&f, &sb, EXT4_ROOT_INO).unwrap();
        let err = read_dir_entries(&f, &sb, &root_inode).unwrap_err();
        assert!(err.to_string().contains("invalid path character"));

        // 2. Inode with EXT4_INLINE_DATA_FL must return a clear error.
        let mut img2 = build_minimal_ext4();
        let ino11 = 2 * 4096 + 10 * 256;
        put_u32(&mut img2, ino11 + 0x20, EXT4_INLINE_DATA_FL);
        let p_inl = tmp.join("inline.img");
        fs::write(&p_inl, &img2).unwrap();
        let f2 = File::open(&p_inl).unwrap();
        let sb2 = read_superblock(&f2).unwrap();
        let inl_inode = read_inode(&f2, &sb2, 11).unwrap();
        let mut out = Vec::new();
        let err2 = write_inode_data(&f2, &sb2, &inl_inode, &mut out).unwrap_err();
        assert!(err2.to_string().contains("EXT4_INLINE_DATA_FL"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
