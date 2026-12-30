//! Pure-Rust EROFS filesystem checker (`fsck.erofs` replacement).
//!
//! Validates:
//! - Superblock magic, block size, and CRC32C checksum (when `FEATURE_COMPAT_SB_CHKSUM` is set).
//! - Reachable directory tree (bounds, sorting, cycle detection, duplicate entries).
//! - Inode layout & `FLAT_PLAIN` / `FLAT_INLINE` / `z_erofs` extent decompression in parallel via `rayon`.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::erofs::{
    EROFS_SUPER_MAGIC, EROFS_SUPER_OFFSET, ErofsSuperblock, ParsedInode, read_inode,
    read_superblock,
};
use crate::erofs_writer::crc32c_raw;
use crate::erofs_zmap::{
    EROFS_INODE_FLAT_COMPRESSION, EROFS_INODE_FLAT_COMPRESSION_LEGACY, EROFS_INODE_FLAT_INLINE,
    EROFS_INODE_FLAT_PLAIN, ZScratch, extract_compressed_to_writer,
};
use crate::{Error, Result};

const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_SYMLINK: u8 = 7;
const MAX_DIR_BYTES: u64 = 256 * 1024 * 1024;

/// Summary returned by [`fsck_erofs`].
#[derive(Debug, Clone)]
pub struct FsckReport {
    pub path: std::path::PathBuf,
    pub blocks: u32,
    pub block_size: u32,
    pub inodes_checked: usize,
    pub files_checked: usize,
    pub dirs_checked: usize,
    pub sb_checksum_ok: Option<bool>,
    pub elapsed: Duration,
}

#[derive(Debug, Clone)]
struct CheckItem {
    path: String,
    nid: u64,
    ver: u16,
    layout: u16,
    mode: u32,
    inode_off: u64,
    inode_size: u64,
    xattr_size: u64,
    size: u64,
    raw_blkaddr: u32,
    is_regular: bool,
    is_symlink: bool,
}

/// Verify an EROFS image completely in pure Rust.
pub fn fsck_erofs(path: &Path) -> Result<FsckReport> {
    let start = Instant::now();
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < EROFS_SUPER_OFFSET + 128 {
        return Err(Error::InvalidFormat(format!(
            "{}: file too small ({file_len} bytes) for EROFS superblock",
            path.display()
        )));
    }

    let sb = read_superblock(&file)?;
    let sb_checksum_ok = verify_superblock_checksum(&file, &sb)?;

    let expected_min_len = u64::from(sb.blocks) * u64::from(sb.block_size);
    if file_len < expected_min_len {
        return Err(Error::InvalidFormat(format!(
            "{}: truncated image ({file_len} < {expected_min_len} bytes from sb.blocks={})",
            path.display(),
            sb.blocks
        )));
    }
    if sb.meta_blkaddr >= sb.blocks {
        return Err(Error::InvalidFormat(format!(
            "{}: meta_blkaddr {} >= blocks {}",
            path.display(),
            sb.meta_blkaddr,
            sb.blocks
        )));
    }

    let mut visited_dirs = HashSet::new();
    let mut visited_nids = HashSet::new();
    let mut items = Vec::new();
    let mut dirs_checked = 0usize;

    walk_dir_check(
        &file,
        &sb,
        file_len,
        sb.root_nid,
        "/",
        &mut visited_dirs,
        &mut visited_nids,
        &mut items,
        &mut dirs_checked,
    )?;

    let data_errors: Vec<String> = items
        .par_iter()
        .filter(|it| it.is_regular || it.is_symlink)
        .filter_map(|it| check_inode_data(&file, &sb, file_len, it).err())
        .collect();

    if let Some(first) = data_errors.first() {
        return Err(Error::InvalidFormat(format!(
            "{}: {} data error(s), first: {first}",
            path.display(),
            data_errors.len()
        )));
    }

    let files_checked = items.iter().filter(|it| it.is_regular).count();
    Ok(FsckReport {
        path: path.to_path_buf(),
        blocks: sb.blocks,
        block_size: sb.block_size,
        inodes_checked: visited_nids.len(),
        files_checked,
        dirs_checked,
        sb_checksum_ok,
        elapsed: start.elapsed(),
    })
}

fn verify_superblock_checksum(file: &File, sb: &ErofsSuperblock) -> Result<Option<bool>> {
    if sb.feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM == 0 {
        return Ok(None);
    }
    let bsz = sb.block_size as usize;
    if bsz <= EROFS_SUPER_OFFSET as usize {
        return Err(Error::InvalidFormat("invalid EROFS block_size".into()));
    }
    let mut buf = vec![0u8; bsz - EROFS_SUPER_OFFSET as usize];
    file.read_exact_at(&mut buf, EROFS_SUPER_OFFSET)?;
    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != EROFS_SUPER_MAGIC {
        return Err(Error::InvalidFormat("invalid EROFS magic".into()));
    }
    let stored = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    buf[4..8].fill(0);
    let computed = crc32c_raw(&buf);
    if stored != computed {
        return Err(Error::InvalidFormat(format!(
            "superblock CRC32C mismatch: stored={stored:#010x}, computed={computed:#010x}"
        )));
    }
    Ok(Some(true))
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_check(
    file: &File,
    sb: &ErofsSuperblock,
    file_len: u64,
    nid: u64,
    logical_path: &str,
    visited_dirs: &mut HashSet<u64>,
    visited_nids: &mut HashSet<u64>,
    items: &mut Vec<CheckItem>,
    dirs_checked: &mut usize,
) -> Result<()> {
    if !visited_dirs.insert(nid) {
        return Err(Error::InvalidFormat(format!(
            "directory cycle detected at {logical_path} (nid={nid})"
        )));
    }
    visited_nids.insert(nid);
    *dirs_checked += 1;

    let (inode_off, inode) = read_inode_checked(file, sb, file_len, nid, logical_path)?;
    if inode.mode & S_IFMT != S_IFDIR {
        return Err(Error::InvalidFormat(format!(
            "expected directory at {logical_path} (nid={nid}), got mode={:#o}",
            inode.mode
        )));
    }

    let data = read_inode_bytes(file, sb, file_len, inode_off, &inode, logical_path)?;
    let bsz = sb.block_size as usize;
    let mut off = 0usize;
    let mut prev_name: Option<Vec<u8>> = None;
    let mut child_dirs = Vec::new();

    while off < data.len() {
        let blk_end = ((off / bsz) + 1) * bsz;
        let blk_end = blk_end.min(data.len());
        let blk = &data[off..blk_end];
        if blk.len() < 12 {
            return Err(Error::InvalidFormat(format!(
                "short dirent block at {logical_path} (nid={nid}, rem={})",
                blk.len()
            )));
        }
        let nameoff0 = u16::from_le_bytes([blk[8], blk[9]]) as usize;
        if nameoff0 < 12 || !nameoff0.is_multiple_of(12) || nameoff0 > blk.len() {
            return Err(Error::InvalidFormat(format!(
                "invalid dirent nameoff={nameoff0} at {logical_path} (nid={nid})"
            )));
        }
        let count = nameoff0 / 12;
        for i in 0..count {
            let e = &blk[i * 12..(i + 1) * 12];
            let child_nid = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
            let nameoff = u16::from_le_bytes([e[8], e[9]]) as usize;
            let file_type = e[10];
            let next_off = if i + 1 < count {
                u16::from_le_bytes([blk[(i + 1) * 12 + 8], blk[(i + 1) * 12 + 9]]) as usize
            } else {
                blk.len()
            };
            if nameoff < nameoff0 || nameoff > next_off || next_off > blk.len() {
                return Err(Error::InvalidFormat(format!(
                    "corrupt dirent slice [{nameoff}..{next_off}] at {logical_path}"
                )));
            }
            let raw_name = &blk[nameoff..next_off];
            let raw_name = raw_name
                .iter()
                .position(|&b| b == 0)
                .map_or(raw_name, |z| &raw_name[..z]);
            if let Some(prev) = &prev_name
                && raw_name <= prev.as_slice()
            {
                return Err(Error::InvalidFormat(format!(
                    "unsorted or duplicate dirents at {logical_path}: '{}' after '{}'",
                    String::from_utf8_lossy(raw_name),
                    String::from_utf8_lossy(prev)
                )));
            }
            prev_name = Some(raw_name.to_vec());

            if raw_name == b"." || raw_name == b".." || raw_name.is_empty() {
                continue;
            }
            let name = String::from_utf8_lossy(raw_name);
            let child_path = if logical_path == "/" {
                format!("/{name}")
            } else {
                format!("{logical_path}/{name}")
            };

            if file_type == EROFS_FT_DIR {
                child_dirs.push((child_nid, child_path));
            } else if visited_nids.insert(child_nid) {
                let (c_off, c_inode) =
                    read_inode_checked(file, sb, file_len, child_nid, &child_path)?;
                let ft = c_inode.mode & S_IFMT;
                if ft == S_IFDIR {
                    return Err(Error::InvalidFormat(format!(
                        "dirent file_type mismatch at {child_path} (nid={child_nid}): dirent={file_type}, inode mode={:#o}",
                        c_inode.mode
                    )));
                }
                if (file_type == EROFS_FT_REG_FILE && ft != S_IFREG)
                    || (file_type == EROFS_FT_SYMLINK && ft != S_IFLNK)
                {
                    return Err(Error::InvalidFormat(format!(
                        "dirent file_type mismatch at {child_path} (nid={child_nid}): dirent={file_type}, inode mode={:#o}",
                        c_inode.mode
                    )));
                }
                items.push(CheckItem {
                    path: child_path,
                    nid: child_nid,
                    ver: c_inode.ver,
                    layout: c_inode.layout,
                    mode: c_inode.mode,
                    inode_off: c_off,
                    inode_size: c_inode.inode_size,
                    xattr_size: c_inode.xattr_size,
                    size: c_inode.size,
                    raw_blkaddr: c_inode.raw_blkaddr,
                    is_regular: ft == S_IFREG,
                    is_symlink: ft == S_IFLNK,
                });
            }
        }
        off = blk_end;
    }

    for (child_nid, child_path) in child_dirs {
        walk_dir_check(
            file,
            sb,
            file_len,
            child_nid,
            &child_path,
            visited_dirs,
            visited_nids,
            items,
            dirs_checked,
        )?;
    }
    Ok(())
}

fn read_inode_checked(
    file: &File,
    sb: &ErofsSuperblock,
    file_len: u64,
    nid: u64,
    logical_path: &str,
) -> Result<(u64, ParsedInode)> {
    let off = u64::from(sb.meta_blkaddr)
        .checked_mul(u64::from(sb.block_size))
        .and_then(|base| nid.checked_mul(32).and_then(|n| base.checked_add(n)))
        .ok_or_else(|| {
            Error::InvalidFormat(format!("inode nid={nid} offset overflow at {logical_path}"))
        })?;
    if off.checked_add(32).is_none_or(|end| end > file_len) {
        return Err(Error::InvalidFormat(format!(
            "inode nid={nid} out of bounds at {logical_path}"
        )));
    }
    read_inode(file, sb, nid)
}

fn read_inode_bytes(
    file: &File,
    sb: &ErofsSuperblock,
    file_len: u64,
    inode_off: u64,
    inode: &ParsedInode,
    logical_path: &str,
) -> Result<Vec<u8>> {
    if matches!(inode.layout, EROFS_INODE_FLAT_PLAIN | EROFS_INODE_FLAT_INLINE)
        && inode.size > file_len
    {
        return Err(Error::InvalidFormat(format!(
            "directory inode size out of bounds at {logical_path}: {} > {file_len}",
            inode.size
        )));
    }
    if inode.size > MAX_DIR_BYTES {
        return Err(Error::InvalidFormat(format!(
            "directory inode size exceeds limit at {logical_path}: {} > {MAX_DIR_BYTES}",
            inode.size
        )));
    }
    let cap = usize::try_from(inode.size)
        .map_err(|_| Error::InvalidFormat(format!("directory size overflow at {logical_path}")))?;
    let mut out = Vec::with_capacity(cap);
    let mut sink = io::Cursor::new(&mut out);
    let item = CheckItem {
        path: logical_path.to_string(),
        nid: 0,
        ver: inode.ver,
        layout: inode.layout,
        mode: inode.mode,
        inode_off,
        inode_size: inode.inode_size,
        xattr_size: inode.xattr_size,
        size: inode.size,
        raw_blkaddr: inode.raw_blkaddr,
        is_regular: true,
        is_symlink: false,
    };
    copy_inode_data(file, sb, file_len, &item, &mut sink).map_err(Error::InvalidFormat)?;
    Ok(out)
}

fn check_inode_data(
    file: &File,
    sb: &ErofsSuperblock,
    file_len: u64,
    item: &CheckItem,
) -> std::result::Result<(), String> {
    let mut sink = io::sink();
    copy_inode_data(file, sb, file_len, item, &mut sink)
}

fn copy_inode_data(
    file: &File,
    sb: &ErofsSuperblock,
    file_len: u64,
    item: &CheckItem,
    writer: &mut dyn io::Write,
) -> std::result::Result<(), String> {
    if item.size == 0 {
        return Ok(());
    }
    let bsz = u64::from(sb.block_size);
    match item.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let start = u64::from(item.raw_blkaddr) * bsz;
            if start.saturating_add(item.size) > file_len {
                return Err(format!(
                    "{} (nid={}): FLAT_PLAIN extent out of bounds",
                    item.path, item.nid
                ));
            }
            copy_range(file, start, item.size, writer)
        }
        EROFS_INODE_FLAT_INLINE => {
            let tail_len = item.size % bsz;
            let full_len = item.size - tail_len;
            if full_len > 0 {
                let start = u64::from(item.raw_blkaddr) * bsz;
                if start.saturating_add(full_len) > file_len {
                    return Err(format!(
                        "{} (nid={}): FLAT_INLINE blocks out of bounds",
                        item.path, item.nid
                    ));
                }
                copy_range(file, start, full_len, writer)?;
            }
            if tail_len > 0 {
                let inline_off = item.inode_off + item.inode_size + item.xattr_size;
                if inline_off.saturating_add(tail_len) > file_len {
                    return Err(format!(
                        "{} (nid={}): FLAT_INLINE tail out of bounds",
                        item.path, item.nid
                    ));
                }
                copy_range(file, inline_off, tail_len, writer)?;
            }
            Ok(())
        }
        EROFS_INODE_FLAT_COMPRESSION_LEGACY | EROFS_INODE_FLAT_COMPRESSION => {
            let mut scratch = ZScratch::new();
            let parsed = ParsedInode {
                ver: item.ver,
                layout: item.layout,
                inode_size: item.inode_size,
                mode: item.mode,
                nlink: 1,
                size: item.size,
                raw_blkaddr: item.raw_blkaddr,
                uid: 0,
                gid: 0,
                mtime: 0,
                xattr_icount: 0,
                xattr_size: item.xattr_size,
            };
            let mut sink = writer;
            extract_compressed_to_writer(
                file,
                sb,
                item.inode_off,
                &parsed,
                &mut sink,
                &mut scratch,
            )
            .map(|_| ())
            .map_err(|e| format!("{} (nid={}): {e}", item.path, item.nid))
        }
        other => Err(format!(
            "{} (nid={}): unsupported EROFS layout {other}",
            item.path, item.nid
        )),
    }
}

fn copy_range(
    file: &File,
    mut offset: u64,
    mut remaining: u64,
    writer: &mut dyn io::Write,
) -> std::result::Result<(), String> {
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = (remaining as usize).min(buf.len());
        file.read_exact_at(&mut buf[..take], offset)
            .map_err(|e| format!("read error at {offset}: {e}"))?;
        writer
            .write_all(&buf[..take])
            .map_err(|e| format!("write error: {e}"))?;
        offset += take as u64;
        remaining -= take as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_compact_inode(buf: &mut [u8], off: usize, mode: u16, size: u32, raw_blkaddr: u32) {
        let i_format: u16 = 0; // compact, FLAT_PLAIN
        buf[off..off + 2].copy_from_slice(&i_format.to_le_bytes());
        buf[off + 4..off + 6].copy_from_slice(&mode.to_le_bytes());
        buf[off + 6..off + 8].copy_from_slice(&2u16.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&size.to_le_bytes());
        buf[off + 16..off + 20].copy_from_slice(&raw_blkaddr.to_le_bytes());
    }

    fn make_sb(blocks: u32) -> ErofsSuperblock {
        ErofsSuperblock {
            block_size: 4096,
            blocks,
            inos: 2,
            root_nid: 0,
            meta_blkaddr: 1,
            xattr_blkaddr: 0,
            build_time: 0,
            feature_compat: 0,
            feature_incompat: 0,
            uuid: String::new(),
            volume_name: String::new(),
        }
    }

    fn write_temp(bytes: &[u8], tag: &str) -> (std::path::PathBuf, File) {
        let dir = std::env::temp_dir().join(format!(
            "opreker-fsck-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.img");
        std::fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        (dir, file)
    }

    #[test]
    fn rejects_duplicate_dirents() {
        let mut img = vec![0u8; 3 * 4096];
        // Root dir inode at nid 0 (offset 4096), dir block at block 2 (offset 8192).
        let names = [b"dup".as_slice(), b"dup".as_slice()];
        let blk = &mut img[8192..8192 + 4096];
        let mut name_cur = 2 * 12;
        for (i, name) in names.iter().enumerate() {
            blk[i * 12..i * 12 + 8].copy_from_slice(&1u64.to_le_bytes());
            blk[i * 12 + 8..i * 12 + 10].copy_from_slice(&(name_cur as u16).to_le_bytes());
            blk[i * 12 + 10] = EROFS_FT_REG_FILE;
            blk[name_cur..name_cur + name.len()].copy_from_slice(name);
            name_cur += name.len();
        }
        write_compact_inode(&mut img, 4096, (S_IFDIR | 0o755) as u16, name_cur as u32, 2);
        write_compact_inode(&mut img, 4096 + 32, (S_IFREG | 0o644) as u16, 0, 2);

        let (dir, file) = write_temp(&img, "dup-dirent");
        let sb = make_sb(3);
        let mut visited_dirs = HashSet::new();
        let mut visited_nids = HashSet::new();
        let mut items = Vec::new();
        let mut dirs_checked = 0usize;
        let err = walk_dir_check(
            &file,
            &sb,
            img.len() as u64,
            0,
            "/",
            &mut visited_dirs,
            &mut visited_nids,
            &mut items,
            &mut dirs_checked,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("duplicate"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_dirent_file_type_mismatch() {
        let mut img = vec![0u8; 3 * 4096];
        let blk = &mut img[8192..8192 + 4096];
        blk[0..8].copy_from_slice(&1u64.to_le_bytes());
        blk[8..10].copy_from_slice(&12u16.to_le_bytes());
        blk[10] = EROFS_FT_REG_FILE; // lies: inode 1 is actually S_IFDIR
        blk[12..15].copy_from_slice(b"sub");
        write_compact_inode(&mut img, 4096, (S_IFDIR | 0o755) as u16, 15, 2);
        write_compact_inode(&mut img, 4096 + 32, (S_IFDIR | 0o755) as u16, 0, 2);

        let (dir, file) = write_temp(&img, "ft-mismatch");
        let sb = make_sb(3);
        let mut visited_dirs = HashSet::new();
        let mut visited_nids = HashSet::new();
        let mut items = Vec::new();
        let mut dirs_checked = 0usize;
        let err = walk_dir_check(
            &file,
            &sb,
            img.len() as u64,
            0,
            "/",
            &mut visited_dirs,
            &mut visited_nids,
            &mut items,
            &mut dirs_checked,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("file_type mismatch"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
