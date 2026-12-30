//! Pure-Rust EROFS metadata scanner and parallel rootless unpacker.
//!
//! Reads the EROFS superblock, compact/extended inodes, directory entries,
//! inline/shared extended attributes (`security.selinux`, etc.), and file data
//! (`FLAT_PLAIN`, `FLAT_INLINE`, legacy Layout `1`, and compact Layout `3` LZ4)
//! directly in Rust using `rayon` for parallel extraction.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use tracing::{debug, info};

use crate::erofs_zmap::{ZScratch, extract_compressed_to_writer, read_compressed_file};
use crate::json::JsonValue;
use crate::progress::spinner;
use crate::{Error, Result};

/// EROFS superblock magic (`0xE0F5E1E2`).
pub const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
/// Offset of the EROFS superblock within an image file.
pub const EROFS_SUPER_OFFSET: u64 = 1024;

const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_INODE_FLAT_COMPRESSION: u16 = 3;

const EROFS_FT_DIR: u8 = 2;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Parsed EROFS superblock information stored in `meta.json`.
#[derive(Debug, Clone)]
pub struct ErofsSuperblock {
    pub block_size: u32,
    pub blocks: u32,
    pub inos: u64,
    pub root_nid: u64,
    pub meta_blkaddr: u32,
    pub xattr_blkaddr: u32,
    pub build_time: u64,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub uuid: String,
    pub volume_name: String,
}

/// Metadata recorded for each filesystem entry in `meta.json`.
#[derive(Debug, Clone)]
pub struct FsEntryMeta {
    pub path: String,
    pub kind: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime: u64,
    pub selinux: Option<String>,
    pub xattrs: BTreeMap<String, String>,
}

/// Complete tracker persisted as `<unpacked>/meta.json`.
#[derive(Debug, Clone)]
pub struct ImageMeta {
    pub format: String,
    pub source_image: String,
    pub mount_point: String,
    pub compressor: String,
    pub superblock: ErofsSuperblock,
    pub default_selinux: String,
    pub entries: BTreeMap<String, FsEntryMeta>,
}

/// Statistics returned after unpacking an EROFS image.
#[derive(Debug, Clone)]
pub struct ErofsUnpackReport {
    pub image_path: PathBuf,
    pub out_dir: PathBuf,
    pub entry_count: usize,
    pub mount_point: String,
    pub elapsed: Duration,
}

/// Returns `true` if `path` looks like an EROFS image (magic at offset 1024).
pub fn is_erofs_image(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact_at(&mut magic, EROFS_SUPER_OFFSET).is_err() {
        return false;
    }
    u32::from_le_bytes(magic) == EROFS_SUPER_MAGIC
}

/// Returns `true` if the image has no data in its header/superblock (all-zero placeholder/hole).
/// Returns `false` for Android sparse images (magic `0xED26FF3A` at offset 0).
pub fn is_empty_or_zero_image(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() == 0 {
        return true;
    }
    let mut head_magic = [0u8; 4];
    if file.read_exact_at(&mut head_magic, 0).is_ok()
        && u32::from_le_bytes(head_magic) == crate::sparse::SPARSE_MAGIC
    {
        return false;
    }
    // Fast check: superblock region at 1024..1152 is all zeros.
    let mut sb = [0u8; 128];
    if file.read_exact_at(&mut sb, EROFS_SUPER_OFFSET).is_err() {
        return false;
    }
    sb.iter().all(|&b| b == 0)
}

/// Infer an Android mount point (e.g. `product_a.img` -> `/product`).
pub fn infer_mount_point(image_path: &Path) -> String {
    let stem = image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("system");
    let stripped = stem
        .strip_suffix("_a")
        .or_else(|| stem.strip_suffix("_b"))
        .unwrap_or(stem);
    format!("/{stripped}")
}

/// Scan an EROFS image's metadata tree purely in Rust (no file extraction).
pub fn scan_erofs_meta(image_path: &Path) -> Result<(ErofsSuperblock, BTreeMap<String, FsEntryMeta>)> {
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut tasks = Vec::new();
    walk_dir(&file, &sb, sb.root_nid, "/", &mut visited, &mut entries, &mut tasks)?;
    Ok((sb, entries))
}

/// Unpack an EROFS image directly into `rootfs_dir` and write metadata to `meta_path`
/// purely in Rust with `rayon` parallel extraction.
pub fn unpack_erofs(
    image_path: &Path,
    rootfs_dir: &Path,
    meta_path: &Path,
) -> Result<ErofsUnpackReport> {
    let start = Instant::now();
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;

    let pb = spinner(&format!(
        "scanning metadata for {}",
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    let mut tasks = Vec::new();
    walk_dir(&file, &sb, sb.root_nid, "/", &mut visited, &mut entries, &mut tasks)?;
    debug!(entries = entries.len(), "scanned EROFS metadata");

    let default_selinux = infer_default_selinux(&entries);
    let mount_point = infer_mount_point(image_path);
    let meta = ImageMeta {
        format: "erofs".into(),
        source_image: image_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image.img")
            .into(),
        mount_point: mount_point.clone(),
        compressor: "lz4hc,level=9".into(),
        superblock: sb.clone(),
        default_selinux,
        entries,
    };

    if rootfs_dir.exists() {
        fs::remove_dir_all(rootfs_dir)?;
    }
    fs::create_dir_all(rootfs_dir)?;

    pb.set_message(format!(
        "extracting {} entries from {} (pure-rust rayon)",
        meta.entries.len(),
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));

    // Phase 1: create directory tree sequentially so parallel file writes never race parent dirs.
    let mut file_tasks = Vec::new();
    let mut symlink_tasks = Vec::new();
    for task in tasks {
        match task.kind {
            "dir" => {
                if task.path != "/" {
                    let dest = safe_join(rootfs_dir, task.path.trim_start_matches('/'))?;
                    fs::create_dir_all(dest)?;
                }
            }
            "symlink" => symlink_tasks.push(task),
            _ => file_tasks.push(task),
        }
    }

    // Phase 2: create symlinks sequentially.
    for task in symlink_tasks {
        let dest = safe_join(rootfs_dir, task.path.trim_start_matches('/'))?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let target_bytes = read_file_bytes(&file, &sb, task.nid)?;
        let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
        let _ = fs::remove_file(&dest);
        std::os::unix::fs::symlink(target_os, &dest)?;
    }

    // Phase 3: extract all regular files in parallel via rayon (lock-free pread64 on shared File).
    let file_ref = &file;
    let sb_ref = &sb;
    let root_ref = rootfs_dir;
    file_tasks.par_iter().try_for_each_init(
        ZScratch::new,
        |scratch, task| -> Result<()> {
            let dest = safe_join(root_ref, task.path.trim_start_matches('/'))?;
            extract_regular_file(file_ref, sb_ref, task.nid, &dest, scratch, task.mode)
        },
    )?;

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
        "unpacked EROFS image (pure-rust)"
    );

    Ok(ErofsUnpackReport {
        image_path: image_path.to_path_buf(),
        out_dir: rootfs_dir.to_path_buf(),
        entry_count: meta.entries.len(),
        mount_point,
        elapsed,
    })
}

/// Extract a single file or directory `logical_path` from an EROFS image into `out_dir`
/// purely in Rust without unpacking the whole image.
pub fn dump_erofs_path(image_path: &Path, logical_path: &str, out_dir: &Path) -> Result<PathBuf> {
    let norm = if logical_path.starts_with('/') {
        logical_path.trim_end_matches('/').to_string()
    } else {
        format!("/{}", logical_path.trim_end_matches('/'))
    };
    let norm = if norm.is_empty() { "/".to_string() } else { norm };
    let rel = norm.trim_start_matches('/');
    let dest = safe_join(out_dir, rel)?;

    let pb = spinner(&format!("dumping {norm}"));
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;
    let nid = resolve_path_nid(&file, &sb, &norm)?;
    let (_, inode) = read_inode(&file, &sb, nid)?;
    let mut scratch = ZScratch::new();

    match inode.mode & S_IFMT {
        S_IFDIR => {
            fs::create_dir_all(&dest)?;
            let mut visited = HashSet::new();
            dump_dir_recursive(&file, &sb, nid, &dest, &mut visited, &mut scratch)?;
        }
        S_IFLNK => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let target_bytes = read_file_bytes(&file, &sb, nid)?;
            let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
            let _ = fs::remove_file(&dest);
            std::os::unix::fs::symlink(target_os, &dest)?;
        }
        _ => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            extract_regular_file(&file, &sb, nid, &dest, &mut scratch, inode.mode)?;
        }
    }
    pb.finish_and_clear();
    debug!(path = %norm, dest = %dest.display(), "dumped EROFS path (pure-rust)");
    Ok(dest)
}

struct ExtractTask {
    path: String,
    nid: u64,
    kind: &'static str,
    mode: u32,
}

fn resolve_path_nid(file: &File, sb: &ErofsSuperblock, logical_path: &str) -> Result<u64> {
    if logical_path == "/" {
        return Ok(sb.root_nid);
    }
    let mut cur_nid = sb.root_nid;
    for part in logical_path.trim_start_matches('/').split('/') {
        if part.is_empty() {
            continue;
        }
        let (inode_off, inode) = read_inode(file, sb, cur_nid)?;
        let entries = read_dir_entries(file, sb, inode_off, &inode)?;
        let Some((_, child_nid, _)) = entries.into_iter().find(|(n, _, _)| n == part) else {
            return Err(Error::PartitionNotFound(format!(
                "path not found in EROFS image: {logical_path}"
            )));
        };
        cur_nid = child_nid;
    }
    Ok(cur_nid)
}

fn dump_dir_recursive(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    dest_dir: &Path,
    visited: &mut HashSet<u64>,
    scratch: &mut ZScratch,
) -> Result<()> {
    if !visited.insert(nid) {
        return Ok(());
    }
    fs::create_dir_all(dest_dir)?;
    let (inode_off, inode) = read_inode(file, sb, nid)?;
    for (name, child_nid, _) in read_dir_entries(file, sb, inode_off, &inode)? {
        let child_dest = safe_join(dest_dir, &name)?;
        let (_, child_inode) = read_inode(file, sb, child_nid)?;
        match child_inode.mode & S_IFMT {
            S_IFDIR => {
                dump_dir_recursive(file, sb, child_nid, &child_dest, visited, scratch)?;
            }
            S_IFLNK => {
                let target_bytes = read_file_bytes(file, sb, child_nid)?;
                let target_os = std::ffi::OsStr::from_bytes(&target_bytes);
                let _ = fs::remove_file(&child_dest);
                std::os::unix::fs::symlink(target_os, &child_dest)?;
            }
            _ => {
                extract_regular_file(file, sb, child_nid, &child_dest, scratch, child_inode.mode)?;
            }
        }
    }
    Ok(())
}

fn safe_join(base: &Path, rel: &str) -> Result<PathBuf> {
    if rel.contains('\0') || rel.contains('\\') {
        return Err(Error::InvalidFormat(format!(
            "unsafe EROFS path component: {rel:?}"
        )));
    }
    let rel_path = Path::new(rel);
    let mut out = base.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => {
                return Err(Error::InvalidFormat(format!(
                    "path traversal rejected in EROFS path: {rel:?}"
                )));
            }
        }
    }
    Ok(out)
}

fn read_file_bytes(file: &File, sb: &ErofsSuperblock, nid: u64) -> Result<Vec<u8>> {
    let (off, inode) = read_inode(file, sb, nid)?;
    let blksz = u64::from(sb.block_size);
    let file_len = file.metadata()?.len();
    match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let start = u64::from(inode.raw_blkaddr)
                .checked_mul(blksz)
                .ok_or_else(|| Error::InvalidFormat("FLAT_PLAIN offset overflow".into()))?;
            let end = start
                .checked_add(inode.size)
                .ok_or_else(|| Error::InvalidFormat("FLAT_PLAIN end offset overflow".into()))?;
            if end > file_len {
                return Err(Error::InvalidFormat(format!(
                    "FLAT_PLAIN extent out of bounds ({end} > {file_len})"
                )));
            }
            let len = usize::try_from(inode.size)
                .map_err(|_| Error::InvalidFormat("FLAT_PLAIN size exceeds usize".into()))?;
            let mut buf = vec![0u8; len];
            if len > 0 {
                file.read_exact_at(&mut buf, start)?;
            }
            Ok(buf)
        }
        EROFS_INODE_FLAT_INLINE => {
            let tail_len = inode.size % blksz;
            let full_len = inode.size - tail_len;
            if inode.size > file_len {
                return Err(Error::InvalidFormat(format!(
                    "FLAT_INLINE size out of bounds ({} > {file_len})",
                    inode.size
                )));
            }
            let len = usize::try_from(inode.size)
                .map_err(|_| Error::InvalidFormat("FLAT_INLINE size exceeds usize".into()))?;
            let mut buf = vec![0u8; len];
            if full_len > 0 {
                let start = u64::from(inode.raw_blkaddr)
                    .checked_mul(blksz)
                    .ok_or_else(|| Error::InvalidFormat("FLAT_INLINE offset overflow".into()))?;
                let end = start
                    .checked_add(full_len)
                    .ok_or_else(|| Error::InvalidFormat("FLAT_INLINE end overflow".into()))?;
                if end > file_len {
                    return Err(Error::InvalidFormat(format!(
                        "FLAT_INLINE extent out of bounds ({end} > {file_len})"
                    )));
                }
                file.read_exact_at(&mut buf[..full_len as usize], start)?;
            }
            if tail_len > 0 {
                let tail_off = off
                    .checked_add(inode.inode_size)
                    .and_then(|v| v.checked_add(inode.xattr_size))
                    .ok_or_else(|| Error::InvalidFormat("FLAT_INLINE tail offset overflow".into()))?;
                let tail_end = tail_off
                    .checked_add(tail_len)
                    .ok_or_else(|| Error::InvalidFormat("FLAT_INLINE tail end overflow".into()))?;
                if tail_end > file_len {
                    return Err(Error::InvalidFormat(format!(
                        "FLAT_INLINE tail out of bounds ({tail_end} > {file_len})"
                    )));
                }
                file.read_exact_at(&mut buf[full_len as usize..], tail_off)?;
            }
            Ok(buf)
        }
        EROFS_INODE_FLAT_COMPRESSION_LEGACY | EROFS_INODE_FLAT_COMPRESSION => {
            read_compressed_file(file, sb, off, &inode)
        }
        other => Err(Error::InvalidFormat(format!(
            "unsupported EROFS inode layout {other}"
        ))),
    }
}

fn extract_regular_file(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    dest: &Path,
    scratch: &mut ZScratch,
    mode: u32,
) -> Result<()> {
    let (off, inode) = read_inode(file, sb, nid)?;
    let blksz = u64::from(sb.block_size);
    let out_file = File::create(dest)?;
    let mut writer = BufWriter::with_capacity(256 * 1024, out_file);

    match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let mut rem = inode.size;
            let mut src_off = u64::from(inode.raw_blkaddr) * blksz;
            let mut buf = vec![0u8; rem.min(256 * 1024) as usize];
            while rem > 0 {
                let want = rem.min(buf.len() as u64) as usize;
                file.read_exact_at(&mut buf[..want], src_off)?;
                writer.write_all(&buf[..want])?;
                src_off += want as u64;
                rem -= want as u64;
            }
        }
        EROFS_INODE_FLAT_INLINE => {
            let tail_len = inode.size % blksz;
            let full_len = inode.size - tail_len;
            let mut rem = full_len;
            let mut src_off = u64::from(inode.raw_blkaddr) * blksz;
            let mut buf = vec![0u8; inode.size.min(256 * 1024) as usize];
            while rem > 0 {
                let want = rem.min(buf.len() as u64) as usize;
                file.read_exact_at(&mut buf[..want], src_off)?;
                writer.write_all(&buf[..want])?;
                src_off += want as u64;
                rem -= want as u64;
            }
            if tail_len > 0 {
                let tail_off = off
                    .checked_add(inode.inode_size)
                    .and_then(|v| v.checked_add(inode.xattr_size))
                    .ok_or_else(|| Error::InvalidFormat("FLAT_INLINE tail offset overflow".into()))?;
                let tlen = tail_len as usize;
                if buf.len() < tlen {
                    buf.resize(tlen, 0);
                }
                file.read_exact_at(&mut buf[..tlen], tail_off)?;
                writer.write_all(&buf[..tlen])?;
            }
        }
        EROFS_INODE_FLAT_COMPRESSION_LEGACY | EROFS_INODE_FLAT_COMPRESSION => {
            extract_compressed_to_writer(file, sb, off, &inode, &mut writer, scratch)?;
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported EROFS inode layout {other}"
            )));
        }
    }
    writer.flush()?;
    let perm_mode = (mode & 0o777) | 0o600;
    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(perm_mode));
    Ok(())
}

impl ImageMeta {
    pub fn to_json(&self) -> JsonValue {
        let mut sb_obj = BTreeMap::new();
        sb_obj.insert("block_size".into(), JsonValue::Number(u64::from(self.superblock.block_size)));
        sb_obj.insert("blocks".into(), JsonValue::Number(u64::from(self.superblock.blocks)));
        sb_obj.insert("build_time".into(), JsonValue::Number(self.superblock.build_time));
        sb_obj.insert(
            "feature_compat".into(),
            JsonValue::Number(u64::from(self.superblock.feature_compat)),
        );
        sb_obj.insert(
            "feature_incompat".into(),
            JsonValue::Number(u64::from(self.superblock.feature_incompat)),
        );
        sb_obj.insert("uuid".into(), JsonValue::String(self.superblock.uuid.clone()));
        sb_obj.insert(
            "volume_name".into(),
            JsonValue::String(self.superblock.volume_name.clone()),
        );

        let mut entries_obj = BTreeMap::new();
        for (path, entry) in &self.entries {
            let mut e = BTreeMap::new();
            e.insert("kind".into(), JsonValue::String(entry.kind.clone()));
            e.insert("uid".into(), JsonValue::Number(u64::from(entry.uid)));
            e.insert("gid".into(), JsonValue::Number(u64::from(entry.gid)));
            e.insert("mode".into(), JsonValue::String(format!("{:04o}", entry.mode & 0o7777)));
            e.insert("mtime".into(), JsonValue::Number(entry.mtime));
            if let Some(ctx) = &entry.selinux {
                e.insert("selinux".into(), JsonValue::String(ctx.clone()));
            }
            if !entry.xattrs.is_empty() {
                let mut xobj = BTreeMap::new();
                for (k, v) in &entry.xattrs {
                    xobj.insert(k.clone(), JsonValue::String(v.clone()));
                }
                e.insert("xattrs".into(), JsonValue::Object(xobj));
            }
            entries_obj.insert(path.clone(), JsonValue::Object(e));
        }

        let mut root = BTreeMap::new();
        root.insert("format".into(), JsonValue::String(self.format.clone()));
        root.insert(
            "source_image".into(),
            JsonValue::String(self.source_image.clone()),
        );
        root.insert(
            "mount_point".into(),
            JsonValue::String(self.mount_point.clone()),
        );
        root.insert(
            "compressor".into(),
            JsonValue::String(self.compressor.clone()),
        );
        root.insert(
            "default_selinux".into(),
            JsonValue::String(self.default_selinux.clone()),
        );
        root.insert("superblock".into(), JsonValue::Object(sb_obj));
        root.insert("entries".into(), JsonValue::Object(entries_obj));
        JsonValue::Object(root)
    }

    pub fn from_json_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let val = JsonValue::parse(&text)?;
        let root = val
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("meta.json root must be an object".into()))?;

        let sb_obj = root
            .get("superblock")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| Error::InvalidFormat("meta.json missing superblock".into()))?;

        let superblock = ErofsSuperblock {
            block_size: sb_obj.get("block_size").and_then(JsonValue::as_u64).unwrap_or(4096) as u32,
            blocks: sb_obj.get("blocks").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            inos: 0,
            root_nid: 0,
            meta_blkaddr: 0,
            xattr_blkaddr: 0,
            build_time: sb_obj.get("build_time").and_then(JsonValue::as_u64).unwrap_or(1_230_768_000),
            feature_compat: sb_obj.get("feature_compat").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            feature_incompat: sb_obj.get("feature_incompat").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            uuid: sb_obj.get("uuid").and_then(JsonValue::as_str).unwrap_or("").into(),
            volume_name: sb_obj
                .get("volume_name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .into(),
        };

        let mut entries = BTreeMap::new();
        if let Some(entries_obj) = root.get("entries").and_then(JsonValue::as_object) {
            for (path, ev) in entries_obj {
                let Some(eo) = ev.as_object() else {
                    continue;
                };
                let mode_str = eo.get("mode").and_then(JsonValue::as_str).unwrap_or("0644");
                let mode = u32::from_str_radix(mode_str, 8).unwrap_or(0o0644);
                let mut xattrs = BTreeMap::new();
                if let Some(xo) = eo.get("xattrs").and_then(JsonValue::as_object) {
                    for (k, v) in xo {
                        if let Some(vs) = v.as_str() {
                            xattrs.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                entries.insert(
                    path.clone(),
                    FsEntryMeta {
                        path: path.clone(),
                        kind: eo.get("kind").and_then(JsonValue::as_str).unwrap_or("file").into(),
                        uid: eo.get("uid").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                        gid: eo.get("gid").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                        mode,
                        mtime: eo.get("mtime").and_then(JsonValue::as_u64).unwrap_or(superblock.build_time),
                        selinux: eo.get("selinux").and_then(JsonValue::as_str).map(String::from),
                        xattrs,
                    },
                );
            }
        }

        Ok(Self {
            format: root.get("format").and_then(JsonValue::as_str).unwrap_or("erofs").into(),
            source_image: root
                .get("source_image")
                .and_then(JsonValue::as_str)
                .unwrap_or("image.img")
                .into(),
            mount_point: root
                .get("mount_point")
                .and_then(JsonValue::as_str)
                .unwrap_or("/")
                .into(),
            compressor: root
                .get("compressor")
                .and_then(JsonValue::as_str)
                .unwrap_or("lz4hc,level=9")
                .into(),
            superblock,
            default_selinux: root
                .get("default_selinux")
                .and_then(JsonValue::as_str)
                .unwrap_or("u:object_r:system_file:s0")
                .into(),
            entries,
        })
    }
}

pub(crate) fn read_superblock(file: &File) -> Result<ErofsSuperblock> {
    let mut sb = [0u8; 128];
    file.read_exact_at(&mut sb, EROFS_SUPER_OFFSET)?;
    let magic = u32_le(&sb, 0);
    if magic != EROFS_SUPER_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid EROFS magic: {magic:#x}"
        )));
    }

    let feature_compat = u32_le(&sb, 8);
    let blkszbits = sb[12];
    if !(12..=24).contains(&blkszbits) {
        return Err(Error::InvalidFormat(format!(
            "invalid EROFS blkszbits: {blkszbits} (expected 12..=24)"
        )));
    }
    let block_size = 1u32
        .checked_shl(u32::from(blkszbits))
        .ok_or_else(|| Error::InvalidFormat("invalid EROFS blkszbits".into()))?;
    let root_nid = u64::from(u16_le(&sb, 14));
    let inos = u64_le(&sb, 16);
    let build_time = u64_le(&sb, 24);
    let blocks = u32_le(&sb, 36);
    let meta_blkaddr = u32_le(&sb, 40);
    let xattr_blkaddr = u32_le(&sb, 44);
    let uuid = format_uuid(&sb[48..64]);
    let vol_raw = &sb[64..80];
    let vol_end = vol_raw.iter().position(|&b| b == 0).unwrap_or(16);
    let volume_name = String::from_utf8_lossy(&vol_raw[..vol_end]).into_owned();
    let feature_incompat = u32_le(&sb, 80);

    Ok(ErofsSuperblock {
        block_size,
        blocks,
        inos,
        root_nid,
        meta_blkaddr,
        xattr_blkaddr,
        build_time,
        feature_compat,
        feature_incompat,
        uuid,
        volume_name,
    })
}

pub(crate) struct ParsedInode {
    pub(crate) ver: u16,
    pub(crate) layout: u16,
    pub(crate) inode_size: u64,
    pub(crate) mode: u32,
    pub(crate) nlink: u32,
    pub(crate) size: u64,
    pub(crate) raw_blkaddr: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: u64,
    pub(crate) xattr_icount: u16,
    pub(crate) xattr_size: u64,
}

pub(crate) fn read_inode(file: &File, sb: &ErofsSuperblock, nid: u64) -> Result<(u64, ParsedInode)> {
    let meta_base = u64::from(sb.meta_blkaddr)
        .checked_mul(u64::from(sb.block_size))
        .ok_or_else(|| Error::InvalidFormat("EROFS meta_blkaddr overflow".into()))?;
    let nid_off = nid
        .checked_mul(32)
        .ok_or_else(|| Error::InvalidFormat(format!("EROFS nid overflow: {nid}")))?;
    let off = meta_base
        .checked_add(nid_off)
        .ok_or_else(|| Error::InvalidFormat(format!("EROFS inode offset overflow: nid={nid}")))?;
    let mut buf = [0u8; 64];
    file.read_exact_at(&mut buf[..32], off)?;

    let i_format = u16_le(&buf, 0);
    let ver = i_format & 1;
    let layout = (i_format >> 1) & 7;
    let xattr_icount = u16_le(&buf, 2);
    let mode = u32::from(u16_le(&buf, 4));

    let parsed = if ver == EROFS_INODE_LAYOUT_COMPACT {
        let nlink = u32::from(u16_le(&buf, 6));
        let size = u64::from(u32_le(&buf, 8));
        let raw_blkaddr = u32_le(&buf, 16);
        let uid = u32::from(u16_le(&buf, 24));
        let gid = u32::from(u16_le(&buf, 26));
        ParsedInode {
            ver,
            layout,
            inode_size: 32,
            mode,
            nlink,
            size,
            raw_blkaddr,
            uid,
            gid,
            mtime: sb.build_time,
            xattr_icount,
            xattr_size: xattr_ibody_size(xattr_icount),
        }
    } else if ver == EROFS_INODE_LAYOUT_EXTENDED {
        file.read_exact_at(&mut buf[32..64], off + 32)?;
        let size = u64_le(&buf, 8);
        let raw_blkaddr = u32_le(&buf, 16);
        let uid = u32_le(&buf, 24);
        let gid = u32_le(&buf, 28);
        let mtime = u64_le(&buf, 32);
        let nlink = u32_le(&buf, 44);
        ParsedInode {
            ver,
            layout,
            inode_size: 64,
            mode,
            nlink,
            size,
            raw_blkaddr,
            uid,
            gid,
            mtime,
            xattr_icount,
            xattr_size: xattr_ibody_size(xattr_icount),
        }
    } else {
        return Err(Error::InvalidFormat(format!(
            "unsupported EROFS inode version {ver}"
        )));
    };

    Ok((off, parsed))
}

fn read_xattrs(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<(Option<String>, BTreeMap<String, String>)> {
    let mut selinux = None;
    let mut extras = BTreeMap::new();
    if inode.xattr_icount == 0 || inode.xattr_size < 12 {
        return Ok((selinux, extras));
    }

    let mut xb = vec![0u8; inode.xattr_size as usize];
    file.read_exact_at(&mut xb, inode_off + inode.inode_size)?;
    let shared_cnt = usize::from(xb[4]);
    let shared_base = u64::from(sb.xattr_blkaddr)
        .checked_mul(u64::from(sb.block_size))
        .ok_or_else(|| Error::InvalidFormat("EROFS xattr_blkaddr overflow".into()))?;

    for i in 0..shared_cnt {
        let sid_off = 12 + i * 4;
        if sid_off + 4 > xb.len() {
            break;
        }
        let sid = u64::from(u32_le(&xb, sid_off));
        let sh_off = sid
            .checked_mul(4)
            .and_then(|v| shared_base.checked_add(v))
            .ok_or_else(|| Error::InvalidFormat("EROFS shared xattr offset overflow".into()))?;
        let sh_data_off = sh_off
            .checked_add(4)
            .ok_or_else(|| Error::InvalidFormat("EROFS shared xattr data overflow".into()))?;
        let mut sh = [0u8; 4];
        file.read_exact_at(&mut sh, sh_off)?;
        let (k, v) = read_xattr_entry(file, sh_data_off, &sh)?;
        store_xattr(k, v, &mut selinux, &mut extras);
    }

    let mut pos = 12 + shared_cnt * 4;
    while pos + 4 <= xb.len() {
        let name_len = usize::from(xb[pos]);
        let name_index = xb[pos + 1];
        let val_len = usize::from(u16_le(&xb, pos + 2));
        pos += 4;
        if name_len == 0 && val_len == 0 {
            break;
        }
        let end = pos + name_len + val_len;
        if end > xb.len() {
            break;
        }
        let name = String::from_utf8_lossy(&xb[pos..pos + name_len]);
        let key = format!("{}{name}", xattr_prefix(name_index));
        let val_bytes = &xb[pos + name_len..end];
        store_xattr(key, val_bytes.to_vec(), &mut selinux, &mut extras);
        pos = (end + 3) & !3;
    }

    Ok((selinux, extras))
}

fn read_xattr_entry(file: &File, data_off: u64, hdr: &[u8; 4]) -> Result<(String, Vec<u8>)> {
    let name_len = usize::from(hdr[0]);
    let name_index = hdr[1];
    let val_len = usize::from(u16_le(hdr, 2));
    let mut kv = vec![0u8; name_len + val_len];
    file.read_exact_at(&mut kv, data_off)?;
    let name = String::from_utf8_lossy(&kv[..name_len]);
    let key = format!("{}{name}", xattr_prefix(name_index));
    Ok((key, kv[name_len..].to_vec()))
}

fn store_xattr(
    key: String,
    val: Vec<u8>,
    selinux: &mut Option<String>,
    extras: &mut BTreeMap<String, String>,
) {
    if key == "security.selinux" {
        let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
        *selinux = Some(String::from_utf8_lossy(&val[..end]).into_owned());
    } else if let Ok(s) = std::str::from_utf8(&val) {
        extras.insert(key, s.trim_end_matches('\0').to_string());
    } else {
        let mut hex = String::with_capacity(2 + val.len() * 2);
        hex.push_str("0x");
        for b in val {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        extras.insert(key, hex);
    }
}

fn xattr_prefix(idx: u8) -> &'static str {
    match idx {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        5 => "lustre.",
        6 => "security.",
        _ => "",
    }
}

pub(crate) fn read_dir_entries(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<Vec<(String, u64, u8)>> {
    let blksz = u64::from(sb.block_size);
    let file_len = file.metadata()?.len();
    let data = match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let start = u64::from(inode.raw_blkaddr)
                .checked_mul(blksz)
                .ok_or_else(|| Error::InvalidFormat("dir FLAT_PLAIN offset overflow".into()))?;
            let end = start
                .checked_add(inode.size)
                .ok_or_else(|| Error::InvalidFormat("dir FLAT_PLAIN end overflow".into()))?;
            if end > file_len {
                return Err(Error::InvalidFormat(format!(
                    "dir FLAT_PLAIN extent out of bounds ({end} > {file_len})"
                )));
            }
            let len = usize::try_from(inode.size)
                .map_err(|_| Error::InvalidFormat("dir FLAT_PLAIN size exceeds usize".into()))?;
            let mut buf = vec![0u8; len];
            if len > 0 {
                file.read_exact_at(&mut buf, start)?;
            }
            buf
        }
        EROFS_INODE_FLAT_INLINE => {
            if inode.size > file_len {
                return Err(Error::InvalidFormat(format!(
                    "dir FLAT_INLINE size out of bounds ({} > {file_len})",
                    inode.size
                )));
            }
            let len = usize::try_from(inode.size)
                .map_err(|_| Error::InvalidFormat("dir FLAT_INLINE size exceeds usize".into()))?;
            let mut buf = vec![0u8; len];
            let tail_len = inode.size % blksz;
            let full_len = inode.size - tail_len;
            if full_len > 0 {
                let start = u64::from(inode.raw_blkaddr)
                    .checked_mul(blksz)
                    .ok_or_else(|| Error::InvalidFormat("dir FLAT_INLINE offset overflow".into()))?;
                let end = start
                    .checked_add(full_len)
                    .ok_or_else(|| Error::InvalidFormat("dir FLAT_INLINE end overflow".into()))?;
                if end > file_len {
                    return Err(Error::InvalidFormat(format!(
                        "dir FLAT_INLINE extent out of bounds ({end} > {file_len})"
                    )));
                }
                file.read_exact_at(&mut buf[..full_len as usize], start)?;
            }
            if tail_len > 0 {
                let tail_off = inode_off
                    .checked_add(inode.inode_size)
                    .and_then(|v| v.checked_add(inode.xattr_size))
                    .ok_or_else(|| Error::InvalidFormat("dir FLAT_INLINE tail offset overflow".into()))?;
                let tail_end = tail_off
                    .checked_add(tail_len)
                    .ok_or_else(|| Error::InvalidFormat("dir FLAT_INLINE tail end overflow".into()))?;
                if tail_end > file_len {
                    return Err(Error::InvalidFormat(format!(
                        "dir FLAT_INLINE tail out of bounds ({tail_end} > {file_len})"
                    )));
                }
                file.read_exact_at(&mut buf[full_len as usize..], tail_off)?;
            }
            buf
        }
        EROFS_INODE_FLAT_COMPRESSION | EROFS_INODE_FLAT_COMPRESSION_LEGACY => {
            read_compressed_file(file, sb, inode_off, inode)?
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported EROFS directory layout {other}"
            )));
        }
    };

    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let block_end = (off + blksz as usize).min(data.len());
        let block = &data[off..block_end];
        if block.len() < 12 {
            break;
        }
        let first_nameoff = usize::from(u16_le(block, 8));
        if first_nameoff < 12 || !first_nameoff.is_multiple_of(12) || first_nameoff > block.len() {
            return Err(Error::InvalidFormat(format!(
                "invalid EROFS dirent nameoff={first_nameoff}"
            )));
        }
        let count = first_nameoff / 12;
        for i in 0..count {
            let d = &block[i * 12..(i + 1) * 12];
            let child_nid = u64_le(d, 0);
            let nameoff = usize::from(u16_le(d, 8));
            let file_type = d[10];
            let next_nameoff = if i + 1 < count {
                usize::from(u16_le(&block[(i + 1) * 12..(i + 2) * 12], 8))
            } else {
                block.len()
            };
            if nameoff >= block.len() || next_nameoff < nameoff || next_nameoff > block.len() {
                continue;
            }
            let raw_name = &block[nameoff..next_nameoff];
            let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            let name_bytes = &raw_name[..name_end];
            if name_bytes.contains(&b'/') || name_bytes.contains(&b'\\') {
                return Err(Error::InvalidFormat(format!(
                    "unsafe EROFS dirent name: {:?}",
                    String::from_utf8_lossy(name_bytes)
                )));
            }
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            out.push((name, child_nid, file_type));
        }
        off += blksz as usize;
    }

    Ok(out)
}

fn walk_dir(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    path: &str,
    visited: &mut HashSet<u64>,
    out: &mut BTreeMap<String, FsEntryMeta>,
    tasks: &mut Vec<ExtractTask>,
) -> Result<()> {
    let (inode_off, inode) = read_inode(file, sb, nid)?;
    let kind = match inode.mode & S_IFMT {
        S_IFDIR => "dir",
        S_IFLNK => "symlink",
        _ => "file",
    };
    if kind == "dir" && !visited.insert(nid) {
        return Ok(());
    }
    let (selinux, xattrs) = read_xattrs(file, sb, inode_off, &inode)?;

    out.insert(
        path.to_string(),
        FsEntryMeta {
            path: path.to_string(),
            kind: kind.into(),
            uid: inode.uid,
            gid: inode.gid,
            mode: inode.mode & 0o7777,
            mtime: inode.mtime,
            selinux,
            xattrs,
        },
    );
    tasks.push(ExtractTask {
        path: path.to_string(),
        nid,
        kind,
        mode: inode.mode,
    });

    if kind == "dir" {
        let children = read_dir_entries(file, sb, inode_off, &inode)?;
        for (name, child_nid, child_ft) in children {
            let child_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            if child_ft == EROFS_FT_DIR {
                walk_dir(file, sb, child_nid, &child_path, visited, out, tasks)?;
            } else {
                let (c_off, c_inode) = read_inode(file, sb, child_nid)?;
                let (c_selinux, c_xattrs) = read_xattrs(file, sb, c_off, &c_inode)?;
                let c_kind = if c_inode.mode & S_IFMT == S_IFLNK {
                    "symlink"
                } else {
                    "file"
                };
                out.insert(
                    child_path.clone(),
                    FsEntryMeta {
                        path: child_path.clone(),
                        kind: c_kind.into(),
                        uid: c_inode.uid,
                        gid: c_inode.gid,
                        mode: c_inode.mode & 0o7777,
                        mtime: c_inode.mtime,
                        selinux: c_selinux,
                        xattrs: c_xattrs,
                    },
                );
                tasks.push(ExtractTask {
                    path: child_path,
                    nid: child_nid,
                    kind: c_kind,
                    mode: c_inode.mode,
                });
            }
        }
    }

    Ok(())
}

fn infer_default_selinux(entries: &BTreeMap<String, FsEntryMeta>) -> String {
    if let Some(root) = entries.get("/")
        && let Some(ctx) = &root.selinux
    {
        return ctx.clone();
    }
    "u:object_r:system_file:s0".into()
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

#[inline]
fn xattr_ibody_size(icount: u16) -> u64 {
    if icount == 0 {
        0
    } else {
        12 + u64::from(icount - 1) * 4
    }
}

#[inline]
fn u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_synthetic_file(bytes: &[u8], tag: &str) -> (PathBuf, File) {
        let dir = std::env::temp_dir().join(format!(
            "opreker-erofs-test-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.img");
        fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        (dir, file)
    }

    #[test]
    fn safe_join_rejects_traversal_and_backslashes() {
        let base = Path::new("/tmp/rootfs");
        assert!(safe_join(base, "system/build.prop").is_ok());
        assert!(safe_join(base, "../../etc/passwd").is_err());
        assert!(safe_join(base, "a/../b").is_err());
        assert!(safe_join(base, "/abs/path").is_err());
        assert!(safe_join(base, "a\\b").is_err());
        assert!(safe_join(base, "a\0b").is_err());
    }

    #[test]
    fn read_superblock_validates_blkszbits() {
        let mut img = vec![0u8; 4096];
        let sb = &mut img[EROFS_SUPER_OFFSET as usize..EROFS_SUPER_OFFSET as usize + 128];
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());

        for bad in [0u8, 1, 9, 11, 25, 31, 255] {
            img[EROFS_SUPER_OFFSET as usize + 12] = bad;
            let (dir, file) = write_synthetic_file(&img, &format!("blksz-{bad}"));
            assert!(
                read_superblock(&file).is_err(),
                "expected blkszbits={bad} to be rejected"
            );
            let _ = fs::remove_dir_all(dir);
        }

        img[EROFS_SUPER_OFFSET as usize + 12] = 12;
        let (dir, file) = write_synthetic_file(&img, "blksz-12");
        let parsed = read_superblock(&file).unwrap();
        assert_eq!(parsed.block_size, 4096);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn read_inode_rejects_nid_overflow() {
        let img = vec![0u8; 8192];
        let (dir, file) = write_synthetic_file(&img, "nid-overflow");
        let sb = ErofsSuperblock {
            block_size: 4096,
            blocks: 2,
            inos: 1,
            root_nid: 0,
            meta_blkaddr: 1,
            xattr_blkaddr: 0,
            build_time: 0,
            feature_compat: 0,
            feature_incompat: 0,
            uuid: String::new(),
            volume_name: String::new(),
        };
        assert!(read_inode(&file, &sb, u64::MAX).is_err());
        assert!(read_inode(&file, &sb, (u64::MAX / 32) + 1).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn read_dir_entries_rejects_path_traversal_and_bad_alignment() {
        let mut img = vec![0u8; 12_288];
        // Build a single dir block at block 2 (offset 8192) containing "../../evil".
        let name = b"../../evil";
        let blk = &mut img[8192..8192 + 4096];
        blk[0..8].copy_from_slice(&1u64.to_le_bytes());
        blk[8..10].copy_from_slice(&12u16.to_le_bytes());
        blk[10] = 1;
        blk[12..12 + name.len()].copy_from_slice(name);
        let (dir, file) = write_synthetic_file(&img, "dirent-traversal");
        let sb = ErofsSuperblock {
            block_size: 4096,
            blocks: 3,
            inos: 1,
            root_nid: 0,
            meta_blkaddr: 1,
            xattr_blkaddr: 0,
            build_time: 0,
            feature_compat: 0,
            feature_incompat: 0,
            uuid: String::new(),
            volume_name: String::new(),
        };
        let inode = ParsedInode {
            ver: 0,
            layout: EROFS_INODE_FLAT_PLAIN,
            inode_size: 32,
            mode: S_IFDIR | 0o755,
            nlink: 2,
            size: (12 + name.len()) as u64,
            raw_blkaddr: 2,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattr_icount: 0,
            xattr_size: 0,
        };
        assert!(read_dir_entries(&file, &sb, 4096, &inode).is_err());
        let _ = fs::remove_dir_all(dir);

        // Unaligned nameoff (13 % 12 != 0).
        let mut img2 = vec![0u8; 12_288];
        img2[8192 + 8..8192 + 10].copy_from_slice(&13u16.to_le_bytes());
        let (dir2, file2) = write_synthetic_file(&img2, "dirent-align");
        assert!(read_dir_entries(&file2, &sb, 4096, &inode).is_err());
        let _ = fs::remove_dir_all(dir2);
    }
}
