//! Rootless EROFS repacker with automatic SELinux context and permission handling.
//!
//! Streams a POSIX ustar + PAX archive directly into `mkfs.erofs --tar=f` so
//! exact `uid`, `gid`, `mode`, `mtime`, symlinks, and `security.selinux` /
//! extended attributes are preserved without needing root or `chown`/`setxattr`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tracing::info;

use crate::erofs::{FsEntryMeta, ImageMeta};
use crate::progress::byte_bar;
use crate::{Error, Result};

const TAR_BLOCK: usize = 512;
const COPY_BUF_SIZE: usize = 256 * 1024;

/// Options for repacking an unpacked EROFS workspace directory.
#[derive(Debug, Clone)]
pub struct RepackOptions {
    pub out_path: PathBuf,
    pub jobs: usize,
    pub compressor: Option<String>,
    pub auto_selinux: bool,
}

/// Statistics returned after repacking an EROFS image.
#[derive(Debug, Clone)]
pub struct RepackReport {
    pub out_path: PathBuf,
    pub size_bytes: u64,
    pub preserved_entries: usize,
    pub added_entries: usize,
    pub removed_entries: usize,
    pub auto_labeled: Vec<(String, String, String)>,
    pub elapsed: Duration,
}

/// Resolved metadata used when writing an entry into an EROFS image.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedEntry {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
    pub(crate) mtime: u64,
    pub(crate) selinux: Option<String>,
    pub(crate) xattrs: BTreeMap<String, String>,
}

/// Repack an unpacked EROFS directory (`<src_dir>/rootfs` + `<src_dir>/meta.json`)
/// into a new EROFS image.
pub fn repack_erofs(src_dir: &Path, opts: &RepackOptions) -> Result<RepackReport> {
    let start = Instant::now();
    let meta_path = src_dir.join("meta.json");
    let rootfs_dir = src_dir.join("rootfs");
    if !meta_path.is_file() {
        return Err(Error::InvalidFormat(format!(
            "missing meta.json in {}",
            src_dir.display()
        )));
    }
    if !rootfs_dir.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "missing rootfs/ directory in {}",
            src_dir.display()
        )));
    }

    let meta = ImageMeta::from_json_file(&meta_path)?;
    if let Some(parent) = opts.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let compressor = opts
        .compressor
        .as_deref()
        .unwrap_or(meta.compressor.as_str());

    let mut cmd = Command::new("mkfs.erofs");
    cmd.arg("--quiet")
        .arg("--tar=f")
        .arg("--sort=path")
        .arg(format!("-b{}", meta.superblock.block_size))
        .arg(format!("-T{}", meta.superblock.build_time))
        .arg("--all-time")
        .arg(format!("--mount-point={}", meta.mount_point))
        .arg(format!("--workers={}", opts.jobs.max(1)));

    if !meta.superblock.uuid.is_empty() && meta.superblock.uuid != "00000000-0000-0000-0000-000000000000" {
        cmd.arg(format!("-U{}", meta.superblock.uuid));
    }
    if !meta.superblock.volume_name.is_empty() {
        cmd.arg(format!("-L{}", meta.superblock.volume_name));
    }
    if !compressor.is_empty() && compressor != "none" {
        cmd.arg(format!("-z{compressor}"));
    }

    cmd.arg(&opts.out_path).stdin(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| Error::InvalidFormat(format!("failed to start mkfs.erofs: {err}")))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::InvalidFormat("failed to open stdin pipe to mkfs.erofs".into()))?;

    let mut disk_entries = Vec::new();
    collect_rootfs_entries(&rootfs_dir, Path::new(""), &mut disk_entries)?;
    disk_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let total_file_bytes: u64 = disk_entries
        .iter()
        .filter(|(_, _, kind)| kind == "file")
        .filter_map(|(_, path, _)| fs::metadata(path).ok().map(|m| m.len()))
        .sum();
    let label = opts
        .out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mkfs.erofs");
    let pb = byte_bar(total_file_bytes, label);

    let mut seen_paths = HashSet::with_capacity(disk_entries.len() + 1);
    let mut preserved_entries = 0usize;
    let mut added_entries = 0usize;
    let mut auto_labeled = Vec::new();
    let mut writer = BufWriter::with_capacity(COPY_BUF_SIZE, stdin);
    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];

    // Emit root directory first so mkfs.erofs preserves root uid/gid/mode/selinux.
    seen_paths.insert("/".to_string());
    let (root_meta, root_existed) =
        resolve_entry_meta(&meta, "/", "dir", &rootfs_dir, opts.auto_selinux);
    if root_existed {
        preserved_entries += 1;
    } else {
        added_entries += 1;
    }
    write_tar_entry(&mut writer, ".", "dir", 0, None, &root_meta, None, &mut copy_buf)?;

    for (rel_path, full_path, kind) in &disk_entries {
        let logical_path = format!("/{rel_path}");
        seen_paths.insert(logical_path.clone());

        let (resolved, existed) =
            resolve_entry_meta(&meta, &logical_path, kind, full_path, opts.auto_selinux);
        if existed {
            preserved_entries += 1;
        } else {
            added_entries += 1;
            let ctx = resolved.selinux.clone().unwrap_or_default();
            let perm = format!("{:04o} {}:{}", resolved.mode, resolved.uid, resolved.gid);
            auto_labeled.push((logical_path.clone(), perm, ctx));
        }

        match kind.as_str() {
            "dir" => {
                let tar_name = format!("{rel_path}/");
                write_tar_entry(
                    &mut writer,
                    &tar_name,
                    "dir",
                    0,
                    None,
                    &resolved,
                    None,
                    &mut copy_buf,
                )?;
            }
            "symlink" => {
                let target = fs::read_link(full_path)?;
                let target_str = target.to_string_lossy();
                write_tar_entry(
                    &mut writer,
                    rel_path,
                    "symlink",
                    0,
                    Some(target_str.as_ref()),
                    &resolved,
                    None,
                    &mut copy_buf,
                )?;
            }
            _ => {
                let mut f = File::open(full_path)?;
                let len = f.metadata()?.len();
                write_tar_entry(
                    &mut writer,
                    rel_path,
                    "file",
                    len,
                    None,
                    &resolved,
                    Some(&mut f),
                    &mut copy_buf,
                )?;
                pb.inc(len);
            }
        }
    }

    // End-of-archive two 512-byte zero blocks.
    writer.write_all(&[0u8; TAR_BLOCK * 2])?;
    writer.flush()?;
    drop(writer);

    let status = child
        .wait()
        .map_err(|err| Error::InvalidFormat(format!("failed waiting on mkfs.erofs: {err}")))?;
    pb.finish_and_clear();
    if !status.success() {
        return Err(Error::InvalidFormat(format!(
            "mkfs.erofs failed with status {status}"
        )));
    }

    let removed_entries = meta
        .entries
        .keys()
        .filter(|p| !seen_paths.contains(*p))
        .count();

    let size_bytes = fs::metadata(&opts.out_path)?.len();
    let elapsed = start.elapsed();
    info!(
        out = %opts.out_path.display(),
        size_bytes,
        preserved = preserved_entries,
        added = added_entries,
        removed = removed_entries,
        elapsed_ms = elapsed.as_millis() as u64,
        "repacked EROFS image (mkfs.erofs)"
    );

    Ok(RepackReport {
        out_path: opts.out_path.clone(),
        size_bytes,
        preserved_entries,
        added_entries,
        removed_entries,
        auto_labeled,
        elapsed,
    })
}

pub(crate) fn collect_rootfs_entries(
    base: &Path,
    rel: &Path,
    out: &mut Vec<(String, PathBuf, String)>,
) -> Result<()> {
    let dir = if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    };

    let mut entries: Vec<_> = fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let child_rel = rel.join(&name);
        let full = entry.path();
        let meta = fs::symlink_metadata(&full)?;
        let rel_str = child_rel.to_string_lossy().replace('\\', "/");

        if meta.file_type().is_symlink() {
            out.push((rel_str, full, "symlink".into()));
        } else if meta.is_dir() {
            out.push((rel_str, full, "dir".into()));
            collect_rootfs_entries(base, &child_rel, out)?;
        } else {
            out.push((rel_str, full, "file".into()));
        }
    }

    Ok(())
}

/// Automatic SELinux context, uid/gid, and mode resolver for new/untracked paths.
/// Returns `(resolved_meta, existed_in_meta_json)`.
pub(crate) fn resolve_entry_meta(
    meta: &ImageMeta,
    logical_path: &str,
    kind: &str,
    host_path: &Path,
    auto_selinux: bool,
) -> (ResolvedEntry, bool) {
    if let Some(existing) = meta.entries.get(logical_path) {
        return (
            ResolvedEntry {
                uid: existing.uid,
                gid: existing.gid,
                mode: existing.mode,
                mtime: existing.mtime,
                selinux: existing.selinux.clone(),
                xattrs: existing.xattrs.clone(),
            },
            true,
        );
    }

    let is_exec = kind == "file" && is_executable_path_or_elf(logical_path, host_path);
    let mode = match kind {
        "dir" => 0o0755,
        "symlink" => 0o0777,
        _ if is_exec => 0o0755,
        _ => 0o0644,
    };

    let (uid, gid) = infer_uid_gid(meta, logical_path, kind, is_exec);
    let selinux = if auto_selinux {
        Some(infer_selinux_context(meta, logical_path, kind, is_exec))
    } else {
        None
    };

    (
        ResolvedEntry {
            uid,
            gid,
            mode,
            mtime: meta.superblock.build_time,
            selinux,
            xattrs: BTreeMap::new(),
        },
        false,
    )
}

fn infer_uid_gid(meta: &ImageMeta, logical_path: &str, kind: &str, is_exec: bool) -> (u32, u32) {
    // Android convention: executables under /bin or /xbin are commonly 0:2000 (root:shell).
    if is_exec && is_bin_path(logical_path) {
        return (0, 2000);
    }
    if kind == "dir" && is_bin_path(logical_path) {
        return (0, 2000);
    }
    if let Some(parent) = nearest_tracked_parent(meta, logical_path) {
        return (parent.uid, parent.gid);
    }
    (0, 0)
}

fn infer_selinux_context(
    meta: &ImageMeta,
    logical_path: &str,
    _kind: &str,
    is_exec: bool,
) -> String {
    // 1. Check sibling / parent entries already in meta.json (longest prefix match).
    if let Some(parent) = nearest_tracked_parent(meta, logical_path)
        && let Some(ctx) = &parent.selinux
        && !is_bin_path(logical_path)
    {
        return ctx.clone();
    }

    // 2. Android partition-aware defaults for well-known directories.
    let mp = meta.mount_point.as_str();
    if is_bin_path(logical_path) || is_exec {
        if mp == "/vendor" {
            return "u:object_r:vendor_file:s0".into();
        }
        return "u:object_r:system_file:s0".into();
    }
    if logical_path.starts_with("/overlay/") || logical_path == "/overlay" {
        return if mp == "/vendor" {
            "u:object_r:vendor_overlay_file:s0".into()
        } else {
            "u:object_r:system_file:s0".into()
        };
    }
    if logical_path.starts_with("/etc/") || logical_path == "/etc" {
        return if mp == "/vendor" {
            "u:object_r:vendor_configs_file:s0".into()
        } else {
            "u:object_r:system_file:s0".into()
        };
    }

    meta.default_selinux.clone()
}

fn nearest_tracked_parent<'a>(meta: &'a ImageMeta, logical_path: &str) -> Option<&'a FsEntryMeta> {
    let mut cur = logical_path;
    while let Some(idx) = cur.rfind('/') {
        let parent = if idx == 0 { "/" } else { &cur[..idx] };
        if let Some(entry) = meta.entries.get(parent) {
            return Some(entry);
        }
        if idx == 0 {
            break;
        }
        cur = &cur[..idx];
    }
    meta.entries.get("/")
}

fn is_bin_path(logical_path: &str) -> bool {
    logical_path.starts_with("/bin/")
        || logical_path == "/bin"
        || logical_path.starts_with("/xbin/")
        || logical_path == "/xbin"
        || logical_path.contains("/bin/")
        || logical_path.contains("/xbin/")
}

fn is_executable_path_or_elf(logical_path: &str, host_path: &Path) -> bool {
    if is_bin_path(logical_path) {
        return true;
    }
    if let Ok(meta) = fs::metadata(host_path)
        && meta.permissions().mode() & 0o111 != 0
    {
        return true;
    }
    // Check ELF magic header (`\x7fELF`).
    let Ok(mut f) = File::open(host_path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF"
}

#[allow(clippy::too_many_arguments)]
fn write_tar_entry(
    w: &mut impl Write,
    name: &str,
    kind: &str,
    size: u64,
    link_target: Option<&str>,
    meta: &ResolvedEntry,
    data: Option<&mut File>,
    copy_buf: &mut [u8],
) -> Result<()> {
    // Emit PAX extended header for xattrs and long names/links.
    let mut pax = Vec::new();
    if name.len() > 100 {
        append_pax_record(&mut pax, "path", name);
    }
    if let Some(target) = link_target
        && target.len() > 100
    {
        append_pax_record(&mut pax, "linkpath", target);
    }
    if let Some(ctx) = &meta.selinux {
        append_pax_record(&mut pax, "SCHILY.xattr.security.selinux", ctx);
    }
    for (k, v) in &meta.xattrs {
        let key = format!("SCHILY.xattr.{k}");
        append_pax_record(&mut pax, &key, v);
    }
    if size > 0o77777777777 {
        append_pax_record(&mut pax, "size", &size.to_string());
    }

    if !pax.is_empty() {
        let pax_hdr = build_ustar_header("PaxHeaders.0/entry", b'x', pax.len() as u64, 0, 0, 0o644, meta.mtime, "");
        w.write_all(&pax_hdr)?;
        w.write_all(&pax)?;
        write_padding(w, pax.len())?;
    }

    let (typeflag, actual_size) = match kind {
        "dir" => (b'5', 0),
        "symlink" => (b'2', 0),
        _ => (b'0', size),
    };

    let trunc_name = truncate_str(name, 100);
    let trunc_link = truncate_str(link_target.unwrap_or(""), 100);
    let hdr = build_ustar_header(
        trunc_name,
        typeflag,
        actual_size,
        meta.uid,
        meta.gid,
        meta.mode,
        meta.mtime,
        trunc_link,
    );
    w.write_all(&hdr)?;

    if let Some(file) = data
        && size > 0
    {
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(copy_buf.len() as u64) as usize;
            let n = file.read(&mut copy_buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("file shrank while repacking: {name}"),
                )
                .into());
            }
            w.write_all(&copy_buf[..n])?;
            remaining -= n as u64;
        }
        write_padding(w, size as usize)?;
    }

    Ok(())
}

fn append_pax_record(out: &mut Vec<u8>, key: &str, value: &str) {
    // Format: "<len> <key>=<value>\n" where <len> includes itself.
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut digits = 1usize;
    let mut total = body_len + digits;
    while total.to_string().len() != digits {
        digits = total.to_string().len();
        total = body_len + digits;
    }
    let _ = writeln!(out, "{total} {key}={value}");
}

#[allow(clippy::too_many_arguments)]
fn build_ustar_header(
    name: &str,
    typeflag: u8,
    size: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: u64,
    linkname: &str,
) -> [u8; TAR_BLOCK] {
    let mut hdr = [0u8; TAR_BLOCK];
    write_bytes(&mut hdr[0..100], name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_octal(&mut hdr[108..116], u64::from(uid));
    write_octal(&mut hdr[116..124], u64::from(gid));
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], mtime);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    write_bytes(&mut hdr[157..257], linkname.as_bytes());
    write_bytes(&mut hdr[257..263], b"ustar\0");
    write_bytes(&mut hdr[263..265], b"00");

    let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let csum_str = format!("{csum:06o}\0 ");
    hdr[148..156].copy_from_slice(csum_str.as_bytes());
    hdr
}

fn write_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let max_val = (1u64 << (width * 3)) - 1;
    let clamped = val.min(max_val);
    let s = format!("{clamped:0width$o}");
    dst[..width].copy_from_slice(s.as_bytes());
    dst[width] = 0;
}

fn write_padding(w: &mut impl Write, written: usize) -> io::Result<()> {
    let rem = written % TAR_BLOCK;
    if rem != 0 {
        let pad = [0u8; TAR_BLOCK];
        w.write_all(&pad[..TAR_BLOCK - rem])?;
    }
    Ok(())
}

fn truncate_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pax_record_length_is_exact() {
        let mut buf = Vec::new();
        append_pax_record(
            &mut buf,
            "SCHILY.xattr.security.selinux",
            "u:object_r:system_file:s0",
        );
        let s = String::from_utf8(buf).unwrap();
        let (len_s, _) = s.split_once(' ').unwrap();
        let declared: usize = len_s.parse().unwrap();
        assert_eq!(declared, s.len());
    }
}
