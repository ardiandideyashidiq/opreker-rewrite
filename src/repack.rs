//! Rootless EROFS metadata/SELinux resolver and shared repack types.
//!
//! Used by `erofs_writer` for pure-Rust uncompressed and parallel `rayon` LZ4
//! (`lz4_0padding`) EROFS repacking with zero external EROFS binaries.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::erofs::{FsEntryMeta, ImageMeta};
use crate::Result;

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
    const BIN_PREFIXES: &[&str] = &[
        "/bin",
        "/xbin",
        "/system/bin",
        "/system/xbin",
        "/system_ext/bin",
        "/product/bin",
        "/vendor/bin",
        "/odm/bin",
    ];
    BIN_PREFIXES.iter().any(|&prefix| {
        logical_path == prefix
            || logical_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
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

