//! Instant, unpack-free EROFS `.prop` scanner, editor, and surgical writer.
//!
//! Scans `.prop` files directly from EROFS metadata, reads their contents
//! (pure Rust for plain/inline files, `dump.erofs --cat` for compressed files),
//! supports non-interactive operations (`--find`, `--get`, `--set`, `--append`,
//! `--remove`, `--dump`) as well as interactive editing via `$VISUAL`/`$EDITOR`/`nano`/`vi`,
//! and writes modified `.prop` files back surgically by appending new uncompressed
//! block(s) and repointing only the target inode (`layout = 0`, `FLAT_PLAIN`) while
//! keeping `nid`, `uid`, `gid`, `mode`, `mtime`, and `security.selinux` intact.

use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tracing::info;

use crate::debloat::fast_copy_file;
use crate::erofs::{
    EROFS_SUPER_OFFSET, ErofsSuperblock, ParsedInode, read_dir_entries, read_inode, read_superblock,
};
use crate::erofs_writer::crc32c_raw;
use crate::progress::spinner;
use crate::{Error, Result};

const EROFS_FT_DIR: u8 = 2;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

/// Metadata about a discovered `.prop` file inside an EROFS image.
#[derive(Debug, Clone)]
pub struct PropFile {
    pub path: String,
    pub nid: u64,
    pub layout: u16,
    pub size: u64,
}

/// Summary returned after surgically updating a `.prop` file in an EROFS image.
#[derive(Debug, Clone)]
pub struct PropWriteReport {
    pub out_path: PathBuf,
    pub prop_path: String,
    pub old_size: u64,
    pub new_size: u64,
    pub new_blkaddr: u32,
    pub elapsed: Duration,
}

/// Scan an EROFS image directly (no unpack) and return all `*.prop` files.
pub fn scan_prop_files(image_path: &Path) -> Result<(ErofsSuperblock, Vec<PropFile>)> {
    let pb = spinner(&format!(
        "scanning .prop files in {}",
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;

    let mut visited = HashSet::new();
    let mut found = Vec::new();
    walk_props(&file, &sb, sb.root_nid, "/", &mut visited, &mut found)?;
    found.sort_by(|a, b| a.path.cmp(&b.path));
    pb.finish_and_clear();
    info!(image = %image_path.display(), count = found.len(), "scanned .prop files");
    Ok((sb, found))
}

/// Read the UTF-8 contents of a single `.prop` file from an EROFS image.
pub fn read_prop_content(image_path: &Path, prop: &PropFile) -> Result<String> {
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;
    let (off, inode) = read_inode(&file, &sb, prop.nid)?;
    let blksz = u64::from(sb.block_size);

    let bytes = match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let mut buf = vec![0u8; inode.size as usize];
            if inode.size > 0 {
                file.read_exact_at(&mut buf, u64::from(inode.raw_blkaddr) * blksz)?;
            }
            buf
        }
        EROFS_INODE_FLAT_INLINE => {
            let mut buf = vec![0u8; inode.size as usize];
            let tail_len = inode.size % blksz;
            let full_len = inode.size - tail_len;
            if full_len > 0 {
                file.read_exact_at(&mut buf[..full_len as usize], u64::from(inode.raw_blkaddr) * blksz)?;
            }
            if tail_len > 0 {
                let tail_off = off + inode.inode_size + inode.xattr_size;
                file.read_exact_at(&mut buf[full_len as usize..], tail_off)?;
            }
            buf
        }
        _ => {
            // Try pure-Rust LZ4 decompression first; fall back to dump.erofs for compact/non-LZ4.
            if let Ok(Some(decompressed)) =
                crate::erofs::read_compressed_file_lz4(&file, &sb, off, &inode)
            {
                decompressed
            } else {
                let output = Command::new("dump.erofs")
                    .arg(format!("--path={}", prop.path))
                    .arg("--cat")
                    .arg(image_path)
                    .output()
                    .map_err(|err| {
                        Error::InvalidFormat(format!("failed to run dump.erofs: {err}"))
                    })?;
                if !output.status.success() {
                    return Err(Error::InvalidFormat(format!(
                        "dump.erofs failed reading {} (status {})",
                        prop.path, output.status
                    )));
                }
                output.stdout
            }
        }
    };

    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Open `content` in `$VISUAL` / `$EDITOR` / `nano` / `vi` and return `Some(new_content)` if changed.
pub fn edit_interactive(prop_path: &str, content: &str) -> Result<Option<String>> {
    let file_name = prop_path.rsplit('/').next().unwrap_or("build.prop");
    let tmp_path = env::temp_dir().join(format!("opreker_prop_{}_{file_name}", std::process::id()));
    fs::write(&tmp_path, content)?;

    let editor = pick_editor();
    let status = Command::new(&editor)
        .arg(&tmp_path)
        .status()
        .map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            Error::InvalidFormat(format!("failed to launch editor '{editor}': {err}"))
        })?;

    if !status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::InvalidFormat(format!(
            "editor '{editor}' exited with status {status}"
        )));
    }

    let updated = fs::read_to_string(&tmp_path)?;
    let _ = fs::remove_file(&tmp_path);

    if updated == content {
        Ok(None)
    } else {
        Ok(Some(updated))
    }
}

/// Apply `--set`, `--append`, and `--remove` edits to `.prop` text.
/// Returns `(new_content, changed_count)`.
pub fn apply_prop_edits(
    content: &str,
    sets: &[String],
    appends: &[String],
    removes: &[String],
) -> (String, usize) {
    let mut lines: Vec<String> = content.lines().map(String::from).collect();
    let trailing_newline = content.ends_with('\n') || content.is_empty();
    let mut changes = 0usize;

    // 1. Remove matching keys or substrings.
    if !removes.is_empty() {
        let before = lines.len();
        lines.retain(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return true;
            }
            let key = trimmed.split('=').next().unwrap_or(trimmed).trim();
            !removes
                .iter()
                .any(|pat| key == pat.as_str() || line.contains(pat.as_str()))
        });
        changes += before - lines.len();
    }

    // 2. Set (update existing key in place, or append if missing).
    for kv in sets {
        let Some((key, val)) = kv.split_once('=') else {
            lines.push(kv.clone());
            changes += 1;
            continue;
        };
        let key_trim = key.trim();
        let new_line = format!("{key_trim}={val}");
        let mut updated = false;
        for line in &mut lines {
            let trimmed = line.trim_start();
            if !trimmed.starts_with('#')
                && let Some((existing_key, _)) = trimmed.split_once('=')
                && existing_key.trim() == key_trim
            {
                if *line != new_line {
                    *line = new_line.clone();
                    changes += 1;
                }
                updated = true;
                break;
            }
        }
        if !updated {
            lines.push(new_line);
            changes += 1;
        }
    }

    // 3. Append lines verbatim.
    for line in appends {
        lines.push(line.clone());
        changes += 1;
    }

    let mut out = lines.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    (out, changes)
}

/// Find lines matching `query` (case-insensitive substring match).
pub fn find_prop_lines<'a>(content: &'a str, query: &str) -> Vec<(usize, &'a str)> {
    let needle = query.to_ascii_lowercase();
    content
        .lines()
        .enumerate()
        .filter(|(_, line)| line.to_ascii_lowercase().contains(&needle))
        .map(|(i, line)| (i + 1, line))
        .collect()
}

/// Return the value of the first matching `key=...` entry.
pub fn get_prop_value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == key
        {
            return Some(v);
        }
    }
    None
}

/// Surgically write `new_content` back into an EROFS image without unpacking or recompressing.
///
/// Appends the uncompressed `.prop` bytes (zero-padded to block size) at `sb.blocks`,
/// updates only the target inode's `i_format` (`FLAT_PLAIN`), `i_size`, and `i_u.raw_blkaddr`,
/// updates `sb.blocks`, and recomputes `sb_csum` if `EROFS_FEATURE_COMPAT_SB_CHKSUM` is enabled.
pub fn write_prop_surgical(
    src_path: &Path,
    out_path: &Path,
    in_place: bool,
    prop: &PropFile,
    new_content: &str,
) -> Result<PropWriteReport> {
    let start = Instant::now();
    let target_path = if in_place { src_path } else { out_path };

    if !in_place {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fast_copy_file(src_path, out_path)?;
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(target_path)?;
    let sb = read_superblock(&file)?;
    let blksz = u64::from(sb.block_size);
    let fs_end = u64::from(sb.blocks) * blksz;
    let file_len = file.metadata()?.len();

    if file_len > fs_end {
        return Err(Error::InvalidFormat(format!(
            "image has {} trailing bytes (e.g. AVB footer) after EROFS block {}; refusing surgical append",
            file_len - fs_end,
            sb.blocks
        )));
    }

    let bytes = new_content.as_bytes();
    let new_size = bytes.len() as u64;
    let new_blks = new_size.div_ceil(blksz);
    let new_blkaddr = sb.blocks;

    // 1. Append new uncompressed block(s) at end of EROFS image.
    if new_blks > 0 {
        let mut padded = vec![0u8; (new_blks * blksz) as usize];
        padded[..bytes.len()].copy_from_slice(bytes);
        file.write_all_at(&padded, fs_end)?;
    }

    // 2. Repoint target inode to FLAT_PLAIN at `new_blkaddr` while keeping uid/gid/mode/xattrs.
    let (inode_off, inode) = read_inode(&file, &sb, prop.nid)?;
    write_inode_plain_pointer(&file, inode_off, &inode, new_size, new_blkaddr)?;

    // 3. Update sb.blocks and recompute CRC32C checksum if enabled.
    let updated_blocks = sb
        .blocks
        .checked_add(new_blks as u32)
        .ok_or_else(|| Error::InvalidFormat("EROFS block count overflow".into()))?;
    update_superblock_blocks(&file, &sb, updated_blocks)?;

    let elapsed = start.elapsed();
    info!(
        prop = %prop.path,
        out = %target_path.display(),
        old_size = inode.size,
        new_size,
        new_blkaddr,
        elapsed_ms = elapsed.as_millis() as u64,
        "updated .prop surgically"
    );

    Ok(PropWriteReport {
        out_path: target_path.to_path_buf(),
        prop_path: prop.path.clone(),
        old_size: inode.size,
        new_size,
        new_blkaddr,
        elapsed,
    })
}

fn write_inode_plain_pointer(
    file: &File,
    inode_off: u64,
    inode: &ParsedInode,
    new_size: u64,
    new_blkaddr: u32,
) -> Result<()> {
    // Keep inode version bit (compact=0 / extended=1), switch layout bits (1..4) to FLAT_PLAIN (0).
    let i_format = inode.ver | (EROFS_INODE_FLAT_PLAIN << 1);
    file.write_all_at(&i_format.to_le_bytes(), inode_off)?;

    if inode.ver == 0 {
        let sz = u32::try_from(new_size)
            .map_err(|_| Error::InvalidFormat("prop size exceeds compact inode u32 limit".into()))?;
        file.write_all_at(&sz.to_le_bytes(), inode_off + 8)?;
    } else {
        file.write_all_at(&new_size.to_le_bytes(), inode_off + 8)?;
    }

    file.write_all_at(&new_blkaddr.to_le_bytes(), inode_off + 16)?;
    Ok(())
}

fn update_superblock_blocks(file: &File, sb: &ErofsSuperblock, new_blocks: u32) -> Result<()> {
    let sb_len = sb.block_size as usize - EROFS_SUPER_OFFSET as usize;
    let mut blk = vec![0u8; sb_len];
    file.read_exact_at(&mut blk, EROFS_SUPER_OFFSET)?;
    blk[36..40].copy_from_slice(&new_blocks.to_le_bytes());

    if sb.feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
        blk[4..8].copy_from_slice(&0u32.to_le_bytes());
        let csum = crc32c_raw(&blk);
        blk[4..8].copy_from_slice(&csum.to_le_bytes());
    }
    file.write_all_at(&blk, EROFS_SUPER_OFFSET)?;
    Ok(())
}

fn walk_props(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    path: &str,
    visited: &mut HashSet<u64>,
    out: &mut Vec<PropFile>,
) -> Result<()> {
    let (off, inode) = read_inode(file, sb, nid)?;
    if inode.mode & S_IFMT == S_IFDIR && visited.insert(nid) {
        let children = read_dir_entries(file, sb, off, &inode)?;
        for (name, child_nid, child_ft) in children {
            let child_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            if child_ft == EROFS_FT_DIR {
                walk_props(file, sb, child_nid, &child_path, visited, out)?;
            } else if name.ends_with(".prop") {
                let (_, c_inode) = read_inode(file, sb, child_nid)?;
                out.push(PropFile {
                    path: child_path,
                    nid: child_nid,
                    layout: c_inode.layout,
                    size: c_inode.size,
                });
            }
        }
    }
    Ok(())
}

fn pick_editor() -> String {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(val) = env::var(var)
            && !val.trim().is_empty()
        {
            return val;
        }
    }
    for candidate in ["nano", "vi"] {
        if crate::find_in_path(candidate).is_some() {
            return candidate.into();
        }
    }
    "nano".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_edits_supports_set_append_and_remove() {
        let input = "# comment\nro.foo=1\nro.bar=2\nro.drop=yes\n";
        let (out, changes) = apply_prop_edits(
            input,
            &["ro.foo=99".into(), "ro.new=hello".into()],
            &["persist.extra=true".into()],
            &["ro.drop".into()],
        );
        assert_eq!(changes, 4);
        assert_eq!(
            out,
            "# comment\nro.foo=99\nro.bar=2\nro.new=hello\npersist.extra=true\n"
        );
    }

    #[test]
    fn find_and_get_work_case_insensitively() {
        let input = "ro.product.model=TECNO CM6\nro.build.id=AP3A\n";
        assert_eq!(get_prop_value(input, "ro.product.model"), Some("TECNO CM6"));
        let hits = find_prop_lines(input, "MODEL");
        assert_eq!(hits, vec![(1, "ro.product.model=TECNO CM6")]);
    }
}
