//! Ultra-fast parallel directory comparison for extracted Android partitions.
//!
//! Uses `rayon` to walk both directory trees concurrently, classifies entries into
//! added / removed / modified / identical, and avoids reading file contents when
//! sizes differ (falling back to chunked byte-by-byte comparison with early exit).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::{Error, Result};

/// Entry kind observed during tree traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// Lightweight metadata captured while walking an extracted partition tree.
#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
    pub rdev: u64,
}

/// Reason a path present in both trees differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModifyReason {
    KindChanged { from: EntryKind, to: EntryKind },
    SizeChanged { from: u64, to: u64 },
    ContentChanged { size: u64 },
    SymlinkTargetChanged { from: PathBuf, to: PathBuf },
    ModeChanged { from: u32, to: u32 },
    SpecialChanged {
        from_mode: u32,
        to_mode: u32,
        from_rdev: u64,
        to_rdev: u64,
    },
}

/// A single modified entry between two partition trees.
#[derive(Debug, Clone)]
pub struct ModifiedEntry {
    pub rel_path: String,
    pub reason: ModifyReason,
}

/// An entry present only in one tree.
#[derive(Debug, Clone)]
pub struct SingleEntry {
    pub rel_path: String,
    pub kind: EntryKind,
    pub size: u64,
}

/// Complete comparison result between `dir_a` and `dir_b`.
#[derive(Debug, Clone)]
pub struct CompareReport {
    pub dir_a: PathBuf,
    pub dir_b: PathBuf,
    pub added: Vec<SingleEntry>,
    pub removed: Vec<SingleEntry>,
    pub modified: Vec<ModifiedEntry>,
    pub identical_count: usize,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub elapsed: Duration,
}

/// Walk both extracted directories in parallel and compute added, removed, and modified entries.
pub fn compare_dirs(dir_a: &Path, dir_b: &Path) -> Result<CompareReport> {
    if !dir_a.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "not a directory: {}",
            dir_a.display()
        )));
    }
    if !dir_b.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "not a directory: {}",
            dir_b.display()
        )));
    }

    let start = Instant::now();
    let (res_a, res_b) = rayon::join(|| collect_tree(dir_a), || collect_tree(dir_b));
    let map_a = res_a?;
    let map_b = res_b?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut added_bytes = 0u64;
    let mut removed_bytes = 0u64;
    let mut common: Vec<(&str, &TreeEntry, &TreeEntry)> = Vec::new();

    // Two-pointer merge over the already-sorted BTreeMaps (no redundant BTreeSet).
    let mut iter_a = map_a.iter().peekable();
    let mut iter_b = map_b.iter().peekable();
    loop {
        match (iter_a.peek(), iter_b.peek()) {
            (Some(&(ka, ea)), Some(&(kb, eb))) => match ka.cmp(kb) {
                std::cmp::Ordering::Less => {
                    if ea.kind == EntryKind::File {
                        removed_bytes += ea.size;
                    }
                    removed.push(SingleEntry {
                        rel_path: ka.clone(),
                        kind: ea.kind,
                        size: ea.size,
                    });
                    iter_a.next();
                }
                std::cmp::Ordering::Greater => {
                    if eb.kind == EntryKind::File {
                        added_bytes += eb.size;
                    }
                    added.push(SingleEntry {
                        rel_path: kb.clone(),
                        kind: eb.kind,
                        size: eb.size,
                    });
                    iter_b.next();
                }
                std::cmp::Ordering::Equal => {
                    common.push((ka.as_str(), ea, eb));
                    iter_a.next();
                    iter_b.next();
                }
            },
            (Some(&(ka, ea)), None) => {
                if ea.kind == EntryKind::File {
                    removed_bytes += ea.size;
                }
                removed.push(SingleEntry {
                    rel_path: ka.clone(),
                    kind: ea.kind,
                    size: ea.size,
                });
                iter_a.next();
            }
            (None, Some(&(kb, eb))) => {
                if eb.kind == EntryKind::File {
                    added_bytes += eb.size;
                }
                added.push(SingleEntry {
                    rel_path: kb.clone(),
                    kind: eb.kind,
                    size: eb.size,
                });
                iter_b.next();
            }
            (None, None) => break,
        }
    }

    // Compare common entries in parallel; skip byte reads when sizes differ or entry is a dir.
    let results: Vec<Result<Option<ModifiedEntry>>> = common
        .par_iter()
        .map(|(rel, ea, eb)| {
            if ea.kind != eb.kind {
                return Ok(Some(ModifiedEntry {
                    rel_path: (*rel).to_string(),
                    reason: ModifyReason::KindChanged {
                        from: ea.kind,
                        to: eb.kind,
                    },
                }));
            }
            match ea.kind {
                EntryKind::Dir => {
                    if (ea.mode & 0o7777) != (eb.mode & 0o7777) {
                        Ok(Some(ModifiedEntry {
                            rel_path: (*rel).to_string(),
                            reason: ModifyReason::ModeChanged {
                                from: ea.mode & 0o7777,
                                to: eb.mode & 0o7777,
                            },
                        }))
                    } else {
                        Ok(None)
                    }
                }
                EntryKind::Other => {
                    if ea.mode != eb.mode || ea.rdev != eb.rdev {
                        Ok(Some(ModifiedEntry {
                            rel_path: (*rel).to_string(),
                            reason: ModifyReason::SpecialChanged {
                                from_mode: ea.mode,
                                to_mode: eb.mode,
                                from_rdev: ea.rdev,
                                to_rdev: eb.rdev,
                            },
                        }))
                    } else {
                        Ok(None)
                    }
                }
                EntryKind::Symlink => {
                    let ta = fs::read_link(dir_a.join(rel))?;
                    let tb = fs::read_link(dir_b.join(rel))?;
                    if ta != tb {
                        Ok(Some(ModifiedEntry {
                            rel_path: (*rel).to_string(),
                            reason: ModifyReason::SymlinkTargetChanged { from: ta, to: tb },
                        }))
                    } else {
                        Ok(None)
                    }
                }
                EntryKind::File => {
                    if ea.size != eb.size {
                        return Ok(Some(ModifiedEntry {
                            rel_path: (*rel).to_string(),
                            reason: ModifyReason::SizeChanged {
                                from: ea.size,
                                to: eb.size,
                            },
                        }));
                    }
                    if ea.size > 0 {
                        let same = files_equal(&dir_a.join(rel), &dir_b.join(rel), ea.size)?;
                        if !same {
                            return Ok(Some(ModifiedEntry {
                                rel_path: (*rel).to_string(),
                                reason: ModifyReason::ContentChanged { size: ea.size },
                            }));
                        }
                    }
                    if (ea.mode & 0o7777) != (eb.mode & 0o7777) {
                        return Ok(Some(ModifiedEntry {
                            rel_path: (*rel).to_string(),
                            reason: ModifyReason::ModeChanged {
                                from: ea.mode & 0o7777,
                                to: eb.mode & 0o7777,
                            },
                        }));
                    }
                    Ok(None)
                }
            }
        })
        .collect();

    let mut modified = Vec::new();
    let mut identical_count = 0usize;
    for r in results {
        match r? {
            Some(m) => modified.push(m),
            None => identical_count += 1,
        }
    }
    modified.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    Ok(CompareReport {
        dir_a: dir_a.to_path_buf(),
        dir_b: dir_b.to_path_buf(),
        added,
        removed,
        modified,
        identical_count,
        added_bytes,
        removed_bytes,
        elapsed: start.elapsed(),
    })
}

fn collect_tree(root: &Path) -> Result<BTreeMap<String, TreeEntry>> {
    let entries = walk_dir_parallel(root, root)?;
    Ok(entries.into_iter().collect())
}

fn walk_dir_parallel(root: &Path, dir: &Path) -> Result<Vec<(String, TreeEntry)>> {
    let mut out = Vec::new();
    let mut subdirs = Vec::new();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ftype = meta.file_type();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| Error::InvalidFormat(format!("strip_prefix failed: {e}")))?
            .to_string_lossy()
            .into_owned();

        let (kind, size) = if ftype.is_symlink() {
            (EntryKind::Symlink, meta.len())
        } else if ftype.is_dir() {
            subdirs.push(path);
            (EntryKind::Dir, 0)
        } else if ftype.is_file() {
            (EntryKind::File, meta.len())
        } else {
            (EntryKind::Other, meta.len())
        };
        out.push((
            rel,
            TreeEntry {
                kind,
                size,
                mode: meta.mode(),
                rdev: meta.rdev(),
            },
        ));
    }

    if !subdirs.is_empty() {
        let nested: Result<Vec<Vec<(String, TreeEntry)>>> = subdirs
            .par_iter()
            .map(|sd| walk_dir_parallel(root, sd))
            .collect();
        for mut vec in nested? {
            out.append(&mut vec);
        }
    }

    Ok(out)
}

fn files_equal(path_a: &Path, path_b: &Path, file_size: u64) -> Result<bool> {
    let chunk = (file_size as usize).clamp(4096, 64 * 1024);
    let mut fa = File::open(path_a)?;
    let mut fb = File::open(path_b)?;
    let mut ba = vec![0u8; chunk];
    let mut bb = vec![0u8; chunk];
    loop {
        let na = fa.read(&mut ba)?;
        if na == 0 {
            return Ok(fb.read(&mut bb[..1])? == 0);
        }
        let nb = read_exact_up_to(&mut fb, &mut bb[..na])?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
    }
}

fn read_exact_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Format a human-readable comparison report to stdout.
pub fn print_compare_report(
    report: &CompareReport,
    show_added: bool,
    show_removed: bool,
    show_modified: bool,
    summary_only: bool,
) {
    println!(
        "Compare:\n  A: {}\n  B: {}",
        report.dir_a.display(),
        report.dir_b.display()
    );
    println!(
        "Summary: +{} added ({})  -{} removed ({})  ~{} modified  ={} identical  ({:.3}s)",
        report.added.len(),
        human_bytes(report.added_bytes),
        report.removed.len(),
        human_bytes(report.removed_bytes),
        report.modified.len(),
        report.identical_count,
        report.elapsed.as_secs_f64()
    );

    if summary_only {
        return;
    }

    if show_added && !report.added.is_empty() {
        println!("\n=== Added ({}) ===", report.added.len());
        for e in &report.added {
            if e.kind == EntryKind::File {
                println!("  + {} ({})", e.rel_path, human_bytes(e.size));
            } else {
                println!("  + {} [{}]", e.rel_path, e.kind.as_str());
            }
        }
    }

    if show_removed && !report.removed.is_empty() {
        println!("\n=== Removed ({}) ===", report.removed.len());
        for e in &report.removed {
            if e.kind == EntryKind::File {
                println!("  - {} ({})", e.rel_path, human_bytes(e.size));
            } else {
                println!("  - {} [{}]", e.rel_path, e.kind.as_str());
            }
        }
    }

    if show_modified && !report.modified.is_empty() {
        println!("\n=== Modified ({}) ===", report.modified.len());
        for m in &report.modified {
            match &m.reason {
                ModifyReason::KindChanged { from, to } => {
                    println!(
                        "  ~ {} [kind: {} -> {}]",
                        m.rel_path,
                        from.as_str(),
                        to.as_str()
                    );
                }
                ModifyReason::SizeChanged { from, to } => {
                    let delta = *to as i128 - *from as i128;
                    let sign = if delta >= 0 { "+" } else { "" };
                    println!(
                        "  ~ {} ({} -> {}, {sign}{delta} B)",
                        m.rel_path,
                        human_bytes(*from),
                        human_bytes(*to)
                    );
                }
                ModifyReason::ContentChanged { size } => {
                    println!("  ~ {} (content, {})", m.rel_path, human_bytes(*size));
                }
                ModifyReason::SymlinkTargetChanged { from, to } => {
                    println!(
                        "  ~ {} [symlink: {} -> {}]",
                        m.rel_path,
                        from.display(),
                        to.display()
                    );
                }
                ModifyReason::ModeChanged { from, to } => {
                    println!("  ~ {} [mode: 0o{from:04o} -> 0o{to:04o}]", m.rel_path);
                }
                ModifyReason::SpecialChanged {
                    from_mode,
                    to_mode,
                    from_rdev,
                    to_rdev,
                } => {
                    println!(
                        "  ~ {} [special: mode 0o{from_mode:o}/rdev {from_rdev} -> mode 0o{to_mode:o}/rdev {to_rdev}]",
                        m.rel_path
                    );
                }
            }
        }
    }
}

fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let f = n as f64;
    if f >= GIB {
        format!("{:.2} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.2} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{n} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_dirs_detects_added_removed_modified_and_symlinks() {
        let base = std::env::temp_dir().join(format!("opreker_compare_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let a = base.join("a");
        let b = base.join("b");
        fs::create_dir_all(a.join("sub")).unwrap();
        fs::create_dir_all(b.join("sub")).unwrap();

        fs::write(a.join("same.txt"), b"hello").unwrap();
        fs::write(b.join("same.txt"), b"hello").unwrap();

        fs::write(a.join("removed.txt"), b"bye").unwrap();
        fs::write(b.join("added.txt"), b"newfile").unwrap();

        fs::write(a.join("size.txt"), b"123").unwrap();
        fs::write(b.join("size.txt"), b"123456").unwrap();

        fs::write(a.join("sub/content.txt"), b"abcd").unwrap();
        fs::write(b.join("sub/content.txt"), b"abXX").unwrap();

        std::os::unix::fs::symlink("old", a.join("link")).unwrap();
        std::os::unix::fs::symlink("new", b.join("link")).unwrap();

        let rep = compare_dirs(&a, &b).unwrap();
        assert_eq!(rep.added.len(), 1);
        assert_eq!(rep.added[0].rel_path, "added.txt");
        assert_eq!(rep.removed.len(), 1);
        assert_eq!(rep.removed[0].rel_path, "removed.txt");
        assert_eq!(rep.modified.len(), 3);
        assert!(matches!(
            rep.modified.iter().find(|m| m.rel_path == "size.txt").unwrap().reason,
            ModifyReason::SizeChanged { from: 3, to: 6 }
        ));
        assert!(matches!(
            rep.modified.iter().find(|m| m.rel_path == "sub/content.txt").unwrap().reason,
            ModifyReason::ContentChanged { size: 4 }
        ));
        assert!(matches!(
            rep.modified.iter().find(|m| m.rel_path == "link").unwrap().reason,
            ModifyReason::SymlinkTargetChanged { .. }
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
