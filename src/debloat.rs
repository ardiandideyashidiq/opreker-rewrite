//! Interactive, unpack-free EROFS APK debloater with surgical instant repack.
//!
//! Scans APKs directly from the EROFS metadata without unpacking any files,
//! groups each APK under its owning app directory (so removing it removes `oat/`,
//! `lib/`, and the APK together), sorts descending by size, presents a raw
//! terminal selector, and performs a surgical directory-unlink edit on the image
//! (plus optional sparse hole punching on freed blocks on Linux).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tracing::info;

use crate::erofs::{
    EROFS_SUPER_OFFSET, ErofsSuperblock, ParsedInode, dump_erofs_path, read_dir_entries,
    read_inode, read_superblock,
};
use crate::erofs_writer::crc32c_raw;
use crate::json::JsonValue;
use crate::progress::{byte_bar, spinner};
use crate::{Error, Result};

const EROFS_FT_DIR: u8 = 2;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_INODE_FLAT_COMPRESSION: u16 = 3;
const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

/// An APK/app-directory candidate discovered in an EROFS image or extracted directory.
#[derive(Debug, Clone)]
pub struct AppTarget {
    /// Partition name when scanning an `extracted/` directory (empty for single `.img`).
    pub partition: String,
    /// Android package name extracted from APK (e.g. `com.android.chrome`).
    pub package_name: String,
    /// Visible app label extracted from APK (e.g. `Chrome`).
    pub app_label: String,
    /// Owning path to delete (e.g. `/app/TranssionCamera`).
    pub path: String,
    /// Parent directory path (e.g. `/app`).
    pub parent_path: String,
    /// Entry name inside `parent_path` (e.g. `TranssionCamera`).
    pub entry_name: String,
    /// Whether `path` is a directory (deleted recursively) or a single APK file.
    pub is_dir: bool,
    /// Primary APK filename(s) found inside this target.
    pub apk_count: usize,
    /// Total file count inside this target (including oat/lib/etc.).
    pub file_count: usize,
    /// Total inode count removed when deleting this target.
    pub inode_count: usize,
    /// Sum of uncompressed logical file sizes (bytes).
    pub logical_bytes: u64,
    /// Estimated on-disk space occupied inside the EROFS image (bytes).
    pub disk_bytes: u64,
    /// Free data extents `(byte_offset, byte_len)` belonging exclusively to this subtree.
    freed_extents: Vec<(u64, u64)>,
}

/// Report returned after removing app(s) from an `extracted/` workspace directory.
#[derive(Debug, Clone)]
pub struct ExtractedDebloatReport {
    pub removed_apps: Vec<String>,
    pub saved_bytes: u64,
    pub backup_dir: PathBuf,
    pub elapsed: Duration,
}

/// Report returned after performing a surgical debloat edit.
#[derive(Debug, Clone)]
pub struct DebloatReport {
    pub out_path: PathBuf,
    pub config_path: PathBuf,
    pub backup_root: PathBuf,
    pub removed_apps: Vec<String>,
    pub removed_inodes: usize,
    pub saved_logical_bytes: u64,
    pub saved_disk_bytes: u64,
    pub elapsed: Duration,
}

/// One removed entry recorded in `<stem>.debloat.json` for lossless restore.
#[derive(Debug, Clone)]
pub struct RemovedEntry {
    pub path: String,
    pub parent_path: String,
    pub entry_name: String,
    pub nid: u64,
    pub file_type: u8,
    pub is_dir: bool,
    pub inode_count: usize,
    pub logical_bytes: u64,
    pub disk_bytes: u64,
}

/// Persisted debloat tracking config enabling instant restore.
#[derive(Debug, Clone)]
pub struct DebloatConfig {
    pub version: u64,
    pub source_image: String,
    pub target_image: String,
    pub original_inos: u64,
    pub removed: Vec<RemovedEntry>,
}

/// Report returned after restoring removed app(s) from a debloat config.
#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub out_path: PathBuf,
    pub config_path: PathBuf,
    pub restored_apps: Vec<String>,
    pub restored_inodes: usize,
    pub remaining_removed: usize,
    pub elapsed: Duration,
}

impl DebloatConfig {
    pub fn default_path_for(image_path: &Path) -> PathBuf {
        let stem = image_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("image");
        match image_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                parent.join("config").join(stem).join("debloat.json")
            }
            _ => PathBuf::from("config").join(stem).join("debloat.json"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut items = Vec::with_capacity(self.removed.len());
        for r in &self.removed {
            let mut obj = BTreeMap::new();
            obj.insert("path".into(), JsonValue::String(r.path.clone()));
            obj.insert("parent_path".into(), JsonValue::String(r.parent_path.clone()));
            obj.insert("entry_name".into(), JsonValue::String(r.entry_name.clone()));
            obj.insert("nid".into(), JsonValue::Number(r.nid));
            obj.insert("file_type".into(), JsonValue::Number(u64::from(r.file_type)));
            obj.insert("is_dir".into(), JsonValue::Bool(r.is_dir));
            obj.insert("inode_count".into(), JsonValue::Number(r.inode_count as u64));
            obj.insert("logical_bytes".into(), JsonValue::Number(r.logical_bytes));
            obj.insert("disk_bytes".into(), JsonValue::Number(r.disk_bytes));
            items.push(JsonValue::Object(obj));
        }

        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Number(self.version));
        root.insert("source_image".into(), JsonValue::String(self.source_image.clone()));
        root.insert("target_image".into(), JsonValue::String(self.target_image.clone()));
        root.insert("original_inos".into(), JsonValue::Number(self.original_inos));
        root.insert("removed".into(), JsonValue::Array(items));
        JsonValue::Object(root)
    }

    pub fn from_json_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let val = JsonValue::parse(&text)?;
        let root = val
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("debloat config root must be an object".into()))?;

        let mut removed = Vec::new();
        if let Some(arr) = root.get("removed").and_then(JsonValue::as_array) {
            for item in arr {
                let Some(o) = item.as_object() else {
                    continue;
                };
                let is_dir = match o.get("is_dir") {
                    Some(JsonValue::Bool(b)) => *b,
                    _ => true,
                };
                removed.push(RemovedEntry {
                    path: o.get("path").and_then(JsonValue::as_str).unwrap_or("").into(),
                    parent_path: o
                        .get("parent_path")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("/")
                        .into(),
                    entry_name: o
                        .get("entry_name")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .into(),
                    nid: o.get("nid").and_then(JsonValue::as_u64).unwrap_or(0),
                    file_type: o.get("file_type").and_then(JsonValue::as_u64).unwrap_or(2) as u8,
                    is_dir,
                    inode_count: o.get("inode_count").and_then(JsonValue::as_u64).unwrap_or(0)
                        as usize,
                    logical_bytes: o
                        .get("logical_bytes")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0),
                    disk_bytes: o.get("disk_bytes").and_then(JsonValue::as_u64).unwrap_or(0),
                });
            }
        }

        Ok(Self {
            version: root.get("version").and_then(JsonValue::as_u64).unwrap_or(1),
            source_image: root
                .get("source_image")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .into(),
            target_image: root
                .get("target_image")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .into(),
            original_inos: root
                .get("original_inos")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            removed,
        })
    }
}

/// Scan an EROFS image directly (no unpack) and return app targets sorted descending by disk size.
pub fn scan_app_targets(image_path: &Path) -> Result<(ErofsSuperblock, Vec<AppTarget>)> {
    let pb = spinner(&format!(
        "scanning APKs in {}",
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;

    let mut visited = HashSet::new();
    let mut apk_paths: Vec<String> = Vec::new();
    let mut dir_nids: HashMap<String, u64> = HashMap::new();
    let mut file_nids: HashMap<String, u64> = HashMap::new();

    index_tree(
        &file,
        &sb,
        sb.root_nid,
        "/",
        &mut visited,
        &mut dir_nids,
        &mut file_nids,
        &mut apk_paths,
    )?;

    // Group APKs by their owning app directory so selecting an APK deletes its entire directory.
    let mut grouped: BTreeMap<String, (bool, usize)> = BTreeMap::new();
    for apk in &apk_paths {
        let (target, is_dir) = owning_target_for_apk(apk);
        let entry = grouped.entry(target).or_insert((is_dir, 0));
        entry.1 += 1;
    }

    let mut targets = Vec::with_capacity(grouped.len());
    for (target_path, (is_dir, apk_count)) in grouped {
        let (parent_path, entry_name) = split_parent(&target_path);
        let mut stats = SubtreeStats::default();
        if is_dir {
            if let Some(&nid) = dir_nids.get(&target_path) {
                let mut seen = HashSet::new();
                collect_subtree_stats(&file, &sb, nid, &mut seen, &mut stats)?;
            }
        } else if let Some(&nid) = file_nids.get(&target_path) {
            let (_, inode) = read_inode(&file, &sb, nid)?;
            stats.inode_count = 1;
            stats.file_count = 1;
            stats.logical_bytes = inode.size;
            let on_disk = inode_disk_bytes(&sb, &inode);
            stats.disk_bytes = on_disk;
            if let Some(ext) = inode_data_extent(&sb, &inode) {
                stats.freed_extents.push(ext);
            }
        }

        targets.push(AppTarget {
            partition: String::new(),
            package_name: String::new(),
            app_label: String::new(),
            path: target_path,
            parent_path,
            entry_name,
            is_dir,
            apk_count,
            file_count: stats.file_count,
            inode_count: stats.inode_count,
            logical_bytes: stats.logical_bytes,
            disk_bytes: stats.disk_bytes,
            freed_extents: stats.freed_extents,
        });
    }

    // Largest first (on-disk bytes, breaking ties by logical bytes then path).
    targets.sort_by(|a, b| {
        b.disk_bytes
            .cmp(&a.disk_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    pb.finish_and_clear();
    info!(image = %image_path.display(), apps = targets.len(), "scanned EROFS APKs");

    Ok((sb, targets))
}

/// Scan an `extracted/` directory (or single extracted partition) in parallel, enriching each
/// APK target with its package name and visible label (cached under `config/debloat_labels.json`).
pub fn scan_extracted_targets(dir: &Path) -> Result<(PathBuf, Vec<AppTarget>)> {
    let pb = spinner(&format!(
        "scanning extracted APKs in {}",
        dir.display()
    ));

    let (workspace, partitions): (PathBuf, Vec<(String, PathBuf)>) =
        if dir.file_name().and_then(|s| s.to_str()) == Some("extracted") {
            let ws = dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let mut parts = Vec::new();
            for entry in fs::read_dir(dir)? {
                let p = entry?.path();
                if p.is_dir()
                    && let Some(name) = p.file_name().and_then(|s| s.to_str())
                {
                    parts.push((name.to_string(), p));
                }
            }
            parts.sort_by(|a, b| a.0.cmp(&b.0));
            (ws, parts)
        } else {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("partition")
                .to_string();
            let parent = dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let ws = if parent.file_name().and_then(|s| s.to_str()) == Some("extracted") {
                parent
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            } else {
                parent.to_path_buf()
            };
            (ws, vec![(name, dir.to_path_buf())])
        };

    // Walk all partitions to discover APKs grouped by owning app directory.
    struct RawCandidate {
        partition: String,
        rel_path: String,
        is_dir: bool,
        apk_count: usize,
        first_apk: PathBuf,
        abs_target: PathBuf,
    }

    let mut grouped: BTreeMap<(String, String), RawCandidate> = BTreeMap::new();
    for (part_name, part_root) in &partitions {
        let mut apks = Vec::new();
        collect_apks_fs(part_root, part_root, 0, &mut apks)?;
        for (rel_apk, abs_apk) in apks {
            let (owning_rel, is_dir) = owning_target_for_apk(&rel_apk);
            let abs_target = part_root.join(owning_rel.trim_start_matches('/'));
            grouped
                .entry((part_name.clone(), owning_rel.clone()))
                .and_modify(|c| c.apk_count += 1)
                .or_insert(RawCandidate {
                    partition: part_name.clone(),
                    rel_path: owning_rel,
                    is_dir,
                    apk_count: 1,
                    first_apk: abs_apk,
                    abs_target,
                });
        }
    }

    let candidates: Vec<RawCandidate> = grouped.into_values().collect();
    let cache_path = workspace.join("config").join("debloat_labels.json");
    let mut cache = load_label_cache(&cache_path);

    let jobs = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .min(candidates.len().max(1));

    pb.set_message(format!(
        "reading metadata for {} APKs ({jobs} threads)",
        candidates.len()
    ));

    // perf: rayon work-stealing avoids tail-latency stragglers from huge APKs
    // (e.g. Camera, Camon40Wallpaper, Velvet, GmsCore).
    use rayon::prelude::*;
    let cache_ref = &cache;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .map_err(|err| Error::InvalidFormat(format!("failed to build rayon pool: {err}")))?;
    let results: Vec<(String, u64, String, String, AppTarget)> = pool.install(|| {
        candidates
            .par_iter()
            .map(|c| {
                let (file_count, total_bytes) = if c.is_dir {
                    dir_stats_fs(&c.abs_target)
                } else {
                    (1usize, fs::metadata(&c.abs_target).map(|m| m.len()).unwrap_or(0))
                };
                let apk_size = fs::metadata(&c.first_apk).map(|m| m.len()).unwrap_or(0);
                let cache_key = format!("{}:{}", c.partition, c.rel_path);
                let (pkg, label) = if let Some((sz, p, l)) = cache_ref.get(&cache_key)
                    && *sz == apk_size
                {
                    (p.clone(), l.clone())
                } else {
                    extract_apk_badging(&c.first_apk)
                };
                let (parent_path, entry_name) = split_parent(&c.rel_path);
                let target = AppTarget {
                    partition: c.partition.clone(),
                    package_name: pkg.clone(),
                    app_label: label.clone(),
                    path: c.rel_path.clone(),
                    parent_path,
                    entry_name,
                    is_dir: c.is_dir,
                    apk_count: c.apk_count,
                    file_count,
                    inode_count: file_count,
                    logical_bytes: total_bytes,
                    disk_bytes: total_bytes,
                    freed_extents: Vec::new(),
                };
                (cache_key, apk_size, pkg, label, target)
            })
            .collect()
    });

    let mut targets = Vec::with_capacity(results.len());
    let mut cache_dirty = false;
    for (key, sz, pkg, label, target) in results {
        let needs_update = !matches!(cache.get(&key), Some((old_sz, _, _)) if *old_sz == sz);
        if needs_update {
            cache.insert(key, (sz, pkg, label));
            cache_dirty = true;
        }
        targets.push(target);
    }

    if cache_dirty {
        let _ = save_label_cache(&cache_path, &cache);
    }

    targets.sort_by(|a, b| {
        b.disk_bytes
            .cmp(&a.disk_bytes)
            .then_with(|| a.partition.cmp(&b.partition))
            .then_with(|| a.path.cmp(&b.path))
    });
    pb.finish_and_clear();
    info!(dir = %dir.display(), apps = targets.len(), "scanned extracted APKs");
    Ok((workspace, targets))
}

/// Remove selected app directories from `extracted/<partition>/` by moving them to
/// `<workspace>/debloated/<partition>/<path>` and recording them in `config/<partition>/debloat.json`.
pub fn apply_extracted_debloat(
    workspace: &Path,
    targets: &[AppTarget],
    selected_indices: &[usize],
) -> Result<ExtractedDebloatReport> {
    let start = Instant::now();
    let backup_dir = workspace.join("debloated");
    let mut removed_apps = Vec::with_capacity(selected_indices.len());
    let mut saved_bytes = 0u64;
    let mut by_part: BTreeMap<String, Vec<RemovedEntry>> = BTreeMap::new();

    for &idx in selected_indices {
        let t = &targets[idx];
        let src = workspace
            .join("extracted")
            .join(&t.partition)
            .join(t.path.trim_start_matches('/'));
        let dst = backup_dir
            .join(&t.partition)
            .join(t.path.trim_start_matches('/'));
        if !src.exists() {
            continue;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst.exists() {
            if dst.is_dir() {
                fs::remove_dir_all(&dst)?;
            } else {
                fs::remove_file(&dst)?;
            }
        }
        if let Err(err) = fs::rename(&src, &dst) {
            // Cross-device rename (EXDEV): copy then remove source.
            if err.raw_os_error() == Some(18) {
                if src.is_dir() {
                    copy_dir_recursive(&src, &dst)?;
                    fs::remove_dir_all(&src)?;
                } else {
                    fs::copy(&src, &dst)?;
                    fs::remove_file(&src)?;
                }
            } else {
                return Err(err.into());
            }
        }
        saved_bytes += t.logical_bytes;
        removed_apps.push(format!("[{}] {}", t.partition, t.path));
        by_part
            .entry(t.partition.clone())
            .or_default()
            .push(RemovedEntry {
                path: t.path.clone(),
                parent_path: t.parent_path.clone(),
                entry_name: t.entry_name.clone(),
                nid: 0,
                file_type: if t.is_dir { EROFS_FT_DIR } else { 1 },
                is_dir: t.is_dir,
                inode_count: t.inode_count,
                logical_bytes: t.logical_bytes,
                disk_bytes: t.disk_bytes,
            });
    }

    for (part, entries) in by_part {
        let cfg_path = workspace.join("config").join(&part).join("debloat.json");
        let mut cfg = if cfg_path.is_file() {
            DebloatConfig::from_json_file(&cfg_path)?
        } else {
            DebloatConfig {
                version: 1,
                source_image: workspace.join(format!("{part}.img")).display().to_string(),
                target_image: workspace.join(format!("{part}.img")).display().to_string(),
                original_inos: 0,
                removed: Vec::new(),
            }
        };
        for e in entries {
            if !cfg.removed.iter().any(|r| r.path == e.path) {
                cfg.removed.push(e);
            }
        }
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&cfg_path, cfg.to_json().to_pretty_string())?;
    }

    Ok(ExtractedDebloatReport {
        removed_apps,
        saved_bytes,
        backup_dir,
        elapsed: start.elapsed(),
    })
}

/// Case-insensitive search match across visible app label, package name, entry name, path, and partition.
pub fn matches_target_query(target: &AppTarget, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_ascii_lowercase();
    target.app_label.to_ascii_lowercase().contains(&q)
        || target.package_name.to_ascii_lowercase().contains(&q)
        || target.entry_name.to_ascii_lowercase().contains(&q)
        || target.path.to_ascii_lowercase().contains(&q)
        || target.partition.to_ascii_lowercase().contains(&q)
}

fn collect_apks_fs(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if depth > 5 {
        return Ok(());
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_apks_fs(root, &path, depth + 1, out)?;
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("apk") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let rel = format!("/{rel}");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn dir_stats_fs(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            let (f, b) = dir_stats_fs(&path);
            files += f;
            bytes += b;
        } else if meta.is_file() {
            files += 1;
            bytes += meta.len();
        }
    }
    (files, bytes)
}

fn extract_apk_badging(apk: &Path) -> (String, String) {
    crate::apk_meta::read_apk_badging(apk).unwrap_or_default()
}

#[cfg(test)]
fn parse_aapt2_badging(text: &str) -> (String, String) {
    let mut pkg = String::new();
    let mut label = String::new();
    for line in text.lines() {
        if pkg.is_empty()
            && let Some(rest) = line.strip_prefix("package: name='")
            && let Some(end) = rest.find('\'')
        {
            pkg = rest[..end].to_string();
        } else if label.is_empty()
            && let Some(rest) = line.strip_prefix("application-label:'")
            && let Some(end) = rest.find('\'')
        {
            label = rest[..end].to_string();
        }
        if !pkg.is_empty() && !label.is_empty() {
            break;
        }
    }
    (pkg, label)
}

fn load_label_cache(path: &Path) -> BTreeMap<String, (u64, String, String)> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
    let Ok(JsonValue::Object(root)) = JsonValue::parse(&text) else {
        return map;
    };
    for (k, v) in root {
        let Some(o) = v.as_object() else {
            continue;
        };
        let sz = o.get("size").and_then(JsonValue::as_u64).unwrap_or(0);
        let pkg = o.get("pkg").and_then(JsonValue::as_str).unwrap_or("").to_string();
        let label = o.get("label").and_then(JsonValue::as_str).unwrap_or("").to_string();
        map.insert(k, (sz, pkg, label));
    }
    map
}

fn save_label_cache(path: &Path, map: &BTreeMap<String, (u64, String, String)>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut root = BTreeMap::new();
    for (k, (sz, pkg, label)) in map {
        let mut o = BTreeMap::new();
        o.insert("size".into(), JsonValue::Number(*sz));
        o.insert("pkg".into(), JsonValue::String(pkg.clone()));
        o.insert("label".into(), JsonValue::String(label.clone()));
        root.insert(k.clone(), JsonValue::Object(o));
    }
    fs::write(path, JsonValue::Object(root).to_pretty_string())?;
    Ok(())
}

/// Interactive terminal selector with always-on type-to-filter (by label, package, name, path, partition).
/// Returns selected indices into `targets`, or `None` if cancelled.
pub fn select_targets_interactive(
    image_path: &Path,
    targets: &[AppTarget],
) -> Result<Option<Vec<usize>>> {
    if targets.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let _guard = RawTermGuard::enable()?;
    let mut stdout = io::stdout();
    let mut selected = vec![false; targets.len()];
    let mut query = String::new();
    let mut cursor = 0usize;
    let mut scroll = 0usize;

    // Enter alternate screen buffer and hide cursor.
    let _ = write!(stdout, "\x1b[?1049h\x1b[?25l");
    let _ = stdout.flush();

    let result = (|| -> Result<Option<Vec<usize>>> {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 8];

        loop {
            let visible: Vec<usize> = targets
                .iter()
                .enumerate()
                .filter_map(|(i, t)| matches_target_query(t, &query).then_some(i))
                .collect();
            if visible.is_empty() {
                cursor = 0;
                scroll = 0;
            } else if cursor >= visible.len() {
                cursor = visible.len() - 1;
            }

            let rows = terminal_rows().max(12);
            let list_height = rows.saturating_sub(6).max(4);
            if cursor < scroll {
                scroll = cursor;
            } else if cursor >= scroll + list_height {
                scroll = cursor + 1 - list_height;
            }

            render_tui(
                &mut stdout,
                image_path,
                targets,
                &visible,
                &selected,
                &query,
                cursor,
                scroll,
                list_height,
            )?;

            let n = stdin.read(&mut buf)?;
            if n == 0 {
                return Ok(None);
            }

            match buf[0] {
                3 => return Ok(None), // Ctrl-C always cancels.
                b'\r' | b'\n' => {
                    let chosen: Vec<usize> = selected
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &on)| on.then_some(i))
                        .collect();
                    return Ok(Some(chosen));
                }
                b'\t' => {
                    if let Some(&target_idx) = visible.get(cursor) {
                        selected[target_idx] = !selected[target_idx];
                    }
                }
                127 | 8 => {
                    query.pop();
                    cursor = 0;
                    scroll = 0;
                }
                21 => {
                    // Ctrl-U clears the entire filter query.
                    query.clear();
                    cursor = 0;
                    scroll = 0;
                }
                0x1b => {
                    if n == 1 {
                        if !query.is_empty() {
                            query.clear();
                            cursor = 0;
                            scroll = 0;
                        } else {
                            return Ok(None); // Bare Esc on empty filter cancels.
                        }
                    } else if n >= 3 && buf[1] == b'[' {
                        match buf[2] {
                            b'A' => cursor = cursor.saturating_sub(1),
                            b'B' if !visible.is_empty() => {
                                cursor = (cursor + 1).min(visible.len() - 1);
                            }
                            b'5' => cursor = cursor.saturating_sub(list_height),
                            b'6' if !visible.is_empty() => {
                                cursor = (cursor + list_height).min(visible.len() - 1);
                            }
                            b'H' => cursor = 0,
                            b'F' if !visible.is_empty() => {
                                cursor = visible.len() - 1;
                            }
                            _ => {}
                        }
                    }
                }
                b if (0x20..=0x7e).contains(&b) => {
                    query.push(b as char);
                    cursor = 0;
                    scroll = 0;
                }
                _ => {}
            }
        }
    })();

    // Restore normal screen and cursor regardless of outcome.
    let _ = write!(stdout, "\x1b[?25h\x1b[?1049l");
    let _ = stdout.flush();

    result
}

/// Surgically unlink `selected_indices` from an EROFS image without unpacking or recompressing.
///
/// Extracts each removed app/directory into `<backup_root>/<path>`, rewrites only the affected
/// parent directory entries (`i_size`, `i_nlink`, dirent block/inline tail), decrements `sb.inos`,
/// recomputes `sb_csum` CRC32C, records removed NIDs into `config_path` for lossless instant
/// restore, and optionally punches sparse holes on freed uncompressed blocks.
#[allow(clippy::too_many_arguments)]
pub fn apply_surgical_debloat(
    src_path: &Path,
    out_path: &Path,
    config_path: &Path,
    backup_root: &Path,
    in_place: bool,
    punch_holes: bool,
    all_targets: &[AppTarget],
    selected_indices: &[usize],
) -> Result<DebloatReport> {
    let start = Instant::now();
    let target_file_path = if in_place { src_path } else { out_path };

    // Backup selected app directories/APKs into `debloated/<partition>/<path>` before unlinking.
    if !selected_indices.is_empty() {
        fs::create_dir_all(backup_root)?;
        for &idx in selected_indices {
            let t = &all_targets[idx];
            dump_erofs_path(src_path, &t.path, backup_root)?;
        }
    }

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
        .open(target_file_path)?;
    let sb = read_superblock(&file)?;

    // Group removed entry names by parent directory and record exact NIDs before unlinking.
    let mut removals_by_parent: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    let mut removed_apps = Vec::with_capacity(selected_indices.len());
    let mut newly_removed = Vec::with_capacity(selected_indices.len());
    let mut removed_inodes = 0usize;
    let mut saved_logical_bytes = 0u64;
    let mut saved_disk_bytes = 0u64;
    let mut freed_extents = Vec::new();

    for &idx in selected_indices {
        let t = &all_targets[idx];
        removals_by_parent
            .entry(t.parent_path.clone())
            .or_default()
            .insert(t.entry_name.clone());
        removed_apps.push(t.path.clone());
        removed_inodes += t.inode_count;
        saved_logical_bytes += t.logical_bytes;
        saved_disk_bytes += t.disk_bytes;
        freed_extents.extend_from_slice(&t.freed_extents);
    }

    // Rewrite each affected parent directory in place and collect removed dirent tuples.
    let mut removed_dirents: HashMap<String, (u64, u8)> = HashMap::new();
    for (parent_path, drop_names) in &removals_by_parent {
        let parent_nid = find_dir_nid(&file, &sb, parent_path)?;
        let dropped = unlink_entries_from_dir(&file, &sb, parent_nid, drop_names)?;
        for (name, nid, ftype) in dropped {
            let full = if parent_path == "/" {
                format!("/{name}")
            } else {
                format!("{parent_path}/{name}")
            };
            removed_dirents.insert(full, (nid, ftype));
        }
    }

    for &idx in selected_indices {
        let t = &all_targets[idx];
        let (nid, ftype) = removed_dirents
            .get(&t.path)
            .copied()
            .unwrap_or((0, if t.is_dir { EROFS_FT_DIR } else { 1 }));
        newly_removed.push(RemovedEntry {
            path: t.path.clone(),
            parent_path: t.parent_path.clone(),
            entry_name: t.entry_name.clone(),
            nid,
            file_type: ftype,
            is_dir: t.is_dir,
            inode_count: t.inode_count,
            logical_bytes: t.logical_bytes,
            disk_bytes: t.disk_bytes,
        });
    }

    // Update superblock inode count and recompute CRC32C checksum.
    update_superblock_inos_and_csum(&file, &sb, sb.inos.saturating_sub(removed_inodes as u64))?;

    // Only punch holes when explicitly requested; keeping blocks intact enables instant lossless restore.
    #[cfg(target_os = "linux")]
    if punch_holes {
        for (off, len) in &freed_extents {
            let blksz = u64::from(sb.block_size);
            let aligned_off = off.div_ceil(blksz) * blksz;
            let end = off.saturating_add(*len);
            let aligned_end = (end / blksz) * blksz;
            if aligned_end > aligned_off {
                punch_hole(&file, aligned_off, aligned_end - aligned_off);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (punch_holes, &freed_extents);

    // Load and merge with existing config if debloating repeatedly.
    let mut cfg = if config_path.is_file() {
        DebloatConfig::from_json_file(config_path)?
    } else {
        DebloatConfig {
            version: 1,
            source_image: src_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .into(),
            target_image: target_file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .into(),
            original_inos: sb.inos,
            removed: Vec::new(),
        }
    };
    cfg.target_image = target_file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .into();
    for entry in newly_removed {
        if !cfg.removed.iter().any(|e| e.path == entry.path) {
            cfg.removed.push(entry);
        }
    }
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(config_path, cfg.to_json().to_pretty_string())?;

    Ok(DebloatReport {
        out_path: target_file_path.to_path_buf(),
        config_path: config_path.to_path_buf(),
        backup_root: backup_root.to_path_buf(),
        removed_apps,
        removed_inodes,
        saved_logical_bytes,
        saved_disk_bytes,
        elapsed: start.elapsed(),
    })
}

/// Surgically restore previously removed app(s) using a `.debloat.json` tracker.
pub fn apply_surgical_restore(
    src_path: &Path,
    out_path: &Path,
    config_path: &Path,
    in_place: bool,
    only_apps: &[String],
) -> Result<RestoreReport> {
    let start = Instant::now();
    if !config_path.is_file() {
        return Err(Error::InvalidFormat(format!(
            "debloat config not found: {}",
            config_path.display()
        )));
    }
    let mut cfg = DebloatConfig::from_json_file(config_path)?;
    if cfg.removed.is_empty() {
        return Err(Error::InvalidFormat("debloat config has no removed entries".into()));
    }

    let (to_restore, keep_removed): (Vec<RemovedEntry>, Vec<RemovedEntry>) =
        if only_apps.is_empty() {
            (std::mem::take(&mut cfg.removed), Vec::new())
        } else {
            let mut r = Vec::new();
            let mut k = Vec::new();
            for entry in std::mem::take(&mut cfg.removed) {
                let matched = only_apps.iter().any(|wanted| {
                    let norm = if wanted.starts_with('/') {
                        wanted.trim_end_matches('/').to_string()
                    } else {
                        format!("/{}", wanted.trim_end_matches('/'))
                    };
                    entry.path == norm || entry.entry_name == *wanted
                });
                if matched {
                    r.push(entry);
                } else {
                    k.push(entry);
                }
            }
            if r.is_empty() {
                return Err(Error::PartitionNotFound(only_apps.join(", ")));
            }
            (r, k)
        };

    let target_file_path = if in_place { src_path } else { out_path };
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
        .open(target_file_path)?;
    let sb = read_superblock(&file)?;

    let mut additions_by_parent: BTreeMap<String, Vec<(String, u64, u8)>> = BTreeMap::new();
    let mut restored_apps = Vec::with_capacity(to_restore.len());
    let mut restored_inodes = 0usize;

    for entry in &to_restore {
        additions_by_parent
            .entry(entry.parent_path.clone())
            .or_default()
            .push((entry.entry_name.clone(), entry.nid, entry.file_type));
        restored_apps.push(entry.path.clone());
        restored_inodes += entry.inode_count;
    }

    for (parent_path, add_list) in &additions_by_parent {
        let parent_nid = find_dir_nid(&file, &sb, parent_path)?;
        link_entries_into_dir(&file, &sb, parent_nid, add_list)?;
    }

    let new_inos = sb.inos.saturating_add(restored_inodes as u64);
    update_superblock_inos_and_csum(&file, &sb, new_inos)?;

    let remaining_removed = keep_removed.len();
    if keep_removed.is_empty() {
        let _ = fs::remove_file(config_path);
    } else {
        cfg.removed = keep_removed;
        fs::write(config_path, cfg.to_json().to_pretty_string())?;
    }

    Ok(RestoreReport {
        out_path: target_file_path.to_path_buf(),
        config_path: config_path.to_path_buf(),
        restored_apps,
        restored_inodes,
        remaining_removed,
        elapsed: start.elapsed(),
    })
}

fn unlink_entries_from_dir(
    file: &File,
    sb: &ErofsSuperblock,
    dir_nid: u64,
    drop_names: &HashSet<String>,
) -> Result<Vec<(String, u64, u8)>> {
    let (inode_off, inode) = read_inode(file, sb, dir_nid)?;
    let entries = read_dir_entries_with_dots(file, sb, inode_off, &inode)?;

    let mut kept = Vec::with_capacity(entries.len());
    let mut dropped = Vec::new();
    let mut removed_subdirs = 0u32;
    for (name, nid, ftype) in entries {
        if drop_names.contains(&name) {
            if ftype == EROFS_FT_DIR {
                removed_subdirs += 1;
            }
            dropped.push((name, nid, ftype));
            continue;
        }
        kept.push((name, nid, ftype));
    }

    kept.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let new_nlink = inode.nlink.saturating_sub(removed_subdirs).max(2);
    write_dir_entries_in_place(file, sb, inode_off, &inode, &kept, new_nlink)?;
    Ok(dropped)
}

fn link_entries_into_dir(
    file: &File,
    sb: &ErofsSuperblock,
    dir_nid: u64,
    add_list: &[(String, u64, u8)],
) -> Result<()> {
    let (inode_off, inode) = read_inode(file, sb, dir_nid)?;
    let mut entries = read_dir_entries_with_dots(file, sb, inode_off, &inode)?;

    let mut added_subdirs = 0u32;
    for (name, nid, ftype) in add_list {
        if entries.iter().any(|(existing, _, _)| existing == name) {
            continue;
        }
        if *ftype == EROFS_FT_DIR {
            added_subdirs += 1;
        }
        entries.push((name.clone(), *nid, *ftype));
    }

    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let new_nlink = inode.nlink.saturating_add(added_subdirs);
    write_dir_entries_in_place(file, sb, inode_off, &inode, &entries, new_nlink)
}

fn write_dir_entries_in_place(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
    entries: &[(String, u64, u8)],
    new_nlink: u32,
) -> Result<()> {
    let blksz = sb.block_size as usize;
    let orig_size = inode.size as usize;
    let orig_tail_len = orig_size % blksz;
    let orig_full_len = orig_size - orig_tail_len;

    let (new_blocks, new_size) = pack_dir_blocks(entries, blksz)?;

    match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let base = u64::from(inode.raw_blkaddr) * u64::from(sb.block_size);
            let orig_blks = orig_size.div_ceil(blksz);
            if new_blocks.len() > orig_blks {
                return Err(Error::InvalidFormat(format!(
                    "directory grew from {orig_blks} to {} block(s); refusing to overwrite adjacent data",
                    new_blocks.len()
                )));
            }
            for (i, blk) in new_blocks.iter().enumerate() {
                file.write_all_at(blk, base + (i * blksz) as u64)?;
            }
            let zero = vec![0u8; blksz];
            for i in new_blocks.len()..orig_blks {
                file.write_all_at(&zero, base + (i * blksz) as u64)?;
            }
        }
        EROFS_INODE_FLAT_INLINE => {
            let full_blks = new_size / blksz;
            let new_tail_len = new_size % blksz;
            let base = u64::from(inode.raw_blkaddr) * u64::from(sb.block_size);
            let tail_off = inode_off + inode.inode_size + inode.xattr_size;
            let rem = (inode.inode_size + inode.xattr_size) as usize % blksz;
            let max_inline = if rem == 0 { 0 } else { blksz - rem };

            let orig_full_blks = orig_full_len / blksz;
            if full_blks > orig_full_blks {
                return Err(Error::InvalidFormat(format!(
                    "directory grew from {orig_full_blks} to {full_blks} full block(s); refusing to overwrite adjacent data"
                )));
            }
            if new_tail_len > max_inline {
                return Err(Error::InvalidFormat(
                    "restored directory tail exceeds inline inode capacity".into(),
                ));
            }

            for (i, blk) in new_blocks.iter().take(full_blks).enumerate() {
                file.write_all_at(blk, base + (i * blksz) as u64)?;
            }
            if new_tail_len > 0 {
                let tail_src = &new_blocks[full_blks][..new_tail_len];
                file.write_all_at(tail_src, tail_off)?;
                if orig_tail_len > new_tail_len {
                    let pad = vec![0u8; orig_tail_len - new_tail_len];
                    file.write_all_at(&pad, tail_off + new_tail_len as u64)?;
                }
            } else if orig_tail_len > 0 {
                let pad = vec![0u8; orig_tail_len];
                file.write_all_at(&pad, tail_off)?;
            }

            // Zero any previously used full blocks that are now empty.
            if full_blks < orig_full_blks {
                let zero = vec![0u8; blksz];
                for i in full_blks..orig_full_blks {
                    file.write_all_at(&zero, base + (i * blksz) as u64)?;
                }
            }
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported directory layout {other} for surgical directory edit"
            )));
        }
    }

    // Update inode i_size and i_nlink.
    if inode.ver == 0 {
        file.write_all_at(&(new_nlink as u16).to_le_bytes(), inode_off + 6)?;
        file.write_all_at(&(new_size as u32).to_le_bytes(), inode_off + 8)?;
    } else {
        file.write_all_at(&(new_size as u64).to_le_bytes(), inode_off + 8)?;
        file.write_all_at(&new_nlink.to_le_bytes(), inode_off + 44)?;
    }

    Ok(())
}

fn update_superblock_inos_and_csum(
    file: &File,
    sb: &ErofsSuperblock,
    new_inos: u64,
) -> Result<()> {
    let sb_len = sb.block_size as usize - EROFS_SUPER_OFFSET as usize;
    let mut blk = vec![0u8; sb_len];
    file.read_exact_at(&mut blk, EROFS_SUPER_OFFSET)?;
    blk[16..24].copy_from_slice(&new_inos.to_le_bytes());
    const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
    if sb.feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
        blk[4..8].copy_from_slice(&0u32.to_le_bytes());
        let csum = crc32c_raw(&blk);
        blk[4..8].copy_from_slice(&csum.to_le_bytes());
    }
    file.write_all_at(&blk, EROFS_SUPER_OFFSET)?;
    Ok(())
}

fn read_dir_entries_with_dots(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<Vec<(String, u64, u8)>> {
    let blksz = u64::from(sb.block_size);
    let data = match inode.layout {
        EROFS_INODE_FLAT_PLAIN => {
            let mut buf = vec![0u8; inode.size as usize];
            file.read_exact_at(&mut buf, u64::from(inode.raw_blkaddr) * blksz)?;
            buf
        }
        EROFS_INODE_FLAT_INLINE => {
            let mut buf = vec![0u8; inode.size as usize];
            let tail_len = inode.size % blksz;
            let full_len = inode.size - tail_len;
            if full_len > 0 {
                file.read_exact_at(
                    &mut buf[..full_len as usize],
                    u64::from(inode.raw_blkaddr) * blksz,
                )?;
            }
            if tail_len > 0 {
                let tail_off = inode_off + inode.inode_size + inode.xattr_size;
                file.read_exact_at(&mut buf[full_len as usize..], tail_off)?;
            }
            buf
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported directory layout {other}"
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
        let first_nameoff = u16::from_le_bytes([block[8], block[9]]) as usize;
        if first_nameoff < 12 || first_nameoff > block.len() {
            break;
        }
        let count = first_nameoff / 12;
        for i in 0..count {
            let d = &block[i * 12..(i + 1) * 12];
            let child_nid = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let nameoff = u16::from_le_bytes([d[8], d[9]]) as usize;
            let ftype = d[10];
            let next_nameoff = if i + 1 < count {
                u16::from_le_bytes([block[(i + 1) * 12 + 8], block[(i + 1) * 12 + 9]]) as usize
            } else {
                block.len()
            };
            if nameoff >= block.len() || next_nameoff < nameoff || next_nameoff > block.len() {
                continue;
            }
            let raw_name = &block[nameoff..next_nameoff];
            let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            if !name.is_empty() {
                out.push((name, child_nid, ftype));
            }
        }
        off += blksz as usize;
    }

    Ok(out)
}

fn pack_dir_blocks(dirents: &[(String, u64, u8)], blksz: usize) -> Result<(Vec<Vec<u8>>, usize)> {
    let mut blocks = Vec::new();
    let mut i = 0usize;

    while i < dirents.len() {
        let mut blk = vec![0u8; blksz];
        let mut end = i;
        let mut names_len = 0usize;
        while end < dirents.len() {
            let count = end - i + 1;
            let next_names = names_len + dirents[end].0.len();
            if count * 12 + next_names > blksz {
                break;
            }
            names_len = next_names;
            end += 1;
        }
        if end == i {
            return Err(Error::InvalidFormat(format!(
                "directory entry '{}' exceeds EROFS block size ({blksz})",
                dirents[i].0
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
            let nb = name.as_bytes();
            blk[name_cursor..name_cursor + nb.len()].copy_from_slice(nb);
            name_cursor += nb.len();
        }
        blocks.push(blk);
        i = end;
    }

    let total_size = if blocks.is_empty() {
        0
    } else {
        let last = blocks.last().expect("non-empty blocks");
        let first_nameoff = u16::from_le_bytes([last[8], last[9]]) as usize;
        let count = first_nameoff / 12;
        let last_name_start = if count > 0 {
            u16::from_le_bytes([last[(count - 1) * 12 + 8], last[(count - 1) * 12 + 9]]) as usize
        } else {
            0
        };
        let last_name_len = dirents.last().map(|(n, _, _)| n.len()).unwrap_or(0);
        (blocks.len() - 1) * blksz + last_name_start + last_name_len
    };

    Ok((blocks, total_size))
}

fn find_dir_nid(file: &File, sb: &ErofsSuperblock, path: &str) -> Result<u64> {
    if path == "/" {
        return Ok(sb.root_nid);
    }
    let mut cur = sb.root_nid;
    for part in path.trim_start_matches('/').split('/') {
        let (off, inode) = read_inode(file, sb, cur)?;
        let entries = read_dir_entries(file, sb, off, &inode)?;
        let (_, next_nid, _) = entries
            .into_iter()
            .find(|(name, _, ft)| name == part && *ft == EROFS_FT_DIR)
            .ok_or_else(|| Error::InvalidFormat(format!("directory not found: {path}")))?;
        cur = next_nid;
    }
    Ok(cur)
}

#[allow(clippy::too_many_arguments)]
fn index_tree(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    path: &str,
    visited: &mut HashSet<u64>,
    dir_nids: &mut HashMap<String, u64>,
    file_nids: &mut HashMap<String, u64>,
    apk_paths: &mut Vec<String>,
) -> Result<()> {
    let (inode_off, inode) = read_inode(file, sb, nid)?;
    if inode.mode & S_IFMT == S_IFDIR && visited.insert(nid) {
        dir_nids.insert(path.to_string(), nid);
        let children = read_dir_entries(file, sb, inode_off, &inode)?;
        for (name, child_nid, child_ft) in children {
            let child_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            if child_ft == EROFS_FT_DIR {
                index_tree(
                    file,
                    sb,
                    child_nid,
                    &child_path,
                    visited,
                    dir_nids,
                    file_nids,
                    apk_paths,
                )?;
            } else {
                file_nids.insert(child_path.clone(), child_nid);
                if name.ends_with(".apk") {
                    apk_paths.push(child_path);
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct SubtreeStats {
    inode_count: usize,
    file_count: usize,
    logical_bytes: u64,
    disk_bytes: u64,
    freed_extents: Vec<(u64, u64)>,
}

fn collect_subtree_stats(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    seen: &mut HashSet<u64>,
    stats: &mut SubtreeStats,
) -> Result<()> {
    if !seen.insert(nid) {
        return Ok(());
    }
    let (off, inode) = read_inode(file, sb, nid)?;
    stats.inode_count += 1;

    if inode.mode & S_IFMT == S_IFDIR {
        let children = read_dir_entries(file, sb, off, &inode)?;
        for (_, child_nid, _) in children {
            collect_subtree_stats(file, sb, child_nid, seen, stats)?;
        }
    } else {
        stats.file_count += 1;
        stats.logical_bytes += inode.size;
        stats.disk_bytes += inode_disk_bytes(sb, &inode);
        if let Some(ext) = inode_data_extent(sb, &inode) {
            stats.freed_extents.push(ext);
        }
    }
    Ok(())
}

fn inode_disk_bytes(sb: &ErofsSuperblock, inode: &ParsedInode) -> u64 {
    let blksz = u64::from(sb.block_size);
    match inode.layout {
        EROFS_INODE_FLAT_COMPRESSION | EROFS_INODE_FLAT_COMPRESSION_LEGACY => {
            // For compressed inodes, `i_u` holds compressed_blocks.
            u64::from(inode.raw_blkaddr) * blksz
        }
        EROFS_INODE_FLAT_PLAIN => inode.size.div_ceil(blksz) * blksz,
        EROFS_INODE_FLAT_INLINE => (inode.size / blksz) * blksz + (inode.size % blksz),
        _ => inode.size,
    }
}

fn inode_data_extent(sb: &ErofsSuperblock, inode: &ParsedInode) -> Option<(u64, u64)> {
    let blksz = u64::from(sb.block_size);
    match inode.layout {
        EROFS_INODE_FLAT_PLAIN if inode.size > 0 => {
            Some((u64::from(inode.raw_blkaddr) * blksz, inode.size.div_ceil(blksz) * blksz))
        }
        EROFS_INODE_FLAT_INLINE if inode.size >= blksz => {
            Some((u64::from(inode.raw_blkaddr) * blksz, (inode.size / blksz) * blksz))
        }
        _ => None,
    }
}

fn owning_target_for_apk(apk_path: &str) -> (String, bool) {
    let parts: Vec<&str> = apk_path.trim_start_matches('/').split('/').collect();
    if parts.len() >= 3 {
        // Match the deepest app container so `/operator/app/Foo/Foo.apk` -> `/operator/app/Foo`,
        // `/app/Foo/Foo.apk` -> `/app/Foo`, and `/priv-app/Bar/oat/arm64/x.apk` -> `/priv-app/Bar`.
        if let Some(i) = (0..parts.len() - 2)
            .rev()
            .find(|&i| matches!(parts[i], "app" | "priv-app" | "overlay"))
        {
            return (format!("/{}", parts[..=i + 1].join("/")), true);
        }
        // Directly inside `/operator/app/Foo.apk` -> delete just the APK file, not `/operator/app/`.
        if matches!(parts[parts.len() - 2], "app" | "priv-app" | "overlay") {
            return (apk_path.to_string(), false);
        }
        // Fallback: immediate parent directory of the APK.
        return (format!("/{}", parts[..parts.len() - 1].join("/")), true);
    }
    if parts.len() == 2 {
        // Directly inside /app/Foo.apk -> delete just the APK file.
        return (apk_path.to_string(), false);
    }
    (apk_path.to_string(), false)
}

fn split_parent(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(0) => ("/".into(), path[1..].into()),
        Some(idx) => (path[..idx].into(), path[idx + 1..].into()),
        None => ("/".into(), path.into()),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() && !from.is_symlink() {
            copy_dir_recursive(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

pub(crate) fn fast_copy_file(src_path: &Path, dst_path: &Path) -> Result<()> {
    if src_path == dst_path
        || matches!(
            (fs::canonicalize(src_path), fs::canonicalize(dst_path)),
            (Ok(a), Ok(b)) if a == b
        )
    {
        return Ok(());
    }
    let src = File::open(src_path)?;
    let dst = File::create(dst_path)?;
    let len = src.metadata()?.len();
    let _ = dst.set_len(len);
    let label = dst_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("copying");
    let pb = byte_bar(len, label);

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
        let mut off_in = 0i64;
        let mut off_out = 0i64;
        let mut rem = len;
        let chunk = 128usize * 1024 * 1024;
        let mut ok = true;
        while rem > 0 {
            let want = (rem as usize).min(chunk);
            // SAFETY: both descriptors are open for the duration of the loop, offsets are valid.
            let n = unsafe {
                copy_file_range(
                    src.as_raw_fd(),
                    &mut off_in,
                    dst.as_raw_fd(),
                    &mut off_out,
                    want,
                    0,
                )
            };
            if n <= 0 {
                ok = false;
                break;
            }
            pb.inc(n as u64);
            rem -= n as u64;
        }
        if ok {
            pb.finish_and_clear();
            return Ok(());
        }
    }

    pb.finish_and_clear();
    fs::copy(src_path, dst_path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn punch_hole(file: &File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
    const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
    unsafe extern "C" {
        fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
    }
    if let (Ok(off), Ok(l)) = (i64::try_from(offset), i64::try_from(len)) {
        // SAFETY: `file` is open and writable; offsets are non-negative.
        unsafe {
            let _ = fallocate(file.as_raw_fd(), FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, l);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tui(
    stdout: &mut impl Write,
    image_path: &Path,
    targets: &[AppTarget],
    visible: &[usize],
    selected: &[bool],
    query: &str,
    cursor: usize,
    scroll: usize,
    list_height: usize,
) -> Result<()> {
    let sel_count = selected.iter().filter(|&&b| b).count();
    let saved_disk: u64 = targets
        .iter()
        .zip(selected.iter())
        .filter(|&(_, &on)| on)
        .map(|(t, _)| t.disk_bytes)
        .sum();
    let saved_logical: u64 = targets
        .iter()
        .zip(selected.iter())
        .filter(|&(_, &on)| on)
        .map(|(t, _)| t.logical_bytes)
        .sum();

    write!(stdout, "\x1b[H\x1b[2J")?;
    writeln!(
        stdout,
        "\x1b[1mopreker debloat\x1b[0m  {}  ({}/{} apps)\r",
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        visible.len(),
        targets.len()
    )?;
    writeln!(
        stdout,
        "Selected: \x1b[33m{sel_count}\x1b[0m  |  Saved: \x1b[32m{:.2} MiB\x1b[0m on-disk ({:.2} MiB logical)\r",
        mib(saved_disk),
        mib(saved_logical)
    )?;
    let filter_bar = if !query.is_empty() {
        format!("Search: \x1b[36m{query}_\x1b[0m  (Backspace: erase | Esc/Ctrl-U: clear)")
    } else {
        "Search: \x1b[36m_\x1b[0m  (just type label, package, or path)".into()
    };
    writeln!(stdout, "{filter_bar}\r")?;
    writeln!(stdout, "{}\r", "-".repeat(88))?;

    let end = (scroll + list_height).min(visible.len());
    for (row_idx, &i) in visible.iter().enumerate().take(end).skip(scroll) {
        let t = &targets[i];
        let mark = if selected[i] { "x" } else { " " };
        let part_tag = if t.partition.is_empty() {
            String::new()
        } else {
            format!("[{}] ", t.partition)
        };
        let label_part = if !t.app_label.is_empty() && !t.package_name.is_empty() {
            format!("{} ({})  ", t.app_label, t.package_name)
        } else if !t.package_name.is_empty() {
            format!("{}  ", t.package_name)
        } else {
            String::new()
        };
        let line = format!(
            "  [{mark}]  {:>7.2} MiB  {part_tag}{label_part}{}{}",
            mib(t.disk_bytes),
            t.path,
            if t.is_dir { "/" } else { "" }
        );
        if row_idx == cursor {
            writeln!(stdout, "\x1b[7m{line}\x1b[0m\r")?;
        } else if selected[i] {
            writeln!(stdout, "\x1b[32m{line}\x1b[0m\r")?;
        } else {
            writeln!(stdout, "{line}\r")?;
        }
    }

    writeln!(stdout, "{}\r", "-".repeat(88))?;
    write!(
        stdout,
        "Type to search | Tab: select | ↑/↓: move | Enter: confirm | Esc/Ctrl-C: cancel"
    )?;
    stdout.flush()?;
    Ok(())
}

#[inline]
fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 32],
    c_ispeed: u32,
    c_ospeed: u32,
}

#[cfg(target_os = "linux")]
struct RawTermGuard {
    orig: Termios,
}

#[cfg(target_os = "linux")]
impl RawTermGuard {
    fn enable() -> Result<Self> {
        const ICANON: u32 = 0x0002;
        const ECHO: u32 = 0x0008;
        const ISIG: u32 = 0x0001;
        const TCSANOW: i32 = 0;

        unsafe extern "C" {
            fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
            fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        }

        let mut orig = std::mem::MaybeUninit::<Termios>::uninit();
        // SAFETY: fd 0 is stdin; `orig` is a valid stack pointer.
        if unsafe { tcgetattr(0, orig.as_mut_ptr()) } != 0 {
            return Err(Error::InvalidFormat(
                "stdin is not an interactive terminal (use --list or --remove)".into(),
            ));
        }
        // SAFETY: `tcgetattr` succeeded and initialized `orig`.
        let orig = unsafe { orig.assume_init() };
        let mut raw = orig;
        raw.c_lflag &= !(ICANON | ECHO | ISIG);
        raw.c_cc[6] = 1; // VMIN
        raw.c_cc[5] = 0; // VTIME

        // SAFETY: `raw` is a valid initialized Termios struct.
        if unsafe { tcsetattr(0, TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { orig })
    }
}

#[cfg(target_os = "linux")]
impl Drop for RawTermGuard {
    fn drop(&mut self) {
        const TCSANOW: i32 = 0;
        unsafe extern "C" {
            fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        }
        // SAFETY: `self.orig` is the saved valid Termios state from `enable()`.
        unsafe {
            let _ = tcsetattr(0, TCSANOW, &self.orig);
        }
    }
}

#[cfg(target_os = "linux")]
fn terminal_rows() -> usize {
    #[repr(C)]
    struct WinSize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }
    const TIOCGWINSZ: u64 = 0x5413;
    unsafe extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }
    let mut ws = WinSize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `ws` is a valid initialized WinSize struct.
    if unsafe { ioctl(1, TIOCGWINSZ, &mut ws) } == 0 && ws.ws_row > 0 {
        usize::from(ws.ws_row)
    } else {
        24
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owning_target_groups_apk_inside_app_dir() {
        assert_eq!(
            owning_target_for_apk("/app/TranssionCamera/TranssionCamera.apk"),
            ("/app/TranssionCamera".into(), true)
        );
        assert_eq!(
            owning_target_for_apk("/priv-app/TranAodApk/oat/arm64/foo.apk"),
            ("/priv-app/TranAodApk".into(), true)
        );
        assert_eq!(
            owning_target_for_apk("/app/Standalone.apk"),
            ("/app/Standalone.apk".into(), false)
        );
        assert_eq!(
            owning_target_for_apk("/operator/app/BloatApp/BloatApp.apk"),
            ("/operator/app/BloatApp".into(), true)
        );
        assert_eq!(
            owning_target_for_apk("/operator/app/Single.apk"),
            ("/operator/app/Single.apk".into(), false)
        );
    }

    #[test]
    fn parse_aapt2_badging_extracts_package_and_label() {
        let sample = "\
package: name='com.android.chrome' versionCode='123' versionName='128.0'\n\
application-label:'Chrome'\n\
application-label-id:'Chrome'\n";
        let (pkg, label) = parse_aapt2_badging(sample);
        assert_eq!(pkg, "com.android.chrome");
        assert_eq!(label, "Chrome");
    }

    #[test]
    fn matches_target_query_searches_label_pkg_and_path() {
        let t = AppTarget {
            partition: "product_a".into(),
            package_name: "com.android.chrome".into(),
            app_label: "Chrome".into(),
            path: "/app/Chrome".into(),
            parent_path: "/app".into(),
            entry_name: "Chrome".into(),
            is_dir: true,
            apk_count: 1,
            file_count: 1,
            inode_count: 1,
            logical_bytes: 100,
            disk_bytes: 100,
            freed_extents: Vec::new(),
        };
        assert!(matches_target_query(&t, "chrome"));
        assert!(matches_target_query(&t, "com.android"));
        assert!(matches_target_query(&t, "product_a"));
        assert!(!matches_target_query(&t, "firefox"));
    }

    #[test]
    fn pack_dir_blocks_errors_on_oversized_dirent() {
        let big = "a".repeat(4090);
        let dirents = vec![(big, 1u64, 1u8)];
        let err = pack_dir_blocks(&dirents, 4096).unwrap_err();
        assert!(err.to_string().contains("exceeds EROFS block size"));
    }
}
