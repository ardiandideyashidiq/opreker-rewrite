//! Fast parallel partition merger with native Android `build.prop` `import` lines.
//!
//! Merges logical EROFS partition images (such as Transsion's `tr_*.img`)
//! directly into a target unpacked `system_a` directory (or auto-unpacks a
//! target `system_a.img`), merges exact EROFS metadata (`uid`, `gid`, `mode`,
//! `mtime`, `security.selinux`, xattrs) into `meta.json`, and adds idempotent
//! `import /<mount_name>/etc/build.prop` lines to `system/build.prop` while
//! leaving each partition's own `build.prop` untouched in `/<mount_name>/etc/`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use indicatif::{MultiProgress, ProgressBar};
use tracing::{info, warn};

use crate::erofs::{
    ImageMeta, infer_mount_point, is_empty_or_zero_image, is_erofs_image, scan_erofs_meta,
};
use crate::json::JsonValue;
use crate::progress::spinner;
use crate::{Error, Result};

/// Retained for CLI flag compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropStrategy {
    Keep,
    Override,
}

/// Options controlling `opreker merge`.
#[derive(Debug, Clone)]
pub struct MergeOptions {
    pub partitions: Vec<String>,
    pub dry_run: bool,
    pub prop_strategy: PropStrategy,
}

/// Result summary for a single merged partition.
#[derive(Debug, Clone)]
pub struct MergedPartitionInfo {
    pub name: String,
    pub image_path: PathBuf,
    pub mount_dir: String,
    pub entries_merged: usize,
    pub props_imported: usize,
    pub props_skipped_conflict: usize,
    pub props_overridden: usize,
}

/// Overall summary returned by [`merge_partitions`].
#[derive(Debug, Clone)]
pub struct MergeReport {
    pub target_dir: PathBuf,
    pub build_prop_path: Option<PathBuf>,
    pub merged: Vec<MergedPartitionInfo>,
    pub dry_run: bool,
    pub elapsed: Duration,
}

/// Find EROFS partition images in `src_path` matching mount dirs under `rootfs_dir`.
pub fn discover_merge_candidates(
    rootfs_dir: &Path,
    src_path: &Path,
    filter: &[String],
) -> Result<Vec<(String, PathBuf)>> {
    if !rootfs_dir.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "missing rootfs directory at {}",
            rootfs_dir.display()
        )));
    }

    let wanted: HashSet<&str> = filter.iter().map(String::as_str).collect();
    let mut raw_images = Vec::new();
    if src_path.is_file() {
        raw_images.push(src_path.to_path_buf());
    } else if src_path.is_dir() {
        for entry in fs::read_dir(src_path)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("img") {
                raw_images.push(path);
            }
        }
    } else {
        return Err(Error::InvalidFormat(format!(
            "source path not found: {}",
            src_path.display()
        )));
    }
    raw_images.sort();

    let mut matched = Vec::new();
    let mut seen_mounts = HashSet::new();
    for img in raw_images {
        let stem = img.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let mount_name = infer_mount_point(&img);
        let mount_rel = mount_name.trim_start_matches('/');

        if !wanted.is_empty() && !wanted.contains(stem) && !wanted.contains(mount_rel) {
            continue;
        }
        if is_empty_or_zero_image(&img) {
            warn!(image = %img.display(), "skipping empty/all-zero partition image");
            continue;
        }
        if !is_erofs_image(&img) {
            continue;
        }
        let mount_path = rootfs_dir.join(mount_rel);
        if !mount_path.is_dir() {
            continue;
        }
        if !seen_mounts.insert(mount_rel.to_string()) {
            return Err(Error::InvalidFormat(format!(
                "duplicate merge target mount '/{mount_rel}' (conflict with {})",
                img.display()
            )));
        }
        matched.push((mount_rel.to_string(), img));
    }

    Ok(matched)
}

/// Merge matched EROFS partitions directly into `rootfs_dir` + `meta_path`,
/// write `merge_cfg_path`, and add `import /<mount_name>/etc/build.prop` lines.
pub fn merge_partitions(
    rootfs_dir: &Path,
    meta_path: &Path,
    merge_cfg_path: &Path,
    src_path: &Path,
    opts: &MergeOptions,
) -> Result<MergeReport> {
    let start = Instant::now();
    if !meta_path.is_file() {
        return Err(Error::InvalidFormat(format!(
            "missing meta.json at {}",
            meta_path.display()
        )));
    }

    let candidates = discover_merge_candidates(rootfs_dir, src_path, &opts.partitions)?;
    if candidates.is_empty() {
        return Err(Error::InvalidFormat(format!(
            "no matching EROFS partition images found in {} for {}",
            src_path.display(),
            rootfs_dir.display()
        )));
    }

    let build_prop_path = find_target_build_prop(rootfs_dir);

    if opts.dry_run {
        let mut merged = Vec::with_capacity(candidates.len());
        let existing_imports = build_prop_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|t| collect_prop_imports(&t))
            .unwrap_or_default();

        for (mount_name, img_path) in &candidates {
            let (_sb, entries) = scan_erofs_meta(img_path)?;
            let has_prop = entries
                .get("/etc/build.prop")
                .is_some_and(|e| e.kind == "file");
            let import_line = format!("/{mount_name}/etc/build.prop");
            let (imp, skip) = if has_prop {
                if existing_imports.contains(&import_line) {
                    (0, 1)
                } else {
                    (1, 0)
                }
            } else {
                (0, 0)
            };
            merged.push(MergedPartitionInfo {
                name: mount_name.clone(),
                image_path: img_path.clone(),
                mount_dir: format!("/{mount_name}"),
                entries_merged: entries.len(),
                props_imported: imp,
                props_skipped_conflict: skip,
                props_overridden: 0,
            });
        }

        return Ok(MergeReport {
            target_dir: rootfs_dir.to_path_buf(),
            build_prop_path,
            merged,
            dry_run: true,
            elapsed: start.elapsed(),
        });
    }

    // Step 1: Parallel direct extract into rootfs_dir/<mount_name>/ + pure-Rust metadata scan.
    let mp = MultiProgress::new();
    let bars: Vec<ProgressBar> = candidates
        .iter()
        .map(|(name, _)| mp.add(spinner(&format!("merging /{name}"))))
        .collect();

    let jobs = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(candidates.len())
        .max(1);
    let chunk_size = candidates.len().div_ceil(jobs);
    let indexed: Vec<(&(String, PathBuf), &ProgressBar)> =
        candidates.iter().zip(bars.iter()).collect();
    let rootfs_ref = rootfs_dir;

    let mut extracted_results = Vec::with_capacity(candidates.len());
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(jobs);
        for slice in indexed.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> Result<Vec<_>> {
                let mut local = Vec::with_capacity(slice.len());
                for &((mount_name, img_path), pb) in slice {
                    let (_sb, entries) = scan_erofs_meta(img_path)?;
                    let dest = rootfs_ref.join(mount_name);
                    fs::create_dir_all(&dest)?;

                    crate::erofs::dump_erofs_path(img_path, "/", &dest)?;
                    pb.finish_and_clear();

                    let has_prop = dest.join("etc/build.prop").is_file();
                    local.push((mount_name.clone(), img_path.clone(), entries, has_prop));
                }
                Ok(local)
            }));
        }

        for handle in handles {
            let chunk = handle
                .join()
                .map_err(|_| Error::InvalidFormat("merge worker thread panicked".into()))??;
            extracted_results.extend(chunk);
        }
        Ok(())
    })?;

    extracted_results.sort_by(|a, b| a.0.cmp(&b.0));

    // Step 2: Merge all scanned EROFS metadata into target meta.json.
    let mut target_meta = ImageMeta::from_json_file(meta_path)?;
    let mut merged_info = Vec::with_capacity(extracted_results.len());
    let mut prop_mounts = Vec::new();

    for (mount_name, img_path, part_entries, has_prop) in extracted_results {
        let count = part_entries.len();
        for (rel_path, mut entry) in part_entries {
            let merged_path = if rel_path == "/" {
                format!("/{mount_name}")
            } else {
                format!("/{mount_name}{rel_path}")
            };
            entry.path = merged_path.clone();
            target_meta.entries.insert(merged_path, entry);
        }

        if has_prop {
            prop_mounts.push(mount_name.clone());
        }

        merged_info.push(MergedPartitionInfo {
            name: mount_name.clone(),
            image_path: img_path,
            mount_dir: format!("/{mount_name}"),
            entries_merged: count,
            props_imported: 0,
            props_skipped_conflict: 0,
            props_overridden: 0,
        });
    }

    fs::write(meta_path, target_meta.to_json().to_pretty_string())?;

    // Step 3: Add idempotent `import /<mount_name>/etc/build.prop` lines to target build.prop.
    if let Some(ref bp_path) = build_prop_path {
        if !prop_mounts.is_empty() {
            let bp_content = fs::read_to_string(bp_path)?;
            let (updated, added_imports, already_present) =
                ensure_build_prop_imports(&bp_content, &prop_mounts);
            fs::write(bp_path, updated)?;
            for info in &mut merged_info {
                if added_imports.contains(&info.name) {
                    info.props_imported = 1;
                } else if already_present.contains(&info.name) {
                    info.props_skipped_conflict = 1;
                }
            }
        }
    } else if !prop_mounts.is_empty() {
        warn!(
            target = %rootfs_dir.display(),
            mounts = ?prop_mounts,
            "target build.prop not found; skipped adding import lines"
        );
    }

    // Step 4: Persist merge tracker under config/<target_name>/merge.json.
    if let Some(cfg_parent) = merge_cfg_path.parent()
        && !cfg_parent.as_os_str().is_empty()
    {
        fs::create_dir_all(cfg_parent)?;
    }
    write_merge_tracker(merge_cfg_path, &merged_info, opts.prop_strategy)?;

    let elapsed = start.elapsed();
    info!(
        target = %rootfs_dir.display(),
        partitions = merged_info.len(),
        elapsed_ms = elapsed.as_millis() as u64,
        "merged partitions"
    );

    Ok(MergeReport {
        target_dir: rootfs_dir.to_path_buf(),
        build_prop_path,
        merged: merged_info,
        dry_run: false,
        elapsed,
    })
}

fn find_target_build_prop(rootfs_dir: &Path) -> Option<PathBuf> {
    for rel in ["system/build.prop", "etc/build.prop", "build.prop"] {
        let p = rootfs_dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn collect_prop_imports(content: &str) -> HashSet<String> {
    content
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("import ")
                .map(|rest| rest.trim().to_string())
        })
        .collect()
}

/// Strip any legacy `# >>> opreker merge: ... <<<` inline blocks and ensure each
/// `import /<mount_name>/etc/build.prop` line appears once (idempotent, no duplicates).
pub fn ensure_build_prop_imports(
    target_content: &str,
    mount_names: &[String],
) -> (String, HashSet<String>, HashSet<String>) {
    let mut lines: Vec<String> = Vec::new();
    let mut legacy_buf: Vec<String> = Vec::new();
    let mut inside_legacy_block = false;
    for line in target_content.lines() {
        let trimmed = line.trim();
        if !inside_legacy_block && trimmed.starts_with("# >>> opreker merge:") {
            inside_legacy_block = true;
            legacy_buf.clear();
            legacy_buf.push(line.to_string());
            continue;
        }
        if inside_legacy_block {
            if trimmed.starts_with("# <<< opreker merge:") {
                inside_legacy_block = false;
                legacy_buf.clear();
            } else {
                legacy_buf.push(line.to_string());
            }
            continue;
        }
        lines.push(line.to_string());
    }
    if inside_legacy_block {
        warn!("unclosed '# >>> opreker merge:' marker in build.prop; preserving remaining lines");
        lines.extend(legacy_buf);
    }

    // Trim trailing blank lines left behind when stripping legacy blocks.
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }

    let existing_imports: HashSet<String> = lines
        .iter()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("import ")
                .map(|rest| rest.trim().to_string())
        })
        .collect();

    let mut added = HashSet::new();
    let mut already_present = HashSet::new();

    for name in mount_names {
        let import_path = format!("/{name}/etc/build.prop");
        if existing_imports.contains(&import_path) {
            already_present.insert(name.clone());
            continue;
        }
        lines.push(format!("import {import_path}"));
        added.insert(name.clone());
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, added, already_present)
}

fn write_merge_tracker(
    path: &Path,
    merged: &[MergedPartitionInfo],
    strategy: PropStrategy,
) -> Result<()> {
    let mut by_name: BTreeMap<String, JsonValue> = BTreeMap::new();
    if let Ok(existing_text) = fs::read_to_string(path)
        && let Ok(JsonValue::Object(existing_root)) = JsonValue::parse(&existing_text)
        && let Some(JsonValue::Array(existing_items)) = existing_root.get("merged")
    {
        for item in existing_items {
            if let JsonValue::Object(obj) = item
                && let Some(JsonValue::String(name)) = obj.get("name")
            {
                by_name.insert(name.clone(), item.clone());
            }
        }
    }

    for m in merged {
        let mut obj = BTreeMap::new();
        obj.insert("name".into(), JsonValue::String(m.name.clone()));
        obj.insert("mount_dir".into(), JsonValue::String(m.mount_dir.clone()));
        obj.insert(
            "image".into(),
            JsonValue::String(
                m.image_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .into(),
            ),
        );
        obj.insert(
            "entries_merged".into(),
            JsonValue::Number(m.entries_merged as u64),
        );
        obj.insert(
            "props_imported".into(),
            JsonValue::Number(m.props_imported as u64),
        );
        obj.insert(
            "props_skipped_conflict".into(),
            JsonValue::Number(m.props_skipped_conflict as u64),
        );
        obj.insert(
            "props_overridden".into(),
            JsonValue::Number(m.props_overridden as u64),
        );
        by_name.insert(m.name.clone(), JsonValue::Object(obj));
    }

    let items: Vec<JsonValue> = by_name.into_values().collect();
    let mut root = BTreeMap::new();
    root.insert("version".into(), JsonValue::Number(1));
    root.insert(
        "prop_strategy".into(),
        JsonValue::String(match strategy {
            PropStrategy::Keep => "keep".into(),
            PropStrategy::Override => "override".into(),
        }),
    );
    root.insert("merged".into(), JsonValue::Array(items));
    fs::write(path, JsonValue::Object(root).to_pretty_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_imports_is_idempotent_and_strips_legacy_blocks() {
        let base = "ro.existing=system\n\n# >>> opreker merge: tr_product <<<\nro.old=1\n# <<< opreker merge: tr_product <<<\n";
        let mounts = vec!["tr_product".to_string(), "tr_region".to_string()];
        let (out1, added1, present1) = ensure_build_prop_imports(base, &mounts);
        assert_eq!(added1.len(), 2);
        assert!(present1.is_empty());
        assert_eq!(
            out1,
            "ro.existing=system\nimport /tr_product/etc/build.prop\nimport /tr_region/etc/build.prop\n"
        );

        let (out2, added2, present2) = ensure_build_prop_imports(&out1, &mounts);
        assert!(added2.is_empty());
        assert_eq!(present2.len(), 2);
        assert_eq!(out1, out2);
    }

    #[test]
    fn ensure_imports_preserves_lines_after_unclosed_legacy_marker() {
        let base = "ro.a=1\n# >>> opreker merge: tr_product <<<\nro.b=2\nro.c=3\n";
        let mounts = vec!["tr_region".to_string()];
        let (out, added, _) = ensure_build_prop_imports(base, &mounts);
        assert_eq!(added.len(), 1);
        assert!(out.contains("ro.a=1"));
        assert!(out.contains("ro.b=2"));
        assert!(out.contains("ro.c=3"));
        assert!(out.contains("import /tr_region/etc/build.prop"));
    }

    #[test]
    fn write_merge_tracker_preserves_prior_entries() {
        let dir = std::env::temp_dir().join(format!("opreker_merge_trk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let trk = dir.join("merge.json");

        let first = vec![MergedPartitionInfo {
            name: "tr_product".into(),
            image_path: PathBuf::from("tr_product.img"),
            mount_dir: "/tr_product".into(),
            entries_merged: 10,
            props_imported: 1,
            props_skipped_conflict: 0,
            props_overridden: 0,
        }];
        write_merge_tracker(&trk, &first, PropStrategy::Keep).unwrap();

        let second = vec![MergedPartitionInfo {
            name: "tr_region".into(),
            image_path: PathBuf::from("tr_region.img"),
            mount_dir: "/tr_region".into(),
            entries_merged: 5,
            props_imported: 1,
            props_skipped_conflict: 0,
            props_overridden: 0,
        }];
        write_merge_tracker(&trk, &second, PropStrategy::Keep).unwrap();

        let text = fs::read_to_string(&trk).unwrap();
        assert!(text.contains("tr_product"));
        assert!(text.contains("tr_region"));

        let _ = fs::remove_dir_all(&dir);
    }
}
