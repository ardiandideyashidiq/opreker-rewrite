use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use opreker::adb::{
    apply_sepolicy, bind_mount_file, device_status, dump_ui, fetch_avc_denials, fetch_logcat,
    format_audit_markdown, inspect_tombstones, launcher_status, reset_launcher_state, reset_props,
    restart_framework, run_device_audit, unmount_file,
};
use opreker::apk_meta::{dump_apk_strings, dump_apk_xmltree};
use opreker::debloat::{
    DebloatConfig, apply_extracted_debloat, apply_surgical_debloat, apply_surgical_restore,
    matches_target_query, scan_app_targets, scan_extracted_targets, select_targets_interactive,
};
use opreker::diag::{
    archive_fix, diff_text_files, grep_ascii_strings, patch_cil_append_lines,
    patch_cil_mlstrustedobject, run_brightness_test, run_fp_test,
};
use opreker::erofs::{dump_erofs_path, is_empty_or_zero_image, is_erofs_image, unpack_erofs};
use opreker::ext4::{dump_ext4_path, is_ext4_image, unpack_ext4};
use opreker::erofs_writer::{repack_erofs_lz4_pure, repack_erofs_pure};
use opreker::extract::{extract_partitions, is_partition_all_holes};
use opreker::logo::{
    is_logo_config_dir, is_logo_image, read_logo_original_ext, repack_logo, unpack_logo,
};
use opreker::lp::{LpMetadata, LpPartition};
use opreker::merge::{MergeOptions, PropStrategy, merge_partitions};
use opreker::patch_apk::patch_apk_remove_resources;
use opreker::prop::{
    apply_prop_edits, edit_interactive, find_prop_lines, get_prop_value, read_prop_content,
    scan_prop_files, write_prop_surgical,
};
use opreker::repack::RepackOptions;
use opreker::scan::scan_workspace;
use opreker::sparse::ImageMap;
use opreker::{Error, Result};

struct UnpackArgs {
    target: PathBuf,
    out_dir: Option<PathBuf>,
    partitions: Vec<String>,
    include_empty: bool,
    list_only: bool,
    jobs: Option<usize>,
}

struct RepackArgs {
    src_dir: PathBuf,
    out_path: Option<PathBuf>,
    jobs: Option<usize>,
    compressor: Option<String>,
    auto_selinux: bool,
}

struct DebloatArgs {
    image_path: PathBuf,
    out_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    punch_holes: bool,
    compact: bool,
    compressor: Option<String>,
    list_only: bool,
    remove: Vec<String>,
}

struct DumpArgs {
    image_path: PathBuf,
    paths: Vec<String>,
    out_dir: Option<PathBuf>,
}

struct MergeArgs {
    target: PathBuf,
    src: PathBuf,
    partitions: Vec<String>,
    dry_run: bool,
    prop_strategy: PropStrategy,
    repack: bool,
    out_img: Option<PathBuf>,
    compressor: Option<String>,
}

struct RestoreArgs {
    image_path: PathBuf,
    out_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    list_only: bool,
    apps: Vec<String>,
}

struct PropArgs {
    image_path: PathBuf,
    out_path: Option<PathBuf>,
    prop_file: Option<String>,
    list_only: bool,
    dump: bool,
    interactive: bool,
    find: Vec<String>,
    get: Vec<String>,
    sets: Vec<String>,
    appends: Vec<String>,
    removes: Vec<String>,
}

fn main() -> ExitCode {
    init_tracing();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "command failed");
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .without_time()
        .with_target(false)
        .try_init();
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "unpack" => cmd_unpack(parse_unpack_args(&args[1..])?),
        "repack" => cmd_repack(parse_repack_args(&args[1..])?),
        "debloat" => cmd_debloat(parse_debloat_args(&args[1..])?),
        "restore" => cmd_restore(parse_restore_args(&args[1..])?),
        "prop" => cmd_prop(parse_prop_args(&args[1..])?),
        "merge" => cmd_merge(parse_merge_args(&args[1..])?),
        "dump" | "--dump" => cmd_dump(parse_dump_args(&args[1..])?),
        "adb" => cmd_adb(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "patch-apk" => cmd_patch_apk(&args[1..]),
        "patch-cil" => cmd_patch_cil(&args[1..]),
        "apk-dump" => cmd_apk_dump(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "compare" => cmd_compare(&args[1..]),
        "test-brightness" => cmd_test_brightness(&args[1..]),
        "test-fp" => cmd_test_fp(),
        "archive-fix" => cmd_archive_fix(&args[1..]),
        "strings" => cmd_strings(&args[1..]),
        "fsck" => cmd_fsck(&args[1..]),
        "abx2xml" => cmd_abx2xml(&args[1..]),
        "xml2abx" => cmd_xml2abx(&args[1..]),
        "unzip" => cmd_unzip_cli(&args[1..]),
        "file" => cmd_file_cli(&args[1..]),
        "hash" => cmd_hash_cli(&args[1..]),
        "grep" => cmd_grep_cli(&args[1..]),
        "find" => cmd_find_cli(&args[1..]),
        "zipalign" => cmd_zipalign_cli(&args[1..]),
        "cert-info" => cmd_cert_info_cli(&args[1..]),
        "dex-inject" => cmd_dex_inject_cli(&args[1..]),
        "dex" => cmd_dex_cli(&args[1..]),
        "fastboot" => cmd_fastboot_cli(&args[1..]),
        "pack-super" => cmd_pack_super_cli(&args[1..]),
        other => Err(Error::InvalidFormat(format!(
            "unknown subcommand '{other}' (run --help for usage)"
        ))),
    }
}

fn cmd_unpack(cfg: UnpackArgs) -> Result<()> {
    if cfg.target.is_dir() {
        return cmd_unpack_dir(&cfg);
    }
    if is_logo_image(&cfg.target) {
        return cmd_unpack_logo(&cfg);
    }
    if is_empty_or_zero_image(&cfg.target) {
        tracing::warn!(
            image = %cfg.target.display(),
            "skipping empty/all-zero partition image"
        );
        println!(
            "Skipping empty/all-zero image: {}",
            cfg.target.display()
        );
        return Ok(());
    }
    if is_erofs_image(&cfg.target) {
        return cmd_unpack_erofs(&cfg);
    }
    if is_ext4_image(&cfg.target) {
        return cmd_unpack_ext4(&cfg);
    }
    cmd_unpack_super(cfg)
}

fn cmd_unpack_dir(cfg: &UnpackArgs) -> Result<()> {
    let total_start = Instant::now();
    let filter: HashSet<&str> = cfg.partitions.iter().map(String::as_str).collect();

    let mut images = Vec::new();
    for entry in fs::read_dir(&cfg.target)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("img") {
            continue;
        }
        if !is_erofs_image(&path) && !is_ext4_image(&path) {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if !filter.is_empty() && !filter.contains(stem) {
            continue;
        }
        images.push(path);
    }
    images.sort();

    if images.is_empty() {
        return Err(Error::InvalidFormat(format!(
            "no EROFS or ext4 *.img files found in {}",
            cfg.target.display()
        )));
    }

    let base_out = cfg.out_dir.as_deref().unwrap_or(&cfg.target);
    let jobs = cfg.jobs.unwrap_or_else(auto_jobs).min(images.len()).max(1);

    use rayon::prelude::*;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .map_err(|err| Error::InvalidFormat(format!("failed to build rayon pool: {err}")))?;

    let reports = pool.install(|| {
        images
            .par_iter()
            .map(|img| -> Result<(PathBuf, usize, String, std::time::Duration, PathBuf)> {
                let stem = img.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
                let rootfs_dir = base_out.join("extracted").join(stem);
                let meta_path = base_out.join("config").join(stem).join("meta.json");
                if is_ext4_image(img) {
                    let r = unpack_ext4(img, &rootfs_dir, &meta_path)?;
                    Ok((r.image_path, r.entry_count, r.mount_point, r.elapsed, r.out_dir))
                } else {
                    let r = unpack_erofs(img, &rootfs_dir, &meta_path)?;
                    Ok((r.image_path, r.entry_count, r.mount_point, r.elapsed, r.out_dir))
                }
            })
            .collect::<Result<Vec<_>>>()
    })?;

    for (image_path, entry_count, mount_point, elapsed, out_dir) in &reports {
        println!(
            "  {:<20} {:>5} entries  {:<14} {:.3}s -> {}",
            image_path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
            entry_count,
            mount_point,
            elapsed.as_secs_f64(),
            out_dir.display()
        );
    }
    println!(
        "Unpacked {} images in {:.3}s",
        reports.len(),
        total_start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn cmd_unpack_logo(cfg: &UnpackArgs) -> Result<()> {
    let stem = cfg
        .target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("logo");
    let workspace = cfg
        .target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_dir = cfg
        .out_dir
        .clone()
        .unwrap_or_else(|| workspace.join("extracted").join(stem));
    let (_, meta_path, _, _) = resolve_extracted_paths(&out_dir);
    let config_dir = meta_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let report = unpack_logo(&cfg.target, &out_dir, config_dir)?;
    println!(
        "Unpacked logo [{}] {} ({} chunks, {} PNG, {} parts) in {:.3}s -> {} (config: {})",
        report.variant,
        cfg.target.display(),
        report.chunk_count,
        report.png_count,
        report.part_count,
        report.elapsed.as_secs_f64(),
        out_dir.display(),
        config_dir.display()
    );
    Ok(())
}

fn cmd_unpack_erofs(cfg: &UnpackArgs) -> Result<()> {
    let stem = cfg
        .target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unpacked_erofs");
    let workspace = cfg
        .target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rootfs_dir = cfg
        .out_dir
        .clone()
        .unwrap_or_else(|| workspace.join("extracted").join(stem));
    let meta_path = workspace.join("config").join(stem).join("meta.json");

    let report = unpack_erofs(&cfg.target, &rootfs_dir, &meta_path)?;
    println!(
        "Unpacked {} ({} entries, mount_point={}) in {:.3}s -> {} (meta: {})",
        report.image_path.display(),
        report.entry_count,
        report.mount_point,
        report.elapsed.as_secs_f64(),
        report.out_dir.display(),
        meta_path.display()
    );
    Ok(())
}

fn cmd_unpack_ext4(cfg: &UnpackArgs) -> Result<()> {
    let stem = cfg
        .target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unpacked_ext4");
    let workspace = cfg
        .target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rootfs_dir = cfg
        .out_dir
        .clone()
        .unwrap_or_else(|| workspace.join("extracted").join(stem));
    let meta_path = workspace.join("config").join(stem).join("meta.json");

    let report = unpack_ext4(&cfg.target, &rootfs_dir, &meta_path)?;
    println!(
        "Unpacked ext4 {} ({} entries, mount_point={}) in {:.3}s -> {} (meta: {})",
        report.image_path.display(),
        report.entry_count,
        report.mount_point,
        report.elapsed.as_secs_f64(),
        report.out_dir.display(),
        meta_path.display()
    );
    Ok(())
}

fn cmd_unpack_super(cfg: UnpackArgs) -> Result<()> {
    let total_start = Instant::now();

    let mut file = File::open(&cfg.target)?;
    let map = ImageMap::parse(&mut file)?;
    let meta = LpMetadata::parse(&file, &map)?;

    let filter: HashSet<&str> = cfg.partitions.iter().map(String::as_str).collect();
    if !filter.is_empty() {
        for wanted in &filter {
            if !meta.partitions.iter().any(|p| p.name == *wanted) {
                return Err(Error::PartitionNotFound((*wanted).to_string()));
            }
        }
    }

    let mut skipped_empty = Vec::new();
    let selected: Vec<&LpPartition> = meta
        .partitions
        .iter()
        .filter(|p| {
            if !filter.is_empty() && !filter.contains(p.name.as_str()) {
                return false;
            }
            let all_holes = is_partition_all_holes(&map, p).unwrap_or(false);
            if !cfg.include_empty && all_holes && filter.is_empty() {
                if p.size_bytes > 0 {
                    skipped_empty.push((p.name.as_str(), p.size_bytes));
                }
                return false;
            }
            cfg.include_empty || p.size_bytes > 0 || !filter.is_empty()
        })
        .collect();

    let kind = if map.is_sparse { "sparse" } else { "raw" };
    println!(
        "{} ({kind}, {} chunks, LP v{}.{})",
        cfg.target.display(),
        map.chunk_count(),
        meta.major_version,
        meta.minor_version
    );

    if cfg.list_only {
        for part in &meta.partitions {
            let empty_tag = if part.size_bytes > 0
                && is_partition_all_holes(&map, part).unwrap_or(false)
            {
                "  [all-zero/placeholder]"
            } else {
                ""
            };
            println!(
                "  {:<20} {:>10.2} MiB  ({} extents){empty_tag}",
                part.name,
                mib(part.size_bytes),
                part.extents.len()
            );
        }
        return Ok(());
    }

    if !skipped_empty.is_empty() {
        tracing::info!(
            count = skipped_empty.len(),
            "skipped all-zero/DONT_CARE placeholder partitions (use --include-empty to write them)"
        );
        for (name, sz) in &skipped_empty {
            println!("  {name:<20} {:>10.2} MiB  (skipped: all-zero/DONT_CARE)", mib(*sz));
        }
    }

    let out_dir = cfg.out_dir.unwrap_or_else(|| default_out_dir(&cfg.target));
    let jobs = cfg.jobs.unwrap_or_else(|| auto_jobs().min(8)).max(1);

    let reports = extract_partitions(&cfg.target, &map, &selected, &out_dir, jobs)?;

    let mut total_bytes = 0u64;
    for r in &reports {
        total_bytes += r.size_bytes;
        println!(
            "  {:<20} {:>10.2} MiB  (copied {:>8.2} MiB, hole {:>6.2} MiB)  {:.3}s -> {}",
            r.name,
            mib(r.size_bytes),
            mib(r.copied_bytes),
            mib(r.sparse_bytes),
            r.elapsed.as_secs_f64(),
            r.output_path.display()
        );
    }

    let elapsed = total_start.elapsed().as_secs_f64();
    let throughput = if elapsed > 0.0 {
        mib(total_bytes) / elapsed
    } else {
        0.0
    };
    println!(
        "Unpacked {} partitions ({:.2} MiB) in {:.3}s ({:.0} MiB/s)",
        reports.len(),
        mib(total_bytes),
        elapsed,
        throughput
    );

    Ok(())
}

fn cmd_repack(cfg: RepackArgs) -> Result<()> {
    let (_, direct_meta, _, _) = resolve_extracted_paths(&cfg.src_dir);
    let direct_config = direct_meta
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !direct_meta.is_file() && !is_logo_config_dir(direct_config) && cfg.src_dir.is_dir() {
        return cmd_repack_dir(&cfg);
    }
    repack_single_dir(&cfg.src_dir, cfg.out_path.clone(), &cfg)
}

fn cmd_repack_dir(cfg: &RepackArgs) -> Result<()> {
    let total_start = Instant::now();
    let base_dir = &cfg.src_dir;
    let workspace = if base_dir.file_name().and_then(|s| s.to_str()) == Some("extracted") {
        base_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        base_dir.as_path()
    };

    let mut targets: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    for entry in fs::read_dir(base_dir)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let cfg_dir = workspace.join("config").join(&name);
        let meta_path = cfg_dir.join("meta.json");
        if meta_path.is_file() || is_logo_config_dir(&cfg_dir) {
            targets.push((name, path, meta_path));
        }
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));

    if targets.is_empty() {
        return Err(Error::InvalidFormat(format!(
            "no extracted partitions with config/<name>/meta.json found in {}",
            base_dir.display()
        )));
    }

    let out_base = cfg.out_path.as_deref().unwrap_or(workspace);
    if cfg.out_path.is_some() {
        fs::create_dir_all(out_base)?;
    }

    println!(
        "Repacking {} partition(s) from {} -> {}",
        targets.len(),
        base_dir.display(),
        out_base.display()
    );
    for (name, rootfs_dir, meta_path) in &targets {
        let cfg_dir = meta_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let ext = if is_logo_config_dir(cfg_dir) {
            read_logo_original_ext(cfg_dir).unwrap_or_else(|| "bin".into())
        } else {
            "img".into()
        };
        let out_path = out_base.join(format!("{name}.{ext}"));
        repack_single_dir(rootfs_dir, Some(out_path), cfg)?;
    }
    println!(
        "Repacked {} partition(s) in {:.3}s",
        targets.len(),
        total_start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn repack_single_dir(src_dir: &Path, out_override: Option<PathBuf>, cfg: &RepackArgs) -> Result<()> {
    let (rootfs_dir, meta_path, workspace, name) = resolve_extracted_paths(src_dir);
    let config_dir = meta_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if is_logo_config_dir(config_dir) {
        let ext = read_logo_original_ext(config_dir).unwrap_or_else(|| "bin".into());
        let out_path = out_override.unwrap_or_else(|| workspace.join(format!("{name}.{ext}")));
        let report = repack_logo(&rootfs_dir, config_dir, &out_path)?;
        println!(
            "Repacked logo [{}] {} ({:.2} MiB) in {:.3}s  [reused={}, recompressed={}]",
            report.variant,
            report.out_path.display(),
            mib(report.size_bytes),
            report.elapsed.as_secs_f64(),
            report.reused_chunks,
            report.recompressed_chunks
        );
        if report.certs_may_be_invalid {
            eprintln!(
                "warning: {} chunk(s) edited; existing cert1/cert2 signatures will no longer match",
                report.recompressed_chunks
            );
        }
        return Ok(());
    }
    let out_path = out_override.unwrap_or_else(|| workspace.join(format!("{name}.img")));

    let opts = RepackOptions {
        out_path,
        jobs: cfg.jobs.unwrap_or_else(auto_jobs).max(1),
        compressor: cfg.compressor.clone(),
        auto_selinux: cfg.auto_selinux,
    };

    let use_lz4 = matches!(cfg.compressor.as_deref(), Some(c) if c != "none" && c != "pure");
    let mode_label = if use_lz4 { "pure-rust lz4" } else { "pure-rust" };
    let report = if use_lz4 {
        repack_erofs_lz4_pure(&rootfs_dir, &meta_path, &opts)?
    } else {
        repack_erofs_pure(&rootfs_dir, &meta_path, &opts)?
    };
    println!(
        "Repacked ({mode_label}) {} ({:.2} MiB) in {:.3}s  [preserved={}, added={}, removed={}]",
        report.out_path.display(),
        mib(report.size_bytes),
        report.elapsed.as_secs_f64(),
        report.preserved_entries,
        report.added_entries,
        report.removed_entries
    );
    if !report.auto_labeled.is_empty() {
        println!("Auto-labeled new entries:");
        for (path, perm, ctx) in &report.auto_labeled {
            println!("  {path}  ({perm})  {ctx}");
        }
    }
    Ok(())
}

fn parse_unpack_args(args: &[String]) -> Result<UnpackArgs> {
    let mut target: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut partitions = Vec::new();
    let mut include_empty = false;
    let mut list_only = false;
    let mut jobs: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_dir = Some(PathBuf::from(val));
            }
            "-p" | "--partition" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --partition".into()))?;
                partitions.push(val.clone());
            }
            "-j" | "--jobs" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --jobs".into()))?;
                let parsed: usize = val
                    .parse()
                    .map_err(|_| Error::InvalidFormat(format!("invalid --jobs value: {val}")))?;
                if parsed == 0 {
                    return Err(Error::InvalidFormat("--jobs must be >= 1".into()));
                }
                jobs = Some(parsed);
            }
            "--include-empty" => include_empty = true,
            "--list" => list_only = true,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if target.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                target = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| Error::InvalidFormat("missing target path".into()))?;

    Ok(UnpackArgs {
        target,
        out_dir,
        partitions,
        include_empty,
        list_only,
        jobs,
    })
}

fn parse_repack_args(args: &[String]) -> Result<RepackArgs> {
    let mut src_dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut jobs: Option<usize> = None;
    let mut compressor: Option<String> = None;
    let mut auto_selinux = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_path = Some(PathBuf::from(val));
            }
            "-j" | "--jobs" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --jobs".into()))?;
                let parsed: usize = val
                    .parse()
                    .map_err(|_| Error::InvalidFormat(format!("invalid --jobs value: {val}")))?;
                if parsed == 0 {
                    return Err(Error::InvalidFormat("--jobs must be >= 1".into()));
                }
                jobs = Some(parsed);
            }
            "-z" | "--compressor" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --compressor".into()))?;
                compressor = Some(val.clone());
            }
            "--compact" => {
                if compressor.is_none() {
                    compressor = Some("lz4hc,level=9".into());
                }
            }
            "--no-auto-selinux" => auto_selinux = false,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if src_dir.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                src_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let src_dir = src_dir
        .ok_or_else(|| Error::InvalidFormat("missing unpacked directory path".into()))?;

    Ok(RepackArgs {
        src_dir,
        out_path,
        jobs,
        compressor,
        auto_selinux,
    })
}

fn cmd_debloat(cfg: DebloatArgs) -> Result<()> {
    if cfg.image_path.is_dir() {
        return cmd_debloat_extracted(&cfg);
    }
    if is_ext4_image(&cfg.image_path) {
        return Err(Error::InvalidFormat(format!(
            "{} is an ext4 image; debloat supports EROFS images or extracted/ directories",
            cfg.image_path.display()
        )));
    }
    if is_empty_or_zero_image(&cfg.image_path) {
        tracing::warn!(
            image = %cfg.image_path.display(),
            "skipping empty/all-zero partition image"
        );
        println!(
            "Skipping empty/all-zero partition: {} (no EROFS filesystem)",
            cfg.image_path.display()
        );
        return Ok(());
    }
    let scan_start = Instant::now();
    let (_sb, targets) = scan_app_targets(&cfg.image_path)?;
    let scan_elapsed = scan_start.elapsed();

    if cfg.list_only {
        println!(
            "{} ({} APKs/apps scanned in {:.3}s, sorted by size)",
            cfg.image_path.display(),
            targets.len(),
            scan_elapsed.as_secs_f64()
        );
        for t in &targets {
            println!(
                "  {:>7.2} MiB disk  {:>7.2} MiB logical  {:>3} files  {}{}",
                mib(t.disk_bytes),
                mib(t.logical_bytes),
                t.file_count,
                t.path,
                if t.is_dir { "/" } else { "" }
            );
        }
        return Ok(());
    }

    let selected_indices = if !cfg.remove.is_empty() {
        let mut chosen = Vec::new();
        for wanted in &cfg.remove {
            let norm = if wanted.starts_with('/') {
                wanted.trim_end_matches('/').to_string()
            } else {
                format!("/{}", wanted.trim_end_matches('/'))
            };
            let Some(pos) = targets.iter().position(|t| {
                t.path == norm || t.entry_name == *wanted
            }) else {
                return Err(Error::PartitionNotFound(wanted.clone()));
            };
            if !chosen.contains(&pos) {
                chosen.push(pos);
            }
        }
        chosen
    } else {
        match select_targets_interactive(&cfg.image_path, &targets)? {
            Some(list) => list,
            None => {
                println!("Cancelled — no changes made.");
                return Ok(());
            }
        }
    };

    if selected_indices.is_empty() && !cfg.compact {
        println!("Nothing selected — no changes made.");
        return Ok(());
    }

    // Default: replace image in place (same filename) unless -o/--out is specified.
    let in_place = cfg.out_path.is_none();
    let out_path = cfg.out_path.clone().unwrap_or_else(|| cfg.image_path.clone());
    let target_img = if in_place {
        &cfg.image_path
    } else {
        &out_path
    };
    let config_path = cfg
        .config_path
        .unwrap_or_else(|| DebloatConfig::default_path_for(target_img));

    let img_stem = cfg
        .image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("partition");
    let backup_root = match cfg.image_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("debloated").join(img_stem),
        _ => PathBuf::from("debloated").join(img_stem),
    };

    let target_out = if !selected_indices.is_empty() {
        let report = apply_surgical_debloat(
            &cfg.image_path,
            &out_path,
            &config_path,
            &backup_root,
            in_place,
            cfg.punch_holes,
            &targets,
            &selected_indices,
        )?;

        println!(
            "Debloated {} in {:.3}s",
            report.out_path.display(),
            report.elapsed.as_secs_f64()
        );
        println!(
            "  Removed {} app(s) ({} inodes) | Saved: {:.2} MiB on-disk ({:.2} MiB logical)",
            report.removed_apps.len(),
            report.removed_inodes,
            mib(report.saved_disk_bytes),
            mib(report.saved_logical_bytes)
        );
        println!("  Backup saved: {}", report.backup_root.display());
        println!("  Tracker saved: {}", report.config_path.display());
        for app in &report.removed_apps {
            println!("  - {app}");
        }
        report.out_path
    } else {
        println!("Nothing selected — compacting only.");
        target_img.to_path_buf()
    };

    if cfg.compact {
        let before_bytes = fs::metadata(&cfg.image_path)?.len();
        let compact_start = Instant::now();
        let parent = target_out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        static COMPACT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COMPACT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_dir = parent.join(format!(".opreker_compact_{}_{seq}", std::process::id()));
        let tmp_img = parent.join(format!(".opreker_compact_{}_{seq}.img", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let _ = fs::remove_file(&tmp_img);

        let src_for_compact = if selected_indices.is_empty() {
            &cfg.image_path
        } else {
            &target_out
        };

        let compact_res = (|| -> Result<u64> {
            let tmp_meta = tmp_dir.join("meta.json");
            let tmp_rootfs = tmp_dir.join("rootfs");
            unpack_erofs(src_for_compact, &tmp_rootfs, &tmp_meta)?;
            let comp = cfg
                .compressor
                .clone()
                .unwrap_or_else(|| "lz4hc,level=9".into());
            let opts = RepackOptions {
                out_path: tmp_img.clone(),
                jobs: auto_jobs(),
                compressor: Some(comp.clone()),
                auto_selinux: true,
            };
            if comp == "none" || comp == "pure" {
                repack_erofs_pure(&tmp_rootfs, &tmp_meta, &opts)?;
            } else {
                repack_erofs_lz4_pure(&tmp_rootfs, &tmp_meta, &opts)?;
            }
            fs::rename(&tmp_img, &target_out)?;
            Ok(fs::metadata(&target_out)?.len())
        })();

        let _ = fs::remove_dir_all(&tmp_dir);
        let _ = fs::remove_file(&tmp_img);
        let after_bytes = compact_res?;
        let saved = before_bytes.saturating_sub(after_bytes);
        println!(
            "Compacted {} in {:.3}s: {:.2} MiB -> {:.2} MiB (reclaimed {:.2} MiB)",
            target_out.display(),
            compact_start.elapsed().as_secs_f64(),
            mib(before_bytes),
            mib(after_bytes),
            mib(saved)
        );
    }
    Ok(())
}

fn cmd_debloat_extracted(cfg: &DebloatArgs) -> Result<()> {
    let scan_start = Instant::now();
    let (workspace, targets) = scan_extracted_targets(&cfg.image_path)?;
    let scan_elapsed = scan_start.elapsed();

    if cfg.list_only {
        println!(
            "{} ({} APKs/apps scanned in {:.3}s, sorted by size)",
            cfg.image_path.display(),
            targets.len(),
            scan_elapsed.as_secs_f64()
        );
        for t in &targets {
            let label = if !t.app_label.is_empty() && !t.package_name.is_empty() {
                format!("{} ({})", t.app_label, t.package_name)
            } else if !t.package_name.is_empty() {
                t.package_name.clone()
            } else {
                t.entry_name.clone()
            };
            println!(
                "  {:>7.2} MiB  [{}]  {}  {}{}",
                mib(t.logical_bytes),
                t.partition,
                label,
                t.path,
                if t.is_dir { "/" } else { "" }
            );
        }
        return Ok(());
    }

    let selected_indices = if !cfg.remove.is_empty() {
        let mut chosen = Vec::new();
        for wanted in &cfg.remove {
            let matches: Vec<usize> = targets
                .iter()
                .enumerate()
                .filter_map(|(i, t)| matches_target_query(t, wanted).then_some(i))
                .collect();
            if matches.is_empty() {
                return Err(Error::PartitionNotFound(wanted.clone()));
            }
            for i in matches {
                if !chosen.contains(&i) {
                    chosen.push(i);
                }
            }
        }
        chosen
    } else {
        match select_targets_interactive(&cfg.image_path, &targets)? {
            Some(list) => list,
            None => {
                println!("Cancelled — no changes made.");
                return Ok(());
            }
        }
    };

    if selected_indices.is_empty() {
        println!("Nothing selected — no changes made.");
        return Ok(());
    }

    let report = apply_extracted_debloat(&workspace, &targets, &selected_indices)?;
    println!(
        "Debloated {} app(s) in {:.3}s | Saved: {:.2} MiB",
        report.removed_apps.len(),
        report.elapsed.as_secs_f64(),
        mib(report.saved_bytes)
    );
    println!("  Backup saved: {}", report.backup_dir.display());
    for app in &report.removed_apps {
        println!("  - {app}");
    }
    Ok(())
}

fn cmd_dump(cfg: DumpArgs) -> Result<()> {
    if is_empty_or_zero_image(&cfg.image_path) {
        tracing::warn!(
            image = %cfg.image_path.display(),
            "skipping empty/all-zero partition image"
        );
        println!(
            "Skipping empty/all-zero partition: {} (no EROFS filesystem)",
            cfg.image_path.display()
        );
        return Ok(());
    }
    let start = Instant::now();
    let img_stem = cfg
        .image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dumped");
    let out_dir = cfg.out_dir.unwrap_or_else(|| match cfg.image_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(format!("{img_stem}_dump")),
        _ => PathBuf::from(format!("{img_stem}_dump")),
    });

    let is_ext4 = is_ext4_image(&cfg.image_path);
    for path in &cfg.paths {
        let extracted = if is_ext4 {
            dump_ext4_path(&cfg.image_path, path, &out_dir)?
        } else {
            dump_erofs_path(&cfg.image_path, path, &out_dir)?
        };
        println!("  {} -> {}", path, extracted.display());
    }
    println!(
        "Dumped {} path(s) from {} in {:.3}s",
        cfg.paths.len(),
        cfg.image_path.display(),
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn parse_dump_args(args: &[String]) -> Result<DumpArgs> {
    let mut image_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut paths = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_dir = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if image_path.is_none() {
                    image_path = Some(PathBuf::from(positional));
                } else {
                    paths.push(positional.to_string());
                }
            }
        }
        i += 1;
    }

    let image_path = image_path
        .ok_or_else(|| Error::InvalidFormat("missing path to EROFS image".into()))?;
    if paths.is_empty() {
        return Err(Error::InvalidFormat(
            "missing file/directory path(s) to dump".into(),
        ));
    }

    Ok(DumpArgs {
        image_path,
        paths,
        out_dir,
    })
}

fn cmd_restore(cfg: RestoreArgs) -> Result<()> {
    if is_ext4_image(&cfg.image_path) {
        return Err(Error::InvalidFormat(format!(
            "{} is an ext4 image; restore supports EROFS images only",
            cfg.image_path.display()
        )));
    }
    let config_path = cfg
        .config_path
        .unwrap_or_else(|| DebloatConfig::default_path_for(&cfg.image_path));

    if cfg.list_only {
        let tracker = DebloatConfig::from_json_file(&config_path)?;
        println!(
            "{} ({} removed app(s) tracked in {})",
            cfg.image_path.display(),
            tracker.removed.len(),
            config_path.display()
        );
        for r in &tracker.removed {
            println!(
                "  {:>7.2} MiB disk  {:>7.2} MiB logical  nid={:<10} {}",
                mib(r.disk_bytes),
                mib(r.logical_bytes),
                r.nid,
                r.path
            );
        }
        return Ok(());
    }

    let in_place = cfg.out_path.is_none();
    let out_path = cfg.out_path.unwrap_or_else(|| cfg.image_path.clone());

    let report = apply_surgical_restore(
        &cfg.image_path,
        &out_path,
        &config_path,
        in_place,
        &cfg.apps,
    )?;

    println!(
        "Restored {} in {:.3}s",
        report.out_path.display(),
        report.elapsed.as_secs_f64()
    );
    println!(
        "  Restored {} app(s) ({} inodes) | Remaining removed in tracker: {}",
        report.restored_apps.len(),
        report.restored_inodes,
        report.remaining_removed
    );
    for app in &report.restored_apps {
        println!("  + {app}");
    }
    Ok(())
}

fn parse_debloat_args(args: &[String]) -> Result<DebloatArgs> {
    let mut image_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut punch_holes = false;
    let mut compact = false;
    let mut compressor: Option<String> = None;
    let mut list_only = false;
    let mut remove = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_path = Some(PathBuf::from(val));
            }
            "-c" | "--config" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --config".into()))?;
                config_path = Some(PathBuf::from(val));
            }
            "-r" | "--remove" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --remove".into()))?;
                remove.push(val.clone());
            }
            "-z" | "--compressor" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --compressor".into()))?;
                compressor = Some(val.clone());
            }
            "--punch-holes" => punch_holes = true,
            "--compact" => compact = true,
            "--list" => list_only = true,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if image_path.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                image_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let image_path = image_path
        .ok_or_else(|| Error::InvalidFormat("missing path to EROFS image".into()))?;

    Ok(DebloatArgs {
        image_path,
        out_path,
        config_path,
        punch_holes,
        compact,
        compressor,
        list_only,
        remove,
    })
}

fn parse_restore_args(args: &[String]) -> Result<RestoreArgs> {
    let mut image_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut list_only = false;
    let mut apps = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_path = Some(PathBuf::from(val));
            }
            "-c" | "--config" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --config".into()))?;
                config_path = Some(PathBuf::from(val));
            }
            "-a" | "--app" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --app".into()))?;
                apps.push(val.clone());
            }
            "--list" => list_only = true,
            "--all" => apps.clear(),
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if image_path.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                image_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let image_path = image_path
        .ok_or_else(|| Error::InvalidFormat("missing path to EROFS image".into()))?;

    Ok(RestoreArgs {
        image_path,
        out_path,
        config_path,
        list_only,
        apps,
    })
}

fn cmd_prop(cfg: PropArgs) -> Result<()> {
    if cfg.image_path.extension().and_then(|e| e.to_str()) == Some("prop")
        && !is_erofs_image(&cfg.image_path)
    {
        return cmd_prop_plain_file(&cfg);
    }
    if is_ext4_image(&cfg.image_path) {
        return Err(Error::InvalidFormat(format!(
            "{} is an ext4 image; prop supports EROFS images or plain .prop files",
            cfg.image_path.display()
        )));
    }
    if is_empty_or_zero_image(&cfg.image_path) {
        tracing::warn!(
            image = %cfg.image_path.display(),
            "skipping empty/all-zero partition image"
        );
        println!(
            "Skipping empty/all-zero partition: {} (no EROFS filesystem)",
            cfg.image_path.display()
        );
        return Ok(());
    }
    let scan_start = Instant::now();
    let (_sb, props) = scan_prop_files(&cfg.image_path)?;
    let scan_ms = scan_start.elapsed().as_secs_f64() * 1000.0;

    if props.is_empty() {
        return Err(Error::InvalidFormat(format!(
            "no .prop files found in {}",
            cfg.image_path.display()
        )));
    }

    if cfg.list_only {
        println!(
            "{} ({} .prop file(s) scanned in {:.1} ms)",
            cfg.image_path.display(),
            props.len(),
            scan_ms
        );
        for p in &props {
            println!(
                "  {:<40} nid={:<10} layout={} size={} bytes",
                p.path, p.nid, p.layout, p.size
            );
        }
        return Ok(());
    }

    let selected = if let Some(ref wanted) = cfg.prop_file {
        props
            .iter()
            .find(|p| p.path == *wanted || p.path.ends_with(wanted.as_str()))
            .ok_or_else(|| Error::PartitionNotFound(wanted.clone()))?
    } else if props.len() == 1 {
        &props[0]
    } else {
        props
            .iter()
            .find(|p| p.path == "/etc/build.prop" || p.path == "/build.prop")
            .unwrap_or(&props[0])
    };

    let content = read_prop_content(&cfg.image_path, selected)?;

    let has_query = cfg.dump || !cfg.find.is_empty() || !cfg.get.is_empty();
    let has_edits = !cfg.sets.is_empty() || !cfg.appends.is_empty() || !cfg.removes.is_empty();

    if cfg.dump {
        print!("{content}");
    }

    for key in &cfg.get {
        if let Some(val) = get_prop_value(&content, key) {
            println!("{val}");
        } else {
            return Err(Error::PartitionNotFound(format!("property key '{key}'")));
        }
    }

    for pattern in &cfg.find {
        let hits = find_prop_lines(&content, pattern);
        println!(
            "{} ({} match(es) for '{pattern}' in {})",
            cfg.image_path.display(),
            hits.len(),
            selected.path
        );
        for (line_no, line) in hits {
            println!("  {line_no:>4}: {line}");
        }
    }

    if has_query && !has_edits && !cfg.interactive {
        return Ok(());
    }

    let new_content = if has_edits {
        let (updated, changes) =
            apply_prop_edits(&content, &cfg.sets, &cfg.appends, &cfg.removes);
        if changes == 0 {
            println!("No changes made to {}.", selected.path);
            return Ok(());
        }
        updated
    } else {
        match edit_interactive(&selected.path, &content)? {
            Some(updated) => updated,
            None => {
                println!("No changes made to {}.", selected.path);
                return Ok(());
            }
        }
    };

    let in_place = cfg.out_path.is_none();
    let out_path = cfg.out_path.unwrap_or_else(|| cfg.image_path.clone());

    let report = write_prop_surgical(
        &cfg.image_path,
        &out_path,
        in_place,
        selected,
        &new_content,
    )?;

    println!(
        "Updated {} in {} ({} -> {} bytes, blkaddr={}) in {:.3}s",
        report.prop_path,
        report.out_path.display(),
        report.old_size,
        report.new_size,
        report.new_blkaddr,
        report.elapsed.as_secs_f64()
    );
    Ok(())
}

fn parse_prop_args(args: &[String]) -> Result<PropArgs> {
    let mut image_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut prop_file: Option<String> = None;
    let mut list_only = false;
    let mut dump = false;
    let mut interactive = false;
    let mut find = Vec::new();
    let mut get = Vec::new();
    let mut sets = Vec::new();
    let mut appends = Vec::new();
    let mut removes = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_path = Some(PathBuf::from(val));
            }
            "-f" | "--file" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --file".into()))?;
                prop_file = Some(val.clone());
            }
            "--find" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --find".into()))?;
                find.push(val.clone());
            }
            "--get" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --get".into()))?;
                get.push(val.clone());
            }
            "--set" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --set".into()))?;
                sets.push(val.clone());
            }
            "--append" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --append".into()))?;
                appends.push(val.clone());
            }
            "--remove" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --remove".into()))?;
                removes.push(val.clone());
            }
            "--list" => list_only = true,
            "--dump" => dump = true,
            "-i" | "--edit" => interactive = true,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if image_path.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                image_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let image_path = image_path
        .ok_or_else(|| Error::InvalidFormat("missing path to EROFS image".into()))?;

    Ok(PropArgs {
        image_path,
        out_path,
        prop_file,
        list_only,
        dump,
        interactive,
        find,
        get,
        sets,
        appends,
        removes,
    })
}

fn cmd_merge(cfg: MergeArgs) -> Result<()> {
    if cfg.target.is_file() && is_ext4_image(&cfg.target) {
        return Err(Error::InvalidFormat(format!(
            "{} is an ext4 image; unpack it first before merging",
            cfg.target.display()
        )));
    }
    let target_is_img = cfg.target.is_file() && is_erofs_image(&cfg.target);
    let (rootfs_dir, meta_path, workspace, name) = if target_is_img {
        let stem = cfg
            .target
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("system")
            .to_string();
        let ws = cfg
            .target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let rdir = ws.join("extracted").join(&stem);
        let mpath = ws.join("config").join(&stem).join("meta.json");
        if !mpath.is_file() || !rdir.is_dir() {
            let unpack_report = unpack_erofs(&cfg.target, &rdir, &mpath)?;
            println!(
                "Unpacked target {} ({} entries) in {:.3}s -> {} (meta: {})",
                unpack_report.image_path.display(),
                unpack_report.entry_count,
                unpack_report.elapsed.as_secs_f64(),
                unpack_report.out_dir.display(),
                mpath.display()
            );
        }
        (rdir, mpath, ws, stem)
    } else {
        resolve_extracted_paths(&cfg.target)
    };
    let merge_cfg_path = workspace.join("config").join(&name).join("merge.json");

    let opts = MergeOptions {
        partitions: cfg.partitions,
        dry_run: cfg.dry_run,
        prop_strategy: cfg.prop_strategy,
    };
    let report = merge_partitions(&rootfs_dir, &meta_path, &merge_cfg_path, &cfg.src, &opts)?;

    let action = if report.dry_run {
        "Would merge"
    } else {
        "Merged"
    };
    println!(
        "{action} {} partition(s) into {} in {:.3}s",
        report.merged.len(),
        report.target_dir.display(),
        report.elapsed.as_secs_f64()
    );
    for m in &report.merged {
        println!(
            "  {:<18} {:>5} entries  props: +{} imported, {} kept, {} overridden",
            m.mount_dir,
            m.entries_merged,
            m.props_imported,
            m.props_skipped_conflict,
            m.props_overridden
        );
    }
    if let Some(bp) = &report.build_prop_path {
        println!("  build.prop: {}", bp.display());
    }

    if cfg.repack && !cfg.dry_run {
        let out_path = cfg
            .out_img
            .unwrap_or_else(|| workspace.join(format!("{name}.img")));
        let use_lz4 =
            matches!(cfg.compressor.as_deref(), Some(c) if c != "none" && c != "pure");
        let repack_opts = RepackOptions {
            out_path,
            jobs: auto_jobs(),
            compressor: cfg.compressor,
            auto_selinux: true,
        };
        let repack_report = if use_lz4 {
            repack_erofs_lz4_pure(&rootfs_dir, &meta_path, &repack_opts)?
        } else {
            repack_erofs_pure(&rootfs_dir, &meta_path, &repack_opts)?
        };
        let mode_label = if use_lz4 {
            "pure-rust lz4"
        } else {
            "pure-rust"
        };
        println!(
            "Repacked ({mode_label}) {} ({:.2} MiB) in {:.3}s  [preserved={}, added={}, removed={}]",
            repack_report.out_path.display(),
            mib(repack_report.size_bytes),
            repack_report.elapsed.as_secs_f64(),
            repack_report.preserved_entries,
            repack_report.added_entries,
            repack_report.removed_entries
        );
    }

    Ok(())
}

/// Resolve `<workspace>/extracted/<stem>` + `<workspace>/config/<stem>/meta.json` from a directory path.
fn resolve_extracted_paths(dir: &Path) -> (PathBuf, PathBuf, PathBuf, String) {
    let name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("partition")
        .to_string();
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let workspace = if parent.file_name().and_then(|s| s.to_str()) == Some("extracted") {
        parent
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        parent.to_path_buf()
    };
    let meta_path = workspace.join("config").join(&name).join("meta.json");
    (dir.to_path_buf(), meta_path, workspace, name)
}

fn parse_merge_args(args: &[String]) -> Result<MergeArgs> {
    let mut target: Option<PathBuf> = None;
    let mut src: Option<PathBuf> = None;
    let mut partitions = Vec::new();
    let mut dry_run = false;
    let mut prop_strategy = PropStrategy::Keep;
    let mut repack = false;
    let mut out_img: Option<PathBuf> = None;
    let mut compressor: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-p" | "--partition" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --partition".into()))?;
                partitions.push(val.clone());
            }
            "--prop-strategy" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::InvalidFormat("missing value for --prop-strategy".into())
                })?;
                prop_strategy = match val.as_str() {
                    "keep" => PropStrategy::Keep,
                    "override" => PropStrategy::Override,
                    other => {
                        return Err(Error::InvalidFormat(format!(
                            "invalid --prop-strategy '{other}' (expected 'keep' or 'override')"
                        )));
                    }
                };
            }
            "-o" | "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_img = Some(PathBuf::from(val));
            }
            "-z" | "--compressor" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --compressor".into()))?;
                compressor = Some(val.clone());
            }
            "--dry-run" => dry_run = true,
            "--repack" => repack = true,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if target.is_none() {
                    target = Some(PathBuf::from(positional));
                } else if src.is_none() {
                    src = Some(PathBuf::from(positional));
                } else {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| {
        Error::InvalidFormat("missing target system directory or .img path".into())
    })?;
    let src = src.ok_or_else(|| {
        Error::InvalidFormat("missing source directory or .img path to merge".into())
    })?;

    Ok(MergeArgs {
        target,
        src,
        partitions,
        dry_run,
        prop_strategy,
        repack,
        out_img,
        compressor,
    })
}

fn cmd_adb(args: &[String]) -> Result<()> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(Error::InvalidFormat(
            "missing adb subcommand (status|mount|unmount|restart|resetprop|avc|logcat|tombstone|ui|launcher|sepolicy|audit)".into(),
        ));
    };
    match sub {
        "status" => {
            let s = device_status()?;
            println!("id:      {}", s.id_line);
            println!("product: {} ({})", s.product_device, s.product_model);
            println!("vendor:  {} ({})", s.vendor_device, s.vendor_model);
            println!("backlight: {}/{}", s.backlight_current, s.backlight_max);
            Ok(())
        }
        "mount" => {
            let local = args
                .get(1)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker adb mount <local> <remote>".into()))?;
            let remote = args
                .get(2)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker adb mount <local> <remote>".into()))?;
            bind_mount_file(Path::new(local), remote)?;
            println!("Mounted {local} -> {remote}");
            Ok(())
        }
        "unmount" => {
            let remote = args
                .get(1)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker adb unmount <remote>".into()))?;
            unmount_file(remote)?;
            println!("Unmounted {remote}");
            Ok(())
        }
        "restart" => {
            let restart_lights = args[1..].iter().any(|a| a == "--lights");
            let elapsed = restart_framework(restart_lights, 60)?;
            println!("Framework ready in {:.1}s", elapsed.as_secs_f64());
            Ok(())
        }
        "resetprop" => {
            let pairs = &args[1..];
            reset_props(pairs)?;
            println!("Applied {} prop(s) via resetprop", pairs.len());
            Ok(())
        }
        "avc" => {
            let mut filter: Option<String> = None;
            let mut tail = 0usize;
            let mut raw = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--filter" | "-f" => {
                        i += 1;
                        filter = Some(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --filter".into()))?
                                .clone(),
                        );
                    }
                    "--tail" | "-n" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| Error::InvalidFormat("missing value for --tail".into()))?;
                        tail = v
                            .parse()
                            .map_err(|_| Error::InvalidFormat(format!("invalid --tail '{v}'")))?;
                    }
                    "--raw" => raw = true,
                    other => return Err(Error::InvalidFormat(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            let entries = fetch_avc_denials(filter.as_deref(), tail)?;
            if entries.is_empty() {
                println!("No matching avc: denied entries in dmesg.");
                return Ok(());
            }
            for e in &entries {
                if raw {
                    println!("[x{}] {}", e.count, e.raw);
                } else {
                    let app = if e.app.is_empty() { &e.comm } else { &e.app };
                    println!(
                        "[x{:>3}] {{{}}} {} -> {} ({}) name={} app={}",
                        e.count, e.perms, e.scontext, e.tcontext, e.tclass, e.name, app
                    );
                }
            }
            Ok(())
        }
        "logcat" => {
            let mut pkg: Option<String> = None;
            let mut grep: Option<String> = None;
            let mut tail = 80usize;
            let mut clear = false;
            let mut raw = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--pkg" | "-p" => {
                        i += 1;
                        pkg = Some(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --pkg".into()))?
                                .clone(),
                        );
                    }
                    "--grep" | "-g" => {
                        i += 1;
                        grep = Some(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --grep".into()))?
                                .clone(),
                        );
                    }
                    "--tail" | "-n" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| Error::InvalidFormat("missing value for --tail".into()))?;
                        tail = v
                            .parse()
                            .map_err(|_| Error::InvalidFormat(format!("invalid --tail '{v}'")))?;
                    }
                    "--clear" | "-c" => clear = true,
                    "--raw" => raw = true,
                    other => return Err(Error::InvalidFormat(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            let lines = fetch_logcat(pkg.as_deref(), grep.as_deref(), tail, clear, raw)?;
            if clear && pkg.is_none() && grep.is_none() {
                println!("Cleared logcat buffer.");
                return Ok(());
            }
            for line in &lines {
                println!("{line}");
            }
            Ok(())
        }
        "tombstone" => {
            let mut list_only = false;
            let mut grep: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--list" => list_only = true,
                    "--grep" | "-g" => {
                        i += 1;
                        grep = Some(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --grep".into()))?
                                .clone(),
                        );
                    }
                    other => return Err(Error::InvalidFormat(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            for line in inspect_tombstones(list_only, grep.as_deref())? {
                println!("{line}");
            }
            Ok(())
        }
        "ui" => {
            let mut grep: Option<String> = None;
            let mut save: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--grep" | "-g" => {
                        i += 1;
                        grep = Some(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --grep".into()))?
                                .clone(),
                        );
                    }
                    "--save" | "-o" => {
                        i += 1;
                        save = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --save".into()))?,
                        ));
                    }
                    other => return Err(Error::InvalidFormat(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            let nodes = dump_ui(grep.as_deref(), save.as_deref())?;
            for n in &nodes {
                println!(
                    "{} text={:?} desc={:?} id={}",
                    n.bounds, n.text, n.content_desc, n.resource_id
                );
            }
            Ok(())
        }
        "launcher" => {
            let reset = args[1..].iter().any(|a| a == "--reset-state");
            let no_backup = args[1..].iter().any(|a| a == "--no-backup");
            if reset {
                reset_launcher_state(!no_backup)?;
                println!("Reset HiLauncher launcher.db and mmkv.default (backup={})", !no_backup);
            }
            let st = launcher_status()?;
            println!("home_role:          {}", st.home_role);
            println!("resolved_home:      {}", st.resolved_home);
            println!("widgets.size:       {}", st.widget_count);
            if !st.ordered_screen_ids.is_empty() {
                println!("ordered_screen_ids: {}", st.ordered_screen_ids);
            }
            println!("launcher.db:\n{}", st.db_listing);
            println!("mmkv.default:\n{}", st.mmkv_listing);
            Ok(())
        }
        "audit" => {
            let mut markdown = false;
            let mut save: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--markdown" | "--md" => markdown = true,
                    "--save" | "-o" => {
                        i += 1;
                        save = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| Error::InvalidFormat("missing value for --save".into()))?,
                        ));
                    }
                    other => return Err(Error::InvalidFormat(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            let rows = run_device_audit()?;
            if let Some(dest) = save.as_deref() {
                let md = format_audit_markdown(&rows);
                fs::write(dest, md)?;
                println!("Saved audit report -> {}", dest.display());
            } else if markdown {
                print!("{}", format_audit_markdown(&rows));
            } else {
                for r in &rows {
                    println!("  [{:<4}] {:<12} {}", r.status, r.category, r.detail);
                }
            }
            Ok(())
        }
        "sepolicy" => {
            let mut rules = Vec::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--file" | "-f" => {
                        i += 1;
                        let p = args
                            .get(i)
                            .ok_or_else(|| Error::InvalidFormat("missing value for --file".into()))?;
                        let text = fs::read_to_string(p)?;
                        for line in text.lines() {
                            rules.push(line.to_string());
                        }
                    }
                    other => rules.push(other.to_string()),
                }
                i += 1;
            }
            let n = apply_sepolicy(&rules)?;
            println!("Applied {n} live sepolicy rule(s) via ksud");
            Ok(())
        }
        other => Err(Error::InvalidFormat(format!(
            "unknown adb subcommand '{other}' (expected status|mount|unmount|restart|resetprop|avc|logcat|tombstone|ui|launcher|sepolicy|audit)"
        ))),
    }
}

fn cmd_prop_plain_file(cfg: &PropArgs) -> Result<()> {
    let label = cfg.image_path.display().to_string();
    if cfg.list_only {
        println!("{label}");
        return Ok(());
    }
    let content = fs::read_to_string(&cfg.image_path)?;
    if cfg.dump {
        print!("{content}");
        return Ok(());
    }
    let has_queries = !cfg.find.is_empty() || !cfg.get.is_empty();
    let has_edits = !cfg.sets.is_empty() || !cfg.appends.is_empty() || !cfg.removes.is_empty();
    if has_queries {
        for q in &cfg.find {
            for (ln, line) in find_prop_lines(&content, q) {
                println!("{label}:{ln}:{line}");
            }
        }
        for k in &cfg.get {
            match get_prop_value(&content, k) {
                Some(v) => println!("{v}"),
                None => return Err(Error::PartitionNotFound(k.clone())),
            }
        }
        if !has_edits && !cfg.interactive {
            return Ok(());
        }
    }
    let new_content = if has_edits {
        let (updated, _count) = apply_prop_edits(&content, &cfg.sets, &cfg.appends, &cfg.removes);
        if updated == content {
            println!("No changes made to {label}.");
            return Ok(());
        }
        updated
    } else {
        match edit_interactive(&label, &content)? {
            Some(c) => c,
            None => {
                println!("No changes made to {label}.");
                return Ok(());
            }
        }
    };
    let out_path = cfg.out_path.as_deref().unwrap_or(&cfg.image_path);
    fs::write(out_path, &new_content)?;
    println!("Updated {}", out_path.display());
    Ok(())
}

fn cmd_patch_cil(args: &[String]) -> Result<()> {
    let mut in_cil: Option<PathBuf> = None;
    let mut out_cil: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut mls_types = Vec::new();
    let mut dontaudit_lines = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out_cil = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?,
                ));
            }
            "--backup-dir" => {
                i += 1;
                backup_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| Error::InvalidFormat("missing value for --backup-dir".into()))?,
                ));
            }
            "--mlstrustedobject" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    Error::InvalidFormat("missing value for --mlstrustedobject".into())
                })?;
                for ty in v.split(',') {
                    if !ty.trim().is_empty() {
                        mls_types.push(ty.trim().to_string());
                    }
                }
            }
            "--dontaudit" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    Error::InvalidFormat("missing value for --dontaudit".into())
                })?;
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() == 4 {
                    dontaudit_lines.push(format!(
                        "(dontaudit {} {} ({} ({})))",
                        parts[0], parts[1], parts[2], parts[3]
                    ));
                } else {
                    dontaudit_lines.push(v.clone());
                }
            }
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if in_cil.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                in_cil = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let in_cil = in_cil.ok_or_else(|| {
        Error::InvalidFormat(
            "usage: opreker patch-cil <file.cil> [--mlstrustedobject t1,t2] [--dontaudit \"src tgt class perm\"] [-o <out.cil>] [--backup-dir <dir>]".into(),
        )
    })?;
    let out_cil = out_cil.unwrap_or_else(|| in_cil.clone());
    let mut cur_src = in_cil.as_path();

    if !mls_types.is_empty() {
        let report = patch_cil_mlstrustedobject(cur_src, &out_cil, &mls_types, backup_dir.as_deref())?;
        if report.added_types.is_empty() {
            println!("No mlstrustedobject changes needed.");
        } else {
            println!(
                "Patched {} (added to mlstrustedobject: {})",
                report.out_path.display(),
                report.added_types.join(", ")
            );
        }
        if let Some(bak) = report.backup_path {
            println!("  Backup: {}", bak.display());
        }
        cur_src = out_cil.as_path();
    }

    if !dontaudit_lines.is_empty() {
        let bak_dir = if mls_types.is_empty() { backup_dir.as_deref() } else { None };
        let report = patch_cil_append_lines(cur_src, &out_cil, &dontaudit_lines, bak_dir)?;
        if report.added_types.is_empty() {
            println!("No dontaudit changes needed.");
        } else {
            println!(
                "Patched {} (added {} dontaudit rule(s))",
                report.out_path.display(),
                report.added_types.len()
            );
            for l in &report.added_types {
                println!("  + {l}");
            }
        }
        if let Some(bak) = report.backup_path {
            println!("  Backup: {}", bak.display());
        }
    }

    if mls_types.is_empty() && dontaudit_lines.is_empty() {
        return Err(Error::InvalidFormat(
            "specify at least --mlstrustedobject or --dontaudit".into(),
        ));
    }
    Ok(())
}

fn cmd_apk_dump(args: &[String]) -> Result<()> {
    let mut apk: Option<PathBuf> = None;
    let mut inner_file: Option<String> = None;
    let mut filter: Option<String> = None;
    let mut show_strings = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "-f" => {
                i += 1;
                inner_file = Some(
                    args.get(i)
                        .ok_or_else(|| Error::InvalidFormat("missing value for --file".into()))?
                        .clone(),
                );
            }
            "--filter" | "-g" => {
                i += 1;
                filter = Some(
                    args.get(i)
                        .ok_or_else(|| Error::InvalidFormat("missing value for --filter".into()))?
                        .clone(),
                );
            }
            "--strings" => show_strings = true,
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if apk.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                apk = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let apk = apk.ok_or_else(|| {
        Error::InvalidFormat(
            "usage: opreker apk-dump <file.apk> [--file <xml>] [--strings [--filter <text>]]".into(),
        )
    })?;

    if let Some(xml_path) = inner_file {
        let tree = dump_apk_xmltree(&apk, &xml_path).ok_or_else(|| {
            Error::InvalidFormat(format!("failed to decode '{xml_path}' in {}", apk.display()))
        })?;
        print!("{tree}");
        return Ok(());
    }

    if show_strings || filter.is_some() {
        for (name, val) in dump_apk_strings(&apk, filter.as_deref()) {
            println!("string/{name} = {val:?}");
        }
        return Ok(());
    }

    if let Some((pkg, label)) = opreker::apk_meta::read_apk_badging(&apk) {
        println!("package: {pkg}");
        println!("label:   {label}");
    } else {
        return Err(Error::InvalidFormat(format!(
            "failed to read APK metadata from {}",
            apk.display()
        )));
    }
    Ok(())
}

fn cmd_diff(args: &[String]) -> Result<()> {
    let a = args
        .first()
        .ok_or_else(|| Error::InvalidFormat("usage: opreker diff <file_a> <file_b>".into()))?;
    let b = args
        .get(1)
        .ok_or_else(|| Error::InvalidFormat("usage: opreker diff <file_a> <file_b>".into()))?;
    let lines = diff_text_files(Path::new(a), Path::new(b))?;
    if lines.is_empty() {
        println!("Files are identical.");
    } else {
        for l in &lines {
            println!("{l}");
        }
    }
    Ok(())
}

fn cmd_scan(args: &[String]) -> Result<()> {
    let target = args
        .first()
        .ok_or_else(|| Error::InvalidFormat("usage: opreker scan <workspace_dir>".into()))?;
    let report = scan_workspace(Path::new(target))?;
    println!("Scanned {}", report.workspace.display());
    if let (Some(pd), Some(vd)) = (&report.product_device, &report.vendor_device) {
        println!("  identity: product={pd} | vendor={vd}");
    }
    if report.findings.is_empty() {
        println!("  No port-ROM mismatches detected.");
        return Ok(());
    }
    println!("  Findings ({}):", report.findings.len());
    for f in &report.findings {
        println!("    [{}] ({}) {}", f.severity, f.category, f.summary);
        println!("      {}", f.detail);
    }
    Ok(())
}

fn cmd_patch_apk(args: &[String]) -> Result<()> {
    let mut in_apk: Option<PathBuf> = None;
    let mut out_apk: Option<PathBuf> = None;
    let mut backup_dir: Option<PathBuf> = None;
    let mut remove_res = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --out".into()))?;
                out_apk = Some(PathBuf::from(v));
            }
            "--backup-dir" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --backup-dir".into()))?;
                backup_dir = Some(PathBuf::from(v));
            }
            "--remove-res" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --remove-res".into()))?;
                remove_res.push(v.clone());
            }
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if in_apk.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                in_apk = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let in_apk =
        in_apk.ok_or_else(|| Error::InvalidFormat("missing input APK path".into()))?;
    let out_apk = out_apk.unwrap_or_else(|| in_apk.clone());
    let report = patch_apk_remove_resources(&in_apk, &out_apk, &remove_res, backup_dir.as_deref())?;
    println!(
        "Patched {} (removed {} XML entries) in {:.3}s",
        report.out_apk.display(),
        report.removed_count,
        report.elapsed.as_secs_f64()
    );
    if let Some(bak) = report.backup_path {
        println!("  Backup: {}", bak.display());
    }
    Ok(())
}

fn cmd_test_brightness(args: &[String]) -> Result<()> {
    let mut steps = vec![5u32, 10, 25, 51, 77, 102, 128, 192, 255];
    let mut settle_ms = 450u64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--steps" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --steps".into()))?;
                steps = v
                    .split(',')
                    .map(|s| {
                        s.trim()
                            .parse::<u32>()
                            .map_err(|_| Error::InvalidFormat(format!("invalid step '{s}'")))
                    })
                    .collect::<Result<Vec<_>>>()?;
            }
            "--settle-ms" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --settle-ms".into()))?;
                settle_ms = v
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidFormat(format!("invalid --settle-ms '{v}'")))?;
            }
            flag => return Err(Error::InvalidFormat(format!("unknown flag: {flag}"))),
        }
        i += 1;
    }

    let (max_hw, samples) = run_brightness_test(&steps, settle_ms)?;
    println!("Live brightness sweep (max_brightness={max_hw}):");
    let mut failures = 0usize;
    for s in &samples {
        let hw = s
            .hw_brightness
            .map(|v| format!("{v:>3}/{max_hw}"))
            .unwrap_or_else(|| "n/a".into());
        let fl = s
            .float_brightness
            .map(|v| format!("{v:.4}"))
            .unwrap_or_else(|| "n/a".into());
        let status = if s.ok { "PASS" } else { failures += 1; "FAIL" };
        let delta = s
            .delta_pct
            .map(|d| format!("{d:.1}%"))
            .unwrap_or_else(|| "n/a".into());
        println!(
            "  set={:>3} ({:>3}%)  hw={hw}  float={fl}  delta={delta:<6} [{status}]",
            s.requested,
            s.requested * 100 / 255
        );
    }
    if failures > 0 {
        println!("Result: {failures} step(s) deviated >5% from linear 1:1 scaling.");
    } else {
        println!("Result: ALL steps matched linear 1:1 scaling.");
    }
    Ok(())
}

fn cmd_test_fp() -> Result<()> {
    let s = run_fp_test()?;
    println!("Live fingerprint / biometric status:");
    println!(
        "  ro.fingerprint_support         = {}",
        s.fp_support_prop
    );
    println!(
        "  ro.optical_fingerprint_support = {}",
        s.optical_prop
    );
    println!(
        "  ro.local_highlight_support     = {}",
        s.local_highlight_prop
    );
    println!("  scheduler                      = {}", s.scheduler_type);
    println!("  hal_deaths                     = {}", s.hal_deaths);
    if !s.biometric_sensors.is_empty() {
        println!("  biometric sensors:");
        for line in s.biometric_sensors.lines() {
            println!("    {}", line.trim());
        }
    }
    if !s.hal_process.is_empty() {
        println!("  processes:");
        for line in s.hal_process.lines() {
            println!("    {line}");
        }
    }
    Ok(())
}

fn cmd_archive_fix(args: &[String]) -> Result<()> {
    let mut workspace: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut stock = Vec::new();
    let mut edited = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stock" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --stock".into()))?;
                stock.push(PathBuf::from(v));
            }
            "--edited" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --edited".into()))?;
                edited.push(PathBuf::from(v));
            }
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if workspace.is_none() {
                    workspace = Some(PathBuf::from(positional));
                } else if name.is_none() {
                    name = Some(positional.to_string());
                } else {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
            }
        }
        i += 1;
    }

    let workspace = workspace.ok_or_else(|| {
        Error::InvalidFormat(
            "usage: opreker archive-fix <workspace> <name> --stock <file>... --edited <file>..."
                .into(),
        )
    })?;
    let name = name.ok_or_else(|| {
        Error::InvalidFormat(
            "usage: opreker archive-fix <workspace> <name> --stock <file>... --edited <file>..."
                .into(),
        )
    })?;

    let report = archive_fix(&workspace, &name, &stock, &edited)?;
    println!(
        "Archived fix '{name}' -> {} (stock={}, edited={})",
        report.archive_dir.display(),
        report.stock_copied,
        report.edited_copied
    );
    println!("  5W+1H doc: {}", report.doc_path.display());
    Ok(())
}

fn cmd_strings(args: &[String]) -> Result<()> {
    let mut file_path: Option<PathBuf> = None;
    let mut pattern: Option<String> = None;
    let mut max_hits = 100usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing value for --max".into()))?;
                max_hits = v
                    .parse::<usize>()
                    .map_err(|_| Error::InvalidFormat(format!("invalid --max '{v}'")))?;
            }
            flag if flag.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown flag: {flag}")));
            }
            positional => {
                if file_path.is_none() {
                    file_path = Some(PathBuf::from(positional));
                } else if pattern.is_none() {
                    pattern = Some(positional.to_string());
                } else {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
            }
        }
        i += 1;
    }

    let file_path = file_path
        .ok_or_else(|| Error::InvalidFormat("usage: opreker strings <file> <pattern>".into()))?;
    let pattern = pattern
        .ok_or_else(|| Error::InvalidFormat("usage: opreker strings <file> <pattern>".into()))?;

    let hits = grep_ascii_strings(&file_path, &pattern, max_hits)?;
    for h in &hits {
        println!("{h}");
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::InvalidFormat("usage: opreker fsck <image.img>...".into()));
    }
    for a in args {
        let p = Path::new(a);
        if is_ext4_image(p) {
            return Err(Error::InvalidFormat(format!(
                "{} is an ext4 image; fsck supports EROFS images only",
                p.display()
            )));
        }
        let rep = opreker::erofs_fsck::fsck_erofs(p)?;
        println!(
            "OK {} (blocks={}, bsz={}, inodes={}, files={}, dirs={}, sb_csum={}) in {:.3}s",
            rep.path.display(),
            rep.blocks,
            rep.block_size,
            rep.inodes_checked,
            rep.files_checked,
            rep.dirs_checked,
            match rep.sb_checksum_ok {
                Some(true) => "ok",
                Some(false) => "bad",
                None => "disabled",
            },
            rep.elapsed.as_secs_f64()
        );
    }
    Ok(())
}

fn cmd_abx2xml(args: &[String]) -> Result<()> {
    let (inp, out) = parse_io_pair(args, "abx2xml")?;
    let bytes = fs::read(&inp)?;
    let xml = opreker::abx::abx_to_xml(&bytes)?;
    match out {
        Some(p) => fs::write(p, xml)?,
        None => print!("{xml}"),
    }
    Ok(())
}

fn cmd_xml2abx(args: &[String]) -> Result<()> {
    let (inp, out) = parse_io_pair(args, "xml2abx")?;
    let xml = fs::read_to_string(&inp)?;
    let abx = opreker::abx::xml_to_abx(&xml)?;
    let dest = out.ok_or_else(|| Error::InvalidFormat("xml2abx requires -o <out.xml>".into()))?;
    fs::write(dest, abx)?;
    Ok(())
}

fn cmd_unzip_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::InvalidFormat(
            "usage: opreker unzip <archive> [-l | <entry>... -o <dir>]".into(),
        ));
    }
    let archive = PathBuf::from(&args[0]);
    let mut list_only = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut entries = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-l" | "--list" => list_only = true,
            "-o" | "--out" => {
                i += 1;
                out_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| Error::InvalidFormat("missing -o value".into()))?,
                ));
            }
            other => entries.push(other.to_string()),
        }
        i += 1;
    }
    opreker::fs_utils::cmd_unzip(&archive, list_only, &entries, out_dir.as_deref())
}

fn cmd_file_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::InvalidFormat("usage: opreker file <path>...".into()));
    }
    for a in args {
        println!("{a}: {}", opreker::fs_utils::identify_file(Path::new(a))?);
    }
    Ok(())
}

fn cmd_hash_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::InvalidFormat("usage: opreker hash <path>...".into()));
    }
    for a in args {
        println!("{}  {a}", opreker::fs_utils::sha256_file_hex(Path::new(a))?);
    }
    Ok(())
}

fn cmd_grep_cli(args: &[String]) -> Result<()> {
    let mut ignore_case = false;
    let mut pos = Vec::new();
    for a in args {
        if a == "-i" || a == "--ignore-case" {
            ignore_case = true;
        } else {
            pos.push(a.clone());
        }
    }
    if pos.len() < 2 {
        return Err(Error::InvalidFormat("usage: opreker grep [-i] <pattern> <path>...".into()));
    }
    let pattern = &pos[0];
    let paths: Vec<PathBuf> = pos[1..].iter().map(PathBuf::from).collect();
    let _ = opreker::fs_utils::grep_paths(pattern, &paths, ignore_case)?;
    Ok(())
}

fn cmd_find_cli(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::InvalidFormat(
            "usage: opreker find <dir> [--name <substr>] [--max-depth <n>]".into(),
        ));
    }
    let root = PathBuf::from(&args[0]);
    let mut name_filter: Option<String> = None;
    let mut max_depth: Option<usize> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                name_filter = args.get(i).cloned();
            }
            "--max-depth" => {
                i += 1;
                max_depth = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok());
            }
            _ => {}
        }
        i += 1;
    }
    opreker::fs_utils::find_paths(&root, name_filter.as_deref(), max_depth)
}

fn cmd_zipalign_cli(args: &[String]) -> Result<()> {
    let mut page_align = false;
    let mut align = 4u64;
    let mut page_size = 4096u64;
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--page-align" => page_align = true,
            "-P" => {
                i += 1;
                page_size = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|kb| kb * 1024)
                    .ok_or_else(|| Error::InvalidFormat("invalid -P value".into()))?;
            }
            "-a" | "--align" => {
                i += 1;
                align = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| Error::InvalidFormat("invalid -a value".into()))?;
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }
    if pos.len() != 2 {
        return Err(Error::InvalidFormat(
            "usage: opreker zipalign [-p] [-P 4|16] [-a 4] <in.apk> <out.apk>".into(),
        ));
    }
    let count = opreker::apk_align::zipalign(
        Path::new(&pos[0]),
        Path::new(&pos[1]),
        align,
        page_align,
        page_size,
    )?;
    println!("Aligned {} ({count} entries padded) -> {}", pos[0], pos[1]);
    Ok(())
}

fn cmd_cert_info_cli(args: &[String]) -> Result<()> {
    let mut der_hex = false;
    let mut apk: Option<PathBuf> = None;
    for a in args {
        if a == "--der-hex" {
            der_hex = true;
        } else if apk.is_none() {
            apk = Some(PathBuf::from(a));
        }
    }
    let apk = apk.ok_or_else(|| Error::InvalidFormat("usage: opreker cert-info <file.apk> [--der-hex]".into()))?;
    let certs = opreker::apk_sign::extract_apk_certs(&apk)?;
    if certs.is_empty() {
        return Err(Error::InvalidFormat("no v2/v3 APK Signing Block certificates found".into()));
    }
    for c in certs {
        println!(
            "scheme={} id={:#x} der_len={} sha256={} java_hashcode={:08x}",
            c.scheme,
            c.block_id,
            c.der.len(),
            c.sha256_hex,
            c.java_hashcode
        );
        if der_hex {
            let mut h = String::with_capacity(c.der.len() * 2);
            for b in &c.der {
                h.push_str(&format!("{b:02x}"));
            }
            println!("der_hex={h}");
        }
    }
    Ok(())
}

fn cmd_dex_inject_cli(args: &[String]) -> Result<()> {
    let mut inp: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut replacements: Vec<(String, Vec<u8>)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--replace" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --replace <entry=file>".into()))?;
                let (entry, file_path) = spec
                    .split_once('=')
                    .ok_or_else(|| Error::InvalidFormat("expected --replace <entry=file>".into()))?;
                let data = fs::read(file_path)?;
                replacements.push((entry.to_string(), data));
            }
            "-o" | "--out" => {
                i += 1;
                out = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| Error::InvalidFormat("missing -o value".into()))?,
                ));
            }
            other if inp.is_none() => inp = Some(PathBuf::from(other)),
            other => return Err(Error::InvalidFormat(format!("unexpected arg '{other}'"))),
        }
        i += 1;
    }
    let inp = inp.ok_or_else(|| {
        Error::InvalidFormat("usage: opreker dex-inject <in.apk> --replace <entry=file>... -o <out.apk>".into())
    })?;
    let out = out.ok_or_else(|| Error::InvalidFormat("dex-inject requires -o <out.apk>".into()))?;
    opreker::apk_sign::inject_zip_entries(&inp, &out, &replacements, true)?;
    println!("Injected {} entry(s) into {}", replacements.len(), out.display());
    Ok(())
}

fn cmd_dex_cli(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        return Err(Error::InvalidFormat(
            "usage: opreker dex <list-classes|find-refs|class-info|verify> <file.apk|.jar|.dex> [arg]".into(),
        ));
    }
    let sub = args[0].as_str();
    let path = Path::new(&args[1]);
    let blobs = opreker::dex::load_dex_blobs(path)?;
    match sub {
        "verify" => {
            for (name, bytes) in &blobs {
                let dex = opreker::dex::DexFile::parse(name, bytes)?;
                let stored = dex.stored_checksum();
                let computed = dex.computed_checksum();
                let ok = stored == computed;
                println!(
                    "{} {name} (ver={}, classes={}, methods={}, adler32={computed:#010x}{})",
                    if ok { "OK" } else { "BAD" },
                    dex.version,
                    dex.class_defs.len(),
                    dex.method_ids.len(),
                    if ok {
                        String::new()
                    } else {
                        format!(" != stored {stored:#010x}")
                    }
                );
                if !ok {
                    return Err(Error::InvalidFormat(format!("DEX checksum mismatch in {name}")));
                }
            }
            Ok(())
        }
        "list-classes" => {
            let pat = args.get(2).map(String::as_str).unwrap_or("");
            for (name, bytes) in &blobs {
                let dex = opreker::dex::DexFile::parse(name, bytes)?;
                for cd in &dex.class_defs {
                    if let Some(desc) = dex.type_name(cd.class_idx) {
                        let cls = opreker::dex::DexFile::dotted_type(&desc);
                        if pat.is_empty() || cls.contains(pat) {
                            println!("{cls}");
                        }
                    }
                }
            }
            Ok(())
        }
        "class-info" => {
            let target = args
                .get(2)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker dex class-info <file> <class>".into()))?;
            for (name, bytes) in &blobs {
                let dex = opreker::dex::DexFile::parse(name, bytes)?;
                for cd in &dex.class_defs {
                    let Some(desc) = dex.type_name(cd.class_idx) else { continue };
                    let cls = opreker::dex::DexFile::dotted_type(&desc);
                    if &cls == target || cls.ends_with(target) {
                        println!("{cls} ({name}):");
                        for m in dex.class_methods(cd) {
                            println!(
                                "  {} {} (flags={:#x}, code_off={:#x})",
                                if m.is_direct { "direct" } else { "virtual" },
                                m.name,
                                m.access_flags,
                                m.code_off
                            );
                        }
                    }
                }
            }
            Ok(())
        }
        "find-refs" => {
            let query = args
                .get(2)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker dex find-refs <file> <string>".into()))?;
            for (name, bytes) in &blobs {
                let dex = opreker::dex::DexFile::parse(name, bytes)?;
                for (cls, method) in dex.find_string_refs(query) {
                    println!("{name}: {cls}.{method}");
                }
            }
            Ok(())
        }
        other => Err(Error::InvalidFormat(format!("unknown dex subcommand '{other}'"))),
    }
}

fn cmd_fastboot_cli(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("devices");
    match sub {
        "devices" => {
            for serial in opreker::fastboot::list_devices() {
                println!("{serial}\tfastboot");
            }
            Ok(())
        }
        "getvar" => {
            let name = args
                .get(1)
                .ok_or_else(|| Error::InvalidFormat("usage: opreker fastboot getvar <name|all>".into()))?;
            if name == "all" {
                for (k, v) in opreker::fastboot::getvar_all()? {
                    println!("{k}: {v}");
                }
            } else {
                println!("{name}: {}", opreker::fastboot::getvar(name)?);
            }
            Ok(())
        }
        "flash" => {
            if args.len() < 3 {
                return Err(Error::InvalidFormat(
                    "usage: opreker fastboot flash <partition> <image.img>".into(),
                ));
            }
            let out = opreker::fastboot::flash(&args[1], Path::new(&args[2]))?;
            if !out.trim().is_empty() {
                println!("{out}");
            }
            println!("Flashed {} -> {}", args[2], args[1]);
            Ok(())
        }
        "reboot" => {
            let target = args.get(1).map(String::as_str).unwrap_or("");
            let out = opreker::fastboot::reboot(target)?;
            if !out.trim().is_empty() {
                println!("{out}");
            }
            Ok(())
        }
        other => Err(Error::InvalidFormat(format!(
            "unknown fastboot subcommand '{other}' (expected devices|getvar|flash|reboot)"
        ))),
    }
}

fn cmd_pack_super_cli(args: &[String]) -> Result<()> {
    let mut device_size: Option<u64> = None;
    let mut super_name = "super".to_string();
    let mut metadata_max_size = 65536u32;
    let mut metadata_slots = 3u32;
    let mut virtual_ab = false;
    let mut sparse = false;
    let mut include_empty_b = false;
    let mut groups: Vec<(String, u64)> = Vec::new();
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--device-size" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --device-size value".into()))?;
                device_size = Some(opreker::lp_writer::parse_size_arg(v)?);
            }
            "--super-name" => {
                i += 1;
                super_name = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --super-name value".into()))?
                    .clone();
            }
            "--metadata-size" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --metadata-size value".into()))?;
                metadata_max_size = u32::try_from(opreker::lp_writer::parse_size_arg(v)?)
                    .map_err(|_| Error::InvalidFormat("--metadata-size exceeds u32 max".into()))?;
            }
            "--metadata-slots" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --metadata-slots value".into()))?;
                metadata_slots = v
                    .parse::<u32>()
                    .map_err(|_| Error::InvalidFormat("invalid --metadata-slots".into()))?;
            }
            "--group" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or_else(|| Error::InvalidFormat("missing --group <name:bytes>".into()))?;
                let (gname, gsz) = spec
                    .split_once(':')
                    .ok_or_else(|| Error::InvalidFormat("expected --group <name:bytes>".into()))?;
                groups.push((gname.to_string(), opreker::lp_writer::parse_size_arg(gsz)?));
            }
            "--virtual-ab" => virtual_ab = true,
            "--sparse" => sparse = true,
            "--include-empty-b" => include_empty_b = true,
            "-o" | "--out" | "--output" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| Error::InvalidFormat("missing -o value".into()))?,
                ));
            }
            other if other.starts_with('-') => {
                return Err(Error::InvalidFormat(format!("unknown pack-super flag '{other}'")));
            }
            other => inputs.push(PathBuf::from(other)),
        }
        i += 1;
    }

    let device_size = device_size.ok_or_else(|| {
        Error::InvalidFormat(
            "usage: opreker pack-super <dir|img...> --device-size <bytes|0xhex> [--group name:bytes] [--virtual-ab] [--include-empty-b] [--sparse] -o <super.img>".into(),
        )
    })?;
    let out_path = out_path.ok_or_else(|| Error::InvalidFormat("pack-super requires -o <super.img>".into()))?;

    // Expand directory inputs into sorted *.img files.
    let mut img_files = Vec::new();
    for inp in inputs {
        if inp.is_dir() {
            let mut found = Vec::new();
            for entry in fs::read_dir(&inp)? {
                let p = entry?.path();
                if p.extension().and_then(|e| e.to_str()) == Some("img")
                    && p.file_stem().and_then(|s| s.to_str()) != Some("super")
                    && (is_erofs_image(&p) || is_ext4_image(&p))
                {
                    found.push(p);
                }
            }
            found.sort();
            img_files.extend(found);
        } else {
            img_files.push(inp);
        }
    }
    if img_files.is_empty() {
        return Err(Error::InvalidFormat("no partition images provided to pack-super".into()));
    }

    let mut partitions = Vec::with_capacity(img_files.len());
    for img in img_files {
        let name = img
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| Error::InvalidFormat(format!("invalid image filename {}", img.display())))?
            .to_string();
        let group = if name.ends_with("_b") {
            "main_b".to_string()
        } else if name.ends_with("_a") || groups.is_empty() {
            "main_a".to_string()
        } else {
            groups[0].0.clone()
        };
        partitions.push(opreker::lp_writer::SuperPartSpec {
            name,
            group,
            image: Some(img),
            size_bytes: 0,
            readonly: true,
        });
    }

    let opts = opreker::lp_writer::PackSuperOptions {
        device_size,
        super_name,
        metadata_max_size,
        metadata_slots,
        virtual_ab,
        sparse,
        include_empty_b,
        groups,
        partitions,
        out_path,
    };
    let rep = opreker::lp_writer::pack_super(&opts)?;
    println!(
        "Packed {} ({:.2} MiB file, {:.2} MiB used, {} partitions, {} sparse chunks) in {:.3}s",
        rep.out_path.display(),
        mib(rep.out_file_bytes),
        mib(rep.used_bytes),
        rep.partition_count,
        rep.sparse_chunks,
        rep.elapsed.as_secs_f64()
    );
    Ok(())
}

fn parse_io_pair(args: &[String], name: &str) -> Result<(PathBuf, Option<PathBuf>)> {
    let mut inp: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" || args[i] == "--out" {
            i += 1;
            out = Some(PathBuf::from(
                args.get(i).ok_or_else(|| Error::InvalidFormat("missing -o value".into()))?,
            ));
        } else if inp.is_none() {
            inp = Some(PathBuf::from(&args[i]));
        }
        i += 1;
    }
    let inp = inp.ok_or_else(|| Error::InvalidFormat(format!("usage: opreker {name} <in> [-o <out>]")))?;
    Ok((inp, out))
}

fn auto_jobs() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

fn default_out_dir(super_path: &Path) -> PathBuf {
    match super_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("unpacked"),
        _ => PathBuf::from("unpacked"),
    }
}

#[inline]
fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn cmd_compare(args: &[String]) -> Result<()> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut show_added = false;
    let mut show_removed = false;
    let mut show_modified = false;
    let mut summary_only = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: opreker compare <dir_a> <dir_b> [--added] [--removed] [--modified] [--summary]"
                );
                return Ok(());
            }
            "--added" => show_added = true,
            "--removed" => show_removed = true,
            "--modified" => show_modified = true,
            "--summary" => summary_only = true,
            other if other.starts_with('-') => {
                return Err(Error::InvalidFormat(format!(
                    "unknown compare option: {other}"
                )));
            }
            _ => dirs.push(PathBuf::from(arg)),
        }
    }

    if dirs.len() != 2 {
        return Err(Error::InvalidFormat(
            "usage: opreker compare <dir_a> <dir_b> [--added] [--removed] [--modified] [--summary]"
                .into(),
        ));
    }

    if !show_added && !show_removed && !show_modified {
        show_added = true;
        show_removed = true;
        show_modified = true;
    }

    let report = opreker::compare::compare_dirs(&dirs[0], &dirs[1])?;
    opreker::compare::print_compare_report(
        &report,
        show_added,
        show_removed,
        show_modified,
        summary_only,
    );
    Ok(())
}

fn print_usage() {
    println!(
        "opreker - fast pure-Rust Android super.img & EROFS unpacker/repacker\n\
         \n\
         Usage:\n\
           opreker unpack <super.img | partition.img | dir> [options]\n\
           opreker repack <extracted_dir | extracted/> [options]\n\
           opreker debloat <partition.img> [options]\n\
           opreker restore <partition.img> [options]\n\
           opreker prop [options] <partition.img>\n\
           opreker merge <target_dir|target.img> <src_dir|src.img> [options]\n\
           opreker --dump <partition.img> <path>... [-o <dir>]\n\
           opreker adb <status|mount|unmount|restart|resetprop|avc|logcat|tombstone|ui|launcher|sepolicy|audit> [args]\n\
           opreker scan <workspace_dir>\n\
           opreker patch-apk <in.apk> --remove-res <name>... [-o <out.apk>] [--backup-dir <dir>]\n\
           opreker patch-cil <file.cil> [--mlstrustedobject <t1,t2>] [--dontaudit \"src tgt class perm\"] [-o <out.cil>]\n\
           opreker apk-dump <file.apk> [--file <xml>] [--strings [--filter <text>]]\n\
           opreker diff <file_a> <file_b>\n\
           opreker compare <dir_a> <dir_b> [--added] [--removed] [--modified] [--summary]\n\
           opreker test-brightness [--steps 5,10,25,...] [--settle-ms 450]\n\
           opreker test-fp\n\
           opreker archive-fix <workspace> <name> --stock <file>... --edited <file>...\n\
           opreker strings <file> <pattern> [--max 100]\n\
           opreker fsck <partition.img>...\n\
           opreker pack-super <dir|img...> --device-size <bytes|0xhex> [options] -o <super.img>\n\
           opreker fastboot <devices|getvar|flash|reboot> [args]\n\
           opreker abx2xml <in.xml> [-o <out.xml>]\n\
           opreker xml2abx <in.xml> -o <out.xml>\n\
           opreker zipalign [-p] [-P 4|16] [-a 4] <in.apk> <out.apk>\n\
           opreker cert-info <file.apk> [--der-hex]\n\
           opreker dex-inject <in.apk> --replace <entry=file>... -o <out.apk>\n\
           opreker dex <verify|list-classes|find-refs|class-info> <file.apk|.jar|.dex> [arg]\n\
           opreker unzip <archive> [-l | <entry>... -o <dir>]\n\
           opreker file <path>...\n\
           opreker hash <path>...\n\
           opreker grep [-i] <pattern> <path>...\n\
           opreker find <dir> [--name <substr>] [--max-depth <n>]\n\
         \n\
         Unpack options:\n\
           -o, --out <dir>          Output directory\n\
           -p, --partition <name>   Extract only the named partition (repeatable)\n\
           -j, --jobs <n>           Parallel worker count (default: auto)\n\
               --include-empty      Also create 0-byte images for empty partitions\n\
               --list               List logical partitions without unpacking (super.img)\n\
         \n\
         Repack options:\n\
           -o, --out <file.img>     Output EROFS image path\n\
           -z, --compressor <expr>  Default: pure-rust uncompressed; pass lz4 (or --compact) for parallel pure-Rust LZ4\n\
               --compact            Shorthand for -z lz4 (shrink with pure-Rust parallel LZ4)\n\
           -j, --jobs <n>           Worker threads for parallel LZ4 compression (default: auto)\n\
               --no-auto-selinux    Skip auto SELinux labeling on newly added files\n\
         \n\
         Debloat options:\n\
           -o, --out <file.img>     Write to a different path (default: replace image in place)\n\
           -c, --config <file.json> Tracker JSON path (default: config/<stem>/debloat.json)\n\
               --compact            Shrink physical image size after debloat (repacks without removed blocks)\n\
           -z, --compressor <expr>  Compressor for --compact (default: lz4hc,level=9; or none for pure-rust)\n\
               --punch-holes        Reclaim freed uncompressed blocks via fallocate (disables restore)\n\
           -r, --remove <app|path>  Remove app directory non-interactively (repeatable)\n\
               --list               List APK app directories sorted by size without modifying\n\
         \n\
         Restore options:\n\
           -o, --out <file.img>     Write to a different path (default: replace image in place)\n\
           -c, --config <file.json> Tracker JSON path (default: config/<stem>/debloat.json)\n\
           -a, --app <app|path>     Restore only the named app(s) (repeatable; default: all)\n\
               --list               Show removed apps tracked in config without modifying\n\
         \n\
         Prop options:\n\
               --list               List all .prop files inside the image\n\
           -f, --file <path>        Select specific .prop path (default: /etc/build.prop)\n\
               --dump               Print .prop contents to stdout\n\
               --find <text>        Search lines (case-insensitive, repeatable)\n\
               --get <key>          Print value of exact property key (repeatable)\n\
               --set <key=value>    Update existing key or append if missing (repeatable)\n\
               --append <line>      Append line to end of .prop (repeatable)\n\
               --remove <key|text>  Remove matching line(s) (repeatable)\n\
           -i, --edit               Open in $VISUAL/$EDITOR/nano/vi (default when no flags)\n\
           -o, --out <file.img>     Write to a different path (default: replace image in place)\n\
         \n\
         Merge options:\n\
           -p, --partition <name>       Merge only named partition(s) (repeatable)\n\
               --prop-strategy <s>      Conflict strategy: keep (default) or override\n\
               --dry-run                Preview partitions and build.prop changes\n\
               --repack                 Repack target after merging\n\
           -o, --out <file.img>         Output image path when using --repack\n\
           -z, --compressor <expr>      Compressor for --repack (default: pure-rust; e.g. lz4hc,level=9)\n\
         \n\
         Dump options:\n\
           -o, --out <dir>          Output directory (default: <stem>_dump)"
    );
}
