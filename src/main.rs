use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use opreker::erofs::{is_erofs_image, unpack_erofs};
use opreker::erofs_writer::repack_erofs_pure;
use opreker::extract::extract_partitions;
use opreker::lp::{LpMetadata, LpPartition};
use opreker::repack::{repack_erofs, RepackOptions};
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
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
        other => Err(Error::InvalidFormat(format!(
            "unknown subcommand '{other}' (expected 'unpack' or 'repack')"
        ))),
    }
}

fn cmd_unpack(cfg: UnpackArgs) -> Result<()> {
    if cfg.target.is_dir() {
        return cmd_unpack_dir(&cfg);
    }
    if is_erofs_image(&cfg.target) {
        return cmd_unpack_erofs(&cfg);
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
        if !is_erofs_image(&path) {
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
            "no EROFS *.img files found in {}",
            cfg.target.display()
        )));
    }

    let base_out = cfg.out_dir.as_deref().unwrap_or(&cfg.target);
    let jobs = cfg.jobs.unwrap_or_else(auto_jobs).min(images.len()).max(1);

    let reports = std::thread::scope(|scope| -> Result<Vec<_>> {
        let chunk_size = images.len().div_ceil(jobs);
        let mut handles = Vec::new();
        for slice in images.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> Result<Vec<_>> {
                let mut local = Vec::with_capacity(slice.len());
                for img in slice {
                    let stem = img.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
                    let out_dir = base_out.join(stem);
                    local.push(unpack_erofs(img, &out_dir)?);
                }
                Ok(local)
            }));
        }
        let mut all = Vec::with_capacity(images.len());
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| Error::InvalidFormat("unpack worker thread panicked".into()))??;
            all.extend(part);
        }
        Ok(all)
    })?;

    for r in &reports {
        println!(
            "  {:<20} {:>5} entries  {:<14} {:.3}s -> {}",
            r.image_path.file_name().and_then(|s| s.to_str()).unwrap_or(""),
            r.entry_count,
            r.mount_point,
            r.elapsed.as_secs_f64(),
            r.out_dir.display()
        );
    }
    println!(
        "Unpacked {} EROFS images in {:.3}s",
        reports.len(),
        total_start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn cmd_unpack_erofs(cfg: &UnpackArgs) -> Result<()> {
    let out_dir = cfg.out_dir.clone().unwrap_or_else(|| {
        let stem = cfg
            .target
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unpacked_erofs");
        match cfg.target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(stem),
            _ => PathBuf::from(stem),
        }
    });

    let report = unpack_erofs(&cfg.target, &out_dir)?;
    println!(
        "Unpacked {} ({} entries, mount_point={}) in {:.3}s -> {} (meta.json + rootfs/)",
        report.image_path.display(),
        report.entry_count,
        report.mount_point,
        report.elapsed.as_secs_f64(),
        report.out_dir.display()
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

    let selected: Vec<&LpPartition> = meta
        .partitions
        .iter()
        .filter(|p| {
            if !filter.is_empty() && !filter.contains(p.name.as_str()) {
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
            println!(
                "  {:<20} {:>10.2} MiB  ({} extents)",
                part.name,
                mib(part.size_bytes),
                part.extents.len()
            );
        }
        return Ok(());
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
    let out_path = cfg.out_path.unwrap_or_else(|| {
        let name = cfg
            .src_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repacked");
        let file_name = format!("{name}_repacked.img");
        match cfg.src_dir.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
            _ => PathBuf::from(file_name),
        }
    });

    let opts = RepackOptions {
        out_path,
        jobs: cfg.jobs.unwrap_or_else(auto_jobs).max(1),
        compressor: cfg.compressor.clone(),
        auto_selinux: cfg.auto_selinux,
    };

    let use_external = matches!(cfg.compressor.as_deref(), Some(c) if c != "none" && c != "pure");
    let mode_label = if use_external { "mkfs.erofs" } else { "pure-rust" };
    let report = if use_external {
        repack_erofs(&cfg.src_dir, &opts)?
    } else {
        repack_erofs_pure(&cfg.src_dir, &opts)?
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

fn print_usage() {
    println!(
        "opreker - fast pure-Rust Android super.img & EROFS unpacker/repacker\n\
         \n\
         Usage:\n\
           opreker unpack <super.img | partition.img | dir> [options]\n\
           opreker repack <unpacked_dir> [options]\n\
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
           -z, --compressor <expr>  Default: pure-rust uncompressed; pass e.g. lz4hc,level=9 to use mkfs.erofs\n\
           -j, --jobs <n>           Worker threads when using mkfs.erofs (default: auto)\n\
               --no-auto-selinux    Skip auto SELinux labeling on newly added files"
    );
}
