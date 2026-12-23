use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use opreker::extract::extract_partitions;
use opreker::lp::{LpMetadata, LpPartition};
use opreker::sparse::ImageMap;
use opreker::{Error, Result};

struct UnpackArgs {
    super_path: PathBuf,
    out_dir: Option<PathBuf>,
    partitions: Vec<String>,
    include_empty: bool,
    list_only: bool,
    jobs: Option<usize>,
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
        other => Err(Error::InvalidFormat(format!(
            "unknown subcommand '{other}' (expected 'unpack')"
        ))),
    }
}

fn cmd_unpack(cfg: UnpackArgs) -> Result<()> {
    let total_start = Instant::now();

    let mut file = File::open(&cfg.super_path)?;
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
        cfg.super_path.display(),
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

    let out_dir = cfg.out_dir.unwrap_or_else(|| default_out_dir(&cfg.super_path));
    let auto_jobs = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(8);
    let jobs = cfg.jobs.unwrap_or(auto_jobs).max(1);

    let reports = extract_partitions(&cfg.super_path, &map, &selected, &out_dir, jobs)?;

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

fn parse_unpack_args(args: &[String]) -> Result<UnpackArgs> {
    let mut super_path: Option<PathBuf> = None;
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
                if super_path.is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "unexpected extra argument: {positional}"
                    )));
                }
                super_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let super_path = super_path
        .ok_or_else(|| Error::InvalidFormat("missing path to super.img".into()))?;

    Ok(UnpackArgs {
        super_path,
        out_dir,
        partitions,
        include_empty,
        list_only,
        jobs,
    })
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
        "opreker - fast pure-Rust Android super.img unpacker\n\
         \n\
         Usage:\n\
           opreker unpack <super.img> [options]\n\
         \n\
         Options:\n\
           -o, --out <dir>          Output directory (default: <super.img dir>/unpacked)\n\
           -p, --partition <name>   Extract only the named partition (repeatable)\n\
           -j, --jobs <n>           Parallel worker count (default: auto, max 8)\n\
               --include-empty      Also create 0-byte images for empty partitions\n\
               --list               List logical partitions without unpacking\n\
           -h, --help               Show this help message"
    );
}
