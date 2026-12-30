//! Parallel logical partition extractor with zero-copy kernel range copies.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use indicatif::{MultiProgress, ProgressBar};
use rayon::prelude::*;
use tracing::{debug, info};

use crate::lp::{LpExtent, LpPartition};
use crate::progress::byte_bar;
use crate::sparse::{ImageMap, MappedSpan};
use crate::{Error, Result};

const COPY_CHUNK_MAX: usize = 128 * 1024 * 1024;
const FALLBACK_BUF_SIZE: usize = 4 * 1024 * 1024;
const FILL_BUF_SIZE: usize = 4 * 1024 * 1024;

/// Statistics for one extracted partition image.
#[derive(Debug, Clone)]
pub struct ExtractReport {
    pub name: String,
    pub output_path: PathBuf,
    pub size_bytes: u64,
    pub copied_bytes: u64,
    pub filled_bytes: u64,
    pub sparse_bytes: u64,
    pub skipped_empty: bool,
    pub elapsed: Duration,
}

/// Returns `true` if every span backing `partition` is zero/`DONT_CARE` (no real data).
pub fn is_partition_all_holes(map: &ImageMap, partition: &LpPartition) -> Result<bool> {
    if partition.size_bytes == 0 {
        return Ok(true);
    }
    let spans = resolve_partition_spans(map, partition)?;
    Ok(spans
        .iter()
        .all(|s| matches!(s, MappedSpan::Zero { .. })))
}

/// Resolve all LP extents of `partition` into backing [`MappedSpan`] operations.
pub fn resolve_partition_spans(map: &ImageMap, partition: &LpPartition) -> Result<Vec<MappedSpan>> {
    let mut spans = Vec::with_capacity(partition.extents.len().saturating_mul(2));
    let mut dst_offset = 0u64;

    for extent in &partition.extents {
        match *extent {
            LpExtent::Linear {
                length,
                physical_offset,
                source_index,
            } => {
                if source_index != 0 {
                    return Err(Error::InvalidFormat(format!(
                        "partition '{}' references unsupported block device index {source_index}",
                        partition.name
                    )));
                }
                map.resolve_range(physical_offset, length, dst_offset, &mut spans)?;
                dst_offset += length;
            }
            LpExtent::Zero { length } => {
                if length > 0 {
                    spans.push(MappedSpan::Zero {
                        dst_offset,
                        len: length,
                    });
                    dst_offset += length;
                }
            }
        }
    }

    Ok(spans)
}

/// Extract the selected partitions in parallel into `out_dir`.
pub fn extract_partitions(
    super_path: &Path,
    map: &ImageMap,
    partitions: &[&LpPartition],
    out_dir: &Path,
    jobs: usize,
) -> Result<Vec<ExtractReport>> {
    fs::create_dir_all(out_dir)?;
    if partitions.is_empty() {
        return Ok(Vec::new());
    }

    let worker_count = jobs.max(1).min(partitions.len());
    let mut seen_names = std::collections::HashSet::with_capacity(partitions.len());
    let mut tasks: Vec<(&LpPartition, PathBuf)> = Vec::with_capacity(partitions.len());
    for &p in partitions {
        if p.name.is_empty()
            || p.name == "."
            || p.name == ".."
            || p.name.contains('/')
            || p.name.contains('\\')
            || p.name.contains('\0')
        {
            return Err(Error::InvalidFormat(format!(
                "invalid partition name for extraction: {:?}",
                p.name
            )));
        }
        if !seen_names.insert(p.name.as_str()) {
            return Err(Error::InvalidFormat(format!(
                "duplicate partition name in LP metadata: {:?}",
                p.name
            )));
        }
        tasks.push((p, out_dir.join(format!("{}.img", p.name))));
    }

    let mp = MultiProgress::new();
    let bars: Vec<ProgressBar> = tasks
        .iter()
        .map(|(part, _)| mp.add(byte_bar(part.size_bytes, &part.name)))
        .collect();

    if worker_count == 1 {
        let src = File::open(super_path)?;
        return tasks
            .iter()
            .zip(bars.iter())
            .map(|((part, dst_path), pb)| extract_one(&src, map, part, dst_path, pb))
            .collect();
    }

    let indexed: Vec<(&(&LpPartition, PathBuf), &ProgressBar)> = tasks.iter().zip(bars.iter()).collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()
        .map_err(|err| Error::InvalidFormat(format!("failed to build rayon pool: {err}")))?;

    // Preserve deterministic partition ordering automatically via rayon's indexed collect.
    let reports: Vec<ExtractReport> = pool.install(|| {
        indexed
            .par_iter()
            .map(|&((part, dst_path), pb)| {
                let src = File::open(super_path)?;
                extract_one(&src, map, part, dst_path, pb)
            })
            .collect::<Result<Vec<_>>>()
    })?;

    Ok(reports)
}

fn extract_one(
    src: &File,
    map: &ImageMap,
    partition: &LpPartition,
    dst_path: &Path,
    pb: &ProgressBar,
) -> Result<ExtractReport> {
    let start = Instant::now();
    let spans = resolve_partition_spans(map, partition)?;
    debug!(partition = %partition.name, spans = spans.len(), bytes = partition.size_bytes, "starting partition extract");

    let dst = File::create(dst_path)?;
    dst.set_len(partition.size_bytes)?;

    let mut copied_bytes = 0u64;
    let mut filled_bytes = 0u64;
    let mut sparse_bytes = 0u64;
    let mut use_cfr = cfg!(target_os = "linux");
    let mut copy_buf: Vec<u8> = Vec::new();
    let mut fill_buf: Vec<u8> = Vec::new();

    for span in spans {
        match span {
            MappedSpan::Raw {
                src_offset,
                dst_offset,
                len,
            } => {
                copy_raw_span(
                    src,
                    &dst,
                    src_offset,
                    dst_offset,
                    len,
                    &mut use_cfr,
                    &mut copy_buf,
                    pb,
                )?;
                copied_bytes += len;
            }
            MappedSpan::Fill {
                pattern,
                dst_offset,
                len,
            } => {
                write_fill_span(&dst, pattern, dst_offset, len, &mut fill_buf)?;
                pb.inc(len);
                filled_bytes += len;
            }
            MappedSpan::Zero { len, .. } => {
                // File was already extended with set_len(), leaving a sparse zero hole.
                pb.inc(len);
                sparse_bytes += len;
            }
        }
    }

    pb.finish_and_clear();
    let elapsed = start.elapsed();
    info!(
        partition = %partition.name,
        copied_bytes,
        sparse_bytes,
        elapsed_ms = elapsed.as_millis() as u64,
        "extracted partition"
    );

    Ok(ExtractReport {
        name: partition.name.clone(),
        output_path: dst_path.to_path_buf(),
        size_bytes: partition.size_bytes,
        copied_bytes,
        filled_bytes,
        sparse_bytes,
        skipped_empty: false,
        elapsed,
    })
}

#[allow(clippy::too_many_arguments)]
fn copy_raw_span(
    src: &File,
    dst: &File,
    mut src_off: u64,
    mut dst_off: u64,
    mut remaining: u64,
    use_cfr: &mut bool,
    fallback_buf: &mut Vec<u8>,
    pb: &ProgressBar,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if *use_cfr {
        match try_copy_file_range_loop(src, dst, &mut src_off, &mut dst_off, &mut remaining, pb) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if matches!(
                    err.raw_os_error(),
                    Some(38 | 18 | 22 | 95) // ENOSYS, EXDEV, EINVAL, EOPNOTSUPP
                ) {
                    *use_cfr = false;
                } else {
                    return Err(err);
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = use_cfr;

    if fallback_buf.is_empty() {
        fallback_buf.resize(FALLBACK_BUF_SIZE, 0);
    }

    while remaining > 0 {
        let to_read = remaining.min(fallback_buf.len() as u64) as usize;
        src.read_exact_at(&mut fallback_buf[..to_read], src_off)?;
        dst.write_all_at(&fallback_buf[..to_read], dst_off)?;
        pb.inc(to_read as u64);
        src_off += to_read as u64;
        dst_off += to_read as u64;
        remaining -= to_read as u64;
    }

    Ok(())
}

fn write_fill_span(
    dst: &File,
    pattern: [u8; 4],
    mut dst_off: u64,
    mut remaining: u64,
    fill_buf: &mut Vec<u8>,
) -> io::Result<()> {
    let buf_len = remaining.min(FILL_BUF_SIZE as u64) as usize;
    if fill_buf.len() < buf_len {
        fill_buf.resize(buf_len, 0);
    }
    for (i, byte) in fill_buf[..buf_len].iter_mut().enumerate() {
        *byte = pattern[i % 4];
    }

    let mut phase = 0usize;
    while remaining > 0 {
        let chunk = remaining.min(buf_len as u64) as usize;
        if phase == 0 {
            dst.write_all_at(&fill_buf[..chunk], dst_off)?;
        } else {
            // Re-align pattern only if a previous partial write left a non-multiple-of-4 boundary.
            for (i, byte) in fill_buf[..chunk].iter_mut().enumerate() {
                *byte = pattern[(phase + i) % 4];
            }
            dst.write_all_at(&fill_buf[..chunk], dst_off)?;
        }
        dst_off += chunk as u64;
        remaining -= chunk as u64;
        phase = (phase + chunk) % 4;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn try_copy_file_range_loop(
    src: &File,
    dst: &File,
    src_off: &mut u64,
    dst_off: &mut u64,
    remaining: &mut u64,
    pb: &ProgressBar,
) -> io::Result<()> {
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

    let fd_in = src.as_raw_fd();
    let fd_out = dst.as_raw_fd();

    while *remaining > 0 {
        let mut off_in = i64::try_from(*src_off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "source offset overflow"))?;
        let mut off_out = i64::try_from(*dst_off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dest offset overflow"))?;
        let want = (*remaining).min(COPY_CHUNK_MAX as u64) as usize;

        // SAFETY: `fd_in` and `fd_out` are open, live file descriptors borrowed for this call;
        // `off_in` and `off_out` point to valid initialized stack `i64` values.
        let copied = unsafe { copy_file_range(fd_in, &mut off_in, fd_out, &mut off_out, want, 0) };
        if copied < 0 {
            return Err(io::Error::last_os_error());
        }
        if copied == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "copy_file_range returned 0 before span completed",
            ));
        }

        let n = copied as u64;
        pb.inc(n);
        *src_off += n;
        *dst_off += n;
        *remaining -= n;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse::ChunkKind;
    use std::io::Read;

    #[test]
    fn extract_sparse_raw_and_fill_round_trip() {
        let dir = std::env::temp_dir().join(format!("opreker_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let src_path = dir.join("super.raw");
        let payload = b"HELLO_ANDROID_LP";
        fs::write(&src_path, payload).unwrap();

        let mut src = File::open(&src_path).unwrap();
        let map = ImageMap::parse(&mut src).unwrap();
        let part = LpPartition {
            name: "vendor_a".into(),
            attributes: 1,
            group_index: 1,
            extents: vec![
                LpExtent::Linear {
                    length: 6,
                    physical_offset: 0,
                    source_index: 0,
                },
                LpExtent::Zero { length: 4 },
                LpExtent::Linear {
                    length: 10,
                    physical_offset: 6,
                    source_index: 0,
                },
            ],
            size_bytes: 20,
        };

        let out_dir = dir.join("out");
        let reports = extract_partitions(&src_path, &map, &[&part], &out_dir, 1).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].copied_bytes, 16);
        assert_eq!(reports[0].sparse_bytes, 4);

        let mut out = Vec::new();
        File::open(out_dir.join("vendor_a.img"))
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(&out, b"HELLO_\x00\x00\x00\x00ANDROID_LP");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fill_pattern_alignment_is_preserved() {
        let dir = std::env::temp_dir().join(format!("opreker_fill_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dst_path = dir.join("fill.bin");
        let dst = File::create(&dst_path).unwrap();
        dst.set_len(11).unwrap();

        let mut buf = Vec::new();
        write_fill_span(&dst, [0xAA, 0xBB, 0xCC, 0xDD], 1, 10, &mut buf).unwrap();
        drop(dst);

        let data = fs::read(&dst_path).unwrap();
        assert_eq!(
            data,
            vec![0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xAA, 0xBB, 0xCC, 0xDD, 0xAA, 0xBB]
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = ChunkKind::DontCare;
    }

    #[test]
    fn extract_rejects_path_traversal_and_duplicate_names() {
        let dir = std::env::temp_dir().join(format!("opreker_trav_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("super.raw");
        fs::write(&src_path, b"1234").unwrap();
        let mut src = File::open(&src_path).unwrap();
        let map = ImageMap::parse(&mut src).unwrap();
        let out_dir = dir.join("out");

        for bad_name in ["", ".", "..", "../evil", "a/b", "a\\b", "bad\0name"] {
            let part = LpPartition {
                name: bad_name.into(),
                attributes: 1,
                group_index: 0,
                extents: vec![],
                size_bytes: 0,
            };
            assert!(
                extract_partitions(&src_path, &map, &[&part], &out_dir, 1).is_err(),
                "expected error for name {bad_name:?}"
            );
        }

        let p1 = LpPartition {
            name: "vendor_a".into(),
            attributes: 1,
            group_index: 0,
            extents: vec![],
            size_bytes: 0,
        };
        let p2 = p1.clone();
        assert!(extract_partitions(&src_path, &map, &[&p1, &p2], &out_dir, 1).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
