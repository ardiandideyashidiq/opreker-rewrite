//! Pure-Rust EROFS metadata scanner and rootless unpacker.
//!
//! Reads the EROFS superblock, compact/extended inodes, directory entries,
//! and inline/shared extended attributes (`security.selinux`, etc.) directly
//! into a JSON tracker (`meta.json`), while delegating data decompression to
//! `fsck.erofs --extract` so no root privileges are required.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tracing::{debug, info};

use crate::json::JsonValue;
use crate::progress::spinner;
use crate::{Error, Result};

/// EROFS superblock magic (`0xE0F5E1E2`).
pub const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
/// Offset of the EROFS superblock within an image file.
pub const EROFS_SUPER_OFFSET: u64 = 1024;

const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_INODE_FLAT_COMPRESSION: u16 = 3;

const EROFS_FT_DIR: u8 = 2;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Parsed EROFS superblock information stored in `meta.json`.
#[derive(Debug, Clone)]
pub struct ErofsSuperblock {
    pub block_size: u32,
    pub blocks: u32,
    pub inos: u64,
    pub root_nid: u64,
    pub meta_blkaddr: u32,
    pub xattr_blkaddr: u32,
    pub build_time: u64,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub uuid: String,
    pub volume_name: String,
}

/// Metadata recorded for each filesystem entry in `meta.json`.
#[derive(Debug, Clone)]
pub struct FsEntryMeta {
    pub path: String,
    pub kind: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime: u64,
    pub selinux: Option<String>,
    pub xattrs: BTreeMap<String, String>,
}

/// Complete tracker persisted as `<unpacked>/meta.json`.
#[derive(Debug, Clone)]
pub struct ImageMeta {
    pub format: String,
    pub source_image: String,
    pub mount_point: String,
    pub compressor: String,
    pub superblock: ErofsSuperblock,
    pub default_selinux: String,
    pub entries: BTreeMap<String, FsEntryMeta>,
}

/// Statistics returned after unpacking an EROFS image.
#[derive(Debug, Clone)]
pub struct ErofsUnpackReport {
    pub image_path: PathBuf,
    pub out_dir: PathBuf,
    pub entry_count: usize,
    pub mount_point: String,
    pub elapsed: Duration,
}

/// Returns `true` if `path` looks like an EROFS image (magic at offset 1024).
pub fn is_erofs_image(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact_at(&mut magic, EROFS_SUPER_OFFSET).is_err() {
        return false;
    }
    u32::from_le_bytes(magic) == EROFS_SUPER_MAGIC
}

/// Returns `true` if the image has no data in its header/superblock (all-zero placeholder/hole).
/// Returns `false` for Android sparse images (magic `0xED26FF3A` at offset 0).
pub fn is_empty_or_zero_image(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() == 0 {
        return true;
    }
    let mut head_magic = [0u8; 4];
    if file.read_exact_at(&mut head_magic, 0).is_ok()
        && u32::from_le_bytes(head_magic) == crate::sparse::SPARSE_MAGIC
    {
        return false;
    }
    // Fast check: superblock region at 1024..1152 is all zeros.
    let mut sb = [0u8; 128];
    if file.read_exact_at(&mut sb, EROFS_SUPER_OFFSET).is_err() {
        return false;
    }
    sb.iter().all(|&b| b == 0)
}

/// Infer an Android mount point (e.g. `product_a.img` -> `/product`).
pub fn infer_mount_point(image_path: &Path) -> String {
    let stem = image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("system");
    let stripped = stem
        .strip_suffix("_a")
        .or_else(|| stem.strip_suffix("_b"))
        .unwrap_or(stem);
    format!("/{stripped}")
}

/// Scan an EROFS image's metadata tree purely in Rust (no file extraction).
pub fn scan_erofs_meta(image_path: &Path) -> Result<(ErofsSuperblock, BTreeMap<String, FsEntryMeta>)> {
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    walk_dir(&file, &sb, sb.root_nid, "/", &mut visited, &mut entries)?;
    Ok((sb, entries))
}

/// Unpack an EROFS image directly into `rootfs_dir` and write metadata to `meta_path`.
pub fn unpack_erofs(
    image_path: &Path,
    rootfs_dir: &Path,
    meta_path: &Path,
) -> Result<ErofsUnpackReport> {
    let start = Instant::now();
    let file = File::open(image_path)?;
    let sb = read_superblock(&file)?;

    let pb = spinner(&format!(
        "scanning metadata for {}",
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    walk_dir(&file, &sb, sb.root_nid, "/", &mut visited, &mut entries)?;
    debug!(entries = entries.len(), "scanned EROFS metadata");

    let default_selinux = infer_default_selinux(&entries);
    let mount_point = infer_mount_point(image_path);
    let meta = ImageMeta {
        format: "erofs".into(),
        source_image: image_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image.img")
            .into(),
        mount_point: mount_point.clone(),
        compressor: "lz4hc,level=9".into(),
        superblock: sb,
        default_selinux,
        entries,
    };

    if rootfs_dir.exists() {
        fs::remove_dir_all(rootfs_dir)?;
    }
    fs::create_dir_all(rootfs_dir)?;

    pb.set_message(format!(
        "extracting {} entries from {}",
        meta.entries.len(),
        image_path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    ));

    // Delegate file extraction/decompression to fsck.erofs without root chown/xattr errors.
    let status = Command::new("fsck.erofs")
        .arg("--no-preserve-owner")
        .arg("--overwrite")
        .arg("-d0")
        .arg(format!("--extract={}", rootfs_dir.display()))
        .arg(image_path)
        .status()
        .map_err(|err| Error::InvalidFormat(format!("failed to run fsck.erofs: {err}")))?;

    if !status.success() {
        pb.finish_and_clear();
        return Err(Error::InvalidFormat(format!(
            "fsck.erofs failed with status {status} on {}",
            image_path.display()
        )));
    }

    if let Some(parent) = meta_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(meta_path, meta.to_json().to_pretty_string())?;
    pb.finish_and_clear();
    let elapsed = start.elapsed();
    info!(
        image = %image_path.display(),
        entries = meta.entries.len(),
        mount_point = %mount_point,
        elapsed_ms = elapsed.as_millis() as u64,
        "unpacked EROFS image"
    );

    Ok(ErofsUnpackReport {
        image_path: image_path.to_path_buf(),
        out_dir: rootfs_dir.to_path_buf(),
        entry_count: meta.entries.len(),
        mount_point,
        elapsed,
    })
}

/// Extract a single file or directory `logical_path` from an EROFS image into `out_dir`
/// without unpacking the whole image.
pub fn dump_erofs_path(image_path: &Path, logical_path: &str, out_dir: &Path) -> Result<PathBuf> {
    let norm = if logical_path.starts_with('/') {
        logical_path.to_string()
    } else {
        format!("/{logical_path}")
    };
    let rel = norm.trim_start_matches('/');
    let dest = out_dir.join(rel);
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let pb = spinner(&format!("dumping {norm}"));
    let status = Command::new("fsck.erofs")
        .arg("--no-preserve-owner")
        .arg("--overwrite")
        .arg("-d0")
        .arg(format!("--path={norm}"))
        .arg(format!("--extract={}", dest.display()))
        .arg(image_path)
        .status()
        .map_err(|err| Error::InvalidFormat(format!("failed to run fsck.erofs: {err}")))?;
    pb.finish_and_clear();

    if !status.success() {
        return Err(Error::InvalidFormat(format!(
            "failed to extract '{norm}' from {} (fsck.erofs status {status})",
            image_path.display()
        )));
    }
    debug!(path = %norm, dest = %dest.display(), "dumped EROFS path");

    Ok(dest)
}

impl ImageMeta {
    pub fn to_json(&self) -> JsonValue {
        let mut sb_obj = BTreeMap::new();
        sb_obj.insert("block_size".into(), JsonValue::Number(u64::from(self.superblock.block_size)));
        sb_obj.insert("blocks".into(), JsonValue::Number(u64::from(self.superblock.blocks)));
        sb_obj.insert("build_time".into(), JsonValue::Number(self.superblock.build_time));
        sb_obj.insert(
            "feature_compat".into(),
            JsonValue::Number(u64::from(self.superblock.feature_compat)),
        );
        sb_obj.insert(
            "feature_incompat".into(),
            JsonValue::Number(u64::from(self.superblock.feature_incompat)),
        );
        sb_obj.insert("uuid".into(), JsonValue::String(self.superblock.uuid.clone()));
        sb_obj.insert(
            "volume_name".into(),
            JsonValue::String(self.superblock.volume_name.clone()),
        );

        let mut entries_obj = BTreeMap::new();
        for (path, entry) in &self.entries {
            let mut e = BTreeMap::new();
            e.insert("kind".into(), JsonValue::String(entry.kind.clone()));
            e.insert("uid".into(), JsonValue::Number(u64::from(entry.uid)));
            e.insert("gid".into(), JsonValue::Number(u64::from(entry.gid)));
            e.insert("mode".into(), JsonValue::String(format!("{:04o}", entry.mode & 0o7777)));
            e.insert("mtime".into(), JsonValue::Number(entry.mtime));
            if let Some(ctx) = &entry.selinux {
                e.insert("selinux".into(), JsonValue::String(ctx.clone()));
            }
            if !entry.xattrs.is_empty() {
                let mut xobj = BTreeMap::new();
                for (k, v) in &entry.xattrs {
                    xobj.insert(k.clone(), JsonValue::String(v.clone()));
                }
                e.insert("xattrs".into(), JsonValue::Object(xobj));
            }
            entries_obj.insert(path.clone(), JsonValue::Object(e));
        }

        let mut root = BTreeMap::new();
        root.insert("format".into(), JsonValue::String(self.format.clone()));
        root.insert(
            "source_image".into(),
            JsonValue::String(self.source_image.clone()),
        );
        root.insert(
            "mount_point".into(),
            JsonValue::String(self.mount_point.clone()),
        );
        root.insert(
            "compressor".into(),
            JsonValue::String(self.compressor.clone()),
        );
        root.insert(
            "default_selinux".into(),
            JsonValue::String(self.default_selinux.clone()),
        );
        root.insert("superblock".into(), JsonValue::Object(sb_obj));
        root.insert("entries".into(), JsonValue::Object(entries_obj));
        JsonValue::Object(root)
    }

    pub fn from_json_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let val = JsonValue::parse(&text)?;
        let root = val
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("meta.json root must be an object".into()))?;

        let sb_obj = root
            .get("superblock")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| Error::InvalidFormat("meta.json missing superblock".into()))?;

        let superblock = ErofsSuperblock {
            block_size: sb_obj.get("block_size").and_then(JsonValue::as_u64).unwrap_or(4096) as u32,
            blocks: sb_obj.get("blocks").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            inos: 0,
            root_nid: 0,
            meta_blkaddr: 0,
            xattr_blkaddr: 0,
            build_time: sb_obj.get("build_time").and_then(JsonValue::as_u64).unwrap_or(1_230_768_000),
            feature_compat: sb_obj.get("feature_compat").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            feature_incompat: sb_obj.get("feature_incompat").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
            uuid: sb_obj.get("uuid").and_then(JsonValue::as_str).unwrap_or("").into(),
            volume_name: sb_obj
                .get("volume_name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .into(),
        };

        let mut entries = BTreeMap::new();
        if let Some(entries_obj) = root.get("entries").and_then(JsonValue::as_object) {
            for (path, ev) in entries_obj {
                let Some(eo) = ev.as_object() else {
                    continue;
                };
                let mode_str = eo.get("mode").and_then(JsonValue::as_str).unwrap_or("0644");
                let mode = u32::from_str_radix(mode_str, 8).unwrap_or(0o0644);
                let mut xattrs = BTreeMap::new();
                if let Some(xo) = eo.get("xattrs").and_then(JsonValue::as_object) {
                    for (k, v) in xo {
                        if let Some(vs) = v.as_str() {
                            xattrs.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                entries.insert(
                    path.clone(),
                    FsEntryMeta {
                        path: path.clone(),
                        kind: eo.get("kind").and_then(JsonValue::as_str).unwrap_or("file").into(),
                        uid: eo.get("uid").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                        gid: eo.get("gid").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
                        mode,
                        mtime: eo.get("mtime").and_then(JsonValue::as_u64).unwrap_or(superblock.build_time),
                        selinux: eo.get("selinux").and_then(JsonValue::as_str).map(String::from),
                        xattrs,
                    },
                );
            }
        }

        Ok(Self {
            format: root.get("format").and_then(JsonValue::as_str).unwrap_or("erofs").into(),
            source_image: root
                .get("source_image")
                .and_then(JsonValue::as_str)
                .unwrap_or("image.img")
                .into(),
            mount_point: root
                .get("mount_point")
                .and_then(JsonValue::as_str)
                .unwrap_or("/")
                .into(),
            compressor: root
                .get("compressor")
                .and_then(JsonValue::as_str)
                .unwrap_or("lz4hc,level=9")
                .into(),
            superblock,
            default_selinux: root
                .get("default_selinux")
                .and_then(JsonValue::as_str)
                .unwrap_or("u:object_r:system_file:s0")
                .into(),
            entries,
        })
    }
}

pub(crate) fn read_superblock(file: &File) -> Result<ErofsSuperblock> {
    let mut sb = [0u8; 128];
    file.read_exact_at(&mut sb, EROFS_SUPER_OFFSET)?;
    let magic = u32_le(&sb, 0);
    if magic != EROFS_SUPER_MAGIC {
        return Err(Error::InvalidFormat(format!(
            "invalid EROFS magic: {magic:#x}"
        )));
    }

    let feature_compat = u32_le(&sb, 8);
    let blkszbits = sb[12];
    let block_size = 1u32
        .checked_shl(u32::from(blkszbits))
        .ok_or_else(|| Error::InvalidFormat("invalid EROFS blkszbits".into()))?;
    let root_nid = u64::from(u16_le(&sb, 14));
    let inos = u64_le(&sb, 16);
    let build_time = u64_le(&sb, 24);
    let blocks = u32_le(&sb, 36);
    let meta_blkaddr = u32_le(&sb, 40);
    let xattr_blkaddr = u32_le(&sb, 44);
    let uuid = format_uuid(&sb[48..64]);
    let vol_raw = &sb[64..80];
    let vol_end = vol_raw.iter().position(|&b| b == 0).unwrap_or(16);
    let volume_name = String::from_utf8_lossy(&vol_raw[..vol_end]).into_owned();
    let feature_incompat = u32_le(&sb, 80);

    Ok(ErofsSuperblock {
        block_size,
        blocks,
        inos,
        root_nid,
        meta_blkaddr,
        xattr_blkaddr,
        build_time,
        feature_compat,
        feature_incompat,
        uuid,
        volume_name,
    })
}

pub(crate) struct ParsedInode {
    pub(crate) ver: u16,
    pub(crate) layout: u16,
    pub(crate) inode_size: u64,
    pub(crate) mode: u32,
    pub(crate) nlink: u32,
    pub(crate) size: u64,
    pub(crate) raw_blkaddr: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: u64,
    pub(crate) xattr_icount: u16,
    pub(crate) xattr_size: u64,
}

/// Decompress a `FLAT_COMPRESSION_LEGACY` (layout `1`) LZ4/LZ4HC EROFS file directly in pure Rust.
/// Returns `Ok(None)` when the layout is not legacy or uses non-LZ4 compression so callers can
/// fall back to `dump.erofs` / `fsck.erofs`.
pub(crate) fn read_compressed_file_lz4(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<Option<Vec<u8>>> {
    const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;
    const Z_EROFS_LCLUSTER_TYPE_PLAIN: u16 = 0;
    const Z_EROFS_LCLUSTER_TYPE_HEAD1: u16 = 1;
    const Z_EROFS_LCLUSTER_TYPE_NONHEAD: u16 = 2;

    if inode.layout != EROFS_INODE_FLAT_COMPRESSION_LEGACY {
        return Ok(None);
    }
    let blksz = u64::from(sb.block_size);
    let lcluster_size = sb.block_size as usize;
    let n_lclusters = inode.size.div_ceil(blksz) as usize;
    if n_lclusters == 0 {
        return Ok(Some(Vec::new()));
    }

    // Legacy map header sits immediately after inode + xattrs, 8-byte aligned.
    let map_off = (inode_off + inode.inode_size + inode.xattr_size + 7) & !7;
    let mut hdr = [0u8; 8];
    file.read_exact_at(&mut hdr, map_off)?;
    let advise = u16::from_le_bytes([hdr[4], hdr[5]]);
    let algo_type = hdr[6];
    // Algorithm 0 = LZ4/LZ4HC (head1); skip legacy/unsupported algorithms or big pclusters (>1 block).
    let algo_head1 = algo_type & 0x0f;
    let h_clusterbits = (hdr[7] & 0x07) as u32;
    if algo_head1 != 0 || advise & 0x0001 != 0 || h_clusterbits != 0 {
        return Ok(None);
    }

    let mut idxs = vec![0u8; n_lclusters * 8];
    file.read_exact_at(&mut idxs, map_off + 8)?;

    let mut out = Vec::with_capacity(inode.size as usize);
    let mut comp_buf = vec![0u8; lcluster_size];
    let mut decomp_buf = vec![0u8; lcluster_size * 2];

    for i in 0..n_lclusters {
        let base = i * 8;
        let di_advise = u16::from_le_bytes([idxs[base], idxs[base + 1]]);
        let ltype = di_advise & 0x0003;
        let di_clusterofs = u16::from_le_bytes([idxs[base + 2], idxs[base + 3]]) as usize;
        let di_blkaddr = u32::from_le_bytes([
            idxs[base + 4],
            idxs[base + 5],
            idxs[base + 6],
            idxs[base + 7],
        ]);

        if ltype == Z_EROFS_LCLUSTER_TYPE_PLAIN {
            file.read_exact_at(&mut comp_buf, u64::from(di_blkaddr) * blksz)?;
            out.extend_from_slice(&comp_buf);
        } else if ltype == Z_EROFS_LCLUSTER_TYPE_HEAD1 {
            file.read_exact_at(&mut comp_buf, u64::from(di_blkaddr) * blksz)?;
            let src = strip_lz4_leading_zeros(&comp_buf);
            let Ok(written) = lz4_flex::block::decompress_into(src, &mut decomp_buf) else {
                return Ok(None);
            };
            let take_end = written.min(decomp_buf.len());
            if di_clusterofs < take_end {
                out.extend_from_slice(&decomp_buf[di_clusterofs..take_end]);
            }
        } else if ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
            // Covered by the preceding HEAD1 pcluster's decompressed bytes.
            continue;
        } else {
            return Ok(None);
        }
    }

    if out.len() < inode.size as usize {
        return Ok(None);
    }
    out.truncate(inode.size as usize);
    Ok(Some(out))
}

fn strip_lz4_leading_zeros(block: &[u8]) -> &[u8] {
    let first_nz = block.iter().position(|&b| b != 0).unwrap_or(block.len());
    &block[first_nz..]
}

pub(crate) fn read_inode(file: &File, sb: &ErofsSuperblock, nid: u64) -> Result<(u64, ParsedInode)> {
    let off = u64::from(sb.meta_blkaddr) * u64::from(sb.block_size) + nid * 32;
    let mut buf = [0u8; 64];
    file.read_exact_at(&mut buf[..32], off)?;

    let i_format = u16_le(&buf, 0);
    let ver = i_format & 1;
    let layout = (i_format >> 1) & 7;
    let xattr_icount = u16_le(&buf, 2);
    let mode = u32::from(u16_le(&buf, 4));

    let parsed = if ver == EROFS_INODE_LAYOUT_COMPACT {
        let nlink = u32::from(u16_le(&buf, 6));
        let size = u64::from(u32_le(&buf, 8));
        let raw_blkaddr = u32_le(&buf, 16);
        let uid = u32::from(u16_le(&buf, 24));
        let gid = u32::from(u16_le(&buf, 26));
        ParsedInode {
            ver,
            layout,
            inode_size: 32,
            mode,
            nlink,
            size,
            raw_blkaddr,
            uid,
            gid,
            mtime: sb.build_time,
            xattr_icount,
            xattr_size: xattr_ibody_size(xattr_icount),
        }
    } else if ver == EROFS_INODE_LAYOUT_EXTENDED {
        file.read_exact_at(&mut buf[32..64], off + 32)?;
        let size = u64_le(&buf, 8);
        let raw_blkaddr = u32_le(&buf, 16);
        let uid = u32_le(&buf, 24);
        let gid = u32_le(&buf, 28);
        let mtime = u64_le(&buf, 32);
        let nlink = u32_le(&buf, 44);
        ParsedInode {
            ver,
            layout,
            inode_size: 64,
            mode,
            nlink,
            size,
            raw_blkaddr,
            uid,
            gid,
            mtime,
            xattr_icount,
            xattr_size: xattr_ibody_size(xattr_icount),
        }
    } else {
        return Err(Error::InvalidFormat(format!(
            "unsupported EROFS inode version {ver}"
        )));
    };

    Ok((off, parsed))
}

fn read_xattrs(
    file: &File,
    sb: &ErofsSuperblock,
    inode_off: u64,
    inode: &ParsedInode,
) -> Result<(Option<String>, BTreeMap<String, String>)> {
    let mut selinux = None;
    let mut extras = BTreeMap::new();
    if inode.xattr_icount == 0 || inode.xattr_size < 12 {
        return Ok((selinux, extras));
    }

    let mut xb = vec![0u8; inode.xattr_size as usize];
    file.read_exact_at(&mut xb, inode_off + inode.inode_size)?;
    let shared_cnt = usize::from(xb[4]);
    let shared_base = u64::from(sb.xattr_blkaddr) * u64::from(sb.block_size);

    for i in 0..shared_cnt {
        let sid_off = 12 + i * 4;
        if sid_off + 4 > xb.len() {
            break;
        }
        let sid = u64::from(u32_le(&xb, sid_off));
        let mut sh = [0u8; 4];
        file.read_exact_at(&mut sh, shared_base + sid * 4)?;
        let (k, v) = read_xattr_entry(file, shared_base + sid * 4 + 4, &sh)?;
        store_xattr(k, v, &mut selinux, &mut extras);
    }

    let mut pos = 12 + shared_cnt * 4;
    while pos + 4 <= xb.len() {
        let name_len = usize::from(xb[pos]);
        let name_index = xb[pos + 1];
        let val_len = usize::from(u16_le(&xb, pos + 2));
        pos += 4;
        if name_len == 0 && val_len == 0 {
            break;
        }
        let end = pos + name_len + val_len;
        if end > xb.len() {
            break;
        }
        let name = String::from_utf8_lossy(&xb[pos..pos + name_len]);
        let key = format!("{}{name}", xattr_prefix(name_index));
        let val_bytes = &xb[pos + name_len..end];
        store_xattr(key, val_bytes.to_vec(), &mut selinux, &mut extras);
        pos = (end + 3) & !3;
    }

    Ok((selinux, extras))
}

fn read_xattr_entry(file: &File, data_off: u64, hdr: &[u8; 4]) -> Result<(String, Vec<u8>)> {
    let name_len = usize::from(hdr[0]);
    let name_index = hdr[1];
    let val_len = usize::from(u16_le(hdr, 2));
    let mut kv = vec![0u8; name_len + val_len];
    file.read_exact_at(&mut kv, data_off)?;
    let name = String::from_utf8_lossy(&kv[..name_len]);
    let key = format!("{}{name}", xattr_prefix(name_index));
    Ok((key, kv[name_len..].to_vec()))
}

fn store_xattr(
    key: String,
    val: Vec<u8>,
    selinux: &mut Option<String>,
    extras: &mut BTreeMap<String, String>,
) {
    if key == "security.selinux" {
        let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
        *selinux = Some(String::from_utf8_lossy(&val[..end]).into_owned());
    } else if let Ok(s) = std::str::from_utf8(&val) {
        extras.insert(key, s.trim_end_matches('\0').to_string());
    } else {
        let mut hex = String::with_capacity(2 + val.len() * 2);
        hex.push_str("0x");
        for b in val {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        extras.insert(key, hex);
    }
}

fn xattr_prefix(idx: u8) -> &'static str {
    match idx {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        5 => "lustre.",
        6 => "security.",
        _ => "",
    }
}

pub(crate) fn read_dir_entries(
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
                file.read_exact_at(&mut buf[..full_len as usize], u64::from(inode.raw_blkaddr) * blksz)?;
            }
            if tail_len > 0 {
                let tail_off = inode_off + inode.inode_size + inode.xattr_size;
                file.read_exact_at(&mut buf[full_len as usize..], tail_off)?;
            }
            buf
        }
        EROFS_INODE_FLAT_COMPRESSION | EROFS_INODE_FLAT_COMPRESSION_LEGACY => {
            return Err(Error::InvalidFormat(
                "compressed EROFS directories are not yet supported by metadata scanner".into(),
            ));
        }
        other => {
            return Err(Error::InvalidFormat(format!(
                "unsupported EROFS directory layout {other}"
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
        let first_nameoff = usize::from(u16_le(block, 8));
        if first_nameoff < 12 || first_nameoff > block.len() {
            break;
        }
        let count = first_nameoff / 12;
        for i in 0..count {
            let d = &block[i * 12..(i + 1) * 12];
            let child_nid = u64_le(d, 0);
            let nameoff = usize::from(u16_le(d, 8));
            let file_type = d[10];
            let next_nameoff = if i + 1 < count {
                usize::from(u16_le(&block[(i + 1) * 12..(i + 2) * 12], 8))
            } else {
                block.len()
            };
            if nameoff >= block.len() || next_nameoff < nameoff || next_nameoff > block.len() {
                continue;
            }
            let raw_name = &block[nameoff..next_nameoff];
            let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            out.push((name, child_nid, file_type));
        }
        off += blksz as usize;
    }

    Ok(out)
}

fn walk_dir(
    file: &File,
    sb: &ErofsSuperblock,
    nid: u64,
    path: &str,
    visited: &mut HashSet<u64>,
    out: &mut BTreeMap<String, FsEntryMeta>,
) -> Result<()> {
    let (inode_off, inode) = read_inode(file, sb, nid)?;
    let (selinux, xattrs) = read_xattrs(file, sb, inode_off, &inode)?;
    let kind = match inode.mode & S_IFMT {
        S_IFDIR => "dir",
        S_IFLNK => "symlink",
        _ => "file",
    };

    out.insert(
        path.to_string(),
        FsEntryMeta {
            path: path.to_string(),
            kind: kind.into(),
            uid: inode.uid,
            gid: inode.gid,
            mode: inode.mode & 0o7777,
            mtime: inode.mtime,
            selinux,
            xattrs,
        },
    );

    if kind == "dir" && visited.insert(nid) {
        let children = read_dir_entries(file, sb, inode_off, &inode)?;
        for (name, child_nid, child_ft) in children {
            let child_path = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            if child_ft == EROFS_FT_DIR {
                walk_dir(file, sb, child_nid, &child_path, visited, out)?;
            } else {
                let (c_off, c_inode) = read_inode(file, sb, child_nid)?;
                let (c_selinux, c_xattrs) = read_xattrs(file, sb, c_off, &c_inode)?;
                let c_kind = if c_inode.mode & S_IFMT == S_IFLNK {
                    "symlink"
                } else {
                    "file"
                };
                out.insert(
                    child_path.clone(),
                    FsEntryMeta {
                        path: child_path,
                        kind: c_kind.into(),
                        uid: c_inode.uid,
                        gid: c_inode.gid,
                        mode: c_inode.mode & 0o7777,
                        mtime: c_inode.mtime,
                        selinux: c_selinux,
                        xattrs: c_xattrs,
                    },
                );
            }
        }
    }

    Ok(())
}

fn infer_default_selinux(entries: &BTreeMap<String, FsEntryMeta>) -> String {
    if let Some(root) = entries.get("/")
        && let Some(ctx) = &root.selinux
    {
        return ctx.clone();
    }
    "u:object_r:system_file:s0".into()
}

fn format_uuid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[inline]
fn xattr_ibody_size(icount: u16) -> u64 {
    if icount == 0 {
        0
    } else {
        12 + u64::from(icount - 1) * 4
    }
}

#[inline]
fn u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
