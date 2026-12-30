//! Pure-Rust APK alignment (`zipalign` replacement).
//!
//! Reference: `RivaExits0/RV-Tools` (`src/apk/align.rs`, MIT).
//! Aligns uncompressed (`STORED`) entries to 4 bytes by default, and aligns
//! uncompressed `.so` native libraries / `resources.arsc` (or all stored entries
//! when `page_align` is set) to 4096 bytes (or 16384 bytes) by inserting zero-filled
//! padding into the ZIP local file header's extra field.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::{Error, Result};

const LFH_SIG: u32 = 0x0403_4B50;
const CDH_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const STORE_METHOD: u16 = 0;

/// Align `in_apk` and write the aligned ZIP/APK to `out_apk`.
///
/// - `align`: default byte alignment for `STORED` entries (typically `4`).
/// - `page_align`: when `true`, aligns `STORED` `.so` files (and `resources.arsc` on 4 KiB) to `page_size` (typically `4096`).
pub fn zipalign(in_apk: &Path, out_apk: &Path, align: u64, page_align: bool, page_size: u64) -> Result<usize> {
    let mut src = File::open(in_apk)?;
    let len = src.metadata()?.len();
    let eocd_off = find_eocd(&mut src, len)?;

    let mut eocd = [0u8; 22];
    src.seek(SeekFrom::Start(eocd_off))?;
    src.read_exact(&mut eocd)?;
    let total_entries = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
    let mut comment = vec![0u8; comment_len];
    if comment_len > 0 {
        src.read_exact(&mut comment)?;
    }

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| Error::InvalidFormat("ZIP central directory range overflow".into()))?;
    if cd_end > len || cd_size > 256 * 1024 * 1024 {
        return Err(Error::InvalidFormat(
            "ZIP central directory out of bounds or exceeds limit".into(),
        ));
    }

    src.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    src.read_exact(&mut cd_buf)?;

    let same_path = in_apk == out_apk
        || matches!(
            (std::fs::canonicalize(in_apk), std::fs::canonicalize(out_apk)),
            (Ok(a), Ok(b)) if a == b
        );
    let tmp_out = if same_path {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let parent = out_apk
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = out_apk
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("aligned.apk");
        Some(parent.join(format!(".{name}.opreker_tmp_{}_{n}", std::process::id())))
    } else {
        None
    };
    let write_path = tmp_out.as_deref().unwrap_or(out_apk);
    let mut dst = File::create(write_path)?;
    let mut new_cd = Vec::with_capacity(cd_buf.len());
    let mut cur_out_off = 0u64;
    let mut cd_pos = 0usize;
    let mut aligned_count = 0usize;

    for _ in 0..total_entries {
        if cd_pos + 46 > cd_buf.len() {
            return Err(Error::InvalidFormat("truncated ZIP central directory".into()));
        }
        let sig = u32::from_le_bytes([
            cd_buf[cd_pos],
            cd_buf[cd_pos + 1],
            cd_buf[cd_pos + 2],
            cd_buf[cd_pos + 3],
        ]);
        if sig != CDH_SIG {
            return Err(Error::InvalidFormat(format!("invalid CDH signature {sig:#x}")));
        }
        let method = u16::from_le_bytes([cd_buf[cd_pos + 10], cd_buf[cd_pos + 11]]);
        let comp_size = u32::from_le_bytes([
            cd_buf[cd_pos + 20],
            cd_buf[cd_pos + 21],
            cd_buf[cd_pos + 22],
            cd_buf[cd_pos + 23],
        ]) as u64;
        let flags = u16::from_le_bytes([cd_buf[cd_pos + 8], cd_buf[cd_pos + 9]]);
        let fname_len = u16::from_le_bytes([cd_buf[cd_pos + 28], cd_buf[cd_pos + 29]]) as usize;
        let cextra_len = u16::from_le_bytes([cd_buf[cd_pos + 30], cd_buf[cd_pos + 31]]) as usize;
        let ccomment_len = u16::from_le_bytes([cd_buf[cd_pos + 32], cd_buf[cd_pos + 33]]) as usize;
        let old_lfh_off = u32::from_le_bytes([
            cd_buf[cd_pos + 42],
            cd_buf[cd_pos + 43],
            cd_buf[cd_pos + 44],
            cd_buf[cd_pos + 45],
        ]) as u64;

        let entry_end = cd_pos + 46 + fname_len + cextra_len + ccomment_len;
        if entry_end > cd_buf.len() {
            return Err(Error::InvalidFormat("truncated ZIP CDH entry".into()));
        }
        let name = String::from_utf8_lossy(&cd_buf[cd_pos + 46..cd_pos + 46 + fname_len]);

        // Read local file header.
        let mut lfh = [0u8; 30];
        src.seek(SeekFrom::Start(old_lfh_off))?;
        src.read_exact(&mut lfh)?;
        let lsig = u32::from_le_bytes([lfh[0], lfh[1], lfh[2], lfh[3]]);
        if lsig != LFH_SIG {
            return Err(Error::InvalidFormat(format!("invalid LFH signature {lsig:#x} for {name}")));
        }
        let lfname_len = u16::from_le_bytes([lfh[26], lfh[27]]) as usize;
        let lextra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as usize;
        let mut lfname = vec![0u8; lfname_len];
        src.read_exact(&mut lfname)?;
        let mut lextra = vec![0u8; lextra_len];
        if lextra_len > 0 {
            src.read_exact(&mut lextra)?;
        }

        // Compute target alignment.
        let target_align = if method == STORE_METHOD {
            if page_align && name.ends_with(".so") {
                page_size.max(align)
            } else {
                align
            }
        } else {
            1
        };

        // Strip previous zero-only padding from end? Keep extra intact and add minimal pad.
        let data_start_unpadded = cur_out_off + 30 + lfname_len as u64 + lextra.len() as u64;
        let pad = if target_align > 1 {
            let rem = data_start_unpadded % target_align;
            if rem == 0 {
                0
            } else {
                (target_align - rem) as usize
            }
        } else {
            0
        };
        if pad > 0 {
            let new_extra_len = lextra.len() + pad;
            if new_extra_len > u16::MAX as usize {
                return Err(Error::InvalidFormat(format!("ZIP extra field overflow for {name}")));
            }
            lextra.resize(new_extra_len, 0);
            lfh[28..30].copy_from_slice(&(new_extra_len as u16).to_le_bytes());
            aligned_count += 1;
        }

        let new_lfh_off = cur_out_off;
        dst.write_all(&lfh)?;
        dst.write_all(&lfname)?;
        dst.write_all(&lextra)?;
        cur_out_off += 30 + lfname_len as u64 + lextra.len() as u64;

        // Copy entry payload.
        let data_off = old_lfh_off + 30 + lfname_len as u64 + lextra_len as u64;
        src.seek(SeekFrom::Start(data_off))?;
        copy_exact(&mut src, &mut dst, comp_size)?;
        cur_out_off += comp_size;

        // Copy optional data descriptor (bit 3).
        if flags & 0x0008 != 0 {
            let mut dd = [0u8; 16];
            let n = src.read(&mut dd[..4])?;
            if n == 4 {
                if u32::from_le_bytes([dd[0], dd[1], dd[2], dd[3]]) == 0x0807_4B50 {
                    src.read_exact(&mut dd[4..16])?;
                    dst.write_all(&dd)?;
                    cur_out_off += 16;
                } else {
                    src.read_exact(&mut dd[4..12])?;
                    dst.write_all(&dd[..12])?;
                    cur_out_off += 12;
                }
            }
        }

        // Write updated CDH entry with new LFH offset.
        let mut cd_entry = cd_buf[cd_pos..entry_end].to_vec();
        cd_entry[42..46].copy_from_slice(&(new_lfh_off as u32).to_le_bytes());
        new_cd.extend_from_slice(&cd_entry);
        cd_pos = entry_end;
    }

    let new_cd_off = cur_out_off;
    dst.write_all(&new_cd)?;
    eocd[12..16].copy_from_slice(&(new_cd.len() as u32).to_le_bytes());
    eocd[16..20].copy_from_slice(&(new_cd_off as u32).to_le_bytes());
    dst.write_all(&eocd)?;
    if !comment.is_empty() {
        dst.write_all(&comment)?;
    }
    dst.flush()?;
    drop(dst);
    drop(src);
    if let Some(tmp) = tmp_out {
        std::fs::rename(&tmp, out_apk)?;
    }
    Ok(aligned_count)
}

pub(crate) fn find_eocd(file: &mut File, len: u64) -> Result<u64> {
    if len < 22 {
        return Err(Error::InvalidFormat("file too small to be a ZIP/APK".into()));
    }
    let search_len = len.min(65535 + 22) as usize;
    let start = len - search_len as u64;
    let mut buf = vec![0u8; search_len];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut buf)?;
    for i in (0..=buf.len() - 22).rev() {
        if u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) == EOCD_SIG {
            let clen = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as usize;
            if i + 22 + clen == buf.len() {
                return Ok(start + i as u64);
            }
        }
    }
    Err(Error::InvalidFormat("ZIP End of Central Directory not found".into()))
}

fn copy_exact(src: &mut File, dst: &mut File, mut remaining: u64) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = (remaining as usize).min(buf.len());
        src.read_exact(&mut buf[..take])?;
        dst.write_all(&buf[..take])?;
        remaining -= take as u64;
    }
    Ok(())
}
