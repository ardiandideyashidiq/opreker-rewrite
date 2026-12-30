//! Pure-Rust APK Signing Block (v2/v3) parser & certificate inspector.
//!
//! Reference: `RivaExits0/RV-Tools` (`src/signer/*`, MIT) and `Its-Just-Nans/apksig` (MIT).
//! Replaces `openssl`, `keytool`, and ad-hoc Python APK Signing Block scripts for:
//! - Dumping DER certificate hex (for `mac_permissions.xml`)
//! - Computing SHA-256 digests and Android `PackageSignatures` Java `Arrays.hashCode`

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::apk_align::find_eocd;
use crate::fs_utils::{Sha256, to_hex};
use crate::{Error, Result};

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
pub const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871A;
pub const APK_SIG_SCHEME_V3_ID: u32 = 0xF053_68C0;

/// Metadata extracted from one APK v2/v3 signer certificate.
#[derive(Debug, Clone)]
pub struct ApkCertInfo {
    pub scheme: &'static str,
    pub block_id: u32,
    pub der: Vec<u8>,
    pub sha256_hex: String,
    pub java_hashcode: u32,
}

/// Android `Arrays.hashCode(byte[])` matching `dumpsys package` `signatures:[...]`.
pub fn java_bytes_hashcode(data: &[u8]) -> u32 {
    let mut h: u32 = 1;
    for &b in data {
        let sb = i32::from(b as i8) as u32;
        h = h.wrapping_mul(31).wrapping_add(sb);
    }
    h
}

/// Parse APK Signing Block v2/v3 certificates from an APK file.
pub fn extract_apk_certs(apk_path: &Path) -> Result<Vec<ApkCertInfo>> {
    let mut f = File::open(apk_path)?;
    let len = f.metadata()?.len();
    let eocd_off = find_eocd(&mut f, len)?;

    let mut eocd = [0u8; 22];
    f.seek(SeekFrom::Start(eocd_off))?;
    f.read_exact(&mut eocd)?;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    if cd_offset < 32 {
        return Ok(Vec::new());
    }

    let mut footer = [0u8; 24];
    f.seek(SeekFrom::Start(cd_offset - 24))?;
    f.read_exact(&mut footer)?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return Ok(Vec::new());
    }
    let block_size = u64::from_le_bytes([
        footer[0], footer[1], footer[2], footer[3], footer[4], footer[5], footer[6], footer[7],
    ]);
    let block_total = block_size
        .checked_add(8)
        .ok_or_else(|| Error::InvalidFormat("corrupt APK Signing Block size".into()))?;
    let block_start = cd_offset
        .checked_sub(block_total)
        .ok_or_else(|| Error::InvalidFormat("corrupt APK Signing Block size".into()))?;
    let pairs_start = block_start
        .checked_add(8)
        .ok_or_else(|| Error::InvalidFormat("APK Signing Block offset overflow".into()))?;
    let pairs_end = cd_offset
        .checked_sub(24)
        .ok_or_else(|| Error::InvalidFormat("APK Signing Block footer out of bounds".into()))?;
    if pairs_start > pairs_end || pairs_end > len {
        return Err(Error::InvalidFormat("APK Signing Block bounds invalid".into()));
    }
    let pairs_len_u64 = pairs_end - pairs_start;
    if pairs_len_u64 > 64 * 1024 * 1024 {
        return Err(Error::InvalidFormat("APK Signing Block exceeds 64 MiB limit".into()));
    }
    let pairs_len = pairs_len_u64 as usize;

    f.seek(SeekFrom::Start(pairs_start))?;
    let mut pairs = vec![0u8; pairs_len];
    f.read_exact(&mut pairs)?;

    let mut certs = Vec::new();
    let mut pos = 0usize;
    while pos.checked_add(12).is_some_and(|e| e <= pairs.len()) {
        let pair_len = u64::from_le_bytes([
            pairs[pos],
            pairs[pos + 1],
            pairs[pos + 2],
            pairs[pos + 3],
            pairs[pos + 4],
            pairs[pos + 5],
            pairs[pos + 6],
            pairs[pos + 7],
        ]);
        let id = u32::from_le_bytes([
            pairs[pos + 8],
            pairs[pos + 9],
            pairs[pos + 10],
            pairs[pos + 11],
        ]);
        let val_start = pos + 12;
        let Ok(pair_len_usize) = usize::try_from(pair_len) else {
            break;
        };
        let Some(val_end) = pos.checked_add(8).and_then(|v| v.checked_add(pair_len_usize)) else {
            break;
        };
        if val_end > pairs.len() || val_start > val_end {
            break;
        }
        let val = &pairs[val_start..val_end];
        if id == APK_SIG_SCHEME_V2_ID || id == APK_SIG_SCHEME_V3_ID {
            let scheme = if id == APK_SIG_SCHEME_V2_ID { "v2" } else { "v3" };
            if let Some(der) = parse_first_signer_cert(val) {
                let sha256_hex = to_hex(&Sha256::digest(&der));
                let java_hashcode = java_bytes_hashcode(&der);
                certs.push(ApkCertInfo {
                    scheme,
                    block_id: id,
                    der,
                    sha256_hex,
                    java_hashcode,
                });
            }
        }
        pos = val_end;
    }
    Ok(certs)
}

fn parse_first_signer_cert(val: &[u8]) -> Option<Vec<u8>> {
    // signers-seq len (4) | signer len (4) | signed_data len (4) | digests len (4) | digests | certs len (4) | cert len (4) | cert
    if val.len() < 16 {
        return None;
    }
    let sd_len = u32::from_le_bytes([val[8], val[9], val[10], val[11]]) as usize;
    let sd_end = 12usize.checked_add(sd_len)?;
    let sd = val.get(12..sd_end)?;
    if sd.len() < 8 {
        return None;
    }
    let digests_len = u32::from_le_bytes([sd[0], sd[1], sd[2], sd[3]]) as usize;
    let certs_off = 4usize.checked_add(digests_len)?;
    let cert_header_end = certs_off.checked_add(8)?;
    if sd.len() < cert_header_end {
        return None;
    }
    let cert_len = u32::from_le_bytes([
        sd[certs_off + 4],
        sd[certs_off + 5],
        sd[certs_off + 6],
        sd[certs_off + 7],
    ]) as usize;
    let cert_end = cert_header_end.checked_add(cert_len)?;
    let cert = sd.get(cert_header_end..cert_end)?;
    Some(cert.to_vec())
}

/// Remove `META-INF/*.{SF,RSA,DSA,EC,MF}` signature entries when copying an APK
/// and optionally replace ZIP entries (pure-Rust surgical DEX/manifest injection).
pub fn inject_zip_entries(
    in_apk: &Path,
    out_apk: &Path,
    replacements: &[(String, Vec<u8>)],
    strip_meta_inf_sigs: bool,
) -> Result<()> {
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
            .unwrap_or("patched.apk");
        Some(parent.join(format!(".{name}.opreker_tmp_{}_{n}", std::process::id())))
    } else {
        None
    };
    let write_path = tmp_out.as_deref().unwrap_or(out_apk);

    let src_file = File::open(in_apk)?;
    let mut zin = zip::ZipArchive::new(src_file)
        .map_err(|e| Error::InvalidFormat(format!("invalid apk {}: {e}", in_apk.display())))?;
    let dst_file = File::create(write_path)?;
    let mut zout = zip::ZipWriter::new(dst_file);

    let mut replaced_names = std::collections::HashSet::new();
    for i in 0..zin.len() {
        let mut entry = zin.by_index(i).map_err(|e| Error::InvalidFormat(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| Error::InvalidFormat(e.to_string()))?
            .into_owned();
        if strip_meta_inf_sigs && is_meta_inf_sig(&name) {
            continue;
        }
        let method = entry.compression();
        let opts = zip::write::SimpleFileOptions::default().compression_method(method);
        zout.start_file(&name, opts)
            .map_err(|e| Error::InvalidFormat(e.to_string()))?;
        if let Some((_, new_data)) = replacements.iter().find(|(k, _)| k == &name) {
            use std::io::Write;
            zout.write_all(new_data)?;
            replaced_names.insert(name);
        } else {
            std::io::copy(&mut entry, &mut zout)?;
        }
    }

    // Add any replacement entries that weren't already present.
    for (name, data) in replacements {
        if replaced_names.contains(name) {
            continue;
        }
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zout.start_file(name, opts)
            .map_err(|e| Error::InvalidFormat(e.to_string()))?;
        use std::io::Write;
        zout.write_all(data)?;
    }

    zout.finish().map_err(|e| Error::InvalidFormat(e.to_string()))?;
    drop(zin);
    if let Some(tmp) = tmp_out {
        std::fs::rename(&tmp, out_apk)?;
    }
    Ok(())
}

fn is_meta_inf_sig(name: &str) -> bool {
    if !name.starts_with("META-INF/") {
        return false;
    }
    name.ends_with(".SF")
        || name.ends_with(".RSA")
        || name.ends_with(".DSA")
        || name.ends_with(".EC")
        || name.ends_with(".MF")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_hashcode_matches_known_array() {
        // Arrays.hashCode(new byte[]{1, 2, 3}) = 31*(31*(31*1 + 1) + 2) + 3 = 30817
        assert_eq!(java_bytes_hashcode(&[1, 2, 3]), 30817);
    }
}
