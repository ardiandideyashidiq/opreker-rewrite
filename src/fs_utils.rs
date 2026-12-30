//! Pure-Rust host filesystem & archive utilities.
//!
//! Replaces `unzip`, `file`, `sha256sum`, `grep`, and `find` inside `opreker`
//! so workflows never spawn external host binaries.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use zip::ZipArchive;

use crate::erofs::{EROFS_SUPER_MAGIC, EROFS_SUPER_OFFSET};
use crate::sparse::SPARSE_MAGIC;
use crate::{Error, Result};

/// List or extract entries from a ZIP/APK/JAR/APEX archive.
pub fn cmd_unzip(archive: &Path, list_only: bool, entries: &[String], out_dir: Option<&Path>) -> Result<()> {
    let file = File::open(archive)?;
    let mut zip = ZipArchive::new(file)
        .map_err(|e| Error::InvalidFormat(format!("invalid zip {}: {e}", archive.display())))?;

    if list_only {
        for i in 0..zip.len() {
            let entry = zip.by_index(i).map_err(|e| Error::InvalidFormat(e.to_string()))?;
            let name = entry.name().map_err(|e| Error::InvalidFormat(e.to_string()))?;
            println!("{:>10}  {name}", entry.size());
        }
        return Ok(());
    }

    let target = out_dir.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(target)?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| Error::InvalidFormat(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| Error::InvalidFormat(e.to_string()))?
            .into_owned();
        if !entries.is_empty() && !entries.iter().any(|p| p == &name || name.starts_with(p)) {
            continue;
        }
        let Some(safe_rel) = entry.enclosed_name() else {
            continue;
        };
        let out_path = target.join(safe_rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            io::copy(&mut entry, &mut out_file)?;
        }
    }
    Ok(())
}

/// Identify a file's format using magic bytes (no external `file` command).
pub fn identify_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut head = [0u8; 2048];
    let n = read_up_to(&mut f, &mut head)?;
    let b = &head[..n];

    if n >= 4 && b.starts_with(b"ABX\0") {
        return Ok("Android Binary XML (ABX)".into());
    }
    if n >= 4 && u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == SPARSE_MAGIC {
        return Ok("Android sparse image".into());
    }
    if n >= (EROFS_SUPER_OFFSET as usize) + 4 {
        let o = EROFS_SUPER_OFFSET as usize;
        if u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) == EROFS_SUPER_MAGIC {
            return Ok("EROFS filesystem image".into());
        }
    }
    if n >= 1082 && u16::from_le_bytes([b[1080], b[1081]]) == 0xEF53 {
        return Ok("Linux ext2/ext3/ext4 filesystem image".into());
    }
    if n >= 4 && b.starts_with(b"PK\x03\x04") {
        return Ok("ZIP/APK/JAR/APEX archive".into());
    }
    if n >= 8 && b.starts_with(b"dex\n") {
        let ver = String::from_utf8_lossy(&b[4..7]);
        return Ok(format!("Dalvik dex file version {ver}"));
    }
    if n >= 4 && b.starts_with(b"\x7fELF") {
        return Ok("ELF binary".into());
    }
    if n >= 4 && b[0] == 0x03 && b[1] == 0x00 && b[2] == 0x08 && b[3] == 0x00 {
        return Ok("Android binary XML (AXML)".into());
    }
    if n >= 4 && b[0] == 0x02 && b[1] == 0x00 && b[2] == 0x0C && b[3] == 0x00 {
        return Ok("Android resources.arsc".into());
    }
    if n >= 4 && b.starts_with(b"\xfe\xed\xfe\xed") {
        return Ok("Java KeyStore (JKS)".into());
    }
    if n >= 4 && b[0] == 0x30 && b[1] == 0x82 {
        return Ok("ASN.1 DER / PKCS#12 / X.509 data".into());
    }
    if n > 0 && b.iter().all(|&c| c.is_ascii() || c >= 0xC0 || c == b'\n' || c == b'\r' || c == b'\t') {
        return Ok(format!("Text file ({len} bytes)"));
    }
    Ok(format!("Binary data ({len} bytes)"))
}

/// Pure-Rust SHA-256 hex digest of a file (FIPS 180-4, zero dependencies).
pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(to_hex(&h.finalize()))
}

/// Pure-Rust substring grep across files/directories.
pub fn grep_paths(pattern: &str, paths: &[PathBuf], ignore_case: bool) -> Result<usize> {
    let needle = if ignore_case {
        pattern.to_ascii_lowercase()
    } else {
        pattern.to_string()
    };
    let mut hits = 0usize;
    for path in paths {
        grep_one(path, &needle, ignore_case, &mut hits)?;
    }
    Ok(hits)
}

fn grep_one(path: &Path, needle: &str, ignore_case: bool, hits: &mut usize) -> Result<()> {
    if path.is_dir() && !path.is_symlink() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            grep_one(&entry.path(), needle, ignore_case, hits)?;
        }
        return Ok(());
    }
    if path.is_symlink() {
        return Ok(());
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(());
    };
    for (idx, line) in text.lines().enumerate() {
        let matched = if ignore_case {
            line.to_ascii_lowercase().contains(needle)
        } else {
            line.contains(needle)
        };
        if matched {
            println!("{}:{}:{line}", path.display(), idx + 1);
            *hits += 1;
        }
    }
    Ok(())
}

/// Pure-Rust recursive file finder.
pub fn find_paths(root: &Path, name_filter: Option<&str>, max_depth: Option<usize>) -> Result<()> {
    find_rec(root, name_filter, max_depth, 0)
}

fn find_rec(dir: &Path, name_filter: Option<&str>, max_depth: Option<usize>, depth: usize) -> Result<()> {
    if max_depth.is_some_and(|m| depth > m) {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_filter.is_none_or(|f| name_s.contains(f)) {
            println!("{}", p.display());
        }
        if p.is_dir() && !p.is_symlink() {
            find_rec(&p, name_filter, max_depth, depth + 1)?;
        }
    }
    Ok(())
}

fn read_up_to(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.read(&mut buf[off..])?;
        if n == 0 {
            break;
        }
        off += n;
    }
    Ok(off)
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0x0F) as usize] as char);
    }
    s
}

/// Minimal zero-dependency SHA-256 implementation (FIPS 180-4).
pub(crate) struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

const K256: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
                0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.bit_len += (data.len() as u64) * 8;
        while !data.is_empty() {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_abc_vector() {
        let got = to_hex(&Sha256::digest(b"abc"));
        assert_eq!(
            got,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
