//! Pure-Rust Dalvik Executable (DEX 035–040) parser & query engine.
//!
//! Reference: `RivaExits0/RV-Tools` (`src/dex/*`, MIT) and `ejfkdev/ddc` (MIT).
//! Replaces `ddc` for fast class listing, string/method/class reference scanning,
//! class method dumping, and DEX checksum verification inside `.dex`, `.apk`, and `.jar`.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use zip::ZipArchive;

use crate::{Error, Result};

/// Parsed DEX summary and index tables.
pub struct DexFile<'a> {
    pub name: String,
    pub data: &'a [u8],
    pub version: String,
    pub string_offsets: Vec<u32>,
    pub type_desc_indices: Vec<u32>,
    pub method_ids: Vec<(u16, u16, u32)>, // (class_idx, proto_idx, name_idx)
    pub class_defs: Vec<ClassDef>,
}

#[derive(Debug, Clone)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub source_file_idx: u32,
    pub class_data_off: u32,
}

#[derive(Debug, Clone)]
pub struct MethodRef {
    pub name: String,
    pub access_flags: u32,
    pub code_off: u32,
    pub is_direct: bool,
}

impl<'a> DexFile<'a> {
    /// Parse a raw DEX byte slice.
    pub fn parse(name: impl Into<String>, data: &'a [u8]) -> Result<Self> {
        if data.len() < 112 || &data[0..4] != b"dex\n" || data[7] != 0 {
            return Err(Error::InvalidFormat("invalid DEX magic header".into()));
        }
        let version = String::from_utf8_lossy(&data[4..7]).into_owned();
        let file_size = u32_le(data, 32)? as usize;
        if file_size > data.len() {
            return Err(Error::InvalidFormat(format!(
                "truncated DEX: header says {file_size} bytes, got {}",
                data.len()
            )));
        }

        let str_size = u32_le(data, 56)? as usize;
        let str_off = u32_le(data, 60)? as usize;
        let type_size = u32_le(data, 64)? as usize;
        let type_off = u32_le(data, 68)? as usize;
        let method_size = u32_le(data, 88)? as usize;
        let method_off = u32_le(data, 92)? as usize;
        let class_size = u32_le(data, 96)? as usize;
        let class_off = u32_le(data, 100)? as usize;

        let check_table = |label: &str, off: usize, count: usize, elem_size: usize| -> Result<()> {
            let bytes = count
                .checked_mul(elem_size)
                .ok_or_else(|| Error::InvalidFormat(format!("DEX {label} table size overflow")))?;
            let end = off
                .checked_add(bytes)
                .ok_or_else(|| Error::InvalidFormat(format!("DEX {label} table offset overflow")))?;
            if end > data.len() {
                return Err(Error::InvalidFormat(format!(
                    "DEX {label} table out of bounds ({end} > {})",
                    data.len()
                )));
            }
            Ok(())
        };

        check_table("string_ids", str_off, str_size, 4)?;
        check_table("type_ids", type_off, type_size, 4)?;
        check_table("method_ids", method_off, method_size, 8)?;
        check_table("class_defs", class_off, class_size, 32)?;

        let mut string_offsets = Vec::with_capacity(str_size);
        for i in 0..str_size {
            string_offsets.push(u32_le(data, str_off + i * 4)?);
        }

        let mut type_desc_indices = Vec::with_capacity(type_size);
        for i in 0..type_size {
            type_desc_indices.push(u32_le(data, type_off + i * 4)?);
        }

        let mut method_ids = Vec::with_capacity(method_size);
        for i in 0..method_size {
            let o = method_off + i * 8;
            method_ids.push((u16_le(data, o)?, u16_le(data, o + 2)?, u32_le(data, o + 4)?));
        }

        let mut class_defs = Vec::with_capacity(class_size);
        for i in 0..class_size {
            let o = class_off + i * 32;
            class_defs.push(ClassDef {
                class_idx: u32_le(data, o)?,
                access_flags: u32_le(data, o + 4)?,
                superclass_idx: u32_le(data, o + 8)?,
                source_file_idx: u32_le(data, o + 16)?,
                class_data_off: u32_le(data, o + 24)?,
            });
        }

        Ok(Self {
            name: name.into(),
            data,
            version,
            string_offsets,
            type_desc_indices,
            method_ids,
            class_defs,
        })
    }

    /// Compute the standard DEX Adler-32 checksum over bytes `[12..]`.
    pub fn computed_checksum(&self) -> u32 {
        adler32(&self.data[12..])
    }

    pub fn stored_checksum(&self) -> u32 {
        u32_le(self.data, 8).unwrap_or(0)
    }

    pub fn string(&self, idx: u32) -> Option<String> {
        let off = *self.string_offsets.get(idx as usize)? as usize;
        let (_utf16_len, mut pos) = read_uleb128(self.data, off)?;
        let start = pos;
        while pos < self.data.len() && self.data[pos] != 0 {
            pos += 1;
        }
        Some(String::from_utf8_lossy(&self.data[start..pos]).into_owned())
    }

    pub fn type_name(&self, idx: u32) -> Option<String> {
        let desc_idx = *self.type_desc_indices.get(idx as usize)?;
        self.string(desc_idx)
    }

    /// Convert descriptor `Lcom/example/Foo;` to dotted name `com.example.Foo`.
    pub fn dotted_type(desc: &str) -> String {
        desc.strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(desc)
            .replace('/', ".")
    }

    pub fn class_methods(&self, cd: &ClassDef) -> Vec<MethodRef> {
        let mut out = Vec::new();
        if cd.class_data_off == 0 {
            return out;
        }
        let Some(mut pos) = usize::try_from(cd.class_data_off).ok() else {
            return out;
        };
        let Some((static_fields, p)) = read_uleb128(self.data, pos) else { return out };
        pos = p;
        let Some((instance_fields, p)) = read_uleb128(self.data, pos) else { return out };
        pos = p;
        let Some((direct_methods, p)) = read_uleb128(self.data, pos) else { return out };
        pos = p;
        let Some((virtual_methods, p)) = read_uleb128(self.data, pos) else { return out };
        pos = p;

        // Skip encoded_fields (2 uleb128 per field).
        let Some(total_fields) = static_fields.checked_add(instance_fields) else {
            return out;
        };
        for _ in 0..total_fields {
            let Some((_, p1)) = read_uleb128(self.data, pos) else { return out };
            let Some((_, p2)) = read_uleb128(self.data, p1) else { return out };
            pos = p2;
        }

        for (count, is_direct) in [(direct_methods, true), (virtual_methods, false)] {
            let mut mid = 0u32;
            for _ in 0..count {
                let Some((diff, p1)) = read_uleb128(self.data, pos) else { return out };
                let Some((flags, p2)) = read_uleb128(self.data, p1) else { return out };
                let Some((code_off, p3)) = read_uleb128(self.data, p2) else { return out };
                pos = p3;
                mid = mid.wrapping_add(diff);
                let name = self
                    .method_ids
                    .get(mid as usize)
                    .and_then(|&(_, _, name_idx)| self.string(name_idx))
                    .unwrap_or_else(|| format!("method_{mid}"));
                out.push(MethodRef {
                    name,
                    access_flags: flags,
                    code_off,
                    is_direct,
                });
            }
        }
        out
    }

    /// Find all classes whose `code_item` contains a `const-string` / `const-string/jumbo`
    /// referencing a string matching `query`.
    pub fn find_string_refs(&self, query: &str) -> Vec<(String, String)> {
        let mut target_strs = std::collections::HashSet::new();
        for i in 0..self.string_offsets.len() {
            if let Some(s) = self.string(i as u32)
                && s.contains(query)
            {
                target_strs.insert(i as u32);
            }
        }
        if target_strs.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for cd in &self.class_defs {
            let cls = self
                .type_name(cd.class_idx)
                .map(|d| Self::dotted_type(&d))
                .unwrap_or_default();
            for m in self.class_methods(cd) {
                if m.code_off == 0 {
                    continue;
                }
                let off = m.code_off as usize;
                let Some(insns_size) = u32_le(self.data, off + 12).ok().map(|v| v as usize) else {
                    continue;
                };
                let Some(start) = off.checked_add(16) else {
                    continue;
                };
                let end = insns_size
                    .checked_mul(2)
                    .and_then(|n| start.checked_add(n))
                    .unwrap_or(self.data.len())
                    .min(self.data.len());
                let mut p = start;
                while p + 2 <= end {
                    let op = self.data[p];
                    if op == 0x1A && p + 4 <= end {
                        let sidx = u32::from(u16_le(self.data, p + 2).unwrap_or(0));
                        if target_strs.contains(&sidx) {
                            hits.push((cls.clone(), m.name.clone()));
                            break;
                        }
                    } else if op == 0x1B && p + 6 <= end {
                        let sidx = u32_le(self.data, p + 2).unwrap_or(0);
                        if target_strs.contains(&sidx) {
                            hits.push((cls.clone(), m.name.clone()));
                            break;
                        }
                    }
                    p += 2;
                }
            }
        }
        hits
    }
}

/// Load all DEX images (`classes*.dex` inside APK/JAR or a single `.dex` file).
pub fn load_dex_blobs(path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut head = [0u8; 4];
    {
        let mut f = File::open(path)?;
        f.read_exact(&mut head)?;
    }
    if &head == b"dex\n" {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("classes.dex")
            .to_string();
        return Ok(vec![(name, std::fs::read(path)?)]);
    }
    let file = File::open(path)?;
    let mut zip = ZipArchive::new(file)
        .map_err(|e| Error::InvalidFormat(format!("not a DEX or APK/JAR {}: {e}", path.display())))?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| Error::InvalidFormat(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| Error::InvalidFormat(e.to_string()))?
            .into_owned();
        if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)?;
            out.push((name, buf));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn u16_le(d: &[u8], off: usize) -> Result<u16> {
    let s = d
        .get(off..off + 2)
        .ok_or_else(|| Error::InvalidFormat("DEX EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(d: &[u8], off: usize) -> Result<u32> {
    let s = d
        .get(off..off + 4)
        .ok_or_else(|| Error::InvalidFormat("DEX EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_uleb128(data: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *data.get(pos)?;
        pos += 1;
        result |= u32::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Some((result, pos));
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
}

/// Standard Adler-32 checksum used in DEX headers.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_matches_wikipedia_vector() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn dotted_type_strips_descriptor() {
        assert_eq!(
            DexFile::dotted_type("Lcom/android/settings/Settings;"),
            "com.android.settings.Settings"
        );
    }
}
