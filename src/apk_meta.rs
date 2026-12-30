//! Pure-Rust APK metadata reader (ZIP + AXML + `resources.arsc`).
//!
//! Extracts `package` name, visible `application-label`, and resource entry names
//! directly from an APK without spawning `aapt2`.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use zip::ZipArchive;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const FLAG_UTF8: u32 = 1 << 8;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;

/// Read `(package_name, app_label)` directly from an APK's `AndroidManifest.xml`
/// and `resources.arsc`. Returns `None` if the APK cannot be parsed.
pub fn read_apk_badging(apk_path: &Path) -> Option<(String, String)> {
    let file = File::open(apk_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;

    let manifest = read_zip_entry(&mut archive, "AndroidManifest.xml")?;
    let (pkg, label_raw, label_res_id) = parse_manifest_axml(&manifest)?;

    let label = if let Some(s) = label_raw {
        s
    } else if let Some(res_id) = label_res_id {
        read_zip_entry(&mut archive, "resources.arsc")
            .and_then(|arsc| resolve_arsc_string(&arsc, res_id))
            .unwrap_or_default()
    } else {
        String::new()
    };

    Some((pkg, label))
}

/// Dump a binary XML entry inside an APK as a readable indented tree (replaces `aapt2 dump xmltree`).
pub fn dump_apk_xmltree(apk_path: &Path, inner_path: &str) -> Option<String> {
    let file = File::open(apk_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let data = read_zip_entry(&mut archive, inner_path)?;
    format_axml_tree(&data)
}

/// Format raw binary Android XML (AXML) bytes into an indented tree.
pub fn format_axml_tree(data: &[u8]) -> Option<String> {
    if data.len() < 8 || le_u16(data, 0) != RES_XML_TYPE {
        return None;
    }
    const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
    const RES_XML_CDATA_TYPE: u16 = 0x0104;

    let header_size = le_u16(data, 2) as usize;
    let total_size = (le_u32(data, 4) as usize).min(data.len());
    let mut off = header_size;
    let mut pool: Vec<String> = Vec::new();
    let mut out = String::new();
    let mut depth = 0usize;

    while off + 8 <= total_size {
        let ctype = le_u16(data, off);
        let chdr = le_u16(data, off + 2) as usize;
        let csize = le_u32(data, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        let chunk = &data[off..off + csize];

        match ctype {
            RES_STRING_POOL_TYPE => {
                pool = parse_string_pool(chunk);
            }
            RES_XML_START_ELEMENT_TYPE if chunk.len() >= chdr + 20 => {
                let name_idx = le_u32(chunk, chdr + 4) as usize;
                let attr_start = le_u16(chunk, chdr + 8) as usize;
                let attr_size = le_u16(chunk, chdr + 10) as usize;
                let attr_count = le_u16(chunk, chdr + 12) as usize;
                let elem_name = pool.get(name_idx).map(String::as_str).unwrap_or("?");
                let indent = "  ".repeat(depth);
                out.push_str(&format!("{indent}E: {elem_name}\n"));
                for i in 0..attr_count {
                    let aoff = chdr + attr_start + i * attr_size;
                    if aoff + 20 > chunk.len() || attr_size < 20 {
                        break;
                    }
                    let aname_idx = le_u32(chunk, aoff + 4) as usize;
                    let raw_val_idx = le_i32(chunk, aoff + 8);
                    let data_type = chunk[aoff + 15];
                    let data_val = le_u32(chunk, aoff + 16);
                    let aname = pool.get(aname_idx).map(String::as_str).unwrap_or("?");
                    let val_str = if raw_val_idx >= 0 {
                        format!("\"{}\"", pool.get(raw_val_idx as usize).map(String::as_str).unwrap_or(""))
                    } else if data_type == TYPE_STRING {
                        format!("\"{}\"", pool.get(data_val as usize).map(String::as_str).unwrap_or(""))
                    } else if data_type == TYPE_REFERENCE {
                        format!("@0x{data_val:08x}")
                    } else if data_type == 0x10 {
                        format!("{}", data_val as i32)
                    } else if data_type == 0x12 {
                        if data_val != 0 { "true" } else { "false" }.to_string()
                    } else {
                        format!("0x{data_val:x}")
                    };
                    out.push_str(&format!("{indent}  A: {aname}={val_str}\n"));
                }
                depth += 1;
            }
            RES_XML_END_ELEMENT_TYPE => {
                depth = depth.saturating_sub(1);
            }
            RES_XML_CDATA_TYPE if chunk.len() >= chdr + 8 => {
                let data_idx = le_u32(chunk, chdr) as usize;
                let text = pool.get(data_idx).map(String::as_str).unwrap_or("");
                let indent = "  ".repeat(depth);
                out.push_str(&format!("{indent}T: '{text}'\n"));
            }
            _ => {}
        }
        off += csize;
    }

    Some(out)
}

/// Dump string resources (`name -> value`) from an APK's `resources.arsc` (replaces `aapt2 dump resources`).
pub fn dump_apk_strings(apk_path: &Path, filter: Option<&str>) -> Vec<(String, String)> {
    let Ok(file) = File::open(apk_path) else {
        return Vec::new();
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return Vec::new();
    };
    let Some(arsc) = read_zip_entry(&mut archive, "resources.arsc") else {
        return Vec::new();
    };
    parse_arsc_string_entries(&arsc, filter)
}

fn parse_arsc_string_entries(data: &[u8], filter: Option<&str>) -> Vec<(String, String)> {
    if data.len() < 12 || le_u16(data, 0) != RES_TABLE_TYPE {
        return Vec::new();
    }
    let needle = filter.map(str::to_ascii_lowercase);
    let header_size = le_u16(data, 2) as usize;
    let total_size = (le_u32(data, 4) as usize).min(data.len());
    let mut off = header_size;
    let mut global_pool_chunk: Option<&[u8]> = None;
    let mut out = Vec::new();

    while off + 8 <= total_size {
        let ctype = le_u16(data, off);
        let chdr = le_u16(data, off + 2) as usize;
        let csize = le_u32(data, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        let chunk = &data[off..off + csize];
        if ctype == RES_STRING_POOL_TYPE {
            global_pool_chunk = Some(chunk);
        } else if ctype == RES_TABLE_PACKAGE_TYPE
            && chdr >= 288
            && let Some(pool_chunk) = global_pool_chunk
        {
            let key_off = le_u32(chunk, 276) as usize;
            let keys = if key_off + 8 <= chunk.len() {
                let ksize = le_u32(chunk, key_off + 4) as usize;
                if key_off + ksize <= chunk.len() {
                    parse_string_pool(&chunk[key_off..key_off + ksize])
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            let mut poff = chdr;
            while poff + 8 <= chunk.len() {
                let ptype = le_u16(chunk, poff);
                let phdr = le_u16(chunk, poff + 2) as usize;
                let psize = le_u32(chunk, poff + 4) as usize;
                if psize < 8 || poff + psize > chunk.len() {
                    break;
                }
                if ptype == RES_TABLE_TYPE_TYPE && psize >= phdr && phdr >= 36 {
                    let tc = &chunk[poff..poff + psize];
                    let type_flags = tc[9];
                    let is_sparse = type_flags & 0x01 != 0;
                    let is_offset16 = type_flags & 0x02 != 0;
                    let is_default_cfg = tc[28..32] == [0, 0, 0, 0];
                    if is_default_cfg && !is_sparse {
                        let entry_count = le_u32(tc, 12) as usize;
                        let entries_start = le_u32(tc, 16) as usize;
                        for eid in 0..entry_count {
                            let rel = if is_offset16 {
                                let idx_off = phdr + eid * 2;
                                if idx_off + 2 > tc.len() {
                                    break;
                                }
                                let r16 = le_u16(tc, idx_off);
                                if r16 == u16::MAX {
                                    continue;
                                }
                                usize::from(r16) * 4
                            } else {
                                let idx_off = phdr + eid * 4;
                                if idx_off + 4 > tc.len() {
                                    break;
                                }
                                let r32 = le_u32(tc, idx_off);
                                if r32 == u32::MAX {
                                    continue;
                                }
                                r32 as usize
                            };
                            let Some(eoff) = entries_start.checked_add(rel) else {
                                continue;
                            };
                            if eoff + 8 > tc.len() {
                                continue;
                            }
                            let flags = le_u16(tc, eoff + 2);
                            if flags & 0x0001 != 0 {
                                continue;
                            }
                            let key_idx = le_u32(tc, eoff + 4) as usize;
                            if let Some(val) = read_entry_string(tc, eoff, pool_chunk) {
                                let name = keys.get(key_idx).map(String::as_str).unwrap_or("?");
                                let keep = match needle {
                                    Some(ref n) => {
                                        name.to_ascii_lowercase().contains(n)
                                            || val.to_ascii_lowercase().contains(n)
                                    }
                                    None => true,
                                };
                                if keep {
                                    out.push((name.to_string(), val));
                                }
                            }
                        }
                    }
                }
                poff += psize;
            }
        }
        off += csize;
    }
    out
}

/// Find which of `needles` appear in an APK's `resources.arsc` key string pool.
pub fn find_arsc_resource_names(apk_path: &Path, needles: &[&str]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let Ok(file) = File::open(apk_path) else {
        return found;
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return found;
    };
    let Some(arsc) = read_zip_entry(&mut archive, "resources.arsc") else {
        return found;
    };
    for name in parse_arsc_key_strings(&arsc) {
        if needles.contains(&name.as_str()) {
            found.insert(name);
        }
    }
    found
}

fn read_zip_entry(archive: &mut ZipArchive<File>, name: &str) -> Option<Vec<u8>> {
    let mut entry = archive.by_name(name).ok()?;
    let cap = usize::try_from(entry.size()).unwrap_or(0).min(64 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    entry.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Parse `AndroidManifest.xml` (binary AXML) for `<manifest package="...">`
/// and `<application android:label="...">`.
pub fn parse_manifest_axml(data: &[u8]) -> Option<(String, Option<String>, Option<u32>)> {
    if data.len() < 8 || le_u16(data, 0) != RES_XML_TYPE {
        return None;
    }
    let header_size = le_u16(data, 2) as usize;
    let total_size = (le_u32(data, 4) as usize).min(data.len());
    let mut off = header_size;

    let mut pool: Vec<String> = Vec::new();
    let mut pkg = String::new();
    let mut label_str: Option<String> = None;
    let mut label_ref: Option<u32> = None;

    while off + 8 <= total_size {
        let ctype = le_u16(data, off);
        let chdr = le_u16(data, off + 2) as usize;
        let csize = le_u32(data, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        let chunk = &data[off..off + csize];

        if ctype == RES_STRING_POOL_TYPE {
            pool = parse_string_pool(chunk);
        } else if ctype == RES_XML_START_ELEMENT_TYPE && chunk.len() >= chdr + 20 {
            let elem_base = chdr;
            let name_idx = le_u32(chunk, elem_base + 4) as usize;
            let attr_start = le_u16(chunk, elem_base + 8) as usize;
            let attr_size = le_u16(chunk, elem_base + 10) as usize;
            let attr_count = le_u16(chunk, elem_base + 12) as usize;
            let elem_name = pool.get(name_idx).map(String::as_str).unwrap_or("");

            if elem_name == "manifest" || elem_name == "application" {
                for i in 0..attr_count {
                    let aoff = elem_base + attr_start + i * attr_size;
                    if aoff + 20 > chunk.len() || attr_size < 20 {
                        break;
                    }
                    let aname_idx = le_u32(chunk, aoff + 4) as usize;
                    let raw_val_idx = le_i32(chunk, aoff + 8);
                    let data_type = chunk[aoff + 15];
                    let data_val = le_u32(chunk, aoff + 16);
                    let aname = pool.get(aname_idx).map(String::as_str).unwrap_or("");

                    if elem_name == "manifest" && aname == "package" {
                        if raw_val_idx >= 0
                            && let Some(s) = pool.get(raw_val_idx as usize)
                        {
                            pkg = s.clone();
                        } else if data_type == TYPE_STRING
                            && let Some(s) = pool.get(data_val as usize)
                        {
                            pkg = s.clone();
                        }
                    } else if elem_name == "application" && aname == "label" {
                        if data_type == TYPE_STRING {
                            if let Some(s) = pool.get(data_val as usize) {
                                label_str = Some(s.clone());
                            }
                        } else if data_type == TYPE_REFERENCE && data_val != 0 {
                            label_ref = Some(data_val);
                        } else if raw_val_idx >= 0
                            && let Some(s) = pool.get(raw_val_idx as usize)
                        {
                            label_str = Some(s.clone());
                        }
                    }
                }
                if !pkg.is_empty() && (label_str.is_some() || label_ref.is_some()) {
                    break;
                }
            }
        }
        off += csize;
    }

    if pkg.is_empty() {
        return None;
    }
    Some((pkg, label_str, label_ref))
}

/// Extract all resource entry key names from `resources.arsc`.
fn parse_arsc_key_strings(data: &[u8]) -> Vec<String> {
    if data.len() < 12 || le_u16(data, 0) != RES_TABLE_TYPE {
        return Vec::new();
    }
    let header_size = le_u16(data, 2) as usize;
    let total_size = (le_u32(data, 4) as usize).min(data.len());
    let mut off = header_size;
    let mut keys = Vec::new();

    while off + 8 <= total_size {
        let ctype = le_u16(data, off);
        let chdr = le_u16(data, off + 2) as usize;
        let csize = le_u32(data, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        if ctype == RES_TABLE_PACKAGE_TYPE && csize >= chdr && chdr >= 288 {
            let pkg = &data[off..off + csize];
            let key_strings_off = le_u32(pkg, 276) as usize;
            if key_strings_off + 8 <= pkg.len() {
                let ksize = le_u32(pkg, key_strings_off + 4) as usize;
                if key_strings_off + ksize <= pkg.len() {
                    keys.extend(parse_string_pool(&pkg[key_strings_off..key_strings_off + ksize]));
                }
            }
        }
        off += csize;
    }
    keys
}

/// Surgically disable named resource entries in `resources.arsc` by marking their
/// `RES_TABLE_TYPE_TYPE` offset table slot as `NO_ENTRY` (`0xFFFFFFFF`).
///
/// Preserves chunk layout, string pools, resource IDs, and `AndroidManifest.xml` byte-identically
/// without `apktool` or `aapt2`.
pub fn strip_arsc_resources(data: &[u8], targets: &std::collections::HashSet<&str>) -> (Vec<u8>, usize) {
    let mut out = data.to_vec();
    if out.len() < 12 || le_u16(&out, 0) != RES_TABLE_TYPE || targets.is_empty() {
        return (out, 0);
    }
    let header_size = le_u16(&out, 2) as usize;
    let total_size = (le_u32(&out, 4) as usize).min(out.len());
    let mut off = header_size;
    let mut removed = 0usize;

    while off + 8 <= total_size {
        let ctype = le_u16(&out, off);
        let chdr = le_u16(&out, off + 2) as usize;
        let csize = le_u32(&out, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        if ctype == RES_TABLE_PACKAGE_TYPE && csize >= chdr && chdr >= 288 {
            let pkg_slice = &out[off..off + csize];
            let key_strings_off = le_u32(pkg_slice, 276) as usize;
            let mut target_keys = std::collections::HashSet::new();
            if key_strings_off + 8 <= pkg_slice.len() {
                let ksize = le_u32(pkg_slice, key_strings_off + 4) as usize;
                if key_strings_off + ksize <= pkg_slice.len() {
                    let keys = parse_string_pool(&pkg_slice[key_strings_off..key_strings_off + ksize]);
                    for (idx, name) in keys.iter().enumerate() {
                        if targets.contains(name.as_str()) {
                            target_keys.insert(idx as u32);
                        }
                    }
                }
            }
            if !target_keys.is_empty() {
                let mut poff = off + chdr;
                let pkg_end = off + csize;
                while poff + 8 <= pkg_end {
                    let ptype = le_u16(&out, poff);
                    let phdr = le_u16(&out, poff + 2) as usize;
                    let psize = le_u32(&out, poff + 4) as usize;
                    if psize < 8 || poff + psize > pkg_end {
                        break;
                    }
                    if ptype == RES_TABLE_TYPE_TYPE && psize >= phdr && phdr >= 20 {
                        let type_flags = out[poff + 9];
                        let is_sparse = type_flags & 0x01 != 0;
                        let is_offset16 = type_flags & 0x02 != 0;
                        if !is_sparse {
                            let entry_count = le_u32(&out, poff + 12) as usize;
                            let entries_start = le_u32(&out, poff + 16) as usize;
                            for entry_idx in 0..entry_count {
                                if is_offset16 {
                                    let idx_off = poff + phdr + entry_idx * 2;
                                    if idx_off + 2 > poff + psize {
                                        break;
                                    }
                                    let r16 = le_u16(&out, idx_off);
                                    if r16 == u16::MAX {
                                        continue;
                                    }
                                    let key_off = poff + entries_start + usize::from(r16) * 4 + 4;
                                    if key_off + 4 > poff + psize {
                                        continue;
                                    }
                                    let key_idx = le_u32(&out, key_off);
                                    if target_keys.contains(&key_idx) {
                                        out[idx_off..idx_off + 2].copy_from_slice(&u16::MAX.to_le_bytes());
                                        removed += 1;
                                    }
                                } else {
                                    let idx_off = poff + phdr + entry_idx * 4;
                                    if idx_off + 4 > poff + psize {
                                        break;
                                    }
                                    let rel = le_u32(&out, idx_off);
                                    if rel == u32::MAX {
                                        continue;
                                    }
                                    let key_off = poff + entries_start + (rel as usize) + 4;
                                    if key_off + 4 > poff + psize {
                                        continue;
                                    }
                                    let key_idx = le_u32(&out, key_off);
                                    if target_keys.contains(&key_idx) {
                                        out[idx_off..idx_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
                                        removed += 1;
                                    }
                                }
                            }
                        }
                    }
                    poff += psize;
                }
            }
        }
        off += csize;
    }

    (out, removed)
}

/// Resolve a string resource ID (`0xPPTTEEEE`) from `resources.arsc` using the first
/// matching default (or any non-empty) string entry.
pub fn resolve_arsc_string(data: &[u8], res_id: u32) -> Option<String> {
    if data.len() < 12 || le_u16(data, 0) != RES_TABLE_TYPE {
        return None;
    }
    let want_pkg = (res_id >> 24) & 0xff;
    let want_type = ((res_id >> 16) & 0xff) as u8;
    let want_entry = (res_id & 0xffff) as usize;

    let header_size = le_u16(data, 2) as usize;
    let total_size = (le_u32(data, 4) as usize).min(data.len());
    let mut off = header_size;
    // perf: borrow the raw global string-pool chunk and decode only the 1 requested index (O(1) allocs).
    let mut global_pool_chunk: Option<&[u8]> = None;
    let mut fallback: Option<String> = None;

    while off + 8 <= total_size {
        let ctype = le_u16(data, off);
        let chdr = le_u16(data, off + 2) as usize;
        let csize = le_u32(data, off + 4) as usize;
        if csize < 8 || off + csize > total_size {
            break;
        }
        let chunk = &data[off..off + csize];
        if ctype == RES_STRING_POOL_TYPE {
            global_pool_chunk = Some(chunk);
        } else if ctype == RES_TABLE_PACKAGE_TYPE && chunk.len() >= 12 {
            let pkg_id = le_u32(chunk, 8);
            if pkg_id == want_pkg
                && let Some(pool_chunk) = global_pool_chunk
            {
                let mut poff = chdr;
                while poff + 8 <= chunk.len() {
                    let ptype = le_u16(chunk, poff);
                    let phdr = le_u16(chunk, poff + 2) as usize;
                    let psize = le_u32(chunk, poff + 4) as usize;
                    if psize < 8 || poff + psize > chunk.len() {
                        break;
                    }
                    if ptype == RES_TABLE_TYPE_TYPE && psize >= phdr && phdr >= 20 {
                        let tc = &chunk[poff..poff + psize];
                        let type_id = tc[8];
                        let type_flags = tc[9];
                        let is_sparse = type_flags & 0x01 != 0;
                        let is_offset16 = type_flags & 0x02 != 0;
                        let entry_count = le_u32(tc, 12) as usize;
                        let entries_start = le_u32(tc, 16) as usize;
                        if type_id == want_type && want_entry < entry_count && !is_sparse {
                            let is_default_cfg = phdr >= 36
                                && tc[28..32] == [0, 0, 0, 0]; // mcc/mnc/lang/country == 0
                            let rel_opt = if is_offset16 {
                                let idx_off = phdr + want_entry * 2;
                                if idx_off + 2 <= tc.len() {
                                    let r16 = le_u16(tc, idx_off);
                                    if r16 != u16::MAX {
                                        Some(usize::from(r16) * 4)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                let idx_off = phdr + want_entry * 4;
                                if idx_off + 4 <= tc.len() {
                                    let r32 = le_u32(tc, idx_off);
                                    if r32 != u32::MAX {
                                        Some(r32 as usize)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(rel) = rel_opt
                                && let Some(eoff) = entries_start.checked_add(rel)
                                && let Some(s) = read_entry_string(tc, eoff, pool_chunk)
                            {
                                if is_default_cfg {
                                    return Some(s);
                                }
                                if fallback.is_none() {
                                    fallback = Some(s);
                                }
                            }
                        }
                    }
                    poff += psize;
                }
            }
        }
        off += csize;
    }

    fallback
}

fn read_entry_string(tc: &[u8], eoff: usize, pool_chunk: &[u8]) -> Option<String> {
    if eoff + 8 > tc.len() {
        return None;
    }
    let flags = le_u16(tc, eoff + 2);
    // Skip complex/bag entries (FLAG_COMPLEX = 0x0001).
    if flags & 0x0001 != 0 {
        return None;
    }
    let val_off = eoff + 8;
    if val_off + 8 > tc.len() {
        return None;
    }
    let data_type = tc[val_off + 3];
    let data_val = le_u32(tc, val_off + 4) as usize;
    if data_type == TYPE_STRING {
        get_string_pool_entry(pool_chunk, data_val)
    } else {
        None
    }
}

fn get_string_pool_entry(chunk: &[u8], idx: usize) -> Option<String> {
    if chunk.len() < 28 || le_u16(chunk, 0) != RES_STRING_POOL_TYPE {
        return None;
    }
    let string_count = le_u32(chunk, 8) as usize;
    if idx >= string_count {
        return None;
    }
    let flags = le_u32(chunk, 16);
    let strings_start = le_u32(chunk, 20) as usize;
    let is_utf8 = flags & FLAG_UTF8 != 0;
    let off_pos = 28 + idx * 4;
    if off_pos + 4 > chunk.len() {
        return None;
    }
    let s_off = strings_start.saturating_add(le_u32(chunk, off_pos) as usize);
    if s_off >= chunk.len() {
        return None;
    }
    Some(if is_utf8 {
        read_utf8_pool_string(&chunk[s_off..])
    } else {
        read_utf16_pool_string(&chunk[s_off..])
    })
}

fn parse_string_pool(chunk: &[u8]) -> Vec<String> {
    if chunk.len() < 28 || le_u16(chunk, 0) != RES_STRING_POOL_TYPE {
        return Vec::new();
    }
    let string_count = le_u32(chunk, 8) as usize;
    let flags = le_u32(chunk, 16);
    let strings_start = le_u32(chunk, 20) as usize;
    let is_utf8 = flags & FLAG_UTF8 != 0;

    let mut out = Vec::with_capacity(string_count.min(65536));
    for i in 0..string_count {
        let off_pos = 28 + i * 4;
        if off_pos + 4 > chunk.len() {
            break;
        }
        let s_off = strings_start.saturating_add(le_u32(chunk, off_pos) as usize);
        if s_off >= chunk.len() {
            out.push(String::new());
            continue;
        }
        let s = if is_utf8 {
            read_utf8_pool_string(&chunk[s_off..])
        } else {
            read_utf16_pool_string(&chunk[s_off..])
        };
        out.push(s);
    }
    out
}

fn read_utf8_pool_string(data: &[u8]) -> String {
    let (_, pos1) = read_len8(data, 0);
    let (byte_len, pos2) = read_len8(data, pos1);
    let end = pos2.saturating_add(byte_len).min(data.len());
    String::from_utf8_lossy(&data[pos2..end]).into_owned()
}

fn read_len8(data: &[u8], pos: usize) -> (usize, usize) {
    let Some(&b0) = data.get(pos) else {
        return (0, pos);
    };
    if b0 & 0x80 != 0 {
        let b1 = data.get(pos + 1).copied().unwrap_or(0);
        ((((b0 & 0x7f) as usize) << 8) | (b1 as usize), pos + 2)
    } else {
        (b0 as usize, pos + 1)
    }
}

fn read_utf16_pool_string(data: &[u8]) -> String {
    if data.len() < 2 {
        return String::new();
    }
    let u0 = le_u16(data, 0);
    let (char_len, pos): (usize, usize) = if u0 & 0x8000 != 0 {
        if data.len() < 4 {
            return String::new();
        }
        let u1 = le_u16(data, 2);
        ((((u0 & 0x7fff) as usize) << 16) | (u1 as usize), 4)
    } else {
        (u0 as usize, 2)
    };
    let byte_len = char_len.saturating_mul(2);
    let end = pos.saturating_add(byte_len).min(data.len());
    let units: Vec<u16> = data[pos..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[inline]
fn le_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
fn le_i32(data: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
