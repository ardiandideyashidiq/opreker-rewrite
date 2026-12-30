//! Live hardware diagnostic tests, binary string search, and fix archiving.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::adb::adb_shell;
use crate::progress::spinner;
use crate::{Error, Result};

/// One measured point from the live brightness slider curve test.
#[derive(Debug, Clone)]
pub struct BrightnessSample {
    pub requested: u32,
    pub hw_brightness: Option<u32>,
    pub max_brightness: u32,
    pub float_brightness: Option<f64>,
    pub delta_pct: Option<f64>,
    pub ok: bool,
}

/// Summary of the live fingerprint/biometric stack.
#[derive(Debug, Clone)]
pub struct FpStatus {
    pub hal_process: String,
    pub optical_prop: String,
    pub local_highlight_prop: String,
    pub fp_support_prop: String,
    pub hal_deaths: String,
    pub scheduler_type: String,
    pub biometric_sensors: String,
}

/// Result returned after archiving a fix under `debugging/archives/<name>/` and scaffolding docs.
#[derive(Debug, Clone)]
pub struct ArchiveFixReport {
    pub archive_dir: PathBuf,
    pub doc_path: PathBuf,
    pub stock_copied: usize,
    pub edited_copied: usize,
}

/// Sweep `screen_brightness` over `steps`, measure actual kernel backlight vs expected 1:1 scaling,
/// and restore the device's original brightness mode/value afterward.
pub fn run_brightness_test(steps: &[u32], settle_ms: u64) -> Result<(u32, Vec<BrightnessSample>)> {
    let pb = spinner("running live brightness curve sweep");
    let orig_mode = adb_shell("settings get system screen_brightness_mode")?;
    let orig_brt = adb_shell("settings get system screen_brightness")?;
    let max_hw: u32 = adb_shell("cat /sys/class/leds/lcd-backlight/max_brightness")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(255);

    let _ = adb_shell("input keyevent 224");
    thread::sleep(Duration::from_millis(500));
    let _ = adb_shell("settings put system screen_brightness_mode 0");

    let mut samples = Vec::with_capacity(steps.len());
    for &step in steps {
        pb.set_message(format!("testing screen_brightness={step}/255"));
        let _ = adb_shell(&format!("settings put system screen_brightness {step}"));
        thread::sleep(Duration::from_millis(settle_ms.max(250)));

        let hw_brightness = adb_shell("cat /sys/class/leds/lcd-backlight/brightness")
            .ok()
            .and_then(|s| s.parse::<u32>().ok());
        let float_brightness = adb_shell(
            "dumpsys display | grep -oE 'mCurrentScreenBrightness=[0-9.]+' | head -n 1",
        )
        .ok()
        .and_then(|s| s.split_once('=').and_then(|(_, v)| v.parse::<f64>().ok()));

        let expected = (f64::from(step) / 255.0) * f64::from(max_hw);
        let (delta_pct, ok) = match hw_brightness {
            Some(hw) => {
                let diff = (f64::from(hw) - expected).abs();
                let pct = (diff / f64::from(max_hw)) * 100.0;
                (Some(pct), pct <= 5.0)
            }
            None => (None, false),
        };

        samples.push(BrightnessSample {
            requested: step,
            hw_brightness,
            max_brightness: max_hw,
            float_brightness,
            delta_pct,
            ok,
        });
    }

    // Restore original brightness settings.
    if orig_brt.chars().all(|c| c.is_ascii_digit()) && !orig_brt.is_empty() {
        let _ = adb_shell(&format!("settings put system screen_brightness {orig_brt}"));
    }
    if orig_mode.chars().all(|c| c.is_ascii_digit()) && !orig_mode.is_empty() {
        let _ = adb_shell(&format!("settings put system screen_brightness_mode {orig_mode}"));
    }

    pb.finish_and_clear();
    Ok((max_hw, samples))
}

/// Inspect live fingerprint/biometric services, HAL health, and optical vs side FP props.
pub fn run_fp_test() -> Result<FpStatus> {
    let pb = spinner("checking fingerprint and biometric services");
    let hal_process = adb_shell(
        "ps -ef | grep -iE 'biometrics\\.fingerprint|fpsensor' | grep -v grep | head -n 3",
    )
    .unwrap_or_default();
    let optical_prop = adb_shell("getprop ro.optical_fingerprint_support")?;
    let local_highlight_prop = adb_shell("getprop ro.local_highlight_support")?;
    let fp_support_prop = adb_shell("getprop ro.fingerprint_support")?;
    let fp_dump = adb_shell("dumpsys fingerprint 2>&1").unwrap_or_default();
    let hal_deaths = fp_dump
        .lines()
        .find(|l| l.contains("HAL deaths"))
        .map(str::trim)
        .unwrap_or("n/a")
        .to_string();
    let scheduler_type = fp_dump
        .lines()
        .find(|l| l.trim_start().starts_with("Type:"))
        .map(str::trim)
        .unwrap_or("n/a")
        .to_string();
    let biometric_sensors = adb_shell(
        "dumpsys biometric 2>&1 | grep -E 'ID\\(' | head -n 5",
    )
    .unwrap_or_default();
    pb.finish_and_clear();

    Ok(FpStatus {
        hal_process,
        optical_prop,
        local_highlight_prop,
        fp_support_prop,
        hal_deaths,
        scheduler_type,
        biometric_sensors,
    })
}

/// Copy `stock_files` and `edited_files` into `<workspace>/debugging/archives/<name>/{stock,edited}/`
/// and scaffold `<workspace>/debugging/docs/<name>.md` if it does not exist yet.
pub fn archive_fix(
    workspace: &Path,
    name: &str,
    stock_files: &[PathBuf],
    edited_files: &[PathBuf],
) -> Result<ArchiveFixReport> {
    let mut comps = Path::new(name).components();
    if name.is_empty()
        || !matches!(comps.next(), Some(std::path::Component::Normal(_)))
        || comps.next().is_some()
        || name.contains('\\')
    {
        return Err(Error::InvalidFormat(format!(
            "invalid archive fix name '{name}' (must be a single path component)"
        )));
    }
    let debugging = workspace.join("debugging");
    let archive_dir = debugging.join("archives").join(name);
    let stock_dir = archive_dir.join("stock");
    let edited_dir = archive_dir.join("edited");
    let docs_dir = debugging.join("docs");
    fs::create_dir_all(&stock_dir)?;
    fs::create_dir_all(&edited_dir)?;
    fs::create_dir_all(&docs_dir)?;

    let mut stock_seen = BTreeSet::new();
    let mut stock_copied = 0usize;
    for src in stock_files {
        if !src.is_file() {
            return Err(Error::InvalidFormat(format!(
                "stock file not found: {}",
                src.display()
            )));
        }
        let raw_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("file");
        let fname = raw_name.strip_suffix(".bak").unwrap_or(raw_name);
        if !stock_seen.insert(fname.to_string()) {
            return Err(Error::InvalidFormat(format!(
                "duplicate stock archive filename collision: '{fname}'"
            )));
        }
        fs::copy(src, stock_dir.join(fname))?;
        stock_copied += 1;
    }

    let mut edited_seen = BTreeSet::new();
    let mut edited_copied = 0usize;
    for src in edited_files {
        if !src.is_file() {
            return Err(Error::InvalidFormat(format!(
                "edited file not found: {}",
                src.display()
            )));
        }
        let fname = src.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if !edited_seen.insert(fname.clone()) {
            return Err(Error::InvalidFormat(format!(
                "duplicate edited archive filename collision: '{fname}'"
            )));
        }
        fs::copy(src, edited_dir.join(&fname))?;
        edited_copied += 1;
    }

    let doc_path = docs_dir.join(format!("{name}.md"));
    if !doc_path.exists() {
        let template = format!(
            "# {name}\n\n\
             ## 5W + 1H Summary\n\n\
             ### What\n\n\
             ### Who\n\n\
             ### When\n\n\
             ### Where\n\
             - Archive: `{}`\n\n\
             ### Why\n\n\
             ### How\n\n\
             ## Verification\n",
            archive_dir.display()
        );
        fs::write(&doc_path, template)?;
    }

    Ok(ArchiveFixReport {
        archive_dir,
        doc_path,
        stock_copied,
        edited_copied,
    })
}

/// Pure-Rust ASCII string search inside binaries, APKs, or JARs (case-insensitive, deduplicated).
pub fn grep_ascii_strings(path: &Path, pattern: &str, max_hits: usize) -> Result<Vec<String>> {
    let pb = spinner(&format!(
        "scanning strings in {}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file")
    ));
    let mut file = File::open(path)?;
    let needle = pattern.to_ascii_lowercase();
    let needle_bytes = needle.as_bytes();
    let mut buf = vec![0u8; 256 * 1024];
    // Carry buffer only holds a printable run split across a chunk boundary.
    let mut carry = Vec::<u8>::new();
    let mut hits = BTreeSet::new();

    // perf: match directly on raw ASCII byte slices with zero per-token String/lowercase allocation.
    let mut check_run = |run: &[u8]| -> bool {
        if run.len() >= 4
            && !needle_bytes.is_empty()
            && run.len() >= needle_bytes.len()
            && contains_ignore_ascii_case(run, needle_bytes)
        {
            hits.insert(String::from_utf8_lossy(run).into_owned());
            return hits.len() >= max_hits;
        }
        false
    };

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        let mut i = 0usize;
        if !carry.is_empty() {
            const MAX_CARRY: usize = 64 * 1024;
            while i < chunk.len() && (0x20..=0x7E).contains(&chunk[i]) {
                i += 1;
            }
            let take = i.min(MAX_CARRY.saturating_sub(carry.len()));
            carry.extend_from_slice(&chunk[..take]);
            if i < chunk.len() || carry.len() >= MAX_CARRY {
                if check_run(&carry) {
                    pb.finish_and_clear();
                    return Ok(hits.into_iter().collect());
                }
                carry.clear();
                if i < chunk.len() {
                    i += 1;
                }
            } else {
                continue;
            }
        }
        while i < chunk.len() {
            while i < chunk.len() && !(0x20..=0x7E).contains(&chunk[i]) {
                i += 1;
            }
            let start = i;
            while i < chunk.len() && (0x20..=0x7E).contains(&chunk[i]) {
                i += 1;
            }
            if i == chunk.len() {
                carry.extend_from_slice(&chunk[start..i]);
                break;
            }
            if i - start >= 4 && check_run(&chunk[start..i]) {
                pb.finish_and_clear();
                return Ok(hits.into_iter().collect());
            }
            i += 1;
        }
    }

    if !carry.is_empty() {
        let _ = check_run(&carry);
    }

    pb.finish_and_clear();
    Ok(hits.into_iter().collect())
}

#[inline]
fn contains_ignore_ascii_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let first = needle_lower[0];
    let nlen = needle_lower.len();
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Result of patching `(typeattributeset mlstrustedobject (...))` in a SELinux CIL file.
#[derive(Debug, Clone)]
pub struct CilPatchReport {
    pub out_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub added_types: Vec<String>,
}

/// Idempotently add `types` to `(typeattributeset mlstrustedobject (...))` in a SELinux CIL file.
pub fn patch_cil_mlstrustedobject(
    cil_path: &Path,
    out_path: &Path,
    types: &[String],
    backup_dir: Option<&Path>,
) -> Result<CilPatchReport> {
    if types.is_empty() {
        return Err(Error::InvalidFormat(
            "no types provided for --mlstrustedobject".into(),
        ));
    }
    let content = fs::read_to_string(cil_path)?;
    let prefix = "(typeattributeset mlstrustedobject (";

    let mut found = false;
    let mut added_types = Vec::new();
    let mut updated_lines = Vec::new();

    for line in content.lines() {
        if !found
            && line.starts_with(prefix)
            && line.ends_with("))")
        {
            found = true;
            let inner = &line[prefix.len()..line.len() - 2];
            let existing: BTreeSet<&str> = inner.split_whitespace().collect();
            let mut new_line = format!("{prefix}{inner}");
            for ty in types {
                let ty = ty.trim();
                if ty.is_empty() || existing.contains(ty) || added_types.iter().any(|a| a == ty) {
                    continue;
                }
                new_line.push(' ');
                new_line.push_str(ty);
                added_types.push(ty.to_string());
            }
            new_line.push_str("))");
            updated_lines.push(new_line);
        } else {
            updated_lines.push(line.to_string());
        }
    }

    if !found {
        return Err(Error::InvalidFormat(format!(
            "could not find single-line '(typeattributeset mlstrustedobject (...))' in {}",
            cil_path.display()
        )));
    }

    let backup_path = if !added_types.is_empty() {
        if let Some(dir) = backup_dir {
            fs::create_dir_all(dir)?;
            let fname = cil_path.file_name().unwrap_or_default();
            let dest = dir.join(fname);
            fs::copy(cil_path, &dest)?;
            Some(dest)
        } else {
            None
        }
    } else {
        None
    };

    if !added_types.is_empty() || out_path != cil_path {
        let mut out_text = updated_lines.join("\n");
        if content.ends_with('\n') {
            out_text.push('\n');
        }
        fs::write(out_path, out_text)?;
    }

    Ok(CilPatchReport {
        out_path: out_path.to_path_buf(),
        backup_path,
        added_types,
    })
}

/// Idempotently append raw CIL statements (e.g. `(dontaudit ...)`) to a SELinux CIL file.
pub fn patch_cil_append_lines(
    cil_path: &Path,
    out_path: &Path,
    lines_to_add: &[String],
    backup_dir: Option<&Path>,
) -> Result<CilPatchReport> {
    if lines_to_add.is_empty() {
        return Err(Error::InvalidFormat("no CIL lines provided".into()));
    }
    let content = fs::read_to_string(cil_path)?;
    let existing: BTreeSet<&str> = content.lines().collect();
    let mut added_types = Vec::new();
    for raw in lines_to_add {
        let line = raw.trim();
        if line.is_empty() || existing.contains(line) || added_types.iter().any(|a| a == line) {
            continue;
        }
        added_types.push(line.to_string());
    }

    let backup_path = if !added_types.is_empty() {
        if let Some(dir) = backup_dir {
            fs::create_dir_all(dir)?;
            let fname = cil_path.file_name().unwrap_or_default();
            let dest = dir.join(fname);
            fs::copy(cil_path, &dest)?;
            Some(dest)
        } else {
            None
        }
    } else {
        None
    };

    if !added_types.is_empty() || out_path != cil_path {
        let mut out_text = content.clone();
        if !added_types.is_empty() {
            if !out_text.is_empty() && !out_text.ends_with('\n') {
                out_text.push('\n');
            }
            for line in &added_types {
                out_text.push_str(line);
                out_text.push('\n');
            }
        }
        fs::write(out_path, out_text)?;
    }

    Ok(CilPatchReport {
        out_path: out_path.to_path_buf(),
        backup_path,
        added_types,
    })
}

/// Produce a compact pure-Rust line-level diff between two UTF-8 text files.
pub fn diff_text_files(path_a: &Path, path_b: &Path) -> Result<Vec<String>> {
    let a = fs::read_to_string(path_a)?;
    let b = fs::read_to_string(path_b)?;
    let la: Vec<&str> = a.lines().collect();
    let lb: Vec<&str> = b.lines().collect();
    let max_len = la.len().max(lb.len());
    let mut out = Vec::new();
    for i in 0..max_len {
        match (la.get(i), lb.get(i)) {
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) => {
                out.push(format!("@@ line {} @@", i + 1));
                out.push(format!("-{x}"));
                out.push(format!("+{y}"));
            }
            (Some(x), None) => {
                out.push(format!("@@ line {} @@", i + 1));
                out.push(format!("-{x}"));
            }
            (None, Some(y)) => {
                out.push(format!("@@ line {} @@", i + 1));
                out.push(format!("+{y}"));
            }
            (None, None) => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grep_ascii_strings_finds_matching_tokens() {
        let tmp = std::env::temp_dir().join(format!("opreker_strings_{}", std::process::id()));
        fs::write(&tmp, b"\x00\x01ro.optical_fingerprint_support\x00noise\x00abc\x00").unwrap();
        let hits = grep_ascii_strings(&tmp, "OPTICAL_FINGERPRINT", 50).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(hits, vec!["ro.optical_fingerprint_support"]);
    }

    #[test]
    fn patch_cil_mlstrustedobject_is_idempotent() {
        let tmp = std::env::temp_dir().join(format!("opreker_cil_{}.cil", std::process::id()));
        fs::write(
            &tmp,
            "(typeattributeset mlstrustedobject (ashmem_device sysfs_torch_file))\n",
        )
        .unwrap();
        let types = vec![
            "sysfs_torch_file".to_string(),
            "sysfs_sub_torch_file".to_string(),
        ];
        let r1 = patch_cil_mlstrustedobject(&tmp, &tmp, &types, None).unwrap();
        assert_eq!(r1.added_types, vec!["sysfs_sub_torch_file"]);
        let r2 = patch_cil_mlstrustedobject(&tmp, &tmp, &types, None).unwrap();
        assert!(r2.added_types.is_empty());
        let text = fs::read_to_string(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(
            text,
            "(typeattributeset mlstrustedobject (ashmem_device sysfs_torch_file sysfs_sub_torch_file))\n"
        );
    }
}
