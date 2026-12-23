//! Surgical APK/RRO resource patcher (decode -> strip XML entries -> rebuild -> align -> sign).

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tracing::info;

use crate::progress::spinner;
use crate::{Error, Result};

/// Summary returned after patching an APK.
#[derive(Debug, Clone)]
pub struct PatchApkReport {
    pub out_apk: PathBuf,
    pub removed_count: usize,
    pub backup_path: Option<PathBuf>,
    pub elapsed: Duration,
}

/// Remove the named Android XML resources from `in_apk`, rebuild, zipalign, and sign to `out_apk`.
pub fn patch_apk_remove_resources(
    in_apk: &Path,
    out_apk: &Path,
    remove_names: &[String],
    backup_dir: Option<&Path>,
) -> Result<PatchApkReport> {
    let start = Instant::now();
    if !in_apk.is_file() {
        return Err(Error::InvalidFormat(format!(
            "APK not found: {}",
            in_apk.display()
        )));
    }
    if remove_names.is_empty() {
        return Err(Error::InvalidFormat(
            "no resource names provided (--remove-res)".into(),
        ));
    }

    let backup_path = if let Some(bdir) = backup_dir {
        fs::create_dir_all(bdir)?;
        let fname = in_apk
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("orig.apk");
        let dst = bdir.join(format!("{fname}.bak"));
        if !dst.exists() {
            fs::copy(in_apk, &dst)?;
        }
        Some(dst)
    } else {
        None
    };

    let work = env::temp_dir().join(format!("opreker_patch_apk_{}", std::process::id()));
    let decoded = work.join("decoded");
    let unsigned = work.join("unsigned.apk");
    let aligned = work.join("aligned.apk");
    let signed = work.join("signed.apk");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work)?;

    let pb = spinner("decoding APK with apktool");
    let result = (|| -> Result<usize> {
        let dec = Command::new("apktool")
            .args(["d", "-f"])
            .arg(in_apk)
            .arg("-o")
            .arg(&decoded)
            .output()
            .map_err(|err| Error::InvalidFormat(format!("failed to run apktool: {err}")))?;
        if !dec.status.success() {
            return Err(Error::InvalidFormat(format!(
                "apktool decode failed: {}",
                String::from_utf8_lossy(&dec.stderr)
            )));
        }

        let targets: HashSet<&str> = remove_names.iter().map(String::as_str).collect();
        let values_dir = decoded.join("res/values");
        let mut removed_total = 0usize;
        if values_dir.is_dir() {
            for entry in fs::read_dir(&values_dir)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("xml") {
                    continue;
                }
                let text = fs::read_to_string(&path)?;
                let (updated, count) = strip_named_xml_elements(&text, &targets);
                if count > 0 {
                    fs::write(&path, updated)?;
                    removed_total += count;
                }
            }
        }

        pb.set_message("rebuilding APK with apktool");
        let bld = Command::new("apktool")
            .arg("b")
            .arg(&decoded)
            .arg("-o")
            .arg(&unsigned)
            .output()
            .map_err(|err| Error::InvalidFormat(format!("failed to run apktool build: {err}")))?;
        if !bld.status.success() {
            return Err(Error::InvalidFormat(format!(
                "apktool build failed: {}",
                String::from_utf8_lossy(&bld.stderr)
            )));
        }

        pb.set_message("zipaligning APK");
        let zipalign = find_sdk_tool("zipalign")?;
        let za = Command::new(&zipalign)
            .args(["-f", "-p", "4"])
            .arg(&unsigned)
            .arg(&aligned)
            .output()
            .map_err(|err| Error::InvalidFormat(format!("failed to run zipalign: {err}")))?;
        if !za.status.success() {
            return Err(Error::InvalidFormat(format!(
                "zipalign failed: {}",
                String::from_utf8_lossy(&za.stderr)
            )));
        }

        pb.set_message("signing APK with apksigner");
        let ks = ensure_debug_keystore(&work)?;
        let apksigner = find_sdk_tool("apksigner")?;
        let sg = Command::new(&apksigner)
            .arg("sign")
            .arg("--ks")
            .arg(&ks)
            .args(["--ks-pass", "pass:android", "--key-pass", "pass:android"])
            .arg("--out")
            .arg(&signed)
            .arg(&aligned)
            .output()
            .map_err(|err| Error::InvalidFormat(format!("failed to run apksigner: {err}")))?;
        if !sg.status.success() {
            return Err(Error::InvalidFormat(format!(
                "apksigner failed: {}",
                String::from_utf8_lossy(&sg.stderr)
            )));
        }

        if let Some(parent) = out_apk.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&signed, out_apk)?;
        Ok(removed_total)
    })();

    let _ = fs::remove_dir_all(&work);
    pb.finish_and_clear();
    let removed_count = result?;
    let elapsed = start.elapsed();
    info!(
        out = %out_apk.display(),
        removed = removed_count,
        elapsed_ms = elapsed.as_millis() as u64,
        "patched APK"
    );

    Ok(PatchApkReport {
        out_apk: out_apk.to_path_buf(),
        removed_count,
        backup_path,
        elapsed,
    })
}

/// Pure-Rust line/block stripper removing top-level XML resource tags whose `name="..."` matches `targets`.
pub fn strip_named_xml_elements(xml: &str, targets: &HashSet<&str>) -> (String, usize) {
    let mut out = Vec::new();
    let mut removed = 0usize;
    let mut skip_close_tag: Option<String> = None;

    for line in xml.lines() {
        let trimmed = line.trim();
        if let Some(ref closing) = skip_close_tag {
            if trimmed == closing.as_str() {
                skip_close_tag = None;
            }
            continue;
        }

        if let Some(name) = extract_name_attr(trimmed)
            && targets.contains(name)
        {
            removed += 1;
            if !trimmed.ends_with("/>")
                && let Some(tag) = extract_tag_name(trimmed)
                && !trimmed.contains(&format!("</{tag}>"))
            {
                skip_close_tag = Some(format!("</{tag}>"));
            }
            continue;
        }

        out.push(line);
    }

    let mut result = out.join("\n");
    if xml.ends_with('\n') && !result.is_empty() {
        result.push('\n');
    }
    (result, removed)
}

fn extract_tag_name(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('<')?;
    if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
        return None;
    }
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn extract_name_attr(trimmed: &str) -> Option<&str> {
    let idx = trimmed.find("name=\"")?;
    let rest = &trimmed[idx + 6..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn find_sdk_tool(tool: &str) -> Result<PathBuf> {
    if let Ok(out) = Command::new("which").arg(tool).output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }

    if let Ok(home) = env::var("HOME") {
        let bt = PathBuf::from(home).join("Android/Sdk/build-tools");
        if bt.is_dir() {
            let mut versions: Vec<_> = fs::read_dir(&bt)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.join(tool).is_file())
                .collect();
            versions.sort();
            if let Some(latest) = versions.pop() {
                return Ok(latest.join(tool));
            }
        }
    }

    Err(Error::InvalidFormat(format!(
        "Android SDK tool '{tool}' not found on PATH or in ~/Android/Sdk/build-tools/"
    )))
}

fn ensure_debug_keystore(work_dir: &Path) -> Result<PathBuf> {
    let ks = work_dir.join("debug.jks");
    let out = Command::new("keytool")
        .args([
            "-genkeypair",
            "-keystore",
        ])
        .arg(&ks)
        .args([
            "-alias",
            "rro",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "10000",
            "-storepass",
            "android",
            "-keypass",
            "android",
            "-dname",
            "CN=Android,O=Android,C=US",
        ])
        .output()
        .map_err(|err| Error::InvalidFormat(format!("failed to run keytool: {err}")))?;
    if !out.status.success() {
        return Err(Error::InvalidFormat(format!(
            "keytool failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(ks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_named_xml_elements_handles_single_and_multiline() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<resources>
    <dimen name="config_screenBrightnessSettingMinimumFloat">0.00293041</dimen>
    <dimen name="keep_me">10dp</dimen>
    <integer-array name="config_autoBrightnessLevels">
        <item>6</item>
        <item>18</item>
    </integer-array>
    <public type="dimen" name="config_screenBrightnessSettingMinimumFloat" id="0x7f040002" />
</resources>
"#;
        let targets: HashSet<&str> = [
            "config_screenBrightnessSettingMinimumFloat",
            "config_autoBrightnessLevels",
        ]
        .into_iter()
        .collect();
        let (out, count) = strip_named_xml_elements(xml, &targets);
        assert_eq!(count, 3);
        assert!(out.contains("keep_me"));
        assert!(!out.contains("config_screenBrightnessSettingMinimumFloat"));
        assert!(!out.contains("config_autoBrightnessLevels"));
    }
}
