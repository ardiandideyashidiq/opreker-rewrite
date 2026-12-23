//! Firmware & port-ROM mismatch scanner for extracted Android partitions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tracing::info;

use crate::progress::spinner;
use crate::{Error, Result};

const SUSPICIOUS_BACKLIGHT_PROPS: &[&str] = &[
    "ro.transsion.backlight.optimization",
    "ro.vendor.transsion.backlight_hal.optimization",
    "ro.transsion.backlight.opt.v2.config.support",
    "ro.transsion.backlight.opt.v2.override.support",
    "persist.sys.tran.brightness.gammalinear.convert",
];

const SUSPICIOUS_FP_PROPS: &[&str] = &[
    "ro.optical_fingerprint_support",
    "ro.local_highlight_support",
];

const BRIGHTNESS_RES_PREFIXES: &[&str] = &[
    "config_autoBrightnessDisplayValuesNits",
    "config_autoBrightnessLevels",
    "config_autoBrightnessLcdBacklightValues",
    "config_screenBrightnessBacklight",
    "config_screenBrightnessNits",
    "config_screenBrightnessDimFloat",
    "config_screenBrightnessMinimumDimAmountFloat",
    "config_screenBrightnessSettingMinimumFloat",
    "config_screenBrightnessSettingMaximumFloat",
    "config_screenBrightnessSettingDefaultFloat",
];

/// A single finding discovered while scanning an extracted workspace.
#[derive(Debug, Clone)]
pub struct ScanFinding {
    pub severity: &'static str,
    pub category: &'static str,
    pub summary: String,
    pub detail: String,
}

/// Complete report produced by [`scan_workspace`].
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub workspace: PathBuf,
    pub product_device: Option<String>,
    pub vendor_device: Option<String>,
    pub findings: Vec<ScanFinding>,
}

/// Scan `<workspace>/extracted/` for port-ROM mismatches (identity, backlight props, RRO collisions).
pub fn scan_workspace(workspace: &Path) -> Result<ScanReport> {
    let extracted = if workspace.join("extracted").is_dir() {
        workspace.join("extracted")
    } else {
        workspace.to_path_buf()
    };
    if !extracted.is_dir() {
        return Err(Error::InvalidFormat(format!(
            "directory not found: {}",
            extracted.display()
        )));
    }

    let pb = spinner("scanning extracted partitions for port mismatches");
    let product_bp = read_props(&extracted.join("product_a/etc/build.prop"));
    let vendor_bp = read_props(&extracted.join("vendor_a/build.prop"));
    let product_device = product_bp.get("ro.product.product.device").cloned();
    let vendor_device = vendor_bp.get("ro.product.vendor.device").cloned();

    let mut findings = Vec::new();

    // 1. Device identity mismatch (port ROM vs stock vendor).
    if let (Some(pd), Some(vd)) = (&product_device, &vendor_device)
        && pd != vd
    {
        findings.push(ScanFinding {
            severity: "WARN",
            category: "identity",
            summary: format!("port ROM mismatch: product={pd} vs vendor={vd}"),
            detail: "Ported product/system overlays and props may conflict with stock vendor hardware.".into(),
        });
    }

    // 2. Transsion 12-bit (4095) backlight optimization props present in product but absent in vendor.
    for &key in SUSPICIOUS_BACKLIGHT_PROPS {
        if let Some(val) = product_bp.get(key)
            && val == "1"
            && !vendor_bp.contains_key(key)
        {
            findings.push(ScanFinding {
                severity: "HIGH",
                category: "backlight",
                summary: format!("{key}=1 (not in stock vendor build.prop)"),
                detail: "Can force 0..4095 backlight scaling on 0..255 panels (full brightness at ~6-20% slider).".into(),
            });
        }
    }

    // 2b. Optical UDFPS fingerprint props present in product but absent in vendor.
    for &key in SUSPICIOUS_FP_PROPS {
        if let Some(val) = product_bp.get(key)
            && val == "1"
            && !vendor_bp.contains_key(key)
        {
            findings.push(ScanFinding {
                severity: "HIGH",
                category: "fingerprint",
                summary: format!("{key}=1 (not in stock vendor build.prop)"),
                detail: "Forces optical UDFPS mode; disable (=0) on side/capacitive fingerprint devices.".into(),
            });
        }
    }

    // 3. Framework RRO overlay brightness resource collisions between product_a and vendor_a.
    let product_rros = find_apks_matching(&extracted.join("product_a/overlay"), "framework-res");
    let vendor_rros = find_apks_matching(&extracted.join("vendor_a/overlay"), "FrameworkResOverlay");

    let mut vendor_res: BTreeSet<String> = BTreeSet::new();
    for apk in &vendor_rros {
        for r in dump_brightness_resources(apk) {
            vendor_res.insert(r);
        }
    }

    for apk in &product_rros {
        let prod_res = dump_brightness_resources(apk);
        if !prod_res.is_empty() {
            let mut sorted: Vec<String> = prod_res.into_iter().collect();
            sorted.sort();
            let overlap: Vec<&String> = sorted.iter().filter(|r| vendor_res.contains(*r)).collect();
            findings.push(ScanFinding {
                severity: if overlap.is_empty() { "WARN" } else { "HIGH" },
                category: "overlay",
                summary: format!(
                    "{} overrides {} brightness resource(s) ({} overlap with vendor)",
                    apk.file_name().and_then(|s| s.to_str()).unwrap_or("rro.apk"),
                    sorted.len(),
                    overlap.len()
                ),
                detail: sorted.join(", "),
            });
        }
    }

    pb.finish_and_clear();
    info!(
        workspace = %workspace.display(),
        findings = findings.len(),
        "firmware scan complete"
    );

    Ok(ScanReport {
        workspace: workspace.to_path_buf(),
        product_device,
        vendor_device,
        findings,
    })
}

fn read_props(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn find_apks_matching(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    let needle_lc = needle.to_ascii_lowercase();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(find_apks_matching(&path, needle));
        } else if path.extension().and_then(|e| e.to_str()) == Some("apk") {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name.contains(&needle_lc) {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn dump_brightness_resources(apk: &Path) -> BTreeSet<String> {
    let found = crate::apk_meta::find_arsc_resource_names(apk, BRIGHTNESS_RES_PREFIXES);
    if !found.is_empty() {
        return found;
    }
    let mut fallback = BTreeSet::new();
    let Ok(output) = Command::new("aapt2")
        .arg("dump")
        .arg("resources")
        .arg(apk)
        .output()
    else {
        return fallback;
    };
    if !output.status.success() {
        return fallback;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.trim_start().starts_with("resource ") {
            continue;
        }
        for &res_name in BRIGHTNESS_RES_PREFIXES {
            if line.contains(&format!("/{res_name}")) {
                fallback.insert(res_name.to_string());
            }
        }
    }
    fallback
}
