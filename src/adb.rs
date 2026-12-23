//! ADB orchestration helpers for live device debugging and bind-mount testing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use tracing::info;

use crate::progress::spinner;
use crate::{Error, Result};

/// Summary of the connected device's identity, root state, and backlight sysfs.
#[derive(Debug, Clone)]
pub struct DeviceStatus {
    pub id_line: String,
    pub product_device: String,
    pub product_model: String,
    pub vendor_device: String,
    pub vendor_model: String,
    pub backlight_current: String,
    pub backlight_max: String,
}

/// Run an `adb` command and return its stdout trimmed, failing on non-zero status.
pub fn run_adb(args: &[&str]) -> Result<String> {
    let output = Command::new("adb")
        .args(args)
        .output()
        .map_err(|err| Error::InvalidFormat(format!("failed to run adb: {err}")))?;
    check_output("adb", output)
}

/// Run a shell command on the device via `adb shell`.
pub fn adb_shell(cmd: &str) -> Result<String> {
    run_adb(&["shell", cmd])
}

/// Query device identity, root UID/context, and backlight sysfs state.
pub fn device_status() -> Result<DeviceStatus> {
    let pb = spinner("querying connected device via adb");
    let id_line = adb_shell("id")?;
    let product_device = adb_shell("getprop ro.product.device")?;
    let product_model = adb_shell("getprop ro.product.model")?;
    let vendor_device = adb_shell("getprop ro.product.vendor.device")?;
    let vendor_model = adb_shell("getprop ro.product.vendor.model")?;
    let backlight_current =
        adb_shell("cat /sys/class/leds/lcd-backlight/brightness 2>/dev/null || echo n/a")?;
    let backlight_max =
        adb_shell("cat /sys/class/leds/lcd-backlight/max_brightness 2>/dev/null || echo n/a")?;
    pb.finish_and_clear();

    Ok(DeviceStatus {
        id_line,
        product_device,
        product_model,
        vendor_device,
        vendor_model,
        backlight_current,
        backlight_max,
    })
}

/// Push a local file to `/data/local/tmp/` and bind-mount it over `remote_target`.
pub fn bind_mount_file(local_path: &Path, remote_target: &str) -> Result<()> {
    if !local_path.is_file() {
        return Err(Error::InvalidFormat(format!(
            "local file not found: {}",
            local_path.display()
        )));
    }
    let fname = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("patched.bin");
    let stage = format!("/data/local/tmp/opreker_{fname}");

    let pb = spinner(&format!("pushing and bind-mounting {remote_target}"));
    let local_str = local_path.to_string_lossy();
    run_adb(&["push", local_str.as_ref(), &stage])?;

    let script = format!(
        "chown root:root '{stage}' && \
         chmod 0644 '{stage}' && \
         chcon u:object_r:system_file:s0 '{stage}' && \
         (umount '{remote_target}' 2>/dev/null || true) && \
         mount -o bind '{stage}' '{remote_target}'"
    );
    adb_shell(&script)?;

    if remote_target.contains("/overlay/") {
        let _ = adb_shell("rm -f /data/resource-cache/*rro* /data/resource-cache/*overlay* 2>/dev/null || true");
    }
    pb.finish_and_clear();
    info!(local = %local_path.display(), target = %remote_target, "bind-mounted file");
    Ok(())
}

/// Unmount a previously bind-mounted path.
pub fn unmount_file(remote_target: &str) -> Result<()> {
    let pb = spinner(&format!("unmounting {remote_target}"));
    adb_shell(&format!("umount '{remote_target}'"))?;
    pb.finish_and_clear();
    info!(target = %remote_target, "unmounted path");
    Ok(())
}

/// Apply one or more `key=value` properties live via KernelSU/Magisk `resetprop`.
pub fn reset_props(pairs: &[String]) -> Result<()> {
    if pairs.is_empty() {
        return Err(Error::InvalidFormat("no key=value pairs provided".into()));
    }
    let bin = adb_shell(
        "if [ -x /data/adb/ksu/bin/resetprop ]; then echo /data/adb/ksu/bin/resetprop; \
         elif command -v resetprop >/dev/null 2>&1; then command -v resetprop; \
         else echo missing; fi",
    )?;
    if bin == "missing" {
        return Err(Error::InvalidFormat(
            "resetprop not found on device (requires KernelSU or Magisk)".into(),
        ));
    }

    for kv in pairs {
        let Some((k, v)) = kv.split_once('=') else {
            return Err(Error::InvalidFormat(format!(
                "expected key=value, got '{kv}'"
            )));
        };
        adb_shell(&format!("'{bin}' '{k}' '{v}'"))?;
        info!(key = %k, value = %v, "resetprop applied");
    }
    Ok(())
}

/// Soft-restart Android framework (optionally restarting lights HAL) and wait for `display`.
pub fn restart_framework(restart_lights: bool, timeout_secs: u64) -> Result<Duration> {
    let start = Instant::now();
    let pb = spinner("restarting Android framework");
    if restart_lights {
        let _ = adb_shell("killall android.hardware.lights-service.mediatek 2>/dev/null || true");
    }
    adb_shell("stop && sleep 2 && start")?;

    let deadline = start + Duration::from_secs(timeout_secs.max(10));
    while Instant::now() < deadline {
        if let Ok(out) = adb_shell("service check display")
            && out.contains(": found")
        {
            thread::sleep(Duration::from_secs(2));
            pb.finish_and_clear();
            let elapsed = start.elapsed();
            info!(elapsed_ms = elapsed.as_millis() as u64, "display service ready");
            return Ok(elapsed);
        }
        thread::sleep(Duration::from_secs(2));
    }
    pb.finish_and_clear();
    Err(Error::InvalidFormat(
        "timed out waiting for display service after restart".into(),
    ))
}

/// Parsed and deduplicated SELinux `avc: denied` entry from `dmesg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvcEntry {
    pub count: usize,
    pub perms: String,
    pub scontext: String,
    pub tcontext: String,
    pub tclass: String,
    pub name: String,
    pub comm: String,
    pub app: String,
    pub raw: String,
}

/// One UI node extracted from `uiautomator dump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiNode {
    pub text: String,
    pub content_desc: String,
    pub resource_id: String,
    pub class_name: String,
    pub bounds: String,
}

/// Live summary of `com.transsion.hilauncher` state.
#[derive(Debug, Clone)]
pub struct LauncherStatus {
    pub home_role: String,
    pub resolved_home: String,
    pub ordered_screen_ids: String,
    pub widget_count: usize,
    pub db_listing: String,
    pub mmkv_listing: String,
}

/// Fetch `avc: denied` lines from kernel `dmesg` (Transsion ROMs silence `logd.auditd` in logcat).
pub fn fetch_avc_denials(filter: Option<&str>, tail: usize) -> Result<Vec<AvcEntry>> {
    let pb = spinner("reading dmesg for SELinux avc denials");
    let raw = adb_shell("dmesg")?;
    pb.finish_and_clear();
    Ok(parse_avc_denials(&raw, filter, tail))
}

/// Parse and deduplicate `avc: denied` lines from raw `dmesg` text.
pub fn parse_avc_denials(dmesg: &str, filter: Option<&str>, tail: usize) -> Vec<AvcEntry> {
    let needle = filter.map(str::to_ascii_lowercase);
    let mut map: BTreeMap<(String, String, String, String, String), AvcEntry> = BTreeMap::new();

    for line in dmesg.lines() {
        if !line.contains("avc:") || !line.contains("denied") {
            continue;
        }
        if let Some(ref n) = needle
            && !line.to_ascii_lowercase().contains(n)
        {
            continue;
        }
        let perms = extract_braced(line, "denied").unwrap_or_default();
        let scontext = extract_kv(line, "scontext=").unwrap_or_default();
        let tcontext = extract_kv(line, "tcontext=").unwrap_or_default();
        let tclass = extract_kv(line, "tclass=").unwrap_or_default();
        let name = extract_kv(line, "name=")
            .or_else(|| extract_kv(line, "path="))
            .unwrap_or_default();
        let comm = extract_kv(line, "comm=").unwrap_or_default();
        let app = extract_kv(line, "app=").unwrap_or_default();

        let key = (
            perms.clone(),
            scontext.clone(),
            tcontext.clone(),
            tclass.clone(),
            name.clone(),
        );
        map.entry(key)
            .and_modify(|e| {
                e.count += 1;
                e.raw = line.to_string();
            })
            .or_insert_with(|| AvcEntry {
                count: 1,
                perms,
                scontext,
                tcontext,
                tclass,
                name,
                comm,
                app,
                raw: line.to_string(),
            });
    }

    let mut out: Vec<AvcEntry> = map.into_values().collect();
    if tail > 0 && out.len() > tail {
        let start = out.len() - tail;
        out.drain(..start);
    }
    out
}

/// Capture `logcat` lines, optionally scoped to a package PID, filtered, and compacted.
/// When `raw` is `false`, deduplicates repeated `(level, tag, message)` entries with `[xN]`
/// and folds consecutive Java stack-trace frames (`\tat ...`).
pub fn fetch_logcat(
    pkg: Option<&str>,
    grep: Option<&str>,
    tail: usize,
    clear: bool,
    raw: bool,
) -> Result<Vec<String>> {
    if clear {
        adb_shell("logcat -c")?;
        if pkg.is_none() && grep.is_none() {
            return Ok(Vec::new());
        }
    }
    let pb = spinner("reading logcat");
    let cmd = match pkg {
        Some(p) => {
            let pid = adb_shell(&format!("pidof '{p}' 2>/dev/null || true"))?;
            let first_pid = pid.split_whitespace().next().unwrap_or("");
            if first_pid.is_empty() {
                pb.finish_and_clear();
                return Err(Error::InvalidFormat(format!("process not running: {p}")));
            }
            format!("logcat -d --pid={first_pid}")
        }
        None => "logcat -d".to_string(),
    };
    let out = adb_shell(&cmd)?;
    pb.finish_and_clear();

    Ok(format_logcat(&out, grep, tail, raw))
}

/// Filter and optionally compact/deduplicate raw `logcat` text.
pub fn format_logcat(text: &str, grep: Option<&str>, tail: usize, raw: bool) -> Vec<String> {
    let needle = grep.map(str::to_ascii_lowercase);
    let mut lines: Vec<String> = if raw {
        text.lines()
            .filter(|l| match needle {
                Some(ref n) => l.to_ascii_lowercase().contains(n),
                None => true,
            })
            .map(str::to_string)
            .collect()
    } else {
        compact_logcat_lines(text, needle.as_deref())
    };
    if tail > 0 && lines.len() > tail {
        let start = lines.len() - tail;
        lines.drain(..start);
    }
    lines
}

fn compact_logcat_lines(text: &str, needle: Option<&str>) -> Vec<String> {
    let mut order: Vec<(String, usize, usize)> = Vec::new(); // (display, count, folded_frames)
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut last_idx: Option<usize> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("--------- beginning of ") {
            continue;
        }
        let body = strip_logcat_prefix(line);
        let msg = body.split_once(": ").map_or(body, |(_, m)| m).trim_start();
        if msg.starts_with("at ") || (msg.starts_with("... ") && msg.ends_with(" more")) {
            if let Some(i) = last_idx {
                order[i].2 += 1;
            }
            continue;
        }
        if let Some(n) = needle
            && !line.to_ascii_lowercase().contains(n)
        {
            last_idx = None;
            continue;
        }
        let key = body.to_string();
        if let Some(&i) = index.get(&key) {
            order[i].1 += 1;
            last_idx = Some(i);
        } else {
            let i = order.len();
            index.insert(key.clone(), i);
            order.push((key, 1, 0));
            last_idx = Some(i);
        }
    }

    order
        .into_iter()
        .map(|(body, count, frames)| {
            let mut s = if count > 1 {
                format!("[x{count:>3}] {body}")
            } else {
                format!("       {body}")
            };
            if frames > 0 {
                s.push_str(&format!(" [+{frames} frames]"));
            }
            s
        })
        .collect()
}

/// Strip `MM-DD HH:MM:SS.mmm  PID  TID ` from standard Android `threadtime` logcat lines,
/// returning `L Tag: message` (or the trimmed line if it doesn't match).
fn strip_logcat_prefix(line: &str) -> &str {
    // Expected: "12-23 10:21:04.150  4458  4477 W System.err: \tat foo"
    let mut rest = line.trim_start();
    let mut tokens_skipped = 0usize;
    while tokens_skipped < 4 {
        let Some(ws) = rest.find(char::is_whitespace) else {
            return line.trim();
        };
        rest = rest[ws..].trim_start();
        tokens_skipped += 1;
    }
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
        && matches!(bytes[0], b'V' | b'D' | b'I' | b'W' | b'E' | b'F' | b'A')
        && bytes[1] == b' '
    {
        rest
    } else {
        line.trim()
    }
}

/// List `/data/tombstones/` or extract summary lines from the latest tombstone.
pub fn inspect_tombstones(list_only: bool, grep: Option<&str>) -> Result<Vec<String>> {
    let pb = spinner("inspecting /data/tombstones");
    let listing = adb_shell("ls -lt /data/tombstones/ 2>/dev/null || true")?;
    if list_only {
        pb.finish_and_clear();
        return Ok(listing.lines().map(str::to_string).collect());
    }

    let latest = adb_shell("ls -t /data/tombstones/tombstone_* 2>/dev/null | head -n 1")?;
    if latest.is_empty() {
        pb.finish_and_clear();
        return Ok(vec!["No tombstones found.".into()]);
    }
    let content = adb_shell(&format!("cat '{latest}' 2>/dev/null | head -n 120"))?;
    pb.finish_and_clear();

    let needle = grep.map(str::to_ascii_lowercase);
    let mut out = vec![format!("=== {latest} ===")];
    for line in content.lines() {
        let keep = match needle {
            Some(ref n) => line.to_ascii_lowercase().contains(n),
            None => {
                line.starts_with("Build fingerprint:")
                    || line.starts_with("Cmdline:")
                    || line.starts_with("pid:")
                    || line.starts_with("signal ")
                    || line.starts_with("Abort message:")
                    || line.trim_start().starts_with('#')
            }
        };
        if keep {
            out.push(line.to_string());
        }
    }
    Ok(out)
}

/// Dump the live UI hierarchy via `uiautomator dump`, parse nodes in pure Rust, and clean up.
pub fn dump_ui(grep: Option<&str>, save_to: Option<&Path>) -> Result<Vec<UiNode>> {
    let pb = spinner("dumping live UI hierarchy");
    let remote = "/data/local/tmp/opreker_ui.xml";
    let xml = adb_shell(&format!(
        "uiautomator dump '{remote}' >/dev/null 2>&1 && cat '{remote}' && rm -f '{remote}'"
    ))?;
    pb.finish_and_clear();

    if let Some(dest) = save_to {
        fs::write(dest, &xml)?;
        info!(path = %dest.display(), "saved raw UI XML");
    }

    Ok(parse_ui_nodes(&xml, grep))
}

/// Pure-Rust parser for Android `uiautomator` `<node ...>` attributes.
pub fn parse_ui_nodes(xml: &str, grep: Option<&str>) -> Vec<UiNode> {
    let needle = grep.map(str::to_ascii_lowercase);
    let mut nodes = Vec::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<node ") {
        let after = &rest[idx + 6..];
        let Some(end) = after.find('>') else {
            break;
        };
        let attrs = &after[..end];
        let node = UiNode {
            text: extract_xml_attr(attrs, "text").unwrap_or_default(),
            content_desc: extract_xml_attr(attrs, "content-desc").unwrap_or_default(),
            resource_id: extract_xml_attr(attrs, "resource-id").unwrap_or_default(),
            class_name: extract_xml_attr(attrs, "class").unwrap_or_default(),
            bounds: extract_xml_attr(attrs, "bounds").unwrap_or_default(),
        };
        let has_label = !node.text.is_empty()
            || !node.content_desc.is_empty()
            || !node.resource_id.is_empty();
        if has_label {
            let matched = match needle {
                Some(ref n) => {
                    node.text.to_ascii_lowercase().contains(n)
                        || node.content_desc.to_ascii_lowercase().contains(n)
                        || node.resource_id.to_ascii_lowercase().contains(n)
                        || node.class_name.to_ascii_lowercase().contains(n)
                }
                None => true,
            };
            if matched {
                nodes.push(node);
            }
        }
        rest = &after[end + 1..];
    }
    nodes
}

/// Inspect `com.transsion.hilauncher` state (role, resolved home, screen order, widgets, DB/MMKV).
pub fn launcher_status() -> Result<LauncherStatus> {
    let pb = spinner("inspecting HiLauncher state");
    let home_role = adb_shell("cmd role get-role-holders android.app.role.HOME 2>/dev/null || echo n/a")?;
    let resolved_home = adb_shell(
        "cmd package resolve-activity --brief -c android.intent.category.HOME -a android.intent.action.MAIN 2>/dev/null | tail -n 1",
    )?;
    let ordered_screen_ids = adb_shell(
        "logcat -d | grep 'mOrderedScreenIds' | tail -n 1 || true",
    )?;
    let widget_count_str = adb_shell(
        "dumpsys appwidget 2>/dev/null | grep -oE 'widgets\\.size=[0-9]+' | head -n 1 || true",
    )?;
    let widget_count = widget_count_str
        .split_once('=')
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let db_listing = adb_shell(
        "ls -lh /data/user_de/0/com.transsion.hilauncher/databases/launcher.db* 2>/dev/null || echo missing",
    )?;
    let mmkv_listing = adb_shell(
        "ls -lh /data/user_de/0/com.transsion.hilauncher/files/mmkv/mmkv.default* 2>/dev/null || echo missing",
    )?;
    pb.finish_and_clear();

    Ok(LauncherStatus {
        home_role,
        resolved_home,
        ordered_screen_ids,
        widget_count,
        db_listing,
        mmkv_listing,
    })
}

/// Back up (optional) and reset `com.transsion.hilauncher` `launcher.db` and `mmkv.default`,
/// then restart the launcher to regenerate the default layout and screen order `[0, 1]`.
pub fn reset_launcher_state(backup: bool) -> Result<()> {
    let pb = spinner("resetting HiLauncher workspace state");
    let db = "/data/user_de/0/com.transsion.hilauncher/databases/launcher.db";
    let mmkv = "/data/user_de/0/com.transsion.hilauncher/files/mmkv/mmkv.default";

    let mut script = String::from("am force-stop com.transsion.hilauncher");
    if backup {
        script.push_str(&format!(
            " && (cp -a '{db}' '{db}.bak' 2>/dev/null || true) && \
             (cp -a '{mmkv}' '{mmkv}.bak' 2>/dev/null || true)"
        ));
    }
    script.push_str(&format!(
        " && rm -f '{db}' '{db}-journal' '{mmkv}' '{mmkv}.crc' && \
         am start -a android.intent.action.MAIN -c android.intent.category.HOME >/dev/null 2>&1 || true"
    ));
    adb_shell(&script)?;
    thread::sleep(Duration::from_secs(3));
    pb.finish_and_clear();
    info!(backup, "reset HiLauncher launcher.db and mmkv.default");
    Ok(())
}

/// Apply one or more SELinux policy statements live via KernelSU `ksud sepolicy patch`.
pub fn apply_sepolicy(rules: &[String]) -> Result<usize> {
    if rules.is_empty() {
        return Err(Error::InvalidFormat("no sepolicy rules provided".into()));
    }
    let pb = spinner("checking ksud and applying SELinux rules");
    let ksud = adb_shell(
        "if [ -x /data/adb/ksud ]; then echo /data/adb/ksud; \
         elif command -v ksud >/dev/null 2>&1; then command -v ksud; \
         else echo missing; fi",
    )?;
    if ksud == "missing" {
        pb.finish_and_clear();
        return Err(Error::InvalidFormat(
            "ksud not found on device (requires KernelSU)".into(),
        ));
    }

    let mut applied = 0usize;
    for raw in rules {
        let rule = raw.trim();
        if rule.is_empty() || rule.starts_with('#') {
            continue;
        }
        let escaped = rule.replace('\'', "'\\''");
        adb_shell(&format!("'{ksud}' sepolicy patch '{escaped}'"))?;
        applied += 1;
        info!(rule = %rule, "applied live sepolicy rule");
    }
    pb.finish_and_clear();
    Ok(applied)
}

fn extract_braced(line: &str, keyword: &str) -> Option<String> {
    let idx = line.find(keyword)?;
    let rest = &line[idx + keyword.len()..];
    let open = rest.find('{')?;
    let close = rest[open + 1..].find('}')?;
    Some(rest[open + 1..open + 1 + close].trim().to_string())
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        return Some(stripped[..end].to_string());
    }
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn extract_xml_attr(attrs: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=\"");
    let idx = attrs.find(&needle)?;
    let rest = &attrs[idx + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn check_output(tool: &str, output: Output) -> Result<String> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(Error::InvalidFormat(format!(
            "{tool} failed ({}): {stderr}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_avc_denials_deduplicates_and_filters() {
        let sample = "\
[ 10.1] type=1400 audit(1:1): avc:  denied  { write } for  comm=\"SysUiBg\" name=\"torch_level\" scontext=u:r:platform_app:s0:c512,c768 tcontext=u:object_r:sysfs_torch_file:s0 tclass=file permissive=0 app=com.android.systemui\n\
[ 11.2] type=1400 audit(1:2): avc:  denied  { write } for  comm=\"SysUiBg\" name=\"torch_level\" scontext=u:r:platform_app:s0:c512,c768 tcontext=u:object_r:sysfs_torch_file:s0 tclass=file permissive=0 app=com.android.systemui\n\
[ 12.3] type=1400 audit(1:3): avc:  denied  { read } for  comm=\"usap64\" name=\"memfusion\" scontext=u:r:priv_app:s0 tcontext=u:object_r:vendor_memfusion_size_prop:s0 tclass=file permissive=0\n";
        let all = parse_avc_denials(sample, None, 0);
        assert_eq!(all.len(), 2);
        let torch = parse_avc_denials(sample, Some("torch"), 0);
        assert_eq!(torch.len(), 1);
        assert_eq!(torch[0].count, 2);
        assert_eq!(torch[0].perms, "write");
        assert_eq!(torch[0].tclass, "file");
        assert_eq!(torch[0].name, "torch_level");
    }

    #[test]
    fn format_logcat_compacts_duplicates_and_folds_stack_frames() {
        let sample = "\
--------- beginning of main\n\
12-23 10:21:04.150  4458  4477 W TrWorkSpace: setAlpha: 0.0\n\
12-23 10:21:04.160  4458  4477 W TrWorkSpace: setAlpha: 0.0\n\
12-23 10:21:04.170  4458  4477 E System.err: java.lang.IllegalStateException: boom\n\
12-23 10:21:04.171  4458  4477 E System.err: \tat com.foo.Bar.baz(Bar.java:10)\n\
12-23 10:21:04.172  4458  4477 E System.err: \tat com.foo.Main.run(Main.java:20)\n";
        let out = format_logcat(sample, None, 0, false);
        assert_eq!(out.len(), 2);
        assert!(out[0].contains("[x  2]"));
        assert!(out[0].contains("W TrWorkSpace: setAlpha: 0.0"));
        assert!(out[1].contains("boom"));
        assert!(out[1].contains("[+2 frames]"));
    }

    #[test]
    fn parse_ui_nodes_extracts_labeled_elements() {
        let xml = r#"<hierarchy><node text="" content-desc="" resource-id="" class="android.widget.FrameLayout" bounds="[0,0][1080,2400]"><node text="Settings" content-desc="Settings has 1 notification" resource-id="com.transsion.hilauncher:id/icon" class="android.widget.TextView" bounds="[10,20][100,200]" /></node></hierarchy>"#;
        let nodes = parse_ui_nodes(xml, Some("settings"));
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].text, "Settings");
        assert_eq!(nodes[0].bounds, "[10,20][100,200]");
    }
}
