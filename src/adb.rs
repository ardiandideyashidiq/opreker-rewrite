//! ADB orchestration helpers for live device debugging and bind-mount testing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use adb_client::ADBDeviceExt;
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

/// Run a shell command on the device via pure-Rust `adb_client` (zero external `adb` binary).
pub fn adb_shell(cmd: &str) -> Result<String> {
    let device = adb_client::server::ADBServer::default()
        .get_device()
        .map_err(|e| Error::InvalidFormat(format!("adb_client failed to get device: {e}")))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = device
        .shell_command(cmd, Some(&mut stdout), Some(&mut stderr))
        .map_err(|e| Error::InvalidFormat(format!("adb_client shell failed: {e}")))?;
    if matches!(status, None | Some(0)) {
        return Ok(String::from_utf8_lossy(&stdout).trim().to_string());
    }
    let err_text = String::from_utf8_lossy(&stderr).trim().to_string();
    Err(Error::InvalidFormat(format!(
        "adb shell failed ({status:?}): {err_text}"
    )))
}

/// Push a local file to a remote device path via pure-Rust `adb_client` (zero external `adb` binary).
pub fn adb_push(local_path: &Path, remote_path: &str) -> Result<()> {
    let device = adb_client::server::ADBServer::default()
        .get_device()
        .map_err(|e| Error::InvalidFormat(format!("adb_client failed to get device: {e}")))?;
    let mut file = fs::File::open(local_path)?;
    device
        .push(&mut file, remote_path)
        .map_err(|e| Error::InvalidFormat(format!("adb_client push failed: {e}")))?;
    Ok(())
}

/// Pull a remote device path to a local file via pure-Rust `adb_client` (zero external `adb` binary).
pub fn adb_pull(remote_path: &str, local_path: &Path) -> Result<()> {
    let device = adb_client::server::ADBServer::default()
        .get_device()
        .map_err(|e| Error::InvalidFormat(format!("adb_client failed to get device: {e}")))?;
    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::File::create(local_path)?;
    device
        .pull(remote_path, &mut file)
        .map_err(|e| Error::InvalidFormat(format!("adb_client pull failed: {e}")))?;
    Ok(())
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

/// Single-quote a string safely for POSIX shell commands.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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
    let q_stage = shell_quote(&stage);
    let q_target = shell_quote(remote_target);

    let pb = spinner(&format!("pushing and bind-mounting {remote_target}"));
    adb_push(local_path, &stage)?;

    let script = format!(
        "chown root:root {q_stage} && \
         chmod 0644 {q_stage} && \
         chcon u:object_r:system_file:s0 {q_stage} && \
         (umount -l {q_target} 2>/dev/null || true) && \
         mount -o bind {q_stage} {q_target}"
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
    adb_shell(&format!("umount {}", shell_quote(remote_target)))?;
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

    let q_bin = shell_quote(&bin);
    for kv in pairs {
        let Some((k, v)) = kv.split_once('=') else {
            return Err(Error::InvalidFormat(format!(
                "expected key=value, got '{kv}'"
            )));
        };
        adb_shell(&format!("{q_bin} {} {}", shell_quote(k), shell_quote(v)))?;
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
            let pid = adb_shell(&format!("pidof {} 2>/dev/null || true", shell_quote(p)))?;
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
    let content = adb_shell(&format!("cat {} 2>/dev/null | head -n 120", shell_quote(&latest)))?;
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

/// One row in the LineageOS-inspired live hardware/software bring-up audit.
#[derive(Debug, Clone)]
pub struct AuditRow {
    pub category: &'static str,
    pub status: &'static str,
    pub detail: String,
}

/// Run a single-pass live bring-up audit inspired by LineageOS Device Support Requirements.
pub fn run_device_audit() -> Result<Vec<AuditRow>> {
    let pb = spinner("running live device bring-up audit");
    let script = "\
echo '@@SELINUX@@'; getenforce 2>/dev/null || echo unknown; \
echo '@@SLOT@@'; getprop ro.boot.slot_suffix; \
echo '@@ANDROID@@'; getprop ro.build.version.release; \
echo '@@VERITY@@'; getprop ro.boot.veritymode; \
echo '@@IDENTITY@@'; echo \"product=$(getprop ro.product.device) vendor=$(getprop ro.product.vendor.device)\"; \
echo '@@ABI64@@'; getprop ro.product.cpu.abilist64; \
echo '@@KERNEL@@'; uname -r 2>/dev/null || echo n/a; \
echo '@@GOV@@'; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors 2>/dev/null || echo n/a; \
echo '@@IOSCHED@@'; cat /sys/block/mmcblk0/queue/scheduler /sys/block/sda/queue/scheduler 2>/dev/null | head -n 1 || echo n/a; \
echo '@@CRYPTO@@'; echo \"$(getprop ro.crypto.state)/$(getprop ro.crypto.type)\"; \
echo '@@SIZE@@'; wm size 2>/dev/null | head -n 1; \
echo '@@DENSITY@@'; wm density 2>/dev/null | head -n 1; \
echo '@@BLMAX@@'; cat /sys/class/leds/lcd-backlight/max_brightness 2>/dev/null || echo n/a; \
echo '@@BLPROPS@@'; echo \"opt=$(getprop ro.transsion.backlight.optimization) hal=$(getprop ro.vendor.transsion.backlight_hal.optimization) gamma=$(getprop persist.sys.tran.brightness.gammalinear.convert)\"; \
echo '@@WIFI@@'; ip -o link show wlan0 2>/dev/null || echo down; \
echo '@@WIFI_STATE@@'; dumpsys wifi 2>/dev/null | grep -m1 -E 'Wi-Fi is ' || echo unknown; \
echo '@@BT@@'; dumpsys bluetooth_manager 2>/dev/null | grep -m3 -E '^  (enabled|state|address):' || true; \
echo '@@RIL@@'; echo \"sim=$(getprop gsm.sim.state) net=$(getprop gsm.network.type) op=$(getprop gsm.operator.alpha)\"; \
echo '@@AUDIO@@'; ps -ef | grep -E 'android\\.hardware\\.audio' | grep -v grep | wc -l; \
echo '@@CAMERA@@'; dumpsys media.camera 2>/dev/null | grep -m1 'Number of camera devices:' || echo n/a; \
echo '@@FP@@'; echo \"fp=$(getprop ro.fingerprint_support) optical=$(getprop ro.optical_fingerprint_support) local_hl=$(getprop ro.local_highlight_support)\"; \
echo '@@FP_DEATHS@@'; dumpsys fingerprint 2>/dev/null | grep -m1 'HAL deaths' || echo n/a; \
echo '@@SENSORS@@'; dumpsys sensorservice 2>/dev/null | grep -oE '(accelerometer|gyroscope|proximity|light)' | sort -u | tr '\\n' ' '; echo ''; \
echo '@@FEATURES@@'; pm list features 2>/dev/null | grep -E 'android\\.hardware\\.(nfc|location\\.gps|telephony|camera\\.front|camera\\.flash)' | sort | tr '\\n' ' '; echo ''; \
echo '@@USB@@'; getprop sys.usb.config; \
echo '@@BATTERY@@'; dumpsys battery 2>/dev/null | grep -E 'level:|temperature:' | tr '\\n' ' '; echo ''; \
echo '@@CODECS@@'; ls /vendor/etc/media_codecs*.xml 2>/dev/null | wc -l; \
echo '@@TOMBSTONES@@'; ls -1 /data/tombstones/tombstone_* 2>/dev/null | grep -v '\\.pb$' | wc -l; \
echo '@@AVC_COUNT@@'; dmesg 2>/dev/null | grep 'avc:  denied' | grep -vE 'vendor_memfusion_|vendor_uxcompaction_|usap_pool_primary' | wc -l";
    let raw = adb_shell(script)?;
    pb.finish_and_clear();

    Ok(parse_audit_output(&raw))
}

/// Format audit rows as a Markdown report table suitable for `debugging/docs/audit.md`.
pub fn format_audit_markdown(rows: &[AuditRow]) -> String {
    let mut out = String::from(
        "# Live Device Bring-Up Audit\n\n\
         | Status | Category | Detail |\n\
         |---|---|---|\n",
    );
    for r in rows {
        let escaped = r.detail.replace('|', "\\|");
        out.push_str(&format!("| `{}` | **{}** | {} |\n", r.status, r.category, escaped));
    }
    out
}

/// Parse the section-delimited output of `run_device_audit`.
pub fn parse_audit_output(raw: &str) -> Vec<AuditRow> {
    let mut sections: BTreeMap<&str, String> = BTreeMap::new();
    let mut cur: Option<&str> = None;
    for line in raw.lines() {
        if let Some(tag) = line.strip_prefix("@@").and_then(|s| s.strip_suffix("@@")) {
            cur = Some(tag);
            sections.entry(tag).or_default();
        } else if let Some(tag) = cur {
            let entry = sections.entry(tag).or_default();
            if !entry.is_empty() {
                entry.push(' ');
            }
            entry.push_str(line.trim());
        }
    }
    let get = |k: &str| sections.get(k).map(String::as_str).unwrap_or("").trim();

    let selinux = get("SELINUX");
    let selinux_st = if selinux.eq_ignore_ascii_case("Enforcing") {
        "PASS"
    } else {
        "FAIL"
    };

    let bl_props = get("BLPROPS");
    let bl_st = if bl_props.contains("=1") {
        "WARN"
    } else {
        "PASS"
    };

    let wifi_state = get("WIFI_STATE");
    let wifi_link = get("WIFI");
    let wifi_st = if wifi_state.contains("enabled") && wifi_link.contains("UP") {
        "PASS"
    } else if wifi_state.contains("enabled") {
        "WARN"
    } else {
        "INFO"
    };

    let bt = get("BT");
    let bt_st = if bt.contains("00:00:46:00:00:01") {
        "WARN"
    } else if bt.contains("ON") || bt.contains("true") {
        "PASS"
    } else {
        "INFO"
    };

    let ril = get("RIL");
    let ril_st = if ril.contains("LOADED") || ril.contains("READY") {
        "PASS"
    } else if ril.contains("ABSENT") {
        "INFO"
    } else {
        "WARN"
    };

    let audio_n: usize = get("AUDIO").parse().unwrap_or(0);
    let audio_st = if audio_n > 0 { "PASS" } else { "FAIL" };

    let cam = get("CAMERA");
    let cam_st = if cam.contains("Number of camera devices:") && !cam.ends_with(" 0") {
        "PASS"
    } else {
        "WARN"
    };

    let fp = get("FP");
    let fp_deaths = get("FP_DEATHS");
    let fp_st = if fp.contains("fp=1") && fp_deaths.contains(": 0") {
        "PASS"
    } else {
        "WARN"
    };

    let sensors = get("SENSORS");
    let sensor_ok = sensors.contains("accelerometer")
        && sensors.contains("proximity")
        && sensors.contains("light");
    let sensors_st = if sensor_ok { "PASS" } else { "WARN" };

    let features = get("FEATURES");
    let avc_n: usize = get("AVC_COUNT").parse().unwrap_or(0);
    let avc_st = if avc_n == 0 { "PASS" } else { "WARN" };

    let crypto = get("CRYPTO");
    let crypto_st = if crypto.starts_with("encrypted/") {
        "PASS"
    } else {
        "WARN"
    };

    let codecs_n: usize = get("CODECS").parse().unwrap_or(0);
    let codecs_st = if codecs_n > 0 { "PASS" } else { "WARN" };

    let ts_n: usize = get("TOMBSTONES").parse().unwrap_or(0);
    let ts_st = if ts_n == 0 { "PASS" } else { "INFO" };

    let allowed_govs = [
        "conservative", "energy_aware", "energy_step", "interactive", "ondemand",
        "performance", "powersave", "sched", "sched_pixel", "schedutil", "userspace", "walt",
    ];
    let gov_raw = get("GOV");
    let gov_ok = !gov_raw.is_empty()
        && gov_raw != "n/a"
        && gov_raw.split_whitespace().all(|g| allowed_govs.contains(&g));
    let gov_st = if gov_raw == "n/a" || gov_raw.is_empty() {
        "INFO"
    } else if gov_ok {
        "PASS"
    } else {
        "WARN"
    };

    let abi64 = get("ABI64");
    let abi_st = if abi64.contains("arm64") { "PASS" } else { "WARN" };

    vec![
        AuditRow { category: "SELinux", status: selinux_st, detail: selinux.to_string() },
        AuditRow {
            category: "Firmware",
            status: "INFO",
            detail: format!("Android {} slot={} verity={}", get("ANDROID"), get("SLOT"), get("VERITY")),
        },
        AuditRow { category: "Identity", status: "INFO", detail: get("IDENTITY").to_string() },
        AuditRow { category: "64-bit ABI", status: abi_st, detail: abi64.to_string() },
        AuditRow {
            category: "Kernel",
            status: gov_st,
            detail: format!("{} | gov=[{}] | io=[{}]", get("KERNEL"), gov_raw, get("IOSCHED")),
        },
        AuditRow { category: "Encryption", status: crypto_st, detail: crypto.to_string() },
        AuditRow {
            category: "Display",
            status: "INFO",
            detail: format!("{} | {} | max_bl={}", get("SIZE"), get("DENSITY"), get("BLMAX")),
        },
        AuditRow { category: "Backlight", status: bl_st, detail: bl_props.to_string() },
        AuditRow {
            category: "Wi-Fi",
            status: wifi_st,
            detail: format!("{wifi_state} ({})", if wifi_link.contains("UP") { "wlan0 UP" } else { "wlan0 down" }),
        },
        AuditRow { category: "Bluetooth", status: bt_st, detail: bt.to_string() },
        AuditRow { category: "RIL", status: ril_st, detail: ril.to_string() },
        AuditRow {
            category: "Audio HAL",
            status: audio_st,
            detail: format!("{audio_n} process(es)"),
        },
        AuditRow { category: "Camera", status: cam_st, detail: cam.to_string() },
        AuditRow {
            category: "Fingerprint",
            status: fp_st,
            detail: format!("{fp} | {fp_deaths}"),
        },
        AuditRow { category: "Sensors", status: sensors_st, detail: sensors.to_string() },
        AuditRow { category: "Battery", status: "INFO", detail: get("BATTERY").to_string() },
        AuditRow { category: "Features", status: "INFO", detail: features.to_string() },
        AuditRow { category: "USB", status: "INFO", detail: get("USB").to_string() },
        AuditRow {
            category: "Codecs",
            status: codecs_st,
            detail: format!("{codecs_n} vendor media_codecs xml(s)"),
        },
        AuditRow {
            category: "Tombstones",
            status: ts_st,
            detail: format!("{ts_n} file(s)"),
        },
        AuditRow {
            category: "dmesg AVCs",
            status: avc_st,
            detail: format!("{avc_n} non-noise denial(s)"),
        },
    ]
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
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote("/data/local/tmp/it's here"), "'/data/local/tmp/it'\\''s here'");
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
