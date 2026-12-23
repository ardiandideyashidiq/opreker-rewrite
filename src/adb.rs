//! ADB orchestration helpers for live device debugging and bind-mount testing.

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
