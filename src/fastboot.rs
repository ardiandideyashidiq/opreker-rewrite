//! Fastboot CLI wrapper powered by `droidkraft-fastboot` (`Backend::Native`).
//!
//! Uses pure-Rust USB (`nusb`) with built-in sparse image splitting for large
//! partitions (`product_a.img`, `system_ext_a.img`) — never spawns the external
//! `fastboot` binary.

use std::collections::BTreeMap;
use std::path::Path;

use droidkraft_fastboot::{Backend, FastbootManager};

use crate::{Error, Result};

fn manager() -> FastbootManager {
    FastbootManager::new().with_backend(Backend::Native)
}

/// List serial numbers of connected fastboot devices (pure-Rust `nusb`).
pub fn list_devices() -> Vec<String> {
    FastbootManager::devices()
}

/// Query a single fastboot variable (`getvar <name>`).
pub fn getvar(name: &str) -> Result<String> {
    manager()
        .getvar(name)
        .map_err(|e| Error::InvalidFormat(format!("fastboot getvar {name} failed: {e}")))
}

/// Query all fastboot variables (`getvar all`).
pub fn getvar_all() -> Result<BTreeMap<String, String>> {
    manager()
        .variables()
        .map_err(|e| Error::InvalidFormat(format!("fastboot getvar all failed: {e}")))
}

/// Flash an image file (raw or sparse, automatically chunked to `max-download-size`).
pub fn flash(partition: &str, image: &Path) -> Result<String> {
    manager()
        .flash(partition, image)
        .map_err(|e| Error::InvalidFormat(format!("fastboot flash {partition} failed: {e}")))
}

/// Reboot device (`""` = system, `"bootloader"`, `"fastboot"`/`"fastbootd"`, `"recovery"`).
pub fn reboot(target: &str) -> Result<String> {
    let fb = manager();
    let res = match target {
        "" | "system" => fb.reboot(),
        "bootloader" => fb.reboot_bootloader(),
        "fastboot" | "fastbootd" => fb.reboot_fastbootd(),
        "recovery" => fb.reboot_recovery(),
        other => {
            return Err(Error::InvalidFormat(format!(
                "unknown fastboot reboot target '{other}' (expected system|bootloader|fastboot|recovery)"
            )));
        }
    };
    res.map_err(|e| Error::InvalidFormat(format!("fastboot reboot failed: {e}")))
}
