//! Live hardware diagnostic tests executed over `adb`.

use std::thread;
use std::time::Duration;

use crate::adb::adb_shell;
use crate::progress::spinner;
use crate::Result;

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
