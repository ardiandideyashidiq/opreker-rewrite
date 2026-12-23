# AGENTS.md — `opreker`

Pure-Rust Android `super.img` / EROFS toolkit and port-ROM debugging CLI.

## Project & Build
- **Language**: Rust (edition 2024), linked with `mold` via [.cargo/config.toml](.cargo/config.toml) (`clang` + `-fuse-ld=/usr/bin/mold`).
- **Dependencies**: `tracing`, `tracing-subscriber` (`env-filter`), `indicatif`, `rayon` (parallel bulk loops), `lz4_flex` (legacy LZ4 EROFS reader), `zip` (`deflate`, APK inspection), `adb_client` (`default-features = false, features = ["usb"]`, pure-Rust ADB server/USB client), and `droidkraft-fastboot` (`Backend::Native`, pure-Rust `nusb` fastboot with sparse flashing).
- **External tools** (remaining only): `apksigner` / `keytool` in `src/patch_apk.rs` only, plus optional interactive `$EDITOR` in `src/prop.rs`. Zero external EROFS, `lpmake`, `adb`, `fastboot`, `aapt2`, `apktool`, `zipalign`, `abx2xml`/`xml2abx`, `unzip`, `file`, `sha256sum`, `grep`, `find`, or `ddc` query binaries.
- **Logging**: `tracing` writes to `stderr` (`RUST_LOG=info|debug|warn|off`). `indicatif` progress bars/spinners also render to `stderr` so `stdout` stays pipe-safe.
- **Verify changes with**:
  ```bash
  cargo test && cargo clippy --all-targets -- -D warnings && cargo build --release
  ```

## Module Map
- `src/sparse.rs` — Android sparse image parser (`RAW`, `FILL`, `DONT_CARE`, `CRC32`) + raw fallback.
- `src/lp.rs` — Logical Partition (LP) metadata parser.
- `src/lp_writer.rs` — Pure-Rust parallel `super.img` (LP v10.2) packer (`copy_file_range()` zero-copy/reflink, raw & sparse v1.0, `--virtual-ab`, `--include-empty-b`).
- `src/extract.rs` — Parallel `super.img` partition extractor (`copy_file_range` + sparse holes; skips all-zero/`DONT_CARE` placeholders by default).
- `src/erofs.rs` — Pure-Rust EROFS metadata scanner & parallel `rayon` unpacker (`uid`, `gid`, `mode`, `mtime`, `security.selinux`, xattrs), `is_empty_or_zero_image()`, and `dump_erofs_path()`.
- `src/erofs_fsck.rs` — Pure-Rust parallel `fsck.erofs` verifier (superblock CRC32C, bounds, dir sort/cycle checks, full extent decompression).
- `src/erofs_zmap.rs` — Pure-Rust `z_erofs` VLE extent mapper and LZ4 `lz4_0padding` decompressor (Layout `1` legacy & Layout `3` compact 4B/2B + `BIG_PCLUSTER`).
- `src/erofs_writer.rs` — Pure-Rust uncompressed & parallel `rayon` VLE LZ4 (`lz4_0padding`, Layout `1`) EROFS writer (CRC32C `sb_csum`, compact/extended inodes, inline xattrs, sorted flat-plain dirs).
- `src/lz4hc.rs` — Pure-Rust warm hash-chain LZ4-HC compressor (with `PLAIN` fallback when `consumed <= max_out.min(remain)` to prevent duplicate extents in the same 4 KiB lcluster).
- `src/repack.rs` — Auto SELinux/permission resolver & shared repack types.
- `src/debloat.rs` — Unpack-free APK scanner (groups by deepest `app`/`priv-app`/`overlay` dir, incl. `/operator/app/<App>/`), raw `termios` TUI, surgical unlink/restore, and `debloated/<partition>/<path>` backup.
- `src/prop.rs` — Unpack-free `.prop` scanner, interactive (`$VISUAL`/`$EDITOR`/`nano`/`vi`) & non-interactive editor, and surgical block-append writer.
- `src/merge.rs` — Parallel partition merger into `extracted/<target>/` with idempotent `import /<mount>/etc/build.prop` lines.
- `src/adb.rs` — Pure-Rust `adb_client` orchestration (zero `adb` CLI fallback; `status`, `mount`, `unmount`, `restart [--lights]`, `resetprop`, `avc`, `logcat`, `tombstone`, `ui`, `launcher`, `sepolicy`, `audit`, `adb_pull`).
- `src/fastboot.rs` — Pure-Rust `droidkraft-fastboot` wrapper (`Backend::Native`, `devices`, `getvar <name|all>`, `flash`, `reboot`).
- `src/abx.rs` — Pure-Rust Android Binary XML v0 (`ABX\0`) decoder & encoder (`abx2xml` / `xml2abx`).
- `src/apk_meta.rs` — Pure-Rust APK reader/patcher (`zip` + binary AXML + `resources.arsc` badging, `xmltree`, string & key dumps, `strip_arsc_resources`).
- `src/apk_align.rs` — Pure-Rust APK `zipalign` (4-byte & page-aligned `.so` padding).
- `src/apk_sign.rs` — Pure-Rust APK Signing Block v2/v3 cert parser (`cert-info`, DER hex, SHA-256, Java `Arrays.hashCode`) & surgical ZIP injector (`dex-inject`).
- `src/dex.rs` — Pure-Rust DEX `035`–`040` parser & verifier (`verify`, `list-classes`, `find-refs`, `class-info`).
- `src/fs_utils.rs` — Pure-Rust host utilities (`unzip`, `file`, `hash` zero-dep FIPS 180-4 SHA-256, `grep`, `find`).
- `src/scan.rs` — Port-ROM mismatch scanner (identity, Transsion 4095 backlight props, optical FP props, RRO brightness collisions; zero `aapt2` fallback).
- `src/patch_apk.rs` — Pure-Rust `resources.arsc` stripper + `zipalign` (`apksigner`/`keytool` only remaining external calls).
- `src/diag.rs` — Live hardware tests (`test-brightness`, `test-fp`), `archive-fix`, and pure-Rust `strings` search.
- `src/json.rs` — Minimal dependency-free JSON serializer/parser.
- `src/progress.rs` — Shared `indicatif` byte bar and spinner builders.

## Workspace Layout
For any workspace (e.g. `workspace/x670/`):
```text
workspace/x670/
  product_a.img
  system_a.img
  system_ext_a.img
  vendor_a.img
  extracted/<partition>/       # unpacked rootfs (NO extra rootfs/ nesting)
  config/<partition>/          # ALL JSON metadata & trackers
    meta.json                  # exact uid/gid/mode/mtime/selinux/superblock
    debloat.json               # removed NIDs for lossless surgical restore
    merge.json                 # merged partitions record
  debloated/<partition>/<path> # backed-up removed APK directories
  debugging/
    docs/<fix-name>.md         # 5W+1H debugging writeups
    archives/<fix-name>/
      stock/                   # unmodified copies
      edited/                  # patched copies + sepolicy.rule
```

**Important**: all commands that modify images (`debloat`, `restore`, `prop`, `repack`, `merge --repack`) write/replace **`<stem>.img` directly by default**. Only pass `-o/--out` when you explicitly want a separate file. There is no `--in-place` flag.

## CLI Reference — When to Use & How

### Partition Extraction & Repacking
- **Unpack `super.img`** (auto-skips all-zero/`DONT_CARE` placeholder partitions from partial regional super images unless `--include-empty`):
  ```bash
  opreker unpack <super.img> --list
  opreker unpack <super.img> [-o <dir>] [-p <name>]... [-j <n>] [--include-empty]
  ```
- **Unpack EROFS image or directory of `*.img`** (writes `extracted/<stem>/` + `config/<stem>/meta.json`):
  ```bash
  opreker unpack <partition.img | dir>
  ```
- **Repack** (default: fast pure-Rust uncompressed; use `--compact` or `-z lz4hc,level=9` via `mkfs.erofs` when fitting tight `super` budgets; pass `extracted/` to batch-repack all partitions):
  ```bash
  opreker repack <workspace>/extracted/<partition | > [--compact | -z lz4hc,level=9] [-o <out.img | out_dir>]
  ```
- **Verify EROFS image(s) (pure-Rust `fsck.erofs`, full extent decompression)**:
  ```bash
  opreker fsck <partition.img>...
  ```
- **Pack `super.img` (pure-Rust LP v10.2, replaces `lpmake`; supports raw & sparse, `copy_file_range()` zero-copy/reflink)**:
  ```bash
  opreker pack-super <dir | img...> --device-size <bytes|0xhex> [--group <name:bytes>] [--metadata-size 65536] [--metadata-slots 3] [--virtual-ab] [--include-empty-b] [--sparse] -o <super.img>
  ```
- **Pure-Rust APK, DEX, ABX, Fastboot & Host utilities**:
  ```bash
  opreker fastboot <devices | getvar <name|all> | flash <part> <img> | reboot [target]>
  opreker abx2xml <in.xml> [-o <out.xml>]
  opreker xml2abx <in.xml> -o <out.xml>
  opreker zipalign [-p] [-P 4|16] [-a 4] <in.apk> <out.apk>
  opreker cert-info <file.apk> [--der-hex]
  opreker dex-inject <in.apk> --replace <entry=file>... -o <out.apk>
  opreker dex <verify | list-classes [pat] | find-refs <str> | class-info <cls>> <file.apk|.jar|.dex>
  opreker unzip <archive> [-l | <entry>... -o <dir>]
  opreker file <path>...
  opreker hash <path>...
  opreker grep [-i] <pattern> <path>...
  opreker find <dir> [--name <substr>] [--max-depth <n>]
  ```
- **Extract single file/dir without full unpack**:
  ```bash
  opreker --dump <partition.img> <path>... [-o <dir>]
  ```

### Debloat, Restore & Merge
- **Debloat** (unpack-free on `.img`, or `rayon` parallel scan on `extracted/` with cached labels in `config/debloat_labels.json` and always-on type-to-filter TUI using `Tab` to select; backs up removed dirs to `debloated/<partition>/<path>`, saves `config/<stem>/debloat.json`):
  ```bash
  opreker debloat <partition.img | extracted/> [--list] [-r <app|path>]... [--compact [-z lz4hc,level=9]] [--punch-holes]
  ```
  - Use `--compact` to physically shrink the `.img` after surgical unlink (pressing `Enter` with nothing selected still compacts).
  - Never use `--punch-holes` or `--compact` if you still need surgical `nid`-based `restore`.
- **Restore** (instant lossless re-link of removed `nid`s from `config/<stem>/debloat.json`):
  ```bash
  opreker restore <partition.img> [--list] [-a <app|path>]... [--all]
  ```
- **Merge** (merges `tr_*.img` directly into `extracted/system_a/` or auto-unpacks `system_a.img`, merges metadata into `config/system_a/meta.json`, adds idempotent `import /<mount>/etc/build.prop` lines to `system/build.prop`):
  ```bash
  opreker merge <system_a | system_a.img> <src_dir | src.img> [--dry-run] [-p <name>]... [--repack [-z lz4hc,level=9]]
  ```
  - **Never** delete empty `tr_*` mount-point dirs from `extracted/system_a/` — Android `init` mounts them at boot.

### Property Editing
- **`.prop` inspection/edit** (works unpack-free on EROFS `.img` AND directly on plain `extracted/.../*.prop` files; interactive `nano`/`$EDITOR` when no query/edit flag is passed):
  ```bash
  opreker prop --list <partition.img>
  opreker prop --find <text> <partition.img | file.prop>
  opreker prop --get <key> <partition.img | file.prop>
  opreker prop --set k=v --append "k2=v2" --remove <key> <partition.img | file.prop>
  opreker prop <partition.img | file.prop>
  ```
  - Surgical writer appends uncompressed block(s) at `sb.blocks` and repoints only the `.prop` inode (`FLAT_PLAIN`), preserving `nid`, `uid`, `gid`, `mode`, `mtime`, and `security.selinux`. Refuses images with trailing AVB footers.

### Port-ROM Debugging Tools
- **Scan workspace for common port mismatches**:
  ```bash
  opreker scan <workspace_dir>
  ```
- **ADB orchestration** (pushes, sets `0644 root:root u:object_r:system_file:s0`, bind-mounts, clears stale RRO cache on `/overlay/`, inspects `dmesg` AVCs, `logcat`, tombstones, UI hierarchy, HiLauncher state, and live KernelSU `sepolicy`):
  ```bash
  opreker adb status
  opreker adb mount <local> <remote>
  opreker adb unmount <remote>
  opreker adb resetprop k1=v1 [k2=v2 ...]
  opreker adb restart [--lights]
  opreker adb avc [--filter <text>] [--tail <n>] [--raw]
  opreker adb logcat [--pkg <pkg>] [--grep <text>] [--tail <n>] [--clear]
  opreker adb tombstone [--list] [--grep <text>]
  opreker adb ui [--grep <text>] [--save <path>]
  opreker adb launcher [--reset-state [--no-backup]]
  opreker adb sepolicy [<rule>...] [--file <sepolicy.rule>]
  opreker adb audit [--markdown] [--save <path>]
  ```
- **Patch SELinux CIL `mlstrustedobject` / `dontaudit`** (pure-Rust, idempotent):
  ```bash
  opreker patch-cil <file.cil> [--mlstrustedobject <type1,type2,...>] [--dontaudit "src tgt class perm"] [-o <out.cil>] [--backup-dir <dir>]
  ```
- **Pure-Rust APK resource/XML dump** (replaces `aapt2 dump resources` / `xmltree`):
  ```bash
  opreker apk-dump <file.apk> [--file <xml>] [--strings [--filter <text>]]
  ```
- **Pure-Rust line-level diff** (for `.prop`/`.cil`/config files):
  ```bash
  opreker diff <file_a> <file_b>
  ```
- **Patch RRO/APK resources** (strip XML + `public.xml` entries, rebuild, zipalign, sign):
  ```bash
  opreker patch-apk <in.apk> --remove-res <name>... [-o <out.apk>] [--backup-dir <dir>]
  ```
- **Live hardware verification**:
  ```bash
  opreker test-brightness [--steps 5,10,25,51,77,102,128,192,255] [--settle-ms 450]
  opreker test-fp
  ```
- **Pure-Rust binary string search** (replaces `strings ... | grep ...`):
  ```bash
  opreker strings <file.apk|.jar|.so|elf> <pattern> [--max 100]
  ```
- **Archive & document completed fixes** (creates `debugging/archives/<name>/{stock,edited}/` and scaffolds `debugging/docs/<name>.md`):
  ```bash
  opreker archive-fix <workspace> <fix-name> --stock <file>... --edited <file>...
  ```

## Port-ROM Debugging Lessons (Infinix X670 / TECNO CM6)
1. **Always check `dmesg` for SELinux denials — NOT just `logcat`.** On Transsion ROMs, `logd.auditd` is silenced in `logcat`, so `avc: denied` entries only show up in `adb shell dmesg | grep avc:`.
2. **Check MCS / `mlstrustedobject` when an `allow` rule already exists.** Android 15 `com.android.systemui` runs as `u:r:platform_app:s0:c512,c768`. Writing to `:s0` sysfs nodes (`sysfs_torch_file`, `sysfs_sub_torch_file`, `sysfs_wide_torch_file`) fails `mlsconstrain` unless marked `mlstrustedobject`.
3. **Brightness slider full at 6–20%**: port ROMs with `ro.transsion.backlight.optimization=1` / `ro.vendor.transsion.backlight_hal.optimization=1` / `ro.transsion.backlight.opt.v2.*.support=1` / `persist.sys.tran.brightness.gammalinear.convert=1` scale float brightness by **`4095`** instead of **`255`**. Check `/sys/class/leds/lcd-backlight/max_brightness` and run `opreker test-brightness`.
4. **Auto-brightness curve collisions**: `product_a/overlay/framework-res__*__auto_generated_rro_product.apk` overrides `vendor_a/overlay/FrameworkResOverlay/FrameworkResOverlay.apk`. Remove conflicting CM6 brightness arrays/dimens with `opreker patch-apk`.
5. **Side vs UDFPS fingerprint**: `services.jar` and `TranSettingsApk.apk` gate optical UDFPS on `ro.optical_fingerprint_support` (plus `ro.local_highlight_support`). Set both to `0` for side/capacitive FP while keeping `ro.fingerprint_support=1`.
6. **Check `super` size budget before flashing**: pure-Rust `repack` is uncompressed and larger than stock LZ4HC. Use `-z lz4hc,level=9` when flashing into a tight `super` partition (and verify with `dump.erofs` / `fsck.erofs`).
7. **Dual `build.prop` imports**: when merging `tr_*` partitions into `system_a`, use native `import /tr_<name>/etc/build.prop` lines — never copy prop lines inline.
8. **Empty/partial regional `super.img`**: Transsion regional super images (e.g. `global/super.img`) mark non-regional partitions as `DONT_CARE` zero holes (`0.00 MiB` allocated, `0x0` magic). `opreker` handles them cleanly by skipping on `unpack` and warning on `debloat`/`prop`/`dump`.
9. **Always document, archive, and sync every verified fix**: after verifying a fix works live via `adb`, write a 5W + 1H debugging note in `debugging/docs/<fix-name>.md`, apply the corresponding edit into `extracted/<partition>/`, and run `opreker archive-fix` to save unmodified and patched copies under `debugging/archives/<fix-name>/{stock,edited}/`.
10. **Wi-Fi HAL `SIGABRT` on enable**: `ro.tran_wifi_sar.support=1` in `tr_product/etc/build.prop` crashes `android.hardware.wifi@1.0-service-lazy` in `convertHidlTxPowerScenarioToLegacy_1_2`. Set `ro.tran_wifi_sar.support=0` (and `ro.tran_drop_sar.support=0`). Because `services.jar` caches it at startup, `resetprop` requires `opreker adb restart`.
11. **Missing home screen / reversed default page**: check `launcher.db` and `mmkv.default` (`workspace_screen_order_array`) under `/data/user_de/0/com.transsion.hilauncher/` before blaming SELinux. Use `opreker adb launcher --reset-state` to rebuild `[0, 1]`.
12. **Silence absent Android 15 vendor HAL probes with `dontaudit`**: Android 15 probes optional AIDL HALs absent on stock Android 12 `vendor_a` (`IMBrain`, `IHap`, `IAidlStorage`, `IBluetoothAudioProviderFactory`). Use scoped `dontaudit` rules (with `_31_0` suffixes in `vendor_sepolicy.cil`) — never `allow ... default_android_service:find`.
13. **Battery capacity & About Phone labels live in RRO overlays**: `product_a/overlay/framework-res__prd_cm6...apk` sets `battery.capacity=5200` (replace `res/xml/power_profile.xml` with stock X670 `5000`); `product_a/overlay/TranSettingsApkResOverlay/TranSettingsApkResOverlay.apk` sets `cpu_rate_cores` (`Helio G96`), `back_camera_pixel` (`50M TRIPLE Camera`), and `front_camera_pixel` (`16M`). Reference dump: `/home/rd/Projects/android/kernel/x670/Infinix-Note-12-X670-13-11`.
14. **Prefer `ddc` over `jadx` for APK/DEX inspection**: use `ddc` (`strings`, `findrefs`, `getclass`, `getmethod`, `manifest`, `mainactivity`) instead of `jadx` or `jadx-headless` MCP — especially on large OEM APKs like 177 MB `TranSettingsApk.apk`.
15. **Check `plat_sepolicy.cil` `neverallow` rules before adding SELinux `allow` rules**: never add `(allow priv_app property_socket (sock_file (write)))` or `(allow priv_app ... (property_service (set)))` in `system_ext_sepolicy.cil` — `plat_sepolicy.cil` enforces `(neverallow priv_app property_socket ...)` and `(neverallow priv_app property_type (property_service (set)))`, which causes an immediate bootloop before `adbd` starts. Always grep `plat_sepolicy.cil` for matching `neverallow` rules before repacking.
16. **Surgical DEX injection when `apktool b` fails on private `android:*` resources**: when modifying DEX/code inside huge OEM system APKs (e.g. `TranSettingsApk.apk`) where `aapt2` link fails on private `android:string/*` refs, rebuild only `classes*.dex`, inject the updated `.dex` and replaced raw assets directly into a copy of the stock APK (stripping old `META-INF/*` signatures), run `zipalign -p -f 4` + `apksigner sign`, and delete the stale `oat/` directory before repacking.
17. **Lazy-unmount before removing bind-mounted files**: always run `umount -l <target>` before deleting a file under `/data/local/tmp/` that is currently bind-mounted; deleting an actively mounted file leaves a deleted inode (link count `0`) and causes subsequent `mount -o bind` calls to fail with `No such file or directory`.
18. **Respect "rootless" ROM constraints**: when the user asks for a rootless ROM solution, never silently fall back to KernelSU `/data/adb/service.d/` scripts or Magisk modules. Bake the feature directly into the ROM (dedicated SELinux daemon domain, `priv-app` allowlist XML, or framework/services patch).
19. **Rootless `init` daemons need their own SELinux domain + in-place file writes**: `plat_sepolicy.cil` enforces `(neverallow init fs_type/file_type (file (execute_no_trans)))`, so an `init` service running `/system/bin/sh` fails with `exit 127`. Give daemons their own `<name>` / `<name>_exec` domain (`typetransition init <name>_exec process <name>`), label the script explicitly in `system_ext_file_contexts` AND `config/<partition>/meta.json` (auto-label defaults to `system_file`), and compile-verify with on-device `/system/bin/secilc -N`. When updating a single bind-mounted file (e.g. `/system/etc/hosts`), write **in-place** (`cat >` / `printf >`) — never `mv tmp target`, which detaches the mount from the updated inode.
20. **`sharedUserId="android.uid.system"` APKs need `services.jar` signature bypass when flashed**: a debug-key-signed `TranSettingsApk.apk` (`com.android.settings`) can work via live bind-mount after boot but bootloops when flashed unless `services.jar` has signature-bypass patches (`verifySignatures`→`0`, `matchSignaturesCompat`→`1`, `checkDowngrade`→`return-void`, `shouldCheckUpgradeKeySetLocked`→`0`, `ReconcilePackageUtils.<clinit>`→`true`). Always delete stale `boot-framework.*` and `oat/arm64/{framework,services}.*` caches after replacing `framework.jar`/`services.jar`.
21. **Linux 4.19 EROFS EOF cluster quirk**: on kernel `4.19.325`, `z_erofs_lz4_decompress` checks `ret == outputsize` rounded up to the end of the final 4 KiB cluster on EOF extents (even though modern userland `fsck.erofs` accepts shorter outputs). Store unaligned EOF tails as `PLAIN` in `src/erofs_writer.rs` to avoid `-EIO` → `SIGBUS` killing `pid 1 (init)`.
22. **Do not dismiss requested log cleanup as "not worth it"**: when the user asks to silence or clean logs, locate the exact source, apply the cleanest patch/config/stub, repack, and verify before/after `logcat '*:W' -d` counts.
23. **Orphaned JobScheduler jobs after debloat**: `E/JobScheduler.Background: Couldn't determine stopped state for unknown package` persists in `/data/system/job/jobs_<uid>.xml` (Android Binary XML `ABX`). Delete the file only if `<uid>` is unused; for `jobs_1000.xml` (`uid 1000`), strip just the `<job>` element using `abx2xml` → edit → `xml2abx` and restore `0600 system:system`.
24. **Kaorios `E/DatabaseUtils` (`WRITE_SECURE_SETTINGS`) spam across all apps**: Kaorios Toolbox V2.0.4 in `framework.jar` (`classes6.dex`) calls `Settings.Global.putString(...)` from 5 sites (`KaoriosFramework` ×2, `j9`, `k9`, `KaoriosHook`) inside arbitrary app processes without permission checks. Gate those calls with a `safePutGlobal` helper (`Process.myUid() == 1000 || checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS") == 0`).
25. **Verify rebuilt JARs beyond `ddc` cache & watch `priv-app` protection levels**: `ddc` can return cached output for an overwritten JAR path — confirm edits via `unzip -p <jar> classes*.dex | sha256sum` or a new filename. On Android 15, `MANAGE_APP_OPS_MODES` is `signature|installer|verifier|role` (not `privileged`), so third-party `priv-app`s (e.g. Hail) only auto-grant `PACKAGE_USAGE_STATS`, `FORCE_STOP_PACKAGES`, and `CHANGE_COMPONENT_ENABLED_STATE`.
26. **ADB drop at lock screen**: if `persist.sys.usb.config=adb` while `sys.usb.config=mtp,adb`, `UsbDeviceManager` tears down and re-enumerates the USB gadget at `sys.boot_completed=1`. Set `persist.sys.usb.config=mtp,adb` so early boot and post-boot match.
27. **RRO overlay cert bypass, `targetSdk`, & stale `package_cache`**: Android 15 rejects RROs targeting OEM apps without `<overlayable>` unless signed with the target's cert. Bypass in `services.jar` (`classes2.dex`, `InstallPackageHelper.smali`: change `if-nez v0, :cond_9` → `goto :cond_9` right after `getOverlayTargetOverlayableName()`). Always declare `<uses-sdk android:minSdkVersion="28" android:targetSdkVersion="35"/>` on custom RROs (else `INSTALL_FAILED_DEPRECATED_SDK_VERSION`). After replacing a preinstalled APK/RRO in-place (especially changing `package` or `sharedUserId`), clear `/data/system/package_cache/*` (and `/data/system/overlays.xml` for overlays) and soft-restart.
28. **X670 Camera Dual Video limit & RAW16**: stock X670 `mtkcam3` HAL allows only **1 concurrently open camera** (`status:Too many users(87)` / `ERROR_MAX_CAMERAS_IN_USE`), so Dual Video cannot run — hide it via a static RRO (`com.x670.cam.rro`) overriding `build_in_features`, `build_in_features_back_mode_order`, and `build_in_features_front_mode_order`. `mtk_cam2_raw_x670` (`vendor_a/lib64/libmtkcam_{metastore,hwutils}.so`) enables `RAW` on both `Device 0` and `Device 1`.
29. **X670 software Face Unlock on CM6**: CM6 `FaceID.apk` (`19.3 MB`, `v5.2.0.117`) is HAL-only and X670 has no `hal_face` service. Replace with stock X670 `FaceID.apk` (`68.8 MB`, `v4.3.0.94`, `sharedUserId=android.uid.systemui`) + `system_ext/lib64/{libcvface_api.so,libjni_cvface_api.so}` and set `ro.faceid.hal.support=0`. To restore the **Face Unlock** tile in Settings, inject a rebuilt `AndroidManifest.xml` (only) adding `com.android.settings.action.EXTRA_SETTINGS`, `brand=tecno`, `com.android.settings.category=com.android.settings.category.ia.security`, and `com.android.settings.title=@string/app_name` to `FaceSetupDescriptionOption`.
30. **Transsion/MTK telemetry cleanup**: safe to debloat from `system_ext_a`: `Trancare`, `SysStasl`, `TranAbe`, `TranSucc`, `TranSru`, `Uxdetector`, `GoogleFeedback`. Disable logging daemons in `.rc` files (keep binaries): `mobile_log_d`, `connsyslogger`, `emdlogger`, `netdiag` (`system_ext_a`), `tne` (`tne.rc`), and `stucklogo` (triggered in `system/etc/init/hw/init.rc`). Disable `com.google.android.adservices.api` live via `pm disable-user --user 0`. Keep `com.google.android.gms.unstable`, `logd`, `statsd`, `mediametrics`, and `traced`.
31. **NEVER suggest restoring `TranSettingsApk.apk` (`com.android.settings`) to stock**: when a patched, debug-key-signed `sharedUserId="android.uid.system"` Transsion APK crashes, keep the patched APK and fix all three layers beyond `services.jar`'s signature bypass:
    1. **SELinux `seinfo`** (`selinux_android_setcontext(1000, 0, "default:...")`): add its signing cert hex to `system_ext_a/etc/selinux/system_ext_mac_permissions.xml` scoped to `<package name="com.android.settings"><seinfo value="platform"/></package>`.
    2. **Hidden API block** (`hiddenApiEnforcementPolicy=2` → `NoSuchMethodError` on `@hide` APIs like `android.util.KeyValueListParser.<init>(C)V`): add `<hidden-api-whitelisted-app package="com.android.settings" />` in `system_ext_a/etc/sysconfig/hiddenapi-com.android.settings.xml`.
    3. **Transsion `TranVerify`** (`SecurityException: The permission level is not satisfied` on 496 HubCore methods in `com.transsion.thub.core.apex`): patch `TranVerifyKeyManager.verify(Context)` in `classes3.dex` to pass `TranSignUtils.getCertSHA1ByPackageName(context, "android")` instead of `getCertSHA1(context)`, then re-sign with the same debug key (`~/.android/debug.keystore`) and delete stale `oat/`.
32. **`product/etc/build.prop` overrides `system/build.prop` (incl. `ro.*`)**: `PropertyLoadBootDefaults()` in `init/property_service.cpp` loads all partition props into a `std::map` before committing to shared memory, so later files win (last-write-wins). Match MysticGSI's `--adb-insecure` by setting `ro.adb.secure=0` in `product_a/etc/build.prop` only — do not also edit `system_a/system/build.prop`. X670 is A/B: always flash `product_a` / `system_ext_a` (not `product` / `system_ext`).
33. **Single-quote inner-class activity names in `adb shell` & verify sub-screens**: use `adb shell 'am start -W -n "com.android.settings/.Settings\$MyDeviceInfoActivity"'` (double quotes expand `$` to empty and silently relaunch `Settings` home). Before declaring a Settings fix done, verify sub-screens (especially `MyDeviceInfoActivity`, `DisplaySettingsActivity`, `SoundSettingsActivity`, `SecurityDashboardActivity`) stay on the same PID with zero `com.android.settings` crashes in `logcat -b crash -d`.
34. **Use `opreker fsck` instead of plain `fsck.erofs` (and watch `lz4hc` chunk tails)**: plain `fsck.erofs` (without `--extract`) can silently miss corrupt LZ4 extents that `opreker fsck` catches. In `src/lz4hc.rs`, always keep the `PLAIN` fallback as `if consumed <= max_out.min(remain)` (without `&& remain >= max_out`) so incompressible tails `< 4096` bytes never emit two extents inside the same 4 KiB logical cluster.
