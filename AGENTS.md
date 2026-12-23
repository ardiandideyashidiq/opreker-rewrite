# AGENTS.md — `opreker`

Pure-Rust Android `super.img` / EROFS toolkit and port-ROM debugging CLI.

## Project & Build
- **Language**: Rust (edition 2024), linked with `mold` via [.cargo/config.toml](.cargo/config.toml) (`clang` + `-fuse-ld=/usr/bin/mold`).
- **Dependencies**: only `tracing`, `tracing-subscriber` (`env-filter`), and `indicatif`. Keep all binary/format parsers (`sparse`, `lp`, `erofs`, `erofs_writer`, `json`, `prop`, `debloat`, `merge`, `patch_apk`, `scan`) dependency-free.
- **External tools** (used only where needed): `fsck.erofs` / `dump.erofs` / `mkfs.erofs` (compressed EROFS), `apktool` / `aapt2` / `zipalign` / `apksigner` / `keytool` (APK RRO patching), `adb` (live device debugging).
- **Logging**: `tracing` writes to `stderr` (`RUST_LOG=info|debug|warn|off`). `indicatif` progress bars/spinners also render to `stderr` so `stdout` stays pipe-safe.
- **Verify changes with**:
  ```bash
  cargo test && cargo clippy --all-targets -- -D warnings && cargo build --release
  ```

## Module Map
- `src/sparse.rs` — Android sparse image parser (`RAW`, `FILL`, `DONT_CARE`, `CRC32`) + raw fallback.
- `src/lp.rs` — Logical Partition (LP) metadata parser.
- `src/extract.rs` — Parallel `super.img` partition extractor (`copy_file_range` + sparse holes; skips all-zero/`DONT_CARE` placeholders by default).
- `src/erofs.rs` — Pure-Rust EROFS metadata scanner (`uid`, `gid`, `mode`, `mtime`, `security.selinux`, xattrs), `is_empty_or_zero_image()`, and `dump_erofs_path()`.
- `src/erofs_writer.rs` — Pure-Rust uncompressed EROFS writer (CRC32C `sb_csum`, compact/extended inodes, inline xattrs, sorted flat-plain dirs).
- `src/repack.rs` — Auto SELinux/permission resolver + optional `mkfs.erofs --tar=f` compressed repacker.
- `src/debloat.rs` — Unpack-free APK scanner (groups by deepest `app`/`priv-app`/`overlay` dir, incl. `/operator/app/<App>/`), raw `termios` TUI, surgical unlink/restore, and `debloated/<partition>/<path>` backup.
- `src/prop.rs` — Unpack-free `.prop` scanner, interactive (`$VISUAL`/`$EDITOR`/`nano`/`vi`) & non-interactive editor, and surgical block-append writer.
- `src/merge.rs` — Parallel partition merger into `extracted/<target>/` with idempotent `import /<mount>/etc/build.prop` lines.
- `src/adb.rs` — `adb` orchestration (`status`, `mount`, `unmount`, `restart [--lights]`, `resetprop`).
- `src/scan.rs` — Port-ROM mismatch scanner (identity, Transsion 4095 backlight props, optical FP props, RRO brightness collisions).
- `src/patch_apk.rs` — Pure-Rust XML resource stripper + `apktool` rebuild + `zipalign` + `apksigner`.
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
- **Repack** (default: fast pure-Rust uncompressed; use `-z lz4hc,level=9` via `mkfs.erofs` when fitting tight `super` budgets):
  ```bash
  opreker repack <workspace>/extracted/<partition | > [-z lz4hc,level=9] [-o <out.img | out_dir>]
  ```
- **Extract single file/dir without full unpack**:
  ```bash
  opreker --dump <partition.img> <path>... [-o <dir>]
  ```

### Debloat, Restore & Merge
- **Debloat** (unpack-free TUI, backs up removed dirs to `debloated/<partition>/<path>`, saves `config/<stem>/debloat.json`, replaces image in place):
  ```bash
  opreker debloat <partition.img> [--list] [-r <app|path>]... [--compact [-z lz4hc,level=9]] [--punch-holes]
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
- **Unpack-free `.prop` inspection/edit** (interactive `nano`/`$EDITOR` when no query/edit flag is passed):
  ```bash
  opreker prop --list <partition.img>
  opreker prop --find <text> <partition.img>
  opreker prop --get <key> <partition.img>
  opreker prop --set k=v --append "k2=v2" --remove <key> <partition.img>
  opreker prop <partition.img>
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
- **Patch SELinux CIL `mlstrustedobject`** (pure-Rust, idempotent):
  ```bash
  opreker patch-cil <file.cil> --mlstrustedobject <type1,type2,...> [-o <out.cil>] [--backup-dir <dir>]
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
