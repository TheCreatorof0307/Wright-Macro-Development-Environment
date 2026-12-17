---
title: "K10 — Launch, Packaging & Runbook Catastrophe Sweep"
pod: "Pod K10"
date: "2026-12-17"
status: "complete"
scope: "wright-ui / wright-kerneld launch, binary discovery, environment resolution, stale wire, duplicate instances, CLI arguments, desktop packaging and runbook assumptions"
operator: "M"
repo: "/home/kira0/wright-sde"
---

# K10 — Launch, Packaging & Runbook Catastrophe Sweep

**Executive verdict:** Launch and packaging are not yet fail-closed. The happy path
(`wright-ui --launcher` in an isolated, writable sandbox with the current release
pair) reaches `Kernel v4.0.0` over sealed-memfd SHM, and the P0 launch fixes hold
for `cwd=$HOME`, `cwd=/`, and a deleted working directory. However, the sweep
reproduced multiple launch catastrophes that a runbook or CDRM layer must close:
path/config split-brain, relative/empty socket path hazards, duplicate daemon and
UI socket clobbering, orphan `wright-kerneld` after UI crash, silent kernel
binary fallback, misleading/stalling spawn errors, and desktop installer drift
onto a stale kernel build.

All findings below are backed by real sandbox executions or direct source/file
reads. Nothing here was fabricated. No real operator config, runtime socket, repo
`data/`, or repo `.wright/` was modified by this pod's probes.

---

## 1. Scope, Safety Boundary & Verification Tiers

- **Ownership respected:** Only `docs/swarm/catastrophe/10_LAUNCH_PACKAGING.md`
  and `docs/swarm/catastrophe/scripts/k10_*` were created. No source edits, no
  builds, no `rm -rf`, no git writes, no sudo, no secrets accessed.
- **Sandbox pattern:** Every UI/daemon run used a fresh `mktemp -d`
  `/tmp/opencode/catsweep-k10-*` directory with:
  - `HOME` isolated (or deliberately unset/empty for E1/E2),
  - `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR` (0700), `XDG_DATA_HOME` isolated,
  - `WRIGHT_SDE_DATA_DIR` pointing to a fresh copy of `data/capabilities.db`,
    `data/default.premise.conf`, and `data/grammars/`,
  - `QT_QPA_PLATFORM=offscreen`, no `DISPLAY`/`WAYLAND_DISPLAY` except where
    deliberately injected,
  - per-sandbox `settings.json` with `kernel.daemonAutoSpawn` set per case.
- **Never executed:** `XDG_RUNTIME_DIR` unset against the real runtime
  (`ui/src/kernel_client.cpp:1284-1290` would target
  `/run/user/1000/wright-sde.sock`); recorded as DERIVED/UNVERIFIED-by-safety
  with exact source proof. The real desktop `Path=/home/kira0/wright-sde` was
  not launched because it makes the repo checkout the kernel workspace /
  working directory; documented as DERIVED from source.
- **Tier legend (RULES.md Mandate #4):** `VERIFIED` = observed in this session;
  `DERIVED` = logical consequence of verified facts, reasoning shown;
  `HYPOTHESIS` = not tested; `UNVERIFIED` = could not be checked.

### Binaries audited (immutable observations)

| Path | Size | mtime | SHA-256 | Notes |
|---|---:|---|---|---|
| `/mnt/kira1/build/wright-sde/cmake/wright-ui` | 6,851,224 | 2026-12-17 17:31:18 | `f061fd0b5bd9348c15038e30dc2ec9d1dd800b7f2d00ba5012a3461fcb75f21d` | current UI used for all probes |
| `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld` | 9,387,544 | 2026-12-17 17:36:43 | `ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8` | current release kernel |
| `/mnt/kira1/build/wright-sde/cargo/debug/wright-kerneld` | 87,733,504 | 2026-12-17 15:25:46 | `72a5434fb642f9b46eb24d268718910e1d5373b11dfc178e9ab13af45763e057` | older debug build probed |
| `/mnt/kira1/build/cargo/release/wright-kerneld` | 9,146,248 | 2026-12-16 00:18:25 | `176fe0b2d572c7ca9d37faaa2c94eb675d28d79c41dbe0ce7a12fc5d36666a99` | older build referenced by installer template; CLI prints `v0.9.0-alpha` |

`ldd` on both current binaries resolved all shared libraries (no `not found`).
Only current `wright-kerneld` has `RUNPATH=/mnt/kira1/build/cargo/release`.

### Baseline happy path (control)

```bash
SB=/tmp/opencode/catsweep-k10-base
cd "$SB/cwd"
env -i PATH=/usr/bin:/bin HOME="$SB/home" XDG_CONFIG_HOME="$SB/cfg" \
  XDG_RUNTIME_DIR="$SB/run" XDG_DATA_HOME="$SB/datahome" \
  WRIGHT_SDE_DATA_DIR="$SB/sde-data" QT_QPA_PLATFORM=offscreen \
  WRIGHT_CAPTURE_READY_PATH="$SB/shot.png" \
  timeout -s TERM 35 /mnt/kira1/build/wright-sde/cmake/wright-ui --launcher
```

Verbatim output:

```text
RC=0 ELAPSED=5
--- stdout ---
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
--- stderr ---
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-base/shot.png
```

Baseline debug shell probe (`WRIGHT_DEBUG_TERMINAL=1`, cwd = sandbox workspace)
produced `TERMPROBE connected=1 ... status='bash · 57x8 · #1'` and echoed typed
`a` in the terminal. `stopOwnedDaemon` cleaned the socket/token after normal
exit; only `wright-sde.sock.audit.jsonl` remained in `run/`.

---

## 2. Findings Summary Table

| ID | Severity | Status | Finding | Primary raw evidence / file:line |
|---|---|---|---|---|
| F-01 | High | VERIFIED | Settings/audit hardcode `$HOME/.config/wright-sde`, layouts use `XDG_CONFIG_HOME`; `XDG_CONFIG_HOME` settings ignored, unwritable config paths fail silently | split-config strace; `ui/src/wright_settings.cpp:69,285,337-351`; `ui/src/wright_docking.cpp:2510-2534` |
| F-02 | High | VERIFIED | Relative `--socket` resolves to `/tmp/<name>` in Qt `QLocalSocket` but kerneld binds `./<name>` in its cwd; UI loops ~30 s then offline; possible unrelated-service connect | c7 strace 353× `connect("/tmp/rel.sock") = ENOENT`; c8 `rc=0 elapsed_s=35`; `ui/src/kernel_client.cpp:1330`; `ui/src/main.cpp:5904-5916` |
| F-03 | Medium | VERIFIED | Empty `--socket ""` makes kerneld try DB `/wright_caps.db`, fails indexing, UI offline with confusing banner; no CLI validation | c5 OCR banner; `ui/src/main.cpp:5909-5910,11929-11931` |
| F-04 | High | VERIFIED | Two kerneld daemons on one socket path: second unlinks/rebinds live socket + replaces token; both stay alive; stopping second strands first unreachable | dup-daemon raw: inode `76454→76461`, `ping2` ENOENT; `crates/wright-kerneld/src/main.rs:15973-15979` |
| F-05 | High | VERIFIED | No single-instance UI lock. Two UIs same runtime: both spawn/compete; UI1 normal exit removes socket+token while UI2 still alive; ping fails ENOENT; UI2 remains open offline | staged2 raw: `ui2_alive=yes`, `sock_exists=no`, `kerneld procs (none)`; `ui/src/main.cpp:5548-5591` |
| F-06 | High | VERIFIED | UI SIGKILL leaves owned `wright-kerneld` alive (reparented ppid 1104), socket+token intact and serving pings | orphan raw: `kerneld_alive=yes`, `ping` `version=4.0.0`; `ui/src/main.cpp:5565-5591` |
| F-07 | High | VERIFIED | `daemonAutoSpawn=true` silently unlinks a live but wire-incompatible UDS server's socket path, binds its own kerneld, connects SHM; old server orphaned on unlinked inode | f7 raw: launcher SHM 4.0.0, fake server still alive, socket path gone; `crates/wright-kerneld/src/main.rs:15973-15979` |
| F-08 | High | VERIFIED / DERIVED | Missing/empty `HOME` → `QDir::homePath()="/"`; settings path `/.config/...` unwritable, defaults silently used (`daemonAutoSpawn=true`). Unset `XDG_RUNTIME_DIR` UI fallback always `/run/user/<uid>` while kerneld falls back to `/tmp` if `/run/user/<uid>` missing | qtpaths `homePath=/ ConfigLocation=//.config`; E1/E2 SHM; `ui/src/kernel_client.cpp:1284-1290`; `crates/wright-kerneld/src/main.rs:144-157` |
| F-09 | High | VERIFIED | Invalid `QT_QPA_PLATFORM`, bogus `WAYLAND_DISPLAY`, or no display on normal launch aborts with SIGABRT `rc=134` and **0-byte stdout/stderr** on redirected pipes; no kerneld spawned. Only `--launcher/--smoke-test/--interactive-test` auto-fallback offscreen | E12/E13/E14 `rc=134`, sizes 0/0; strace `SIGABRT SI_TKILL`; `ui/src/main.cpp:11881-11887` |
| F-10 | High | VERIFIED / DERIVED | Installed `.desktop` Exec/Path point into offloaded `/mnt/kira1` build tree and repo root (`Path=/home/kira0/wright-sde`), so desktop launch adopts repo as workspace (`main.cpp:11962-11966`). `install_desktop_entry.sh` dry-run instead renders old kernel `/mnt/kira1/build/cargo/release/wright-kerneld` (CLI `v0.9.0-alpha`) and repo workspace | desktop file lines 7-14; dry-run rendered Exec; `oss-session/install_desktop_entry.sh:20,29-34`; `oss-session/wright-oss-v5.desktop.in:15-17` |
| F-11 | Medium | VERIFIED | Bad `WRIGHT_KERNELD` handling is inconsistent: nonexistent/non-executable override silently ignored → build-tree host kerneld runs; directory passes `isExecutable()` and is exec'd (`EACCES`) | B1/B3 strace fallback; B2 strace `execve(.../fake-kerneld-dir) = -1 EACCES`; `ui/src/main.cpp:5519-5540` |
| F-12 | Medium | VERIFIED | Truncated ELF / wrong ELF (`/bin/true`) / fast-exit daemon: banner says `Timed out connecting to auto-started wright-kerneld.` (not spawn failure), and recovery spawns 4 attempts within ~1.8 s (`EFAULT` ×4; 4 script spawns) | B4/B5/B6/B7 raw; `ui/src/main.cpp:5593-5647,5941-6003` |
| F-13 | Medium | VERIFIED | Daemon that starts but never binds blocks UI 30 s cold-start deadline (elapsed 35 s total), then banner `Timed out connecting...`; scripted grandchild `sleep 600` survived as orphan (ppid 1104) after UI cleanup | B8 raw `elapsed_s=35`, `399711 1104 S sleep 600`; `ui/src/main.cpp:5962-6003` |
| F-14 | Medium | VERIFIED | No binary provenance/version/hash gate: older debug kerneld (15:25) and older Dec-16 kerneld (`--help` `Wright Kernel CLI v0.9.0-alpha`, ping `version=4.0.0`) connect successfully. Renamed kerneld's Ring-1 worker falls back to hardcoded `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld` | B9/B10 raw; old standalone ping; `crates/wright-kerneld/src/ring1_core.rs:521-548` |
| F-15 | Medium | VERIFIED source + DERIVED runtime | Release kerneld bakes `/home/kira0/wright-sde/crates/wright-kerneld` and `default_data_path` prefers `<repo>/data` over `XDG_DATA_HOME`/`HOME`; only `WRIGHT_SDE_DATA_DIR` overrides. Running from build tree without env override would use repo `data/capabilities.db` | binary strings; `crates/wright-kerneld/src/main.rs:156-189` |
| F-16 | Medium | VERIFIED | Unwritable `XDG_RUNTIME_DIR`: kerneld exits 1 with `daemon failed on ...: Permission denied (os error 13)`; UI banner includes daemon stderr (good), launcher `DISCONNECTED`, screenshot saved, exit 0 (offline) | E6b raw + OCR; direct kerneld stderr; `crates/wright-kerneld/src/main.rs:15967-15980` |
| F-17 | Medium | VERIFIED | Missing `XDG_RUNTIME_DIR` directory is auto-created by kerneld `create_dir_all` with mode `0755` (not `0700`), UI connects SHM; socket is `0600` | E7 `stat 755 kira0:kira0 .../newrun-not-created`; `crates/wright-kerneld/src/main.rs:15973-15975` |
| F-18 | Medium | VERIFIED launch / DERIVED crypto | Read-only `XDG_DATA_HOME` does not block launch: UI connects SHM and shell works; `PqTrustAuthority::global()` failure falls back to ephemeral authority silently (no UI/stderr warning) | E15 debug; `crates/wright-kerneld/src/pq_trust.rs:244-253,330-355`; `crates/wright-kerneld/src/main.rs:622-624` |
| F-19 | Medium | VERIFIED | UI CLI parser silently ignores unknown flags, missing trailing values, `--flag=value` syntax, and `--kernel-pid` junk; repeats last-wins; differs from strict kerneld CLI | C1/C2/C4/C9/C10 raw; `ui/src/main.cpp:11872-11949,11928-11949`; contrast `crates/wright-kerneld/src/cli.rs:112-142` and `main.rs:16366-16368` |
| F-20 | Medium | VERIFIED | `--workspace` nonexistent path or regular file is accepted by kernel; UI connects but terminal status shows `Shell Spawn Failed (SPAWN_FAILED): invalid argument: cwd is not a directory: ...` | C12 debug raw; `ui/src/main.cpp:6036-6047,11936-11937` |
| F-21 | Medium | VERIFIED | `--socket` >108 bytes not pre-validated: UI offline (`connected=0`), direct kerneld exits 1 `path must be shorter than SUN_LEN` | E9/E9b raw (`socket_len=180`); `crates/wright-kerneld/src/main.rs:15979`; `ui/src/kernel_client.cpp:1330` |
| F-22 | Low | VERIFIED | Offline UI exits naturally with code `0`; automation must inspect launcher line `version=unknown ... transport=DISCONNECTED` / health / screenshot, not exit code | all B0/B4/B5/B6/B7/B8, c*, f* meta; `ui/src/main.cpp:12114-12131` |
| F-23 | Low (control pass) | VERIFIED | Hostile/malformed UDS responses fail closed with specific banners: close (`Connection reset by peer`), hang (`timed out ... 1500 ms`), huge length (`response frame exceeds max size`), invalid msgpack (`invalid MessagePack response frame`), fake SHM (`returned an unattachable arena`), old wire (`legacy_wire: unsupported ping schema`) | f1–f6 OCR + launcher DISCONNECTED; `ui/src/kernel_client.cpp:1824-2010` |
| F-24 | Low | VERIFIED | `--open` missing target does not crash; 5004-char path accepted and its parent directory becomes workspace root and is indexed (`4 files - 47 symbols`); no length/existence validation | c13a2/c13b raw + OCR; `ui/src/main.cpp:11957-11961` |
| F-25 | Low | VERIFIED | `--launcher` without socket / daemon (autoSpawn off): offline banner reports confusing `QLocalSocket::connectToServer: Invalid name` for a valid-length absolute path that simply does not exist | c11 OCR + launcher raw |
| F-26 | Info (controls) | VERIFIED | Verified-good behaviors: `cwd=$HOME` no-workspace launch connects SHM + auto-starts interactive shell (`wright:~$ a`); `cwd=/` works (`wsRoot=''`, shell active); deleted cwd connects SHM + shell active (bash emits `shell-init: error retrieving current directory: getcwd...`); two UIs on one daemon get SHM then UDS fallback; copied UI+kerneld pair works standalone; empty PATH and C/invalid locale launch SHM; stale socket inode autoSpawn recovery works | P6a/P6a2/P6b/P6c/P6c2; D-UI-1; B11; E10; E11; f8 raw |

---

## 3. Probe 1 — Missing / Wrong / Stale Binaries

**Repro:** `bash docs/swarm/catastrophe/scripts/k10_probe_binaries.sh`
(Full logs: `/tmp/opencode/catsweep-k10-logs/b*_*.meta`; scripts create fresh
sandboxes named `catsweep-k10-b*`.)

### 3.1 Missing by override fallback (F-11)

`WRIGHT_KERNELD` is tried only if the candidate `exists() && isExecutable()`;
if it fails, discovery silently continues to `applicationDirPath()/wright-kerneld`,
`../cargo/release/wright-kerneld`, `../cargo/debug/wright-kerneld`,
`QStandardPaths::findExecutable("wright-kerneld")`
(`ui/src/main.cpp:5519-5540`).

B1 (`WRIGHT_KERNELD=/sb/does-not-exist-wright-kerneld`):

```text
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-b1-missing-override-1zSFsA/shot.png
397582 execve("/mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld",
  ["/mnt/kira1/build/wright-sde/cmak"..., "--socket", "/tmp/opencode/catsweep-k10-b1-mi"...], ...) = 0
```

B3 (`WRIGHT_KERNELD` = non-executable 0644 file):

```text
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
397809 execve("/mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld",
  ["/mnt/kira1/build/wright-sde/cmak"..., "--socket", "/tmp/opencode/catsweep-k10-b3-no"...], ...) = 0
```

**Assessment:** A misspelled or non-executable override is silently ignored and
an unrelated host build-tree daemon is launched (F-11, Medium). This breaks the
runbook assumption that `WRIGHT_KERNELD` pins the daemon.

### 3.2 Directory override (F-11)

B2 (`WRIGHT_KERNELD=$sb/fake-kerneld-dir`, mode 0755): `QFileInfo(dir).isExecutable()`
is true, so the directory is chosen, QProcess attempts `execve`, and fails:

```text
WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-b2-dir-override-HTo2Gc/shot.png
397722 execve("/tmp/opencode/catsweep-k10-b2-dir-override-HTo2Gc/fake-kerneld-dir",
  ["/tmp/opencode/catsweep-k10-b2-di"..., "--socket", "/tmp/opencode/catsweep-k10-b2-di"...], ...) = -1 EACCES (Permission denied)
```

Screenshot OCR (banner line): `Failed to spawn wright-kerneld: Child process set up
failed: execve: Permission denied`. This case gives a clear banner, but the
validator accepts a directory as an executable kernel candidate (`isRegularFile`
/ELF validation absent).

### 3.3 Truncated ELF, `/bin/true`, fast-exit script, hang script (F-12, F-13)

B4 truncated ELF (first 4096 bytes, mode 0755):

```text
rc=0 elapsed_s=4
WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-b4-truncated-elf-dcBVpC/shot.png
398277 execve("/tmp/opencode/catsweep-k10-b4-truncated-elf-dcBVpC/truncated-wright-kerneld",
  ["/tmp/opencode/catsweep-k10-b4-tr"..., "--socket", "/tmp/opencode/catsweep-k10-b4-tr"...], ...) = -1 EFAULT (Bad address)
398290 execve(... ) = -1 EFAULT (Bad address)
398305 execve(... ) = -1 EFAULT (Bad address)
398357 execve(... ) = -1 EFAULT (Bad address)
```

Screenshot OCR banner: `Timed out connecting to auto-started wright-kerneld.`
(not `Failed to spawn`). B5 `/bin/true` shows the same banner with four
`execve("/bin/true", ["/bin/true", "--socket", ...]) = 0` calls.

B6/B7a wrapper scripts that log invocation and exit 0 / exit 1 show the same
4-attempt churn:

```text
B6: spawn.log (4 spawns)
1797501574.814541433
1797501575.133330074
1797501575.639413490
1797501576.645300327
B7a: WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
spawn.log (4 spawns) 1797501578.899..., 1797501579.223..., 1797501579.740..., 1797501580.758...
```

B7a screenshot OCR (banner line):
`Timed out connecting to auto-started wright-kerneld. Daemon stderr:
FAKE_KERNEL_BOOT_FAILURE: no such device`.

B7b (`WRIGHT_DEBUG_TERMINAL=1`, exit-1 script) shows offline status directly:

```text
TERMPROBE connected=0 wsRoot='/tmp/opencode/catsweep-k10-b7b-exit1-debug-rOuQvn/cwd' shellActive=0 ... status='waiting for kernel…'
TERMPROBE first-async-read afterMs=6002 reads=0 ... status='waiting for kernel…'
TERMPROBE after-key shellActive=0 ... status='Shell: Disconnected from wright-kerneld'
TERMPROBE explicit-shell ok=0 err='' status='Shell: Disconnected from wright-kerneld'
```

B8 hang script (`sleep 600 & ... wait`; never creates socket):

```text
case=b8_hang_script sandbox=/tmp/opencode/catsweep-k10-b8-hang-script-9vQXTz rc=0 elapsed_s=35
WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-b8-hang-script-9vQXTz/shot.png
--- spawn.log ---
1797501592.742810366
child_sleep_pid=399711
--- surviving processes matching sandbox or logged sleep pid ---
 399711    1104 S    sleep 600
```

**Assessment:** The 30 s cold-start deadline (`ui/src/main.cpp:5962`) blocks
the UI event loop while provably no socket/token appears; spawn failures are
reported as "Timed out connecting" and trigger up to 3 background recovery
retries even while the foreground failure is being handled
(`ui/src/main.cpp:5593-5647,5941-6003`). `QProcess::terminate()` only signals
the direct child script, leaving its `sleep` grandchild orphaned (F-13).

### 3.4 Older / foreign binaries and Ring-1 worker path (F-14)

B9: copied `/mnt/kira1/build/cargo/release/wright-kerneld` (Dec 16, 00:18) as
`$sb/old-wright-kerneld`; UI launched it and connected SHM:

```text
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
403661 execve("/tmp/opencode/catsweep-k10-b9b-old-kerneld-lKeBjj/old-wright-kerneld",
  ["/tmp/opencode/catsweep-k10-b9b-o"..., "--socket", "/tmp/opencode/catsweep-k10-b9b-o"...], ...) = 0
403668 execve("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld",
  ["/mnt/kira1/build/wright-sde/carg"..., "--internal-ring1-worker", "--ipc-fd", "10"], ...) = 0
```

Direct CLI/daemon identity of that binary:

```text
$ timeout 3 /mnt/kira1/build/cargo/release/wright-kerneld --help
Wright Kernel CLI v0.9.0-alpha
Usage:
wright-kerneld [--socket <path>] [--db <path>] [--shm <name>] ...
# standalone temp daemon ping:
{"ok":true,"status":"ok","version":"4.0.0","indexed_tools":7985,...}
```

B10 uses the current checkout's **debug** build (15:25, older than release 17:36):
`WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM`, rc 0.

`ring1_core.rs:521-548`: if current executable basename is not exactly
`wright-kerneld`, discovery checks `WRIGHT_RING1_WORKER_BIN`, sibling
`profile_dir/wright-kerneld`, then hardcoded
`/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`. The renamed old
binary therefore executed the **current checkout's worker**, not itself.

**Assessment:** There is no kernel binary hash/A/B/protocol compatibility gate
beyond non-empty ping version; stale/branded builds silently pass. A renamed
or relocated kerneld can pair with an unrelated host worker path (F-14, Medium;
F-15 baked paths below).

### 3.5 Baked checkout paths and data precedence (F-15)

Source (`crates/wright-kerneld/src/main.rs:156-189`):

```rust
/// `$XDG_DATA_HOME/wright-sde` / `~/.local/share/wright-sde`.
fn default_data_path(file: &str) -> PathBuf {
    if let Ok(dir) = env::var("WRIGHT_SDE_DATA_DIR")
        && !dir.is_empty()
    { return PathBuf::from(dir).join(file); }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(repo_root) = manifest_dir.parent().and_then(|p| p.parent()) {
        let candidate = repo_root.join("data").join(file);
        if candidate.parent().is_some_and(|d| d.is_dir()) {
            return candidate;
        }
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME") ... { ... }
    if let Ok(home) = env::var("HOME") ... { ... }
```

Observed strings in the release binary:

```text
/home/kira0/wright-sde/crates/wright-kerneld
/home/kira0/wright-sde/data/grammars/...
WRIGHT_SDE_DATA_DIR ... XDG_DATA_HOME wright-sde .local/share/wright-sde
```

**DERIVED:** On this host the baked checkout `data/` exists, so any launch that
omits `WRIGHT_SDE_DATA_DIR` uses `/home/kira0/wright-sde/data/capabilities.db`
and repo `default.premise.conf`, ignoring `XDG_DATA_HOME`/`HOME`; the probes
were only safe because every run set `WRIGHT_SDE_DATA_DIR` to the sandbox.
A packaged build preserves the build machine's `CARGO_MANIFEST_DIR`, so a
relocated binary either silently uses that path if present or splits between
checkout and XDG fallback.

### 3.6 Relocated pair and missing binary controls (F-22, F-26)

- B0: copied UI alone in `$sb/bin`, `PATH=/nonexistent`, no kerneld beside it:

  ```text
  WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
  CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-b0-reloc-ui-only-iKzOBl/shot.png
  ```
  Screenshot OCR: `wright-kerneld binary not found; start daemon manually.`
  Exit code `0`; no stderr diagnostic (F-22).

- B11: copied current UI + kerneld into `$sb/bin`, `PATH=/nonexistent`:

  ```text
  WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
  ```
  Strace confirmed both main daemon and `--internal-ring1-worker` executed from
  `$sb/bin/wright-kerneld` (current binary honors its own name/location when
  basename is `wright-kerneld`).

---

## 4. Probe 2 — Environment Failures

**Repro:** `bash docs/swarm/catastrophe/scripts/k10_probe_env.sh`
(Full logs `/tmp/opencode/catsweep-k10-logs/e*` and `env_summary.txt`.)

### 4.1 HOME / XDG split-brain and silent degradation (F-01, F-08)

Qt path probe (`/tmp/opencode/catsweep-k10-qtpaths`, small Qt6Core program run
with `env -i`):

```text
=== HOME unset ===
homePath=/
ConfigLocation=//.config
RuntimeLocation=/tmp/runtime-kira0
GenericDataLocation=//.local/share
=== HOME empty ===
homePath=/
ConfigLocation=//.config
=== HOME missing temp dir ===
homePath=/tmp/opencode/catsweep-k10-nohome
ConfigLocation=/tmp/opencode/catsweep-k10-nohome/.config
```

Split-configuration proof (`settings.json` in sandbox HOME had
`daemonAutoSpawn=true`; a second `$XDG_CONFIG_HOME/wright-sde/settings.json` had
`daemonAutoSpawn=false`):

```text
SPLIT_CONFIG rc=0
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
423731 openat(AT_FDCWD, ".../home/.config/wright-sde/settings.json", O_RDONLY|O_CLOEXEC) = 5
423731 openat(AT_FDCWD, ".../home/.config/wright-sde/settings-audit.jsonl", O_RDONLY|O_CLOEXEC) = -1 ENOENT
423731 openat(AT_FDCWD, ".../cfg/wright-sde/layouts/last_session.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT
```

Source lines:

- `ui/src/wright_settings.cpp:69`: `path_ = QDir::homePath() + "/.config/wright-sde/settings.json";`
- `ui/src/wright_settings.cpp:285`: `auditPath_ = QDir::homePath() + "/.config/wright-sde/settings-audit.jsonl";`
- `ui/src/wright_settings.cpp:337-351`: `save() const` uses `QDir().mkpath(...)` and `QSaveFile`; on failure it just `return`s (no status, no banner).
- `ui/src/wright_docking.cpp:2510-2534`: layouts use `QStandardPaths::writableLocation(ConfigLocation)` + `/wright-sde/layouts`, with silent `false` on mkpath/open/write/commit failure.

Observed launch outcomes:

| Case | Result | Raw snippet |
|---|---|---|
| E1 HOME unset | rc=0, SHM connected, shot saved | `WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM` |
| E2 `HOME=` | rc=0, SHM connected, shot saved | same |
| E3 HOME missing temp dir | rc=0, SHM connected, shot saved | same |
| E4 read-only HOME (settings 0444, dirs 0555) | rc=0, SHM connected, shot saved | same; no warning on failed potential save |
| E5 read-only `XDG_CONFIG_HOME` (0500) | rc=0, SHM connected, shot saved | same; layouts cannot be persisted |

**Assessment:** With `HOME` missing/empty, `QDir::homePath()` returns `/`, so the
settings path becomes `/.config/wright-sde/settings.json` (unwritable root path);
failure to read is indistinguishable from first-run and defaults load
(`daemonAutoSpawn` defaults to true). With `XDG_CONFIG_HOME` set, settings and
layouts separate into two roots; an operator or runbook editing
`$XDG_CONFIG_HOME/wright-sde/settings.json` is ignored. All persistence failures
are silent (F-01 High, F-08 High).

### 4.2 XDG_RUNTIME_DIR failures and fallbacks (F-16, F-17, F-08)

- E6 read-only `XDG_RUNTIME_DIR` (`0500`): UI failed to connect, spawned kerneld,
  kerneld exited 1. Launcher + screenshot:

  ```text
  E6b rc=0:
  WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
  CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-e6b-ro-runtime-8cx0FC/shot.png
  ```

  OCR banner (banner line only):
  `Timed out connecting to auto-started wright-kerneld. Daemon stderr: daemon
  failed on /tmp/.../ro-run/wright-sde.sock: Permission denied (os error 13)`.

  Direct kerneld run:

  ```text
  kerneld rc=1
  stderr: daemon failed on /tmp/opencode/catsweep-k10-e6b-ro-runtime-8cx0FC/ro-run/wright-sde.sock: Permission denied (os error 13)
  ```

  This is a reasonably clear failure, but UI still exits 0 offline; `WRIGHT_DEBUG_TERMINAL=1`
  showed `connected=0`, `status='waiting for kernel…'`, `Shell: Disconnected from wright-kerneld`.

- E7 missing `XDG_RUNTIME_DIR` directory (`$sb/newrun-not-created`): launch
  succeeded, `WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM`;
  kerneld auto-created the parent directory. Mode check after:

  ```text
  755 kira0:kira0 /tmp/opencode/catsweep-k10-e7-missing-xdg-runtime-ObX6g2/newrun-not-created
  ```

  Socket is chmod 0600 (`crates/wright-kerneld/src/main.rs:15973-15980`), but
  creating an `XDG_RUNTIME_DIR` with `0755` (no sticky bit) violates the
  private-runtime-dir expectation (F-17).

- E8 `XDG_RUNTIME_DIR` unset: **not executed** to avoid touching the live operator
  runtime socket. Source proof:

  ```text
  ui/src/kernel_client.cpp:1284-1290:
  QString WrightKernelClient::defaultSocketPath() {
      const QString rt = QProcessEnvironment::systemEnvironment().value("XDG_RUNTIME_DIR");
      if (!rt.isEmpty()) return rt + "/wright-sde.sock";
      return QStringLiteral("/run/user/%1/wright-sde.sock").arg(getuid());
  }
  crates/wright-kerneld/src/main.rs:144-157:
  if XDG_RUNTIME_DIR non-empty -> join("wright-sde.sock")
  else if /run/user/<uid> is_dir -> /run/user/<uid>/wright-sde.sock
  else env::temp_dir()/wright-sde.sock
  ```

  **DERIVED:** UI always targets `/run/user/<uid>` when `XDG_RUNTIME_DIR` is
  unset, while kerneld falls back to `/tmp/wright-sde.sock` when `/run/user/<uid>`
  does not exist — split brain in minimal/container environments. Also, running
  UI with a sanitized environment (no `XDG_RUNTIME_DIR`) would attach to the live
  operator daemon at `/run/user/1000/wright-sde.sock`; there is no fail-closed
  guard or requirement to use an explicit sandbox socket.

### 4.3 Over-long socket path (F-21)

E9/E9b explicit `--socket` length 178/180 (`socket_len=180`):

```text
case=e9_overlong_socket ... rc=0 elapsed_s=10 socket_len=178
TERMPROBE connected=0 ... status='waiting for kernel…'
TERMPROBE direct-read ok=0 err='not connected to wright-kerneld socket'
TERMPROBE after-key shellActive=0 ... status='Shell: Disconnected from wright-kerneld'
# direct kerneld with --socket <180-byte path>:
E9b kerneld rc=1
stderr: daemon failed on .../ssss...sock: path must be shorter than SUN_LEN
```

UI does not validate `socketPath_.toUtf8().size() < sizeof(sun_path)` before
connect/spawn; the clear `SUN_LEN` error only appears in daemon stderr/screenshot
banner, not launcher stderr.

### 4.4 PATH, locale, and display failures (F-09, F-25, control)

- E10 `PATH=` (empty): launch still found build-tree kerneld; debug output:

  ```text
  TERMPROBE connected=1 wsRoot='.../cwd' ...
  TERMPROBE first-async-read afterMs=76 reads=1 ... status='bash · 57x8 · #1'
  TERMPROBE after-key shellActive=1 ... console='wright:/tmp/.../cwd$ a'
  ```

  Shell auto-started and echoed input even with empty PATH; external commands in
  the terminal would of course be unavailable.

- E11a `LC_ALL=C LANG=C` and E11b `LC_ALL=xx_YY.INVALID`:
  both `rc=0`, `WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM`,
  screenshot saved, no stderr warnings.

- E12 `QT_QPA_PLATFORM=not-a-real-platform`; E13
  `WAYLAND_DISPLAY=wayland-k10-does-not-exist` with `QT_QPA_PLATFORM=`;
  E14 normal launch with `QT_QPA_PLATFORM= WAYLAND_DISPLAY= DISPLAY=`:

  ```text
  e12_bad_qpa_platform rc=134 elapsed=0s   # stdout 0 bytes, stderr 0 bytes
  e13_bogus_wayland_display rc=134 elapsed=0s  # stdout 0 bytes, stderr 0 bytes
  e14_no_display_normal rc=134 elapsed=0s  # stdout 0 bytes, stderr 0 bytes
  ```

  Strace of E12 confirms Qt loads platform plugins then dies without any write
  to redirected stderr:

  ```text
  409231 openat(AT_FDCWD, "/usr/lib/qt6/plugins/platforms/libqxcb.so", O_RDONLY|O_CLOEXEC) = 5
  409231 --- SIGABRT {si_signo=SIGABRT, si_code=SI_TKILL, si_pid=409231, si_uid=1000} ---
  409231 +++ killed by SIGABRT +++
  ```

  `main.cpp:11881-11887` auto-selects `offscreen` only when
  `--launcher`, `--smoke-test`, or `--interactive-test` was present AND
  `DISPLAY` is empty; normal desktop-style invocation has no fallback, and any
  non-empty `WAYLAND_DISPLAY` forces `wayland` even if bogus. On redirected
  desktop/log capture there is no diagnostic at all (F-09).

### 4.5 Read-only XDG_DATA_HOME (F-18)

E15: `XDG_DATA_HOME` mode 0500, `WRIGHT_SDE_DATA_DIR` temp. Launch succeeded:

```text
TERMPROBE connected=1 wsRoot='.../cwd' ... status='starting shell…'
TERMPROBE after-key shellActive=1 ... status='bash · 57x8 · #1' console='wright:...$ a'
```

Source (`crates/wright-kerneld/src/pq_trust.rs:244-253,330-355`, `main.rs:622-624`):
`PqTrustAuthority::global()` fails when the state dir cannot be created; loader
falls back to `PqTrustAuthority::ephemeral()` via `unwrap_or_else`, silently
losing persistent ML-DSA node key material. Sandbox `ro-datahome` stayed empty.
Status: launch VERIFIED; crypto-degradation consequence DERIVED.

---

## 5. Probe 3 — Stale Wire & Duplicate Daemons

**Repro:** `bash docs/swarm/catastrophe/scripts/k10_probe_stale_wire.sh`
(fake UDS server `k10_fake_uds.py`; logs `f1..f8*.meta`). Duplicate-daemon run
was executed with the inline sandbox sequence recorded below.

### 5.1 Malformed / stale UDS responses with autoSpawn=false (F-23 control pass)

All six cases returned `rc=0`, `WRIGHT_LAUNCHER_READY version=unknown
platform=offscreen transport=DISCONNECTED`, saved screenshot, no crash, elapsed
5–6 s. Screenshot OCR banner lines:

| Case | Banner observed (OCR line) |
|---|---|
| f1 close after accept | `Kernel disconnected (SHM negotiation failed: socket read failed: Connection reset by peer). Click Reconnect.` |
| f2 hang (no reply) | `Kernel disconnected (SHM negotiation failed: timed out waiting for RPC response (1500 ms)). Click Reconnect.` |
| f3 0x7fffffff frame length | `Kernel disconnected (SHM negotiation failed: response frame exceeds max size). Click Reconnect.` |
| f4 invalid MessagePack `\xc1` | `Kernel disconnected (SHM negotiation failed: invalid MessagePack response frame). Click Reconnect.` |
| f5 `ok:true,attached:true` without SCM_RIGHTS fd | `Kernel disconnected (SHM negotiation returned an unattachable arena). Click Reconnect.` |
| f6 legacy error-map server | `Kernel disconnected (legacy_wire: unsupported ping schema). Click Reconnect.` |

Raw launcher line for each was identical:

```text
WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-fN-*/shot.png
```

**Assessment:** Client validation is strong and fail-closed; keep these as CDRM
regression cases. The only stall is the bounded 1500 ms negotiate timeout in f2
(`connectKernel` connects with 1500 ms in `main.cpp:5807`).

### 5.2 Live incompatible socket silently replaced by autoSpawn (F-07)

f7: fake old-wire server listening on `$sb/fake.sock` (autoSpawn=true). UI first
failed handshake, then spawned real `wright-kerneld --socket $sb/fake.sock`.
Kerneld `serve_uds_with_stop` unconditionally does
`if sock_path.exists() { let _ = fs::remove_file(sock_path); }` and binds
(`crates/wright-kerneld/src/main.rs:15973-15979`). Observed:

```text
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-f7_oldwire_autospawn-3c2hzT/shot.png
--- socket path exists after ---
stat: cannot statx '/tmp/opencode/catsweep-k10-f7_oldwire_autospawn-3c2hzT/fake.sock': No such file or directory
--- fake server alive? ---
 412909 ... /usr/bin/python3 .../k10_fake_uds.py oldwire /tmp/.../fake.sock ...
```

Screenshot OCR of f7 shows a normal connected UI (`SHM` in header; welcome
workspace). **Assessment:** helpful self-healing in one sense, but it silently
unlinks a live foreign service's socket path and leaves the original server
orphaned on an unlinked inode, with no ownership check/pidfile/consent (F-07).
With real daemons this is exactly the duplicate-daemon takeover below.

### 5.3 Stale socket file recovery (control, F-27)

f8: stale socket inode (bound then closed) + autoSpawn=true: UI spawned kerneld,
kerneld removed stale path, bound, UI connected `version=4.0.0 transport=SHM`,
rc=0; socket cleaned on normal daemon exit. Good recovery behavior.

### 5.4 Two kerneld daemons on the same socket (F-04)

Executed in sandbox `dup-daemons` (`WRIGHT_SDE_DATA_DIR` temp):

```text
D1 pid=413638 sock=[inode=76454 mtime=1797502113 mode=600] token_sha256=de97...  [temp token hash]
--- d1 stdout ---
indexed 7985 capabilities in 430 ms (Tier0=34, Tier1=27, Tier2=7741, Tier3=197, collisions=0/0, bound=14)
D2 pid=413676 sock=[inode=76461 mtime=1797502113 mode=600] token_changed=yes
--- d2 stdout ---
using fresh capabilities.db (<300s, 7985 tools)
--- both alive? ---
pid 413638 ALIVE: /mnt/.../wright-kerneld --socket /tmp/.../dup-daemons-P5p2xU/run/wright-sde.sock
pid 413676 ALIVE: /mnt/.../wright-kerneld --socket /tmp/.../dup-daemons-P5p2xU/run/wright-sde.sock
--- ping via shared socket path ---
{"ok":true,"status":"ok","version":"4.0.0","indexed_tools":7985,...}
--- stop D2 gracefully (SIGTERM) ---
D2 exited
socket_path_exists_after_d2_exit=no
token_path_exists_after_d2_exit=no
D1 alive after D2 exit? yes: Sl /mnt/.../wright-kerneld --socket /tmp/.../dup-daemons-P5p2xU/run/wright-sde.sock
--- ping after D2 exit (D1 still alive, path gone?) ---
{"ok":false,"error":"failed to connect to /tmp/.../dup-daemons-P5p2xU/run/wright-sde.sock: No such file or directory (os error 2)"}
final D1 alive? no
```

**Assessment:** No lock file/pidfile/single-instance/socket-inode check exists in
`serve_uds_with_stop`. Daemon 2 unlinks daemon 1's live pathname and overwrites
the token; both share DB/audit log path; stopping daemon 2 removes the shared
pathname and leaves daemon 1 running but unreachable. This is reproducible with
two concurrent launches or a stale UI auto-spawn against a manually started
daemon (F-04 High).

---

## 6. Probe 4 — Duplicate UI Instances, Single-Instance, Orphans

### 6.1 Two UIs against one pre-started daemon (control, F-26)

autoSpawn=false, one temp kerneld, two UIs:

```text
UI1 rc=0
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-dup-ui-one-daemon-WNXRII/shot1.png
UI2 rc=0
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=UDS
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-dup-ui-one-daemon-WNXRII/shot2.png
daemon alive after UIs exit? alive pid=414315
ping daemon after UIs: {"ok":true,"status":"ok","version":"4.0.0",...}
```

Second client cleanly falls back to UDS when the single SHM lease is busy
(`Server negotiate_shm` returns attached=false when `shm_lease_busy`; client
`connectToKernel` proceeds UDS-only). This part is good.

### 6.2 Two autoSpawn UIs clobber each other (F-05)

- Concurrent race sandbox (`dup-ui-autospawn-race`): both exited `rc=0`; UI1
  `transport=SHM`, UI2 `transport=UDS`, elapsed 5 s, screenshots saved; strace
  in the staged run confirmed **each UI exec'd its own kerneld main process**
  (two `execve(".../wright-kerneld", [... "--socket", ...]) = 0` calls).
- Staged test (`dup-ui-staged2`), UI1 launched with capture (normal exit), UI2
  launched 0.8 s later without capture:

```text
after_ui1_exit rc1=0 ui2_alive=yes
sock_exists_after_ui1=no token_exists_after_ui1=no
--- ui1 out/err ---
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-dup-ui-staged2-qOk5d4/shot1.png
--- ui2 out ---
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=UDS
--- kerneld procs while ui2 alive ---
(none)
--- ping shared socket while ui2 alive ---
{"ok":false,"error":"failed to connect to /tmp/.../dup-ui-staged2-qOk5d4/run/wright-sde.sock: No such file or directory (os error 2)"}
ping_rc=1
```

**Assessment:** There is no single-instance guard in `main()`; both UIs can
co-exist and race daemons. `stopOwnedDaemon()` unconditionally calls
`sweepStaleDaemonArtifacts()` when `daemonSpawnByUi_` is true, deleting
`socketPath_` and `.token` by name (`ui/src/main.cpp:5548-5590`). A normal exit
of the first UI therefore removes the shared socket pathname and leaves the
still-running second UI offline; because the kerneld process/depends on
ownership race, the surviving daemon may also be terminated or stranded (F-05).

### 6.3 UI SIGKILL leaves an orphan serving daemon (F-06)

Single UI, autoSpawn=true, `--launcher`, no capture. After launcher line, the
UI was SIGKILLed directly:

```text
UI pid=417071 out=WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
 417160  417071 Sl   /mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld --socket /tmp/opencode/catsweep-k10-orphan-ui-sigkill-pz1nwi/run/wright-sde.sock
kerneld_child_pid=417160
before_kill: sock=yes token=yes
after_ui_SIGKILL: ui_alive=no kerneld_alive=yes
after_ui_SIGKILL: sock=yes token=yes
--- lingering processes ---
 417160    1104 Sl   /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld --socket /tmp/opencode/catsweep-k10-orphan-ui-sigkill-pz1nwi/run/wright-sde.sock
--- ping orphan daemon ---
{"ok":true,"status":"ok","version":"4.0.0","indexed_tools":7985,"canonical_path_dirs":1,...}
ping_rc=0
--- cleanup orphan ---
after_cleanup: kerneld_alive=no sock=no
```

**Assessment:** The main daemon has no `PR_SET_PDEATHSIG`/supervision tie to the
UI (only the Ring-1 worker has PDEATHSIG at `crates/wright-kerneld/src/ring1_core.rs:373-382,1870+`).
A UI crash/SIGKILL leaves a fully functional, authenticated daemon and token on
disk indefinitely (F-06 High). Next normal UI launch would attach to the orphan
rather than spawning fresh; stale state persists until manual kill.

---

## 7. Probe 5 — CLI Argument Abuse & Workspace Edges

**Repro:** `bash docs/swarm/catastrophe/scripts/k10_probe_cli_args.sh`
(logs `c1..c13*.meta`; c13a in saved script uses safe relative missing file).

Parser is a single linear `strcmp` loop (`ui/src/main.cpp:11872-11949`); there
is no unknown-argument error, no missing-value error, no duplicate rejection,
and no `--flag=value` support. Note kerneld's own CLI rejects duplicate
`--socket` (`crates/wright-kerneld/src/cli.rs:117-122`) and daemon main rejects
unknown args with exit 2 (`crates/wright-kerneld/src/main.rs:16366-16368`), but
UI does not match that strictness.

| Case | Input | Result / raw |
|---|---|---|
| C1 | `--launcher --bogus-flag --another-junk /etc/passwd extra` | rc=0, offline launcher `version=unknown transport=DISCONNECTED`, shot saved; no warning |
| C2a–d | `--socket`, `--workspace`, `--open`, `--kernel-pid` each at end with no value | all rc=0, offline launcher, no error (silently ignored) |
| C3 | `--socket --workspace` | `--workspace` swallowed as socket path string; rc=0 offline, no error |
| C4 | `--socket A --socket B` | rc=0 offline; strace shows only `connect(5, {sa_family=AF_UNIX, sun_path="/tmp/opencode/catsweep-k10-second-missing.sock"}, 110) = -1 ENOENT` (last wins) |
| C5 | `--socket ""` autoSpawn on | rc=0 offline in 5 s; screenshot OCR: `Timed out connecting to auto-started wright-kerneld. Daemon stderr: capability indexing failed: registry SQLite error: unable to open database file: /wright_caps.db` |
| C6 | `--socket /tmp/opencode/lll...` 120+ bytes autoSpawn off | rc=0 offline launcher, shot saved, no stderr diagnostic |
| C7 | `--socket rel.sock` (cwd=workspace) autoSpawn on | rc=124 at 20 s timeout; no stdout/stderr/shot; daemon started and created `cwd/rel.sock*` (files present), but strace shows UI connected `/tmp/rel.sock` and looped (see below) |
| C8 | `--socket rel.sock --workspace $sb/ws` autoSpawn on | rc=0, elapsed 35 s, launcher `version=unknown transport=DISCONNECTED`, shot saved; no leftover socket; OCR: `Timed out connecting to auto-started wright-kerneld.` |
| C9a/b | `--kernel-pid abc`, `--kernel-pid -1` (normal launch) | rc=0 offline launcher; ignored entirely (only smoke/interactive paths consume `explicitKernelPid`) |
| C10 | `--socket=$sb/nonexistent-flag.sock` while a default temp daemon runs, autoSpawn off | rc=0, `WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM`; connected to default `run/wright-sde.sock` — equals-form flag silently ignored |
| C11 | `--launcher` no socket, autoSpawn off, no daemon | rc=0 offline; OCR banner: `Kernel disconnected (connect failed (.../run/wright-sde.sock): QLocalSocket::connectToServer: Invalid name). Click Reconnect.` |
| C12 | `--workspace <nonexistent-dir>` or `--workspace <regular-file>` autoSpawn on | `connected=1`, wsRoot echoes path; shellActive=0; status & explicit-shell error: `Shell Spawn Failed (SPAWN_FAILED): invalid argument: cwd is not a directory: <path>`; rc=0, no crash |
| C13a | `--open missing-open-target.txt` / absolute missing path | rc=0 SHM connected, shot saved; clean sandbox screenshots showed normal welcome with no error, no stderr |
| C13b | `--open <sandbox>/aaaa... (5004-char name).txt` | rc=0 SHM connected, elapsed 5 s, shot saved, no crash; workspace became the parent sandbox directory and screenshot OCR showed `catsweep-k10-c13b-open-huge-e8ZpgB`, `4 files - 47 symbols` |

### 7.1 Relative socket split-brain proof (F-02)

C7 strace (`cwd=/tmp/opencode/catsweep-k10-c7_relative_socket_ok-8yd05G/cwd`,
`--socket rel.sock`):

```text
421614 execve("/mnt/kira1/.../wright-ui", [... "--launcher", "--socket", "rel.sock"], ...) = 0
421614 openat(AT_FDCWD, "rel.sock.token", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = -1 ENOENT
421614 connect(5, {sa_family=AF_UNIX, sun_path="/tmp/rel.sock"}, 110) = -1 ENOENT
421651 execve(".../wright-kerneld", [... "--socket", "rel.sock",
  "--db", "/tmp/opencode/catsweep-k10-c7_relative_socket_ok-8yd05G/wright_caps.db",
  "--shm", "/wright_ui_421614_92193"], ...) = 0
421651 openat(AT_FDCWD, "rel.sock.token.tmp.421651", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 14
421651 openat(AT_FDCWD, "rel.sock.audit.jsonl", O_RDWR|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC, 0600) = 14
421614 openat(AT_FDCWD, "rel.sock.token", O_RDONLY|O_NOFOLLOW|O_CLOEXEC) = 12
421614 connect(12, {sa_family=AF_UNIX, sun_path="/tmp/rel.sock"}, 110) = -1 ENOENT
421614 connect(12, {sa_family=AF_UNIX, sun_path="/tmp/rel.sock"}, 110) = -1 ENOENT
... (353 connect(/tmp/rel.sock) ENOENT attempts counted in strace2.log)
```

`QLocalSocket::connectToServer` (`ui/src/kernel_client.cpp:1330`) resolves a
relative name under `/tmp` (`/tmp/rel.sock`), while kerneld `bind()` resolves it
against its cwd and creates `$cwd/rel.sock`. The UI reads `$cwd/rel.sock.token`
successfully, so it believes the socket exists, then loops on `/tmp/rel.sock`
until the 30 s deadline (`main.cpp:5962-6003`). Worse, if an unrelated
`/tmp/rel.sock` exists it would be connected while token comes from cwd. C8
(`--workspace` different directory) exhibits the same 35 s hang/offline result.

### 7.2 Empty `--socket` proof (F-03)

C5 banner shows `QFileInfo("").absolutePath()` becomes `/`, so spawn code
`main.cpp:5909-5910` computes DB path `/wright_caps.db`; kerneld fails indexing
before it can bind, UI reports timeout with daemon stderr. No crash and no file
created at root, but validation should reject empty/relative paths up front.

### 7.3 `--workspace` and `--open` edges (F-20, F-24)

C12 raw excerpt (nonexistent workspace; file variant identical):

```text
TERMPROBE connected=1 wsRoot='/tmp/opencode/catsweep-k10-c12-workspace-nonexistent-KOIICE/does-not-exist-ws' shellActive=0 ...
TERMPROBE first-async-read afterMs=6009 ... status='Shell Spawn Failed (SPAWN_FAILED): invalid argument: cwd is not a directory: /tmp/.../does-not-exist-ws'
TERMPROBE explicit-shell ok=0 err='invalid argument: cwd is not a directory: /tmp/.../does-not-exist-ws' ...
```

The kernel accepts `set_workspace_root` for nonexistent/file paths (only `"/"`
and `$HOME` are blocked in UI `setWorkspaceRoot`, `main.cpp:6036-6047`), leaving
an apparently connected editor whose terminal cannot spawn. `--open` parent
becomes workspace unconditionally (`main.cpp:11957-11961`), so an over-long or
wrong `--open` target silently turns its parent directory into the indexed
workspace.

---

## 8. Probe 6 — Desktop Launcher, Packaged Entry, cwd/$HOME

### 8.1 Installed desktop entry vs binaries (F-10)

`/home/kira0/.local/share/applications/wright-sde.desktop`:

```text
1 [Desktop Entry]
...
7 Path=/home/kira0/wright-sde
8 Exec=/mnt/kira1/build/wright-sde/cmake/wright-ui
9 TryExec=/mnt/kira1/build/wright-sde/cmake/wright-ui
10 Icon=/home/kira0/.local/share/icons/hicolor/512x512/apps/wright-sde.png
...
```

Path checks: `wright-ui` mode 755 exists, release kerneld exists, `Path`
exists, icon mode 644 exists; `desktop-file-validate` returned 0/OK.

**DERIVED risk (High):** With `Path=/home/kira0/wright-sde`, desktop launch's
`QDir::currentPath()` is the source repo, which `main.cpp:11962-11966` adopts as
`workspaceRoot` (not `$HOME`). `ensureKernelConnected` then sets kerneld working
directory to that workspace (`main.cpp:5912-5914`), and kerneld startup calls
`recover_incomplete_transactions(&cwd)` against repo `.wright/` (`main.rs` before
serve loop). The real repo `.wright/` exists; this probe did not launch that
configuration to avoid modifying operator repo state. The desktop entry also
depends entirely on the offloaded `/mnt/kira1` build tree (no `/opt` or local
install fallback); if that mount/path disappears, `TryExec` hides the app and
`wright-kerneld` auto-discovery fails.

### 8.2 Installer/template drift (F-10)

`oss-session/install_desktop_entry.sh` defaults:

```text
20: readonly DEFAULT_WORKSPACE="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"   # /home/kira0/wright-sde
29: UI_BIN="${WRIGHT_UI:-/mnt/kira1/build/wright-sde/cmake/wright-ui}"
30: KERNEL_BIN="${WRIGHT_KERNELD:-/mnt/kira1/build/cargo/release/wright-kerneld}"
```

Dry-run with isolated HOME (nothing written; `home` remained empty):

```text
$ env -i PATH=/usr/bin:/bin HOME=$SB/home TMPDIR=$SB/tmp \
    bash /home/kira0/wright-sde/oss-session/install_desktop_entry.sh --dry-run
workspace: /home/kira0/wright-sde
Exec=env WRIGHT_KERNELD="/mnt/kira1/build/cargo/release/wright-kerneld" \
  "/mnt/kira1/build/wright-sde/cmake/wright-ui" --workspace "/home/kira0/wright-sde"
TryExec=/mnt/kira1/build/wright-sde/cmake/wright-ui
Path=/home/kira0/wright-sde
```

Rendered template points at the older `/mnt/kira1/build/cargo/release/wright-kerneld`
(Dec 16, `--help` says `Wright Kernel CLI v0.9.0-alpha`, but ping reports
`version: 4.0.0`). Current installed entry instead has no `WRIGHT_KERNELD` and no
`--workspace`, with `Path=/home/kira0/wright-sde`. So installer and installed
entry disagree, and the installer pins a stale kernel build if re-run. Also
`oss-session/launch_nested_oss_session.sh:108-116` fallback order includes
missing `/opt/wright-oss` then `/mnt/kira1/build/cargo/release/wright-kerneld` /
current UI build path, another non-portable packaging assumption.

### 8.3 cwd=$HOME normal launch (control, F-26)

P6a debug, cwd=`$SB/home`, no `--workspace`, autoSpawn true:

```text
TERMPROBE connected=1 wsRoot='' shellActive=0 ... gridGeom=458x77 ... status='starting shell…'
TERMPROBE first-async-read afterMs=86 reads=1 bytes=0 pendingAsync=0 ... status='bash · 57x8 · #1'
TERMPROBE after-key shellActive=1 polling=0 wake=1 reads=3 bytes=35 ... consoleLen=18 console='wright:~$ a'
TERMPROBE explicit-shell ok=1 err='' status='bash · 57x8 · #1'
```

P6a2 launcher+capture from cwd=`$SB/home`:

```text
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-p6a2-cwd-home-launcher-JBRrZk/shot.png
```

This verifies the P0 fix: normal desktop-style launch from home without a
workspace folder auto-spawns the kernel, connects SHM, and auto-starts an
interactive shell.

### 8.4 cwd=/ and deleted current directory (control, F-26)

P6b cwd `/`:

```text
TERMPROBE connected=1 wsRoot='' shellActive=0 ... status='starting shell…'
TERMPROBE after-key shellActive=1 ... console='wright:/$ a'
```

P6c deleted cwd (`cd $SB/gone && rmdir $SB/gone && exec ... wright-ui --launcher`
with capture):

```text
P6c deleted-cwd launcher rc=0 elapsed=4 sb=/tmp/opencode/catsweep-k10-p6c-deleted-cwd-cdfjmy gone_exists=no
WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k10-p6c-deleted-cwd-cdfjmy/shot.png
```

P6c2 debug:

```text
TERMPROBE connected=1 wsRoot='' ... status='starting shell…'
TERMPROBE after-key shellActive=1 ... status='bash · 57x8 · #1'
TERMPROBE direct-read2 ok=1 ... console='shell-init: error retrieving current directory: getcwd: cannot access parent directories: No such file or directory\nwright:.$ a'
```

No crash/hang; bash reports the deleted cwd and continues with prompt `wright:.$`.

---

## 9. CDRM & Runbook Requirements Derived from Findings

These are hard requirements for the CDRM launch/incident layer and runbook; each
maps to reproducible failures above.

1. **Strict kernel binary resolution (F-11, F-14, F-15).**
   - Reject `WRIGHT_KERNELD` if it is set but empty, missing, non-regular,
     non-executable, or not an ELF/expected binary; never silently fall through
     to another binary when an explicit override is present.
   - Record kernel binary path, SHA-256, mtime, and protocol/version in launch
     evidence; refuse mismatched kernel/UI pairs unless an explicit override
     acknowledged by operator/logged.
   - Remove `CARGO_MANIFEST_DIR`/`/home/kira0/...`/`/mnt/kira1/...` baked paths
     from discovery and Ring-1 worker resolution; resolve worker from current
     executable directory or explicit env, with a sealed hash check.
   - `default_data_path` must not prefer a developer checkout over
     `XDG_DATA_HOME`/`HOME`; require explicit `WRIGHT_SDE_DATA_DIR` for checkout
     runs and fail closed if repo data would be used accidentally.

2. **Unified, fail-closed configuration and runtime roots (F-01, F-08, F-17, F-18).**
   - Single path resolver: `XDG_CONFIG_HOME` for settings/audit/layouts (fallback
     `$HOME/.config`), `XDG_RUNTIME_DIR` (must be absolute, owned by uid, mode
     0700; create it 0700 if missing, else fail with explicit error). Never
     create runtime directories 0755.
   - Reject or explicitly quarantine missing/empty `HOME`; do not let
     `QDir::homePath()` collapse to `/`.
   - Make `Store::save`, layout save, and PQ key persistence return structured
     errors surfaced in launch diagnostics/banner and launcher health; never
     silently drop writes or downgrade persistent PQ identity to ephemeral
     without an incident event.
   - UI/kerneld default socket resolution must use the same absolute path; no
     `/run/user/<uid>` vs `/tmp` divergence.

3. **Strict CLI contract (F-02, F-03, F-19, F-20, F-21, F-24, F-25).**
   - Reject unknown flags, flags with missing values, values that begin with
     `--` when expecting a path, duplicate single-valued flags, and
     `--flag=value` if unsupported; print usage and exit non-zero.
   - Validate `--socket`: non-empty, absolute (canonicalize before use), byte
     length `< sizeof(sun_path)` (accounting for path), parent exists or
     explicitly `--create-runtime-dir`; never pass relative names to
     `QLocalSocket`/kerneld.
   - Validate `--workspace`: existing directory, not `/` or `$HOME`, not a
     regular file; fail with a visible startup error instead of connecting then
     failing shell spawn.
   - Validate `--open`: bounded path length (e.g., PAGE/ARG_MAX reasonable cap),
     must exist and be regular file (or explicit `--new-file`), and must not
     silently turn arbitrary parent directories into workspace roots.
   - Normalize `--kernel-pid` only in test/smoke paths; reject invalid normal
     launch values.

4. **Single-instance and ownership/supervision (F-04, F-05, F-06, F-07).**
   - UI: acquire a per-runtime single-instance lock (e.g., `QLockFile`/abstract
     socket + pid/start-time) or explicit `--allow-multiple`; if second instance
     requested, focus existing session or use isolated temp runtime; never allow
     competing auto-spawns.
   - Kerneld: refuse to unlink/rebind an existing socket unless it proves stale
     (connect probe fails with ECONNREFUSED and socket owner/uid matches, plus
     pidfile/lock); never unlink a live server's socket or overwrite foreign
     token. Write pid/start-time/owner metadata (0600) and enforce atomic lock.
   - Tie owned daemon lifetime to UI: `PR_SET_PDEATHSIG(SIGKILL)` or a
     supervisor/lease pipe watched by kerneld; on UI crash, kerneld exits
     gracefully and removes socket/token/worker; on normal UI exit, only remove
     artifacts it owns (inode ownership check before unlink).
   - On duplicate detection, report incident class and fail closed; do not leave
     an unreachable earlier daemon.

5. **Deterministic bounded startup state machine & diagnostics (F-09, F-12, F-13, F-16, F-22).**
   - Split startup into explicit states: `preflight -> spawn -> wait_socket_token
     -> handshake -> ready | failed`, each with short deadline/backoff and
     cancellation; do not block the GUI event loop for 30 s; report each
     transition to launcher stdout/stderr with structured fields.
   - Distinguish spawn error, exited-early (include exit code/status/stderr),
     timeout (show socket/token path, last errno), and wire failure; never label
     an immediate exit as "Timed out connecting".
   - One recovery owner; suppress background recovery while foreground
     spawn/hang failure pending; bound retries and include attempt count.
   - Ensure scripted/child processes are terminated as process groups (no orphan
     `sleep`); kill/reap descendants.
   - Offline/crashed launch must produce non-zero exit when launched in
     launcher/automation mode (or a machine-readable status line including
     `ready=0`); since `--launcher` currently leaves UI running, add explicit
     `--check`/health exit or parse status line in runbook.
   - Environment/platform preflight: validate `QT_QPA_PLATFORM` / Wayland/X11
     availability before Qt `QApplication`; on failure print one explicit
     diagnostic to stderr and exit predictable code (not bare SIGABRT with
     0-byte stderr under redirection). Normal launch should honor an explicit
     headless fallback policy or fail with message, and log XDG/runtime config
     resolution.

6. **Packaging/installer/desktop invariant (F-10, F-15).**
   - Install UI + kerneld into a single relocatable prefix (`/opt/wright-sde`
     or `~/.local/lib/wright-sde`), resolve sibling/`WRIGHT_KERNELD` relative to
     that install, and ship version/hash manifest; desktop `Exec`/`TryExec`/`Path`
     must point at installed prefix, and `Path` should be `$HOME` or a neutral
     directory — never the source repo checkout by default.
   - `install_desktop_entry.sh --dry-run/--apply` must reference the same current
     kernel path as the installed entry, validate both UI and kernel hashes, and
     refuse stale `/mnt/kira1/build/cargo/release/...` paths. Nested launcher
     fallback order must be updated likewise.
   - Add a launch preflight/doctor command verifying binary existence/ELF/ldd,
     config/runtime dirs ownership/modes, socket path length, stale/orphan
     `wright-kerneld`, and desktop entry consistency.

7. **Operator runbook rules (derived).**
   - Never run normal/launcher probes without temp `HOME`, `XDG_CONFIG_HOME`,
     `XDG_RUNTIME_DIR`, `XDG_DATA_HOME`, and `WRIGHT_SDE_DATA_DIR`; verify
     launcher line contains `version=4.0.0` and `transport=SHM` (or accepted UDS)
     and check no leftover `wright-kerneld --socket <tmp>` processes or
     `/tmp/rel.sock`; take screenshot/health check.
   - After any UI crash, check and terminate orphaned `wright-kerneld` whose
     `--socket` matches the temp runtime before relaunch; after duplicate launch,
     verify socket inode/token ownership and pidfile.
   - Treat exit code 0 as insufficient for automation; assert on `WRIGHT_LAUNCHER_READY`
     fields, screenshot content/health, and absence of offline banner.

---

## 10. CDRM Deterministic Test Matrix (Must Be Added)

| Test ID | Fault injection | Expected fail-closed behavior | Covers |
|---|---|---|---|
| T-LAUNCH-01 | `WRIGHT_KERNELD` nonexistent / non-exec / dir / truncated ELF / `/bin/true` / renamed old binary | Preflight rejects with structured error + non-zero automation status; no fallback to other binary, no auto-recovery churn; no orphan children | F-11, F-12, F-14 |
| T-LAUNCH-02 | `WRIGHT_KERNELD` points at script that hangs without binding socket; script spawns child | Timeout < 5 s (configurable), UI remains responsive, "Process did not create socket within N ms" diagnostic, process group killed/reaped | F-13 |
| T-LAUNCH-03 | `XDG_CONFIG_HOME` differs from `$HOME/.config`, conflicting `daemonAutoSpawn`; RO config/RO HOME/RO XDG_DATA_HOME | Single config root used; explicit write failure surfaced; PQ key failure reported, not silent ephemeral downgrade | F-01, F-08, F-18 |
| T-LAUNCH-04 | Missing/empty RO `HOME`, missing/RO `XDG_RUNTIME_DIR`, missing runtime dir, socket >108, unset runtime fallback | Explicit failure diagnostics; runtime created 0700; absolute normalized socket path; no `/` or real-user runtime fallback; non-zero automation status | F-08, F-16, F-17, F-21 |
| T-LAUNCH-05 | Invalid `QT_QPA_PLATFORM`, bogus `WAYLAND_DISPLAY`, no display normal/launcher | One clear stderr diagnostic, deterministic non-zero exit (no silent SIGABRT), no daemon spawned | F-09 |
| T-LAUNCH-06 | Relative `--socket rel.sock`, empty `--socket ""`, `--socket=x`, repeated/missing/unknown flags, `--kernel-pid abc` | CLI rejects invalid/unsupported args before QApplication/kernel spawn; last-wins duplicates rejected | F-02, F-03, F-19 |
| T-LAUNCH-07 | `--workspace` nonexistent/file/root/home, `--open` missing/huge path | Preflight rejects invalid workspace/open with visible error; no indexing of arbitrary parent; no silent connect-then-shell-fail | F-20, F-24 |
| T-LAUNCH-08 | Fake UDS server: close/hang/huge frame/invalid msgpack/fake SHM fd/legacy error; stale socket inode; symlink token | Fail closed with precise banner/diagnostic within 1.5 s; stale socket recovery allowed; live incompatible socket never unlinked silently | F-07, F-23 |
| T-LAUNCH-09 | Two kerneld on same socket; second starts after first; stop second | Second refuses or coordinates; first remains reachable; no token/socket overwrite; incident logged | F-04 |
| T-LAUNCH-10 | Two UIs same runtime (autoSpawn on/off); close UI1 while UI2 active; SIGKILL UI1 | Single-instance lock or explicit multi-instance; UI1 exit does not delete UI2's socket/token; UI1 SIGKILL triggers kerneld death via supervisor/PDEATHSIG; zero orphan daemons | F-05, F-06 |
| T-LAUNCH-11 | Desktop installer `--dry-run`/`--apply` into temp target; desktop Exec/Path/icon evaluation; cwd=$HOME, `/`, deleted cwd | Installer renders installed current prefix + current kernel hash; `Path` not source repo; cwd HOME/`/`/deleted connect SHM + shell active; no writes to repo `.wright` | F-10, F-26 |
| T-LAUNCH-12 | Run all current scripts in fresh temp sandbox | All diagnostics deterministic, no real runtime/config touch, no leftover processes/sockets, exit status reflects health in automation mode | All |

---

## 11. Unverified / Safety-Gated Checks

- **E8 (`XDG_RUNTIME_DIR` unset):** Not executed; UI fallback points at real
  `/run/user/1000/wright-sde.sock`. Source proof only (`ui/src/kernel_client.cpp:1284-1290`,
  `crates/wright-kerneld/src/main.rs:144-157`). Verification requires mount
  namespace or isolated uid, unavailable here (`bwrap` failed: no unprivileged
  user namespaces; `unshare` not attempted per no privilege escalation).
- **Real desktop Path:** Installed entry `Path=/home/kira0/wright-sde` was not
  launched because it would make the repo checkout workspace/cwd and may touch
  real repo `.wright/`. Risk is DERIVED from `main.cpp:11962-11966,5912-5914`
  and kerneld startup recovery code.
- **Running kerneld without `WRIGHT_SDE_DATA_DIR` on this host:** Not used against
  the real repo `data/capabilities.db`; precedence conclusion is VERIFIED from
  source `main.rs:164-189` + binary strings.
- **Token contents:** Never printed; duplicate-daemon test compared SHA-256 only.

---

## 12. Artifacts, Logs & Cleanup

- **Scripts created:**
  - `docs/swarm/catastrophe/scripts/k10_common.sh` — isolated sandbox runner and process cleanup helpers.
  - `docs/swarm/catastrophe/scripts/k10_fake_uds.py` — fake UDS server (`close|hang|garbage|badframe|okshm|oldwire`).
  - `docs/swarm/catastrophe/scripts/k10_probe_binaries.sh` — probe 1 matrix (B0–B11).
  - `docs/swarm/catastrophe/scripts/k10_probe_env.sh` — probe 2 env matrix (E0–E15).
  - `docs/swarm/catastrophe/scripts/k10_probe_stale_wire.sh` — probe 3 fake-wire + stale-socket (f1–f8).
  - `docs/swarm/catastrophe/scripts/k10_probe_cli_args.sh` — probe 5 CLI/workspace matrix (c1–c13b).
- **Raw logs (this session):** `/tmp/opencode/catsweep-k10-logs/`
  (`binaries_summary.txt`, `env_summary.txt`, `stale_wire_summary2.txt`,
  `cli_summary.txt`, per-case `.meta/.out/.err`; duplicate UI/daemon/orphan and
  probe 6 outputs were captured in the tool transcripts and inline above).
  Sandboxes remain under `/tmp/opencode/catsweep-k10-*` for inspection.
- **Process cleanup:** At end of session, `ps` check for all
  `catsweep-k10` `wright-ui`/`wright-kerneld`/`k10_fake_uds`/derived scripts
  returned `(none)`; orphan test daemon and B8 `sleep` child were cleaned.
  Real operator config (`~/.config/wright-sde`), runtime, repo `.wright/`, and
  sqlite files were not modified by this pod's isolated runs; real config audit
  mtimes remained at 17:18/17:28 pre-session values.
