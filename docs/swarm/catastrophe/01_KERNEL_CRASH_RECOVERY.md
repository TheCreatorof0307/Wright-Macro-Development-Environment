---
title: "Pod K1 - Kernel Crash, Daemon Death, Reconnect and Auto-Recovery"
status: complete
pod: K1
date: "2026-12-17"
repo: "/home/kira0/wright-sde"
---

# Pod K1 - Kernel Crash, Daemon Death, Reconnect and Auto-Recovery

## Scope and Method

Targeted adversarial exercise of `wright-kerneld` death, freeze, failed startup
artifacts, binary-resolution failures, rapid restart cycles, and UI reconnect
behavior. No source or config edits were made. No builds were run. All deliberate
probes used fresh dirs under `/tmp/opencode/catsweep-k1-*`, a copy of the warmed
capability DB, and explicit isolated environment variables.

Binaries used read-only:

- `/mnt/kira1/build/wright-sde/cmake/wright-ui` (6,851,224 bytes, 2026-12-17 17:31)
- `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld` (9,387,544 bytes, 2026-12-17 17:36)

Common isolated environment used for daemon and UI launches:

```bash
U=/mnt/kira1/build/wright-sde/cmake/wright-ui
B=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
RPC=/home/kira0/wright-sde/docs/swarm/catastrophe/scripts/k1_rpc.py
export HOME="$ROOT/home" XDG_CONFIG_HOME="$ROOT/config" \
       XDG_RUNTIME_DIR="$ROOT/runtime" XDG_DATA_HOME="$ROOT/data" \
       TMPDIR="$ROOT/tmp" \
       WRIGHT_SDE_DB_PATH="$ROOT/data/caps.db" \
       WRIGHT_SDE_PREMISE_PATH="$ROOT/data/default.premise.conf" \
       WRIGHT_SDE_DATA_DIR="$ROOT/data" \
       QT_QPA_PLATFORM=offscreen
SOCK="$ROOT/runtime/wright-sde.sock"
```

Warm DB seed created once in `/tmp/opencode/catsweep-k1-01-base/data/caps.db`:

```text
indexed 8348 capabilities in 1118 ms (Tier0=39, Tier1=29, Tier2=8183, Tier3=198, collisions=85/172, bound=14)
```

Helper scripts created under `docs/swarm/catastrophe/scripts/`:

- `k1_rpc.py` - token-reading UDS MessagePack RPC probe; never prints token contents.
- `k1_daemon_edges.sh` - direct-daemon edge/fault matrix; run as
  `bash /home/kira0/wright-sde/docs/swarm/catastrophe/scripts/k1_daemon_edges.sh`.

**Isolation note:** one early CLI-discovery invocation of `wright-ui --help` was
run before isolation and auto-spawned a default-socket kerneld. I terminated only
the PIDs I spawned (`373556`, `373806`, `373825`). No secret contents were read or
printed. That unguarded CLI behavior is itself recorded as finding K1-10; all
subsequent tests used isolated temp paths.

## Findings Summary

| ID | Severity | Status | Scenario | Finding |
|---|---|---|---|---|
| K1-01 | High | BROKEN | UI active shell + `SIGKILL` daemon | Auto-reconnect restores transport/ping but leaves terminal bound to stale job id; new daemon has zero jobs; UI banner shows `PTY resize failed: job or tool not found: job 1`. |
| K1-02 | High | BROKEN | Corrupt/tampered `.audit.jsonl` | Daemon silently ignores audit-journal attach failure, binds socket, and serves RPCs while audit persistence is absent; UI connects normally. |
| K1-03 | High | GAP | `SIGSTOP` connected daemon | No liveness watchdog; frozen daemon still renders as healthy `SHM` in UI; no reconnect/restart until resumed. |
| K1-04 | Medium | DEGRADED | `SIGSTOP` daemon during cold startup | Synchronous startup wait blocks launcher/init for 30 s (34.7 s observed) then shows generic timeout; no retry. |
| K1-05 | Medium | BROKEN | `WRIGHT_KERNELD` points to non-existent or non-executable file | Explicit override is silently skipped and UI auto-spawns the build-tree release daemon instead. |
| K1-06 | Medium | DEGRADED | Corrupt/truncated executable kerneld copy | UI fails closed but reports generic `Timed out connecting...`, not exec-format failure; no error-string surfacing. |
| K1-07 | Medium | GAP | `.token` path is a directory/symlink at startup | Daemon exits non-zero, but token-dir failure leaves stale socket and 0600 `wright-sde.sock.token.tmp.<pid>` (65 bytes bootstrap token); symlink case leaves stale socket. |
| K1-08 | Low | GAP | UI `SIGTERM` while owning temp daemon | Owned kerneld survives as orphan until manually terminated; direct kerneld `SIGTERM` cleans up correctly. |
| K1-09 | Low | GAP | Startup `SIGKILL` recovery + launcher probe | Launcher emits `version=unknown ... transport=DISCONNECTED` before delayed auto-recovery later connects and starts shell. |
| K1-10 | Low | GAP | `wright-ui --help` | Help flag ignored; full UI launches, auto-spawns a daemon, and exits 0 with no usage text. |
| K1-11 | - | UNVERIFIED | Wire-incompatible older kerneld; SHM lease-busy fallback; real key; HW/power-loss | Not exercised in this pod (no authorized older binary; temp XDG only; no power-loss/TPM/remote site). |

All raw command outputs below are verbatim excerpts from this session unless
explicitly marked OCR (Tesseract output from an offscreen `wright.ui` screenshot).

## Detailed Findings and Receipts

### K1-01 - Reconnect leaves terminal on stale job id (HIGH, BROKEN)

**Repro (UI auto-spawns temp kerneld, starts shell, kill -9 active daemon):**

```bash
ROOT=/tmp/opencode/catsweep-k1-05b-ui-sigkill-recovery-1797501233215
cp /tmp/opencode/catsweep-k1-01-base/data/caps.db "$ROOT/data/caps.db"
# Apply the common isolated env above, then:
export WRIGHT_CAPTURE_READY_PATH="$ROOT/shot.png"
"$U" --socket "$SOCK" --workspace "$ROOT/ws" >"$ROOT/ui.out" 2>"$ROOT/ui.err" &
# Wait for sock+token, find kerneld PID, query pre-kill jobs:
python3 "$RPC" --socket "$SOCK" --method job_list --params '{}'
kill -KILL 386488
# Wait for replacement kerneld pid 386550, ping, then query job_list:
python3 "$RPC" --socket "$SOCK" --method ping
python3 "$RPC" --socket "$SOCK" --method job_list --params '{}'
```

**Verbatim raw excerpts:**

```text
ROOT=/tmp/opencode/catsweep-k1-05b-ui-sigkill-recovery-1797501233215 UPID=386375 KPID1=386488
--- pre-kill job_list ---
{"elapsed_ms": 0.34, "response": {"exec_ns": 25919, "jobs": [{"diag_count": 0, "dropped_bytes": 0, "exit_code": null, "job_id": 1, "pid": 386516, "sha256": "c14c8f498f3be96f076ceb07d65dba584a86dca3c86b5dce65ed0f6cae73358d", "state": "running", "stream_offset": 169, "tier": "Tier0Read", "tool": "bash", "use_pty": true}], ...}}
--- SIGKILL temp kerneld 386488 at t=3355ms ---
KPID2=386550 at t=3714ms
PING_OK={"elapsed_ms": 0.27, "response": {... "kernel_us": 4, "ok": true, ... "status": "ok", "version": "4.0.0"}}
PING_OK=1 at t=3838ms
--- post-recovery job_list on new daemon ---
{"elapsed_ms": 1.39, "response": {"exec_ns": 51949, "jobs": [], "kernel_ns": 49303, "kernel_us": 49, "ok": true, "queue_wait_ns": 25349, "request_id": 1}}
UI_EXIT=0 MS=4665
--- artifacts after UI exit ---
-rw------- 1 kira0 kira0 11402 Dec 17 17:53 wright-sde.sock.audit.jsonl
--- leftover procs after UI exit ---
(no output)
```

OCR from `/tmp/opencode/catsweep-k1-05b-ui-sigkill-recovery-1797501233215/shot.png`:

```text
PTY resize failed: job or tool not found: job 1
SHM - v4.0.0+ 7 s p50 - pid 386550
bash PTY Resice Error: job CtrkC Restart XKl Clear
o wrdgnt:/tnp/opencode/ catsweep-k1-05b-ui-sigkill-recovery-1797501233215/ws$ []
```

The screenshot was visually checked: top red banner reads exactly
`PTY resize failed: job or tool not found: job 1`; the terminal still shows the
old prompt; header shows `SHM · 4 µs` with new daemon PID `386550`.

**Verified source references:**

- `ui/src/sde_docks.cpp:3554-3558` - `drainJobAndCheckExit()` on disconnect
  (`!client_.isConnected()`) stops polling and returns without clearing
  `jobRunning_`, `shellMode_`, or `activeJobId_`.
- `ui/src/sde_docks.cpp:326-333` / `3245-3257` - `scheduleInteractiveShellStart()`
  returns immediately when `isShellActive()` is true.
- `ui/src/wright_window.hpp:1014-1018` - `isShellActive()` is still true from old
  `jobRunning_` + `activeJobId_`.
- `ui/src/main.cpp:5855-5862` - `connectKernel()` only auto-starts shell when
  `!ptyCtrl_->isShellActive()`.
- `ui/src/sde_docks.cpp:3140-3153` - keystrokes reuse stale `activeJobId_` and
  enqueue `job_write` instead of spawning a new shell.
- `ui/src/sde_docks.cpp:362-377` and `439-441` - `PtyWritePump` sends
  `job_write(jobId=stale)`; non-ok response calls `failEpisode(... "job_write rejected")`.
- `ui/src/main.cpp:9573-9631` - existing H5 smoke test checks only reconnect ping,
  not terminal/job reconciliation.

**CDRM requirement / tests implied:**

- On transport disconnect and reconnect, reconcile generation-bound session and
  job state. Invalidate old job IDs and timers; query `job_list` on reconnect.
- If an interactive shell was active/automatically desired, respawn a new shell
  at the current grid size and update status row/tooltip with the new job ID.
- Clear/ignore stale PTY resize timers from the dead daemon generation.
- Test: start UI + shell, `SIGKILL` kerneld while shell is active, wait for
  reconnect, assert `job_list` contains a new running shell, typed echo works,
  no `job or tool not found` error, and status row displays the new job ID.
- Current failure proves auto-restart RTO for transport is ~360-480 ms, but
  terminal recovery RTO is unbounded (requires manual Restart).

### K1-02 - Corrupt audit journal silently ignored; audit fail-open (HIGH, BROKEN)

**Repro (direct daemon; pre-create corrupt audit log):**

```bash
ROOT=/tmp/opencode/catsweep-k1-edge-corrupt_audit-1797501399432
printf 'not-json\n' > "$ROOT/runtime/wright-sde.sock.audit.jsonl"
chmod 0600 "$ROOT/runtime/wright-sde.sock.audit.jsonl"
"$B" --socket "$ROOT/runtime/wright-sde.sock" --db "$ROOT/data/caps.db" --shm /wright-k1-audit &
# wait for socket/token; run ping and shell_spawn via k1_rpc.py; compare sha256/size
```

**Verbatim raw excerpts (direct daemon):**

```text
=== CASE corrupt_audit_journal ===
ROOT=/tmp/opencode/catsweep-k1-edge-corrupt_audit-1797501399432 PID=391343 READY=0
audit_before_sha=60498ebafa3f473a2a72c1242e8c3202bf50a6d81dfc721958be1550f46faf33 size=9
{"elapsed_ms": 0.58, "response": {... "indexed_tools": 8348, "kernel_us": 11, "ok": true, ... "status": "ok", "version": "4.0.0"}}
{"elapsed_ms": 15.81, "response": {... "job_id": 1, "ok": true, "pid": 391391, ... "tool": "bash", "use_pty": true}}
audit_after_sha=60498ebafa3f473a2a72c1242e8c3202bf50a6d81dfc721958be1550f46faf33 size=9
kerneld_stderr_bytes=0
using fresh capabilities.db (<300s, 8348 tools)
EXIT_AFTER_TERM=0
-rw------- 1 kira0 kira0 9 Dec 17 17:56 wright-sde.sock.audit.jsonl
```

**Verbatim raw excerpt (UI on corrupt audit log):**

```text
ROOT=/tmp/opencode/catsweep-k1-18-ui-corrupt-audit-1797501613817 UPID=400504 audit_before_sha=60498ebafa3f473a2a72c1242e8c3202bf50a6d81dfc721958be1550f46faf33
UI_EXIT=0 MS=5060
audit_after=60498ebafa3f473a2a72c1242e8c3202bf50a6d81dfc721958be1550f46faf33 size=9
```

UI OCR key lines: `SHM - v4.0.0* 2 s p50 - pid 400539`,
`bash bash - 5748 -+ #1`, status bar `SHM-2ps ... clangd, rust-analyzer`.

**Verified source references:**

- `crates/wright-kerneld/src/main.rs:16011-16013` - calls
  `let _ = shared.rbac.attach_audit_log_path(&bootstrap_audit_log_path(sock_path));`
  and discards the `Result`.
- `crates/wright-kerneld/src/rbac.rs:1111-1146` - attach doc says it fails closed
  on invalid UTF-8/malformed JSON/tampered MACs and replays before publishing state;
  fail-closed behavior is defeated by the caller ignoring the error.
- `crates/wright-kerneld/src/main.rs:15922-15931` - audit log path is
  `<socket>.audit.jsonl`.
- `crates/wright-kerneld/src/main.rs:16262-16290` - normal shutdown unlinks token
  and socket; audit file remains on disk (`9` bytes unchanged above).

**CDRM requirement / tests implied:**

- Admin/audit sink attachment failure (corrupt JSONL, truncated final line, bad
  MAC/foreign key, directory/symlink/unwritable path) must abort daemon startup
  fail-closed before socket/token publish, or serve a read-only emergency mode
  that clearly blocks mutating operations. It must never silently run without
  persistent audit evidence.
- Surface a visible UI error banner (audit integrity failure, path, remediation)
  and add a recovery path for explicit quarantine/rotate (no silent overwrite).
- Test matrix: corrupt line, truncated line, invalid MAC, foreign anchor key,
  audit path is directory/symlink, audit parent unwritable; assert daemon exits
  non-zero with explicit error, no socket/token served, and valid journal resumes
  and appends after restart.

### K1-03 - Frozen (`SIGSTOP`) daemon stays "connected" with no liveness watchdog (HIGH, GAP)

**Repro (direct ping while stopped):**

```bash
ROOT=/tmp/opencode/catsweep-k1-06-sigstop-direct-1797501252210
"$B" --socket "$SOCK" --db "$WRIGHT_SDE_DB_PATH" --shm /wright-k1-sigstop &
# wait ready, ping, then:
kill -STOP "$KPID"
python3 "$RPC" --socket "$SOCK" --method ping --timeout 1
kill -CONT "$KPID"
python3 "$RPC" --socket "$SOCK" --method ping --timeout 2
```

**Verbatim raw excerpts:**

```text
ROOT=/tmp/opencode/catsweep-k1-06-sigstop-direct-1797501252210 KPID=386953
baseline ping:
{"elapsed_ms": 0.27, "response": {... "kernel_us": 8, "ok": true, ... "status": "ok", "version": "4.0.0"}}
    PID STAT CMD
 386953 Tl   .../wright-kerneld --socket /tmp/opencode/catsweep-k1-06-sigstop-direct-1797501252210/runtime/wright-sde.sock ...
ping while SIGSTOP (timeout=1s):
{"elapsed_ms": 1001.17, "local_error": "TimeoutError: timed out"}
RPC_RC=1
    PID STAT CMD
 386953 Tl   .../wright-kerneld ...
--- after SIGCONT process state ---
    PID STAT CMD
 386953 Sl   .../wright-kerneld ...
ping after SIGCONT:
{"elapsed_ms": 0.24, "response": {... "kernel_us": 4, "ok": true, ... "status": "ok", "version": "4.0.0"}}
```

**UI freeze observation (daemon stopped after connect; offscreen capture):**

```text
ROOT=/tmp/opencode/catsweep-k1-07-ui-sigstop-1797501260030 UPID=387100 KPID=387168
SIGSTOP at t=2849ms state=Tl
UI_STILL_RUNNING_AT_TIMEOUT
UI_TOTAL_MS=16232
KPID state after UI exit: Tl
```

OCR from `.../catsweep-k1-07-ui-sigstop-.../shot.png` (captured while daemon
was stopped):

```text
SHM - v4.0.0* 2 s p50 - pid 387168
Terminal  /\ Diagnostics Q. Search T Artifacts.
bash bash - 5748 -+ #1 CtrlsC Restart %Kil Clear
o wright: /tnp/opencode/ catsweep-k1-07-ui-sigstop-1797501260030/ws$ []
```

Second freeze run (resumed manually to measure exit delay):

```text
ROOT=/tmp/opencode/catsweep-k1-07b-ui-sigstop-1797501304122 UPID=388808 KPID=388890
SIGSTOP at t=2923ms state=Tl
CAPTURE_READY at t=4311ms; shot=235455-bytes
t=8325ms UI alive=yes KPID state=Tl
--- UI threads ---
 388808  388808 Sl futex_do_wait wright-ui
 388808  388906 Sl futex_do_wait WrightAsyncRpcW
 388808  388919 Sl futex_do_wait WrightAsyncRpcW
--- resume kerneld with SIGCONT at t=8343ms ---
UI_EXIT_AFTER_CONT=0 at t=8449ms
KPID alive=no state=GONE
```

**Verified source references:**

- `ui/src/kernel_client.cpp:1320-1395` - connection negotiates SHM and pings only
  at connect; no periodic heartbeat/watchdog loop in this client.
- `ui/src/kernel_client.cpp:1111` - async RPC default timeout `5000 ms`; frozen
  daemon only surfaces errors when an RPC is attempted.
- `ui/src/sde_docks.cpp:3554-3558` and `3624-3632` - read polling stops when
  disconnected; no daemon health propagation to banner/transport.
- `ui/src/main.cpp:5565-5591` - `stopOwnedDaemon()` calls `terminate()`,
  `waitForFinished(2000)`, then `kill()`/`waitForFinished(1000)`.
- `ui/src/main.cpp:12128-12130` - normal exit path calls `stopOwnedDaemon()`;
  however with a stopped child observed UI exit did not occur until `SIGCONT`.

**CDRM requirement / tests implied:**

- Add a lightweight liveness probe (bounded RPC heartbeat/eventfd watchdog) with
  explicit state machine: `CONNECTED -> UNRESPONSIVE -> RECONNECTING -> RECOVERED/FAILED`.
- UI must not display healthy `SHM`/RTT once a watchdog deadline misses; expose
  last successful heartbeat age and offer failover/restart.
- Shutdown must be bounded against a stopped daemon: escalate to `SIGKILL`
  without relying on stopped child making progress.
- Test: `kill -STOP` temp kerneld while UI is connected; assert UI transitions to
  unresponsive/reconnecting within watchdog budget, `SIGCONT` returns to healthy
  or triggers clean respawn, and `SIGKILL`/exit completes within bounded time.

### K1-04 - Unresponsive daemon during cold startup blocks 30 s; generic timeout (MEDIUM, DEGRADED)

**Repro (cold DB, stop kerneld during indexing):**

```bash
ROOT=/tmp/opencode/catsweep-k1-17-ui-startup-sigstop-30s-1797501560835
# Do NOT copy caps.db: forces cold capability indexing (~1.1s normally).
export WRIGHT_CAPTURE_READY_PATH="$ROOT/shot.png"
"$U" --socket "$SOCK" --workspace "$ROOT/ws" --launcher &
# Find child kerneld immediately, then:
kill -STOP "$KPID"
# Wait for WRIGHT_LAUNCHER_READY line / UI exit.
```

**Verbatim raw excerpts:**

```text
ROOT=/tmp/opencode/catsweep-k1-17-ui-startup-sigstop-30s-1797501560835 UPID=397824
KPID=398101 t=2741ms
SIGSTOP at t=2743ms state=T sock=no tok=no
LAUNCHER_LINE_AT_MS=34709 line=WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
UI_EXIT=0 AT_MS=36754
--- ui.err ---
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k1-17-ui-startup-sigstop-30s-1797501560835/shot.png
--- runtime ---
total 0
drwxr-xr-x 2 kira0 kira0 40 ...
--- child state ---
GONE
```

OCR from startup-timeout screenshot:

```text
Timed out connecting to auto-started wright-kerneld.
OFFLINE - Click Reconnect.
default waiting for kers Ctrl+C Restart X Kill Clear
Wright MDE v4.0.0 DISCONNECTED -0 ps ...
```

**Verified source references:**

- `ui/src/main.cpp:5947-5990` - after QProcess starts, synchronous wait loop runs
  with `deadline = now + 30000ms`, calling `QCoreApplication::processEvents(...)`
  and sleeping 20-25 ms until socket+token appear or process exits.
- `ui/src/main.cpp:5991-6003` - on deadline, shows
  `Timed out connecting to auto-started wright-kerneld.` then calls `stopOwnedDaemon()`.
- `ui/src/main.cpp:12038-12043` and `12114-12118` - launcher line is printed only
  after `ensureKernelConnected(...)` returns, so the 30 s block delays readiness.
- `ui/src/main.cpp:5884-5891` - missing binary branch has its own explicit banner,
  but stopped-running child hits the generic 30 s timeout.

**CDRM requirement / tests implied:**

- Replace blocking 30 s nested-event-loop wait with a bounded asynchronous spawn
  state machine (e.g. short readiness budget, visible progress, cancel/retry),
  keeping UI event loop responsive and logging cause (process alive but no socket
  = startup stall, not network timeout).
- Add startup probe test with `SIGSTOP` during indexing: assert UI/launcher reports
  stall within budget, can cancel/retry, and cleanup leaves no socket/token.

### K1-05 - `WRIGHT_KERNELD` override ignored on missing/non-executable path (MEDIUM, BROKEN)

**Repro (missing override):**

```bash
ROOT=/tmp/opencode/catsweep-k1-19-ui-missing-override2-1797501628247
export WRIGHT_KERNELD="$ROOT/does-not-exist-kerneld"
"$U" --socket "$SOCK" --workspace "$ROOT/ws" >ui.out 2>ui.err &
# Wait for socket/token; inspect child exe and cmdline:
readlink -f /proc/$KPID/exe
```

**Verbatim raw excerpts (missing override):**

```text
ROOT=/tmp/opencode/catsweep-k1-19-ui-missing-override2-1797501628247 UPID=401157 KPID=401321
KPID_EXE=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
KPID_CMD=/mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld --socket /tmp/opencode/catsweep-k1-19-ui-missing-override2-1797501628247/runtime/wright-sde.sock
UI_EXIT=0
SHM - v4.0.0 - 224 pis pS0 - pid 401321
bash bash - 5748 -+ #1
Wright MDE v4.0.0 (Kemel va0.0) SHM- 224 is ...
```

**Repro (non-executable override, 0644 copy):**

```bash
ROOT=/tmp/opencode/catsweep-k1-10-ui-nonexec-override-1797501356622
cp .../wright-kerneld "$ROOT/nonexec-kerneld"; chmod 0644 "$ROOT/nonexec-kerneld"
export WRIGHT_KERNELD="$ROOT/nonexec-kerneld"
"$U" --socket "$SOCK" --workspace "$ROOT/ws" ...
```

**Verbatim raw excerpts (non-executable override):**

```text
-rw-r--r-- 1 kira0 kira0 9387544 ... nonexec-kerneld
ROOT=/tmp/opencode/catsweep-k1-10-ui-nonexec-override-1797501356622 UPID=390271 KPID=390375
KPID_EXE=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
KPID_CMD=/mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld --socket /tmp/opencode/catsweep-k1-10-ui-nonexec-override-1797501356622/runtime/wright-sde.sock
UI_EXIT=0 MS=5079
SHM - v4.0.0 - 4 s p50 - pid 390375
bash bash - 5748 -+ #1
```

Contrast: with **no candidate at all** (copied `wright-ui` to temp, `PATH=/usr/bin:/bin`,
`WRIGHT_KERNELD` unset, no sibling cargo tree), UI correctly fails closed:

```text
ROOT=/tmp/opencode/catsweep-k1-16-ui-truly-missing-bin-1797501540314 UPID=397296
UI_EXIT=0 MS=3840
--- runtime ---
total 0 (empty)
wright-kerneld binary not found; start daemon manually.
OFFLINE - Click Reconnect.
Wright MDE v4.0.0 DISCONNECTED -0 ps ...
```

**Verified source references:**

- `ui/src/main.cpp:5519-5540` - candidate list starts with
  `qEnvironmentVariable("WRIGHT_KERNELD")`, followed by build-tree paths and
  `QStandardPaths::findExecutable("wright-kerneld")`; loop accepts first existing
  executable and never reports that an explicitly set env override was invalid.
- Comment at `ui/src/main.cpp:5520-5523` claims `WRIGHT_KERNELD` is an explicit
  override; implementation is a preference list.

**CDRM requirement / tests implied:**

- If `WRIGHT_KERNELD` is set and non-empty, treat it as strict: either use it or
  fail closed with `WRIGHT_KERNELD not executable/not found: <path>`. Never
  silently fall back to another binary.
- Display resolved daemon path + version in Connection/About UI.
- Tests: nonexistent override, directory override, non-executable file, corrupt
  executable; each must produce offline state and never spawn build-tree daemon.
  Also test unset override fallback order and PATH lookup.

### K1-06 - Corrupt/truncated kerneld executable gives misleading timeout (MEDIUM, DEGRADED)

**Repro:**

```bash
ROOT=/tmp/opencode/catsweep-k1-09-ui-corrupt-bin-1797501339911
head -c 4096 .../wright-kerneld > "$ROOT/corrupt-kerneld"; chmod 0755 "$ROOT/corrupt-kerneld"
export WRIGHT_KERNELD="$ROOT/corrupt-kerneld"
"$U" --socket "$SOCK" --workspace "$ROOT/ws" >ui.out 2>ui.err &
```

**Verbatim raw excerpts:**

```text
-rwxr-xr-x 1 kira0 kira0 4096 ... corrupt-kerneld
ROOT=/tmp/opencode/catsweep-k1-09-ui-corrupt-bin-1797501339911 UPID=389796
UI_EXIT=0 MS=4449
--- ui.err ---
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k1-09-ui-corrupt-bin-1797501339911/shot.png
--- runtime ---
total 0
... (empty)
Timed out connecting to auto-started wright-kerneld.
OFFLINE - Click Reconnect.
default waiting for kers Ctrl+C Restart X Kill Clear
Wright MDE v4.0.0 DISCONNECTED -0 ps ...
```

The screenshot banner has no exec-format/failed-to-start reason and no daemon
stderr detail (the kernel produced none because `execve` failed before stderr).

**Verified source references:**

- `ui/src/main.cpp:5947-5955` - only `waitForStarted(2000)` failure displays
  `Failed to spawn wright-kerneld: <errorString>`.
- `ui/src/main.cpp:5941-5945` - connects `QProcess::finished`, not
  `QProcess::errorOccurred`; an `execve` failure can transition to NotRunning and
  be reported only as generic timeout at `ui/src/main.cpp:5986-6003`.

**CDRM requirement / tests implied:**

- Connect `QProcess::errorOccurred` (`FailedToStart`, `Crashed`, etc.) and include
  `errorString()` / exit status / stderr tail in banner and event log; differentiate
  exec-format failure, permission denied, missing library, and timeout.
- Test with truncated ELF, text file chmod +x without shebang, directory path,
  missing shared library, and fake binary with wrong protocol version.

### K1-07 - Startup failure leaves stale socket and bootstrap token temp (MEDIUM, GAP)

**Repro / raw excerpts from `k1_daemon_edges.sh`:**

```text
=== CASE token_path_is_directory ===
ROOT=/tmp/opencode/catsweep-k1-edge-tok_dir-1797501399432 EXIT=1
stdout:
using fresh capabilities.db (<300s, 8348 tools)
stderr:
daemon failed on /tmp/opencode/catsweep-k1-edge-tok_dir-1797501399432/runtime/wright-sde.sock: Is a directory (os error 21)
runtime d 755 100
wright-sde.sock s 600 0
wright-sde.sock.token d 755 40
wright-sde.sock.token.tmp.391464 f 600 65
```

```text
=== CASE token_path_is_symlink ===
ROOT=/tmp/opencode/catsweep-k1-edge-tok_symlink-1797501399432 EXIT=1
stdout:
using fresh capabilities.db (<300s, 8348 tools)
stderr:
daemon failed on /tmp/opencode/catsweep-k1-edge-tok_symlink-1797501399432/runtime/wright-sde.sock: refusing to overwrite symlink bootstrap token path
total 0
srw------- 1 kira0 kira0 0 ... wright-sde.sock
lrwxrwxrwx 1 kira0 kira0 74 ... wright-sde.sock.token -> .../target-marker.txt
target=K1_WE_SHOULD_NOT_TOUCH_THIS
```

Verbatim safe fail-closed edge cases from same script:

```text
=== CASE socket_path_is_directory ===
EXIT=1
daemon failed on .../runtime/wright-sde.sock: Address already in use (os error 98)
... wright-sde.sock directory 755 remains

=== CASE unwritable_runtime_dir ===
EXIT=1
daemon failed on .../runtime/wright-sde.sock: Permission denied (os error 13)
```

**Verified source references:**

- `crates/wright-kerneld/src/main.rs:15934-15964` - `write_bootstrap_token_file`:
  refuses symlink (good), removes existing token, creates temp
  `<token>.tmp.<pid>` mode 0600, writes token, then renames. If rename fails
  (token path is directory), temp is never unlinked.
- `crates/wright-kerneld/src/main.rs:15973-15980` - `serve_uds_with_stop` unlinks
  existing path with `let _ = fs::remove_file(sock_path)` and binds socket before
  token creation.
- `crates/wright-kerneld/src/main.rs:16011-16012` - `write_bootstrap_token_file(...)?`
  early-returns after socket bind, bypassing shutdown cleanup at
  `16258-16290`; socket and temp token remain on disk.

**CDRM requirement / tests implied:**

- Make daemon startup transactional: on any error after socket bind, close listener
  and unlink socket + any `.token` temp artifacts; never leave bootstrap token
  material behind. If path is symlink/directory, fail closed with explicit reason
  and do not alter target.
- Test: pre-create token path as directory, regular file, symlink, FIFO; socket
  path as directory/symlink; runtime unwritable. Assert exit non-zero, explicit
  stderr, no `.sock`/`.token.tmp.*` leftovers, and pre-existing non-token targets
  unchanged (symlink target hash unchanged).

### K1-08 - UI `SIGTERM` leaves owned daemon running (LOW, GAP)

**Repro / raw excerpt (from 5-cycle UI test):**

```bash
# After cycle 5 on temp kerneld 395053 and UI 394551:
kill -TERM 394551
```

```text
--- stopping UI (our PID 394551) with SIGTERM ---
UI_TERMED_OK
remaining temp kerneld children:
 395053 1104 Sl /mnt/kira1/build/wright-sde/cmake/../cargo/release/wright-kerneld --socket /tmp/opencode/catsweep-k1-14-ui-rapid-cycles-1797501489507/runtime/wright-sde.sock
after cleanup matching processes:
(no output)
--- runtime after cleanup ---
-rw------- 1 kira0 kira0 26985 Dec 17 17:58 wright-sde.sock.audit.jsonl
```

Direct kerneld `SIGTERM` in contrast exits 0 and cleans socket/token:
baseline run `ROOT=/tmp/opencode/catsweep-k1-02-normal-1797501143116`
(`EXIT_STATUS=0`, runtime only `.audit.jsonl`). Normal UI exit via capture/quit
also called `stopOwnedDaemon()` and left no process or runtime artifacts.

**Verified source references:**

- `ui/src/main.cpp:12128-12130` - `win.stopOwnedDaemon()` only runs after
  `app.exec()` returns normally; no Qt/Unix `SIGTERM` handler is installed in
  `main.cpp` (only arguments processed at `11861-12131`).
- `ui/src/main.cpp:5565-5591` - `stopOwnedDaemon()` terminates/kills owned QProcess
  and sweeps artifacts, but only when invoked on clean path.
- `crates/wright-kerneld/src/main.rs:133-142` - kerneld handles SIGTERM/SIGINT via
  atomic flag and cleans at `16258-16291`; it has no parent-death watchdog for UI.

**CDRM requirement / tests implied:**

- Decide and document owned-daemon lifecycle: either UI handles SIGTERM/SIGINT and
  calls `stopOwnedDaemon()`, or kerneld monitors parent death and exits/detaches
  deterministically. Add a reaper/ownership record with generation ID to prevent
  orphan duplication across UI restarts.
- Test UI SIGTERM/SIGKILL and normal close; assert no unexpected orphan, or if
  daemon persistence is intended, next UI adopts existing daemon and reports pid.

### K1-09 - Launcher prints DISCONNECTED before startup-crash auto-recovery completes (LOW, GAP)

**Repro (fresh DB, kill kerneld during cold indexing, UI `--launcher`):**

```bash
ROOT=/tmp/opencode/catsweep-k1-15b-ui-startup-kill-launcher-1797501524854
# Fresh DB (no caps.db copy); launch --launcher, wait for child kerneld, sleep 0.25, kill -KILL child.
```

**Verbatim raw excerpts:**

```text
ROOT=/tmp/opencode/catsweep-k1-15b-ui-startup-kill-launcher-1797501524854 UPID=396504
kill KPID1=396773 at t=2777ms; sock=no tok=no
LAUNCHER_READY t=2838ms line=WRIGHT_LAUNCHER_READY version=unknown platform=offscreen transport=DISCONNECTED
PING_OK t=4366ms {"elapsed_ms": 0.32, "response": {... "indexed_tools": 8348, "ok": true, ... "status": "ok", "version": "4.0.0"}}
PING_OK=1
child_now=396839
jobs={"elapsed_ms": 0.29, "response": {"jobs": [{"job_id": 1, "pid": 396918, "state": "running", "tool": "bash", "use_pty": true}], ...}}
```

Earlier capture-mode startup kill (`ROOT=/tmp/opencode/catsweep-k1-13-ui-startup-kill-1797501451727`)
showed screenshot of `Starting wright-kerneld...` / `waiting for kernel...` while
the recovery spawn was still in progress.

**Verified source references:**

- `ui/src/main.cpp:5867-6004` - initial `ensureKernelConnected(true)` can return
  false after child dies; `scheduleDaemonAutoRecovery` sets a later QTimer and
  spawns replacement asynchronously.
- `ui/src/main.cpp:12039-12043` - launcher path prints line immediately after
  initial `ensureKernelConnected(...)` returns, even if recovery timer pending.
- `ui/src/main.cpp:12114-12118` - `WRIGHT_LAUNCHER_READY` prints current
  `kernelVersion` (empty -> `unknown`) and `transportLabel` (DISCONNECTED).

**CDRM requirement / tests implied:**

- Define launcher readiness contract: `READY` only after recovery settles, or
  emit explicit `STATE=recovering` and wait/poll until final state; include
  recovery attempt count/pid.
- Test kill during startup: assert launcher never reports a misleading final
  disconnected state while auto-recovery is actively succeeding; assert final
  state and new PID/shell are observable.

### K1-10 - UI CLI `--help` ignored and auto-spawns daemon (LOW, GAP)

**Repro (isolated temp env; still one default-socket CLI invocation happened
before isolation - see note):**

```bash
ROOT=/tmp/opencode/catsweep-k1-20-ui-help-arg-1797501666473
timeout 12 "$U" --help --socket "$SOCK" >ui.out 2>ui.err
```

**Verbatim raw excerpts:**

```text
ROOT=/tmp/opencode/catsweep-k1-20-ui-help-arg-1797501666473 UI_EXIT=0 MS=4860
--- stdout ---
(empty)
--- stderr ---
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k1-20-ui-help-arg-1797501666473/shot.png
--- runtime ---
-rw------- 1 kira0 kira0 6569 Dec 17 18:01 wright-sde.sock.audit.jsonl
SHM - v4.0.0 - 4 s p50 - pid 402187
bash bash - 5748 -+ #1
```

**Verified source references:**

- `ui/src/main.cpp:11861-12131` - custom argv loop recognizes only
  `--socket`, `--capture-layout`, `--capture-settings`, `--workspace`, `--open`,
  `--kernel-pid`, `--smoke-test`, `--interactive-test`, `--launcher`; no
  `--help`/`--version`/unknown-flag rejection.

**CDRM requirement / tests implied:**

- Add proper CLI parser/help/version handling; reject unknown flags without
  constructing UI or spawning daemon; avoid CLI-only misuse touching operator
  runtime dir. Test `--help`, `-h`, `--version`, bogus flag with temp env and
  assert no `wright-kerneld` spawned and no socket/token created.

## Verified Safe / Fail-Closed Results

| Scenario | Observed result | Evidence location |
|---|---|---|
| Direct daemon clean `SIGTERM` with active shell | Exit `0`; socket and token removed; only `.audit.jsonl` remains; shell PID gone | `/tmp/opencode/catsweep-k1-02-normal-1797501143116` |
| Direct daemon `SIGKILL` with active shell + background `sleep 47` | Exit signal 137; stale `srw-------` socket + `0600` token remain; shell PID `383733` and background PID `383742` both gone (no orphans; PDEATHSIG at `build.rs:1096-1099`) | `/tmp/opencode/catsweep-k1-03-sigkill-active-1797501153621` |
| Stale regular socket + stale garbage token pre-created | Daemon unlinks/rebinds socket; replaces token `0600` 65 bytes; ping `ok`; `SIGTERM` exit `0`; stale token content not preserved | `/tmp/opencode/catsweep-k1-edge-stale_sock_tok-1797501399432` |
| Socket path is directory | Fail closed: exit `1`, explicit `Address already in use (os error 98)`, directory untouched, no token | `/tmp/opencode/catsweep-k1-edge-sock_dir-1797501399432` |
| Unwritable runtime dir | Fail closed: exit `1`, `Permission denied (os error 13)`, no artifacts | `/tmp/opencode/catsweep-k1-edge-unwritable-1797501399432` |
| Token symlink | Fail closed: exit `1`, `refusing to overwrite symlink bootstrap token path`; symlink target unchanged (`K1_WE_SHOULD_NOT_TOUCH_THIS`) | `/tmp/opencode/catsweep-k1-edge-tok_symlink-1797501399432` |
| Truly missing binary (copied UI, PATH minimal) | Fail closed with clear banner `wright-kerneld binary not found; start daemon manually.`; offline; no runtime artifacts | `/tmp/opencode/catsweep-k1-16-ui-truly-missing-bin-1797501540314` |
| UI token symlink pre-existing | One failed spawn, then UI sweep removed symlink (target unchanged) and auto-recovery spawned daemon successfully (connected SHM pid `392281`); no leftover target modification | `/tmp/opencode/catsweep-k1-12-ui-token-symlink-1797501422083` |
| UI socket directory pre-existing | Fail closed: offline after 4.8 s; banner includes `daemon failed on ... Address already in use (os error 98)`; directory intact; no leftover process | `/tmp/opencode/catsweep-k1-11-ui-sock-dir-1797501409494` |
| UI clean exit (capture quit path) | Exit `0`; owned daemon terminated; no leftover `wright-kerneld`; only `.audit.jsonl` remains | `/tmp/opencode/catsweep-k1-04-ui-baseline-1797501192533` |
| UI 5 rapid `SIGKILL` -> auto-restart cycles | Every cycle got new daemon PID and `ping` `status:ok`; UI FDs stayed `21`; old ring1 workers gone; after each recovery `job_list` was `[]` (shell loss is K1-01) | `/tmp/opencode/catsweep-k1-14-ui-rapid-cycles-1797501489507` |
| Valid audit journal across restarts | Rapid-cycle audit file grew to `26985` bytes; clean startup replays chain without error | `/tmp/opencode/catsweep-k1-14-ui-rapid-cycles-1797501489507` |

Rapid-cycle raw excerpt:

```text
LAUNCHER_READY t=2407ms line=WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM
cycle0 KPID=394649 fds=21 jobs={... "job_id": 1, "pid": 394710, ... "tool": "bash" ...}
cycle1 old=394649 new=394748 worker_pids_old=[394688,394710] worker_alive=[] ping_ok="status": "ok" fds=21 jobs={"response": {..., "jobs": [], ...}}
cycle2 old=394748 new=394826 worker_pids_old=[394762] worker_alive=[] ping_ok="status": "ok" fds=21 jobs={"response": {..., "jobs": [], ...}}
cycle5 old=394973 new=395053 worker_pids_old=[394983] worker_alive=[] ping_ok="status": "ok" fds=21 jobs={"response": {..., "jobs": [], ...}}
```

## UNVERIFIED / Not Exercised

- **Wrong/older wire-incompatible kerneld binary:** Not exercised. Only the
  authorized current release binary and UI were used for real runs; no older
  wire-incompatible binary was supplied. Malformed/truncated executable tested
  separately (K1-06).
- **SHM negotiation failure/lease-busy UDS fallback:** Not exercised in this pod.
  Code read (`ui/src/kernel_client.cpp:1340-1394`) shows SHM negotiation failure
  aborts connect rather than silent fallback; only `ok && !attached` continues on
  UDS. Kernel uses sealed anonymous memfd (`main.rs:16416-16424`, `--shm` ignored
  via `let _ = &shm_name`), so no named `/dev/shm` file was created by these tests.
  Mark lease-busy behavior UNVERIFIED.
- **Real anchor key compatibility:** All runs used temp `XDG_DATA_HOME`; real
  anchor key path was not read/printed. Mark UNVERIFIED.
- **Hardware/power-loss gated behavior:** Power-cut/SQLite fsync torn-write
  durability, filesystem corruption, inode/disk exhaustion (`ENOSPC`), kernel OOM
  kill/panic, TPM/HSM-sealed recovery evidence, and remote-site/failover behavior
  were not tested. Mark hardware/lab-gated UNVERIFIED.

## Consolidated CDRM Requirements Implied by K1

1. **Generation-bound reconnect reconciliation:** On daemon death/reconnect,
   increment generation, clear stale job/shell state, resync `job_list`, respawn
   desired terminal shell, cancel stale resize/read/write timers, and show new
   PID/version/job ID. Test with active shell `SIGKILL`.
2. **Audit sink fail-closed startup:** Any audit-journal attach/validation error
   must abort startup before serving RPCs; UI must show integrity failure; add
   explicit forensic quarantine/rotate path. Test corrupt/truncated/foreign-MAC/
   directory/symlink/unwritable journals.
3. **Liveness watchdog and pressure state:** Heartbeat/liveness deadline for SHM
   and UDS; transition UI to `UNRESPONSIVE`/`RECONNECTING` instead of showing
   healthy `SHM`; bounded shutdown escalation to `SIGKILL` for stopped child.
4. **Bounded asynchronous startup:** Replace 30 s nested-event-loop startup wait
   with cancellable state machine and accurate cause reporting (starting vs
   starting-stalled vs failed). Test `SIGSTOP` during indexing.
5. **Strict binary resolution:** `WRIGHT_KERNELD` set => use exact path or fail
   closed with resolved path/error; never fallback silently. Connect
   `QProcess::errorOccurred` and surface `errorString`/exit/stderr. Test missing,
   non-exec, corrupt, wrong ABI.
6. **Transactional artifact publication and cleanup:** Publish socket/token only
   after all startup validation succeeds; on failure close listener, unlink socket
   and temp token, preserve non-token targets, and never leave bootstrap token
   material. Test token/socket path types and unwritable runtime.
7. **Owned-daemon lifecycle and launcher contract:** Handle UI `SIGTERM`/SIGINT
   (or deterministic daemon parent-death/adoption); launcher states must be
   unambiguous (`ready` only after recovery or explicit `recovering` with
   retries/PID).
8. **CLI validation:** Reject unknown flags/`--help`/`--version` without UI
   startup or daemon spawn.

## Appendix - Temp Roots / Receipts

- Direct daemon baseline: `/tmp/opencode/catsweep-k1-02-normal-1797501143116`
- Direct SIGKILL active shell: `/tmp/opencode/catsweep-k1-03-sigkill-active-1797501153621`
- UI baseline: `/tmp/opencode/catsweep-k1-04-ui-baseline-1797501192533`
- UI SIGKILL recovery terminal failure: `/tmp/opencode/catsweep-k1-05b-ui-sigkill-recovery-1797501233215`
- Direct SIGSTOP: `/tmp/opencode/catsweep-k1-06-sigstop-direct-1797501252210`
- UI SIGSTOP screenshot: `/tmp/opencode/catsweep-k1-07-ui-sigstop-1797501260030`
- UI SIGSTOP exit-delay: `/tmp/opencode/catsweep-k1-07b-ui-sigstop-1797501304122`
- UI missing override: `/tmp/opencode/catsweep-k1-19-ui-missing-override2-1797501628247`
- UI non-exec override: `/tmp/opencode/catsweep-k1-10-ui-nonexec-override-1797501356622`
- UI corrupt binary: `/tmp/opencode/catsweep-k1-09-ui-corrupt-bin-1797501339911`
- UI socket dir: `/tmp/opencode/catsweep-k1-11-ui-sock-dir-1797501409494`
- UI token symlink: `/tmp/opencode/catsweep-k1-12-ui-token-symlink-1797501422083`
- UI startup kill (capture): `/tmp/opencode/catsweep-k1-13-ui-startup-kill-1797501451727`
- UI startup kill (launcher): `/tmp/opencode/catsweep-k1-15b-ui-startup-kill-launcher-1797501524854`
- UI truly missing binary: `/tmp/opencode/catsweep-k1-16-ui-truly-missing-bin-1797501540314`
- UI startup SIGSTOP 30s: `/tmp/opencode/catsweep-k1-17-ui-startup-sigstop-30s-1797501560835`
- UI corrupt audit: `/tmp/opencode/catsweep-k1-18-ui-corrupt-audit-1797501613817`
- UI `--help` ignored: `/tmp/opencode/catsweep-k1-20-ui-help-arg-1797501666473`
- UI early recovery with clean shell: `/tmp/opencode/catsweep-k1-21-ui-early-kill-banner-1797501692291`
- Direct edge matrix output: `/tmp/opencode/catsweep-k1-edges-receipt.txt`
