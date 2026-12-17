---
title: "Pod K6 — Concurrency & Race Catastrophe Sweep (Wright MDE)"
status: complete
audit_date: "2026-12-17"
pod: "K6"
scope: "RPC workers, UI async callbacks, PTY, docking/layout, workspace scans, reconnects"
mode: "sandboxed fault injection only; no source edits"
---

# 06 — Concurrency / Race Catastrophe Sweep (Pod K6)

## 1. Scope and safety boundary

- Target repo: `/home/kira0/wright-sde` (read-only for this pod; no source edits, no repo builds, no Git writes).
- Existing binaries probed: `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`, `/mnt/kira1/build/wright-sde/cmake/wright-ui`, `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test`.
- All live probes used dedicated temp sandboxes under `/tmp/opencode/catsweep-k6-*` with temp `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, temp socket/db/workspace, and temp daemon token read into memory only (never printed).
- No source tree or real runtime socket/config/data was touched. Compilation of test clients/harnesses wrote only under `/tmp/opencode`; the UI harness links the already-built `wright-ui` object files with only its `main` symbol renamed in a copy.
- Every spawned process was stopped; final check found no remaining processes from `catsweep-k6-*`.

## 2. Method

### 2.1 Reproducible scripts (owned by Pod K6)

All under `docs/swarm/catastrophe/scripts/`:

| Script | Purpose |
|---|---|
| `k6_common.py` | Isolated `wright-kerneld` sandbox + raw UDS MessagePack RPC client (4-byte BE length + msgpack map). |
| `k6_probe1_storm.py` | P1: 180 mixed same-socket pipelined RPCs + 4 sockets x 60 concurrent RPCs (fast/heavy lanes, ping, flight recorder, index, ledger). |
| `k6_probe2_disconnect.py` | P2: disconnect after in-flight RPC/job spawn, SHM lease fd-reuse race, SIGKILL under load + restart, SIGTERM cleanup, child-job cleanup. |
| `k6_probe2_ipc_async.py` + `k6_ipc_async.cpp` + `k6_build_ipc_async.sh` | P2: real `WrightKernelClient` async receiver destruction, `cancelAllAsyncRpc`, SHM timeout + follow-up ping. |
| `k6_probe3_pty.py` | P3: ordered PTY write/resize sequence, pipelined resize storm, output flood + resize. |
| `k6_probe3_order.py` | P3: 5 rounds of 120 same-socket pipelined `job_write` frames to non-PTY `cat`. |
| `k6_probe4_ui.py` + `k6_ui_harness.cpp` + `k6_build_ui_harness.sh` | P4/P6: offscreen UI harness for dock restore/reset freeze, workspace switch storm, daemon SIGKILL reconnect/shell state. |
| `k6_probe5_workspace.py` | P5: `watch_workspace` payload contract, `index_workspace_graph` + `reindex_cancel`, concurrent same-root index single-flight. |

### 2.2 Commands executed

```bash
python3 docs/swarm/catastrophe/scripts/k6_probe1_storm.py
python3 docs/swarm/catastrophe/scripts/k6_probe2_disconnect.py
bash    docs/swarm/catastrophe/scripts/k6_build_ipc_async.sh
python3 docs/swarm/catastrophe/scripts/k6_probe2_ipc_async.py
python3 docs/swarm/catastrophe/scripts/k6_probe3_order.py
python3 docs/swarm/catastrophe/scripts/k6_probe3_pty.py
bash    docs/swarm/catastrophe/scripts/k6_build_ui_harness.sh
python3 docs/swarm/catastrophe/scripts/k6_probe4_ui.py dock 20
python3 docs/swarm/catastrophe/scripts/k6_probe4_ui.py workspace 45
python3 docs/swarm/catastrophe/scripts/k6_probe4_ui.py reconnect 90
python3 docs/swarm/catastrophe/scripts/k6_probe5_workspace.py
```

Baseline existing tests were also run in an isolated `HOME/XDG_RUNTIME_DIR` with `QT_QPA_PLATFORM=offscreen`:

```bash
wright-terminal-test   -> rc=0  "ALL FLUID/KITTY TESTS PASSED"
wright-dock-test       -> rc=0  "PASS dock-header-overflow: ..."
wright-swarm-test      -> rc=0  "ALL SWARM FRONTIER TESTS PASSED"
```

### 2.3 Evidence tiers used below

- **VERIFIED (run)** — direct stdout/stderr from a live temp daemon/client/harness in this session.
- **VERIFIED (read)** — direct inspection of current source lines.
- **DERIVED** — logical consequence of verified run/read facts.
- **UNVERIFIED** — attempted or reasoned but not directly demonstrated; stated explicitly.

## 3. Findings table

| ID | Area | Severity | Status | Finding | Evidence |
|---|---|---|---|---|---|
| K6-01 | UI reconnect / PTY | High | **BROKEN** | After owned daemon SIGKILL auto-recovery, UI connects and pings new daemon, but terminal stays bound to stale `activeJobId=1` with `shellActive=1`; no new shell spawns, typed commands are dropped (`job 1` not found), `jobList=0`. Repeated recovery reproduces. | §4.1; `ui/src/main.cpp:5593,5855`; `ui/src/sde_docks.cpp:3245`; `ui/src/wright_window.hpp:1017` |
| K6-02 | Dock/layout | High | **BROKEN** | Repeated layout restore/preset/reset freezes the UI thread inside `restoreLayoutJson` (Qt layout height-for-width/style propagation while reparenting panels). 3/3 dock-harness runs froze on iteration 1; `resetLayout()` loop froze at iteration 2 or 9. | §4.2; `ui/src/wright_docking.cpp:925,2173,2236,2273` |
| K6-03 | RPC SHM lease | High | **BROKEN** | Disconnect-after-`negotiate_shm` leaves a lease keyed to a recycled numeric fd; subsequent unrelated client gets `shm_lease_busy`. 3/3 focused rounds; closing the unrelated connection cleared it. | §4.3; `crates/wright-kerneld/src/main.rs:961-997,16180,16237` |
| K6-04 | Explorer watch | Medium | **BROKEN** | UI async index sends `watch_workspace` with `workspace_root`; daemon requires `repo_root` or `path`, returns error, and UI callback is `nullptr`, so inotify workspace watch is never installed. | §4.4; `ui/src/sde_docks.cpp:943-946`; `crates/wright-kerneld/src/main.rs:2828-2833` |
| K6-05 | PTY `job_write` ordering | Medium | **DEGRADED** | Pipelined same-socket `job_write` frames are reordered by the 2 fast-lane workers: 5/5 rounds out of order (up to 103 inversions); no byte loss for small writes. UI's single-outstanding pump masks its own terminal; kernel API/other clients not ordered. | §4.5; `crates/wright-kerneld/src/supervisor.rs:788-840`; `crates/wright-kerneld/src/main.rs:15841-15880` |
| K6-06 | Async client cancellation | Medium | **GAP** | `cancelAllAsyncRpc()` drops queued tasks without invoking their callbacks (39/40 queued dropped, only 1 running callback seen). Receiver state machines (`PtyWritePump::inFlight_`, `pollInFlight_`) depend on callbacks and can latch until another state reset. | §4.6; `ui/src/kernel_client.cpp:2256-2269`; `ui/src/sde_docks.cpp:367,3562` |
| K6-07 | Supervisor fd lifetime | High (latent) | **GAP** | `write_job`/`resize_pty` read a numeric fd under `jobs` lock, unlock, then call `write`/`ioctl`; `cancel_job` can close/recycle that fd concurrently. Source race verified by read; dynamic exploit NOT observed in 50 attempts (UNVERIFIED exploit). | §4.7; `crates/wright-kerneld/src/supervisor.rs:788-860,917` |
| K6-08 | Disconnect cleanup | Medium | **GAP** | Requests accepted from a connection are executed after disconnect; `job_spawn` + close creates live orphan jobs (`bash`, `sleep`) until daemon shutdown; side-effect RPCs also apply after close. Daemon shutdown does kill child jobs. | §4.8; `crates/wright-kerneld/src/main.rs:16160-16190,16230-16240`; `supervisor.rs` |
| K6-09 | Workspace scan latency | Low/Medium | **DEGRADED** | `populateDirectoryTreeAsync()` synchronously joins the previous scan thread on the UI thread; 24 rapid switches on an 1800-file workspace produced max switch call 103 ms and max event-loop gap 139 ms (>32 ms UI stall gate). Stale scan callbacks themselves are correctly generation-guarded. | §4.9; `ui/src/sde_docks.cpp:1207-1212,1104` |
| K6-10 | SHM lane/HOL | Low | **DEGRADED** | Single SHM worker runs `dispatch_rpc_isolated` inline; a timed-out heavy SHM request (1 ms timeout) blocked the follow-up ping for 179 ms until stale work finished. SHM stayed attached and the later ping was 0 ms (framing recovered). | §4.10; `crates/wright-kerneld/src/main.rs:15422-15499` |
| K6-V1 | RPC storm | — | **FAIL_CLOSED_OK** | 180 pipelined same-socket mixed RPCs and 4x60 concurrent RPCs: 0 missing, 0 mismatched request IDs, backpressure returned `BUSY_BACKPRESSURE`, daemon alive, stderr empty. | §5.1 |
| K6-V2 | SHM timeout framing | — | **FAIL_CLOSED_OK** | `SHM_TIMEOUT` then follow-up ping succeeded (179 ms, then 0 ms); no foreign/misaligned frame; SHM remained attached. Receiver deleted during async RPC: callback count 0; ping ok. | §5.2 |
| K6-V3 | Index cancellation / single-flight | — | **FAIL_CLOSED_OK** | `reindex_cancel` cancelled 3/3 in-flight index requests (`CANCELLED`); 4 concurrent same-root indexes yielded 1 ok + 3 `CANCELLED`; ping/nhop query still ok. | §5.3 |
| K6-V4 | Explorer switch stale guard | — | **FAIL_CLOSED_OK** | 24 rapid workspace switches ended with `rootIsB=1`, `files=25`, `stalePathFromOtherWs=0`; only A/B graph results delivered. | §5.4 |
| K6-V5 | Daemon kill/restart | — | **FAIL_CLOSED_OK** | Loaded clients saw EOF; restart same socket 92.2 ms; old token `POLICY_BLOCKED`; new token ping ok; SIGTERM removed socket/token and killed jobs; SIGKILL left no child jobs in temp cwd. Kill during initial UI auto-spawn auto-recovered via retry timer. | §5.5 |
| K6-V6 | PTY ordered/flood/collapse | — | **FAIL_CLOSED_OK** | Ordered 12 write/resize sequence: all markers present, final `stty size` matched expected; 40 resize+write flood no errors; dock collapse/resize-only 12 cycles completed; corrupt layouts rejected 5/5 without panel loss. | §5.6 |
| K6-U1 | Wayland vs offscreen UI freeze | — | **UNVERIFIED** | All UI probes ran `QT_QPA_PLATFORM=offscreen`; native Wayland freeze behavior not tested. | §6 |
| K6-U2 | Supervisor fd TOCTOU exploit | — | **UNVERIFIED** | Dynamic injection attempt did not produce foreign bytes after cancel (50 attempts); source race remains. | §6 |
| K6-U3 | Long reconnect loops (>2) / slot SHM peer binding | — | **UNVERIFIED** | Two daemon kills measured; >2 cycles and slot-based `bind_peer_identity` stale-fd impact not dynamically probed. | §6 |

## 4. Detailed findings

### 4.1 K6-01 — Daemon recovery leaves the terminal bound to a dead job (BROKEN, High)

**VERIFIED (run).** `k6_probe4_ui.py reconnect 90` runs `k6_ui_harness reconnect`: construct `WrightMainWindow`, `ensureKernelConnected(true)` (auto-spawns temp daemon), wait for shell, run a pre-kill command (`echo K6_PRE_RECONNECT_OK`), SIGKILL owned daemon pid, pump the UI event loop, verify auto recovery, then dispatch `echo K6_POST_RECOVER_OK` and inspect `jobList()`.

Verbatim stderr from `/tmp/opencode/catsweep-k6-ui-reconnect.err` (final run):

```text
RECONNECT initial pid1=436119 connected=1 shellActive=1 activeJob=1 hasWake=1 polling=0 threads=5 fds=10 status='bash · 94x8 · #1'
RECONNECT pre_command_seen=1 consoleLen=203
RECONNECT after_kill recovered=1 ms=647 pid2=436151 connected=1 ping_ok=1 shellActive=1 activeJob=1 hasWake=1 polling=0 status='PTY Resize Error: job or tool not found: job 1'
RECONNECT post_attempt seen=0 reads=3 shellActive=1 activeJob=1 status='PTY input dropped (not retried to avoid duplicate execution): job or tool not found: job 1' status_prev='PTY Resize Error: job or tool not found: job 1' jobList_ok=1 jobs=0 consoleLen=203
RECONNECT second_kill recovered=1 pid4=436254 threads=7 fds=22 shellActive=1 activeJob=1 status='PTY Resize Error: job or tool not found: job 1'
RECONNECT final stopped threads=7 fds=15
```

**VERIFIED (run) kill during initial connect** (`/tmp/opencode/catsweep-k6-chaos2.out`): killing the temp kerneld while the initial `ensureKernelConnected(true)` was still retrying produced:

```text
RECONNECT initial_connect_failed banner='Timed out connecting to auto-started wright-kerneld.' reconnecting=0
RECONNECT initial_after_wait autoRecovered=1 connected=1 pid=439367 banner='Kernel recovered and reconnected cleanly (pid=439367).'
```

Transport recovery works (including auto-retry after an initial kill), and there was no permanent Offline state in these two kill cycles; however the terminal stays stale after every recovery.

**Source proof (VERIFIED read):**
- `ui/src/main.cpp:5855-5862` (`connectKernel`): only calls `ptyCtrl_->scheduleInteractiveShellStart()` when `!ptyCtrl_->isShellActive()`.
- `ui/src/wright_window.hpp:1017`: `isShellActive()` is `shellMode_ && jobRunning_ && activeJobId_ > 0` (stale booleans are never cleared on daemon disconnect/recovery).
- `ui/src/sde_docks.cpp:3245-3247` (`scheduleInteractiveShellStart`): returns early if `isShellActive()`.
- `ui/src/main.cpp:5593-5648` (`scheduleDaemonAutoRecovery`): cancels async RPCs, disconnects socket, clears token, and retries `ensureKernelConnected(true)`, but does not reset `ptyCtrl_` job/wake/pump state or detach `wakeNotifier_`.
- `ui/src/sde_docks.cpp:3527-3570` (`onWakeFdActivated`/`drainJobAndCheckExit`): old `wakeFd_` is an eventfd duplicate from the dead daemon; no new writer exists, so it never fires; `hasEventWake=1` is misleading. On reconnect, `pendingResize` timer sends `job_resize` for old job 1 and produces the observed `PTY Resize Error`.

**Impact:** Core P0 terminal is dead after daemon crash/recovery even though the rest of the UI reconnects. The existing H5 smoke test only checks `kernelClient().isConnected()` and `ping` after SIGKILL (`ui/src/main.cpp:9600-9625`), so this regression is not covered.

**CDRM requirement:** On kernel instance/token change, invalidate every remote handle (job IDs, wake eventfds, async generations) before allowing `isShellActive()` to gate shell start; reset `TerminalDiagnosticsController` state and re-arm a new shell. Add a test asserting new shell job `echo` works after daemon SIGKILL/recovery.

---

### 4.2 K6-02 — Repeated layout restore/preset/reset freezes the UI thread (BROKEN, High)

**VERIFIED (run).** `python3 docs/swarm/catastrophe/scripts/k6_probe4_ui.py dock 20` runs `k6_ui_harness dock`: create window, reject 5 malformed layouts, run 12 collapse/show-hide/resize cycles (passes), then loop resize + `applyLayoutPreset` + collapse/restore + save + two consecutive `restoreLayoutJson` calls with an internal 6 s watchdog. Three consecutive runs produced the same freeze with exit code 124:

```text
DOCK initial groups=4 panels=24 jsonBytes=4040 squeezedGroups=0
DOCK corrupt_rejected=5/5 panels=24
DOCK collapse_resize_12_ok panels=24 groups=4
DOCK iter 0 restore1
DOCK iter 0 restore2
DOCK iter 0 process
DOCK iter 0 done panels=24 squeezedGroups=0
DOCK iter 1 restore1
K6_WATCHDOG_HANG dock event loop frozen at iteration 1
```

Runner summary: `rc=124 elapsed=8.53`; repeated 3/3 runs stopped at iteration 1. A separate temp variant calling `win.resetLayout()` in an event loop (`/tmp/opencode/k6_docktest reset_loop`, deterministic 10-iteration loop) printed up to `reset i 9 begin` and did not complete 10 resets in a 20 s `timeout` (exit 124); in another run it hung at `reset i 2 begin`.

GDB interruption of the hung `k6_ui_harness dock` process (`/tmp/opencode/k6_gdb_ui_dock2.out`, frame excerpt, symbols from installed Qt):

```text
Thread 1 (Thread 0x7ffff3f95f80 (LWP 436758) "k6_ui_harness"):
#0  0x00007ffff5e59ee4 in QByteArray::resize(long long) () from /usr/lib/libQt6Core.so.6
#1  0x00007ffff5eafadb in QUtf8::convertFromUnicode(QStringView) () from /usr/lib/libQt6Core.so.6
#2  0x00007ffff5e9b364 in QString::toUtf8_helper(QString const&) () from /usr/lib/libQt6Core.so.6
#3  0x00007ffff6b4a607 in QTextEngine::shapeTextWithHarfbuzzNG(...) from /usr/lib/libQt6Gui.so.6
#6  0x00007ffff6964e2d in ?? () from /usr/lib/libQt6Gui.so.6
#8  0x00007ffff78d086f in ?? () from /usr/lib/libQt6Widgets.so.6
#9  0x00007ffff78d0bf1 in QLabel::heightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#10 0x00007ffff7743369 in QWidgetItem::minimumHeightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#11 0x00007ffff7713c06 in QBoxLayout::heightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#12 0x00007ffff7713ab6 in QBoxLayout::heightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#13 0x00007ffff7739861 in QLayout::totalHeightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#14 0x00007ffff773c396 in QStackedLayout::heightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#15 0x00007ffff7739861 in QLayout::totalHeightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
#16 0x00007ffff79aee6a in QTabWidget::heightForWidth(int) const () from /usr/lib/libQt6Widgets.so.6
...
#21 0x00007ffff795b7ff in QScrollArea::setWidget(QWidget*) () from /usr/lib/libQt6Widgets.so.6
#22 0x0000555555801b1b in wright::dock::DockTabGroup::addPanel(wright::dock::DockPanel const&, bool) ()
#23 0x00005555558102cb in std::_Function_handler<...>::_M_invoke(...)
...
#28 0x000055555580abbc in wright::dock::DockWorkspaceHost::restoreLayoutJson(QByteArray const&) ()
```

An earlier gdb capture of the same class of freeze showed the process spinning in Qt style inheritance (`QWidgetPrivate::inheritStyle` / `setStyleHelper`) inside `restoreLayoutJson` after repeated restores (`/tmp/opencode/k6_gdb3.out`). The process is CPU-busy on the single UI thread (observed ~89% CPU, `Rl`), so this is a freeze, not an idle deadlock.

**Source anchors (VERIFIED read):**
- `ui/src/wright_docking.cpp:2173-2510` (`restoreLayoutJson`): drains every panel widget (`2236-2255`), schedules old root/floating/scroll widgets for `deleteLater` (`2261-2275`, `997-1007`, `2392`, `2435`), then recursively builds a new tree and reparents all 24 panels via fresh `QScrollArea`s.
- `ui/src/wright_docking.cpp:899-926` (`DockTabGroup::addPanel`): `scroll->setWidget(panel.widget)` and `stack_->addWidget(scroll)` during tree build; panel widgets contain deep layouts (`QTabWidget`/`QTreeView`/etc. — 1831 child widgets measured initially), which triggers Qt's nested height-for-width/style propagation path shown in the stack.
- Pure collapse/resize (no restore) passed 12/12 cycles; malformed snapshots are correctly rejected (`5/5`), so the hang is tied to repeated full-tree restore/reparent cycles, not collapse geometry alone.

**Impact:** A user clicking Reset Default Layout / switching presets repeatedly can hard-freeze the UI (no recovery without killing the process). The existing `wright-dock-test` only tests header overflow across resize passes and passes, so this is uncovered.

**CDRM requirement:** Make layout restore single-flight/reentrancy-guarded, bound or reject restore during pending deleteLater swaps, defer/rebuild widgets without triggering unbounded layout recomputation, and keep a last-known-good layout with timeout/watchdog fallback; add an automated watchdog test that applies preset/reset N times and fails on non-completion or stall.

---

### 4.3 K6-03 — SHM lease is keyed by raw fd and survives connection teardown (BROKEN, High)

**VERIFIED (run).** `k6_probe2_disconnect.py` focused SHM sequence (`/tmp/opencode/catsweep-k6-probe2.out`):

```json
"shm_lease_race": [
  {"C_attached": false, "C_ok": false, "C_reason": "shm_lease_busy", "C_transport": null, "round": 0},
  {"C_attached": false, "C_ok": false, "C_reason": "shm_lease_busy", "C_transport": null, "round": 1},
  {"C_attached": false, "C_ok": false, "C_reason": "shm_lease_busy", "C_transport": null, "round": 2},
  {"attached": true, "ok": true, "post_all_closed": true, "reason": null}
]
```

Sequence per round: client A sends `negotiate_shm` and immediately closes before reading the response; client B connects, sends `ping`, and stays alive; client C then calls `negotiate_shm` and receives `ok=false, reason=shm_lease_busy`. After B and C close, a fresh client Z succeeds (`attached=true`).

**Source proof (VERIFIED read):**
- `crates/wright-kerneld/src/main.rs:16180`: each queued `RpcTask` stores raw numeric `caller_fd: c.fd`; `16186-16187` enqueue to fast/heavy lanes before the main loop can observe EOF.
- `crates/wright-kerneld/src/main.rs:16230-16240`: when the client is removed, main loop calls `shared.release_shm_lease_for_fd(c.fd)` and drops the `ClientConn` (closing the fd). A worker task already queued can run afterwards and call `dispatch_rpc` with the stale fd.
- `crates/wright-kerneld/src/main.rs:961-975` (`acquire_shm_lease`): keyed solely on `RawFd`; `Some(fd)` sets `lease.owner_fd = Some(fd)` or errors `"shm_lease_busy"` if a different fd asks.
- `crates/wright-kerneld/src/main.rs:977-997` (`release_shm_lease_for_fd`): releases only when a later connection's fd equals `owner_fd`. In the observed sequence, the next connection B is assigned the recycled fd number, so the lease is held invisibly by B (which never negotiated SHM); C (different fd) is blocked until B closes.
- Slot-based negotiation has the same stale-fd pattern for `SO_PEERCRED`/`bind_peer_identity` (`crates/wright-kerneld/src/main.rs:2680-2720`), source-verified but not dynamically exercised here.

**Impact:** One disconnect during negotiation can leave the shared SHM arena leased to an unrelated live connection until it closes, forcing other clients to fall back to UDS (`shm_lease_busy`) and violating the SHM latency path. If the unrelated connection is long-lived (main UI), new windows/panels may never attach SHM.

**CDRM requirement:** Bind SHM lease to connection identity/generation (uid + monotonic connection generation) and release it on connection teardown regardless of worker queue timing; validate connection generation/ownership inside worker handlers instead of using a raw fd after the connection can be dropped; add regression test sending `negotiate_shm` then closing under repeated fresh clients (zero `shm_lease_busy` for uninvolved clients).

---

### 4.4 K6-04 — `watch_workspace` UI request shape never matches daemon contract (BROKEN, Medium)

**VERIFIED (run).** `k6_probe5_workspace.py` sent both shapes to a temp daemon:

```json
"watch_workspace_contract": {
  "client_payload_repo_root": {"error": null, "ignore_rules": 0, "ok": true, "watched_dirs": 3},
  "ui_payload_workspace_root": {"code": null, "error": "missing 'repo_root' or 'path'", "ok": false}
}
```

**Source proof (VERIFIED read):**
- `ui/src/sde_docks.cpp:943-946` (`WorkspacePanel::startAsyncGraphIndex`) builds `watch_workspace` with `workspace_root`.
- `crates/wright-kerneld/src/main.rs:2828-2833` (`"watch_workspace"`) only accepts `repo_root` or `path`.
- The UI enqueues that request with callback `nullptr` (`ui/src/sde_docks.cpp:947`), so the `missing 'repo_root' or 'path'` error is silently discarded.
- `WrightMainWindow::setWorkspaceRoot` calls `workspacePanel_->setWorkspaceRootAsync` (`ui/src/main.cpp:6056`), so normal workspace opens take this async path.

**DERIVED impact:** In normal async workspace opens, the daemon inotify watcher is never attached to the workspace root; filesystem changes won't drive `fs_generation`/watch invalidations for that root until another path (e.g., `open_buffer`/`watch_path`) adds watches. `kernelClient().watchWorkspace()` (which uses `repo_root`) works in isolation (`uiWatch_ok=1` in workspace harness), confirming the field-name mismatch rather than a permission/runtime failure.

**CDRM requirement:** Contract-test all UI request builders against kernel argument keys; fix the payload (send `repo_root`/`path`) and surface watch failures to the user/metrics; test that after `setWorkspaceRootAsync` the daemon reports watched dirs > 0 and an inotify change increments `fs_generation`.

---

### 4.5 K6-05 — Same-socket pipelined `job_write` requests are reordered (DEGRADED, Medium)

**VERIFIED (run).** `k6_probe3_order.py`: spawn non-PTY `/usr/bin/cat`, pipeline 120 `job_write` frames on one UDS socket with unique lines `T000\n`..`T119\n`, read 120 acks, then `job_read` output and compare order. Result (`/tmp/opencode/catsweep-k6-probe3-order.out`):

```json
{
  "rounds": [
    {"round": 0, "acks": 120, "acks_all_ok": true, "written_sum": 600, "read_bytes": 600, "tokens_seen": 120, "ordered": false, "first_inversion": [97, "098", "097"], "inversions_count": 16, "sample_tokens": "000001002003004005006007008009010011"},
    {"round": 1, "acks": 120, "acks_all_ok": true, "written_sum": 600, "read_bytes": 600, "tokens_seen": 120, "ordered": false, "first_inversion": [2, "003", "002"], "inversions_count": 103, "sample_tokens": "000001003004005006007008009010011012"},
    {"round": 2, "acks": 120, "acks_all_ok": true, "written_sum": 600, "read_bytes": 600, "tokens_seen": 120, "ordered": false, "first_inversion": [9, "010", "009"], "inversions_count": 5, "sample_tokens": "000001002003004005006007008010011009"},
    {"round": 3, "acks": 120, "acks_all_ok": true, "written_sum": 600, "read_bytes": 600, "tokens_seen": 120, "ordered": false, "first_inversion": [0, "001", "000"], "inversions_count": 17, "sample_tokens": "001000002003004005006007008009010011"},
    {"round": 4, "acks": 120, "acks_all_ok": true, "written_sum": 600, "read_bytes": 600, "tokens_seen": 120, "ordered": false, "first_inversion": [19, "020", "019"], "inversions_count": 18, "sample_tokens": "000001002003004005006007008009010011"}
  ],
  "daemon_alive": true,
  "daemon_stderr_bytes": 0
}
```

In the earlier ad-hoc 120-write run the first mismatch was `(1, '002', '001')`; a 2x60000-byte pipelined write preserved A/B block order (`runs=2`), so large sequential writes are not always reordered, but ordering is not guaranteed under 2 fast workers. No lost bytes for these small lines (`written_sum == read_bytes == 600`).

**Source proof (VERIFIED read):** `classify_rpc_lane` puts `job_write` in the fast lane with 2 worker threads (`crates/wright-kerneld/src/main.rs:15649-15730,15841-15880`). `job_write` calls `Supervisor::write_job` (`supervisor.rs:788-840`) which has no per-job write mutex/sequence; two workers can dequeue consecutive requests and execute `libc::write` in a different order. The UI `PtyWritePump` deliberately keeps only one outstanding write per job (`ui/src/sde_docks.cpp:177-195,346-467`) which masks the race for a single terminal from this client, but the kernel API and any concurrent/direct client are not ordered; larger multi-write payloads can also interleave if partial writes occur.

**CDRM requirement:** Per-job serialization/ordering (hold a per-job write lock across the 200 ms retry loop, or serialize fast-lane requests per `job_id`), and a regression test asserting pipelined writes preserve order; document API ordering contract.

---

### 4.6 K6-06 — `cancelAllAsyncRpc()` silently drops queued callbacks (GAP, Medium)

**VERIFIED (run).** `k6_probe2_ipc_async.py` builds/run `k6_ipc_async` against a temp daemon. Output (`/tmp/opencode/catsweep-k6-ipcasync.out`):

```text
CONNECT ok shm=1 transport=SHM
PING0 ok=1 version=4.0.0
A_RECEIVER_DELETED calls=0 pending=0 ping_ok=1
B_CANCEL pending_before=39 pending_after=0 dropped_callbacks_seen=1 post_cancel_recovered=1 post_cancel_cb_ok=1
C_SHM_TIMEOUT first_ok=0 first_err='SHM_TIMEOUT: response timed out after 1 ms' elapsed_ms=1 followup_ping_ok=1 followup_err='' followup_ms=179 shm_attached_after=1 ping2_ok=1 ping2_err='' ping2_ms=0
DONE
```

Test A confirms receiver destruction during an in-flight async RPC is safe (callback count 0, no crash, ping remains ok). Test B enqueued 40 async `flight_record_event` requests, then immediately called `cancelAllAsyncRpc()`: `pending_before=39` (one running), `pending_after=0`, only 1 callback executed (`dropped_callbacks_seen=1`), i.e., 39 queued callbacks were silently discarded. A new async `ping` afterwards recovered normally.

**Source proof (VERIFIED read):** `ui/src/kernel_client.cpp:2256-2269` moves each worker queue into a local `dropped` deque and sets each task's `cancelFlag` (if non-null), but never invokes `task.callback` / `postAsyncCallbackToMainThread` with `CANCELLED`. Receivers such as `PtyWritePump::inFlight_` (`ui/src/sde_docks.cpp:367`) and `TerminalDiagnosticsController::pollInFlight_` (`ui/src/sde_docks.cpp:3562`) use a single-outstanding state machine whose only clear paths are callbacks (or explicit reset via job change/attach).

**Impact:** On daemon crash/reconnect or explicit cancel-all, queued UI RPCs lose completion; read/write pumps can stay latched `inFlight_`/`pollInFlight_` until a job-change/attach reset occurs. This compounds K6-01 (stale terminal state).

**CDRM requirement:** Define and implement callback completion contract for dropped tasks (deliver `CANCELLED` asynchronously to main thread, honoring receiver lifetime check), or provide receiver-side generation invalidation; test that pending count returns to 0 and all dropped receivers observe completion/cancel exactly once, and PTY pump re-arms cleanly after reconnect.

---

### 4.7 K6-07 — Supervisor `write_job`/`resize_pty` numeric fd used after lock release (GAP, High latent; exploit UNVERIFIED)

**VERIFIED (read) source race:**
- `crates/wright-kerneld/src/supervisor.rs:788-810`: `write_job` locks `jobs`, checks job state and captures `master_or_stdout_fd`/`stdin_fd`, then releases the guard.
- `crates/wright-kerneld/src/supervisor.rs:817-838`: loops `libc::write(fd, ...)` with `WouldBlock` retry/sleep up to 200 ms, using the captured numeric fd without holding the job lock or duplicating the descriptor.
- `crates/wright-kerneld/src/supervisor.rs:841-860`: `resize_pty` captures `(fd, pid)` under lock, releases it, then calls `wright_pty_resize(fd, pid, ...)`.
- `crates/wright-kerneld/src/supervisor.rs:863-923` (`cancel_job`) later acquires the lock and calls `job.close_fds()` (`917`); `JobRecord::close_fds` closes `master_or_stdout_fd`/`stdin_fd` (`supervisor.rs:263-272`). A concurrent worker in the unlocked write/ioctl window can therefore operate on a closed or recycled descriptor (fd reuse by a newly spawned job/pipe/PTY).

**Dynamic verification attempt (UNVERIFIED exploit):** two temp tests attempted to inject marker bytes from a blocked `job_write` into a newly spawned job after `job_cancel` (non-PTY `sleep` filled pipe + concurrent writer + cancel + spawn `/usr/bin/cat`): 40 sequential attempts and 50 pipelined cancel/spawn attempts produced `writer_written=0`, `foreign_hits=0`; the 200 ms writer loop retries every 1 ms and usually observes EBADF before new fd allocation. Output excerpt from `/tmp/opencode/catsweep-k6-nonptyfd.out` run: all attempts `writer_ok=true, writer_written=0, foreign_in_B=false`. This does not disprove the source race; the window is narrow and timing-sensitive. Treat dynamic exploit as UNVERIFIED.

**CDRM requirement:** Never release the job lock while using a raw fd: hold lock with `dup`'d owned fd (or duplicate under lock then write/ioctl on owned fd), and guard cancel/resize/write with job generation; add stress hook/barrier tests if possible.

---

### 4.8 K6-08 — Disconnect does not cancel accepted work; orphan jobs persist (GAP, Medium)

**VERIFIED (run).** `k6_probe2_disconnect.py` output (`/tmp/opencode/catsweep-k6-probe2.out`):

```json
"orphan_jobs_after_disconnect": [
  {"job_id": 1, "pid": 432111, "state": "running", "tool": "sleep", "use_pty": false},
  {"job_id": 2, "pid": 432112, "state": "running", "tool": "bash", "use_pty": true}
],
"flight_after_disconnect": {
  "chain_valid": true, "error": null, "events_replayed": 1, "ok": true, "run_id": "orphanrun1"
}
```

Sequence: a client sends `job_spawn` (PTY bash shell and non-PTY `sleep 30`) and closes the socket before reading responses; a later `job_list` shows both jobs running. A similar `flight_record_event` sent then closed was still recorded (`flight_replay_run` ok, 1 event, chain valid). On daemon SIGTERM both jobs and daemon exited (verified `sigterm_cleanup`: `job_alive_after_daemon_sigterm=false`, socket/token removed); on daemon SIGKILL both job PIDs were dead and no sandbox processes remained (`jobs_after_daemon_sigkill` all false, `sandbox_processes_after_sigkill=[]`).

**Source proof (VERIFIED read):** main loop queues decoded frames to worker lanes (`main.rs:16173-16188`) without tying execution to a live connection/lifespan; EOF handling (`16225-16240`) only releases SHM lease and drops connection; jobs are tracked per RBAC actor (`record_job_owner`), not per connection uid. Supervisor has `MAX_CONCURRENT_JOBS = 8` (`supervisor.rs:17`), so repeated timed-out/disconnected spawn requests can consume job slots until daemon shutdown/manual cancel.

**CDRM requirement:** Define disconnect/timeout semantics for accepted side-effecting RPCs (reject/queue-cancel if owner connection gone; reap jobs owned by dead connections after grace period; or at least report/job expiry); add test that `job_spawn` + close leaves zero running jobs after cleanup policy.

---

### 4.9 K6-09 — Rapid workspace switching blocks UI thread in scan-thread join (DEGRADED, Low/Medium)

**VERIFIED (run).** `k6_probe4_ui.py workspace 45` (`/tmp/opencode/catsweep-k6-ui-workspace.err` final):

```text
WORKSPACE initial root=/tmp/opencode/catsweep-k6-ui-workspace-1797503404711-435817-4f81/wsA files=1801 top='big_dir,src,README.md' indexing=0 idxFiles=1801
WORKSPACE final root=/tmp/opencode/catsweep-k6-ui-workspace-1797503404711-435817-4f81/wsB rootIsB=1 top='small_dir,src,README.md' files=25 stalePathFromOtherWs=0 indexing=0 indexedFiles=25 symbols=24 maxSwitchCallMs=103 maxEventGapMs=139 settleMs=474
WORKSPACE graphIndexed root=A files=1801 symbols=1800
WORKSPACE graphIndexed root=B files=25 symbols=24
WORKSPACE cancelCallMs=0 afterCancelIndexing=0 uiWatch_ok=1 err=''
```

**VERIFIED (read):** `ui/src/sde_docks.cpp:1207-1213` (`populateDirectoryTreeAsync`) joins any previous `scanThread_` synchronously on the UI thread before launching the next scan; `WorkspacePanel::setWorkspaceRootAsync` calls it (`sde_docks.cpp:894`), and `WrightMainWindow::setWorkspaceRoot` can invoke it on each switch. The observed 103 ms call / 139 ms event-loop gap exceeds the repo's 32 ms main-thread stall gate used in H3 smoke tests. Stale scan callbacks are correctly discarded by `expectedGen`/root check (`sde_docks.cpp:1104-1106`), and async graph callback filters generation + cancel flag (`958`) — hence the final state is correct (`stalePathFromOtherWs=0`, only A/B graph results delivered).

**CDRM requirement:** Avoid blocking UI joins on prior scans (generation check + cooperative cancel without synchronous join, or join on worker/after completion); test rapid workspace switches with a large tree and assert event-loop gap <= budget and final tree corresponds to last root.

---

### 4.10 K6-10 — Single SHM worker causes head-of-line blocking after timeout (DEGRADED, Low)

**VERIFIED (run).** `k6_probe2_ipc_async.py` Test C (`/tmp/opencode/catsweep-k6-ipcasync.out`):

```text
C_SHM_TIMEOUT first_ok=0 first_err='SHM_TIMEOUT: response timed out after 1 ms' elapsed_ms=1 followup_ping_ok=1 followup_err='' followup_ms=179 shm_attached_after=1 ping2_ok=1 ping2_err='' ping2_ms=0
```

A 1 ms SHM timeout on `index_workspace_graph` returned `SHM_TIMEOUT`; the next SHM `ping` waited 179 ms while the stale heavy request finished, then succeeded; a second ping was 0 ms. **VERIFIED (read):** `spawn_shm_worker` (`main.rs:15422-15529`) is a single thread that directly calls `dispatch_rpc_isolated` (`15499`) rather than the 2+2 lane workers; client timeout (`callShmRpcRaw` returns timeout without cancelling server work) means slow heavy work over SHM serializes all following SHM RPCs for that arena. No framing/foreign response corruption observed (request_id/seq recovery works), but latency isolation is lost.

**CDRM requirement:** Keep fast control responses independent of heavy SHM work (lane split/cancel/deadline propagation) and test that a timed-out heavy SHM call cannot delay a subsequent fast ping beyond the fast-path budget.

## 5. Fail-closed verified outcomes (non-findings / positives)

### 5.1 K6-V1 — Concurrent/pipelined RPC storm survived

`k6_probe1_storm.py` (`/tmp/opencode/catsweep-k6-probe1b.out`): same socket pipelined 180 mixed requests (`ping`, `compliance_status`, `flight_record_event`, `oss_kinematic_ledger_list`, `rde_list_sessions`, `index_workspace_graph`); 4 concurrent sockets each 60 mixed requests.

```json
"same_socket": {
  "mismatches": [],
  "missing": 0,
  "post_ping_ok": true,
  "received": 180,
  "sent": 180
},
"daemon_alive_after": true,
"daemon_stderr_bytes": 0
```

All four multisocket workers completed `got=60 missing=0 issues=[] post_ping_ok=true`; overload produced explicit `BUSY_BACKPRESSURE` responses carrying matching `request_id`; no panics, hangs, or misaligned responses.

### 5.2 K6-V2 — Timeout framing, SHM recovery, receiver lifetime

- `k6_probe2_ipc_async.py`: deletion of a receiver `QObject` while its async RPC was in flight yielded `calls=0 pending=0 ping_ok=1`; no crash and queue continued.
- `C_SHM_TIMEOUT` above: after `SHM_TIMEOUT`, follow-up pings succeeded with SHM still attached (`shm_attached_after=1`), 0 ms second ping; no stale/foreign response accepted.
- `k6_probe2_disconnect.py` kill under load: client errors were clean EOF (`EOFError: EOF after 0/4 bytes`), not hangs; daemon restart worked.

### 5.3 K6-V3 — Workspace index cancellation and single-flight

`k6_probe5_workspace.py` (`/tmp/opencode/catsweep-k6-probe5.out`):

```json
"index_cancel_race": [
  {"cancel_cancelled_count": 1, "cancel_ok": true, "index_code": "CANCELLED", "index_error": "CANCELLED: stale reindex generation cannot publish a graph", "index_ok": false, "request_id_match": true, "round": 0},
  {"cancel_cancelled_count": 1, "cancel_ok": true, "index_code": "CANCELLED", "index_error": "CANCELLED: stale reindex generation cannot publish a graph", "index_ok": false, "request_id_match": true, "round": 1},
  {"cancel_cancelled_count": 1, "cancel_ok": true, "index_code": "CANCELLED", "index_error": "CANCELLED: stale reindex generation cannot publish a graph", "index_ok": false, "request_id_match": true, "round": 2}
],
"same_root_index_singleflight": [
  {"client": 0, "code": "CANCELLED", "error": "CANCELLED: superseded by newer workspace reindex", "ok": false},
  {"client": 1, "code": null, "files_indexed": 1800, "ok": true},
  {"client": 2, "code": "CANCELLED", "error": "CANCELLED: stale reindex generation cannot publish a graph", "ok": false},
  {"client": 3, "code": "CANCELLED", "error": "CANCELLED: stale reindex generation cannot publish a graph", "ok": false}
],
"post_health": {"nhop_ok": true, "ping_ok": true}
```

Daemon remained alive, zero stderr, no corrupt graph query after cancel storm.

### 5.4 K6-V4 — Explorer switch generation guards

As quoted in §4.9: final root is last requested workspace, all listed files are under it (`stalePathFromOtherWs=0`), file count matches small workspace (25), only A/B graph results emitted. The concurrent stale-scan protection works; only the synchronous join causes the stall (K6-09).

### 5.5 K6-V5 — Daemon kill/restart and cleanup

`k6_probe2_disconnect.py` (`/tmp/opencode/catsweep-k6-probe2.out`):

```json
"kill_under_load": {"client_error_count": 2, "client_errors_sample": ["EOFError:EOF after 0/4 bytes", "EOFError:EOF after 0/4 bytes"], "old_pid": 432099},
"restart_after_sigkill": {
  "new_token_ping_ok": true, "new_token_status": "ok",
  "old_token_code": "POLICY_BLOCKED",
  "old_token_error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Obse",
  "old_token_ok": false, "pid": 432135, "restart_ms": 92.2
},
"jobs_after_daemon_sigkill": [
  {"alive_after_daemon_sigkill": false, "job_id": 1, "pid": 432111, "tool": "sleep"},
  {"alive_after_daemon_sigkill": false, "job_id": 2, "pid": 432112, "tool": "bash"}
],
"sigterm_cleanup": {"daemon_exited": true, "job_alive_after_daemon_sigterm": false, "job_pid": 432146, "socket_exists": false, "token_exists": false}
```

Old token is rejected fail-closed after restart; new daemon reached ready in 92 ms; SIGTERM cleans up jobs/socket/token; SIGKILL did not leave child jobs in the sandbox cwd. UI kill-during-initial-connect auto-recovery (`/tmp/opencode/catsweep-k6-chaos2.out`) also recovered connection (`autoRecovered=1 connected=1 pid=439367`), though terminal state still hit K6-01.

### 5.6 K6-V6 — PTY ordered sequence, flood, collapse/resize

- `k6_probe3_pty.py` (`/tmp/opencode/catsweep-k6-probe3.out`): ordered 12× `job_write`/`job_resize` sequence: `missing_markers=[]`, `all_writes_full=true`, `resize_errors=[]`, `observed_stty_sizes=[["21","95"]]` matching expected `[21,95]`. Pipelined 61 resize storm: `responses=61`, `all_ok=true`, final stty `[47,133]` matching last requested. Concurrent output flood (`seq 1 2000` + 40 resize/write commands): `resize_write_errors=[]`, `flood_done_seen=true`, `seq_end_seen=true`, daemon alive, clean ping, zero stderr.
- `k6_ui_harness dock` collapse/show-hide/resize-only 12 iterations: `DOCK collapse_resize_12_ok panels=24 groups=4`, no hang; corrupt layouts rejected `5/5` with `panels=24`.
- Existing `wright-dock-test`, `wright-terminal-test`, `wright-swarm-test` all rc=0 in isolated env.

## 6. Unverified / limits

- **K6-U1 (offscreen UI scope):** All UI/dock/reconnect harness runs used `QT_QPA_PLATFORM=offscreen` (same platform used by existing smoke/capture tooling). Native Wayland/desktop compositor behavior for K6-01/K6-02 is not verified; harness compiles/links the existing built UI objects, so code paths are real but platform plugin differs.
- **K6-U2 (supervisor fd race exploit):** The `write_job`/`resize_pty` fd-lifetime race in §4.7 is verified by source read; attempts to force byte injection after `job_cancel`/respawn (40 sequential + 50 concurrent attempts) did not observe nonzero post-cancel writes or foreign markers. Dynamic exploit is UNVERIFIED.
- **K6-U3 (long reconnect loops / slots):** UI reconnect was exercised through two SIGKILL cycles plus one kill-during-initial-connect cycle; thread count moved 5→7 (async worker threads created on first use) and fds 10→22→15 after stop; >2 cycles and native resource-leak measurement were not pursued to exhaustion (no exponential explosion observed in the cycles run). Slot-based SHM `bind_peer_identity` stale-fd effect (§4.3) is source-derived only and not dynamically probed.
- **Daemon under test:** probes used the prebuilt `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld` and cmake `wright-ui` objects present at sweep time; any source changes by other pods after this read would shift lines/behavior.

## 7. CDRM requirements and deterministic tests derived from findings

| Req ID | Requirement (must hold) | Linked findings | Deterministic test / acceptance gate |
|---|---|---|---|
| CDRM-R1 | Remote RPC tasks must never use a connection's raw fd after connection teardown/reuse. SHM leases must bind to connection generation/uid and be released on drop regardless of worker race. | K6-03 | 50 iterations: client A sends `negotiate_shm` then closes; live B pings; fresh C must negotiate `attached=true` every iteration (0 `shm_lease_busy` for uninvolved client); assert lease owner cleared on all disconnects. |
| CDRM-R2 | Kernel instance/token change must invalidate all remote handles (job IDs, wake fds, async generations) and state machines; terminal shell must auto-restart cleanly after daemon crash/recovery. | K6-01, K6-06 | Harness: spawn shell, run echo marker, SIGKILL owned daemon, wait reconnect ping ok, wait new shell active with new job id, run echo marker and observe output; repeat 3 cycles. No stale `PTY input dropped`/`PTY Resize Error`. |
| CDRM-R3 | Layout restore/reset/preset must be bounded, single-flight/reentrancy-safe, and never hang the UI thread; malformed layouts fail closed preserving live panels. | K6-02 | Harness with internal 2 s watchdog: 20 cycles of resize + preset (`systems_default`/`zen_focus`) + collapse + restore/save; must finish, panels=24, zero squeezed groups, no watchdog. Also `resetLayout()` 10x and corrupt layouts. |
| CDRM-R4 | UI request builders must match kernel argument contracts; watch failures must not be swallowed. | K6-04 | RPC contract test: `watch_workspace` UI payload returns ok with `watched_dirs > 0`; UI workspace open asserts watched dirs present; after modifying a workspace file, `fs_generation` increments. |
| CDRM-R5 | Per-job `job_write` must preserve order for same-connection pipelined requests and serialize concurrent writes; no cross-job fd reuse. | K6-05, K6-07 | Pipeline 120 `job_write` frames `T000..T119` to `cat`; output token order equals input 5/5 rounds. Concurrent cancel/resize/write stress with a large blocked write must never write to a new job/other fd (foreign marker absent) and must fail closed. |
| CDRM-R6 | Async client cancellation must complete every enqueued callback (e.g., `CANCELLED`) or invalidate receiver generation; no silent callback drop. | K6-06 | Client test: enqueue 40 async RPCs then `cancelAllAsyncRpc()`; assert callbacks total 40 (or explicit cancel count 40) and `pendingAsyncRpcCount() == 0`; PTY pump re-arms and writes after cancel. |
| CDRM-R7 | Disconnect/timeout must bound side-effecting work: orphan jobs/tasks from dead connections must be reaped or expired, and job slots not leak indefinitely. | K6-08 | Client sends `job_spawn` (PTY/non-PTY) and closes; after disconnect grace policy, `job_list` shows zero running jobs for that dead connection; daemon still healthy. |
| CDRM-R8 | UI thread must not synchronously join background workspace scans; rapid switches must keep event-loop gaps within the 32 ms UI stall budget. | K6-09 | Workspace harness with 1800 files, 24 switches; assert max switch call and event-loop gap <= 32 ms (or documented budget) and final tree == last workspace, zero stale paths. |
| CDRM-R9 | SHM heavy work must not head-of-line block fast control responses; timeouts should cancel/abandon server work or route heavy operations off the SHM fast path. | K6-10 | `SHM_TIMEOUT` test: send heavy SHM request with 1 ms timeout; follow-up `ping` must complete within fast-path budget (e.g., <= 10 ms measured SHM p50 SLA) and SHM condition remain valid; no misaligned frames. |
| CDRM-R10 | Regression gates must keep all §5 fail-closed properties (RPC storm request_id matching, cancel single-flight, SIGKILL restart token rejection, child cleanup, PTY ordered sequence). | K6-V1..V6 | Run `k6_probe1_storm.py`, `k6_probe2_disconnect.py`, `k6_probe3_pty.py`, `k6_probe5_workspace.py` in sandbox as part of catastrophe regression suite; assert daemon stderr zero, no missing/mismatched request IDs, zero hangs. |

## 8. Cleanup / raw artifact locations

- Raw output logs captured in `/tmp/opencode/` during this session: `catsweep-k6-probe1b.out`, `catsweep-k6-probe2.out`, `catsweep-k6-probe3.out`, `catsweep-k6-probe3-order.out`, `catsweep-k6-probe5.out`, `catsweep-k6-ipcasync.out`, `catsweep-k6-ui-{dock,workspace,reconnect}.err`, `catsweep-k6-ui-dock-final2.json`, `catsweep-k6-ui-workspace-final.txt`, `catsweep-k6-ui-reconnect-final.txt`, `catsweep-k6-chaos2.out`, `k6_gdb_ui_dock2.out`, `k6_gdb3.out`.
- All temp sandboxes are under `/tmp/opencode/catsweep-k6-*`; temp daemon/client/harness processes were stopped and verified absent after the runs.
- No repo source file was edited by Pod K6; only `docs/swarm/catastrophe/06_CONCURRENCY_RACES.md` and `docs/swarm/catastrophe/scripts/k6_*` were created.
