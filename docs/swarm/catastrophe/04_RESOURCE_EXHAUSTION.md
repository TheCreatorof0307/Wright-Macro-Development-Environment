# 04_RESOURCE_EXHAUSTION.md — Pod K4 Catastrophe Sweep (Resource Exhaustion)

- **Pod:** K4 (Resource Exhaustion)
- **Date:** 2026-12-17
- **Scope:** Wright MDE (`wright-kerneld`, `wright-ui`, `wright_terminal` widget) probed for FD, memory, file/disk, terminal/output, and oversized-input exhaustion.
- **Ownership:** Only this file and `docs/swarm/catastrophe/scripts/k4_*` were created/edited. No source edits, no builds into the shared build tree, no `rm -rf`, no secrets read/printed, no git writes, no sudo/network.
- **Sandbox rule:** Every test used a fresh temp sandbox under `/tmp/opencode/catsweep-k4-*` with temp `HOME`, `XDG_RUNTIME_DIR`, `XDG_DATA_HOME`, workspace `.wright`, socket, token, and audit log. The real runtime socket/config/data and repo `.wright` were never touched. All spawned processes ran in their own process group and were terminated at the end (`k4_process_count=0` verified after the sweep).
- **Binaries under test:** `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`, `/mnt/kira1/build/wright-sde/cmake/wright-ui`, `/mnt/kira1/build/wright-sde/cmake/wright-terminal-test` (plus a standalone `/tmp/opencode/catsweep-k4-term/k4-term-harness` compiled from `docs/swarm/catastrophe/scripts/k4_term_harness.cpp` against `ui/src/wright_terminal.cpp` and `ui/src/wright_fluid.cpp`).
- **Epistemic labels:** Findings below are **VERIFIED** when directly observed in a run/read during this session, **DERIVED** when deduced from verified code/observations, **HYPOTHESIS** only where labeled, and **UNVERIFIED** where explicitly listed.

---

## 1. Method

1. **Sandbox construction** (`docs/swarm/catastrophe/scripts/k4_common.py`):
   - Copy `data/default.premise.conf` and `data/capabilities.db` (temp copy refreshed to skip cold indexing) into `/tmp/opencode/catsweep-k4-<tag>-<pid>/data`.
   - Run `wright-kerneld --socket <sandbox>/run/wright-sde.sock --db <sandbox>/data/capabilities.db --shm <unique>` with `HOME`, `XDG_RUNTIME_DIR`, `XDG_DATA_HOME`, `TMPDIR`, `WRIGHT_SDE_DATA_DIR`, `WRIGHT_SDE_DB_PATH`, `WRIGHT_SDE_PREMISE_PATH` pointing inside the sandbox.
   - Read `session_token` from the temp `<sock>.token` file in-process and never print it.
   - Optional per-child limits in `preexec_fn`: `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `RLIMIT_AS`, `RLIMIT_CORE=0`, and optional `SIGXFSZ` ignore. Python `subprocess` restores `SIGXFSZ` to default unless the preexec explicitly ignores it; tests below separate default-signal behavior from ignored-signal error handling.
   - RPC wire format: 4-byte big-endian length + MessagePack map with `method`, `params`, `session_token`, `request_id`, decoded with Python `msgpack 1.1.2`.
2. **Terminal harness** (`docs/swarm/catastrophe/scripts/k4_term_harness.cpp`): compiled in `/tmp/opencode/catsweep-k4-term` using `/usr/lib/qt6/moc` on `ui/src/wright_terminal.hpp` and `ui/src/wright_fluid.hpp`, `clang++ -std=c++20 -O2 -fPIC` with the Qt6 include/library set from `wright-terminal-test`, running `QT_QPA_PLATFORM=offscreen`. It exercises the real `WrightTerminalWidget` code path.
3. **Bounds and cleanup:** All probes used bounded temp disk (largest single temp file: 64 MiB audit line; largest sandbox ~47 MiB), bounded total allocations on the host (max ~128 MiB extra for partial-frame test), hard timeouts on every command, and process-group cleanup. No host resource exhaustion was attempted.

---

## 2. Findings Summary

| ID | Severity | Tier | Area | Finding |
|---|---|---|---|---|
| K4-01 | High | VERIFIED | FD / accept | `accept()` on `EMFILE` breaks the loop while `poll()` remains level-triggered on the listener, burning ~91–98% of one CPU core; new RPCs time out and UI launch hangs with no output until FDs are released. Recovery works after release. |
| K4-02 | High | VERIFIED | Memory / pre-auth input | Per-connection `read_buf` is capped at 16 MiB but aggregate and client count are unbounded; 8 unauthenticated partial 12 MiB frames grew RSS +98 MiB; 8×12 MiB under `RLIMIT_AS=600 MiB` aborted kerneld (SIGABRT, `memory allocation ... failed`). |
| K4-03 | High | VERIFIED | Memory / frame | A single valid 16 MiB RPC frame under `RLIMIT_AS=550 MiB` aborted kerneld with Rust allocation failure (rc `-6`), not a fail-closed error. |
| K4-04 | Medium | VERIFIED | FD / jobs | Completed jobs retain one `wake_fd` eventfd each (up to 64 retained). FDs grow +1 per cancelled/completed job until 64 retained; under `RLIMIT_NOFILE=32` a job spawn fails with `SPAWN_FAILED` / `OS syscall error code -24` (EMFILE). |
| K4-05 | High | VERIFIED | RLIMIT_FSIZE / startup | `RLIMIT_FSIZE < 4 MiB` kills kerneld before serving (`SIGXFSZ`, rc `-25`) during the 4 MiB SHM memfd `ftruncate`; threshold verified at 4,194,303 vs 4,194,304 bytes. With SIGXFSZ ignored the daemon warns and runs without SHM. |
| K4-06 | High | VERIFIED | RLIMIT_FSIZE / runtime | At 5 MiB `RLIMIT_FSIZE`, a 200 KiB artifact upsert hit the limit: client received EOF, kerneld died with `SIGXFSZ` (rc `-25`), and on restart the 24th transaction was present (committed before death) — ambiguous lost-response outcome. |
| K4-07 | Medium | VERIFIED | DB write failure | With SIGXFSZ ignored, steady-state artifact/flight writes fail closed (`IO_ERROR: disk I/O error`) and recover cleanly; however `oss_kinematic_rebalance` returned `ok: true` alongside `ledger_error: IO_ERROR: disk I/O error` (partial failure not reflected in `ok`). |
| K4-08 | High | VERIFIED | First-write failure | A failed first sealed-DB write leaves `.wright/artifacts.db` (0 or 4,096 bytes) + lock without an anchor; every later read/write and restart fails `INTEGRITY_ERROR: database and external anchor must exist together` with no auto-repair/quarantine path. |
| K4-09 | High | VERIFIED (cause DERIVED) | Audit / disk full | Audit journal append hitting `RLIMIT_FSIZE` leaves a truncated partial JSON line (`ends_with_newline=False`); restart silently discards the attach error (`let _ =`), starts a fresh in-memory chain at `seq=1`, disables the sink, and leaves the old file untouched (no warning). At 128-byte stderr cap, the audit failure path itself produced `INTERNAL_PANIC_ISOLATED` with stderr ending mid-message. |
| K4-10 | Medium | VERIFIED | Audit growth / memory | Audit journal is unbounded: 100,000 events = 34.13 MiB (~357.9 B/event); socket+token become ready at 0.103 s but replay blocks the first RPC until 0.911 s. A 64 MiB single audit line inflated startup RSS to 70.4 MiB, silently disabled the sink, and aborted kerneld at `RLIMIT_AS=560 MiB` (`memory allocation of 67108864 bytes failed`, rc `-6`). |
| K4-11 | Medium | VERIFIED | Editor 4 MiB path / memory | Over-4 MiB read-only semantics are correct (`truncated_read_only=true`, 0-byte write refusal, unchanged file), but repeated 20 MiB `open_buffer` calls raised kerneld RSS from 29 MiB to ~95 MiB (+~66 MiB high-water plateau). `crud_create` accepts a 5 MiB file that `crud_update`/UI will then refuse to edit. |
| K4-12 | High | VERIFIED | Terminal Kitty placements | `placements_` has no count cap. 500,000 tiny Kitty placement frames (no images required) accumulated 500,000 placements, raised harness RSS from 46.4 MiB to 107.7 MiB (HWM 110.7 MiB), and made each paint 92–110 ms; alt-screen/reset clear the map but RSS stayed 111.6 MiB. |
| K4-13 | Medium | VERIFIED | Terminal image memory | Image caps bound count/bytes (6×12 MiB files kept `imageCount=4` at 48 MiB cap), but peak RSS reached 192.5 MiB in the harness (baseline 46.4 MiB). 8192×8192 PNG IHDR bomb was rejected before decode (0 images, ~21 ms, no RSS spike). |
| K4-14 | Pass | VERIFIED | Terminal output flood | 20 MiB and 100 MiB output floods, 20 MiB single-line flood, 26 MiB APC overflow, and 8 MiB Kitty reply flood all completed without crash with bounded RSS. |
| K4-15 | Pass | VERIFIED | PTY output flood | 4 / 20 / 100 MiB PTY floods kept the job ring at exactly 2 MiB, kept RSS at ~37 MiB, kept ping latency 3–7 µs, and enforced job read/write caps. |
| K4-16 | Pass | VERIFIED | RPC framing/backpressure | Exact 16 MiB frame accepted; >16 MiB frame dropped without crash; depth/truncation/trailing errors clean; lane saturation returned `BUSY_BACKPRESSURE` (32 ok/68 busy heavy, 257 ok/143 busy fast) with daemon healthy. |
| K4-17 | Medium | VERIFIED | Sessions | `rde_session_open` has no session cap: 5,000 sessions created in 1.19 s (RSS +6.7 MiB, audit +3.53 MiB) and `rde_list_sessions` returned all 5,001 entries. |

---

## 3. Detailed Findings, Raw Receipts, and Verified Source Locations

Receipt convention: code blocks quote the raw probe output. `...` inside a quoted response can come from the script's `short()` formatter (verbatim console output) or marks omitted repetitive progress/response fields; anomalies and error strings are retained. Full probe logs are under `/tmp/opencode/catsweep-k4-logs/*.log`.

### K4-01 — FD exhaustion: accept-error CPU spin, stalled RPCs, and UI launch hang (High, VERIFIED)

**Repro command:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 150 python3 k4_probe_fd.py
timeout 140 python3 k4_probe_ui.py
```

**Raw output — `k4_probe_fd.py` (low NOFILE 32/64/128; excerpt shows full structure, all three cases):**

```text
=== nofile=32 ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29416 kB', 'Threads': '8', 'fds': 15} ===
opened_connections=52 errors=0 first_err=[] fds=32 alive=True
cpu_ticks_delta_over_1s_with_exhausted_fds=91 (100 ticks = 1 CPU-second)
new_conn_ping_under_exhaustion EXC TimeoutError: timed out dt=1.502s
after_close fds=16 baseline_fds=15 alive=True rc=None
cpu_ticks_delta_0.3s_after_recovery=0
recovery_ping ok=True version=4.0.0 fd_count=16
spawn#0 ok=True code=None err=None job_id=1 job_err=None fds=18
spawn#1 ok=True code=None err=None job_id=2 job_err=None fds=20
spawn#2 ok=True code=None err=None job_id=3 job_err=None fds=22
spawn#3 ok=True code=None err=None job_id=4 job_err=None fds=24
spawn#4 ok=True code=None err=None job_id=5 job_err=None fds=26
spawn#5 ok=True code=None err=None job_id=6 job_err=None fds=28
spawn#6 ok=True code=None err=None job_id=7 job_err=None fds=30
spawn#7 ok=True code=None err=None job_id=8 job_err=None fds=32
spawn#8 ok=False code=JOB_LIMIT_REACHED err='JOB_LIMIT_REACHED: max 8 concurrent jobs' job_id=None job_err=None fds=32
spawn#9 ok=False code=JOB_LIMIT_REACHED err='JOB_LIMIT_REACHED: max 8 concurrent jobs' job_id=None job_err=None fds=32
after_spawn_cancel jobs=8 fds=24 baseline_fds=15
  leak-loop spawn#7 failed code=SPAWN_FAILED err='OS syscall error code -24'
fd_leak_check_spawn_cancel_8x before=24 after=31
conn_churn_120 fails=0 fds_before=30 fds_after=30 ping_ok=True
stderr_tail=
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-fd32-382504

=== nofile=64 ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29348 kB', 'Threads': '8', 'fds': 15} ===
opened_connections=84 errors=0 first_err=[] fds=64 alive=True
cpu_ticks_delta_over_1s_with_exhausted_fds=98 (100 ticks = 1 CPU-second)
new_conn_ping_under_exhaustion EXC TimeoutError: timed out dt=1.501s
after_close fds=16 baseline_fds=15 alive=True rc=None
cpu_ticks_delta_0.3s_after_recovery=0
recovery_ping ok=True version=4.0.0 fd_count=16
...
fd_leak_check_spawn_cancel_8x before=24 after=32
conn_churn_120 fails=0 fds_before=32 fds_after=31 ping_ok=True
stderr_tail=
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-fd64-382504

=== nofile=128 ready=True stats={'alive': True, 'rc': None, 'VmSize': '515580 kB', 'VmRSS': '29400 kB', 'Threads': '8', 'fds': 15} ===
opened_connections=148 errors=0 first_err=[] fds=104 alive=True
cpu_ticks_delta_over_1s_with_exhausted_fds=98 (100 ticks = 1 CPU-second)
new_conn_ping_under_exhaustion EXC TimeoutError: timed out dt=1.502s
after_close fds=16 baseline_fds=15 alive=True rc=None
cpu_ticks_delta_0.3s_after_recovery=0
recovery_ping ok=True version=4.0.0 fd_count=16
...
fd_leak_check_spawn_cancel_8x before=24 after=32
conn_churn_120 fails=0 fds_before=31 fds_after=31 ping_ok=True
stderr_tail=
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-fd128-382504
```

**Raw output — `k4_probe_ui.py`:**

```text
kerneld healthy ready=True stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29008 kB', 'Threads': '8', 'fds': 15}
[UI healthy] nofile=None alive_at_4.0s=True rc=-15 stdout='WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM' stderr=''
[UI ui-nofile64] nofile=64 alive_at_4.0s=True rc=-15 stdout='WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM' stderr=''
[UI ui-nofile32] nofile=32 alive_at_4.0s=True rc=-15 stdout='WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=SHM' stderr=''

kerneld low-fd ready=True stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29044 kB', 'Threads': '8', 'fds': 15}
exhausted conns=80 kerneld_stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29124 kB', 'Threads': '8', 'fds': 64}
[UI fd-exhausted] nofile=256 alive_at_6.0s=True rc=-15 stdout='' stderr=''
cpu_ticks_delta_during_ui_launch=555 wall_s=6.03
after_release stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29388 kB', 'Threads': '8', 'fds': 15}
[UI after-recovery] nofile=None alive_at_4.0s=True rc=-15 stdout='WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=UDS' stderr=''
```

**Verified source:**
- `crates/wright-kerneld/src/main.rs:16015` — `let mut clients: Vec<ClientConn> = Vec::new();` (no connection cap).
- `crates/wright-kerneld/src/main.rs:16095-16116` — accept loop; `Err(e) if WouldBlock => break`, `Err(_) => break` (line 16114) swallows `EMFILE`/`ENFILE`, leaving the level-triggered listener readable on every `poll()` (`main.rs:16057`).
- `crates/wright-kerneld/src/main.rs:16130-16136` — per-connection buffered bytes capped at `MAX_FRAME_BYTES + 4`, no aggregate cap.
- `crates/wright-kerneld/src/main.rs:16189-16206` — queue saturation returns explicit `BUSY_BACKPRESSURE`.
- `ui/src/main.cpp:5884-5916, 12039-12043` — UI `ensureKernelConnected` with `kernel.daemonAutoSpawn=false` blocks/retries before launcher prints; its synchronous connect/RPC path did not return output within 6 s while the kernel was fd-starved.

**Assessment:** Local same-UID FD exhaustion causes both a CPU spin and total RPC unavailability. Releasing FDs restores service and FD count (no permanent FD leak on connection churn: 120 connect/close cycles stayed at 30/30 or 31/31). UI low `RLIMIT_NOFILE=32/64` itself works; UI launch against an fd-starved kernel hangs silently instead of showing an explicit offline/degraded state.

---

### K4-02 / K4-03 — Memory pressure: unauthenticated partial-frame aggregate and single 16 MiB frame abort kerneld (High, VERIFIED)

**Repro commands:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 220 python3 k4_probe_mem.py
timeout 120 python3 k4_probe_mem_extra.py
```

**Raw output — `k4_probe_mem.py` (normal partial-frame buffering and AS=550 single-frame abort):**

```text
=== partial frames normal limit ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29360 kB', 'Threads': '8', 'fds': 15} ===
sent_bytes=100663296 dt=0.109s stats={'alive': True, 'rc': None, 'VmSize': '646752 kB', 'VmRSS': '127828 kB', 'Threads': '8', 'fds': 23}
ping_while_partial_buffers held ok=True dt=0.000s
after_close stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29492 kB', 'Threads': '8', 'fds': 15}

=== single huge RPC frame AS=550MiB ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29240 kB', 'Threads': '8', 'fds': 15} ===
frame_len=16777216
after_frame#0 results=#0:EXC EOFError:eof after 0/4 bytes stats={'alive': True, 'rc': None, 'VmSize': None, 'VmRSS': None, 'Threads': '2', 'fds': 0}
after_frame#1 results=#1:EXC ConnectionRefusedError:[Errno 111] Connection refused stats={'alive': True, 'rc': None, 'VmSize': None, 'VmRSS': None, 'Threads': '2', 'fds': 0}
after_frame#2 results=#2:EXC ConnectionRefusedError:[Errno 111] Connection refused stats={'alive': True, 'rc': None, 'VmSize': None, 'VmRSS': None, 'Threads': '2', 'fds': 0}
final alive={'alive': False, 'rc': -6} stderr='memory allocation of 16777098 bytes failed\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace'
```

**Raw output — startup AS / 8 partial frames / 64 MiB audit line (recorded `/tmp/opencode/catsweep-k4-logs/mem-targeted.log`; `k4_probe_mem_extra.py` reproduces the same cases with slightly different formatting):**

```text
[startup AS=150MiB] ready=True alive=True rc=None stderr=''
[startup AS=200MiB] ready=True alive=True rc=None stderr=''
[startup AS=250MiB] ready=True alive=True rc=None stderr=''
[startup AS=300MiB] ready=True alive=True rc=None stderr=''
[startup AS=350MiB] ready=True alive=True rc=None stderr=''

AS=600 8 conns ready True {'alive': True, 'rc': None, 'VmSize': '515588 kB', 'VmRSS': '29384 kB', 'Threads': '8', 'fds': 15}
send EXC at conn 6 BrokenPipeError [Errno 32] Broken pipe
final {'alive': False, 'rc': -6} stderr= 'memory allocation of 524544 bytes failed\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n'
rc -6

[audit64MiB AS=560MiB] ready= False alive= False rc= -6 stderr= 'memory allocation of 67108864 bytes failed\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n'
```

Additional raw map-inspection receipt at 150 MiB AS:

```text
150 ready True {'alive': True, 'rc': None, 'VmSize': '56932 kB', 'VmRSS': '29272 kB', 'Threads': '8', 'fds': 15}
```

(Note: the 150–350 MiB runs printed no `VmSize`/`VmRSS` in the loop; only `ready=True alive=True rc=None stderr=''`. No values were invented for those lines.)

**Raw output — large workspace (500 files) from `k4_probe_mem.py`:**

```text
=== large workspace files=500 ws=/tmp/opencode/catsweep-k4-mem-ws-399097/ws ===
ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29252 kB', 'Threads': '8', 'fds': 15}
set_workspace_root: dt=0.001s resp={'ok': True, 'recovered_transactions': 0, ...} stats={'alive': True, ... 'VmRSS': '29572 kB' ...}
watch_workspace: dt=0.002s resp={'ok': True, 'watched_dirs': 11, 'ignore_rules': 0, 'fs_generation': 1, ...} stats={'alive': True, 'VmRSS': '29684 kB' ...}
index_workspace_graph: dt=1.946s resp={'ok': True, 'files_indexed': 500, 'symbols': 500, ...} stats={'alive': True, 'VmRSS': '31756 kB', 'Threads': '9' ...}
index_workspace_graph: dt=1.720s resp={'ok': True, 'files_indexed': 500, 'symbols': 500, ...} stats={'alive': True, 'VmRSS': '32456 kB', 'Threads': '9' ...}
stderr=''
```

**Verified source:**
- `crates/wright-kerneld/src/lib.rs:440` — `MAX_FRAME_BYTES = 16 * 1024 * 1024`.
- `crates/wright-kerneld/src/main.rs:16015, 16095-16116` — unbounded client list and accept; `main.rs:16130-16136` caps read buffer per client only.
- `crates/wright-kerneld/src/main.rs:16119-16145` — each poll drains readable bytes into `c.read_buf` before authentication/transport negotiation.
- `crates/wright-kerneld/src/lib.rs:504-528, 646-736` — decode copies strings/bins into owned `MsgValue` allocations; Rust's default allocation failure path aborts the process (observed stderr `memory allocation of N bytes failed`, exit `-6`).
- `crates/wright-kerneld/src/shm_simd.rs:317-318` — SHM memfd `ftruncate(SHM_ARENA_BYTES)` with `SHM_ARENA_BYTES = 4 MiB` (`shm_simd.rs:21`).

**Assessment:** Normal-memory partial buffering returns to baseline after clients close, and ping stays responsive while 96 MiB is held. However, any local same-UID client can open many sockets and send partial frames to force kernel RSS growth without authentication; under a memory limit the daemon aborts (fails open via SIGABRT), not fail-closed. The single 16 MiB frame path also aborts under tight `RLIMIT_AS`.

---

### K4-04 — Completed-job `wake_fd` retention consumes FD budget (Medium, VERIFIED)

**Repro command:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 120 python3 k4_probe_fd_retention.py
```

**Raw output:**

```text
ready=True base_stats={'alive': True, 'rc': None, 'VmSize': '515580 kB', 'VmRSS': '29416 kB', 'Threads': '8', 'fds': 15} fd_kinds={'null': 1, 'kerneld.out': 1, 'kerneld.err': 1, 'memfd:wright-sde-shm (deleted)': 2, 'eventfd': 4, 'socket': 2, 'anon_inode:inotify': 1, 'pipe': 2, 'wright-sde.sock.audit.jsonl': 1}
baseline_with_ctl_conn=16
after_job#1 fds=17 eventfd=5 sched_fd=0 delta_vs_baseline=1
after_job#2 fds=18 eventfd=6 sched_fd=0 delta_vs_baseline=2
...
after_job#60 fds=76 eventfd=64 sched_fd=0 delta_vs_baseline=60
after_job#61 fds=77 eventfd=65 sched_fd=0 delta_vs_baseline=61
...
after_job#64 fds=80 eventfd=68 sched_fd=0 delta_vs_baseline=64
after_job#65 fds=80 eventfd=68 sched_fd=0 delta_vs_baseline=64
...
after_job#70 fds=80 eventfd=68 sched_fd=0 delta_vs_baseline=64
fd_series_first12=[17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28] last10=[77, 78, 79, 80, 80, 80, 80, 80, 80, 80] max=80
job_list_count=64 states=['cancelled']
post_retention_spawn ok=True code=None
final_stats={'alive': True, 'rc': None, 'VmSize': '515580 kB', 'VmRSS': '30672 kB', 'Threads': '8', 'fds': 79}
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-fdret-383847
```

Combined with the `nofile=32` run (K4-01): after 8 cancelled jobs, fds remained 24 vs baseline 15; subsequent 8 spawn/cancel cycles pushed fds 24→32, and the 8th cycle failed with `SPAWN_FAILED` / `OS syscall error code -24`.

**Verified source:**
- `crates/wright-kerneld/src/supervisor.rs:18-19` — `MAX_CONCURRENT_JOBS = 8`, `MAX_COMPLETED_JOBS_RETAINED = 64`.
- `crates/wright-kerneld/src/supervisor.rs:265-286` — `close_fds()` closes only `master_or_stdout_fd` and `stdin_fd`; `wake_fd` is closed only in `Drop` (or explicit `force_kill_job_immediate` path).
- `crates/wright-kerneld/src/supervisor.rs:1413-1425` — `record_completed` retains up to 64 completed `JobRecord`s, keeping their `wake_fd`s open.
- `crates/wright-kerneld/src/supervisor.rs:677-714` — each shell spawn allocates a `wake_fd` eventfd.
- `crates/wright-kerneld/src/main.rs:4408-4413` (and `4440-4508`) — `SupervisorError::Syscall(-24)` maps to `SPAWN_FAILED`.

**Assessment:** Retention is bounded at 64 FDs, but on low-FD systems (or under a cgroup/FD limit below ~80) it deterministically starves new connections and jobs with an opaque `OS syscall error code -24`. There is no FD-headroom check before keeping completed job eventfds.

---

### K4-05 — `RLIMIT_FSIZE < 4 MiB` kills kerneld at startup via SHM memfd `ftruncate` (High, VERIFIED)

**Repro command:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 240 python3 k4_probe_fsize2.py   # startup threshold case at the top + remaining cases
```

**Raw output (threshold case):**

```text
[startup threshold] fsize=4194303 ready=False alive=False rc=-25 stderr=''
[startup threshold] fsize=4194304 ready=True alive=True rc=None stderr=''
```

Additional observed warning when SIGXFSZ is ignored:

```text
WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)
```

**Verified source:**
- `crates/wright-kerneld/src/shm_simd.rs:21` — `pub const SHM_ARENA_BYTES = 4 * 1024 * 1024`.
- `crates/wright-kerneld/src/shm_simd.rs:313-318` — `memfd_create` then `ftruncate(fd, SHM_ARENA_BYTES)` (fails with `EFBIG` and raises `SIGXFSZ` when file-size limit is below the size).
- `crates/wright-kerneld/src/main.rs:133-142` — signal handlers installed only for `SIGTERM` and `SIGINT`; `SIGXFSZ` uses the default terminate action.
- `crates/wright-kerneld/src/main.rs:16417-16425` — failure to create SHM is only a stderr warning (`WARNING: ...`), leaving UDS-only operation.

**Assessment:** Any environment with `ulimit -f` below 4 MiB kills the daemon before token/socket readiness with no graceful fail-closed error; with SIGXFSZ ignored it degrades to UDS-only but still serves. Startup preflight and a SIGXFSZ policy are missing.

---

### K4-06 — Runtime `RLIMIT_FSIZE` exceedance kills kerneld mid-commit (High, VERIFIED)

**Repro command:** `timeout 240 python3 k4_probe_fsize2.py` (first artifact runtime case) and targeted repro log `/tmp/opencode/catsweep-k4-logs/fsize-art5-repro.log` from the same scenario.

**Raw output (targeted repro):**

```text
ready True {'alive': True, 'rc': None, 'VmSize': '515588 kB', 'VmRSS': '29188 kB', 'Threads': '8', 'fds': 15}
i=20 ok=True err='None' alive=True rc=None threads=8 fds=16 RSS=36340 kB
i=21 ok=True err='None' alive=True rc=None threads=8 fds=16 RSS=36340 kB
i=22 ok=True err='None' alive=True rc=None threads=8 fds=16 RSS=36340 kB
i=23 ok=True err='None' alive=True rc=None threads=8 fds=16 RSS=36340 kB
i=24 EXC EOFError: eof after 0/4 bytes alive=True rc=None threads=1 fds=0 RSS=None
post_exc new_conn EXC ConnectionRefusedError [Errno 111] Connection refused
stderr ''
files [('.wright/artifacts.anchor', 64), ('.wright/artifacts.db', 5242880), ('.wright/artifacts.db-shm', 32768), ('.wright/artifacts.db-wal', 259592), ('.wright/artifacts.lock', 0)]
rc -25
restart ready True {'alive': True, 'rc': None, 'VmSize': '515544 kB', 'VmRSS': '27532 kB', 'Threads': '8', 'fds': 15}
restart list ok True count 24 err None
restart stderr ''
sandbox /tmp/opencode/catsweep-k4-fsize-art5-repro-388778
```

**Raw output — `k4_probe_fsize2.py` runtime artifact case (summary):**

```text
=== artifact runtime SIGXFSZ fsize=5242880 ready=True ... ===
  upsert#1 ok=True rev=1 ...
  upsert#20 ok=True rev=1 ...
  upsert#24 ok=None rev=None err='None' exc='EOFError: eof after 0/4 bytes' alive=True rc=None
  summary ok_count=23 alive=True rc=None files=['.wright/artifacts.anchor:64', '.wright/artifacts.db:5242880', '.wright/artifacts.db-shm:32768', '.wright/artifacts.db-wal:259592', '.wright/artifacts.lock:0']
```

**Verified source:**
- `crates/wright-kerneld/src/maia_ir.rs:646-666` — `sealed::update` writes SQLite transaction, calls `guard.publish(intent)` before commit and `guard.publish(new_anchor)` after commit.
- `crates/wright-kerneld/src/maia_ir.rs:530-538` — `PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=256;` on write open.
- `crates/wright-kerneld/src/main.rs:133-142` — no `SIGXFSZ` handler.

**Assessment:** At the file-size ceiling, `SIGXFSZ` terminates the daemon during/after SQLite WAL/DB growth. The client sees EOF and cannot know whether the write committed; after restart, 24 artifacts are present (the 24th committed before death). The same shared sealed-store engine is used by artifacts, flight recorder, and kinematic ledger, so the default-signal crash path is demonstrated on artifacts and structurally shared, while clean-error behavior for flight/kinematic was separately verified with SIGXFSZ ignored (K4-07).

---

### K4-07 — Steady-state DB write failures under ignored SIGXFSZ: artifact/flight fail-closed; kinematic returns `ok: true` + `ledger_error` (Medium, VERIFIED)

**Repro command:** `timeout 200 python3 k4_probe_fsize3.py` and `timeout 240 python3 k4_probe_fsize2.py`.

**Raw output — kinematic (`fsize=262144`, SIGXFSZ ignored):**

```text
=== kinematic runtime EFBIG fsize=262144 ready=True ===
  progress i=200 ok_records=200 files=['.wright/oss_kinematics.anchor:64', '.wright/oss_kinematics.db:147456', '.wright/oss_kinematics.lock:0']
  progress i=400 ok_records=400 files=['.wright/oss_kinematics.anchor:64', '.wright/oss_kinematics.db:262144', '.wright/oss_kinematics.db-shm:32768', '.wright/oss_kinematics.db-wal:156592', '.wright/oss_kinematics.lock:0']
  first_ledger_error_at_call=420 ok=True ledger_error='IO_ERROR: disk I/O error' alive=True files=['.wright/oss_kinematics.anchor:192', '.wright/oss_kinematics.db:262144', '.wright/oss_kinematics.db-shm:32768', '.wright/oss_kinematics.db-wal:262144', '.wright/oss_kinematics.lock:0']
  post_error_call ok=True ledger_error='IO_ERROR: disk I/O error'
  live_list ok=True total=419 err='None' exc=None
  ok_records=419 files=['.wright/oss_kinematics.anchor:64', '.wright/oss_kinematics.db:262144', '.wright/oss_kinematics.db-shm:32768', '.wright/oss_kinematics.db-wal:262144', '.wright/oss_kinematics.lock:0']
  restart_ready=True stats={'alive': True, 'rc': None, 'VmSize': '515540 kB', 'VmRSS': '29212 kB', 'Threads': '8', 'fds': 15}
  restart_oss_kinematic_ledger_list -> {'ok': True, 'anchor_mac': '...', 'total_executions': 419, ...}
  restart_stderr=
```

**Raw output — flight checkpoint (`fsize=262144`, SIGXFSZ ignored):**

```text
=== flight checkpoint runtime EFBIG fsize=262144 ready=True ===
  seed_event ok=True err='None'
  progress saves=20 files=['.wright/flight_recorder.anchor:64', '.wright/flight_recorder.db:90112', '.wright/flight_recorder.lock:0']
  progress saves=40 files=['.wright/flight_recorder.anchor:64', '.wright/flight_recorder.db:172032', '.wright/flight_recorder.lock:0']
  progress saves=60 files=['.wright/flight_recorder.anchor:64', '.wright/flight_recorder.db:253952', '.wright/flight_recorder.lock:0']
  progress saves=80 files=['.wright/flight_recorder.anchor:64', '.wright/flight_recorder.db:262144', '.wright/flight_recorder.db-shm:32768', '.wright/flight_recorder.db-wal:222512', '.wright/flight_recorder.lock:0']
  first_error_call=84 ok=False err='IO_ERROR: disk I/O error' exc=None alive=True files=['.wright/flight_recorder.anchor:192', '.wright/flight_recorder.db:262144', '.wright/flight_recorder.db-shm:32768', '.wright/flight_recorder.db-wal:262144', '.wright/flight_recorder.lock:0']
  live_list_runs ok=True data={'ok': True, ..., 'runs': ['run-cp'], ...}
  ok_saves=83 files=['.wright/flight_recorder.anchor:64', ...]
  restart_ready=True ...
  restart_flight_list_runs -> {'ok': True, ..., 'runs': ['run-cp'], ...}
  restart_flight_replay_run -> {'ok': True, 'run_id': 'run-cp', 'events_replayed': 1, 'chain_valid': True, ...}
```

**Raw output — artifact ignored-SIGXFSZ (`fsize=524288`):**

```text
=== artifact ignored-SIGXFSZ fsize=524288 ready=True ... ===
  upsert#1 ok=True rev=1 ...
  upsert#4 ok=True rev=1 ...
  upsert#5 ok=False rev=None err='IO_ERROR: disk I/O error' alive=True files=['.wright/artifacts.anchor:192', '.wright/artifacts.db:524288', '.wright/artifacts.db-shm:32768', '.wright/artifacts.db-wal:524288', '.wright/artifacts.lock:0']
  live_after_fail_artifact_list ok=True count=4 err='None' exc=None
  restart_artifact_list -> ok True count 4 ids ['art-1','art-2','art-3','art-4']
```

**Verified source:**
- `crates/wright-kerneld/src/main.rs:14051-14088` — `oss_kinematic_rebalance` builds response with `ok: true` and only appends `ledger_error` if ledger write fails.
- `crates/wright-kerneld/src/main.rs:9621-9670` — `flight_checkpoint_save` returns `ok: false` error on failure.
- `crates/wright-kerneld/src/flight_recorder.rs:175-247, 314-337` — flight journal and checkpoint manager.
- `crates/wright-kerneld/src/oss_kinematics.rs:636-687` — kinematic ledger record path uses `journal::update`.

**Assessment:** The sealed journal/anchor transition design preserves old state on failed writes (anchor 192-byte transition self-heals to 64 bytes on next verification; restart counts equal last successful writes: artifacts 4, kinematic 419, flight event 1 chain valid). The defects are (a) `oss_kinematic_rebalance` reports `ok: true` on ledger persistence failure (clients must inspect `ledger_error`), and (b) under default SIGXFSZ the process dies instead of returning these clean errors.

---

### K4-08 — First-write failure leaves orphan sealed DB and permanent `INTEGRITY_ERROR` lockout (High, VERIFIED)

**Repro command:** `timeout 60 python3 k4_probe_partial_db.py`

**Raw output:**

```text
=== fsize=128 ready=True alive=True rc=None stderr='WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)\n' ===
  first_upsert {'ok': False, 'code': 'INTERNAL_PANIC_ISOLATED', 'error': 'worker handler panic isolated', ...} files= []
  live_list {'ok': True, 'anchor_mac': '...', 'artifacts': [], ...} files= []
  restart_ready True files_before= []
  restart_artifact_list {'ok': True, ..., 'artifacts': [], ...} files= []
  restart_artifact_upsert {'ok': True, ...} files= ['.wright/artifacts.anchor:64', '.wright/artifacts.db:20480', '.wright/artifacts.lock:0']
...
=== fsize=1024 ready=True alive=True rc=None stderr='WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)\n' ===
  first_upsert {'ok': False, 'error': 'IO_ERROR: disk I/O error', ...} files= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
  live_list {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...} files= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
  restart_ready True files_before= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
  restart_artifact_list {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...} files= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
  restart_artifact_upsert {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...} files= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
...
=== fsize=4096 ready=True alive=True rc=None stderr='WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)\n' ===
  first_upsert {'ok': False, 'error': 'IO_ERROR: disk I/O error', ...} files= ['.wright/artifacts.db:4096', '.wright/artifacts.db-shm:4096', '.wright/artifacts.db-wal:0', '.wright/artifacts.lock:0']
  live_list {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...}
  restart_ready True files_before= ['.wright/artifacts.db:4096', '.wright/artifacts.db-shm:4096', '.wright/artifacts.db-wal:0', '.wright/artifacts.lock:0']
  restart_artifact_list {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...}
  restart_artifact_upsert {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...}
```

**Raw output — stderr-to-`/dev/null` control at `fsize=128` (isolates artifact error from stderr-full panic):**

```text
ready True {'alive': True, 'rc': None, 'VmSize': '443880 kB', 'VmRSS': '25228 kB', 'Threads': '7', 'fds': 13}
artifact_upsert {'ok': False, 'error': 'IO_ERROR: disk I/O error', ...} files= ['.wright/artifacts.db:0', '.wright/artifacts.lock:0']
artifact_list {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...}
artifact_upsert {'ok': False, 'error': 'INTEGRITY_ERROR: database and external anchor must exist together', ...}
rc 0
```

**Verified source:**
- `crates/wright-kerneld/src/maia_ir.rs:393-402` — creates new DB file with `create_new(true)` before SQLite initialization.
- `crates/wright-kerneld/src/maia_ir.rs:468-473` — `exists` (DB file present) compared to `present(anchor_path)`; mismatch returns `INTEGRITY_ERROR: database and external anchor must exist together`.
- `crates/wright-kerneld/src/maia_ir.rs:530-538` — schema transaction commits before initial `guard.publish(&S::default().anchor(signer))`; failure between schema creation and anchor publish leaves the DB file without anchor.
- `crates/wright-kerneld/src/main.rs:15363-15394` — `dispatch_rpc_isolated` catches worker panics and returns `INTERNAL_PANIC_ISOLATED`.
- `crates/wright-kerneld/src/rbac.rs:1265-1270` — audit append failure calls `eprintln!`; when stderr is a regular file also capped by `RLIMIT_FSIZE=128`, `eprintln!` panics (`DERIVED` from observed `INTERNAL_PANIC_ISOLATED` and stderr ending mid-line `audit journal write failed; contin`; with stderr `/dev/null` the same call returns clean `IO_ERROR: disk I/O error`).

**Assessment:** A single disk-full/EFBIG failure during the first artifact DB creation permanently bricks the artifact store on that workspace: all reads and writes fail closed with `INTEGRITY_ERROR`, even after restart with no limit, and there is no quarantine/auto-repair/recovery hint. This directly threatens recovery after a disk-full catastrophe. Same sealed-store bootstrap logic applies to flight recorder and kinematic ledger stores (shared `sealed::Guard::open`).

---

### K4-09 — Audit journal partial line on EFBIG + silent restart reset; stderr-full panic (High, VERIFIED; cause DERIVED)

**Repro command:** `timeout 200 python3 k4_probe_audit.py`

**Raw output (first part; `RLIMIT_FSIZE=65536`, SIGXFSZ ignored):**

```text
=== audit under RLIMIT_FSIZE=65536 ignore_xfsz=True ready=True stats={'alive': True, 'rc': None, 'VmSize': '443888 kB', 'VmRSS': '25308 kB', 'Threads': '7', 'fds': 13} ===
startup_stderr=WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)\n
i=20 ok=False file_size=7091 stderr_has_fail=False
...
i=184 ok=False file_size=65396 stderr_has_fail=False
i=185 ok=False file_size=65536 stderr_has_fail=True
first_failed_at_call=185 file_size=65536
lines=185 ends_with_newline=False last_line_len=140 last_80=b'586ece568cc05bfe5ca2b6c78bbd8b5df4fe0c702794c0f7eef8d","session_id":"","actor_id'
stderr_tail=WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)\naudit journal write failed; continuing in memory: File too large (os error 27)\n
live_audit_log ok=True chain_valid=True policy_blocked_total=185 events=3
restart_ready=True startup_s=0.152 stats={'alive': True, 'rc': None, 'VmSize': '515620 kB', 'VmRSS': '29528 kB', 'Threads': '8', 'fds': 14}
restart_audit_log ok=True chain_valid=True policy_blocked_total=0 first_seq=1
restart_after_4_blocked_events audit_size_before=65536 after=65536 stderr_tail=''
```

**Raw output — stderr-full panic variant (`fsize=128`, stderr redirected to capped file):**

```text
ready True {'alive': True, 'rc': None, 'VmSize': '443876 kB', 'VmRSS': '23276 kB', 'Threads': '7', 'fds': 13}
artifact_upsert {'ok': False, 'code': 'INTERNAL_PANIC_ISOLATED', 'error': 'worker handler panic isolated', ...}
artifact_list {'ok': True, 'anchor_mac': '...', 'artifacts': [], ...}
stderr_full:
WARNING: failed to create sealed memfd SHM arena: SHM I/O error: File too large (os error 27)
audit journal write failed; contin
rc 0
```

**Verified source:**
- `crates/wright-kerneld/src/rbac.rs:1263-1270` — `s.file.write_all(line.as_bytes())` failure sets `*sink = None` but does not truncate a partially written line; `eprintln!` can panic when stderr write fails.
- `crates/wright-kerneld/src/rbac.rs:1115-1190` — `attach_audit_log_path` replays every line via `reader.read_line(&mut line)`; `from_journal` requires exact canonical `json_line` equality (`rbac.rs:304-327`), so a truncated final line invalidates attachment.
- `crates/wright-kerneld/src/main.rs:16013` — `let _ = shared.rbac.attach_audit_log_path(...)` discards the error; daemon starts `RbacBroker::new()` with `seq=0`, empty ring, `policy_blocked_total=0`, and no sink when replay fails.
- `crates/wright-kerneld/src/rbac.rs:2156-2196` — `audit_snapshot()` determines `persisted` from the sink; when attach fails the sink remains `None` (no health warning is emitted).

**Assessment:** Disk-full during audit append produces a partial JSON line that permanently poisons future attachment. Worse, the attach error is silently ignored at startup, so after restart the daemon appears healthy (`chain_valid=true` in memory) with a fresh `seq=1` chain, no warning on stderr for the attach failure, and no new durable audit writes (file size unchanged at 65,536 after 4 more blocked events). Audit evidence after restart is neither chained to the old file nor durable. The `eprintln!` panic path also converts a clean storage error into `INTERNAL_PANIC_ISOLATED` when stderr is constrained (e.g., merged into a file-size-limited log).

---

### K4-10 — Audit journal unbounded growth/replay and huge-line OOM abort (Medium, VERIFIED)

**Repro commands:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 200 python3 k4_probe_audit.py            # includes 10k scale + 64 MiB single line
timeout 90 python3 k4_probe_audit_scale.py       # 100k entries + restart readiness
timeout 120 python3 k4_probe_mem_extra.py        # 64 MiB audit line under RLIMIT_AS=560 MiB
```

**Raw output — 100k growth and replay:**

```text
generated=100000 dt=9.24s audit_bytes=35788895 MiB=34.13 bytes_per_event=357.9
live ok=True events=4096 chain_valid=True policy_blocked_total=100000 first_seq=95906 last_seq=100001
restart ready=True startup_s=0.102 stats={'alive': True, 'rc': None, 'VmSize': '515940 kB', 'VmRSS': '29776 kB', 'Threads': '8', 'fds': 15}
restart_audit ok=True chain_valid=True last_seq=100002 policy_blocked_total=0
restart_stderr=''
```

Targeted readiness measurement on the same copied 100k audit file (from `/tmp/opencode/catsweep-k4-logs/audit100k-restart-time.log`):

```text
src audit size 35789593
baseline spawn->token=0.103s spawn->first_ping=0.103s ping_ok=False
audit100k spawn->token=0.103s stats={'alive': True, 'rc': None, 'VmSize': '516532 kB', 'VmRSS': '30140 kB', 'Threads': '8', 'fds': 15}
audit100k spawn->connect=0.103s spawn->first_ping=0.911s ping_ok=True chain_valid_ev?=4.0.0 RSS=30852 kB
audit_log ok True chain_valid True last_seq 100003
stderr ''
```

**Raw output — 64 MiB single-line audit file (normal limits):**

```text
=== audit huge single line 64MiB ready check ===
ready=True startup_s=0.158 stats={'alive': True, 'rc': None, 'VmSize': '581124 kB', 'VmRSS': '70436 kB', 'Threads': '8', 'fds': 15} stderr=''
initial_audit_log ok=True chain_valid=True policy_blocked_total=0
after_3_events audit_size_before=67108864 after=67108864 chain_valid=True policy_blocked_total=3
```

**Raw output — 64 MiB single-line audit file under `RLIMIT_AS=560 MiB`:**

```text
[audit64MiB AS=560MiB] ready=False alive=False rc=-6 stderr='memory allocation of 67108864 bytes failed\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n'
```

**Verified source:**
- `crates/wright-kerneld/src/rbac.rs:1153` — unbounded `reader.read_line(&mut line)` during attach; no per-line or total-file size cap before replay.
- `crates/wright-kerneld/src/rbac.rs:1153-1175` — replays whole file into a 4,096-entry ring; keeps `seq`/`prev_hash` but does not restore `policy_blocked_total` (observed 0 after restart).
- `crates/wright-kerneld/src/main.rs:16013` — attach error ignored.
- `crates/wright-kerneld/src/rbac.rs:1115-1145` — audit journal append has no rotation/segment/size policy.

**Assessment:** Audit journal size and replay time scale linearly with history; socket/token readiness is published before replay completes (0.103 s vs 0.911 s first RPC for 100k entries), so a readiness probe based on token/socket existence races replay. A huge single line in a corrupted/oversized audit file causes a large temporary allocation (RSS 29→70 MiB, VmSize 515→581 MiB), silently disables audit persistence, and aborts the daemon under a 560 MiB address-space limit. The 196k-record figure mentioned in UI source comments was not reproduced; only 100k/34.13 MiB was measured.

---

### K4-11 — Over-4 MiB read-only path correct; `open_buffer` RSS high-water; `crud_create` >4 MiB inconsistency (Medium, VERIFIED)

**Repro command:** `timeout 150 python3 k4_probe_files.py` (plus `open20-mem` repro).

**Raw output — `k4_probe_files.py`:**

```text
ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29216 kB', 'Threads': '8', 'fds': 15}
rss_baseline=29216 kB
open_buffer exact4m.txt: dt=0.113s ok=True byte_len=4194304 full_byte_len=4194304 truncated_read_only=False line_count=1 spans=1 lang=txt kind=text RSS=46324 kB
open_buffer over4m.txt: dt=0.030s ok=True byte_len=4194305 full_byte_len=4194305 truncated_read_only=True line_count=1 spans=0 lang=txt kind=text RSS=54548 kB
open_buffer big5m.txt: dt=0.042s ok=True byte_len=5242880 full_byte_len=5242880 truncated_read_only=True line_count=1 spans=0 lang=txt kind=text RSS=56596 kB
open_buffer big20m.txt: dt=0.129s ok=True byte_len=16777216 full_byte_len=20971520 truncated_read_only=True line_count=1 spans=0 lang=txt kind=text RSS=56596 kB
repeat_open20m_x5 ok=True byte_len=16777216 full=20971520 RSS_before=56596 kB RSS_after=104040 kB
crud_read big5m.txt: dt=0.018s ok=True content_len=4194304 byte_len=4194304 full_byte_len=5242880 truncated_read_only=True err=None
crud_read big20m.txt: dt=0.023s ok=True content_len=4194304 byte_len=4194304 full_byte_len=20971520 truncated_read_only=True err=None
crud_update big5m: {'ok': False, 'code': 'IO_ERROR', 'error': "'big5m.txt' exceeds 4 MiB read-only cap (0 bytes written)", 'violations': [], ...}
big5m_unchanged=True size=5242880
crud_create 5MiB: dt=0.174s {'ok': True, ... 'byte_len': 5242880, ...} size_on_disk=5242880
crud_update created5m: {'ok': False, 'code': 'IO_ERROR', 'error': "'created5m.txt' exceeds 4 MiB read-only cap (0 bytes written)", ...}
open_buffer external /etc/hostname: {'ok': False, 'code': 'POLICY_BLOCKED', 'status': 'POLICY_BLOCKED', 'error': "POLICY_BLOCKED: path '/etc/hostname' escapes workspace root '...'", ...}
final_stats={'alive': True, 'rc': None, 'VmSize': '546328 kB', 'VmRSS': '120048 kB', 'Threads': '9', 'fds': 17}
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-files4m-394316
```

**Raw output — 12 repeated opens of 20 MiB file (`open20-mem.log`):**

```text
baseline ('27284 kB', '515588 kB', '8', 16)
open#1 dt=0.180s ok=True byte_len=16777216 full=20971520 stats=('27784 kB', '515588 kB', '8', 16)
open#2 dt=0.152s ok=True byte_len=16777216 full=20971520 stats=('60580 kB', '515588 kB', '8', 16)
open#3 dt=0.142s ok=True byte_len=16777216 full=20971520 stats=('93348 kB', '515588 kB', '8', 16)
open#4 dt=0.124s ok=True byte_len=16777216 full=20971520 stats=('94716 kB', '515588 kB', '8', 16)
...
open#12 dt=0.132s ok=True byte_len=16777216 full=20971520 stats=('94724 kB', '515588 kB', '8', 16)
ping {'ok': True, 'status': 'ok', ...} ('94724 kB', '515588 kB', '8', 16)
```

**Verified source:**
- `crates/wright-kerneld/src/main.rs:2886-2992` — `open_buffer` reads via `OwnedBuffer::open_bounded(path, MAX_BUFFER_READ_BYTES)`, sets `truncated_read_only = full_byte_len > MAX_EDITOR_DISPLAY_BYTES`, skips parser/cache insertion when truncated.
- `crates/wright-kerneld/src/ffi_arena.rs:165-168` — `MAX_BUFFER_READ_BYTES = 16 MiB`, `MAX_EDITOR_DISPLAY_BYTES = 4 MiB`; `ffi_arena.rs:184-215` — `uring_read_file` Vec + `Arc::from(bytes)` copy.
- `crates/wright-kerneld/src/crud.rs:27, 695-737` — `CRUD_MAX_READ_BYTES = 4 MiB`; `crud_read` truncates content and sets `truncated_read_only`.
- `crates/wright-kerneld/src/crud.rs:759-766` — `crud_update` refuses truncated file with `IO_ERROR` and `0 bytes written`.
- `crates/wright-kerneld/src/crud.rs:611-660` — `crud_create` writes provided content without a 4 MiB cap.
- `ui/src/main.cpp:1027-1032` — UI sets `truncatedReadOnly_` and `setReadOnly(true)` for over-4 MiB or over-limit files.

**Assessment:** Read-only safety over 4 MiB is correct at the kernel RPC level (4 MiB exact editable; 4 MiB+1/5 MiB/20 MiB truncated read-only; update refused with file unchanged; external path blocked). Memory: `open_buffer` of 20 MiB files plateaus kerneld RSS at ~95 MiB from 27 MiB (+~66 MiB) after 3–4 calls. `crud_create` accepts 5 MiB, then `crud_update` (and UI read-only handling) cannot edit it; create/update caps are inconsistent.

---

### K4-12 — Terminal Kitty placement map is unbounded (High, VERIFIED)

**Repro command (harness compiled as described in Section 1):**

```bash
cd /tmp/opencode/catsweep-k4-term
timeout 90 ./k4-term-harness placements 100000
timeout 90 ./k4-term-harness placements 500000
```

**Raw output — 100,000 placements:**

```text
  mem[before] rssKb=46316 hwmKb=46316 vmSizeKb=101688
  placements progress=50000 mapCount=50000 ms=241.46 rssKb=51304
  placements progress=100000 mapCount=100000 ms=399.318 rssKb=57620
PLACEMENTS count=100000 placementCount=100000 feedMs=399.323 imageCount=0
  mem[after-feed] rssKb=57620 hwmKb=58024 vmSizeKb=112796
PLACEMENTS paint1_ms=17.61 paintFrames=3
PLACEMENTS paint2_ms=12.1012 paintFrames=4
PLACEMENTS after-alt-screen placementCount=0
PLACEMENTS after-reset placementCount=0
  mem[after-reset] rssKb=58400 hwmKb=58400 vmSizeKb=113624
```

**Raw output — 500,000 placements:**

```text
  mem[before] rssKb=46360 hwmKb=46360 vmSizeKb=101688
  placements progress=50000 mapCount=50000 ms=162.446 rssKb=51348
  placements progress=100000 mapCount=100000 ms=358.713 rssKb=57664
  placements progress=150000 mapCount=150000 ms=524.869 rssKb=63920
  placements progress=200000 mapCount=200000 ms=674.166 rssKb=70168
  placements progress=250000 mapCount=250000 ms=844.955 rssKb=76416
  placements progress=300000 mapCount=300000 ms=1013.19 rssKb=82672
  placements progress=350000 mapCount=350000 ms=1186.72 rssKb=88920
  placements progress=400000 mapCount=400000 ms=1361.25 rssKb=95168
  placements progress=450000 mapCount=450000 ms=1640.86 rssKb=101424
  placements progress=500000 mapCount=500000 ms=1843.19 rssKb=107672
PLACEMENTS count=500000 placementCount=500000 feedMs=1843.2 imageCount=0
  mem[after-feed] rssKb=107672 hwmKb=110744 vmSizeKb=162844
PLACEMENTS paint1_ms=110.464 paintFrames=3
PLACEMENTS paint2_ms=91.6559 paintFrames=4
PLACEMENTS after-alt-screen placementCount=0
PLACEMENTS after-reset placementCount=0
  mem[after-reset] rssKb=111580 hwmKb=111580 vmSizeKb=166756
```

**Verified source:**
- `ui/src/wright_terminal.cpp:1461-1500` — `action == 'p'` validates only `c > 0 && r > 0`, clamps cells, and calls `upsertPlacement`; no cap on placement count.
- `ui/src/wright_terminal.cpp:1150-1166` — `upsertPlacement` inserts into `placements_` keyed by `(imageId, placementId)` regardless of whether an image exists.
- `ui/src/wright_terminal.hpp:286` — `std::map<std::pair<qint64, qint64>, ImagePlacement> placements_;` (unbounded container).
- `ui/src/wright_terminal.cpp:1920-1938` — every `paintEvent` builds `ordered` from all placements and sorts them (`O(n log n)` per frame), even if none resolve to a stored image.
- `ui/src/wright_terminal.cpp:813-816` (alt-screen entry) / `1095` (`resetTerminal`) clear placements, but ordinary screen content never does.

**Assessment:** Any untrusted process writing to the PTY can emit ~30-byte Kitty placement frames (`\x1b_Ga=p,i=999,p=<n>,c=1,r=1,q=2\x1b\\`) to grow memory linearly (~120 bytes/placement) and make every repaint progressively slower (12–17 ms at 100k; 92–110 ms at 500k; extrapolates toward multi-frame UI freezes). There is no image-count/placement-count budget in the terminal widget.

---

### K4-13 — Terminal image caps bounded, but peak RSS 192.5 MiB (Medium, VERIFIED)

**Repro command:**

```bash
cd /tmp/opencode/catsweep-k4-term
timeout 90 ./k4-term-harness kitty
```

**Raw output:**

```text
  mem[before] rssKb=46368 hwmKb=46368 vmSizeKb=101688
KITTY oversize-dim imageCount=0
KITTY png-8192-ihdr-bomb ms=21.0307 imageCount=0
  mem[after-png-bomb] rssKb=46624 hwmKb=46624 vmSizeKb=101688
KITTY raw-overflow payload imageCount=0
KITTY 12MiB image id=10 frameBytes=16777253 imageCount=1 placementCount=0
KITTY 12MiB image id=11 frameBytes=16777253 imageCount=2 placementCount=0
KITTY 12MiB image id=12 frameBytes=16777253 imageCount=3 placementCount=0
KITTY 12MiB image id=13 frameBytes=16777253 imageCount=4 placementCount=0
KITTY 12MiB image id=14 frameBytes=16777253 imageCount=4 placementCount=0
KITTY 12MiB image id=15 frameBytes=16777253 imageCount=4 placementCount=0
KITTY 6x12MiB totalMs=2613.92 imageCount=4
  mem[after-6x12MiB] rssKb=157224 hwmKb=192544 vmSizeKb=216460
KITTY reset imageCount=0 placementCount=0
  mem[after-reset] rssKb=59044 hwmKb=192544 vmSizeKb=114060
```

**Verified source:**
- `ui/src/wright_terminal.cpp:27-33` — `kMaxApcBytes=24 MiB`, `kMaxKittyImageDim=8192`, `kMaxKittyImageBytes=16 MiB`, `kMaxKittyTotalBytes=48 MiB`, `kMaxKittyImages=64`, `kMaxPlacementCells=4096`.
- `ui/src/wright_terminal.cpp:1100-1148` — LRU eviction and `storeImage` byte/dimension checks.
- `ui/src/wright_terminal.cpp:1168-1193` — base64 upload payload cap; `finalizeUpload` rejects overflow.
- `ui/src/wright_terminal.cpp:1215-1235` — PNG IHDR dimension check followed by pre-decode RGBA-size cap (`pngW*pngH*4 <= 16 MiB`), which rejects 8192×8192 before `QImage::fromData`.

**Assessment:** The configured counts/byte caps work (6th 12 MiB image evicted to keep 4; PNG IHDR bomb rejected in ~21 ms without decode; malformed oversize payload rejected). However, decoding/storing 4×12 MiB images took harness RSS from 46.4 MiB to a 192.5 MiB high-water (peak ~157 MiB live after feed; post-reset 59 MiB). Under the UI's 160 MiB smoke memory gate, a few large images could breach the memory ceiling; CDRM/UI budget should account for decode/transient headroom and possibly lower per-widget caps or stream/evict earlier.

---

### K4-14 — Terminal output/APC/reply floods are bounded (Pass, VERIFIED)

**Repro commands:**

```bash
cd /tmp/opencode/catsweep-k4-term
timeout 60 ./k4-term-harness output 20
timeout 90 ./k4-term-harness output 100
timeout 60 ./k4-term-harness single 20
timeout 60 ./k4-term-harness apc 26
timeout 60 ./k4-term-harness replies 8
timeout 30 /mnt/kira1/build/wright-sde/cmake/wright-terminal-test
```

**Raw outputs:**

```text
OUTPUT_FLOOD mib=20 bytes=20971520 feedMs=817.142 mibPerSec=24.4756 lastParseMs=0.64833 screenChars=1780 paintFrames=2
  mem[after] rssKb=49956 hwmKb=49956 vmSizeKb=104856

OUTPUT_FLOOD mib=100 bytes=104857600 feedMs=4489.06 mibPerSec=22.2764 lastParseMs=1.0171 screenChars=1877 paintFrames=2
  mem[after] rssKb=49932 hwmKb=49932 vmSizeKb=104856

SINGLE_LINE_FLOOD mib=20 feedMs=374.274 lastParseMs=23.7227 bytes=20971520
  mem[after] rssKb=50796 hwmKb=50796 vmSizeKb=105888

APC_FLOOD mib=26 feedMs=438.703 screenHasAfter=1 imageCount=0 bytesIngested=27262991
  mem[after] rssKb=47844 hwmKb=73248 vmSizeKb=102716

REPLY_FLOOD inputBytes=8388600 replyBytes=7689550 feedMs=963.784 ratio=0.916667
  mem[after] rssKb=56820 hwmKb=71856 vmSizeKb=118156

PASS frame-pacer: targetHz=60 intervalNs=16666667 callbackMs=0.000328
PASS kitty-raw-rgb: image=str(1) placement=1 redPixels=110
PASS kitty-png: images=2 placements=2 greenPixels=1216
PASS kitty-zlib: images=3
PASS kitty-delete-reset: cleanup ok
PASS fast-vt: bytes=4193376 feedMs=220.338 throughputMiBs=18.1499 lastParseMs=12.9274
PASS terminal-pacing: paintFrames=2
ALL FLUID/KITTY TESTS PASSED
```

**Verified source:** `ui/src/wright_terminal.hpp:242` (`kMaxScrollback=2000`), `ui/src/wright_terminal.cpp:27-33, 503-513, 1168-1193`; existing `wright-terminal-test` positive baseline.

**Assessment:** Output flood, scrollback, single-line, APC cap, and reply buffering stay bounded and responsive; no crash or unbounded memory growth observed. APC 26 MiB peaked at 73.2 MiB HWM (24 MiB cap + baseline) and processed the following text correctly. The reply flood ratio is ~0.92 with peak ~15 MiB extra for an 8 MiB single-call feed; UI feeds in smaller job chunks, so this is low risk.

---

### K4-15 — Kernel PTY/job output floods bounded; job read/write caps enforced (Pass, VERIFIED)

**Repro command:** `timeout 150 python3 k4_probe_pty.py`

**Raw output:**

```text
ready=True stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '28912 kB', 'Threads': '8', 'fds': 15}
shell_spawn: {'ok': True, 'job_id': 1, 'pid': 405679, 'tool': 'bash', 'tier': 0, 'sha256': '...', 'use_pty': True, ...} stats={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29332 kB', 'Threads': '8', 'fds': 18}
job_write_100KB: {'ok': False, 'error': 'invalid argument: job_write payload 100000 bytes exceeds 65536 byte cap', ...}
job_write_small: {'ok': True, 'bytes_written': 20, ...}
initial_read: {'ok': True, 'job_id': 1, 'state': 'running', ... 'data': 'echo READY_$((1+1))\r\n...READY_2\r\n...', ...}
job_read_max_4GiB_cap: ok= True data_len= 300 total_buffered= 300
PTY_FLOOD mib=4 marker=True timeout=None dt=0.098s read=2359296 max_chunk=262144 state=running stream_offset=4194812 head_offset=2097660 dropped=2097660 RSS=37084 kB VmSize=520104 kB fds=18
  ping_after_ok=True kernel_us=5
PTY_FLOOD mib=20 marker=True timeout=None dt=0.293s read=6291456 max_chunk=262144 state=running stream_offset=25166543 head_offset=23069391 dropped=23069391 RSS=37100 kB VmSize=520104 kB fds=18
  ping_after_ok=True kernel_us=7
PTY_FLOOD mib=100 marker=True timeout=None dt=1.367s read=25043079 max_chunk=262144 state=running stream_offset=130024357 head_offset=127927205 dropped=127927205 RSS=37200 kB VmSize=520104 kB fds=18
  ping_after_ok=True kernel_us=3
concurrent_started=4 stats={'alive': True, 'rc': None, 'VmSize': '525464 kB', 'VmRSS': '42412 kB', 'Threads': '8', 'fds': 26}
concurrent_after_2s stats={'alive': True, 'rc': None, 'VmSize': '528716 kB', 'VmRSS': '46516 kB', 'Threads': '8', 'fds': 26}
after_cancel stats={'alive': True, 'rc': None, 'VmSize': '528716 kB', 'VmRSS': '46588 kB', 'Threads': '8', 'fds': 21}
stderr=
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-ptyflood-405664
```

**Verified source:**
- `crates/wright-kerneld/src/supervisor.rs:18` — `MAX_JOB_RING_BYTES = 2 * 1024 * 1024`; `supervisor.rs:133-150` evicts old bytes and increments `dropped_bytes`; `head_offset` stable.
- `crates/wright-kerneld/src/supervisor.rs:112-113, 769-795` — read cap 262,144 bytes and write cap 65,536 bytes enforced.
- `crates/wright-kerneld/src/supervisor.rs:1436-1455` — per-tick drain budget 256 KiB prevents one job starving the supervisor.
- `crates/wright-kerneld/src/main.rs:4511-4546` — `job_read` returns `data`, `raw_data`, `next_offset`, `stream_offset`, `head_offset`, `dropped_bytes`.

**Assessment:** Output flooding through a real PTY stays memory-bounded (`stream_offset - head_offset = 2,097,152` exactly at 100 MiB); old bytes are dropped and reported via `dropped_bytes`; ping remains fast; 4 concurrent flooding shells keep RSS ~46.5 MiB; job read/write caps hold. Pass, with the caveat that UI must handle dropped-byte gaps/scrollback loss gracefully.

---

### K4-16 — Oversized framing, deep nesting, and lane backpressure are handled cleanly (Pass, VERIFIED)

**Repro commands:**

```bash
cd docs/swarm/catastrophe/scripts
timeout 120 python3 k4_probe_inputs.py
timeout 90 python3 k4_probe_queue.py
```

**Raw output — `k4_probe_inputs.py`:**

```text
ready=True stats={'alive': True, 'rc': None, 'VmSize': '515584 kB', 'VmRSS': '29332 kB', 'Threads': '8', 'fds': 15}
[header-16MiB+1] dt=0.000s resp="recv=b''" alive=True rc=None RSS=29396 kB VmSize=515584 kB
[stream-17MiB] dt=0.019s resp='send_stopped_at=65536 exc=BrokenPipeError' alive=True rc=None RSS=29456 kB VmSize=515584 kB
[exact-16MiB-valid-ping] dt=0.056s resp={'sent_bytes': 16777216, 'resp_keys': ['canonical_path_dirs', 'duplicate_path_dirs_skipped', 'exec_ns', 'fs_generation', 'indexed_tools', 'kernel_ns', 'kernel_us', 'ok', 'queue_wait_ns', 'raw_path_entries_skipped', 'request_id', 'status', 'unique_inodes', 'version'], 'ok': True} alive=True rc=None RSS=44296 kB VmSize=531972 kB
[15MiB-title-artifact] dt=0.042s resp={'sent_bytes': 15728881, 'resp': {'ok': False, 'error': 'INVALID_INPUT: invalid artifact metadata or content above 256 KiB', ...}} alive=True rc=None RSS=76224 kB VmSize=562700 kB
[2M-element-array-ping] dt=0.178s resp={'frame_bytes': 2000106, 'ok': True, 'status': 'ok'} alive=True rc=None RSS=50960 kB VmSize=544172 kB
[nested-array-depth-64] dt=0.000s resp={'ok': False, 'error': 'decode error: messagepack nesting depth exceeds 64', ...} alive=True ...
[nested-array-depth-65] ... same error ...
[nested-array-depth-4096] ... same error ...
[declared-4B-array-count] dt=0.000s resp={'ok': False, 'error': 'decode error: truncated messagepack frame', ...} alive=True ...
[declared-4GB-string] dt=0.001s resp={'ok': False, 'error': 'decode error: truncated messagepack frame', ...} alive=True ...
[trailing-bytes] dt=0.000s resp={'ok': False, 'error': 'decode error: trailing bytes after root value', ...} alive=True ...
[post-ping] dt=0.000s resp={'ok': True, 'status': 'ok', 'version': '4.0.0', ...} alive=True rc=None RSS=50964 kB VmSize=544172 kB
stderr_tail=
kerneld_exit=0 sandbox=/tmp/opencode/catsweep-k4-inputs-381900
```

**Raw output — `k4_probe_queue.py`:**

```text
ready True {'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '28924 kB', 'Threads': '8', 'fds': 15}
heavy_batch_100 dt=0.031s ok=32 busy=68 other={} alive={'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '29988 kB', 'Threads': '10', 'fds': 16}
fast_batch_400 dt=0.078s ok=257 busy=143 other={} alive={'alive': True, 'rc': None, 'VmSize': '515528 kB', 'VmRSS': '30356 kB', 'Threads': '8', 'fds': 16}
post_ping {'ok': True, 'status': 'ok', ...}
stderr ''
```

**Verified source:**
- `crates/wright-kerneld/src/lib.rs:440-441` — `MAX_FRAME_BYTES = 16 MiB`, `MAX_MSGPACK_DEPTH = 64`.
- `crates/wright-kerneld/src/main.rs:16145-16156` — body length > max => `eof_read=true`, `read_buf.clear()`; header declared > max handled at 16152-16155.
- `crates/wright-kerneld/src/main.rs:16208-16215` — decode errors return framed `decode error: ...` response; daemon remains healthy.
- `crates/wright-kerneld/src/main.rs:15984-15985, 16185-16206` — fast queue 256, heavy queue 32; full queue returns explicit `BUSY_BACKPRESSURE`.
- `crates/wright-kerneld/src/artifacts.rs:14` — `MAX_BYTES = 256 * 1024` artifact content cap.

**Assessment:** Framing and MessagePack error handling are clean; exact max frame accepted; >max frame dropped without crash or response (client sees EOF); huge array/string within frame decoded within bounded time (~0.18 s for 2M array); nested depth error reported at depth 64 (DERIVED from depth counting: the root map consumes one depth level, so maximum inner array nesting is 63; the 63 boundary itself was not separately run). Lane backpressure drops excess work with explicit `BUSY_BACKPRESSURE` rather than crashing. Note exact 16 MiB frame pushed RSS 29→44 MiB transiently; combined with memory pressure see K4-03.

---

### K4-17 — Unlimited session registry growth via `rde_session_open` (Medium, VERIFIED)

**Repro command:** `timeout 90 python3 k4_probe_sessions.py`

**Raw output:**

```text
ready True {'alive': True, 'rc': None, 'VmSize': '515252 kB', 'VmRSS': '28828 kB', 'Threads': '8', 'fds': 15}
progress i=1 ok=1 fails=0 dt=0.00s RSS=29240 kB VmSize=515252 kB audit_bytes=700
progress i=100 ok=100 fails=0 dt=0.02s RSS=29488 kB VmSize=515252 kB audit_bytes=70292
progress i=1000 ok=1000 fails=0 dt=0.27s RSS=31164 kB VmSize=516028 kB audit_bytes=704893
progress i=5000 ok=5000 fails=0 dt=1.19s RSS=35540 kB VmSize=517800 kB audit_bytes=3528894
session_open_5000 dt=1.19s ok=5000 fails=0 stats={'alive': True, 'rc': None, 'VmSize': '517800 kB', 'VmRSS': '35540 kB', 'Threads': '8', 'fds': 16} audit_bytes=3528894
list_sessions ok= True count= 5001 resp_sessions_len= 5001
audit_log ok= True chain_valid= True policy_blocked_total= 0 events= 2
stderr ''
```

**Verified source:**
- `crates/wright-kerneld/src/rbac.rs:1285-1505` — `open_session_authorized` / `mint_session_with_key_and_id` inserts every session and token with no count/TTL/role quota check.
- `crates/wright-kerneld/src/rbac.rs:1502-1503` — `sessions.insert(...)` and `token_index.insert(...)`.
- `crates/wright-kerneld/src/rbac.rs:2131` and `crates/wright-kerneld/src/main.rs:2528-2552` — `rde_list_sessions` materializes the entire session map into one response array.
- `crates/wright-kerneld/src/main.rs:2264-2360` — `rde_session_open` allocates session and returns it; only SHM slots are bounded at 16 (`shm_mux.rs:17`) when `request_shm=true`; non-SHM sessions are unlimited.

**Assessment:** Any caller holding a Tier2+ session (or local bootstrap token) can mint unlimited sessions; memory grows linearly (~1.3 KB/session observed over 5,000) plus an audit line per session and `rde_list_sessions` response growth. No session limit/TTL/pruning of revoked sessions was observed.

---

## 4. Verified Positive Controls / Bounded Behaviors

| Area | Observed result | Source |
|---|---|---|
| Connection churn | 120 connect/close cycles: fds stable (30→30, 31→31, 32→31), ping ok | `k4_probe_fd.py` |
| FD recovery after burst close | fds returned to 16 vs baseline 15 (control conn), ping ok, CPU 0 ticks/0.3 s after recovery | `k4_probe_fd.py` |
| Exact 4 MiB file | `open_buffer` `truncated_read_only=false`, 1 span, byte_len 4194304 | `k4_probe_files.py` |
| Over-4 MiB update | rejected `IO_ERROR ... exceeds 4 MiB read-only cap (0 bytes written)`, file SHA-256 unchanged | `k4_probe_files.py` |
| Policy confinement | external `/etc/hostname` denied `POLICY_BLOCKED: path ... escapes workspace root` | `k4_probe_files.py` |
| Sealed write rollback under EFBIG | old artifact state preserved (count 4), anchor 192-byte transition self-heals to 64 after live read/restart; kinematic 419, flight chain valid | `k4_probe_fsize2.py`, `k4_probe_fsize3.py` |
| Terminal output flood | 100 MiB at 22.3 MiB/s, RSS 46.5→49.9 MiB, screenChars bounded, paintFrames 2 | `k4_term_harness` |
| Terminal APC overflow | 26 MiB APC capped, HWM 73.2 MiB, following text rendered | `k4_term_harness` |
| Terminal image cap | 6×12 MiB images capped to 4 images (48 MiB), reset clears | `k4_term_harness` |
| Terminal PNG IHDR bomb | 8192×8192 fake PNG rejected before decode, 21 ms, no RSS spike | `k4_term_harness` |
| PTY 100 MiB flood | ring held exactly 2,097,152 bytes; RSS 37 MiB; ping 3–7 µs | `k4_probe_pty.py` |
| PTY read/write caps | 100 KB write rejected; reads capped at 262,144 | `k4_probe_pty.py` |
| RPC frame >max | closed without crash; daemon alive; recovery ping ok | `k4_probe_inputs.py` |
| Deep nesting / huge declared sizes | depth error, truncated error, trailing error; no crash | `k4_probe_inputs.py` |
| Lane saturation | heavy 32 ok / 68 BUSY, fast 257 ok / 143 BUSY, ping healthy | `k4_probe_queue.py` |
| UI low NOFILE | launcher connects with `RLIMIT_NOFILE=32` and `64`, SHM transport, version 4.0.0 | `k4_probe_ui.py` |
| UI after kernel recovery | new launcher reaches `WRIGHT_LAUNCHER_READY version=4.0.0 platform=offscreen transport=UDS` after connection release | `k4_probe_ui.py` |

---

## 5. CDRM Requirements Derived From Findings

| Requirement | Derived from | Hard requirement |
|---|---|---|
| **CDRM-R01 — Accept/FD circuit breaker** | K4-01, K4-04 | Track FD pressure and pending accept errors (`EMFILE`/`ENFILE`); never busy-spin; pause/backoff accept polling, reserve control-lane FDs, cap concurrent client connections, evict idle clients, close/recycle completed-job `wake_fd`s; emit degraded health and UI offline/banner within a bounded deadline. |
| **CDRM-R02 — Pre-auth input memory budget** | K4-02, K4-03 | Cap aggregate buffered bytes across clients (not just 16 MiB per client) before authentication; reject/close oversized partial frames with explicit error; never rely on allocator abort for memory exhaustion (fallible allocation/admission check, return `RESOURCE_EXHAUSTED`, remain alive). |
| **CDRM-R03 — File-size/disk-full fail-closed policy** | K4-05, K4-06, K4-07 | Preflight RLIMIT_FSIZE/SHM requirements; handle `SIGXFSZ` and `ENOSPC`/`EFBIG` explicitly; never die mid-commit; return explicit error and preserve unambiguous commit semantics (client can distinguish committed vs not committed; idempotency key/retry); do not report `ok:true` when ledger persistence failed. |
| **CDRM-R04 — First-store bootstrap recovery** | K4-08 | If DB creation fails before anchor publish, clean up orphan DB/WAL/lock or quarantine and rebuild; never permanently lock out a store on `INTEGRITY_ERROR: database and external anchor must exist together` without an explicit recovery path and diagnostic; deterministic recovery test for crash between schema commit and anchor publish. |
| **CDRM-R05 — Audit journal durability/recovery** | K4-09 | Append audit records atomically/with length/offset verification; on partial append, truncate to last complete record and fsync; reject partial tail with explicit health state instead of silently ignoring `attach_audit_log_path` failure; keep sequence continuity or quarantine old journal with operator-visible evidence; restore snapshot counters (`policy_blocked_total`) or report them as reset; never panic on log write failures (`eprintln!` must not panic the handler). |
| **CDRM-R06 — Audit growth and replay bounds** | K4-10 | Bound per-line size (stream/reject huge lines without OOM), segment/rotate journal, enforce total size/retention budget, publish readiness only after replay completes or expose `replaying` state; report replay duration and size in health; keep `rde_audit_log` bounded. |
| **CDRM-R07 — Terminal resource budget** | K4-12, K4-13 | Hard-cap Kitty placements (e.g., per-widget count and per-frame placement work), reject/evict oldest; budget total decoded image bytes and transient decode headroom below UI RSS gate; cap per-paint placement sort/work; add deterministic placement/PNG bomb/eviction tests. |
| **CDRM-R08 — 4 MiB editor/large-buffer memory** | K4-11 | Make create/update size policy consistent (reject creating >4 MiB or provide chunked editing explicitly); avoid 16 MiB Vec+Arc copy high-water or trim/reuse buffers; surface read-only/too-large state in UI and RPC errors with zero-write guarantee; keep kerneld RSS bounded across repeated large opens. |
| **CDRM-R09 — Session governance** | K4-17 | Cap active sessions per authority/actor, add TTL/pruning for closed/revoked sessions, bound `rde_list_sessions` response and page it; reject `LIMIT_EXCEEDED` deterministically; include session count in resource telemetry. |
| **CDRM-R10 — PTY/job ring and backpressure** | K4-15, K4-16 | Preserve 2 MiB ring and explicit `dropped_bytes`; ensure UI can resync after drops; keep read/write caps and `BUSY_BACKPRESSURE`; ensure queue saturation never blocks ping/control; measure and alert on dropped bytes and queue busy counters. |
| **CDRM-R11 — Catastrophe classification and recovery evidence** | All | Classify FD/memory/disk/audit/terminal exhaustion events, record sealed recovery evidence, enforce RTO/RPO budgets for checkpoint/failover/restore, and test failover from degraded states (fd-starved, disk-full, audit-corrupt, partial store). |

### Deterministic CDRM Tests (Must Be Added)

| Test ID | Test | Assertion / Pass criteria |
|---|---|---|
| **T-K4-01** | Low-FD kernel under connection burst (`RLIMIT_NOFILE=32`, 60 connections held) | Kernel does not busy-spin above threshold; excess accepts yield explicit error/degraded state; control-lane ping succeeds after release; no FD leak; UI surfaces offline/reconnect state within deadline. |
| **T-K4-02** | Partial-frame memory cap (8+ clients, 12 MiB partial frames under `RLIMIT_AS=600 MiB`) | Aggregate buffered bytes bounded; excess connections rejected/closed with explicit error; daemon alive and pingable; no SIGABRT/OOM abort. |
| **T-K4-03** | Single max-size frame under memory limit (`RLIMIT_AS=550 MiB`, 16 MiB frame) | Either handled within budget or explicit `RESOURCE_EXHAUSTED`; never `memory allocation ... failed` abort; client gets deterministic error. |
| **T-K4-04** | Job FD retention (70 spawn+cancel cycles at `RLIMIT_NOFILE=128` and low-FD case) | Retained job FDs bounded (e.g., ≤4) independent of completed-job count; spawn succeeds at low FD; no `-24` EMFILE errors. |
| **T-K4-05** | RLIMIT_FSIZE startup threshold (`4 MiB - 1`, `4 MiB`) | Daemon either starts UDS-only with explicit degraded health or exits with clear error code; never SIGXFSZ termination (`-25`). |
| **T-K4-06** | Runtime file-size ceiling (artifact/flight/kinematic writes at 512 KiB/5 MiB) | No SIGXFSZ death; error returned; client can determine commit outcome (or operation rejected pre-commit); after restart committed state matches acknowledged writes; `ok` never true with lost persistence. |
| **T-K4-07** | First-DB disk-full bootstrap (`fsize=1024` first artifact upsert) | Orphan DB/WAL/lock cleaned or quarantined; subsequent list/upsert recovers without manual file deletion; explicit remediation in error if unrecoverable. |
| **T-K4-08** | Audit partial-line corruption + restart | On write failure, tail truncated to last complete record; restart preserves chain and sequence or quarantines with explicit warning; new events continue persisting; audit health reports degraded, never silently fresh `seq=1` with no warning. |
| **T-K4-09** | Audit growth/replay/huge line (100k entries + 64 MiB line) | Replay readiness metric reported; per-line size cap prevents OOM; 64 MiB line rejected/quarantined without RSS blow-up or abort under 560 MiB AS; rotation/size budget enforced. |
| **T-K4-10** | Over-4 MiB open/create/update/read-only UI + RSS | 4 MiB exact editable; >4 MiB truncated_read_only and update rejected with 0 bytes written; create cap consistent with update; repeated 20 MiB opens keep RSS within budget (e.g., <32 MiB delta). |
| **T-K4-11** | Kitty placements exhaustion (100k/500k placements, no images) | Placement count and RSS capped; paint time bounded (< frame budget); oldest placements evicted/rejected with explicit response; reset/alt-screen releases memory. |
| **T-K4-12** | Kitty image caps/high-water (6×12 MiB, 8192×8192 PNG IHDR, malformed payloads) | Count ≤4/48 MiB cap; peak RSS below gate/budget; PNG bomb rejected pre-decode; malformed/overflow payloads rejected without crash; reset releases decoded images. |
| **T-K4-13** | Terminal/PTY output floods (20/100 MiB output, 26 MiB APC, 100 MiB PTY, concurrent shells) | RSS bounded; PTY ring exactly 2 MiB with `dropped_bytes`; ping responsive; no crash; dropped-byte resync path tested. |
| **T-K4-14** | RPC frame/msgpack bounds/backpressure (16 MiB exact, >16 MiB, depth 64/65, 4B declared sizes, trailing bytes, 100 heavy/400 fast batch) | Exact cap accepted; oversize dropped/error; decode errors deterministic; busy counts surface `BUSY_BACKPRESSURE`; daemon healthy; memory bounded. |
| **T-K4-15** | Session cap/listing (N+1 sessions) | `rde_session_open` returns `LIMIT_EXCEEDED` at configured cap; expired/revoked sessions pruned; `rde_list_sessions` bounded/paged; memory/audit growth bounded. |
| **T-K4-16** | UI degraded/recovery under kernel catastrophe | UI shows explicit offline/degraded banner within timeout (no silent hang), reconnects after recovery, does not spawn duplicate daemons, and retains terminal/editor data safely. |

---

## 6. Residual Limits / Unverified Items

- **Not attempted (explicitly UNVERIFIED):**
  - Full 196k-record audit replay timing (UI source comment mentions 196K+ records; measured only 100k / 34.13 MiB → 0.911 s to first RPC). Extrapolation to 196k is **DERIVED** only and not accepted as a verified latency claim.
  - Real disk-full block device/cgroup memory exhaustion; used only per-process `RLIMIT_FSIZE`, `RLIMIT_AS`, `RLIMIT_NOFILE`, and temp files. Host itself was never exhausted.
  - Default-SIGXFSZ crash specifically on flight-recorder and kinematic stores: default-signal crash was verified on artifact store (shared `sealed::update` engine); flight/kinematic were verified for clean errors/atomic recovery under ignored SIGXFSZ.
  - All 16 SHM slot allocation / `SCM_RIGHTS` fd-transfer path with a client that receives ancillary FDs; plain Python client avoided `request_shm=true` to avoid discarding/leaking received fds. UI launcher verified normal SHM transport.
  - Full `wright-ui --smoke-test` under RSS gate with large Kitty images; only the standalone terminal harness measured the 192.5 MiB high-water and 160 MiB gate risk is a **DERIVED** risk, not a full smoke failure.
  - Visual UI inspection of the over-4 MiB read-only state; kernel RPC and `ui/src/main.cpp:1027-1032` read-only flag were verified, not a rendered screenshot.
- **Repro scripts and logs:**
  - Scripts are under `docs/swarm/catastrophe/scripts/k4_*` (`k4_common.py`, `k4_probe_fd.py`, `k4_probe_fd_retention.py`, `k4_probe_ui.py`, `k4_probe_mem.py`, `k4_probe_mem_extra.py`, `k4_probe_fsize.py`, `k4_probe_fsize2.py`, `k4_probe_fsize3.py`, `k4_probe_partial_db.py`, `k4_probe_files.py`, `k4_probe_audit.py`, `k4_probe_audit_scale.py`, `k4_probe_pty.py`, `k4_probe_inputs.py`, `k4_probe_queue.py`, `k4_probe_sessions.py`, `k4_term_harness.cpp`).
  - Raw probe logs from this session are under `/tmp/opencode/catsweep-k4-logs/*.log` (temporary, not repo artifacts).
  - Cleanup verified: `ps -eo args | grep -E 'catsweep-k4|k4-term-harness' | grep -v grep | wc -l` → `k4_process_count=0`.
