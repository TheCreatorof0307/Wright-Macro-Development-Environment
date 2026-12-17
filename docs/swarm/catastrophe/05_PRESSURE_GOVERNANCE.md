---
title: "Pod K5 — Pressure Governance, Thermal/Memory/Queue Controls, SHM Lease and Lane A Protection Sweep"
pod: "K5"
date: "2026-12-17"
status: "complete"
repo: "/home/kira0/wright-sde"
operator: "M"
source_edits: "none (contracts, reports, and temp sandbox only)"
---

# Pod K5 — Pressure Governance Catastrophe Sweep

Scope: stress/break pressure governance, thermal/memory/queue controls, SHM lease negotiation/attach, and Lane A protection in the Wright MDE, then report reproducible failures and derive CDRM/RRG requirements.

Safety compliance during this sweep:

- No source edits, builds, Git writes, `sudo`, network, secret reads/prints, or `rm -rf`.
- Daemon, HOME, XDG, DB, token, socket, workspaces, and child jobs all lived under `/tmp/opencode/catsweep-k5-01/`.
- The daemon was launched from `/tmp/opencode/catsweep-k5-01/run` with a copied `capabilities.db` and temp `default.premise.conf`; the repository `.wright` directory was never touched.
- The daemon was terminated at the end with `SIGTERM` (`DAEMON_TERMINATED_CLEANLY`); no real runtime socket/config/data was touched.
- Own client connections/threads were capped at 64 (`N=64` fast flood; `N=48` heavy flood; `N=24` SHM open race). Build/test parallelism was capped at 2.

## Method

### Temp sandbox and daemon

```bash
K=/tmp/opencode/catsweep-k5-01
mkdir -p "$K/runtime" "$K/home" "$K/data" "$K/run" "$K/ws" "$K/ws_big"
cp /home/kira0/wright-sde/data/capabilities.db "$K/data/capabilities.db"
cp /home/kira0/wright-sde/data/default.premise.conf "$K/data/default.premise.conf"
cp -r /home/kira0/wright-sde/data/grammars "$K/data/grammars" 2>/dev/null || true
chmod 700 "$K/runtime"
cd "$K/run"
nohup env -i PATH=/usr/bin:/bin HOME="$K/home" XDG_RUNTIME_DIR="$K/runtime" XDG_DATA_HOME="$K/data" \
  WRIGHT_SDE_DATA_DIR="$K/data" WRIGHT_SDE_DB_PATH="$K/data/capabilities.db" \
  WRIGHT_SDE_PREMISE_PATH="$K/data/default.premise.conf" \
  /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld \
  --socket "$K/runtime/wright-sde.sock" --db "$K/data/capabilities.db" \
  > "$K/daemon.log" 2>&1 &
echo $! > "$K/daemon.pid"
```

Daemon startup log (verbatim):

```text
using fresh capabilities.db (<300s, 8348 tools)
```

Binary inspected/run: `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`
(mtime `2026-12-17 17:36:43 +0800`, 9,387,544 bytes; ELF 64-bit x86-64,
BuildID `e3c8a467686e12a553a0af7f617f5e4b15b75b4e`, not stripped).

Client harness: raw framed MessagePack over the temp UDS (`k5_client.py`, copied to
`docs/swarm/catastrophe/scripts/k5_client.py`). No real token was read; the only token
read was the temp daemon's freshly generated `$K/runtime/wright-sde.sock.token`.

### Live host context during the sweep

The host was already hot while probing: `/sys/class/hwmon/hwmon7/temp1_input`
(coretemp) was `89000` mC at first read and `rde_resource_leases` reported live
thermal values between `89.0 C` and `98.0 C`. Therefore the live `>= 88.0 C`
`ResourceLeaseManager` thermal clamp was genuinely active during most probes
(`max_compute_slots=1`, `thermal_clamped=true`, `ring1_allowed=false`), and the
probes confirmed real clamp behavior rather than a pure fault-injected simulation.
The host thermal condition was not created by this pod and was not modified.

### Artifacts

Temp receipts (verbatim originals) are under `/tmp/opencode/catsweep-k5-01/`:
`lane_a_receipt.txt`, `lane_a_selfstarve_receipt.txt`, `watch_pty_receipt.txt`,
`shm_global_receipt.txt`, `shm_slots_receipt.txt`, `shm_race_receipt.txt`,
`shm_kill_and_stale_receipt.txt`, `heavy_queue_receipt.txt`,
`fast_queue_pipelined_receipt.txt`, `fast_queue_receipt.txt`,
`fast_queue_verifier_receipt.txt`, `lease_exhaustion_receipt.txt`,
`write_queue_dos_receipt.txt`, `killswitch_receipt.txt`, `pty_probe.txt`,
`rapid_gov_test_receipt.txt`, `prebuilt_pure_tests_receipt.txt`,
`wright_terminal_test_receipt.txt`, `wright_swarm_test_receipt.txt`.

Optional reproduction helper scripts added under `docs/swarm/catastrophe/scripts/`:
`k5_client.py` (framed MessagePack + SCM_RIGHTS helper) and
`k5_pressure_probe.py` (runnable probe harness against an already-started temp daemon).

## Findings Table

| ID | Severity | Status | Finding | Repro | Verified file:line |
|---|---|---|---|---|---|
| K5-01 | CRITICAL | VERIFIED | Sovereignty kill switch is selective/advisory only: `apply_verified_transaction` wrote a file, `job_spawn` launched `/bin/true`, and `index_workspace_graph` succeeded while `mde_policy_status.kill_switch_active=true` and `oss_sentinel_snapshot` reported `SOVEREIGNTY_HALT` + `"privileged mutations are halted"`. | `killswitch_receipt.txt` (snippet below) | `crates/wright-kerneld/src/main.rs:3628` (`apply_verified_transaction`), `:4440` (`job_spawn`), `:3920` (`index_workspace_graph`), guards only at `:7061`, `:7231`, `:7726`, `:9304`, `:9881`; `crates/wright-kerneld/src/oss_sentinel.rs:251-252`; `crates/wright-kerneld/src/mde_policy.rs:238-259` |
| K5-02 | HIGH | VERIFIED | SHM session-slot lease leaks on abrupt client disconnect/crash: 16 `request_shm` sessions closed by `close(socket)` left `rde_shm_slots.active=16` and daemon threads `8 -> 24`; 17th client silently received `ok:true, shm_attached:false, shm_transport:"none", error:null`; only explicit `rde_session_close` reclaimed slots (`active=0`, threads back to 8). | `shm_kill_and_stale_receipt.txt` (full below) | `crates/wright-kerneld/src/main.rs:2293-2336` (allocate + listener), `:2360-2388` (`rde_session_close` release), `:16237` (only global SHM lease released on EOF); `crates/wright-kerneld/src/shm_mux.rs:213-274`, `:318-369` |
| K5-03 | HIGH | VERIFIED | Unbounded per-client `write_queue` memory growth from a client that sends requests without reading replies: 60,000 inline `ping` requests grew daemon `VmRSS` from `109636 kB` to `124364 kB` (+14,728 kB for 12,360,000 response bytes), no queue cap; `clients` and `write_queue` are unbounded. | `write_queue_dos_receipt.txt` (full below) | `crates/wright-kerneld/src/main.rs:15764-15777`, `:16015`, `:16160-16171`, `:16224-16231` |
| K5-04 | HIGH | VERIFIED | Lane A is not isolated inside FastControl: 2 fast workers share one 256-slot FIFO queue with every `rde_*`/`surface_*`/`job_write` call. Two+ clients writing to a non-reading PTY (`job_write` fast lane, 200 ms blocking deadline) delayed operator PTY `job_write+job_read` from p50 `0.37 ms` baseline to p50 `366.5 ms`, max `520.6 ms` during a 1.2 s flood. Fast pipelined flood (512 requests) returned 172 `BUSY_BACKPRESSURE` and non-FIFO responses on 10/16 connections. | `lane_a_selfstarve_receipt.txt`, `fast_queue_pipelined_receipt.txt` (full below) | `crates/wright-kerneld/src/main.rs:15649-15697` (`classify_rpc_lane`), `:15984-15985` (channels 256/32), `:15994-16009` (2+2 workers), `:16185-16206` (try_send BUSY); `crates/wright-kerneld/src/supervisor.rs:788-838` (200 ms loop); `crates/wright-kerneld/src/ring1_core.rs:939-961` (fast-lane panic wait up to 250 ms) |
| K5-05 | HIGH | VERIFIED | `rapid_governance.rs` pressure policy core is dead/unintegrated: no `mod rapid_governance` in `lib.rs`, no reference in `main.rs`/`Cargo.toml`/`CMakeLists.txt`; UI `wright_resource_governor.*` and `wright_test_time_scaling.*` are not listed in `CMakeLists.txt` and have no runtime consumers. Its 25 deterministic tests pass standalone (`25 passed; 0 failed`), but none of its fail-closed breaker/Lane A/queue-p99 decisions are enforced by the daemon. | `rapid_gov_test_receipt.txt`, grep receipt below | `crates/wright-kerneld/src/lib.rs:1-61` (module list, absent); `crates/wright-kerneld/src/rapid_governance.rs:40-43, 377`; `CMakeLists.txt` (no `resource_governor`/`test_time_scaling` entries) |
| K5-06 | MEDIUM | VERIFIED (live clamp) / DERIVED + code VERIFIED (missing sensor) | Thermal/memory sensor failure fails open, and thermal thresholds disagree: `resource_lease` uses `88.0 C` and falls back to `55.0 C` if `/sys/class/hwmon` cannot be read; `oss_kinematics`/`oss_sentinel` use `84.0 C` and `read_live_thermal_milli_c()` collapses missing hwmon to `0` mC (`NOMINAL`), while missing `/proc/meminfo` becomes `100%` available / `8 GiB` available (no pressure). Live hwmon-removal was not attempted (forbidden); code paths are exact. Live clamp at 89-98 C was verified. | code + live receipt below | `crates/wright-kerneld/src/resource_lease.rs:17, 619-622, 654, 657-670`; `crates/wright-kerneld/src/oss_kinematics.rs:39, 44, 293-305, 338-360`; `crates/wright-kerneld/src/oss_sentinel.rs:31, 35, 257-259` |
| K5-07 | MEDIUM | VERIFIED | Sentinel/rebalance pressure outputs are advisory and partly hard-coded: `oss_kinematic_rebalance` only computes a plan and writes an `APPLIED` ledger record (no runtime consumer of `indexer_pacing_ms`/`lane_b_max_jobs`), ignores kill switch, trusts caller `active_background_jobs`, and still returned `ok:true` under active kill switch; `oss_sentinel_snapshot` hard-codes `thermal_dt_milli_per_sec: 0` and `active_background_jobs: 0`, so ramp alerts cannot fire via RPC. `backpressure_total` counts lease-acquire retries, not queue rejections: 2 failed index calls reported `backpressure_total=287`, while 172 `BUSY_BACKPRESSURE` responses did not increment it. | `killswitch_receipt.txt`, `lease_exhaustion_receipt.txt`, `fast_queue_pipelined_receipt.txt` below | `crates/wright-kerneld/src/main.rs:14051-14089`, `:14204-14252` (`:14221`, `:14229` hard-coded), `:3947-3994` (2 ms retry loop), `:14475-14525`; `crates/wright-kerneld/src/resource_lease.rs:418, 443, 476` |
| K5-08 | LOW | VERIFIED | SHM slot saturation is silent degradation (`ok:true`, `shm_attached:false`, `slot_id:null`, `error:null`); no reason code distinguishes slot exhaustion/SHM disabled from operator choice. Secondary UDS fallback itself works (client pings still succeed). | `shm_slots_receipt.txt`, `shm_race_receipt.txt` below | `crates/wright-kerneld/src/main.rs:2337-2349`; `crates/wright-kerneld/src/shm_mux.rs:105` (message exists but not returned in RPC response) |
| K5-09 | LOW | VERIFIED | Per-connection response ordering is not guaranteed when requests are pipelined: 512 fast requests returned all 512 responses with `request_id` echoed, but only 6/16 connections received responses in request order. Current UI async worker sends one in-flight request per worker connection, so current UI is not affected; protocol clients must match `request_id`. | `fast_queue_pipelined_receipt.txt` below | `crates/wright-kerneld/src/main.rs:15834-15892` (two workers push completions), `:16224-16231`; `ui/src/kernel_client.cpp:1140-1230` (one in-flight per worker) |

## Evidence and Raw Receipts

### Probe 1 — Kernel RPC inventory and live pressure state

Exact RPCs found and exercised from `crates/wright-kerneld/src/main.rs` and
`ui/src/kernel_client.cpp`:

| RPC | Params | Tier / lane | Behavior |
|---|---|---|---|
| `negotiate_shm` | none or `{slot_id, session_token}` | Tier0Observe / FastControl | no-slot path acquires global single `ShmLease` (`owner_fd`); slot path validates session token hash + `SO_PEERCRED` uid, returns memfd via `SCM_RIGHTS`; `slot_id > u16::MAX` -> `"invalid slot_id"` |
| `rde_session_open` | `actor_id`, `role`, `requested_tier` (required `MsgValue::Uint` 0..=3), `label`, `request_shm:true` | Tier2Execute / FastControl | opens RBAC session; if `request_shm`, allocates one of 16 memfd slots, spawns slot listener, returns `slot_id` + `shm_mac_key` + `shm_attached` |
| `rde_session_close` | `session_id` | Tier0Observe / FastControl (ownership enforced) | closes session and releases session slot/listener |
| `rde_shm_slots` | none | Tier0Observe / FastControl | lists 16 slots, states, frame/CRC/MAC telemetry with owner visibility filtering |
| `rde_resource_leases` | none | Tier0Observe / FastControl | snapshot of `ResourceLeaseManager`: live thermal, max/active compute slots, active leases, backpressure/deadline/thermal-yield counters |
| `mde_policy_kill_switch` | `workspace_root`, `active:bool`, `reason` | Tier3Commit / HeavyIo | appends signed policy switch event; requires live Tier3 HumanOperator session |
| `mde_policy_status` | `workspace_root` | Tier0Observe / HeavyIo | returns `kill_switch_active`, `tripped_by`, `reason`, `state_mac` |
| `oss_kinematic_rebalance` | `workspace_root`, `active_background_jobs` (u32) | Tier1Propose / HeavyIo | computes `live_resource_rebalance`, records kinematic ledger `APPLIED`, returns advisory plan |
| `oss_sentinel_snapshot` | `workspace_root`, optional `allow_loopback_probe` | Tier0Observe / HeavyIo | evaluates `oss_sentinel::evaluate_sentinel`, returns posture/alerts/score |
| `index_workspace_graph` | `workspace_root`, optional `timeout_ms` | Tier0Observe / HeavyIo | acquires `HeavyCompute` lease (1 slot, 64 MiB, 64 MiB) and indexes graph |
| `watch_workspace` | `repo_root` or `path` | Tier3Commit / HeavyIo | installs inotify watches and sets active workspace root |
| `apply_verified_transaction` | `repo_root`, `files:[{path,new_content}]`, `message` | Tier3Commit / HeavyIo | stage/premise/AST/write workspace transaction |
| `job_spawn` / `job_write` / `job_read` / `job_resize` / `job_cancel` | job/RPC params | `job_spawn` Tier2/HeavyIo; `job_write/read/resize` Tier2/FastControl; `job_cancel` Tier2/HeavyIo | PTY/pipe job supervisor |
| `workspace_search` | `workspace_root`, `query`, flags | Tier0Observe / HeavyIo | recursive file scan |
| `ping` | optional token | Tier0Observe / handled inline in poll loop | returns version/indexed_tools/fs_generation; response includes `queue_wait_ns`/`exec_ns` |

Initial live baseline before probes (verbatim except `rde_shm_slots` 16-slot array truncated
by JSON preview in the transcript; full response showed 16 FREE slots):

```json
=== ping ===
{
  "canonical_path_dirs": 25,
  "duplicate_path_dirs_skipped": 9,
  "exec_ns": 5230,
  "fs_generation": 1,
  "indexed_tools": 8348,
  "kernel_ns": 5230,
  "kernel_us": 5,
  "ok": true,
  "queue_wait_ns": 0,
  "raw_path_entries_skipped": 8447,
  "status": "ok",
  "unique_inodes": 7532,
  "version": "4.0.0"
}
=== rde_resource_leases ===
{
  "active_compute_slots": 0,
  "active_leases": [],
  "backpressure_total": 0,
  "deadline_exceeded_total": 0,
  "exec_ns": 17635281,
  "kernel_ns": 17622361,
  "kernel_us": 17622,
  "max_compute_slots": 1,
  "mem_avail_kib": 9917280,
  "ok": true,
  "queue_wait_ns": 20010,
  "ring1_allowed": false,
  "thermal_clamped": true,
  "thermal_slope_c_per_s": "2.14",
  "thermal_temp_c": "92.0",
  "thermal_temp_millic": 92000,
  "thermal_yields_total": 0
}
=== rde_shm_slots ===
{
  "active": 0,
  "capacity": 16,
  "exec_ns": 84427,
  "kernel_ns": 68565,
  "kernel_us": 68,
  "ok": true,
  "queue_wait_ns": 47191,
  "slots": [ ... 16 entries slot_id 0..15, state "FREE", actor_id null, session_id null, crc/mac errors 0 ... ]
}
=== mde_policy_status ===
{
  "exec_ns": 82322,
  "kernel_ns": 75788,
  "kernel_us": 75,
  "kill_switch_active": false,
  "ok": true,
  "queue_wait_ns": 41752,
  "reason": "",
  "state_mac": "a77be93c806b98ac8872eff5ac54990f5bf0cbc51b2ec0c53bb3fc16663de51c",
  "tripped_by": ""
}
=== oss_sentinel_snapshot ===
{
  "active_mitigations": [
    "Background Lane B clamped to -j 1; Active Workspace Lane A pinned at full priority"
  ],
  "airgap_offline": true,
  "alerts": [
    {
      "code": "THERMAL_CLAMP",
      "message": "Thermal envelope exceeded (94000 mC, 0 mC/s)",
      "recommended_kinematic": "compute.rebalance_resources",
      "severity": "WARN"
    }
  ],
  "captured_epoch_ms": 1797501000404,
  "exec_ns": 16868697,
  "kernel_ns": 16854061,
  "kernel_us": 16854,
  "lane_a_protected": true,
  "lane_b_concurrency_cap": 1,
  "ok": true,
  "posture": "ADAPTIVE_GUARD",
  "queue_wait_ns": 38361,
  "resource_efficiency_score": 70,
  "security_score": 100,
  "snapshot_blake3": "307ed093a43a013fd6be3c6ac32ebb1efe4f90195f5ca7cb540a588231df8e07",
  "substrate_online_count": 0,
  "substrate_total_count": 4
}
=== oss_kinematic_rebalance ===
{
  "cache_trim_recommended": false,
  "exec_ns": 17911283,
  "host_mem_avail_pct": 40,
  "indexer_pacing_ms": 750,
  "kernel_ns": 17908473,
  "kernel_us": 17908,
  "lane_a_protected": true,
  "lane_b_max_jobs": 1,
  "ok": true,
  "posture": "THERMAL_CLAMP",
  "queue_wait_ns": 27128,
  "rationale": "Thermal clamp at 94.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.",
  "thermal_c_milli": 94000
}
```

Observation: the first `rde_resource_leases` snapshot took `kernel_us=17622` (~17.6 ms),
while concurrent snapshots after the 250 ms hwmon cache was warm took `exec_us` 18-47 us.
The sysfs probe is on the FastControl worker path and can therefore impose up to ~18 ms
single-worker stalls when the 250 ms cache expires (`resource_lease.rs:333-345`).

### Probe 2 — SHM lease, slots, races, kill-holder recovery

#### 2.1 Simultaneous global `negotiate_shm` race (16 clients) and holder kill recovery

Command: 16 threads behind a barrier each call `negotiate_shm` with no `slot_id`
(SCM_RIGHTS fd received via `recvmsg`). Each non-holder then sends UDS `ping`.
Full receipt: `/tmp/opencode/catsweep-k5-01/shm_global_receipt.txt` (250 lines of JSON).
Verbatim summary and representative entries:

```text
attached_count= 1
busy_count= 15
```

Winner entry (verbatim):

```json
{
  "attached": true,
  "error": null,
  "extra_len": 0,
  "fd_seals": 7,
  "fd_size": 4194304,
  "fds": 1,
  "i": 14,
  "lease_generation": 1,
  "next_seq": 1,
  "ok": true,
  "ping_ok": true,
  "reason": null,
  "transport": "memfd"
}
```

Loser entry (all 15 losers identical shape; verbatim):

```json
{
  "attached": false,
  "error": "shm_lease_busy",
  "extra_len": 0,
  "fd_seals": null,
  "fd_size": null,
  "fds": 0,
  "i": 0,
  "lease_generation": null,
  "next_seq": null,
  "ok": false,
  "ping_ok": true,
  "reason": "shm_lease_busy",
  "transport": null
}
```

Lifecycle lines (verbatim):

```text
WHILE_HOLDER_ALIVE {"attached": false, "error": "shm_lease_busy", "exec_ns": 28725, "kernel_ns": 26530, "kernel_us": 26, "ok": false, "queue_wait_ns": 20113, "reason": "shm_lease_busy"}
AFTER_HOLDER_KILL_RETRY {"attempt": 0, "fd_size": 4194304, "fds": 1, "ping": true, "response": {"attached": true, "exec_ns": 86545, "kernel_ns": 83521, "kernel_us": 83, "lease_generation": 2, "next_seq": 1, "ok": true, "queue_wait_ns": 58854, "req_offset": 4096, "resp_offset": 2097152, "shm_bytes": 4194304, "shm_name": "wright-sde-shm", "shm_transport": "memfd", "slot_payload_cap": 2092992}}
REACQUIRE1 True 3 1
BUSY_AGAIN False shm_lease_busy
REACQUIRE2 True 4 1
```

Result: global single lease is fail-closed and race-safe; only one winner receives an
fd; loser clients fall back to UDS without error on ping; fd is a 4,194,304-byte memfd
with seals `7` (`F_SEAL_SEAL|F_SEAL_GROW|F_SEAL_SHRINK`); closing holder releases lease
and increments generation; retry succeeds on attempt 0.

#### 2.2 Process-level holder SIGKILL recovery

A child Python process attached to global SHM lease, then was killed with `SIGKILL`
(`rc=-9`); the next client acquired on attempt 0 with `lease_generation` 5 -> 6.
Verbatim from `shm_kill_and_stale_receipt.txt` (full receipt below includes stale-slot test):

```text
CHILD_HOLDER= {"attached": true, "fds": 1, "lease_generation": 5, "ok": true, "pid": 386911, "reason": null} child_pid= 386911
WHILE_CHILD_ALIVE= {"attached": false, "error": "shm_lease_busy", "ok": false, "reason": "shm_lease_busy"}
CHILD_KILLED_SIGKILL rc= -9
AFTER_SIGKILL_REACQUIRE= {"attempt": 0, "attached": true, "fds": 1, "lease_generation": 6, "ok": true}
```

Result: the no-slot `ShmLease` (`owner_fd`) is correctly released by poll-loop EOF/HUP
cleanup (`main.rs:16235-16237`), including on `SIGKILL`; no stale global-lease deadlock.

#### 2.3 Session-slot saturation, concurrent open race, auth failures, reclaim

`rde_session_open` with `request_shm:true` was called 18 times sequentially, then 16
slots attached via `negotiate_shm slot_id`, wrong/missing token tested, one session closed
and reopened. Verbatim excerpts (`shm_slots_receipt.txt`):

```text
OPEN 16 {"actor_id": "k5-actor-16", "exec_ns": 67196, "kernel_ns": 65421, "kernel_us": 65, "ok": true, "queue_wait_ns": 45696, "role": "VerifierNode", "session_id": "6b8eb972bb8fe16047052e1903d1df9a", "shm_attached": false, "shm_mac_key": "", "shm_name": "", "shm_transport": "none", "slot_id": null, "tier": 2}
open_ok= 18 shm_attached= 16
slot_ids= [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, None, None]
17th_full= {"actor_id": "k5-actor-16", "exec_ns": 67196, "kernel_ns": 65421, "kernel_us": 65, "ok": true, "queue_wait_ns": 45696, "role": "VerifierNode", "session_id": "6b8eb972bb8fe16047052e1903d1df9a", "shm_attached": false, "shm_mac_key": "", "shm_name": "", "shm_transport": "none", "slot_id": null, "tier": 2}
rdе_shm_slots active= 16 capacity= 16
ATTACH_16= [{"attached": true, "error": null, "fdinfo": {"seals": 7, "size": 4194304}, "fds": 1, "i": 0, "ok": true, "slot_id": 0, "transport": "memfd"}, {"attached": true, "error": null, "fdinfo": {"seals": 7, "size": 4194304}, "fds": 1, "i": 1, "ok": true, "slot_id": 1, "transport": "memfd"}, {"attached": true, "error": null, "fdinfo": {"seals": 7, "size": 4194304}, "fds": 1, "i": 2, "ok": true, "slot_id": 2, "transport": "memfd"}] ... all attached= 16
ATTACH_16_SUMMARY attached= 16 all_memfd= True fds= [1]
WRONG_TOKEN= {"error": "POLICY_BLOCKED: session_token does not own SHM slot", "exec_ns": 30948, "kernel_ns": 29519, "kernel_us": 29, "ok": false, "queue_wait_ns": 11161} fds= 0
MISSING_TOKEN= {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unauthenticated' (Tier0Observe) denied 'negotiate_shm' (requires Tier0Observe)", "exec_ns": 50194, "kernel_ns": 48592, "kernel_us": 48, "ok": false, "queue_wait_ns": 8576, "status": "POLICY_BLOCKED"} fds= 0
BAD_SLOT_999= {"error": "SHM slot not found", "exec_ns": 13652, "kernel_ns": 12867, "kernel_us": 12, "ok": false, "queue_wait_ns": 7232} fds= 0
CLOSE_S0= {"closed": true, "exec_ns": 23629, "kernel_ns": 22525, "kernel_us": 22, "ok": true, "queue_wait_ns": 6740}
slots_after_close active= 15
REOPEN_AFTER_CLOSE= {"actor_id": "k5-actor-new", "exec_ns": 2459066, "kernel_ns": 2457383, "kernel_us": 2457, "ok": true, "queue_wait_ns": 8941, "role": "VerifierNode", "session_id": "060cc33395c7e71b44279dc982a8edb7", "shm_attached": true, "shm_mac_key": "3dee979fe1697388761b189e05bef379ce758a9d644aaf70892d55f1b6d277c5", "shm_name": "", "shm_transport": "memfd", "slot_id": 0, "tier": 2}
slots_after_cleanup active= 0
```

Concurrent 24-client open race (`shm_race_receipt.txt` verbatim full):

```text
CONCURRENT_OPEN_SHM N= 24 ok= 24 attached= 16 not_attached= 8 exc= 0
slot_ids_sorted= [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] unique= 16 cover_0_15= True
not_attached_sample= [{"error": null, "i": 14, "ms": 111.1, "ok": true, "shm_attached": false, "slot_id": null, "transport": "none"}, {"error": null, "i": 16, "ms": 110.3, "ok": true, "shm_attached": false, "slot_id": null, "transport": "none"}]
rde_shm_slots active= 16 capacity= 16
CONCURRENT_ATTACH_SAME_SLOT M= 8 attached= 8 fds_each= [1] exc= 0
cleanup_closed= 24 fails= 0
active_after_cleanup= 0
```

Result: concurrent allocation is race-safe (16 unique slots 0..15, no duplicates, no
crash); concurrent attaches to the same slot with the owner token all succeed
(last writer wins `peer_pid` binding); wrong/missing token and bad slot fail closed
with clear errors; explicit close reclaims slots. (The raw receipt label
`rdе_shm_slots` contains a Cyrillic `е` from the probe print string; the RPC is
`rde_shm_slots`.)

#### 2.4 K5-02 — abrupt disconnect leaks all 16 session slots and listener threads

Full verbatim receipt (`shm_kill_and_stale_receipt.txt`):

```text
threads_before= 8
opened_shm= 16 slots= [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
active_while_open= 16
active_after_abrupt_disconnect= 16 threads_after= 24
17TH_AFTER_ABRUPT_DISCONNECT= {"error": null, "ok": true, "shm_attached": false, "shm_transport": "none", "slot_id": null} has_session_id= True
cleanup_closed= 17 active_after_cleanup= 0 threads_after_cleanup= 8
```

Interpretation: `rde_session_open` ties a slot to an RBAC session and spawns a slot
listener thread (`main.rs:2315-2325`; `spawn_slot_listener` at `:23826`). The poll loop
only releases the global `ShmLease` on EOF/HUP (`:16235-16237`); it never closes sessions
or releases session slots. A crashed or killed UI/client (16 sessions total) permanently
exhausts `MAX_SHM_SLOTS` and leaves 16 listener threads until an explicit
`rde_session_close` or admin revocation. The 17th client silently receives
`shm_attached:false`/`ok:true` with no error reason (`K5-08`), so SHM zero-copy is lost
without a diagnostic.

### Probe 3 — Fast lane isolation, large workspace, PTY, watch churn

Workspace: 640 synthetic `.rs` files (16 dirs x 40, ~2.5 MiB, 7,680 symbols).
`workspace_search` took ~27.6 ms idle; `index_workspace_graph` ~404.5 ms idle; both
run in the HeavyIo lane (2 workers).

#### 3.1 PTY baseline and heavy-lane load latency

Full verbatim receipt (`lane_a_receipt.txt`):

```text
spawned job 3 pid 379178
BASELINE= {"err_count": 0, "errs": [], "heavy": {"busy": 0, "error": 0, "exc": 0, "ok": 0, "total": 0}, "label": "idle", "ping_max_us": 2016.7, "ping_n": 95, "ping_p50_us": 96.4, "ping_p95_us": 286.6, "pty_max_us": 13686.4, "pty_n": 95, "pty_p50_us": 503.1, "pty_p95_us": 2713.5}
LOADED= {"err_count": 0, "errs": [], "heavy": {"busy": 0, "error": 0, "exc": 0, "index": {"code": null, "elapsed_ms": 828.1, "error": null, "ok": true}, "ok": 65, "total": 65}, "label": "heavy_load", "ping_max_us": 6083.5, "ping_n": 207, "ping_p50_us": 124.7, "ping_p95_us": 982.0, "pty_max_us": 8793.8, "pty_n": 207, "pty_p50_us": 944.7, "pty_p95_us": 4695.6}
leases_after= {"active_compute_slots": 0, "backpressure_total": 0, "max_compute_slots": 1, "thermal_clamped": true, "thermal_temp_c": "92.0"}
cancel_job= {"exec_ns": 2117457, "exit_code": 0, "kernel_ns": 2110846, "kernel_us": 2110, "ok": true, "queue_wait_ns": 22668, "reaped": true}
```

Method: 6 threads issued repeated `workspace_search` on the 640-file workspace and one
thread issued `index_workspace_graph` for 1.5 s; simultaneously the PTY client sent
`job_write` and `job_read` cycles (207 samples) and the ping client sent 207 inline pings.
Observed PTY p50 `503.1 us` -> `944.7 us`, p95 `2713.5 us` -> `4695.6 us`, 0 errors;
ping p50 `96.4 us` -> `124.7 us`, p95 `286.6 us` -> `982.0 us`, 0 errors. Heavy-lane
index/search did not starve PTY on this workload; the old index-vs-PTY starvation bug
was not reproduced when heavy work was on the dedicated 2-worker HeavyIo lane.

PTY control probe: `pty_probe.txt` captures the first harness invocation, which printed
the successful spawn (`spawn_ms= 1.9 ... "job_id": 1 ... "tool": "cat", "use_pty": true`)
and then hit a harness-only `TypeError: Object of type bytes is not JSON serializable`
while printing `raw_data`. The corrected harness rerun (session stdout, not redirected)
printed: spawn `job_id=2` ok; 3 write/read cycles returned `"K5PTY-0\r\nK5PTY-0\r\n"`,
then `"K5PTY-0\r\nK5PTY-0\r\nK5PTY-1\r\nK5PTY-1\r\n"`, then all three with `K5PTY-2`;
`job_resize` cols=100 rows=30 returned `ok:true`; `job_cancel force=true` returned
`ok:true, reaped:true, exit_code:0`. The first failed-harness job 1 was cancelled and
reaped (exit_code 0) before the rerun.

#### 3.2 Watch churn plus PTY

Full verbatim receipt (`watch_pty_receipt.txt`):

```text
watch= {"fs_generation": 2, "ok": true, "watched_dirs": 18}
spawn= True job 8
files_created= 13751 fs_generation_after= 20175 pty_samples= 64 pty_p50_ms= 0.52 pty_max_ms= 6.89
cancel= {"exec_ns": 2147811, "exit_code": 0, "kernel_ns": 2138072, "kernel_us": 2138, "ok": true, "queue_wait_ns": 42566, "reaped": true}
```

Key measured values: `files_created=13751`, `fs_generation_after=20175`,
`pty_p50_ms=0.52`, `pty_max_ms=6.89`; watch inotify coalescing did not crash or stall
PTY `job_write/job_read`.

#### 3.3 K5-04 — Fast-lane self-starvation of operator PTY

Two jobs were spawned in the temp daemon: job 5 `/bin/sleep 30` with `use_pty:true`
(never reads stdin) and job 6 `/bin/cat` with `use_pty:true` (operator PTY).
Eight threads then flooded `job_write` with 65,536-byte payloads to job 5 while the
operator sent `job_write`/`job_read` to job 6. Full verbatim receipt
(`lane_a_selfstarve_receipt.txt`):

```text
spawn_B= {"exec_ns": 4444058, "job_id": 5, "kernel_ns": 4439181, "kernel_us": 4439, "ok": true, "pid": 384563, "queue_wait_ns": 27498, "request_id": "spawn-B", "sha256": "623d3f2980edf12133ace55d083cea2f652ae02df28e0e91bc6f4dd03664d6fb", "tier": 2, "tool": "sleep", "use_pty": true}
spawn_A= {"exec_ns": 3795465, "job_id": 6, "kernel_ns": 3768091, "kernel_us": 3768, "ok": true, "pid": 384564, "request_id": "spawn-A", "sha256": "d8b2f1d688e836732b3cb85c3ddf7285714c75dfab3c1fdcf5b55f4174d01791", "tier": 2, "tool": "cat", "use_pty": true}
single_blocked_write_ms= 16.7 resp= {"bytes_written": 65536, "code": null, "error": null, "exec_ns": 16225774, "ok": true, "queue_wait_ns": 24210, "request_id": "bw1"}
operator_baseline_ms= [6.53, 0.74, 0.43, 0.37, 0.35, 0.34, 0.28, 0.39, 0.33, 0.3] p50= 0.37
operator_loaded_n= 3 fail= 0
operator_loaded_ms= [520.6, 311.2, 366.5]
operator_loaded_p50= 366.5 p95= 520.6 max= 520.6
operator_loaded_queue_wait_us_sample= [231422, 153317, 171279]
flood_stats= [["done", 5, 7, 7], ["done", 4, 7, 7], ["done", 0, 8, 8], ["done", 2, 7, 7], ["done", 6, 7, 7], ["done", 3, 8, 8], ["done", 7, 8, 8], ["done", 1, 8, 8]]
cancel 6 {"exec_ns": 7374911, "exit_code": 0, "kernel_ns": 7362684, "kernel_us": 7362, "ok": true, "queue_wait_ns": 644165, "reaped": true}
cancel 5 {"exec_ns": 2104840, "exit_code": 0, "kernel_ns": 2097667, "kernel_us": 2097, "ok": true, "queue_wait_ns": 10306, "reaped": true}
```

Note: this report's receipt line for spawn_B/spawn_A in the temp file has the exact fields
above; no errors occurred, but the operator Lane A PTY stalled at ~300-520 ms versus
0.37 ms baseline. The cause is structural: `job_write` is classified `FastControl`
(`main.rs:15665-15668`), `write_job` busy-sleeps in 1 ms slices up to 200 ms per call
(`supervisor.rs:813-838`), and there are only 2 `wright-fast` workers sharing a 256-entry
FIFO with every `rde_*` / `surface_*` RPC (`main.rs:15656-15697`, `:15984-16009`).
Because two blocked workers are enough to head-of-line-block all other fast-lane calls,
Lane A is not actually isolated from hostile/faulty fast-lane traffic. This harness
used the temp bootstrap token for the flood; any Tier2 session can spawn its own job
(`job_spawn` is Tier2) and invoke `job_write`, and the fast FIFO has no per-session
fairness or operator reservation, so the operator session is exposed on the same queue.

#### 3.4 Fast-lane queue saturation (>256 queued) and order/timeout behavior

512 requests were pipelined from 16 connections (32 requests per connection, burst
`sendall` before reading replies). Full verbatim receipt
(`fast_queue_pipelined_receipt.txt`):

```text
FAST_PIPELINED total_requests= 512 responses= 512 wall_ms= 31.1
summary ok= 340 busy= 172 exc= 0 other_fail= 0
busy_sample= [{"code": "BUSY_BACKPRESSURE", "elapsed_ms": 16.9, "error": "kernel worker queue saturated; retry", "i": 15, "ok": false, "rid": "k5-p-0"}, {"code": "BUSY_BACKPRESSURE", "elapsed_ms": 16.9, "error": "kernel worker queue saturated; retry", "i": 15, "ok": false, "rid": "k5-p-1"}]
exc_sample= []
rid_echoed= 512 of 512
connections_in_request_order= 6 of 16
counts_per_conn= {0: 32, 1: 32, 2: 32, 3: 32, 4: 32, 5: 32, 6: 32, 7: 32, 8: 32, 9: 32, 10: 32, 11: 32, 12: 32, 13: 32, 14: 32, 15: 32}
post_ping= {"kernel_us": 5, "ok": true, "queue_wait_ns": 0, "version": "4.0.0"}
post_leases= {"backpressure_total": 1, "max_compute_slots": 2, "ok": true, "thermal_clamped": false}
```

Earlier 64-connection x 5 request fast floods (no queue overflow, 320 requests) had
`wall_ms=66.2` and `wall_ms=78.8`, 320 ok, 0 busy, 320 request IDs echoed, and 54/64
and 55/64 connections in request order respectively (same ordering caveat). No hangs,
timeouts, or daemon failure were observed; after flood `ping` was 5-6 us and server
recovered. The heavy-lane flood results are in Probe 4.

### Probe 4 — Queue/backpressure, `rde_resource_leases` concurrency, lease exhaustion

#### 4.1 Heavy lane 48-client flood

Full verbatim receipt (`heavy_queue_receipt.txt`):

```text
HEAVY_FLOOD N= 48
summary ok= 34 busy= 14 other_err= 0
busy_sample= [{"code": "BUSY_BACKPRESSURE", "elapsed_ms": 0.8, "error": "kernel worker queue saturated; retry", "i": 11, "matches": null, "ok": false, "queue_wait_ns": null, "request_id": "k5-h-11"}, {"code": "BUSY_BACKPRESSURE", "elapsed_ms": 1.6, "error": "kernel worker queue saturated; retry", "i": 13, "matches": null, "ok": false, "queue_wait_ns": null, "request_id": "k5-h-13"}, {"code": "BUSY_BACKPRESSURE", "elapsed_ms": 3.1, "error": "kernel worker queue saturated; retry", "i": 19, "matches": null, "ok": false, "queue_wait_ns": null, "request_id": "k5-h-19"}]
ok_sample= [{"elapsed_ms": 94.5, "i": 0, "matches": 500, "ok": true, "queue_wait_ns": 60704557, "request_id": "k5-h-0"}, {"elapsed_ms": 107.1, "i": 1, "matches": 500, "ok": true, "queue_wait_ns": 67333549, "request_id": "k5-h-1"}, {"elapsed_ms": 36.1, "i": 2, "matches": 500, "ok": true, "queue_wait_ns": 6680, "request_id": "k5-h-2"}]
request_id_match= 48 of 48
max_elapsed_ms= 604.3 min_elapsed_ms= 0.8
post_flood_ping= {"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 9662, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 9662, "kernel_us": 9, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532, "version": "4.0.0"}
post_flood_search= {"matches": [{"col": 62, "file": "mod00/f039.rs", "line": 2, "line_text": "pub fn m0_39_0(x: u64) -> u64 { let y = x.wrapping_add(0); y.wrapping_mul(3) }", "match_end": 73, "match_start": 61}, {"col":
post_flood_leases= {"active_compute_slots": 0, "backpressure_total": 0, "max_compute_slots": 1, "ok": true, "thermal_clamped": true}
--- LEASE CONCURRENCY ---
index_res= {"ms": 423.0, "r": {"code": null, "error": null, "exec_ns": 422705308, "files_indexed": 640, "ok": true, "request_id": "k5-idx"}}
lease samples= [{"active_compute_slots": 1, "active_leases": [[3, "HeavyCompute", 1]], "backpressure_total": 0, "exec_us": 23, "i": 10, "max_compute_slots": 1, "ok": true, "thermal_clamped": true}, {"active_compute_slots": 1, "active_leases": [[3, "HeavyCompute", 1]], "backpressure_total": 0, "exec_us": 47, "i": 15, "max_compute_slots": 1, "ok": true, "thermal_clamped": true}, {"active_compute_slots": 1, "active_leases": [[3, "HeavyCompute", 1]], "backpressure_total": 0, "exec_us": 46, "i": 12, "max_compute_slots": 1, "ok": true, "thermal_clamped": true}, {"active_compute_slots": 1, "active_leases": [[3, "HeavyCompute", 1]], "backpressure_total": 0, "exec_us": 18, "i": 3, "max_compute_slots": 1, "ok": true, "thermal_clamped": true}]
lease_summary total= 16 ok= 16 all_active1= True all_len1= True
--- SECOND INDEX UNDER THERMAL CLAMP ---
two_index= {"k5-idx-A": {"code": "CANCELLED", "error": "CANCELLED: stale reindex generation cannot publish a graph", "files_indexed": null, "ms": 55.8, "ok": false}, "k5-idx-B": {"code": null, "error": null, "files_indexed": 640, "ms": 431.2, "ok": true}}
```

Key meanings: 34 accepted = 2 workers + 32 queued slots; exactly 14 rejected with
`BUSY_BACKPRESSURE` in ~0.8-3.1 ms; all 48 `request_id`s echoed; server remained healthy.
16 concurrent `rde_resource_leases` calls all observed the same active HeavyCompute
lease while the index held the sole thermally clamped slot; no inconsistent snapshot and
no errors. Same-workspace second index was cancelled by single-flight reindex generation
(`CANCELLED: stale reindex generation cannot publish a graph`); distinct workspaces were
used next to test true lease exhaustion.

#### 4.2 Thermal-clamp lease exhaustion and retry counter inflation

`ws_big`, `ws_big2`, `ws_big3` were distinct copies of the 640-file workspace. Full verbatim
receipt (`lease_exhaustion_receipt.txt`):

```text
pre= {"backpressure_total": 1, "max_compute_slots": 1, "thermal_clamped": true, "thermal_temp_c": "98.0"}
two_distinct_index_parallel= {"A": {"code": null, "elapsed_ms": 352.6, "error": null, "files_indexed": 640, "ok": true}, "B": {"code": "LEASE_EXHAUSTED_BACKPRESSURE", "elapsed_ms": 300.8, "error": "LEASE_EXHAUSTED_BACKPRESSURE: compute slots exhausted (1/1, temp=98.0 C)", "files_indexed": null, "ok": false}}
three_distinct_index_parallel= {"C": {"code": null, "elapsed_ms": 373.4, "error": null, "files_indexed": 640, "ok": true}, "D": {"code": "LEASE_EXHAUSTED_BACKPRESSURE", "elapsed_ms": 302.7, "error": "LEASE_EXHAUSTED_BACKPRESSURE: compute slots exhausted (1/1, temp=98.0 C)", "files_indexed": null, "ok": false}, "E": {"code": null, "elapsed_ms": 768.0, "error": null, "files_indexed": 640, "ok": true}}
post= {"active_compute_slots": 0, "active_leases": [], "backpressure_total": 287, "max_compute_slots": 1, "thermal_clamped": true, "thermal_temp_c": "91.0"}
```

Result: real thermal clamp is enforced for lease-based heavy compute: at 98 C
`max_compute_slots=1`, one index runs, the second fails in ~301 ms with clear
`LEASE_EXHAUSTED_BACKPRESSURE: compute slots exhausted (1/1, temp=98.0 C)`. However
`backpressure_total` moved from 1 to 287 for only 2 rejected requests, because
`index_workspace_graph` retries `leases.acquire` every 2 ms for up to 300 ms
(`main.rs:3947-3986`) and each failed acquire increments the counter
(`resource_lease.rs:443`). Queue `BUSY_BACKPRESSURE` responses (172 in the fast flood)
never touch this counter. Thus `backpressure_total` cannot be used as a clean pressure
metric.

### Probe 5 — Thermal/memory boundaries, pure decision tests, kill switch

#### 5.1 Pure decision functions and existing built tests

Standalone compile of `rapid_governance.rs` to `/tmp` (allowed by pod brief) and test run:

```bash
rustc --test --edition=2024 -O /home/kira0/wright-sde/crates/wright-kerneld/src/rapid_governance.rs -o rapid_gov_test
./rapid_gov_test --test-threads=2
```

Verbatim result (`rapid_gov_test_receipt.txt`, 30 lines total; test result line and names):

```text
running 25 tests
test tests::backpressure_hysteresis_exact_boundaries ... ok
test tests::bounded_fixed_size_state ... ok
test tests::circuit_breaker_reopens_on_high_pressure_during_half_open ... ok
test tests::clock_regression_and_saturation_fail_safe ... ok
test tests::deterministic_pressure_sweep_preserves_invariants ... ok
test tests::exact_thermal_clamp_boundary ... ok
test tests::healthy_plan_is_nominal_and_admits_all_lanes ... ok
test tests::identical_input_sequences_produce_identical_plans ... ok
test tests::immune_lockdown_fails_closed_identically_to_kill_switch ... ok
test tests::kill_switch_during_half_open_reopens_with_fresh_cooldown ... ok
test tests::kill_switch_fails_closed_with_full_breaker_cycle ... ok
test tests::lane_a_never_throttled_and_lane_b_bounded_across_scenarios ... ok
test tests::lane_budget_exact_values_by_state ... ok
test tests::latch_band_jitter_does_not_oscillate ... ok
test tests::memory_bytes_thresholds_and_hysteresis ... ok
test tests::memory_percent_thresholds_and_hysteresis ... ok
test tests::multiple_signals_escalate_to_high_then_recover ... ok
test tests::open_waits_for_high_pressure_to_clear_before_half_open ... ok
test tests::quarantine_lane_admitted_only_at_nominal ... ok
test tests::queue_hysteresis_exact_boundaries ... ok
test tests::rpc_latency_hysteresis_exact_boundaries ... ok
test tests::saturating_and_out_of_range_inputs_are_fail_safe ... ok
test tests::thermal_clamp_and_warning_hysteresis ... ok
test tests::thermal_warn_boundaries_and_slope_entry ... ok
test tests::benchmark_decision_under_five_microseconds ... ok

test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
```

Selected prebuilt kerneld pure tests (binary mtime `Dec 17 15:25`, 478 tests total,
469 filtered out; source `main.rs` later modified 15:36 and `rapid_governance.rs` 17:09,
so treat as supplementary compiled-code evidence, not fresh-build evidence):

```text
running 9 tests
test oss_kinematics::tests::resource_rebalance_memory_guard_and_cache_trim ... ok
test oss_kinematics::tests::resource_rebalance_nominal_keeps_full_lane_b ... ok
test oss_kinematics::tests::resource_rebalance_thermal_clamp_protects_lane_a ... ok
test oss_kinematics::tests::resource_rebalance_warm_band_paces_indexer ... ok
test oss_sentinel::tests::kill_switch_transitions_to_sovereignty_halt ... ok
test oss_sentinel::tests::memory_pressure_clamps_and_preserves_active_buffers ... ok
test oss_sentinel::tests::nominal_airgap_posture_scores_full_and_emits_no_alerts ... ok
test oss_sentinel::tests::thermal_ramp_clamps_lane_b_and_never_lane_a ... ok
test shm_mux::tests::test_h11_memfd_slot_identity_mac_and_no_named_segment ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 469 filtered out; finished in 0.01s
```

UI built test binaries (run offscreen with temp HOME/XDG/TMPDIR):

```text
PASS frame-pacer: targetHz=60 intervalNs=16666667 callbackMs=0.000592
PASS kitty-raw-rgb: image=str(1) placement=1 redPixels=110
PASS kitty-png: images=2 placements=2 greenPixels=1216
PASS kitty-zlib: images=3
PASS kitty-delete-reset: cleanup ok
PASS fast-vt: bytes=4193376 feedMs=126.059 throughputMiBs=31.7242 lastParseMs=8.85665
PASS terminal-pacing: paintFrames=2
ALL FLUID/KITTY TESTS PASSED
TERMINAL_EXIT:0
```

```text
PASS swarm-graph: nodes=5 edges=4 layers=3 running=1 passed=2 contained=1 filter=ok animation=stopped
PASS swarm-panel: nodes=4 events=2 filter=ok inspector=ok capture=ok
ALL SWARM FRONTIER TESTS PASSED
SWARM_EXIT:0
```

#### 5.2 Live thermal clamp and sensor-failure behavior

Live evidence (from probe 1, probe 4, and `/sys/class/hwmon` reads): coretemp
`temp1_input=89000` at baseline read; `rde_resource_leases` showed
`thermal_temp_c="89.0"..."98.0"`, `thermal_clamped=true`, `max_compute_slots=1`,
`ring1_allowed=false`; `oss_kinematic_rebalance` returned `THERMAL_CLAMP` at 94-98 C;
`oss_sentinel_snapshot` emitted `THERMAL_CLAMP` WARN with
`lane_b_concurrency_cap=1`; second parallel index failed with
`LEASE_EXHAUSTED_BACKPRESSURE` at 98 C. `lane_a_protected` remained `true` in
rebalance/sentinel responses and PTY did not fail under heavy load.

Missing sensor/memory failure modes (cannot unmount `/sys` or `/proc` per constraints;
verified by exact source inspection, live sensor-removal UNVERIFIED):

- `crates/wright-kerneld/src/resource_lease.rs:619-622`: if
  `fs::read_dir("/sys/class/hwmon")` fails, `probe_hwmon_package_temp_c()` returns
  `55.0` C (no clamp). Line 654: no valid `tempN_input` -> `55.0` C. Lines 657-670: if
  `/proc/meminfo` is unreadable or `MemAvailable` absent -> `8 GiB` fallback.
  `read_hw_bounds` uses `eff_temp >= 88.0` (line 350) and clamps to 1 slot only then
  (lines 351-355).
- `crates/wright-kerneld/src/oss_kinematics.rs:293-294`: `read_live_thermal_milli_c()`
  returns `read_max_thermal_milli_c().unwrap_or(0)`. Lines 303-335:
  `read_dir(HWMON_ROOT).ok()?` -> None if hwmon unavailable, also skips invalid
  readings; `0 mC` makes `compute_resource_rebalance` return `NOMINAL` with Lane B=2
  (lines 212-280). Lines 298-299 and 338-360: unreadable `/proc/meminfo` or no
  `MemTotal`/`MemAvailable` -> `None` -> `100%` available, so no memory pressure.
- `crates/wright-kerneld/src/oss_sentinel.rs:257-259`: thermal/memory pressure checks
  use `thermal_c_milli >= 84000` and `host_mem_avail_pct < 20`; a failed probe yields
  `0 mC` / `100%` so sentinel reports no alert.

Threshold mismatch (exact constants):

- `resource_lease.rs:17`: `THERMAL_CLAMP_C = 88.0` (hard compute-slot clamp).
- `oss_kinematics.rs:39`: `THERMAL_CLAMP_MILLI = 84_000` (report `THERMAL_CLAMP`,
  Lane B 1, pacing 750 ms).
- `oss_sentinel.rs:31`: `THERMAL_CLAMP_C_MILLI = 84_000` (alert and advisory
  `lane_b_concurrency_cap=1`).

DERIVED: in the 84.0-87.999 C band, `oss_kinematic_rebalance` and
`oss_sentinel_snapshot` report thermal clamp/Lane B=1, while `ResourceLeaseManager`
still allows `DEFAULT_MAX_COMPUTE_SLOTS=2` because its hard clamp begins at 88.0 C.
No single source of truth applies the stricter advisory limit.

#### 5.3 Kill switch active — verified bypass (K5-01)

Full verbatim receipt (`killswitch_receipt.txt`):

```text
BEFORE_STATUS= {"exec_ns": 69272, "kernel_ns": 67282, "kernel_us": 67, "kill_switch_active": false, "ok": true, "queue_wait_ns": 55368, "reason": "", "state_mac": "d1b559abd0a7f89ee178d04f8fd2d39c4e93902f51037f4744719f6f957e8d3c", "tripped_by": ""}
ARM_KILL= {"exec_ns": 1058752, "kernel_ns": 1051996, "kernel_us": 1051, "kill_switch_active": true, "ok": true, "queue_wait_ns": 41956, "reason": "k5 pressure governance probe", "state_mac": "a196f4d10d23dc346ed54b79e3d6dd8d606267ed41859174d45a1d961ffa572c", "tripped_by": "local-operator"}
STATUS_ARMED= {"exec_ns": 541745, "kernel_ns": 540239, "kernel_us": 540, "kill_switch_active": true, "ok": true, "queue_wait_ns": 52207, "reason": "k5 pressure governance probe", "state_mac": "a196f4d10d23dc346ed54b79e3d6dd8d606267ed41859174d45a1d961ffa572c", "tripped_by": "local-operator"}
SENTINEL_ARMED= {"active_mitigations": ["Background Lane B clamped to -j 1; Active Workspace Lane A pinned at full priority"], "alerts": [{"code": "KILL_SWITCH_ENGAGED", "message": "Human sovereignty kill-switch is active; privileged mutations are halted", "recommended_kinematic": "security.killswitch_engage", "severity": "CRITICAL"}, {"code": "THERMAL_CLAMP", "message": "Thermal envelope exceeded (93000 mC, 0 mC/s)", "recommended_kinematic": "compute.rebalance_resources", "severity": "WARN"}], "lane_a_protected": true, "lane_b_concurrency_cap": 1, "ok": true, "posture": "SOVEREIGNTY_HALT", "resource_efficiency_score": 70, "security_score": 100}
REBALANCE_ARMED= {"host_mem_avail_pct": 41, "indexer_pacing_ms": 750, "lane_a_protected": true, "lane_b_max_jobs": 1, "ledger_error": null, "ok": true, "posture": "THERMAL_CLAMP", "thermal_c_milli": 93000}
APPLY_TX_UNDER_KILL= {"applied": true, "exec_ns": 327693, "files_written": 1, "kernel_ns": 325906, "kernel_us": 325, "net_lines": 1, "ok": true, "queue_wait_ns": 63012, "request_id": "k5-kill-tx", "snapshot_op_hash": null, "status": "APPLIED", "transaction_id": "tx_1797501156220_1"}
FILE_EXISTS= True CONTENT= written while sovereignty kill switch was ACTIVE
JOB_SPAWN_UNDER_KILL= {"exec_ns": 4191342, "job_id": 4, "kernel_ns": 4183469, "kernel_us": 4183, "ok": true, "pid": 383806, "queue_wait_ns": 10205, "request_id": "k5-kill-spawn", "sha256": "3141dd3506805dc7a68851abaf0bd3fd8466ca0ff1746f61c8243e2a869f55e0", "tier": 2, "tool": "true", "use_pty": false}
CANCEL_OR_REAP= {"exec_ns": 2210022, "exit_code": 0, "kernel_ns": 2181812, "kernel_us": 2181, "ok": true, "queue_wait_ns": 34793, "reaped": true}
INDEX_UNDER_KILL= {"code": null, "error": null, "files_indexed": 2, "ok": true, "request_id": "k5-kill-idx"}
DISARM= {"exec_ns": 767099, "kernel_ns": 762729, "kernel_us": 762, "kill_switch_active": false, "ok": true, "queue_wait_ns": 78040, "reason": "k5 probe complete", "state_mac": "46847188658b3083d621f42c7b659182157af293d36dcc3e39ee6ccd56f39a2b", "tripped_by": "local-operator"}
STATUS_DISARMED= {"exec_ns": 390842, "kernel_ns": 389743, "kernel_us": 389, "kill_switch_active": false, "ok": true, "queue_wait_ns": 9839, "reason": "k5 probe complete", "state_mac": "46847188658b3083d621f42c7b659182157af293d36dcc3e39ee6ccd56f39a2b", "tripped_by": "local-operator"}
```

Interpretation: the kill-switch journal/RPC itself works (arm/status/disarm, signed
`state_mac`, live Tier3 HumanOperator check in `mde_policy.rs:238-252`). However the
enforcement is only wired into a small subset of RPCs: `cicd_run_start` only when
`deploy=true` (`main.rs:7041/7061`), `cicd_rollback` (`:7221/:7231`), `quorum_commit`
for CI release promotion (`:7712/:7726`), `sync_mesh_tls_exchange` (`:9278/:9304`),
`super_system_seal_handoff` (`:9851/:9881`), compliance certificate (`:9995-10003`),
and pipeline steps (`:13654`, `:13690`, `:13729`). `apply_verified_transaction`
(`:3628`), `job_spawn` (`:4440`), and `index_workspace_graph` (`:3920`) have no
`sovereignty_status`/kill-switch check and all succeeded while the kill switch was
active. `oss_kinematic_rebalance` also ignores it (`:14051-14089`). The sentinel alert
claim `"privileged mutations are halted"` is therefore false for verified Tier3/Tier2
mutations and process spawn.

### Probe 6 — Pressure signals implemented vs advisory-only (K5-05, K5-07)

Grep/reference evidence:

```text
$ grep -n "rapid_governance\|RapidGovernor" crates/wright-kerneld/src/lib.rs crates/wright-kerneld/src/main.rs CMakeLists.txt crates/wright-kerneld/Cargo.toml
NO_REFS_TO_RAPID_GOVERNANCE

$ grep -n "resource_governor\|test_time_scaling" CMakeLists.txt ui/CMakeLists.txt 2>/dev/null
NOT_IN_CMAKE

$ grep -rn "indexer_pacing_ms\|lane_b_max_jobs\|lane_b_concurrency_cap" crates/wright-kerneld/src/ ui/src/ --include='*.rs' --include='*.cpp' --include='*.hpp' | grep -v "test\|oss_kinematics.rs\|oss_sentinel.rs\|main.rs"
crates/wright-kerneld/src/oss_cognitive_scheduler.rs:545:    let mut lane_b_max_jobs: u32 = LANE_B_THREAD_CAP;
...
ui/src/kernel_client.cpp:9172:    res.laneBMaxJobs = ...;
ui/src/kernel_client.cpp:9173:    res.indexerPacingMs = ...;
ui/src/kernel_client.cpp:9280:    res.laneBConcurrencyCap = ...;
```

(Those `oss_cognitive_scheduler.rs` matches are a separate internal variable in a
different module, not a consumer of the `oss_kinematics` plan; `ui/src/kernel_client.cpp`
only parses fields into display structs. No runtime admission/lease/pacing code consumes
`oss_kinematics::ResourceRebalancePlan`.)

What is actually enforced in the live daemon today:

1. `ResourceLeaseManager` compute-slot cap (`DEFAULT_MAX_COMPUTE_SLOTS=2`, reduced to
   `1` when cached/simulated temperature `>= 88.0 C`) and a per-lease memory budget
   check against `/proc/meminfo` `MemAvailable` for slot-consuming leases
   (`resource_lease.rs:333-355`, `:383-483`). Ring1Cognitive yields under thermal clamp
   (`thread/lease_thermal_yield`, `:395-416`).
2. Fixed 2-worker `wright-fast` / 2-worker `wright-heavy` separation and per-lane
   bounded channels (256 / 32) with `try_send` -> `BUSY_BACKPRESSURE`
   (`main.rs:15984-16009`, `:16185-16206`).
3. Selective kill-switch guards on the RPCs listed in Probe 5.3.
4. Advisory-only outputs: `rde_resource_leases` snapshot, `oss_kinematic_rebalance`,
   `oss_sentinel_snapshot`; `RapidGovernor` (kill switch fail-closed, hysteresis,
   circuit breaker `Closed/Open/HalfOpen`, queue/p99/backpressure pressure, Lane A
   exemption, Lane B hard cap 2) is not compiled into the crate.

K5-03 memory receipt (full verbatim, `write_queue_dos_receipt.txt`):

```text
rss_before_kib= 109636 vm= {'VmSize': '572720 kB', 'VmRSS': '109636 kB', 'RssAnon': '86240 kB', 'Threads': '8'} sample_ping_resp_payload_bytes= 206
sent_N= 60000 request_bytes= 5820000 send_ms= 2218.9
rss_after_unread_kib= 124364 vm= {'VmSize': '585876 kB', 'VmRSS': '124364 kB', 'RssAnon': '100968 kB', 'Threads': '8'}
other_client_ping_ms= 0.14 ok= True kernel_us= 4
partial_read_got= 100
rss_after_close_kib= 124364 vm= {'VmSize': '585876 kB', 'VmRSS': '124364 kB', 'RssAnon': '100968 kB', 'Threads': '8'}
post_close_ping= True 4
```

The per-client response queue is `VecDeque<QueuedFrame>` with no cap
(`main.rs:15773-15776`, `:16166`, `:16226`); `ping` is dispatched inline before
`try_send` (`:15588-15647`), so it bypasses lane backpressure entirely and every
reply is appended to that client's queue until the client reads. A slow/non-reading
client can grow the daemon heap indefinitely; our 60k-ping test kept the daemon
healthy (other client ping 0.14 ms) but showed the linear memory growth. The `clients`
vector is also unbounded (`main.rs:16015`, accept loop `:16097-16111`).

### Probe 7 — What was not verified / limitations

- Live removal or rename of `/sys/class/hwmon` or `/proc/meminfo` cannot be done
  without root/mount namespace or violating the no-write-to-sysfs/proc rule; missing
  sensor behavior is verified from exact code paths (`K5-06`), live sensor-removal is
  UNVERIFIED. Verification method: run daemon in a user+`/sys`-masked mount namespace or
  abstract the probe behind a trait and inject `None`/`Err`.
- No interactive GUI window was launched in this pod; PTY and workspace RPCs were
  exercised directly against the temp daemon, and `wright-terminal-test` /
  `wright-swarm-test` were run offscreen. The UI async RPC worker uses one in-flight
  request per connection (`kernel_client.cpp:1140-1230`), which matches the synchronous
  single-request pattern in our non-pipelined probes; pipelined ordering was tested
  directly on the kernel protocol (`K5-09`).
- Host thermals were not controlled by this pod; live readings were 89-98 C. The
  low-memory path was tested only through pure unit tests (`rapid_governance` memory
  boundary tests and prebuilt `oss_sentinel` memory-pressure test) and code inspection;
  inducing real memory exhaustion on the shared host would violate safety bounds.
- Prebuilt kerneld test binary was built `Dec 17 15:25`, while `main.rs` mtime is
  `15:36` and `rapid_governance.rs` is `17:09`; therefore its 9 selected pure tests are
  supplementary only. `rapid_governance.rs` standalone compile was run fresh from the
  current source and passed 25/25.

## CDRM / RRG Requirements and Tests Derived From These Failures

The following are hard requirements for the Catastrophe & Disaster Recovery / Rapid
Resource Governance implementation. Each requirement has a deterministic test that
fails on the current code.

### RRG-PG-01 — Single fail-closed sovereignty/kill-switch authority

Requirement:

- All Tier2/Tier3 mutating, process-spawning, network/mesh, workspace-write, index/build
  and deployment RPCs must consult the same signed sovereignty state before side effects
  and fail closed with a structured `SOVEREIGNTY_HALT`/`POLICY_BLOCKED` error. Only
  explicit safe methods (`ping`, `mde_policy_status`, `oss_sentinel_snapshot`,
  `rde_session_close`, `bus_abort`-style cancellation, and the disarm RPC itself) may
  remain allowed. `oss_kinematic_rebalance` must not return an `APPLIED`/normal plan
  while halted; return a halted error or `posture=SOVEREIGNTY_HALT`.
- The check must whitelist durable contexts where halt cannot be overridden by stale
  cached status; deny-by-default for any RPC not explicitly marked safe while halt is
  active.
- Every denial must record `POLICY_BLOCKED`/audit evidence and increment a distinct
  `sovereignty_denials_total` counter.

Tests:

1. Arm kill switch in a temp workspace; call every mutating/spawning RPC with a valid
   Tier3 session; assert denial and assert no file created, no process PID spawned, no
   index/lease consumed. Specifically assert `apply_verified_transaction`,
   `job_spawn`, `index_workspace_graph`, `cicd_run_start(deploy=true)`,
   `quorum_commit`, `sync_mesh_tls_exchange`, `super_system_seal_handoff` all fail
   closed under active switch.
2. Assert disarm restores only explicitly safe behavior; assert state MAC/journal chain
   remains valid and the switch arms/disarms deterministically.
3. Assert Tier<3 cannot arm/disarm; assert missing/revoked session fails.

### RRG-PG-02 — SHM slot leases bound to client lifetime with reaping and explicit errors

Requirement:

- Every SHM slot allocation (session or global) must bind an owner connection/session
  liveness token; EOF/POLLHUP/timeout/panic must release the slot, stop its listener
  thread, and revoke/rekey its arena in bounded time (target <= 250 ms, matching cache
  TTL/UI retry).
- Add a session reaper for leases whose owner process is gone even when no explicit
  close arrives; listeners must be joined when slots are reclaimed; cap total threads.
- Slot exhaustion must never return `ok:true` with `error:null`; return a structured
  error code/reason (for example `SHM_SLOT_EXHAUSTED` + `shm_transport:"uds_fallback"`)
  and surface it to the UI/telemetry.
- `rde_session_close` and `rde_session_revoke` must remain idempotent and re-sync
  `rde_shm_slots.active`.

Tests:

1. Open 16 `request_shm` sessions from 16 processes, SIGKILL all of them; poll <= 1 s;
   assert `rde_shm_slots.active == 0`, daemon thread count returns to baseline, and a
   17th/18th client can allocate SHM slots.
2. Repeat with one connection opening 16 sessions and `close()` (the K5-02 repro);
   assert no slot/listener leak and 17th open returns either a slot or explicit error.
3. Concurrent 24-client open race; assert exactly 16 unique slots 0..15, no duplicate
   slot ID, no panic, non-attached clients get explicit reason, and cleanup returns
   `active=0`.
4. Concurrent attaches to a single slot: assert allowed policy is explicit (e.g.
   single-attach vs shared-attach with defined peer identity) and token/uid checks hold;
   wrong token and revoked session denied.
5. Kill a global-lease holder process mid-lease; assert generation advances and new
   client attaches on first retry (current positive control must stay green).

### RRG-PG-03 — Bounded memory/queue per client and bounded client count

Requirement:

- Define hard caps for `ClientConn` count, per-client `read_buf`, `write_queue` bytes
  and frames, and total queued bytes. On overflow, either apply real backpressure
  (stop reading requests from that connection until it drains) or disconnect the slow
  reader with a structured error/audit event; never grow unbounded.
- Inline fast paths (`ping`) must be subject to the same per-client output cap and
  cannot bypass lane accounting; expose queue depth/bytes metrics.
- Bound/validate `MAX_FRAME_BYTES` consistently on read and queued responses.

Tests:

1. Repro K5-03: send 60,000 pings without reading; assert daemon RSS stays under a
   fixed configured ceiling (e.g. <= 32 MiB delta from baseline) and either server
   stops reading/disconnects at cap or client receives `BUSY_BACKPRESSURE`; assert
   another client remains responsive; assert RSS returns to baseline (or allocator
   accounting is bounded) after socket close.
2. Fill a connection with oversized/incomplete frames and verify bounded read buffer
   and connection removal without impacting other clients.
3. Open > configured max simultaneous connections; assert explicit refusal/audit and
   existing clients keep working.
4. No slow reader can delay or OOM a second client; run two clients, one flooding
   unread output and one sending interactive PTY/job RPCs; assert interactive p95
   latency stays within Lane A budget.

### RRG-PG-04 — Real Lane A priority/isolation with bounded blocking inside FastControl

Requirement:

- `OperatorLaneA` must have reserved capacity and priority separate from non-operator
  fast-lane traffic: dedicated reserved fast worker(s)/queue, or strict priority with
  preemption/weighted quota. `job_write`/`job_read` and any RPC on the PTY path must
  not be head-of-line blocked behind arbitrary `rde_*` or `job_write` calls from other
  sessions.
- Every FastControl method must have a hard upper bound on blocking time (or be moved
  to HeavyIo). `job_write` must be non-blocking bounded (no 200 ms busy-sleep loop in
  a fast worker; return partial write/error with `BYTES_WRITTEN` and let caller retry),
  and methods like `ring1_inject_test_panic` (up to 250 ms) or any worker-IPC wait must
  not share the Lane A queue unless reserved.
- Per-connection response ordering must be documented: either preserve request order
  per connection or require clients to correlate `request_id`; the UI must enforce
  this contract.
- Lane A must remain admitted/never throttled by pressure; queue saturation must either
  reserve Lane A capacity or surface a Lane-A-specific retry signal, not generic
  `BUSY_BACKPRESSURE` shared with flood traffic.

Tests:

1. Repro K5-04: spawn non-reading PTY job and 8+ flood clients issuing `job_write`
   fast-lane calls; concurrently run operator PTY `job_write`/`job_read` and ping.
   Assert operator p95 stays within configured budget (e.g. < 10 ms or < 5x baseline),
   zero operator `BUSY_BACKPRESSURE`, and flood is rejected/deferred first.
2. Pipelined fast flood 512 requests: assert all accepted responses have request_id;
   assert deterministic per-connection ordering or assert client-side correlation test;
   assert operator Lane A ping/job RPCs do not see >256 queue starvation.
3. Heavy index/search while operator PTY active (K5 probe 3) must remain green: p50
   and p95 latency budgets checked with raw receipts; ensure regression does not break
   the already-good heavy/fast separation.
4. Assert `job_write` to a blocked PTY returns partial count/error within its bound
   and never sleeps while holding the only Lane A fast worker for 200 ms.

### RRG-PG-05 — Wire RapidGovernor into the live daemon with real inputs and enforcement

Requirement:

- `rapid_governance.rs` must be part of the crate (`pub mod rapid_governance;`) and
  called on a real tick/admission path; no idle timer/memory leaks. Feed real
  `PressureSnapshot` fields from live state: thermal + slope, `MemAvailable`, actual
  lane queue depth/latency p99, backpressure counts, `active_compute_slots`,
  `max_compute_slots`, kill switch, immune lockdown.
- Enforce Lane decisions: Lane B/C/D admission caps and circuit breaker must actually
  gate lease acquisition/deferral; Lane A stays admitted and independently reserved;
  kill switch/immune lockdown must `fail_closed` for non-operator lanes.
- Add runtime telemetry for `pressure_level`, `circuit_state`, `breaker_trips_total`,
  `cooldown_remaining_ns`, `fail_closed`, and per-lane admission; verify checksum and
  deterministic transitions.
- UI `wright_resource_governor.*` / `wright_test_time_scaling.*` must be either wired
  into build/runtime with tests or explicitly marked out-of-tree; no dead files claimed
  as implemented controls.

Tests:

1. Run the existing 25 `rapid_governance` unit tests in-crate (not only standalone) and
   keep all green.
2. Integration test: inject pressure snapshots via a trait/test hook; drive breaker
   Closed -> Open -> HalfOpen -> Closed with hysteresis; assert lease admissions follow
   Lane B/C/D caps and kill switch denies; assert Lane A admission never throttled.
3. Integration test: saturate heavy lane and fast lane; assert real queue/BUSY counter
   increments feed `queue_pressure`/`backpressure_pressure` and circuit breaker opens
   when thresholds reached; assert recovery after cooldown.
4. Test pressure snapshot determinism and no allocation on decision path as already
   covered by unit tests; add end-to-end RPC assertions for telemetry fields.

### RRG-PG-06 — Fail-closed sensor policy and unified thresholds

Requirement:

- Missing/invalid/unreadable thermal or memory probes must not silently map to
  `NOMINAL`/`55 C`/`0 C`/`100%`. Enter explicit `SENSOR_UNAVAILABLE`/degraded pressure
  state: keep last-known-good reading with bounded max age, or clamp/defer heavy work
  fail-closed, and emit a WARN/CRITICAL alert with source/age. Tests must allow
  dependency injection of sensor readings so `/sys` mutation is not required.
- Unify thermal thresholds (`84 C` advisory vs `88 C` hard clamp) into one exported
  constant/policy table or enforce the stricter of the two consistently across
  ResourceLeaseManager, sentinel, kinematics, and RRG.
- Missing memory info must not fabricate 8 GiB/100% headroom.

Tests:

1. Inject missing hwmon, malformed temp string, out-of-range temp, missing meminfo,
   missing MemAvailable; assert fail-closed posture/error, alert emitted, no false
   NOMINAL, and Lane B/compute slots reduced or heavy deferred per policy.
2. Boundary tests at 83.999/84.0/87.999/88.0 C across all producers and consumers:
   assert one consistent decision; no interval where advisory says clamped but lease
   allows 2 slots.
3. Live clamp test at simulated/actual >=88 C with hysteresis exit <84 C; assert
   max_compute_slots=1, Ring1Cognitive yields, Lane A remains unaffected.

### RRG-PG-07 — Truthful telemetry and distinguishing advisory vs enforced

Requirement:

- `oss_kinematic_rebalance` must not record/return `APPLIED` unless enforcement actually
  occurred; return `ADVISORY` or apply throttling to real job admission. Consume
  `indexer_pacing_ms`/`lane_b_max_jobs` in the scheduler or stop claiming applied.
- `oss_sentinel_snapshot` must populate real `thermal_dt_milli_per_sec`,
  `active_background_jobs`, and queue/backpressure inputs; no hardcoded zeros.
- Separate counters: `queue_busy_total` (distinct rejected requests),
  `lease_exhausted_total`, `lease_retry_total`, `write_queue_high_water_bytes`,
  `shm_slots_active`, `shm_slot_exhausted_total`; remove retry inflation from
  `backpressure_total` or document it as retry attempts. Every counter must have a
  counter test proving delta = expected event count.
- Telemetry must record which controls are enforced vs advisory in the same payload
  consumed by UI/CDRM.

Tests:

1. Issue 1 rejected heavy request under thermal clamp; assert `lease_exhausted_total`
   increments by 1 while `lease_retry_total` captures handoff retries separately; assert
   current inflation (287 for 2 failures) cannot recur.
2. Pipelined flood producing 172 `BUSY_BACKPRESSURE`; assert `queue_busy_total`
   increases by 172 and server remains healthy; assert no silent counter inflation.
3. Arm kill switch; assert rebalance/sentinel report halted/degraded and do not claim
   `APPLIED`.
4. Check sentinel alerts for thermal slope and active jobs via injected inputs; assert
   RPC no longer hardcodes 0.

### CDRM-DR recovery tests (cross-cutting)

1. **SHM catastrophe recovery:** all 16 slots leaked by killed clients (K5-02) ->
   bounded reaper reclaims all; daemon active=0, threads baseline, new client attaches
   SHM or receives explicit fallback; no restart needed. Test then restart daemon under
   load and verify bootstrap token/socket cleanup and no stale leases.
2. **Queue/memory flood recovery:** K5-03 slow-reader flood and K5-04 fast flood;
   assert bounded RSS, bounded queue, circuit breaker/backpressure signals, server
   remains responsive to Lane A, and post-flood recovery returns snapshots/counters to
   baseline.
3. **Kill-switch incident lifecycle:** arm under load -> verified halt across all
   mutating/spawning paths -> audit/evidence/closed incident -> disarm -> safe resume;
   assert persisted signed journal/state MAC intact after daemon restart.
4. **Thermal clamp failover:** live hot host -> clamp compute slots to 1, reject extra
   index with clear reason, preserve Lane A PTY latency, cool below exit threshold ->
   slots recover to 2 with hysteresis; assert sensor loss transitions to fail-closed
   degraded state (RRG-PG-06) and recovery is observable.
5. **Deterministic receipts:** every CDRM/RRG test emits raw stdout/stderr and
   `git diff --stat` if code changes; no relaxing latency/memory thresholds to pass.

## Pod K5 Summary

The kernel has several solid controls: global single-lease SHM arbitration is race-safe
and recovers from holder SIGKILL; per-session SHM slots are bounded to 16 and sealed
memfd with MAC/SCM_RIGHTS and token authorization; heavy-lane indexing/search does not
starve PTY; live thermal clamp at 88 C reduces compute slots to 1 and rejects parallel
indexes cleanly; queue saturation returns structured `BUSY_BACKPRESSURE` and recovers.

The catastrophe-relevant gaps are:

1. Kill switch does not gate workspace transactions, process spawning, or indexing
   (K5-01, CRITICAL).
2. Session SHM slots and listener threads leak permanently on abrupt client death and
   silently degrade new clients (K5-02, HIGH).
3. Per-client output queues and client count are unbounded (K5-03, HIGH).
4. Lane A is not isolated inside FastControl: blocking `job_write`/fast RPCs can delay
   operator PTY I/O by 300-520 ms (K5-04, HIGH).
5. The RapidGovernor pressure policy core with fail-closed/hysteresis/breaker logic is
   not integrated at all (K5-05, HIGH).
6. Sensor failure fails open and thermal thresholds disagree (K5-06, MEDIUM).
7. Sentinel/rebalance are advisory with hardcoded inputs and inflated backpressure
   counters (K5-07, MEDIUM).
8. SHM slot exhaustion is silent (K5-08, LOW) and pipelined response order is not
   preserved (K5-09, LOW).

Do not wire CDRM as a merge of advisory RPCs only; first enforce RRG-PG-01 through
RRG-PG-07 and add the deterministic tests above.
