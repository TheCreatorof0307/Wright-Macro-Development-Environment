---
title: "Pod R Research — Rapid Resource Governance + Test-Time Scaling for Wright MDE"
status: research-complete
date: 2026-12-17
pod: "Pod R (RRG + TTS Research)"
scope: "Read-only ecosystem inspection and implementation specification; no source edits"
inputs:
  - "/home/kira0/wright-sde/docs/swarm/MEGA_SWARM_CHECKLIST.md"
  - "/home/kira0/wright-sde/ui/src/*"
  - "/home/kira0/wright-sde/crates/wright-kerneld/src/*"
  - "/home/kira0/wright-oss/kernel/*"
  - "/home/kira0/konektika-unified/manta/rust/src/navigation.rs"
---

# Rapid Resource Governance + Test-Time Scaling for the Wright MDE

This document specifies how to add **Rapid Resource Governance (RRG)** and **Test-Time Scaling (TTS)**
to the Wright MDE runtime itself. It is based on direct, read-only inspection of the current
Wright SDE UI, `wright-kerneld`, the Wright OSS bare-metal kernel, and the Manta-Ray
`TestTimeScaling` reference. Nothing in this document modifies source code.

Evidence tiers used throughout:

- **VERIFIED** — directly observed in source text, line numbers, or constants during this session.
- **DERIVED** — obtained by combining verified facts with explicit reasoning.
- **HYPOTHESIS** — proposed design or expected behavior that is not yet measured or implemented.

---

## 1. Verified Ecosystem Map

### 1.1 End-to-End Path (VERIFIED)

```text
MDE UI (Qt6 / C++20)
  ui/src/wright_fluid.*              FramePacer, displayRefreshHz, frameBudgetMs
  ui/src/wright_terminal.*           VT parser + single-shot paced paint
  ui/src/wright_agent_chat_panel.*   SSE stream + FramePacer UI flush
  ui/src/wright_swarm_graph.*        DAG animation + FramePacer
  ui/src/wright_swarm_panel.*        80 ms pulse timer, telemetry, sync RPC refresh
  ui/src/wright_rde_panel.*          eventfd bus wake, sync telemetry refresh
  ui/src/kernel_client.*             2 independent async RPC workers (general + fast)
  ui/src/sde_docks.cpp               PTY write/read/resize, workspace indexing, diagnostics
  ui/src/main.cpp                    bus wake, debounce timers, operations, smoke gates
        |
        |  UDS framed MessagePack RPC + sealed-memfd SHM fast path
        v
wright-kerneld (Rust, crates/wright-kerneld)
  main.rs                            inline ping, FastControl/HeavyIo RPC lanes,
                                     2 fast + 2 heavy workers, bounded queues,
                                     rde_resource_leases, OSS telemetry RPCs
  resource_lease.rs                  ResourceLeaseManager, 5 ExecutionLane values,
                                     88 C thermal clamp, slots, deadlines, snapshots
  oss_cognitive_scheduler.rs         4-lane pure scheduler + Kahan stats,
                                     currently NOT declared in lib.rs (orphan source)
  oss_sys_governor.rs                procfs/sysfs telemetry, renice/ionice,
                                     transient systemd-run cgroup v2 probe
  oss_compute_mesh.rs                WheatML/Manta-Ray readiness + Lane B job plans
  wright_bus.rs                      event bus topics: QueuePressure,
                                     HardwareTelemetry, LeaseUpdated
  supervisor.rs                      bounded job supervisor (8 concurrent jobs)
  rbac.rs                            policy tiers + hash-chained audit ledger
        |
        |  deployment / telemetry / policy surfaces
        v
Wright OSS bare-metal kernel (/home/kira0/wright-oss/kernel)
  resource_governor.c/.h             slices, charging, admit, breakers, PSI-like EMAs
  lease_manager.c/.h                 exclusive/shared resource leases, TTL, generation
  maia_runtime.c/.h                  Ring-2 VM slots, step budgets, fair-use reclaim
  maia_vm.c/.h                       deterministic stack VM, containment
  kmain.c / kmain64.c                100 Hz loop, boot selftests
```

### 1.2 MDE UI Inventory

| Component | Path and lines | Verified behavior | Relevant observation |
|---|---|---|---|
| Refresh and frame budget | `ui/src/wright_fluid.hpp:9-19`, `ui/src/wright_fluid.cpp:17-60` | `displayRefreshHz()` clamped to 24..240 Hz, fallback 60 Hz, overridable by `WRIGHT_TARGET_FPS`; `frameIntervalNs()`; `frameBudgetMs()` = 80% of frame interval | `frameBudgetMs()` exists but has no call sites in `ui/src` (VERIFIED by grep). |
| Frame pacer | `ui/src/wright_fluid.hpp:20-49`, `ui/src/wright_fluid.cpp:62-161` | One single-shot precise `QTimer`; `schedule(cb, urgent)` replaces pending callback; non-urgent aligns to display frame; urgent uses 0 ms; emits `frameExecuted(callbackMs)` | `frameExecuted` signal has no connection in `ui/src` (VERIFIED by grep). This is the natural TTS sample input. |
| Terminal frame pacing | `ui/src/wright_terminal.hpp:177-181,304-308`, `ui/src/wright_terminal.cpp:197-277,343-371` | `feedRawBytes()` parses immediately and records `lastParseMs_`; `schedulePaint()`/`requestFrame()` coalesce repaint through `FramePacer`; `onFrame()` paints or continues scroll animation | Urgent input uses `urgent=true`; streaming output uses non-urgent frame scheduling. |
| Agent chat streaming | `ui/src/wright_agent_chat_panel.hpp:105`, `ui/src/wright_agent_chat_panel.cpp:172,827-887` | `appendAssistantDelta()` accumulates `pendingUiDelta_`; `FramePacer` schedules `flushAssistantUi()`; hard cap `kMaxPendingUiChars = 64 * 1024` forces flush; `onStreamReadyRead()` parses SSE blocks | UI flush is already frame-coalesced; pressure scaling can adjust flush work/chunking without touching network parsing. |
| Swarm graph animation | `ui/src/wright_swarm_graph.hpp:22,169`, `ui/src/wright_swarm_graph.cpp:425,1281-1315` | Own `FramePacer`; `scheduleAnimation()` coalesces; `onAnimationFrame()` updates and reschedules while `hasActiveTransition()` | Decorative animation is a clear TTS reduction target. |
| Swarm panel timeline and telemetry | `ui/src/wright_swarm_panel.cpp:247-255,576-591,1812-1920,1921-1966,2143-2199` | Timeline uses an **80 ms `QTimer` pulse** while visible with PENDING/RUNNING rows; `refresh()` runs synchronous RPCs (`swarmPipelineList(...,5000)` and, in `refreshFrontierPosture()`, `rdeResourceLeases(3000)` + `rdeRing1Status(3000)`); bus poll schedules a 0 ms single-shot refresh | Two concrete pressure sources/gaps: sync RPCs on UI thread and fixed 80 ms pulse timer. |
| RDE panel telemetry | `ui/src/wright_rde_panel.cpp:383,455,834-920,887-920,986-1190` | Eventfd bus wake through `subscribeBusWake()` + `QSocketNotifier`; no polling QTimer for super-kernel/quorum tabs; `populateSuperKernel()` performs sync `rdeResourceLeases()` + `rdeRing1Status()` + `vcsOverlayList()`; displays slots/temperature/clamped/Ring 1, not backpressure counters | Zero-timer design is intentional (“Zero QTimers, eventfd-driven”). Sync refresh RPCs can still block the UI thread on eventfd bursts. |
| Async RPC workers | `ui/src/kernel_client.hpp:1197-1217,1931-1955,3652-3662`, `ui/src/kernel_client.cpp:1148-1265,2147-2260,6032-6090` | Two independent `AsyncWorkerState` queues: general worker and dedicated fast worker. Each is a single FIFO consumer thread (`QThread::create`) with its own UDS connection; max pending 64 (`kMaxPendingAsyncRpc`); rejects with `BUSY_BACKPRESSURE` or queue-deadline error; cancellation via atomic flag; no priority ordering inside a queue. | Fast lane is currently used only by PTY `job_write` (`sde_docks.cpp:368`), `job_resize` (`:3071`), `job_read` (`:3508`). General lane carries diagnostics (`main.cpp:6203,6727`) and workspace watch/index (`sde_docks.cpp:920-955`). |
| PTY controller | `ui/src/sde_docks.cpp:2957-2960,3045-3060,3127-3129,3260-3312,3411-3426,3492-3525` | Job wake is eventfd (`attachJobWakeNotifier`); 40 ms polling timer is only a fallback if wake fd unavailable; 75 ms single-shot resize debounce; write pump uses fast async lane with exactly one in-flight write. | Preserve eventfd-first behavior; do not introduce new polling. |
| Workspace indexing / diagnostics | `ui/src/sde_docks.cpp:924-975,977-993`, `ui/src/main.cpp:6193-6216,6713-6743,6744-6890` | `startAsyncGraphIndex()` uses general async lane with cancel flag and generations. `refreshWorkspace()` is a **synchronous** `indexWorkspaceGraph()` call on the caller’s thread. `runWorkspaceCheck()` performs blocking `intelDiagnostics()` calls plus up to 120 files and `execCapability` (`cargo check` 30 s timeout / `py_compile` 5 s) synchronously from UI action. | Major RRG admission/deferral candidate: diagnostics/check must move off the UI thread / become cancellable or leased. |
| Bus wake | `ui/src/main.cpp:5682-5779` | `attachBusWake()` uses eventfd + `QSocketNotifier`; `onBusWakeActivated()` drains eventfd and polls `client_.busPollEvents()`, then refreshes visible RDE, swarm, MDE, artifacts, policy panels synchronously | Event-driven, zero idle timer; burst handling is single-flight with `busDrainPending_`, but each event burst can trigger multiple sync panel refreshes. |
| Single-shot timers in shell | `ui/src/main.cpp:847-861,3184-3196,5610` | Diagnostics debounce 180 ms single-shot; layout save debounce 800 ms single-shot; toast/transient single-shot | These are coalescing timers, not polling timers. At rest they must remain inactive (comment at `main.cpp:854`: “zero timers active at rest (0.0% idle CPU)”). |
| OSS sys-governor UI | `ui/src/wright_oss_panel.cpp:296,584-630` | Explicit-refresh sparkline strip (“zero QTimer; updates on explicit refreshes”); Fabric tab calls sync `ossSysTelemetrySnapshot(20)` and can call sync `ossSysThrottlePid()` | Governor telemetry is operator-triggered, not continuous. |
| Settings | `ui/src/wright_settings.hpp:20-60`, `ui/src/wright_settings.cpp:69-260` | Schema-driven registry persisted to `~/.config/wright-sde/settings.json` with tiers and hash-chained audit; existing sections: Appearance, Editor, Agents & Providers, AI Engines, MCP & Tooling, Integrations, Kernel & Sanity, Keyboard & Shortcuts, Layout & Docking | No refresh, RRG, or TTS settings exist yet (VERIFIED by inspection of definitions). |
| Smoke gates | `ui/src/kernel_client.hpp:29-35`, `ui/src/main.cpp:11582-11750` | SHM p50 SLA constant `kShmLatencySlaNs = 10'000` ns (10 µs); UI VmRSS ceiling `160 MiB`; kernel idle CPU gate requires `IDLE_CPU_TICKS_DELTA=0` over 1.5 s | Note the prompt’s `<5us` wording: `oss_cognitive_scheduler.rs:7-9` describes Lane A SHM as “below five microseconds per round trip”, but the enforced current smoke constant is **10 µs**. Any RRG/TTS change must not regress either measured gate. |
| UI tests | `ui/src/wright_terminal_test.cpp:126-158,300-335`, `CMakeLists.txt:148-190` | Tests FramePacer coalescing/urgent/stats, terminal 8 MiB/s parse floor and paint frame occurrence; `wright-swarm-test`, `wright-dock-test` targets exist | New pure RRG/TTS library should get a new standalone test target without touching Pod T/U files first. |

### 1.3 Kernel Daemon Inventory (`crates/wright-kerneld`)

| Component | Path and lines | Verified behavior | Gap / observation |
|---|---|---|---|
| Resource leases | `resource_lease.rs:17-22,24-58,97-108,122-134,145-201,242-331,333-357,372-564,566-616,619-670` | `ExecutionLane` = `FastControl`, `HeavyCompute`, `SwarmOverlay`, `CiCdStage`, `Ring1Cognitive`. `THERMAL_CLAMP_C = 88.0`, cache TTL 250 ms, max slots 2, clamp to 1. `FastControl` consumes no compute slot and is never blocked. `Ring1Cognitive` returns `LEASE_THERMAL_YIELD` at clamp; compute lanes return `LEASE_EXHAUSTED_BACKPRESSURE` on slot or `MemAvailable` overflow. `LeaseGuard::check_deadline()` checks monotonic deadline; RAII drop releases. Thermal velocity from bounded history window. | VERIFIED gaps: (1) `acquire(..., timeout_ms)` is a deadline horizon, not a blocking wait; callers implement their own retry/sleep. (2) `io_budget_bytes` is recorded/reported but never enforced. (3) Memory check uses live host `MemAvailable` at acquire and only for slot-consuming lanes; `FastControl` skips memory checks. (4) No queue-pressure, latency-pressure, or RPC queue-depth inputs. (5) No `FastControl` telemetry in bus/snapshot. (6) Snapshot lacks per-lane counts/waits. |
| Kernel RPC lanes | `main.rs:15363,15588-15647,15649-15699,15750,15834-15945,15967-16250` | Inline `ping` bypasses worker queues; `classify_rpc_lane()` routes `rde_*`, `surface_*`, `ping`, terminal job RPCs, bus RPCs, `reindex_cancel`, etc. to `FastControl`, everything else to `HeavyIo`. Channels: `sync_channel(256)` fast, `sync_channel(32)` heavy. 2 fast + 2 heavy workers (`spawn_lane_workers`). On full channel returns `BUSY_BACKPRESSURE`. Responses carry `queue_wait_ns` and `exec_ns`. | VERIFIED gap: queue occupancy is local to `serve_uds_with_stop` channels; not exported to `SharedKernelContext` or snapshots. `oss_sys_telemetry`/`rde_resource_leases` cannot see worker queue pressure. |
| Lease RPC and telemetry | `main.rs:7451-7455,14465-14535,3940-4015` | `rde_resource_leases` returns snapshot fields including `max_compute_slots`, `active_compute_slots`, temperature (string + millic), slope, clamped, `ring1_allowed`, `mem_avail_kib`, backpressure/deadline/thermal-yield totals, active leases. `index_workspace_graph` acquires `HeavyCompute` with 64 MiB mem/io and retries 2 ms up to 300 ms; checks deadline. | `rde_resource_leases` is read-only telemetry; no admission or queue-pressure RPC. |
| Cognitive scheduler | `oss_cognitive_scheduler.rs:1-131,136-177,185-230,232-425,454-467,497-790,838-890` | Pure deterministic 4-lane scheduler: Lane A Operator, Lane B Sovereign Compute (`-j 2`), Lane C Synthesis (1 worker, nominal only), Lane D Quarantine. Postures `KILL_SWITCH > IMMUNE_LOCKDOWN > THERMAL_GUARD > MEMORY_GUARD > NOMINAL`; thermal guard ≥ 82 °C mean or slope ≥ +1.5 °C/s; memory guard < 20% avail; immune severity ≥ 80. Uses Kahan compensated sums and least-squares slope. `CognitiveScheduleDecision` carries BLAKE3 digest; `verify_lane_a_invariance`. | **VERIFIED ORPHAN:** `lib.rs:1-52` does not declare `pub mod oss_cognitive_scheduler;` and a repository-wide grep finds no reference in `lib.rs` or `main.rs`. The file and its tests are not compiled by the current crate targets. Its policy constants are therefore not active in the running daemon. |
| OS sys governor | `oss_sys_governor.rs:1-54,76-127,240-263,396-430,515-555,572-640,678-800` | Direct procfs/sysfs snapshot (`/proc/meminfo`, CPU MHz, hwmon thermal peak with 85 °C fallback, delegated cgroup controllers, top processes ranked RSS+CPU); protected process prefixes include `wright-kerneld`, `wright-ui`, `systemd`, `kwin`, `tensa`, `nii-`, `konektika`, `bound`, `postgres`, `valkey`, etc. `enforce_background_throttle()` applies `/usr/bin/renice` in 1..19 and optional `ionice -c 3`, reads back `/proc/<pid>/stat`, refuses protected PIDs, emits BLAKE3 receipt. `run_cgroup_scoped_probe()` validates argv and runs `/usr/bin/true` under `systemd-run --user --scope` with CPU/memory caps. | Enforcement is operator/RPC-on-demand, not an automatic loop; protected prefix check fails closed. Fallback thermal (85 °C) differs from `resource_lease.rs` fallback (55 °C) — see Risks. |
| Compute mesh | `oss_compute_mesh.rs:40-89,97-170,655-675,784-900`, `main.rs:13043-13126` | Read-only WheatML/Manta-Ray artifact and gateway readiness probe with BLAKE3 digest; `plan_wheatml_scoped_job()` / `plan_mantaray_scoped_job()` produce validated `systemd-run --user --scope` argv with CPU 10..150%, memory 256..4096 MiB, `TasksMax=32`, thread env caps (`OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`, `RAYON_NUM_THREADS` = 2). RPC `oss_compute_mesh_plan_job` returns spec only. | Planning/probing only; no daemon job runner in these paths. |
| Bus | `wright_bus.rs:20-30,220,282`, `main.rs` consumers | Topics include `HardwareTelemetry`, `LeaseUpdated`, `QueuePressure`; `clock_monotonic_ns()`; publish appends to sequence ring and wakes subscribers. `resource_lease.rs` publishes on thermal clamp, backpressure, deadline exceeded, non-FastControl acquire/release. | Existing topics are enough for event-driven UI updates; no new polling required. |
| Job supervisor | `supervisor.rs:17-18,426,1432-1446` | `MAX_CONCURRENT_JOBS = 8`, output ring 2 MiB, per-tick bounded read budget. | Does not consume `ResourceLeaseManager`; jobs spawned via supervisor are not lease-gated in this module. |
| RBAC / audit | `rbac.rs:1-33,399-681,700-760` | Tiered method authorization, keyed BLAKE3-MAC hash-chained audit ledger; read-only/telemetry methods allowed at lower tier. | Any new read-only RRG/TTS RPC must be explicitly added to the read-only allowlist (or it defaults to `Tier3Commit` at `rbac.rs:681-682`). That is a safety gate, not an automatic grant. |
| OpenMetrics export | `oss_metrics_export.rs:38-75`, `main.rs:13425-13491` | Deterministic OpenMetrics document from integer/flag inputs; includes host memory/temp, Konektika, TENSA, NII, mesh readiness, audit validity. | Does not yet include lease slots, backpressure/deadline/thermal-yield counters, or live governor posture/tail-latency stats. |

### 1.4 Wright OSS Bare-Metal Kernel Inventory (`/home/kira0/wright-oss/kernel`)

| Component | Path and lines | Verified behavior | Gap / observation |
|---|---|---|---|
| Resource governor | `resource_governor.h:1-30`, `resource_governor.c:1-27,35-81,152-335,338-371,422-455,503-555,558-647,650-730` | Up to 8 slices in system/user/task tree; per-slice CPU ticks, memory bytes, disk bytes charged through ancestors with saturating 32-bit arithmetic; limits `cpu_quota_pct`, `mem_max_kib`, `disk_max_kib` (0 = unlimited); `oss_gov_admit()` returns `OK`/`THROTTLE` (>90%)/`REFUSE`/`OOM`; per-slice breaker opens after 3 violations in 60 s (at 100 Hz), open 10 s, then one half-open probe (success closes, failure reopens); Q8.8 EMAs for pressure at 10 s/60 s with odd-integer division-residue precision. | VERIFIED integration gap: `oss_gov_init()` + `oss_gov_selftest()` run at boot (`kmain.c:437`, `kmain64.c:307`), but `oss_gov_tick_100hz()`, slice creation, charging, and admission have **no callers outside `resource_governor.c`** (repo grep). The governor is implemented and selftested, not wired to live tasks. |
| Lease manager | `lease_manager.h:1-60`, `lease_manager.c:42-121,218-375,437-470,487-723` | 32-slot table, 7 resources (`FB`, `ATA`, `PS2_KBD`, `PS2_MOUSE`, `SHELL`, `PLANT`, `OTA`); shared/exclusive modes; TTL clamped; handles encode slot+1 in low 6 bits + 26-bit per-slot generation to defeat ABA reuse; release requires owning task + exact generation; Ring-0 revoke requires generation match and records WARN audit; lazy expiry reaping in conflict scan + tick expiry audit. | VERIFIED integration gap: only `oss_lease_expire_tick()` is called from the 100 Hz loop (`kmain.c:544`, `kmain64.c:510`); `oss_lease_acquire/release/revoke/held_by` have no callers outside `lease_manager.c` (repo grep). It is a proven primitive awaiting consumers, not currently gating kernel subsystems. |
| Maia runtime | `maia_runtime.c:1-31,50-80,732-760,768-830,838-880,1032-1148`, `maia_runtime.h:21-24` | 8 persistent VM slots; `MAIA_RT_SLOT_STEP_BUDGET = 16384` lifetime steps; each `maia_rt_tick()` (called every 100 Hz tick in `kmain.c:545`, `kmain64.c:511`) advances every active started slot by `MAIA_RT_TICK_STEPS = 64` steps; fair-use reclaim halts a slot at lifetime budget with serial + audit record; denied caps/stack faults contain slot. | Active budget enforcement exists for Maia VMs, but it is not coupled to `resource_governor` slices or `lease_manager` resources. All active slots get equal tick steps (no priority/thermal scaling inside `maia_rt_tick`). |
| Maia VM | `maia_vm.c:1-36,33-45,299-380`, `maia_vm.h:26-27` | Frozen stack VM; `MAIA_MAX_OPS = 512`, `MAIA_MAX_STEPS = 4096`; `maia_vm_run()` clamps steps to `MAIA_MAX_STEPS`, checks caps against Ring-0 mask, faults contain payload and halt it; YIELD saves pc/stack for resumption; no dynamic memory/recursion/unbounded loops. | Good deterministic budget precedent. |
| ABI and boot | `oss_abi.h:54-73,120-175`, `kmain.c:380-560`, `kmain64.c:280-380,490-520`, `Makefile:1-70,75-155` | Ring 0/1/2 capabilities; boot selftests for governor, leases, Maia; 100 Hz PIT loop runs plant tick, lease expiry, Maia tick, every 4th tick scheduler + NII sweep; render ~25 FPS or immediate on dirty input; Makefile builds 32-bit and long-mode 64-bit kernels with `-Werror`, `-mno-sse -mno-mmx`. | Any new bare-metal selftest must stay freestanding C11, no floating point, no 64-bit division (matches `resource_governor.c` rules), and pass the existing QEMU script (`tests/verify_oss_baremetal.sh`). |

### 1.5 Manta-Ray Test-Time Scaling Reference (VERIFIED)

| Item | Path and lines | Behavior |
|---|---|---|
| Data structures | `${KONEKTIKA}/manta/rust/src/navigation.rs:492-507` | `BudgetSubsystem { name, base_budget_ms, actual_budget_ms, priority, actual_time_ms, over_budget_count }`; `TestTimeScaling { target_frame_ms, subsystems: Vec, budget_scale, frame_history: Vec (cap 120), pressure }`. |
| Registration | `navigation.rs:510-529` | `TestTimeScaling::new(target_fps)` sets `target_frame_ms = 1000.0 / target_fps`; `register(name, base_ms, priority)` appends subsystem with budget = base. |
| Pressure update | `navigation.rs:531-559` | Appends frame_ms to history (keeps last 120). Once at least 30 samples exist, averages last 30, computes `ratio = avg / target_frame_ms`, `target = max(ratio - 1.0, 0.0) * 2.0`, then `pressure = pressure * 0.9 + target * 0.1`. If `pressure > 0.5`, `budget_scale = max(budget_scale - 0.05, 0.1)`; else if `pressure < 0.1`, `budget_scale = min(budget_scale + 0.02, 1.0)`. Updates every subsystem `actual_budget_ms = base_budget_ms * budget_scale`. |
| Affordability and accounting | `navigation.rs:561-579` | `can_afford(idx, estimated_ms)`: returns true for out-of-range index; otherwise `estimated_ms <= actual_budget_ms * 0.8`. `record_time(idx, actual_ms)`: EMA `actual_time_ms = actual_time_ms*0.9 + actual_ms*0.1`; increments `over_budget_count` if `actual_ms > actual_budget_ms`, else decrements toward 0. |
| FFI | `navigation.rs:660-704` | `manta_tts_new`, `manta_tts_free`, `manta_tts_register`, `manta_tts_update_pressure`, `manta_tts_get_scale`, `manta_tts_get_pressure`. Null guards return safe defaults (1.0 scale, 0.0 pressure). |
| Pipeline example | `manta/rust/src/pipeline.rs:69-95` | `LoadDistributor` registers render 15 ms / physics 8 / navigation 5 / perception 3 / reasoning 2; calls `tts.update_pressure(frame_time_ms)` per stage and uses `depth = tts.get_scale()` to scale perception range. |

### 1.6 Verified Gaps Summary

1. **No MDE-specific governor runtime.** `ResourceLeaseManager` governs compute leases, and kernel RPC lanes isolate fast vs heavy RPCs, but there is no pure MDE admission/deferral policy that combines thermal, RAM, queue depth, response latency, and frame pressure into one auditable decision.
2. **`oss_cognitive_scheduler.rs` is orphaned** (not declared in `lib.rs`), despite encoding a strong deterministic 4-lane policy. Its tests do not run today.
3. **No queue/latency pressure feedback.** Kernel channel depths are unreachable from snapshots; UI async queues expose only `pendingAsyncRpcCount()` and per-request response errors. Responses already carry `queue_wait_ns` / `exec_ns` (`main.rs:15865-15881`) but UI does not aggregate them.
4. **Synchronous UI-thread RPCs in background/telemetry panels.** `WrightSwarmPanel::refresh()`, `WrightSwarmPanel::refreshFrontierPosture()`, `RdeSessionsPanel::populateSuperKernel()`, `WrightOssPanel` Fabric refresh, `WorkspacePanel::refreshWorkspace()`, and `runWorkspaceCheck()` can block on UDS RPCs from the main thread. Under heavy indexing or load this can stall rendering and input.
5. **Timers exist that are not frame-paced.** `TaskTimelineWidget` uses an 80 ms repeat timer (`wright_swarm_panel.cpp:247-255`); PTY fallback poll uses 40 ms (`sde_docks.cpp:2957-2960`); diagnostics/layout debounce are single-shot 180 ms/800 ms. At rest none should run, but the 80 ms pulse is a candidate for frame pacing/TTS.
6. **Frame pacer telemetry is unused.** `FramePacer::frameExecuted(callbackMs)` is emitted but not connected; `frameBudgetMs()` has no callers. There is no pressure controller and no subsystem budgets.
7. **Telemetry surface mismatch.** The RPC returns `thermal_slope_c_per_s`, `ring1_allowed`, `mem_avail_kib`, `backpressure_total`, `deadline_exceeded_total`, `thermal_yields_total`, but `wright_swarm_panel.cpp:1921-1966` and `wright_rde_panel.cpp:1070-1120` display only slots/temperature/clamped; OpenMetrics export omits lease counters entirely.
8. **Two thermal fallback/guard conventions.** `resource_lease.rs` fallback 55.0 °C and hard clamp 88.0 °C; `oss_sys_governor.rs` fallback 85.0 °C; `oss_cognitive_scheduler.rs` guard 82.0 °C / slope +1.5 °C/s. Any unified policy must explicitly declare which thresholds apply and fail closed when sensors are missing.
9. **Wright OSS governor/lease primitives are selftested but not wired into live kernel tasks.** `oss_gov_tick_100hz()` and `oss_lease_acquire()` have no production callers.

---

## 2. Rapid Resource Governance (RRG) Design for the MDE

### 2.1 Goals and Invariants

- **Interactive first:** Lane A (terminal input/echo, PTY read/write, editor/dock repaint, SHM `ping`/premise validation, UI event loop) is never blocked or throttled by background work, even under thermal clamp, RAM pressure, queue saturation, or breaker-open state.
- **Fail closed for background only:** background/advisory work (indexing, diagnostics, swarm polling, telemetry refreshes, optional agent flows) is deferred or rejected with stable machine codes when telemetry is stale/implausible or breakers are open. Lane A continues with reduced optional decoration (TTS), never blocked.
- **Zero idle timers:** governance transitions are event-driven (frame completion, bus eventfd wake, RPC completions, explicit operator actions, thermal sample on demand) and never require a repeating polling timer.
- **SHM invariant:** do not add RPC calls or blocking work to the SHM `ping`/`validate_premise` fast path. Current enforced smoke SLA is `kShmLatencySlaNs = 10'000` ns (10 µs), and the Lane A design doc targets sub-5 µs; preserve both. Any RRG telemetry sampling is pull-on-demand (UI asks at explicit/coalesced refresh points) or piggybacks on existing bus events, never per-ping RPC.
- **Measured enforcement:** every admitted/deferred decision is accompanied by counters and stable reasons so tests can assert behavior instead of relying on best-effort thresholds.
- **Observability without new threads:** pure policy evaluator plus atomics/mutex-protected fixed-size state; UI side keeps a single-threaded controller on the Qt event loop.

### 2.2 Lane and Priority Model for the MDE

Map MDE work onto the existing lane vocabulary (VERIFIED existing values should not be renamed in the first slice; see `resource_lease.rs:24-58`, `oss_cognitive_scheduler.rs:136-177`, `main.rs:15649-15699`):

| MDE lane | Priority | Work | Existing path | Admission behavior |
|---|---|---|---|---|
| **Lane A — Interactive Operator** | P0 | Terminal PTY read/write/resize/interrupt, keyboard input echo, SHM ping/validate, editor edits/save, dock layout changes, urgent repaint, window/event loop | `enqueueFastAsyncRpc()` (`kernel_client.cpp:2157`), kernel `FastControl` RPC lane (`main.rs:15649`), `FramePacer` urgent=true | Never deferred by RRG. Optional decorative work (scroll animation, DAG animation, pulse) may be scaled down by TTS. |
| **Lane B — Interactive Auxiliary** | P1 | On-demand editor diagnostics (`intel_diagnostics`), explicit workspace indexing (`index_workspace_graph` / `watch_workspace`), explicit `Check Workspace`, visible panel telemetry refresh, agent chat stream flush | General async lane + kernel `HeavyIo`; indexing acquires `HeavyCompute` lease | Admit with bounded queue/timeouts; coalesce and cancel stale generations; defer when posture is degraded or queue/latency pressure high. Move off UI thread. |
| **Lane C — Background Maintenance** | P2 | Swarm panel auto-refresh from bus polls, RDE telemetry refresh, artifact/policy/mde panel event-driven refreshes, layout autosave persistence, non-visible diagnostics | Eventfd bus wake + synchronous refresh calls today | Coalesce per bus burst; only one in-flight refresh per panel; skip/defer under pressure; resume on next event/operator action (no catch-up storm). |
| **Lane D — Quarantine / Untrusted and Expensive** | P3 | Optional agent/NMI flows (gated by `kernel.enableAgents`), swarm pipeline shell stages (`CiCdStage`), untrusted payloads, external tool execution (`execCapability`), CI/CD jobs | `CiCdStage`/`SwarmOverlay` leases; RBAC tiers; kernel agent gate | Admit only when posture is nominal and budget available; fail closed on degraded posture/queue pressure; never preempts Lane A/B. |

**DERIVED mapping note:** existing `oss_cognitive_scheduler.rs` has 4 lanes with hard caps (Lane B `-j 2`, Lane C 1 worker nominal-only, Lane D quarantine). MDE UI work is mostly Lane A/B/C; this design reuses the 4-lane policy for daemon-level background/mesh jobs and adds an MDE-specific admission layer above RPC/client queues rather than inventing a conflicting fifth UI lane.

### 2.3 Pressure Inputs

Collect only cheap, already-available signals:

| Input | Source (VERIFIED) | Proposed use (HYPOTHESIS) |
|---|---|---|
| Package thermal °C | `ResourceLeaseManager::snapshot()` (`resource_lease.rs:594-616`), `oss_sys_governor` hwmon peak (`:396-426`) | Guard thresholds: keep hard clamp 88 °C for `Ring1Cognitive`; apply 82 °C / slope +1.5 °C/s degraded posture for background deferral (matches `oss_cognitive_scheduler` constants). Missing sensor must be treated as degraded for background, not as 0 °C. |
| Thermal slope dT/dt | `resource_lease.rs:301-331` (`thermal_velocity_c_per_s`) | Early degradation before hard clamp; predictive deferral of background refresh/indexing. |
| Available RAM | `resource_lease.snapshot().mem_avail_kib` or `/proc/meminfo` | Keep Lane A 2 GiB floor concept from `oss_cognitive_scheduler` (`LANE_A_RESERVED_MEM_MIB`). Defer lanes B/C/D when available memory < 20% or below Lane A floor + headroom. |
| Lease slots | `active_compute_slots` vs `max_compute_slots` | Background indexing/swarm already backpressured by leases; MDE admission can pre-defer to avoid pointless retry loops. |
| Async RPC queue depth | `pendingAsyncRpcCount()` (`kernel_client.cpp:2232`) and per-lane queue sizes (new accessor) | Normalize by cap (`kMaxPendingAsyncRpc = 64`): pressure = depth/cap. Fast lane must stay isolated; warning threshold on general lane only. |
| Kernel queue pressure | Per-response `queue_wait_ns` / `exec_ns` (`main.rs:15865-15881`) + new atomic channel depth counters | Track EWMA of queue wait and recent p95; defer background and coalesce when wait exceeds explicit target. New counters should be incremented on `try_send`/worker receive in `serve_uds_with_stop` and exposed via a new read-only RPC. |
| Operation latency | `FramePacer::frameExecuted(callbackMs)`, terminal `lastParseMs_`, panel refresh RPC latency | Feed TTS pressure and RRG latency breaker. |
| Failure/backpressure counters | `backpressure_total`, `deadline_exceeded_total`, `thermal_yields_total` (`resource_lease.rs:104-106`) | Circuit breaker/telemetry input; UI must display them (gap fix). |
| TENSA/kill switch posture | If existing status is available via `oss_tensa_immune_snapshot` / RBAC policy | If operator kill switch or immune lockdown is active, defer lanes C/D and require operator action to resume. Do not read secrets or add live daemon probes in RRG hot path. |

### 2.4 Admission, Deferral, and Circuit Breaker (Concrete)

Introduce a pure, deterministic decision function in a new kernel module (for testability and auditability), which mirrors the existing `oss_cognitive_scheduler.rs` design:

```text
RrgInputs {
  now_mono_ns, posture (from thermal/RAM/immune/kill switch),
  thermal_temp_c, thermal_slope_c_per_s, mem_avail_mib, mem_total_mib,
  compute_slots_active, compute_slots_max,
  rpc_fast_depth, rpc_heavy_depth, rpc_fast_cap, rpc_heavy_cap,
  queue_wait_ewma_us, exec_time_ewma_us,
  frame_pressure (from UI TTS),
  telemetry_age_ms, telemetry_valid
}

RrgRequest {
  lane, priority, work_class (Interactive | Diagnostics | Index | Refresh | Persist | Agent | ShellStage),
  estimated_ms, cancellable, coalesce_key
}

RrgDecision {
  action: Admit | Defer | Coalesce | Reject | Quarantine,
  reason_code, max_wait_ms, max_workers, retry_after_hint_ms,
  budget_scale, decision_blake3
}
```

Rules (HYPOTHESIS; thresholds must be configurable and tested):

1. **Lane A always `Admit`** regardless of pressure/breaker state. Optional decorative work is not admitted through RRG; it is scaled via TTS.
2. **Telemetry freshness:** if telemetry is older than cache TTL and cannot be refreshed cheaply (e.g., max age 1 s), lanes C/D `Defer` with `TELEMETRY_STALE`; lane B `Defer` if non-cancellable, otherwise allow one probe with short deadline. Never fabricate cool temperature.
3. **Thermal guard:** at ≥ 82 °C or slope ≥ +1.5 °C/s: lane C `Defer` (or Coalesce to operator-visible only), lane D `Reject`/`Defer`, lane B allowed only if estimated_ms below small budget and cancellable. At ≥ 88 °C hard clamp: lane C/D deferred; lane B deferred except already-running cancellable work which is signaled to stop at next check; `Ring1Cognitive` continues to yield via `LEASE_THERMAL_YIELD`.
4. **Memory guard:** if available RAM < 20% or < Lane A floor + headroom, defer lanes C/D; reject new large memory estimates in lane B; never touch Lane A.
5. **Queue pressure:** if general async queue depth ≥ 75% of cap or kernel heavy queue ≥ 75%, defer/coalesce lane C and reject new lane D; if fast queue depth ≥ 50% (should be only PTY traffic), shed optional work from fast lane and investigate; never time out in-flight PTY writes.
6. **Latency pressure:** if EWMA frame/operation pressure from TTS > 0.5, scale lane C refresh cadence down (event coalescing) and reduce budget scale; do not increase polling.
7. **Circuit breaker per `(lane, work_class)`** (background classes only):
   - Closed: admit per rules.
   - Open after N=3 violations within 60 s window (violations = queue-deadline expiry, `BUSY_BACKPRESSURE`, deadline exceeded, telemetry-stale deferral for a probe, or TTS scale pinned at minimum with repeated over-budget records). Open for a cooldown (e.g., 10 s, matching bare-metal governor's 10 s at 100 Hz) and reject lane C/D with `RRG_BREAKER_OPEN`; Lane A unaffected.
   - Half-open: allow exactly one probe request; success returns closed; failure reopens with doubled cooldown up to a cap (e.g., 60 s).
   - All transitions emit existing bus `QueuePressure` (or a dedicated topic if added) with stable reason codes and increment counters. No per-tick timer: state uses monotonic timestamps evaluated on the next request/event; no background thread or timer.
8. **Deferral is not spinning:** rejected/deferred callers receive `retry_after_hint_ms` and must either wait for a bus event/operator action or a single-shot coalesced retry timer that is canceled if conditions/work disappear. Remove fixed 2 ms/15 ms retry sleeps from UI paths where possible; keep kernel-side bounded retries for lease handoff.
9. **Coalescing keys:** `refresh:swarm`, `refresh:rde`, `refresh:oss`, `refresh:artifacts`, `refresh:policy`, `index:<root>`, `diagnostics:<path>`, `layout_save`. At most one pending/in-flight operation per key; newer request supersedes pending with generation/cancel flag (existing generations in `sde_docks.cpp:924-975` and `main.cpp:6713-6743` are the pattern to generalize).
10. **No busy-wait kernel polling:** kernel-side admission uses atomics for queue depths and computes on request; lease manager remains event-driven. `serve_uds_with_stop` already uses `poll()` with wake pipe/inotify; adding atomic counters has no timer cost.

### 2.5 Fast Path and Async Isolation

- **Keep the existing two-worker split** (`asyncWorker_` general, `fastAsyncWorker_` fast) and the kernel `FastControl`/`HeavyIo` lane split. Add explicit per-lane accounting:
  - UI: `enqueueAsyncRpcOn` increments lane depth/counters on enqueue, completion, cancellation, queue-deadline expiry, and `BUSY_BACKPRESSURE`; expose `pendingAsyncRpcCount(lane)` and last wait/exec samples without locking on the hot path beyond the existing mutex.
  - Kernel: track `fast_queue_depth`, `heavy_queue_depth`, `fast_queue_max`, `heavy_queue_max`, `queue_full_rejects`, plus EWMA/max `queue_wait_ns` per lane. Publish in a new read-only snapshot RPC; do not touch inline `ping`.
- **Protect SHM:** the SHM path (`negotiate_shm`, sealed memfd, slot lease) is handled by the dedicated SHM worker (`spawn_shm_worker` in `main.rs` around worker startup at `:15990-16020`). RRG must not add synchronous snapshot calls inside `callRpc`/SHM send path. UI collects pressure asynchronously (on existing bus events or explicit/coalesced refresh) and caches it in atomics/plain fields on the UI thread.
- **Remove blocking UI-thread RPCs only where Pod T/U integration allows:** move `WrightSwarmPanel::refreshFrontierPosture()`, `RdeSessionsPanel::populateSuperKernel()` telemetry calls, `WrightOssPanel` Fabric refresh, and `WorkspacePanel::refreshWorkspace()` to the general async lane with generation checks; `runWorkspaceCheck()` must run its loop off the UI thread (or via an async kernel RPC per file with bounded concurrency) and never block painting. The initial implementation pod should provide the RRG executor in new files, then integrate calls in Pod T/U-owned files through coordinator-approved hooks. Note: `runWorkspaceCheck` also calls `execCapability` with 30 s timeout; under RRG it must be cancellable and gated as Lane B/D depending on tool class.

### 2.6 Kernel and UI Responsibilities

**Kernel daemon (Rust):**

- New pure module, e.g., `crates/wright-kerneld/src/mde_rrg.rs`:
  - fixed-size state/counters, pure `decide(&RrgInputs, &RrgRequest) -> RrgDecision`, breaker table, atomic counters, deterministic `decision_blake3` canonical encoding (pattern: `CognitiveScheduleDecision::recompute_decision_blake3` in `oss_cognitive_scheduler.rs:376-425`).
  - No I/O, no clocks, no environment reads inside `decide`; callers pass monotonic timestamp and sampled telemetry (pattern: `compute_cognitive_schedule` pure function).
- Wire `oss_cognitive_scheduler` into `lib.rs` (add `pub mod oss_cognitive_scheduler;`) and run its existing tests; decide whether its policy is exposed via a read-only RPC (e.g., `mde_rrg_cognitive_preview`) or merely used as the pure policy core. Do not duplicate lane constants; reference or explicitly document mapping.
- Extend `SharedKernelContext` with lane queue counters updated by `serve_uds_with_stop` / `spawn_lane_workers`; no change to inline ping path.
- Add read-only RPCs:
  - `mde_rrg_snapshot`: returns leases/thermal/memory summary, kernel queue depths/caps/rejects, EWMA latency, posture, counters, last decisions (bounded), schema version, `kernel_us`.
  - Optional pure `mde_rrg_decide` for under-test evaluation (no side effects; echoed request id).
  - RBAC: explicitly add these to read-only tier allowlist (`rbac.rs:399-681`); because unknown methods default to `Tier3Commit` at `:681-682`, omission would break UI reads.
- Extend `resource_leases_to_msg`/snapshot with per-lane active counts and queue/metrics as additive fields (do not break existing field names). Keep `FastControl` behavior unchanged.
- Extend OpenMetrics input with lease backpressure/deadline/thermal-yield counters and RRG posture/reject counters as additive gauges/counters.
- Consider exposing `oss_gov_pressure`-style manual action? Do **not** auto-renice/ionice or auto-create cgroups for MDE UI; `oss_sys_governor` explicitly protects `wright-ui`/`wright-kerneld` and background throttling is operator-triggered. RRG focuses on admission/deferral of MDE work.
- Bare-metal Wright OSS: no source change required for RRG to work on MDE. If later wiring the bare-metal governor into live tasks, treat it as a separate pod: call `oss_gov_tick_100hz()` from the 100 Hz loop, create slices for kernel/user/task, charge CPU/mem per task, call `oss_gov_admit()` before task spawn, and consume `oss_lease_acquire()` for resource edges; preserve freestanding C11/no-float/no-64-bit-division constraints and existing selftests.

**MDE UI (C++20/Qt6):**

- New module `ui/src/wright_rrg.hpp/.cpp`:
  - `enum class Lane { Interactive, InteractiveAux, Background, Quarantine }`, `enum class WorkClass`, `struct PressureInputs`, `struct Decision`, `enum class Reason`.
  - `class RrgController : public QObject` living on the UI thread; no QTimer member. Inputs updated from: `FramePacer::frameExecuted` sample connections, async worker completion callbacks, kernel `mde_rrg_snapshot` response (only on explicit/event-driven refresh), and bus events. Exposes `canAdmit(request)`, `recordOutcome(request, outcome)`, `pressureSnapshot()`, counters, optional `blake3` digest (if BLAKE3 lib available to UI; `wright_ipc` already links BLAKE3 via `kernel_client`; otherwise deterministic checksum/FNV + kernel digest for authoritative).
  - `request` results carry reason codes and `retry_after_hint_ms`; call sites use them for coalescing/deferring, not busy loops.
  - Event-driven breaker: opening/closing evaluated on requests and on monotonic time passed to the call; no timer.
  - Connected to existing `FramePacer::frameExecuted` without changing `FramePacer` API in the first phase (connect in new module or in coordinator patch).
- Policy source of truth: UI admission is advisory/fast-path optimization; kernel RRG snapshot + lease manager + RPC lane backpressure are authoritative enforcement. When kernel is offline/stale, UI fail-closed for lanes C/D (no background refresh storms; retain user-triggered controls with explicit errors).
- Telemetry surfacing:
  - Extend `wright_swarm_panel.cpp:1921-1966` and `wright_rde_panel.cpp:1070-1120` to display existing backpressure/deadline/thermal-yield counters and mem avail, plus RRG posture (compact text; no extra timer).
  - Add no always-running polling. Use existing eventfd wake and operator Refresh actions.
  - Optional status tooltip update on existing status bar updates (`main.cpp:6929-6990`) without new timers.
- Replace fixed repeat/pulse timers where possible:
  - `TaskTimelineWidget` 80 ms pulse timer (`wright_swarm_panel.cpp:247-255`) should become frame-paced/TTS-driven scheduling via `FramePacer` (or stop animation when TTS scale below floor) in a later UI pod; keep behavior only while visible with active rows.
  - Keep single-shot debounce timers (`diagDebounceTimer_`, `layoutSaveTimer`) but ensure they are started only when work exists and stopped/cancelled appropriately; they are not idle polling.

### 2.7 Failure Modes (RRG)

| Failure | Expected behavior | Test |
|---|---|---|
| Thermal sensor missing / NaN | `telemetry_valid=false`; background deferred with `TELEMETRY_STALE`/`SENSOR_UNAVAILABLE`; Lane A continues. Observe existing fallback discrepancy (55 vs 85) and eliminate ambiguity in new inputs. | Simulated temp `None` + mock `/proc`; assert deferral and Lane A admit. |
| Sensor hot 95 °C | Lane C/D deferred/rejected; Lane B only tiny cancellable; Lane A admitted; existing lease clamp tests unchanged. | Use `set_simulated_temp_c(Some(90.0))` style test hook, unit tests. |
| RAM exhausted | Lane C/D deferred; large Lane B rejected; Lane A admitted. | Simulated low `MemAvailable`; unit test. |
| Heavy queue full / `BUSY_BACKPRESSURE` | UI coalesces/defer background; fast lane traffic remains unaffected; circuit breaker records violation. | Saturate mock worker queue in UI test; assert fast queue remains empty/functional. |
| Breaker open | Lane C/D reject with `RRG_BREAKER_OPEN`; Lane A unaffected; half-open single probe after cooldown; no background timer. | Pure breaker state machine test with injected monotonic timestamps; assert no QTimer objects/timers active. |
| Stale telemetry during kernel offline | UI fail-closed for background; explicit operator refresh returns clear error, no retry storm. | Unit test controller with `connected=false` and advancing time; assert no admitted background. |
| Burst of bus events | Coalesce per key; one in-flight; newer supersedes pending via generation/cancel; drain loop bounded. | Bus burst test with mocked responses; assert request count bounded. |
| Cancel during in-flight | Cancel flag checked before dispatch and on completion; callback ignored by generation; queued task dropped. | Existing patterns (`sde_docks.cpp` write pump / index generation) extended; test cancellation. |
| Double/ghost timer at idle | No active QTimer after operations settle; `IDLE_CPU_TICKS_DELTA=0` gate retained; UI timer test enumerates active timers. | Smoke test F6 plus new explicit test finding children timers with `isActive()`. |
| RRG telemetry adds latency | SHM `ping`/`validate_premise` p50 unchanged; no RRG work in SHM path. | Existing F6 SHM p50 < 10 µs gate; kernel Lane A p99 test (`main.rs:17710`). |

---

## 3. Test-Time Scaling (TTS) Design for the MDE

### 3.1 Controller Adapted from Manta-Ray

Port the Manta-Ray `TestTimeScaling` model (`navigation.rs:492-583`) into a new deterministic UI module `ui/src/wright_tts.hpp/.cpp` (no Qt widgets, no timers, no allocation in hot paths: fixed `std::array<SubsystemBudget, N>` with a `Subsystem` enum and `std::string_view`/name table if needed).

Core state (matching Manta semantics where useful, VERIFIED):

- `target_frame_ms`: derived from `wright::fluid::displayRefreshHz()` / `frameIntervalNs()`. Recommend using the explicit `frameBudgetMs()` (80% of interval) as the operation target to leave headroom for compositor/paint, or keep both: `target_frame_ms = 1000/hz` and `usable_frame_ms = 0.8 * target_frame_ms`. (DERIVED recommendation; Manta uses `1000/target_fps` directly.)
- `frame_history`: rolling window (cap 120). For deterministic startup, either require ≥ 30 samples as Manta does, or initialize with a bounded seed count configurable in tests; **do not change the hysteresis constants silently** — keep `pressure > 0.5`, `pressure < 0.1`, `scale -= 0.05` floor `0.1`, `scale += 0.02` ceiling `1.0` as defaults, and make them compile-time constants with test seams. (Manta exact constants are VERIFIED.)
- Pressure computation: recent 30-sample average / target, `target = max(ratio - 1.0, 0.0) * 2.0`, EMA `pressure = pressure*0.9 + target*0.1`; budget scale changes by hysteresis.
- Per-subsystem: `base_budget_ms`, `actual_budget_ms = base * scale`, `priority`, `actual_time_ms` EMA (0.9/0.1), `over_budget_count`. `can_afford(idx, estimated_ms)` uses `estimated_ms <= actual_budget_ms * 0.8`; invalid index returns true (safe default like Manta) or explicit false in MDE wrapper (decide in implementation; Manta returns true).
- Additional MDE needs beyond Manta (DERIVED):
  - Multiple clocks/budgets: per-frame subsystems share `frame_ms`; operation subsystems (workspace indexing, diagnostics) use separate target operation ms and their own pressure/history or a scaled budget derived from the frame controller, so a 5 s indexing job does not distort the 16 ms frame average. Recommend two controller instances or one controller with `BudgetDomain { Frame, Operation }` and independent history; keep code shared.
  - Explicit `record_overrun_clamped`/saturating counters and snapshot for telemetry; no unbounded `Vec` growth (fixed capacity).
  - Optional deterministic digest of controller snapshot for tests, only if needed; no wall-clock/RNG.
  - Clamp scale to `[0.1, 1.0]`; when pressure exceeds a high watermark for consecutive updates, allow TTS to signal "shed optional work" rather than approaching zero silently.

### 3.2 Subsystem Budgets and Consumers

Base budgets below are **HYPOTHESIS starting points**, not measured facts; the implementation pod must calibrate from actual `FramePacer::frameExecuted`/`record_time` telemetry and keep them configurable, with tests asserting monotonic scaling rather than magic absolute performance.

| Subsystem | Domain | Base budget suggestion | Current hook (VERIFIED) | TTS behavior under pressure |
|---|---|---|---|---|
| Terminal parse + repaint | Frame | Parse is immediate; repaint budget within frame budget (~4-8 ms of 16.7 ms at 60 Hz) | `wright_terminal.cpp:197-277` (`lastParseMs_`, `bytesIngested_`), `:343-371` (`FramePacer`), `:1815+` paint | Never delay input echo/urgent frames. Scale optional scroll animation (skip/coarsen steps), skip redundant non-urgent repaint coalescing; if parse itself over budget, schedule repaint at most once per frame and increase coalescing; urgent always runs. |
| Agent chat streaming | Frame | ~2-4 ms per UI flush | `wright_agent_chat_panel.cpp:827-887`; `FramePacer` | Increase `pendingUiDelta_` flush batching/coalescing; skip intermediate scrollbar relayout where safe; keep 64 KiB hard cap; never drop final text. Under severe pressure allow fewer flushes per frame via TTS gate, flush on completion. |
| Swarm graph animation | Frame | ~4-8 ms | `wright_swarm_graph.cpp:1281-1315`; `FramePacer` | Reduce/skip decorative transition frames, extend frame interval for non-urgent animation, stop pulse at floor scale; keep static graph and selection immediate. |
| Swarm timeline pulse | Frame | Same as graph or lower | `wright_swarm_panel.cpp:247-255` fixed 80 ms `QTimer` | Convert to frame-paced scheduling controlled by TTS; at low scale stop pulse animation (no timer) while keeping rows visible. |
| Dock layout / autosave | Operation/deferred | Layout JSON build/save small; debounce 800 ms | `main.cpp:3184-3196`, `wright_docking.cpp:1946-...` | Coalesce further under pressure; defer non-critical persistence via single-shot/deferred hook but never lose dirty state; save on explicit close/reset/idle if persistence enabled; remove timer when no dirty layout. |
| Workspace graph indexing | Operation | Separate operation budget; indexing is chunked/cancellable in kernel (`index_workspace_cancellable` referenced at `main.rs:4010+`), currently blocking UI path `refreshWorkspace()` at `sde_docks.cpp:977-993` | `startAsyncGraphIndex` `sde_docks.cpp:924-975`, kernel lease/heavy lane | Under pressure defer new indexing (RRG), reduce concurrent chunk/workers (kernel `-j 2`/Lane B policy), cancel stale generation, keep UI responsive; explicit operator index request should show progress/cancel rather than blocking. |
| Diagnostics | Operation/background | Debounce 180 ms single-shot | `main.cpp:847-861` (per-editor debounce), `:6713-6743` async inline diagnostics, `:6744-6890` workspace check | Under pressure widen debounce/coalesce, defer non-visible file diagnostics, make workspace check cancellable and chunked; never spam RPCs per keystroke. |
| Telemetry/probe panels | Background | No periodic timer; event-driven | `wright_oss_panel.cpp:584-630`, `wright_rde_panel.cpp:1059-1120`, bus wake `main.cpp:5682-5779` | Coalesce refresh to bus burst/operator action; skip refresh when RRG breaker open; preserve eventfd-first architecture. |

### 3.3 API Shape (C++ Proposal)

```cpp
namespace wright::tts {

enum class Domain { Frame, Operation };
enum class Subsystem : std::size_t {
    TerminalParsePaint, AgentChatStream, SwarmGraphAnimation, SwarmTimelinePulse,
    WorkspaceIndex, DockLayout, Diagnostics, TelemetryRefresh, Count
};

struct Snapshot {
    double target_ms;
    double pressure;
    double budget_scale;
    double subsystem_actual_ms[static_cast<std::size_t>(Subsystem::Count)];
    double subsystem_budget_ms[static_cast<std::size_t>(Subsystem::Count)];
    std::uint64_t over_budget_counts[static_cast<std::size_t>(Subsystem::Count)];
};

class Controller {
public:
    explicit Controller(double target_hz, Domain domain = Domain::Frame) noexcept;
    void registerSubsystem(Subsystem id, double base_budget_ms, int priority) noexcept;
    double updatePressure(double operation_ms) noexcept;        // deterministic math, no clocks
    bool canAfford(Subsystem id, double estimated_ms) const noexcept;
    void recordTime(Subsystem id, double actual_ms) noexcept;
    double budgetScale() const noexcept;
    double pressure() const noexcept;
    double subsystemBudgetMs(Subsystem id) const noexcept;
    Snapshot snapshot() const noexcept;
    void reset() noexcept;                                      // tests only
};

}  // namespace wright::tts
```

Design constraints:

- No Qt types, no timers, no threads, no filesystem/network, no allocation after construction; fixed arrays; `noexcept` hot methods.
- Inputs are supplied by callers (`FramePacer::frameExecuted` callback, operation completion, parse/paint timing). The controller never starts a timer or polls.
- `FramePacer` already measures callback duration and emits `frameExecuted(double callbackMs)` (`wright_fluid.cpp:156-161`); connect once to a per-window/diagnostic TTS controller; sample only when relevant frames execute (no idle frames, so idle CPU remains zero).
- `canAfford` is advisory for optional/decorative work. **Never gate Lane A correctness** (typed echo, prompt render, urgent resize/interrupt, SHM replies) on TTS; gate only additional animation/refresh/diagnostics work. Explicitly test that under extreme pressure input echo remains scheduled urgently and terminal paint occurs.
- Operation domain: index/diagnostics callers feed completion durations and use `budgetScale()` to choose chunk sizes/concurrency, while RRG handles admission/deferral. Separate controller prevents frame timing from being polluted by long operations.

### 3.4 Deterministic and Zero-Idle-Timer Guarantees

1. **Pure math:** pressure, EMA, scale, budget, `canAfford`, and snapshot are deterministic functions of fed samples; no clocks, RNG, environment, allocation, or threading inside the controller.
2. **Event-driven sampling only:** samples come from frame callbacks, RPC completions, or explicit operator actions. No QTimer exists inside TTS. If deferred work needs rescheduling, use the existing single-shot coalescing timer pattern owned by the caller and cancel it when work is complete/idle.
3. **Idle behavior:** when no frames/operations/events occur, no code runs; no timer is armed. Preserve smoke gate `IDLE_CPU_TICKS_DELTA=0` (`main.cpp:11737-11749`) and the UI convention documented at `main.cpp:854`.
4. **Bounded state:** fixed 120-sample history / 30-sample window and fixed subsystem array; memory footprint is part of the UI RSS budget (`< 160 MiB` gate at `main.cpp:11721-11730`). Adding a small controller must be negligible relative to the gate; verify with raw smoke receipts.
5. **No SHM interaction:** TTS lives in UI event handling; it does not intercept `WrightKernelClient` SHM calls or add RPCs. SHM latency gate (`kShmLatencySlaNs = 10'000` ns) stays untouched.
6. **Determinism of tests:** test target Hz and budgets injected directly; samples fed in fixed order; expected pressure/scale sequences computed analytically or via fixed reference arrays; assert exact values within `1e-12`/exact threshold behavior (and avoid float accumulation ambiguity by testing explicit bounded tolerances documented in test).

### 3.5 Tests for TTS

- **Unit (new standalone `ui/src/wright_rrg_tts_test.cpp` or separate):**
  - `displayRefreshHz` range and `WRIGHT_TARGET_FPS` override behavior already tested in `wright_terminal_test.cpp:126-158`; add domain/controller tests independent of display.
  - After 30 over-target samples (e.g., target 16.67 ms, frames 33 ms), pressure rises deterministically; scale steps `-0.05` per update while `pressure > 0.5`; floor 0.1; recovery with cool frames increases `+0.02` while `pressure < 0.1`; ceiling 1.0; assert hysteresis (no oscillation for frames between thresholds).
  - `canAfford` uses `actual_budget_ms * 0.8` boundary; invalid subsystem handling; budgets scale linearly with scale; `recordTime` EMA updates and `over_budget_count` increments/decrements, never negative.
  - Operation domain isolation: long index completion does not change Frame controller pressure.
  - Snapshot deterministic equality across repeated runs.
- **Integration (when hooks exist):**
  - Simulate high-pressure frames in a test harness: assert terminal urgent echo/feed still paints within bound, chat stream still flushes final text count/length, swarm graph stops/slows decorative animation, no active QTimer remains at rest.
  - Verify no timers added to widget tree at rest and idle CPU gate unchanged in full smoke run.
  - Verify memory/RSS gate unchanged; SHM latency smoke gate unchanged.
- **Falsification tests:**
  - Inject extreme frame times (1e9 ms) and negative/NaN samples; controller clamps/fails safe without NaN propagation (`pressure`/`scale` remain finite and within bounds).
  - Toggle pressure at thresholds repeatedly; assert scale changes only when crossing hysteresis conditions (Manta algorithm does not check over-budget count, so test actual implemented semantics against documented design).
  - Assert optional decorative work can be skipped at scale 0.1 while Lane A paths still execute.

---

## 4. Integration Points and File Ownership Plan

### 4.1 Current Ownership (from `MEGA_SWARM_CHECKLIST.md:70-75`)

| Owner | Files | Notes |
|---|---|---|
| Pod T (Terminal & Launch) | `ui/src/main.cpp`, `ui/src/sde_docks.cpp`, `ui/src/wright_terminal.cpp/.hpp`, `ui/src/kernel_client.cpp/.hpp`, `ui/src/wright_window.hpp` | Must not be edited by later RRG/TTS implementation pod without coordination/after Pod T completion. |
| Pod U (Editor Workspace UI) | `ui/src/wright_docking.cpp/.hpp`, `ui/src/wright_theme.hpp`, `ui/src/wright_settings.cpp/.hpp`, `ui/src/wright_settings_panel.cpp/.hpp`, `ui/src/wright_agent_chat_panel.cpp/.hpp`, `ui/src/wright_compliance_panel.cpp/.hpp`, `ui/src/wright_mde_panel.cpp/.hpp` | Same rule; do not collide. |
| Pod R (this pod) | `docs/swarm/RRG_TTS_RESEARCH.md` only | Done. |
| Coordinator | checklist, integration, memory/RSS verification, raw receipts | Integration patches to Pod T/U files should go through coordinator or a follow-up pod after Pod T/U handoff. |

Unassigned UI files relevant to RRG/TTS: `ui/src/wright_fluid.cpp/.hpp`, `ui/src/wright_swarm_panel.cpp/.hpp`, `ui/src/wright_swarm_graph.cpp/.hpp`, `ui/src/wright_rde_panel.cpp/.hpp` (plus `wright_oss_panel.*`). Kernel crate files (`crates/wright-kerneld/src/*`), `CMakeLists.txt`, and `wright-oss/kernel/*` are not assigned to Pod T/U; still verify with coordinator and keep changes scoped.

### 4.2 Proposed New Files (No Collision With Pod T/U)

**Kernel daemon:**

- `crates/wright-kerneld/src/mde_rrg.rs` — pure RRG policy, cost/lane enums, breaker state machine, snapshot/digest, unit tests (`#[cfg(test)]`), no I/O/clocks inside `decide`.
- Optional `crates/wright-kerneld/src/mde_tts.rs` only if daemon-side operation budget scaling is needed; otherwise TTS lives in UI. Recommend keeping TTS in UI to avoid duplicate policy sources; expose measured durations via existing response fields (`kernel_us`, `queue_wait_ns`, `exec_ns`).
- `crates/wright-kerneld/tests/` is not currently used (tests are inline in `src/main.rs`); put unit tests in new module and integration RPC tests in a new test module or new file included via `#[cfg(test)] mod ...;` in `lib.rs` to avoid editing large `main.rs` test sections. Note `main.rs` is binary crate; RPC integration tests currently live inside `main.rs` (`#[cfg(test)]`). A new integration test binary under `crates/wright-kerneld/tests/` can spawn socket servers without touching `main.rs` if public APIs permit; otherwise coordinate an additive test block in `main.rs`.

**MDE UI:**

- `ui/src/wright_rrg.hpp`, `ui/src/wright_rrg.cpp` — lanes, pressure inputs, coalescing keys, event-driven breaker, outcome accounting, snapshot; depends only on Qt Core (`QObject`, `QString`) or pure C++ if signals not needed. Keep it free of `QTimer`.
- `ui/src/wright_tts.hpp`, `ui/src/wright_tts.cpp` — deterministic TTS controller (fixed arrays, no Qt, no timers).
- `ui/src/wright_rrg_test.cpp` — standalone test executable covering RRG policy, breaker, coalescing/outcome accounting, TTS math/hysteresis, no active idle timers; add CMake target.
- `ui/src/wright_tts_test.cpp` optional if separate binary preferred; one combined `wright-rrg-tts-test` is simpler and keeps build cost low.

**CMake wiring:** Add new sources/target in `CMakeLists.txt` (shared root file, not Pod T/U-owned list; coordinate with coordinator before editing). Link `wright_tts`/`wright_rrg` into `wright-ui` and test executables; keep `-Wall -Wextra -Werror` and hardening flags. `wright_fluid.cpp` is already compiled into `wright-ui`, `wright-terminal-test`, `wright-swarm-test`.

**Settings additions (schema fragments via coordinator):** Proposed new section `Governance & Performance` in `ui/src/wright_settings.cpp` (Pod U-owned file — do not edit directly in implementation pod):
- `governance.rrgEnabled` (Bool, default true, tier 0): enables admission/deferral for lanes B/C/D; Lane A unaffected.
- `governance.targetFpsOverride` (Int/Choice or env-only? Settings: keep 0 = auto display refresh; 24..240; or use `WRIGHT_TARGET_FPS` for tests). Simpler first slice: expose `governance.minBackgroundRefreshIntervalMs` (Int e.g. 0..5000 default 0? Must not create polling timer; use only coalescing window), `governance.thermalGuardC` (Int 70..88 default 82, tier 2), `governance.memGuardPct` (Int 5..40 default 20, tier 2), `governance.ttsEnabled` (Bool default true).
- Be careful: settings definitions must not introduce new mandatory behaviour that breaks smoke/idle tests; all defaults must preserve current passing behavior except explicit RRG fixes.

### 4.3 Existing Integration Files and Required Changes (Deferred to Coordinator / Post-Pod T/U)

| File | Owner | Needed change | Collision strategy |
|---|---|---|---|
| `crates/wright-kerneld/src/lib.rs` | unassigned | Declare `pub mod mde_rrg;` and `pub mod oss_cognitive_scheduler;` | New files + 2-line additive edit; coordinate with coordinator, verify crate tests. |
| `crates/wright-kerneld/src/main.rs` | unassigned (large binary) | Add queue depth atomics/counters to `serve_uds_with_stop`/`spawn_lane_workers`; new RPC handlers `mde_rrg_snapshot` (+ optional `mde_rrg_decide`); additive lease snapshot fields; extend OpenMetrics input; tests | Keep edits in a single additive block; no changes to inline ping or existing RPC wire field names. Verify existing M23/M24/H2 tests still pass. |
| `crates/wright-kerneld/src/resource_lease.rs` | unassigned | Additive per-lane counters/queue metrics if kept here; otherwise RRG module owns them. Do not alter thresholds (`88.0`), clamp behavior, or existing tests | Prefer additive snapshot fields; no numerical/tolerance changes. |
| `crates/wright-kerneld/src/rbac.rs` | unassigned | Add new read-only RPC names to allowlist | Explicit test for tier classification; no weakening of tier rules. |
| `crates/wright-kerneld/src/oss_metrics_export.rs` | unassigned | Additive RRG/lease metrics fields + formatter lines + tests | Keep deterministic integer formatting; update sample input tests. |
| `ui/src/main.cpp` | Pod T | Wire RRG controller to bus wake, layout save/diagnostics gating, async panel refresh; move `runWorkspaceCheck` off UI thread; connect `FramePacer::frameExecuted` where appropriate; status/tooltip telemetry | Do after Pod T batch is green; coordinator owns integration patch or grants sequential ownership. Until then, new module can be unit-tested standalone. |
| `ui/src/kernel_client.hpp/.cpp` | Pod T | Expose per-lane async queue depth/counters, wait/exec latency samples, and call new `mde_rrg_snapshot` RPC; keep fast lane semantics unchanged | Additive APIs only; no change to SHM path, frame budget, `kA...` constants. Do after Pod T. |
| `ui/src/sde_docks.cpp` | Pod T | Move `refreshWorkspace()` to async; route PTY reads/writes through RRG outcomes without delaying input; coalesce PTY fallback timer; connect terminal timings to TTS | Pod T has active P0/P1 work; do not touch until handoff. |
| `ui/src/wright_terminal.cpp/.hpp` | Pod T | Feed TTS parse/paint timings and scale optional scroll animation; preserve urgent echo | After Pod T. |
| `ui/src/wright_swarm_panel.cpp/.hpp`, `ui/src/wright_swarm_graph.cpp/.hpp` | unassigned (confirm) | Replace 80 ms QTimer pulse with frame-paced/TTS scheduling; move `refreshFrontierPosture`/`refresh` top-level RPCs off UI thread or gate via RRG; display lease backpressure/deadline/thermal-yield counters; hook graph animation to TTS | Can be done by implementation pod if coordinator confirms no active edits; otherwise coordinator patch. |
| `ui/src/wright_rde_panel.cpp/.hpp` | unassigned (confirm) | Gate sync telemetry calls on RRG/coalescing; do not create QTimer; display new counters/posture; integrate eventfd refresh policy | Same. |
| `ui/src/wright_oss_panel.cpp`, `wright_oss_fabric_widget.*` | unassigned (confirm) | Move Fabric refresh/throttle RPCs to async with generation; display RRG snapshot/breaker state; no polling timers | Same. |
| `ui/src/wright_agent_chat_panel.cpp/.hpp` | Pod U | Feed stream flush timings into TTS and apply flush coalescing under pressure without dropping text | After Pod U handoff/coordinator patch. |
| `ui/src/wright_docking.cpp/.hpp`, `wright_settings.cpp/.hpp`, `wright_settings_panel.cpp/.hpp` | Pod U | Deferred layout save cooperation; add governance settings defs and export helper | After Pod U handoff/coordinator patch. |
| `CMakeLists.txt` | shared | Add new UI modules + test target | Coordinator approval; additive only. |
| `wright-oss/kernel/*` | separate bare-metal track | Optional later wiring: call `oss_gov_tick_100hz` in 100 Hz loops, create slices, charge/admit, acquire leases; add selftest cases | Do not mix into MDE RRG implementation pod; separate bare-metal pod with QEMU verification (`tests/verify_oss_baremetal.sh`). |

### 4.4 Suggested Implementation Order for a Later Pod

1. **Standalone kernel module + tests:** `mde_rrg.rs` pure decision/breaker/snapshot tests; wire `oss_cognitive_scheduler` into `lib.rs` and run its tests; add CMake-independent UI `wright_tts` pure tests maybe after.
2. **Standalone UI modules + test target:** `wright_tts`, `wright_rrg`, pure unit tests including no-timer property; add to CMake; build `-j 2` and run tests.
3. **Additive kernel RPC/telemetry:** queue counters + `mde_rrg_snapshot` + RBAC allowlist + OpenMetrics fields; test RPC + existing M23/M24/H2 lane tests.
4. **Coordinator integration into UI event paths:** first background panels/timer replacement (`swarm`, `rde`, `oss`) and telemetry display; then Pod T/U-owned files after handoff (terminal/chat/dock/settings/main/client) with explicit minimal diffs, preserving smoke gates.
5. **Raw receipts:** compile/test commands, verbatim output, `git diff --stat`, smoke gates (SHM p50, UI RSS, idle CPU delta 0, new tests). No commit/push without M sign-off.

---

## 5. Risks, Edge Cases, Falsification Tests, and Hardware-Gated Boundaries

### 5.1 Risks and Edge Cases

1. **Dual/multiple lane vocabularies (VERIFIED):** `ExecutionLane` has 5 values (`FastControl`, `HeavyCompute`, `SwarmOverlay`, `CiCdStage`, `Ring1Cognitive`), `oss_cognitive_scheduler` has 4 (`LaneA-D`), kernel RPC lanes have 2 (`FastControl`, `HeavyIo`), UI async workers have 2 (`general`, `fast`). Mapping must be explicit and tested; otherwise a request can be classified as fast in one layer and heavy in another.
2. **Thermal fallbacks disagree (VERIFIED):** `resource_lease.rs:619-655` returns 55.0 °C when hwmon is missing/unreadable; `oss_sys_governor.rs:396-426` returns 85.0 °C fallback. RRG must carry an explicit `sensor_valid` flag and fail closed for background on invalid sensors; do not average/collapse them blindly. Similarly hard clamp 88 °C vs guard 82 °C vs slope 1.5 °C/s serve different roles.
3. **Stale/clock skew:** monotonic clock is used for deadlines (`clock_monotonic_ns`, `resource_lease.rs:389`, `wright_bus.rs:220`); suspend/resume or test clocks must not leave breakers permanently open or auto-recover prematurely. Use saturating arithmetic and explicit age checks. Default/fallback temperature must never be interpreted as cool.
4. **UI-thread blocking remains the largest real fault:** synchronous calls in `WrightSwarmPanel::refresh()`, `refreshFrontierPosture()`, `RdeSessionsPanel::populateSuperKernel()`, `WrightOssPanel` Fabric refresh, `WorkspacePanel::refreshWorkspace()`, and `runWorkspaceCheck()` (VERIFIED). Adding RRG policy without moving these off the UI thread will not fix input latency under indexing load. `runWorkspaceCheck` can run up to 30 s `cargo check` synchronously via `execCapability`; treat as critical risk.
5. **Timer regressions:** new governance must not add periodic polling timers; existing repeat timer `TaskTimelineWidget::pulseTimer_` (80 ms) and PTY fallback poll (40 ms) should be replaced/gated carefully. Ensure timers are single-shot, stopped at hide/idle, and QObject lifetime safe (`QPointer` pattern in `FramePacer`).
6. **Breaker oscillation / starvation:** cooldown + half-open single probe + backoff cap prevents flapping; background work starving is acceptable under pressure but must resume on explicit operator action or event (no catch-up storm, no infinite deferral without operator visibility).
7. **Memory budget is advisory:** `ResourceLeaseManager` memory check is against host `MemAvailable` plus reservation and is skipped for `FastControl`; `io_budget_bytes` is unenforced. Do not claim exact I/O or per-process enforcement from existing leases. New RRG should label decisions as admission policy, with enforcement via kernel worker queues/leases and OS governor receipts for actual process throttling.
8. **`oss_cognitive_scheduler` activation risk:** adding it to `lib.rs` compiles previously unbuilt code/tests; its policy constants (82 °C, 20% RAM, `-j 2`, 2 GiB floor, blocklists) might not match actual current host use if wired to enforcement. First wire as pure/tested policy and read-only preview; do not silently make it authoritative over existing lease paths without approval.
9. **Mutation of snapshot/telemetry wire contracts:** add fields, do not rename/remove existing `rde_resource_leases` fields; UI clients parse by name and existing tests assert them (`main.rs:19419-19495`).
10. **RBAC default deny:** new RPCs not added to read-only tier list will require Tier 3 (`rbac.rs:681-682`). This is intentional; add explicit allowlist entries with tests.
11. **Settings schema/tier:** adding settings touches Pod U files and audit chain; defaults must preserve smoke behavior. Changing settings at runtime must not require restarting timers or creating loops.
12. **Bare-metal kernel build constraints:** freestanding C11 `-Werror -mno-sse -mno-mmx`, no floating point, no 64-bit division in governor code (`resource_governor.c:26-31`). Any bare-metal change must preserve 32-bit and long-mode builds and QEMU selftests; do not casually add float/printf.
13. **Terminal urgent path:** parsing (`feedRawBytes`) is intentionally immediate and only painting is coalesced (`wright_terminal.cpp:197-277,343-371`). Under load, do not defer parsing input/echo or let TTS block urgent frames; token-output streaming can be coalesced, input cannot.
14. **Display refresh edge cases:** `displayRefreshHz()` fallback 60 for no screen/invalid; `WRIGHT_TARGET_FPS` only accepted 24..240; headless smoke has no real screen. TTS target must handle 0/NaN/hotplug; use clamped fallback.
15. **Unbounded history/telemetry:** Manta controller uses `Vec` capped at 120; MDE TTS should use fixed arrays. Snapshot/decision history in kernel RRG must be bounded ring (fail-safe), avoiding memory growth under long uptime and RSS gate pressure.
16. **Off-screen/hidden widgets:** animation or telemetry TTS should not drive work when `!isVisible()`; existing graph and timeline check visibility (`wright_swarm_graph.cpp:1291-1310`, `wright_swarm_panel.cpp:576-591`). Preserve and test.
17. **Cancellation generations:** newer index/diagnostics requests must cancel superseded ones and late callbacks must be ignored; existing `indexGen_`, `activeDiagnosticsReqGen_`, and cancel flags are patterns, but new async refresh paths need the same generation discipline.
18. **Event bus bursts:** `main.cpp:5727-5768` loops while `busDrainPending_`; panels refreshing synchronously per poll can amplify one burst into many RPCs. RRG coalescing must bound per-burst refreshes and never re-enter.
19. **Cross-platform/hardware variance:** CPU-only laptop assumption; hwmon sensor names (`coretemp`, package label) vary; `/proc/meminfo` missing fallback currently 8 GiB (`resource_lease.rs:657-670`) could mislead on other hosts. Keep fallback explicit invalid/degraded rather than trusting arbitrary 8 GiB.
20. **No secrets / no telemetry exfiltration:** RRG/TTS must remain local-only; no new outbound network, no reading credential files. Existing OSS OpenMetrics is local-only by construction; preserve.

### 5.2 Falsification Test Matrix

| Target | Falsifiable assertion | Test location / mechanism |
|---|---|---|
| Lane A inviolability | Under every posture/breaker state (nominal, thermal guard, memory guard, lockdown, kill switch, breaker open, queue full), Lane A requests are admitted and Lane A lease/slot behavior is unchanged. | New pure RRG tests in `mde_rrg.rs`; existing `oss_cognitive_scheduler` tests (`verify_lane_a_invariance`) once module is wired; existing `main.rs:19419-19495` FastControl tests. |
| Exact thresholds | Decisions change only at documented thresholds (82 °C, +1.5 °C/s, 20%, 88 °C clamp, queue ratios); hysteresis/breaker transitions are deterministic. | Table-driven tests across boundary values and one-step neighbors. |
| Fail-closed telemetry | Invalid/stale/NaN telemetry never admits Lane C/D; Lane A remains admitted. | Simulated inputs and test hooks analogous to `set_simulated_temp_c`. |
| Breaker timing | 3 violations in 60 s opens; open rejects; after cooldown one half-open probe allowed; probe failure reopens; probe success closes; no timer registered. | Deterministic state-machine tests with explicit monotonic timestamps; verify QObject child timers empty in UI test. |
| Queue pressure isolation | Saturating general async queue never blocks fast lane (PTY) requests; kernel heavy queue saturation returns `BUSY_BACKPRESSURE` as verified while fast/ping stay responsive. | Mock/real socket test similar to `test_h2_concurrent_heavy_reindex_zero_control_stall` (`main.rs:17710`); UI queue test. |
| No idle timers | After all operations settle, no active QTimer remains and kernel idle CPU ticks delta remains 0 over 1.5 s. | New UI test enumerating timers; existing smoke F6 (`main.rs:11737-11749`). |
| SHM latency | Adding RRG/TTS snapshot calls does not change SHM `ping`/`validate_premise` p50 (< 10 µs gate) or inline ping bypass. | Existing F6 SHM bench (`main.rs:11582-11637`); kernel test for inline ping. |
| UI memory | New controllers/modules do not push VmRSS above existing 160 MiB ceiling. | Existing smoke gate (`main.rs:11721-11730`), raw readings. |
| TTS math | Over-target samples raise pressure and reduce scale by documented step; cool samples recover; clamps `[0.1,1.0]`; `can_afford` boundary `0.8 * actual_budget`; EMA/over-budget behavior matches spec; NaN/extreme inputs stay finite. | Pure C++ unit test feeding fixed sample sequences. |
| TTS isolation | Long operation-domain samples do not alter frame-domain pressure; frame controller has no timers/allocation/clocks. | Unit test with separate controllers/domains; static inspection/benchmark if needed. |
| TTS behavior | Under pressure decorative animation/refresh work is skipped/coarsened while terminal urgent echo, final chat text, and static graph remain intact. | Integration test with mock frame/stream feeds; assert outputs/call counts. |
| Workspace/diagnostics non-blocking | `Check Workspace` and `refreshWorkspace()` do not block UI event loop; cancellation returns promptly and stale results do not publish. | UI integration test with slow mock kernel RPC or test server; measure event-loop heartbeat. |
| RPC contract stability | `rde_resource_leases` retains all existing fields and types; new fields additive; RBAC read-only calls allowed per intended tier; denied unknown method still defaults Tier 3. | Existing main.rs tests plus new RPC tests. |
| Bare-metal invariants (if touched) | `oss_gov_selftest`, `oss_leases_selftest`, `maia_vm_selftest`, `maia_rt_selftest` pass, 32-bit and long-mode QEMU verify scripts pass, no float/undefined behavior in governor. | `make` / `make longmode` then `tests/verify_oss_baremetal.sh` (not run by this research pod). |

### 5.3 Hardware-Gated Boundaries (Not Verified in This Research)

These require specific hardware, firmware, privileges, or live probes and must not be claimed verified from code inspection:

- **PMU / perf counters, Intel CAT/RDT cache allocation, RAPL power telemetry:** code inspection found no use in the MDE RRG/TTS paths. Any cache-way partitioning/power-budget integration is hardware-gated and unverified.
- **TPM 2.0 / Intel TXT / AMD SEV / attestation:** outside the inspected RRG/TTS code paths; hardware-gated, no claims made.
- **PCIe IDE/TDISP, FPGA, ChipWhisperer:** not part of inspected paths; hardware-gated.
- **hwmon thermal sensor availability and labels:** `/sys/class/hwmon` reads are environment-dependent. Code has fallbacks (55 °C in `resource_lease.rs`, 85 °C in `oss_sys_governor.rs`); actual current sensor presence/calibration must be probed live and not fabricated.
- **cgroup v2 delegation / `systemd-run --user --scope` execution:** `oss_sys_governor.rs` contains a real probe (`run_cgroup_scoped_probe`), but success depends on host systemd/user delegation and permissions; verify live if relied upon. The current RRG design does not require cgroup enforcement for UI admission.
- **Rootless/systemd/renice/ionice enforcement:** `enforce_background_throttle` requires process ownership and non-protected comm; behavior on other hosts/permissions is unverified.
- **GPU/display refresh:** PolyARCH is CPU-only Intel UHD; `displayRefreshHz()` may return fallback 60 Hz when no screen; refresh/VRR behavior is display-gated. TTS uses clamped fallback.
- **Wright OSS bare-metal QEMU builds/tests:** Not run in this research pod (no builds/tests allowed). Build/verify claims require actual `make`, `make longmode`, and QEMU script receipts.
- **Kernel daemon Rust test suite / UI smoke gate:** Not run in this research pod (no builds/tests shared dir). All behavior statements are from source inspection; implementation pod must produce raw receipts.

---

## 6. Summary of Concrete Recommendations

1. **Reuse, do not reinvent, the existing layering:** keep `FramePacer` + `frameExecuted` as the TTS sample source; keep the two async RPC workers + kernel `FastControl`/`HeavyIo` lanes; keep `ResourceLeaseManager` hard thermal clamp and FastControl immunity; keep `oss_sys_governor` protected-process enforcement operator-triggered.
2. **Add two pure modules first:** kernel-side pure RRG decision/breaker/snapshot (`mde_rrg.rs`) and UI-side deterministic TTS controller (`wright_tts`) + event-driven UI RRG controller (`wright_rrg`). No timers inside either module.
3. **Fix the verified structural gaps in a controlled follow-up:** wire `oss_cognitive_scheduler` into `lib.rs` (tests should compile/pass), export kernel RPC queue pressure, remove synchronous background RPCs from UI event paths, and replace the 80 ms timeline pulse timer with frame-paced/TTS scheduling.
4. **Preserve every gate:** SHM p50 < 10 µs current smoke SLA (and sub-5 µs design intent), UI RSS < 160 MiB, idle CPU delta 0, Lane A non-stall test, and existing M23/M24 lease/thermal tests. No tolerance weakening.
5. **Respect Pod T/U ownership:** implementation pod should create new files and wire via coordinator/post-handoff patches; defer Pod U settings/chat/docking and Pod T main/client/terminal/sde_docks edits until their batches hand off.
6. **Treat hardware/PMU/TPM/CAT/cgroup/bare-metal claims as gated:** testable software behavior is deterministic unit/RPC/smoke tests; hardware-dependent ceilings must be explicitly probed and reported separately.
