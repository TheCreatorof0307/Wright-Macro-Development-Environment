---
title: "Wright OSS Governance Audit"
status: complete
date: "2026-12-17"
operator: "M"
pod: "Pod OSS (Wright OSS Governance Audit, Mega Swarm 12/12)"
scope: "Read-only audit of /home/kira0/wright-oss/kernel governance primitives and their integration relationship with /home/kira0/wright-sde"
evidence_basis: "Static source inspection and read-only grep/probe commands only; no builds, tests, or source edits were performed"
---

# Wright OSS Governance Audit

## 1. Scope, Method, and Evidence Tiers

This audit is a read-only inspection of the Wright OSS bare-metal kernel
governance stack and the governance-relevant modules of the Wright MDE
(`/home/kira0/wright-sde`). It does not build, execute, or modify either
project. The working tree in `/home/kira0/wright-sde` already contained
uncommitted changes from other work at audit time; this pod wrote only this
file.

Tiers used throughout:

- **VERIFIED:** directly read from a source file or observed in a read-only
  command output during this session.
- **DERIVED:** logically deduced from verified source facts; reasoning is
  stated.
- **HYPOTHESIS:** plausible but not tested here.
- **UNVERIFIED:** not checked (for example, runtime behavior of tests that
  were not executed because this pod is read-only).
- **HARDWARE/ENVIRONMENT-GATED:** depends on host hardware, kernel interfaces,
  systemd/cgroup support, or QEMU/bare-metal conditions. No hardware-verified
  claim is made in this audit.

Runtime tests, launcher smoke gates, and latency measurements were **not**
run by Pod OSS. Statements about whether existing tests pass are therefore
**UNVERIFIED**; only the source assertions and gates are reported.

## 2. Verified Inventory: Wright OSS Governance Primitives

### 2.1 Resource Governor (`kernel/resource_governor.*`)

| Primitive | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Slice model | `kernel/resource_governor.h:1-30` | `OSS_SLICE_MAX = 8`; slice kinds `SYSTEM`, `USER`, `TASK`; per-slice CPU ticks, memory bytes, tasks, disk bytes, CPU/memory/disk limits, violations; pressure struct in hundredths of a percent; verdict enum `OK`, `THROTTLE`, `REFUSE`, `OOM`; 16 public functions. | VERIFIED |
| Governor state | `kernel/resource_governor.c:41-82` | Fixed static tables `g_slices[8]`, private breaker ring `g_priv[8]`, tick counter, CPU window ticks, Q8.8 EMA state. Child IDs are always greater than parent IDs because slices are append-only. | VERIFIED |
| Initialization and slices | `kernel/resource_governor.c:152-243` | Root slice `system` (id 0, CPU 100%, memory/disk unlimited) and `user` aggregate (id 1, unlimited by default); `slice_create` rejects invalid names, out-of-range parent, full table, child kind lower than parent kind, and duplicate names; `slice_set_limits` accepts any values with only index bounds validation. | VERIFIED |
| Charging through ancestors | `kernel/resource_governor.c:247-336` | CPU ticks, memory bytes and disk bytes saturate-add through the full parent chain; memory and disk uncharge clamp each ancestor at zero. | VERIFIED |
| Circuit breaker | `kernel/resource_governor.c:340-454` | Per-slice breaker: 3 violations within 6000 ticks (60 s at 100 Hz) opens it for 1000 ticks (10 s); expired open becomes half-open; violation during half-open re-opens; successful half-open probe closes. Violation ring is 3 entries; audit records emitted via `oss_audit_record`. | VERIFIED |
| Admission control | `kernel/resource_governor.c:463-554` | `oss_gov_admit(slice, mem, disk)` walks the ancestor chain; an open breaker in the chain refuses immediately; checks memory and disk against every ancestor limit using exact 64-bit cross-multiply for the 90% throttle threshold; over-limit returns `OOM` if requester `.tasks != 0`, else `REFUSE`; only the requesting slice's half-open state is probed and closed/reopened. | VERIFIED |
| Pressure EMAs and tick | `kernel/resource_governor.c:558-646` | `oss_gov_tick_100hz()` advances tick, samples CPU ticks charged since last tick over root CPU quota and memory usage over root memory limit into Q8.8 EMAs with 10 s and 60 s time constants; `oss_gov_pressure()` reports max/min of CPU and memory EMAs as `some`/`full`. | VERIFIED |
| Boot self-test | `kernel/resource_governor.c:650-730` | Calls `oss_gov_init`, creates `st_task` under slice 1, charges 2 MiB into a 1 MiB slice, verifies REFUSE (not OOM), records 3 violations, advances 1000 ticks, uncharges, verifies successful probe, pressure bounds, and `slice_count == 3`. Leaves the `st_task` slice and `g_tick = 1000` in static state at exit. | VERIFIED |
| Live wiring | `kernel/kmain.c:436-443`, `kernel/kmain.c:541-548`, `kernel/kmain64.c:306-309`, `kernel/kmain64.c:505-515` | 32-bit and 64-bit boots call `oss_gov_init()` and `oss_gov_selftest()` during bring-up. `oss_gov_tick_100hz()`, `oss_gov_admit()`, `oss_gov_charge_*()`, `oss_gov_record_violation()`, `oss_gov_pressure()`, `oss_gov_slice_create()`, and `oss_gov_slice_set_limits()` have no callers outside `resource_governor.c` and its self-test. | VERIFIED |

### 2.2 Resource Lease Manager (`kernel/lease_manager.*`)

| Primitive | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Lease model | `kernel/lease_manager.h:1-60` | `OSS_LEASE_MAX = 32`; resources `FB`, `ATA`, `PS2_KBD`, `PS2_MOUSE`, `SHELL`, `PLANT`, `OTA`; modes `SHARED`/`EXCLUSIVE`; owner 16-byte field, task id, acquisition ms, TTL ms, active flag. Handles encode slot+1 in 6 bits and a 26-bit per-slot generation above it. | VERIFIED |
| Acquire | `kernel/lease_manager.c:235-304` | Validates resource, mode, owner; clamps TTL to 100..600000 ms; under IRQ save samples `oss_ticks_ms()`; scans table reaping expired leases; shared+shared allowed, exclusive conflicts with any active lease; allocates first free slot, bumps per-slot generation, stores record and returns `int32_t` handle. | VERIFIED |
| Release / revoke | `kernel/lease_manager.c:306-369` | Release requires exact current handle and `lease->task_id == oss_preempt_current()`. Revoke allows task 0 (boot/kernel authority) to revoke any matching handle, or a task to revoke its own; emits WARN audit outside the IRQ section. | VERIFIED |
| Queries and expiry | `kernel/lease_manager.c:371-472` | `held_by` scans active records without expiry reaping; `active_count` counts active records; `get` copies one slot if active; `oss_lease_expire_tick(now_ms)` reaps expired leases with wrap-safe unsigned age and audits outside the lock, re-entering the lock per expired slot. | VERIFIED |
| Self-test | `kernel/lease_manager.c:487-723` | Exercises shared/exclusive conflicts, release ownership, revoke audit, ABA handle generation on revoke and release, wrong-task release, TTL boundary and clamping, lazy expiry during acquire, wrap-safe expiry, full 32-slot table, and argument validation. | VERIFIED |
| Live wiring | `kernel/kmain.c:544`, `kernel/kmain64.c:510` | Both interactive loops call `oss_lease_expire_tick(oss_ticks_ms())` once per elapsed PIT tick. No live caller acquires, releases, revokes, or queries a lease; `oss_lease_acquire`, `oss_lease_release`, `oss_lease_revoke`, `oss_lease_held_by` appear only in `lease_manager.c`. | VERIFIED |

### 2.3 Maia VM, Runtime, and Host ABI

| Primitive | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Frozen VM ABI and limits | `kernel/maia_vm.h:6-56` | Wire format `MAIA` v1: 8-byte header plus 12-byte instructions; `MAIA_MAX_OPS = 512`, `MAIA_STACK_MAX = 64`, `MAIA_MAX_STEPS = 4096`, 256-word data memory (`maia_vm_t.mem[256]` at line 73); opcodes 0..24 include arithmetic, comparisons, div/mod, host call, pop. | VERIFIED |
| VM loader and execution | `kernel/maia_vm.c:238-595` | `maia_vm_load` validates magic (both byte orders), version 1, op count <= 512, instruction section length; 8 static execution slots keyed by VM address; `maia_vm_run` clamps steps to 4096, faults and contains on bad pc, stack underflow/overflow, denied capability, out-of-range jump/data, zero division or `INT32_MIN/-1`; `HOSTCALL` checks host table index, optional capability bit, arity <= 8, and args. Execution stops normally on HALT, YIELD, or step budget. | VERIFIED |
| Runtime slots and compiler | `kernel/maia_runtime.h:1-106`, `kernel/maia_runtime.c:40-60`, `kernel/maia_runtime.c:400-666` | 8 persistent runtime slots, 8192-byte bytecode cap, 32-char name cap, 64 steps per tick quantum, 16384-step fair-use per-slot budget; freestanding source compiler accepts statements separated by `;`/newline, `let` bindings (64 words), arithmetic/stack/memory/cap/emit/log/yield/jmp/jz/halt; rejects unknown mnemonics, close-to-full programs without trailing HALT, invalid jump targets. | VERIFIED |
| Runtime execution and containment | `kernel/maia_runtime.c:768-874` | Spawn copies bytecode, allocates free or finished slot, initializes VM with granted caps, optionally runs under budget; tick resumes active, non-halted, non-contained slots with `steps != 0`, reclaims slots at fair-use budget with serial/audit warning. | VERIFIED |
| WROS payload execution | `kernel/maia_runtime.c:963-1028` | Raw `MAIA` bytes or text starting `#!maia`/`maia:` are executed with the bundle-granted capability mask; telemetry emits `OSS_MAIA_EXEC`; text path reports `st.caps_requested` whereas bytecode path reports granted caps. | VERIFIED |
| Self-test | `kernel/maia_runtime.c:1032-1148` | Tests compile/run, yield/tick resume, denied cap containment, `let` bindings, compiler fail-closed cases, runaway fair-use reclaim, and leaves table initialized. Emits literal `{tag}` lines before tests. | VERIFIED |
| Host-call ABI | `kernel/maia_host.h:1-46`, `kernel/maia_host.c:1-36`, `maia/host_abi.h:1-46` | Shared descriptor table of 17 window-manager host calls; `wm_win_focus`, `wm_win_minimize`, `wm_win_move`, `wm_win_resize`, `wm_win_maximize` require capability bit 1 (`OSS_CAP_BUNDLE_READ`); others require no capability; static assert keeps table length synchronized. | VERIFIED |
| Live wiring | `kernel/kmain.c:466-469`, `kernel/kmain.c:545`; `kernel/kmain64.c:327-329`, `kernel/kmain64.c:511`; `kernel/shell.c:1277-1380`, `kernel/shell.c:1478` | Both boots run VM and runtime self-tests; both interactive loops call `maia_rt_tick()` once per PIT tick; shell exposes `maia eval`, `maia run`, and `maia demo` (demo calls `maia_rt_tick`). | VERIFIED |

### 2.4 Other Kernel Governance-Adjacent Paths

| Primitive | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Capability-gated scheduler | `kernel/scheduler.c:1-14`, `kernel/scheduler.c:142-180`; `kernel/scheduler64.c:1-18`, `kernel/scheduler64.c:147-175` | Deterministic task table of 16 tasks; ring priority `Ring0 -> Ring1 -> Ring2` in registration order; forbidden Ring-1/2 capabilities strip and contain task; `oss_sched_run_cycles` only counts ticks. No lane, thermal, memory, or quota decision. Separate preemptive round-robin scheduler exists for Ring-3 tasks. | VERIFIED |
| Cyber-physical plant and kill switch | `kernel/cyber_plant.c:1-28`, `kernel/cyber_plant.c:170-180`, `kernel/cyber_plant.c:316-360`, `kernel/cyber_plant.c:410-418`; `kernel/oss_abi.h:316-348`; `kernel/event_bus.h:12-27` | 100 Hz fixed-point airframe/thermal model; kill switch forces safe glide (torque to zero, wings level, standby power, cooling) and publishes `OSS_TOPIC_KILL_SWITCH`. This is a plant-model kill switch, not a general governor or lease kill switch; no governor or lease function consults it. | VERIFIED |
| IRQ-safe audit log | `kernel/oss_abi.h:350-373`; `kernel/audit_log.c:109-181` | 128-entry hash-chained audit ring; every `oss_audit_record` masks IRQs, sanitizes fields, computes BLAKE3 over the previous head plus record (line 139), commits entry, updates head, publishes bus event, then restores IRQs. Audit in governor refusal/violation paths is therefore not free of hashing cost. | VERIFIED |
| Build inclusion | `Makefile:31-32`, `Makefile:125`, `Makefile:131` | `resource_governor.c` and `lease_manager.c` are compiled into both the 32-bit kernel and the 64-bit kernel. `maia_runtime.c`, `maia_vm.c`, `maia_host.c` are also in both builds. | VERIFIED |

## 3. Verified Inventory: Wright MDE Governance-Relevant Modules

### 3.1 Rust Kernel Daemon Modules

| Module | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Hardware lease manager | `crates/wright-kerneld/src/resource_lease.rs:17-22`, `24-58`, `122-202`, `204-616` | `THERMAL_CLAMP_C = 88.0`, cache TTL 250 ms, DEFAULT_MAX_COMPUTE_SLOTS = 2; lanes `FastControl`, `HeavyCompute`, `SwarmOverlay`, `CiCdStage`, `Ring1Cognitive`; only `HeavyCompute`, `SwarmOverlay`, `CiCdStage` consume compute slots. `LeaseGuard` releases on drop; `check_deadline` tests `CLOCK_MONOTONIC` against monotonic deadline. | VERIFIED |
| Lease admission, pressure, thermal | `crates/wright-kerneld/src/resource_lease.rs:333-369`, `372-564`, `619-670` | Reads `/sys/class/hwmon` (coretemp package label or max), `/proc/meminfo`; caches for 250 ms; computes OLS thermal slope over 16 samples. `FastControl` bypasses all thermal/slot/memory checks; `Ring1Cognitive` yields at >=88 C and on saturated slots; compute lanes check slot sum and memory available; records metrics and bus events. On unreadable hwmon returns 55.0 C; on unreadable meminfo returns 8 GiB. | VERIFIED |
| Cognitive scheduler (orphaned file) | `crates/wright-kerneld/src/oss_cognitive_scheduler.rs:1-48`, `56-108`, `134-175`, `294-397`, `448-467`, `497-787`, `789-836`, `892-1535` | Pure deterministic 4-lane scheduler (`LaneAOperator`, `LaneBSovereignCompute`, `LaneCSynthesis`, `LaneDQuarantine`); posture precedence `KILL_SWITCH > IMMUNE_LOCKDOWN > THERMAL_GUARD > MEMORY_GUARD > NOMINAL`; Lane A always admitted at 100% quota; Lane B cap 2 threads and <=2 jobs nominal, 1 job under guards; kill switch defers all non-A; Kahan slope/mean; BLAKE3 decision digest; extensive unit tests. The file is **not** declared in `crates/wright-kerneld/src/lib.rs:1-62` and has no caller anywhere except `README.md`. | VERIFIED (declaration absence verified; runtime non-compilation DERIVED) |
| Linux system governor | `crates/wright-kerneld/src/oss_sys_governor.rs:15-25`, `30-50`, `173-345`, `394-426`, `515-546`, `572-632`, `634-744`, `748-797` | Reads `/proc/<pid>/{stat,status,cmdline}`, `/proc/meminfo`, `/sys/devices/system/cpu`, `/sys/class/hwmon`, cgroup controllers; protected process prefix allowlist fails closed with `ERR_PROTECTED_PROCESS`; `enforce_background_throttle` validates nice 1..19 and calls `/usr/bin/renice` plus optional `/usr/bin/ionice -c 3`, then reads back nice; builds exact argv for transient `systemd-run --user --scope` with `CPUQuota`, `MemoryHigh`, `TasksMax`, rejects shell metacharacters and out-of-band caps; cgroup probe runs `/usr/bin/true`. Thermal fallback 85.0 C. | VERIFIED |
| Compute mesh orchestrator | `crates/wright-kerneld/src/oss_compute_mesh.rs:1-24`, `39-89`, `655-666`, `694-762`, `764-776`, `784-908` | Read-only WheatML/Manta-Ray readiness probe; air-gap default opens zero sockets; bounded loopback health probe with 400 ms timeout, 4096-byte cap, honeypot port denylist; Lane B caps `CPUQuota <= 150%`, `MemoryHigh <= 4096 MiB`, `TasksMax = 32`, thread cap 2; plans scoped jobs as `systemd-run` argv plus separate `env_caps` (OMP/OpenBLAS/Rayon/GOMAXPROCS/MANTA_SIM_LEDGER); rejects SQLite references; no execution function in this module. | VERIFIED |
| Runtime wiring in `main.rs` | `crates/wright-kerneld/src/main.rs:90-91`, `568`, `625`, `7451-7453`, `12572-12675`, `13043-13115`, `14465-14545`, `15649-15697`, `15984-16012`, `16177-16187`, `19419-19490` | Creates `ResourceLeaseManager`; exposes `rde_resource_leases` (FastControl via `rde_` prefix), `oss_sys_telemetry_snapshot`, `oss_sys_throttle_pid`, `oss_sys_cgroup_probe`, `oss_compute_mesh_snapshot`, `oss_compute_mesh_plan_job`; RPC dispatcher has FastControl queue 256 with 2 workers and HeavyIo queue 32 with 2 workers; hardware-lease saturation/thermal/deadline test present. | VERIFIED |
| Lease consumers | `crates/wright-kerneld/src/ring1_core.rs:39-52`, `249-280`, `1209`, `1480-1490`; `crates/wright-kerneld/src/cicd.rs:3507-3565`; `crates/wright-kerneld/src/swarm_pipeline.rs:1220-1275`, `1500-1545` | Ring 1 holds a read-only thermal facade and `Ring1Cognitive` leases; optimizer treats >=88 C as thermal clamp and 87 C/1.5 C/s as predictive; CI stages acquire `CiCdStage` lease (1 slot, 64 MiB mem, 32 MiB IO) with 25x20 ms retry; swarm tasks acquire `CiCdStage` or `SwarmOverlay` lease and enforce deadline on shell stages. | VERIFIED |
| Maia Rust compiler/verifier | `crates/wright-kerneld/src/maia_compiler.rs:1-60`, `66-108`, `281-...`, `1299`, `1326`, `1240-1244` | Mirrors `MAIA` v1 wire format for host compile/verify, but constants are stale relative to kernel v0.2: `MAIA_MAX_OPS = 32`, `MAIA_MEM_SLOTS = 64`, `MAIA_MEM_MASK = 63`, opcodes 0..14 only; disassembler prints `UNKNOWN(op)` for newer kernel opcodes; verifier rejects op counts >32. | VERIFIED |
| WROS v2 Rust mirror | `crates/wright-kerneld/src/oss_wros_v2.rs:60-110`, `120-138` | Accurately mirrors kernel `oss_abi.h` WROS v2 constants: magic `0x534F_5257`, version 2, 3525-byte header, ML-DSA-65 sizes, Ring-2 max cap mask `0x07`, forbidden privileged bits `0x18`, flags, max 4 MiB payload, header offsets, domain tags. | VERIFIED |

### 3.2 MDE UI Modules

> Snapshot note: `ui/src/main.cpp` and `ui/src/kernel_client.cpp` were being
> edited concurrently by other pods during this audit; the line numbers below
> are the snapshot observed when read (2026-12-17) and may shift. Symbol names
> are included alongside line ranges so each reference remains searchable.

| Module | Path and lines | Observed behavior | Tier |
|---|---|---|---|
| Fluid frame utilities | `ui/src/wright_fluid.hpp:9-51`; `ui/src/wright_fluid.cpp:23-44`, `46-52`, `54-60`, `62-161` | `displayRefreshHz()` clamps 24..240 Hz with `WRIGHT_TARGET_FPS` override and 60 Hz fallback; `frameIntervalNs` and `frameBudgetMs` (80% of interval); `FramePacer` has a single-shot `Qt::PreciseTimer`, coalesces callbacks, urgent callback uses 0 ms, measures callback time, emits `frameExecuted`. `frameBudgetMs` has no production caller outside the header/source. | VERIFIED |
| Frame pacing consumers | `ui/src/main.cpp:541-700`; `ui/src/wright_terminal.hpp:306`; `ui/src/wright_agent_chat_panel.cpp:172`; `ui/src/wright_swarm_graph.cpp:425`; `ui/src/wright_terminal_test.cpp:126-160` | In `main.cpp`, `FramePacer` drives smooth wheel scrolling only and cancels at animation end; other UI panels use it for terminal/stream/graph pacing. No consumer reads thermal/memory/queue pressure or adjusts target Hz under pressure. Test verifies coalescing and urgent dispatch only. | VERIFIED |
| UI timers | `ui/src/main.cpp:847-861`, `3201-3212`, `5627`, `12107-12111` | In inspected `main.cpp`, timers are strictly single-shot: diagnostics debounce (180 ms, `diagDebounceTimer_`), layout save debounce (800 ms, `layoutSaveTimer`), daemon restart recovery `QTimer::singleShot`, and capture hook `QTimer::singleShot(1800)` guarded by `WRIGHT_CAPTURE_READY_PATH`. No repeating timer active at rest in this file. | VERIFIED |
| Kernel client transport | `ui/src/kernel_client.hpp:27-33`, `1192-1215`; `ui/src/kernel_client.cpp:2144-2245`, `6074-...`, `9393-...`, `9435-...`, `9684-...`, `9732-...` | SHM max payload ~2 MiB, frame max 16 MiB, `kShmLatencySlaNs = 10,000` ns (10 µs), max pending async RPC 64; `callRpc` uses attached SHM first and spills oversized responses to UDS; `enqueueAsyncRpc` and `enqueueFastAsyncRpc` are separate worker lanes; governance RPC decoders exist for resource leases, sys telemetry/throttle, and compute mesh. | VERIFIED |
| UI governance surfaces | `ui/src/wright_rde_panel.cpp:1070`; `ui/src/wright_oss_panel.cpp:586`, `621`, `1768`, `1792`; `ui/src/wright_swarm_panel.cpp:1927`; `ui/src/main.cpp:10166` | UI consumes `rdeResourceLeases`, `ossSysTelemetrySnapshot`, `ossSysThrottlePid`, `ossComputeMeshSnapshot`, `ossComputeMeshPlanJob`; smoke test reads resource leases in F18. | VERIFIED |
| Existing smoke gates | `ui/src/main.cpp:11662-11831`; `ui/src/kernel_client.hpp:33`; `ui/src/kernel_client.cpp:10730-10733` | F6 checks SHM p50 < 10 µs for ping/validate_premise (diagnostic `WRIGHT_SMOKE_SKIP=F6` downgrades to SKIP, never PASS), UI VmRSS < 160 MiB (`kUiRssCeilingMiB`), and idle CPU ticks == 0 over ~1.5 s for `wright-kerneld` pid (`readProcCpuTicks(kpid)`, not the UI pid). | VERIFIED |

## 4. MDE <-> Wright OSS Integration Map

| Governance concept | Wright OSS kernel | MDE Rust/UI | Shared ABI / wiring status |
|---|---|---|---|
| Lanes | Slices `SYSTEM`/`USER`/`TASK` (`resource_governor.h:5`) and resources `FB`, `ATA`, etc. (`lease_manager.h:6`); no interactive/compute lane hierarchy. | `ExecutionLane` five-value enum (`resource_lease.rs:24-58`); four-lane `Lane` enum in orphaned `oss_cognitive_scheduler.rs:134-175`; RPC `RpcLane` FastControl/HeavyIo (`main.rs:15649-15697`); UI async fast/general workers (`kernel_client.hpp:1192-1215`). | **Conceptual only.** Four incompatible lane taxonomies; no shared enum, header, bridge, or RPC between WOS kernel and MDE. |
| Leases | Fixed 32-slot SHARED/EXCLUSIVE hardware/software resource leases with owner/task/TTL and generation handles (`lease_manager.c`). | In-process Rust `ResourceLeaseManager` with compute slots, memory budget, monotonic deadline, hwmon thermal clamp, RAII guard (`resource_lease.rs`). | **Conceptual only.** MDE `rde_resource_leases` exposes MDE's own leases, not Wright OSS kernel leases. No cross-boundary lease call exists. |
| Thermal / memory / queue pressure | Governor has Q8.8 utilization EMAs for CPU/memory only (`resource_governor.c:558-646`); no hardware sensor access; never ticked live (see F1). Plant has modeled thermal state only (`cyber_plant.c`). | Resource lease reads `/sys/class/hwmon` and `/proc/meminfo` with 250 ms cache; `oss_sys_governor` reads live procfs/sysfs and cgroup controllers; thresholds differ across modules (see F12). | **Conceptual only.** MDE modules are Linux-host introspection, not WOS kernel telemetry. No shared sensor/telemetry ABI. |
| Scheduler / admission | Capability-gated ring-priority deterministic scheduler (`scheduler.c`/`scheduler64.c`); no RRG lane quotas or thermal admission. | `oss_cognitive_scheduler.rs` pure decision engine with posture lattice and digest, but not compiled into crate; actual RPC lanes are `RpcLane` queues in `main.rs`. | **Missing.** Scheduler file is orphaned; kernel scheduler has no lane/thermal integration. |
| Kill switch | Cyber-plant kill switch only (`cyber_plant.c:410-418`, `event_bus.h:25`); plant forces safe glide. | `mde_policy` kill switch gates RPCs/policy matrix; `oss_cognitive_scheduler` models `KILL_SWITCH` posture; `resource_lease`, `oss_sys_governor`, `oss_compute_mesh` do not consult kill switch. | **Partial / not unified.** Kernel kill switch does not gate governor/leases; MDE kill switch does not gate leases/sys governor/compute mesh; scheduler handling is uncompiled. |
| Maia VM/runtime constraints | Kernel `MAIA` v1/v0.2 VM: 512 ops, 256 words, 4096 steps, 64 stack, 8 VM slots, 8 runtime slots, 64 steps/tick, 16384-step per-slot budget (`maia_vm.h`, `maia_runtime.c`). | `maia_compiler.rs` mirrors `MAIA` wire format but stale subset: 32 ops, 64 words, mask 63, ops 0..14; `oss_wros_v2.rs` mirrors WROS bundle ABI accurately. | **Partial duplicated ABI.** WROS v2 is accurately duplicated in Rust; MAIA compiler constants/opcodes drifted from kernel v0.2. No shared C header or generated binding is consumed by Rust. |
| Fast-path / SHM | No SHM connection to MDE; governor admission is a fixed-loop in-kernel function using ancestor walk, no dynamic allocation, but refusal path calls audit hashing (`audit_log.c:123-139`). | Sealed-memfd SHM transport with authenticated MAC, `callRpc` SHM-first; kerneld FastControl queue 256/2 workers vs HeavyIo 32/2 workers; governance RPC `rde_resource_leases` is FastControl. | **Separate stacks.** No shared fast-path protocol between WOS kernel and MDE; MDE's measured SHM SLA is 10 µs, not 5 µs; fast lane can perform hwmon/proc file I/O on cache expiry. |
| Test-time scaling / frame budget | None in audited kernel paths. | `wright_fluid` FramePacer coalesces callbacks and measures callback time; no pressure feedback, no dynamic target interval, no budget enforcement; `frameBudgetMs` unused in production. | **Not implemented.** Existing frame pacing is transport/UI timing only, not RRG/TTS. |
| UI surfaces | None (bare-metal desktop/shell separate). | RDE panel, OSS panel, swarm panel expose leases, sys governor, compute mesh snapshots/plans; smoke F18 reads leases. | **UI observability only, no control of WOS kernel.** |

## 5. Correctness and Robustness Findings

Severity is based on impact to Rapid Resource Governance invariants and to
correctness of the audited code. No finding is claimed as runtime-observed
unless explicitly marked VERIFIED; behavioral consequences are DERIVED.

### F1 — HIGH — Wright OSS governor is selftest-only and never advances live (VERIFIED call graph, DERIVED consequence)

`rg` over `kernel/` excluding `resource_governor.[ch]` found zero callers of
`oss_gov_tick_100hz`, `oss_gov_admit`, `oss_gov_charge_cpu`, `oss_gov_charge_mem`,
`oss_gov_charge_disk`, `oss_gov_uncharge_mem`, `oss_gov_uncharge_disk`,
`oss_gov_record_violation`, `oss_gov_pressure`, `oss_gov_slice_create`,
`oss_gov_slice_set_limits`, or `oss_gov_breaker_open`. Both boots only call
`oss_gov_init()` and `oss_gov_selftest()` (`kmain.c:436-437`,
`kmain64.c:306-307`); the interactive loops call `oss_lease_expire_tick` and
`maia_rt_tick` but never `oss_gov_tick_100hz`.

Consequences (DERIVED):

- Pressure EMAs are never updated in a live boot; `oss_gov_pressure()` would
  return zeros after the self-test resets them only if init is rerun.
- Breaker `open_until` timestamps never advance because `g_tick` only moves
  in `oss_gov_tick_100hz`; a breaker opened in live use would stay open
  indefinitely (and `gov_breaker_refresh` compares against a frozen tick).
- No slice can be created, limited, charged, or admitted in a live boot.
- The self-test leaves a test slice (`st_task`, CPU 50%, 1 MiB memory/disk
  limits) and `g_tick = 1000` in the governor table at exit
  (`resource_governor.c:662-725`); if wiring is added later, the boot state
  is polluted unless the self-test restores state.

### F2 — HIGH — Out-of-bounds slot access from unvalidated lease handles (DERIVED from verified source)

`handle_valid()` in `lease_manager.c:114-117` checks only that the handle is
nonzero and that its low 6 bits are nonzero. The slot field is `slot + 1`
(valid values 1..32; `lease_manager.h:13-26`), but values 33..63 are accepted.
`oss_lease_release` and `oss_lease_revoke` then index
`g_leases[OSS_LEASE_SLOT_OF(lease_id)]` (`lease_manager.c:317`, `352`), where
`OSS_LEASE_SLOT_OF` = `(id & 63) - 1`; for low bits 33..63 this indexes slots
32..62, past `g_leases[32]` (`lease_manager.c:42`). There are no live callers
today (F1), so exploitability is latent, but the public API and self-test
already accept caller-supplied handles. Fix: reject low-bit slot fields
above `OSS_LEASE_MAX` in `handle_valid` (or add a runtime check before
indexing).

### F3 — HIGH — Lease handle sign truncation after 2^25 acquisitions per slot (DERIVED from verified source)

`OSS_LEASE_GEN_MASK` is 26 bits (`lease_manager.c:33`), and the handle is
`(g_lease_gen[i] << 6) | (i + 1)` (`lease_manager.c:287-288`) returned as
`int32_t` (`lease_manager.c:296`). When a slot's generation reaches bit 25
(33,554,432 acquisitions on that slot), bit 31 of the handle becomes set and
the returned `int32_t` is negative. Failures are signalled as `-1`, and
callers such as the self-test use `> 0` checks, so a valid lease can be
reported as an error while still marked `active = true` in the table.
The generation also wraps after 2^26 acquisitions, as documented; the signed
return breaks earlier at 2^25. Fix: use an unsigned handle type or reserve
the sign bit and widen the generation/check time.

### F4 — MEDIUM — CPU quota and task accounting are not enforced by the governor (DERIVED from verified source)

`oss_gov_slice_set_limits` and slice creation store `cpu_quota_pct` and
`tasks` (`resource_governor.c:219-229`, `177-217`), but:

- `oss_gov_charge_cpu` only adds saturating tick counts (`247-264`); it never
  compares against the slice's `cpu_quota_pct`, so per-slice CPU caps are
  descriptive only.
- `oss_gov_admit` checks memory and disk only (`503-554`); it does not inspect
  CPU quota.
- `tasks` is never incremented or decremented anywhere outside initialization
  and self-test, so `gov_check_mem_at`'s `OOM` branch (`475`) is unreachable
  through the examined call sites; over-limit requests always return
  `REFUSE` in practice.

### F5 — MEDIUM — Governor breaker half-open, arithmetic, and audit-path edge cases (DERIVED)

- `oss_gov_admit` computes `probe` only from the requesting slice's breaker
  (`resource_governor.c:528-529`); an ancestor in `GOV_BR_HALF` is not
  probed, closed, or re-opened by a descendant admission.
- A half-open probe closes the breaker on `THROTTLE` as well as `OK`
  (`541-547`); only `REFUSE`/`OOM` re-open it.
- `oss_gov_admit` and `oss_gov_record_violation` call `oss_audit_record`
  (`407-420`, `436-451`, `519-552`), which performs a BLAKE3 hash while
  interrupts are disabled (`audit_log.c:123-139`). Calling audit on refusal
  paths makes a refused admission more expensive than a pure arithmetic
  decision; no latency measurement exists.

### F6 — MEDIUM — Self-test leaves mutable governor state in the boot image (VERIFIED)

`oss_gov_selftest()` begins with `oss_gov_init()` but does not reinitialize at
the end; it creates `st_task`, advances 1000 ticks, and returns with
`slice_count == 3` (`resource_governor.c:659-725`). Boot calls it after
`oss_gov_init()` (`kmain.c:436-437`, `kmain64.c:306-307`). If live wiring is
added, this stale slice and tick baseline must be cleared or the self-test
must save/restore state.

### F7 — HIGH — Thermal and memory evidence fail open in MDE lease manager (VERIFIED)

- `probe_hwmon_package_temp_c()` returns **55.0 C** when `/sys/class/hwmon`
  cannot be read or yields no valid sensor (`resource_lease.rs:619-654`).
  At 55 C `read_hw_bounds` reports not clamped and allows 2 compute slots
  (`350-356`). A missing sensor therefore looks cool instead of fail-closed.
- `probe_mem_available_bytes()` returns **8 GiB** if `/proc/meminfo` cannot be
  read or `MemAvailable` is missing (`resource_lease.rs:657-670`).
  `acquire` also skips the memory check entirely when `mem_avail_bytes == 0`
  (`473-474`), treating missing evidence as unlimited rather than refusing.
- Thermal cache TTL is 250 ms (`resource_lease.rs:17-18`, `333-345`); a live
  crossing of 88 C can be observed up to 250 ms late, and thermal history
  samples are recorded only on cache refresh. This is a load-bearing
  assumption for the >=88 C clamp.
- `resource_lease.rs` probes only `temp1`..`temp8` files per hwmon entry and
  prefers coretemp package/label or max_any; `oss_sys_governor.rs` instead
  takes the maximum across all hwmon `temp*_input` with a different fallback
  (85.0 C). The two modules can disagree about the same host.

### F8 — HIGH — Kill switch is not fail-closed in governance primitives (VERIFIED)

- `resource_lease.rs` contains no kill-switch field or check; `FastControl`,
  compute lanes, and `Ring1Cognitive` can acquire leases regardless of the MDE
  policy kill switch.
- `oss_sys_governor.rs` has no kill-switch check; `oss_compute_mesh.rs` plans
  WheatML/Manta jobs with no kill-switch argument.
- The only governance module with explicit `KILL_SWITCH` deferral is
  `oss_cognitive_scheduler.rs` (`530-531`, `573-579`, test at `1381`),
  which is not compiled into `wright-kerneld` (`lib.rs:1-62` lacks the module
  declaration; only `README.md:177` mentions it).
- MDE kill-switch checks exist at policy/RPC boundaries (`main.rs:10677-10734`,
  `main.rs:11498-11517`, `main.rs:14074`, etc.) and in `mde_policy`, but those
  boundaries do not cover lease admission, sys governor throttle execution, or
  compute-mesh planning.
- In Wright OSS, the kill switch is the cyber-plant control (`cyber_plant.c:
  410-418`); `resource_governor.c` and `lease_manager.c` never consult it.

Therefore the RRG invariant "fail-closed on kill switch" is **not** satisfied
uniformly across the audited stack; it holds only in local policy/matrix paths
and in an uncompiled scheduler file.

### F9 — HIGH — `oss_cognitive_scheduler` is orphaned; guards have aggregation gaps (VERIFIED file state, DERIVED gaps)

- `crates/wright-kerneld/src/oss_cognitive_scheduler.rs` exists (1535 lines)
  with a full public API and tests, but `crates/wright-kerneld/src/lib.rs:1-62`
  does not declare `pub mod oss_cognitive_scheduler;`; `rg` over the crate
  found no reference to `compute_cognitive_schedule` or the lane enums outside
  the file itself. It is therefore not built into the daemon library and its
  tests are not part of the normal crate test target.
- The thermal guard uses the window mean temperature and least-squares slope
  only (`oss_cognitive_scheduler.rs:525-526`); it has no instantaneous
  `max(sample.peak_temp_millic) >= 88_000` hard clamp. A short hot spike can
  be averaged below 82 C in a window (DERIVED arithmetic property), relying on
  `resource_lease.rs`'s separate 250 ms-cached clamp to catch it.
- Lane B's computed `lane_b_mem_cap` (`581-585`) is applied to each admitted
  task (`627`, `645-653`) without subtracting grants already issued to other
  Lane B tasks. With `max_lane_b_jobs = 2` nominal, two Lane B jobs can each be
  granted the full lane share, up to 2x the intended Lane B memory share.
- Lane A is always admitted at full request even if its memory request exceeds
  host total; this is consistent with "Lane A never throttled" but means the
  invariant is intentionally unbounded and should be paired with a separate
  hard kill/containment mechanism, not a cap on Lane A.

### F10 — MEDIUM — Compute mesh thread caps are advisory, not present in argv (VERIFIED)

`oss_compute_mesh.rs` stores thread/environment caps in `ScopedComputeJobSpec.
env_caps` (`162-171`, `764-776`, `854-889`), but `assemble_scoped_job` calls
`oss_sys_governor::build_cgroup_v2_scope_args` (`736-743`), which emits only
`systemd-run --user --scope --unit=... -p CPUQuota=... -p MemoryHigh=...
-p TasksMax=... -- <program> <args...>` (`oss_sys_governor.rs:728-743`). No
`--setenv`/`-E` entries are emitted and no executor in `oss_compute_mesh.rs`
applies `env_caps`. `plan_*` only returns descriptors; there is no spawn,
concurrency counter, or global Lane B job semaphore in this module. If a
caller runs `spec.argv` alone, `OMP_NUM_THREADS=2`, `OPENBLAS_NUM_THREADS=2`,
`RAYON_NUM_THREADS=2`, and `GOMAXPROCS=2` are not applied, and
`CPUQuota <= 150%` with multiple planned jobs is not a hard Lane B <=2 job/thread
cap. `run_cgroup_scoped_probe` only runs `/usr/bin/true` with fixed args.

Also in `oss_compute_mesh.rs:442-509`, gateway liveness is an HTTP 2xx plus
substring match for `manta-gateway` in up to 4096 bytes; a local service on
127.0.0.1:8794 could satisfy that check. The probe is read-only and bounded,
so this is an observability false-positive risk, not a write path.

### F11 — MEDIUM — Sys governor robustness and fast-lane latency risk (VERIFIED source, DERIVED latency consequence)

- `enforce_background_throttle` validates a pid, reads `/proc`, runs `/usr/bin/
  renice` and optional `/usr/bin/ionice`, then re-reads `/proc/<pid>/stat`
  (`oss_sys_governor.rs:572-632`). There is no pidfd/starttime binding, so a
  pid that exits and is reused between validation and `renice` is a TOCTOU
  window; `run_checked` has no timeout, so a hung external command can block a
  worker thread (`548-567`).
- `capture_live_sys_telemetry` scans every process in `/proc` and all hwmon
  files on each call (`515-546`). `rde_resource_leases` is classified as
  FastControl because `classify_rpc_lane` sends every `rde_*` method there
  (`main.rs:15649-15656`), and its handler calls `leases.snapshot()`
  (`main.rs:7451-7453`) which calls `read_hw_bounds()`; when the 250 ms cache
  expires, `snapshot()` performs hwmon and `/proc/meminfo` filesystem I/O on
  the FastControl worker thread (`resource_lease.rs:333-356`, `594-596`).
  This can create tail latency spikes on the interactive RPC lane, contrary
  to a strict sub-5 µs fast-path decision budget.
- `oss_sys_governor.rs` uses `THERMAL_FALLBACK_MILLIC = 85_000` when no hwmon
  sensor is readable (`19`, `394-426`), which is below the 88 C clamp used by
  `resource_lease.rs` and above the 82 C early-warning guard in
  `oss_cognitive_scheduler.rs`. A consumer cannot tell whether 85 C is real or
  fallback from the value alone.

### F12 — MEDIUM — Multiple incompatible thermal thresholds and sources of truth (VERIFIED)

| Location | Threshold / fallback | Role |
|---|---|---|
| `resource_lease.rs:17`, `333-356` | `THERMAL_CLAMP_C = 88.0 C`, fallback 55.0 C | hard compute-slot clamp / Ring1 yield |
| `ring1_core.rs:49-52`, `1480-1490` | 88.0 C clamp; predictive 87.0 C or 1.5 C/s | Ring 1 optimizer regime |
| `pipeline.rs:30`, `503`, `722`, `1210`, `1429` | 88.0 C | pipeline thermal throttle |
| `oss_sentinel.rs:31`, `257-260` | 84,000 mC or 1,500 mC/s ramp | sentinel posture/clamp |
| `oss_kinematics.rs:39-42`, `220`, `414`, `442` | 84,000 mC clamp, 70,000 mC warm | resource rebalance / firmware duty |
| `oss_cognitive_scheduler.rs:69-72`, `525-526` | 82,000 mC mean or 1,500 mC/s slope | Lane B guard (file uncompiled) |
| `oss_sys_governor.rs:19`, `396-426` | 85,000 mC fallback; max across all hwmon | telemetry only |

This is coherent only if 82/84/85 C are explicitly treated as early-warning or
telemetry-fallback levels below one canonical >=88 C hard clamp. As written,
there is no single module that owns the hard clamp for every MDE path; a new
RRG/TTS consumer could pick 84 C or 55 C fallback and silently change behavior.
All live sensor readings are **HARDWARE/ENVIRONMENT-GATED**; simulated hooks
(`set_simulated_temp_c`, tests) are not evidence of real hardware behavior.

### F13 — MEDIUM — MAIA ABI drift, zero-step slot leak, and stale kernel diagnostics (VERIFIED)

- Kernel `maia_vm.h:24-27`, `73` and `maia_vm.c:47`: 512 max ops, 256 memory
  words/mask 255, opcodes 0..24 (`maia_vm.h:29-56`).
- MDE `maia_compiler.rs:71`, `77`, `90`, `84-108`: 32 max ops, 64 memory
  slots/mask 63, opcodes 0..14 only; `decode_bytecode` rejects `op_count > 32`
  (`1240-1244`), `format_insn` prints `UNKNOWN(op)` for newer opcodes (`1299`),
  and `run_maia` has no v0.2 opcode cases (`1326+`). Any kernel-valid program
  emitted with `EQ`/`NE`/`LT`/`GT`/`LE`/`GE`/`DIV`/`MOD`/`HOSTCALL`/`POP` or
  >32 ops fails MDE host verification/disassembly even though the kernel
  accepts it. Conversely MDE-compiled payloads are a valid kernel subset.
- Kernel `maia_runtime.c:335-343` and `624-628` still report "(max 32 ops)" and
  "program full (32 ops)" even though `MAIA_MAX_OPS = 512`; header/comments
  still describe 64-word memory in places (`maia_runtime.c:11-12`, `42`;
  `maia_vm.c:30-31`, `58-60`) while the VM has 256 words. `maia_vm_selftest`
  comment says 64 words.
- `maia_rt_spawn_bytecode(..., run_now=true, step_budget=0)` creates an
  active slot with `steps == 0`; `maia_rt_tick` skips slots with `steps == 0`
  (`865-866`), and `rt_slot_alloc` only reclaims halted/contained slots
  (`677-694`), so such a slot can occupy one of 8 runtime slots indefinitely.
  Current callers pass nonzero budgets (`MAIA_MAX_STEPS` or tick steps), so
  this is a public-API robustness gap.
- `rt_tokenize` caps at 4 tokens and silently ignores a 5th token on a `let`
  statement (for example `let x = 1 2`), despite the compiler documentation
  claiming fail-closed behavior. `rt_run_slot` increments `ticks_run`,
  `g_rt_stats.total_runs`, and `g_rt_stats.total_faults` without saturation
  (`747-753`), unlike `total_steps`; long-running hosts can wrap them.
  `maia_rt_exec_source` uses a static bytecode buffer (`808`) and is not
  reentrant, which is safe only under the current single-threaded kernel
  calling pattern.
- `maia_rt_selftest` emits literal `{tag}` lines at `1044`, `1057`, `1076`,
  `1087`, polluting serial output.

### F14 — MEDIUM — Rapid Resource Governance invariant checklist (mixed status)

| Invariant | Status | Evidence |
|---|---|---|
| Interactive lane never throttled | **Satisfied in MDE lease Rust; partial elsewhere** | `FastControl` bypasses thermal, slot, and memory checks in `resource_lease.rs:394-502`; test exercises saturation and thermal immunity (`main.rs:19419-19490`). `oss_cognitive_scheduler` Lane A always admitted (`589-602`, tests `1088-1159`), but file is uncompiled. `oss_sys_governor` protects Lane A-like processes fail-closed (`240-251`, `586-594`). Wright OSS governor/lease have no interactive-lane concept. Note `FastControl` still adds `mem_budget_bytes` to `active_mem_reserved_bytes` (`506-508`), which can cause later Lane B backpressure if a FastControl caller passes a large memory budget. |
| Lane B cap <= 2 | **Partial** | `resource_lease.rs:22`, `440-472` enforces <=2 compute slots (<=1 at thermal clamp), tested in `main.rs:19419-19490`. `oss_cognitive_scheduler` enforces Lane B thread cap 2 and jobs <=2 (`60`, `604-654`), but file is uncompiled. `oss_compute_mesh.rs` sets thread cap 2 only in separate `env_caps` not emitted in argv, and has no cross-job concurrency cap (F10). Wright OSS kernel has no Lane B concept. |
| Fail-closed on kill switch | **Not satisfied across stack** | See F8: MDE lease manager, sys governor, compute mesh, and WOS governor/lease have no kill-switch check; only MDE policy/RPC boundaries and the uncompiled scheduler handle it. WOS kill switch is plant-only. |
| Thermal clamp >= 88 C | **Partial / inconsistent** | 88 C is present in `resource_lease.rs:17`, `ring1_core.rs:51`, `pipeline.rs:30`; 84 C in `oss_sentinel.rs:31` and `oss_kinematics.rs:39`; 82 C guard in uncompiled `oss_cognitive_scheduler.rs:69`; fail-open 55 C fallback in `resource_lease.rs:619-654`; 85 C fallback in `oss_sys_governor.rs:19`. No single hard clamp across all paths; hardware sensor availability is environment-gated. |
| No idle timers | **Satisfied in inspected MDE files; gate coverage gap** | `main.cpp` uses only single-shot debounce/layout/recovery/capture timers (`847-861`, `3201-3212`, `5627`, `12107-12111`); `FramePacer` uses a single-shot `QTimer` and cancels at rest (`wright_fluid.cpp:62-73`, `110-114`; `main.cpp:667-669`). However, the F6 idle-CPU gate measures `wright-kerneld` pid, not the UI pid (`main.cpp:11813-11831`), so UI idle CPU is not directly asserted by that gate. Wright OSS interactive loops busy-poll PIT and render at ~25 FPS; this is separate from the MDE idle timer invariant. |
| < 5 us SHM/fast-path decisions | **Not demonstrated; existing gate is 10 us** | Existing MDE SLA is `kShmLatencySlaNs = 10,000` ns = 10 us (`kernel_client.hpp:33`), used by F6 (`main.cpp:11708-11722`, `kernel_client.cpp:10730-10733`). No 5 us gate or kernel admission latency measurement exists. `rde_resource_leases` on FastControl can perform hwmon/proc I/O on cache expiry (F11). Kernel `oss_gov_admit` pure path is small fixed loops, but refusal path hashes audit under IRQ-off (F5) and was not benchmarked. |

### F15 — LOW — Hardware/environment boundaries (must remain hardware-gated)

- Live hwmon/`/proc/meminfo`/`/sys/fs/cgroup` reads and `systemd-run --user
  --scope` availability depend on host Linux configuration and permissions.
- `/home/kira0/konektika-unified/wheatml`, Manta-Ray artifacts, and Manta
  gateway `127.0.0.1:8794` are checked as host filesystem/network paths; their
  presence is environment-gated and not proven by this audit.
- Wright OSS kernel runs in the audited sources without a real hardware
  thermal sensor, TPM/TXT/SEV, Intel CAT, PCIe IDE/TDISP, FPGA, or
  ChipWhisperer path. Those capabilities were not verified and remain
  explicitly hardware-gated; no HW-verified claim is made.
- `oss_gov_pressure` has no stall accounting: its `some`/`full` fields are
  max/min of CPU and memory utilization EMAs (`resource_governor.c:633-646`),
  not PSI task-stall measurements; naming should not be confused with Linux
  PSI in RRG work.

## 6. Concrete Recommendations for MDE RRG + TTS (Without Weakening Gates)

These are recommendations only; Pod OSS did not edit implementation files.

1. **Create one canonical RRG decision path and make it fail-closed first.**
   In the new `rapid_governance.rs` (Pod G's ownership), order checks as:
   kill switch -> hard thermal >=88 C -> memory/queue pressure -> lane
   admission. Keep an explicit lane mapping where UI/terminal/SHM/editor are
   Lane A, heavy builds/simulations are Lane B (cap <=2), background
   synthesis is Lane C, and untrusted/quarantine work is Lane D. Do not let
   `FastControl` bypass kill-switch refusal if M's policy requires all
   non-interactive work to stop; Lane A remains unthrottled by design.

2. **Unify thermal policy around a single hard clamp source.**
   Make >=88.0 C from the best available package sensor the canonical hard
   clamp; treat 82/84/85 C as explicit early-warning or telemetry-fallback
   states below it. Replace the 55.0 C hwmon fallback in
   `resource_lease.rs:619-654` with an explicit `SensorUnavailable` state that
   fails closed for compute lanes (or reuses the conservative 88+ policy),
   never silently reporting cool silicon. Keep simulated temperature hooks
   only for deterministic tests and label them test-only.

3. **Fix memory fallback and aggregation.**
   Do not treat missing `/proc/meminfo` evidence as 8 GiB or skip the memory
   check when `mem_avail_bytes == 0` (`resource_lease.rs:473-474`, `657-670`);
   fail closed for Lane B/C/D on missing evidence. In the scheduler, subtract
   prior Lane B grants from the remaining lane memory share so two concurrent
   Lane B jobs cannot each receive 100% of the share (`oss_cognitive_scheduler.rs:581-585`,
   `627`, `645-653`).

4. **Compile and wire `oss_cognitive_scheduler.rs` or delete the dead path.**
   Add `pub mod oss_cognitive_scheduler;` to `lib.rs` and call
   `compute_cognitive_schedule` from the real runtime scheduler/RPC path, or
   explicitly archive the file if superseded. If wired, add instantaneous
   `max >= 88_000 mC` hard clamp in addition to mean/slope guards, preserve
   Lane A always-admitted behavior, and expose the BLAKE3 decision digest in
   telemetry. This removes an uncompiled source of policy drift.

5. **Enforce compute-mesh caps at execution time.**
   Ensure every planned job that is actually spawned receives `env_caps`
   (for example via `systemd-run --setenv=...` or child environment) and
   acquire a shared `ResourceLeaseManager` lease before spawn so the <=2 Lane B
   slot/job cap is globally enforced across modules. Add a timeout around
   `renice`/`ionice`/`systemd-run` (`run_checked`) and bind pid validation to
   `/proc/<pid>/stat` start time (or pidfd) to close the TOCTOU window. Keep
   the existing 150%/4096M/32 caps; do not relax them to make execution pass.

6. **Keep FastControl decisions free of blocking I/O and prove latency.**
   Move hwmon/meminfo sampling into a single background sampler updating atomic
   snapshots, so `rde_resource_leases` and fast governance decisions read
   cached atomics only; alternatively classify lease snapshot with file I/O
   as HeavyIo. Preserve `kShmLatencySlaNs = 10,000` ns and the existing F6
   gates (RSS < 160 MiB, idle delta 0, no `WRITE_SMOKE_SKIP` as PASS); add a
   separate measured gate for a <5 us pure governance decision if that is the
   target, with raw receipts, rather than assuming it.

7. **Extend TTS/frame pacing without touching interactive latency.**
   Build TTS on top of `FramePacer` by adding pressure-driven target interval
   scaling and overrun detection from `frameExecuted`; scale only background
   animation/streaming frames (swarm graph animation, agent streaming batch
   frequency, workspace index cadence), never terminal/input/editor
   interactive lane or urgent callbacks. Keep single-shot timers and cancel
   at rest. Extend smoke verification to measure `wright-ui` idle CPU as well
   as `wright-kerneld` (without relaxing the zero-delta or 160 MiB gates).

8. **Fix Wright OSS governance primitives in a separate source-owning pod.**
   Since Pod OSS is audit-only, hand these defects to the appropriate owner:
   call `oss_gov_tick_100hz()` from the 100 Hz PIT loop, configure boot slices
   and limits, wire lease acquisition to framebuffer/ATA/shell/MAIA resources
   where appropriate, reset governor state after selftest, fix `handle_valid`
   slot bound (F2), use an unsigned/width-safe lease handle (F3), enforce CPU
   quota/task accounting (F4), fix ancestor half-open handling (F5), and gate
   governor/lease admission on the kill switch if that is the intended
   invariant (F8). Preserve capability and ring isolation checks.

9. **Reconcile MAIA ABI duplication.**
   Generate or test-share constants and opcode tables between
   `maia_compiler.rs` and `maia_vm.h`/`maia_runtime.c` (512 ops, 256 words,
   mask 255, ops 0..24). Update the Rust compiler/verifier or explicitly
   version-gate it so it cannot claim parity while rejecting kernel-valid v0.2
   payloads. Fix stale kernel diagnostics (`max 32 ops`, `{tag}`), the 64-word
   comments, and the zero-step active-slot leak in `maia_rt_spawn_bytecode`.
   Keep WROS v2 slot/capability checks unchanged; `oss_wros_v2.rs` already
   mirrors that ABI accurately.

10. **Add deterministic tests before any wiring.**
    Unit tests for kill-switch refusal on every non-Lane-A lane, missing
    sensor/memory evidence fail-closed behavior, per-lane aggregate memory
    caps, lane B cap across concurrent jobs, thermal clamp at exactly 88.0 C
    and just below, no firing timer at rest, and MAIA ABI parity. Preserve all
    existing assertions and latency/RSS gates; do not loosen tolerances or
    memory ceilings to make new tests pass. Hardware-gated checks must stay
    marked as such and must not fabricate HW-verified receipts.

## 7. Evidence Log (Read-Only)

All commands below were read-only (`ls`, `rg`, `sed`, `nl`, `wc`, `find`,
`stat`, `git status --short`, `cat`). No build or test command was run. No
`git` state-changing operation was performed. The only write performed by
Pod OSS is this Markdown file.

| Command (or read group) | Result / purpose |
|---|---|
| `sed` / `read` of `wright-oss/kernel/{resource_governor,lease_manager,maia_vm,maia_runtime,oss_abi,kmain,kmain64,scheduler,scheduler64,cyber_plant,audit_log}.{c,h}` and `maia/host_abi.h`, `maia_host.*` | Source inventory and line references in Section 2. |
| `rg -n "oss_gov_" kernel --glob '!resource_governor.[ch]'` (checked tick_100hz, admit, charge/uncharge, record_violation, pressure, slice_create, slice_set_limits, breaker_open) | No matches: governor primitives have no callers outside their own source/self-test. |
| `rg -n "oss_lease_" kernel --glob '!lease_manager.[ch]'` (checked acquire, release, revoke, held_by) | No matches: lease API has no live callers outside its own source/self-test. |
| `rg -n -e "oss_lease_expire_tick" -e "maia_rt_tick" kernel/kmain.c kernel/kmain64.c` | `kmain.c:544-545` and `kmain64.c:510-511` are the only live loop calls. |
| `rg -n "oss_gov_tick_100hz" kernel` | Matches only `resource_governor.c:609`, self-test `:698`, and header `resource_governor.h:25`. |
| `rg -n -e "define MAIA_MAX_OPS" -e "define MAIA_STACK_MAX" -e "define MAIA_MAX_STEPS" -e "MAIA_MEM_MASK" -e "mem\\[256\\]" -e "MAIA_RT_TICK_STEPS" -e "MAIA_RT_SLOT_STEP_BUDGET" kernel/maia_vm.h kernel/maia_vm.c kernel/maia_runtime.c` | Kernel v0.2 limits verified: 512 ops (`maia_vm.h:27`), 256 words (`maia_vm.h:73`), mask 255 (`maia_vm.c:47`), 4096 steps (`maia_vm.h:26`). |
| `rg -n -e "oss_cognitive_scheduler" -e "compute_cognitive_schedule" -e "LaneAOperator" -e "LaneBSovereignCompute" crates --glob '!oss_cognitive_scheduler.rs' --glob '!tests/**'` | No production matches; `lib.rs:1-62` lacks module declaration; only `README.md:177` mentions the file. |
| `rg -n -e "sync_channel::<RpcTask>" -e "spawn_lane_workers" -e "RpcLane::FastControl => tx_fast" -e "classify_rpc_lane" crates/wright-kerneld/src/main.rs` | Fast queue 256 and HeavyIo queue 32 (`main.rs:15984-15985`), two workers per lane (`15994-16009`), lane dispatch (`16177-16187`), classifier (`15649-15697`). |
| `rg -n -e "THERMAL" -e "88.0" -e "84_000" -e "82_000" -e "85_000" -e "THERMAL_CLAMP" crates/wright-kerneld/src` | Confirmed 88.0 C in `resource_lease.rs:17`, `ring1_core.rs:51`, `pipeline.rs:30`; 84 C in `oss_sentinel.rs:31`, `oss_kinematics.rs:39`; 82 C in `oss_cognitive_scheduler.rs:69`; 85 C fallback in `oss_sys_governor.rs:19`. |
| `rg -n -e "pub const MAIA_MAX_OPS" -e "pub const MAIA_MEM_SLOTS" -e "MAIA_MEM_MASK" -e "OP_LOG" crates/wright-kerneld/src/maia_compiler.rs` | Rust compiler constants verified: 32, 64, 63, ops through 14. |
| `rg -n "pub const WROS_V2" crates/wright-kerneld/src/oss_wros_v2.rs` | WROS v2 mirror constants verified (`60-110`). |
| `rg -n -e "pacer_" -e "FramePacer" -e "frameBudgetMs" -e "targetHz" ui/src` | FramePacer consumers located; `frameBudgetMs` only in `wright_fluid.hpp:18` and `.cpp:54`. |
| `rg -n -e "diagDebounceTimer_" -e "layoutSaveTimer" -e "QTimer::singleShot" -e "kUiRssCeilingMiB" -e "readProcCpuTicks" -e "rdeResourceLeases" -e "kShmLatencySlaNs" -e "WRIGHT_SMOKE_SKIP" -e "WRIGHT_CAPTURE_READY_PATH" ui/src/main.cpp` | Confirmed single-shot timers, 160 MiB RSS gate, 10 µs SLA usage (`11708-11722`), `WRIGHT_SMOKE_SKIP`, F18 lease read (`10166`), and idle CPU measurement on `kpid` (`11813-11831`, kerneld). |
| `rg -n -e "kShmLatencySlaNs" -e "kMaxPendingAsyncRpc" -e "WrightKernelClient::" ui/src/kernel_client.cpp ui/src/kernel_client.hpp` | Confirmed 10 µs SLA constant (`kernel_client.hpp:33`), 64 pending async cap (`:1198`), SHM-first `callRpc` (`:2144`), async lanes (`:2189-2209`), governance RPC decoders, and F6 SLA assertion (`:10730-10733`). |
| `rg -n -e "rde_resource_leases" -e "oss_sys_telemetry_snapshot" -e "oss_sys_throttle_pid" -e "oss_compute_mesh_snapshot" -e "oss_compute_mesh_plan_job" crates/wright-kerneld/src/main.rs` | Confirmed RPC handlers at `7451`, `12572`, `12618`, `12653`, `13043`, `13080`; tests at `19419`. |
| `wc -l` / `nl -ba` | Line counts verified: `resource_governor.c` 730, `lease_manager.c` 723, `maia_vm.c` 715, `maia_runtime.c` 1148, `oss_abi.h` 414, `kmain.c` 805, `kmain64.c` 708. |
| `git status --short` (read-only) | Working tree had pre-existing modifications/untracked files from other work; no files were changed by Pod OSS. |
| `test -e docs/swarm/OSS_GOVERNANCE_AUDIT.md` before write | Absent; target created by this audit only. |

### Exact File Reference Index

- Wright OSS: `kernel/resource_governor.h:1-30`,
  `kernel/resource_governor.c:41-82,152-243,247-336,340-454,463-554,558-646,650-730`,
  `kernel/lease_manager.h:1-60`,
  `kernel/lease_manager.c:26-45,114-124,235-304,306-369,371-472,487-723`,
  `kernel/maia_vm.h:6-80`, `kernel/maia_vm.c:43-83,238-295,304-595,624-715`,
  `kernel/maia_runtime.h:20-104`, `kernel/maia_runtime.c:40-60,400-666,676-920,963-1028,1032-1148`,
  `kernel/maia_host.h:1-46`, `kernel/maia_host.c:1-36`, `maia/host_abi.h:1-46`,
  `kernel/oss_abi.h:51-86,316-373`, `kernel/scheduler.c:142-180`,
  `kernel/scheduler64.c:147-175`, `kernel/cyber_plant.c:316-360,410-418`,
  `kernel/audit_log.c:109-181`, `kernel/kmain.c:436-443,541-548`,
  `kernel/kmain64.c:306-309,505-515`, `kernel/shell.c:1277-1380,1478`,
  `Makefile:31-32,125,131`.
- Wright MDE Rust: `crates/wright-kerneld/src/lib.rs:1-62`,
  `crates/wright-kerneld/src/resource_lease.rs:17-22,24-58,122-202,204-616,619-670`,
  `crates/wright-kerneld/src/oss_cognitive_scheduler.rs:1-48,56-108,134-175,294-397,448-467,497-787,789-836,892-1535`,
  `crates/wright-kerneld/src/oss_sys_governor.rs:15-25,30-50,394-426,515-546,572-632,634-744,748-797`,
  `crates/wright-kerneld/src/oss_compute_mesh.rs:1-24,39-89,655-666,694-762,764-776,784-908`,
  `crates/wright-kerneld/src/main.rs:90-91,568,625,7451-7453,12572-12675,13043-13115,14465-14545,15649-15697,15984-16012,16177-16187,19419-19490`,
  `crates/wright-kerneld/src/ring1_core.rs:39-52,249-280,1209,1480-1490`,
  `crates/wright-kerneld/src/cicd.rs:3507-3565`,
  `crates/wright-kerneld/src/swarm_pipeline.rs:1220-1275,1500-1545`,
  `crates/wright-kerneld/src/maia_compiler.rs:1-60,66-108,281-...`,
  `crates/wright-kerneld/src/oss_wros_v2.rs:60-110,120-138`.
- Wright MDE UI: `ui/src/wright_fluid.hpp:9-51`,
  `ui/src/wright_fluid.cpp:23-44,46-52,54-60,62-161`,
  `ui/src/main.cpp:541-700,847-861,3201-3212,5627,10166,11662-11831,12107-12111`,
  `ui/src/kernel_client.hpp:27-33,1192-1215,1931-1956,3503-3510,3535-3540`,
  `ui/src/kernel_client.cpp:2144-2245,6074-...,9393-...,9435-...,9684-...,9732-...,10730-10733`,
  `ui/src/wright_terminal_test.cpp:126-160`,
  `ui/src/wright_rde_panel.cpp:1070`,
  `ui/src/wright_oss_panel.cpp:586,621,1768,1792`,
  `ui/src/wright_swarm_panel.cpp:1927`.

## 8. Coordinator Action Items

1. Decide whether to assign a source-owning pod for the Wright OSS kernel
   fixes in F1-F6 and F8; this audit pod did not edit kernel sources.
2. Resolve the kill-switch coverage gap (F8) before claiming RRG invariant
   compliance; it is the largest cross-stack policy hole.
3. Resolve the thermal fallback/threshold split (F7, F12) and remove the
   55.0 C fail-open path before wiring RRG/TTS consumers.
4. Compile or archive `oss_cognitive_scheduler.rs` (F9) before building
   scheduler-governed behavior on top of it.
5. Fix compute-mesh env/execution enforcement (F10) so Lane B <=2 is not
   advisory.
6. Reconcile MAIA Rust/kernel ABI drift (F13) with a parity test or generated
   constants.
7. Keep all existing F6 gates (10 µs SHM p50, 160 MiB UI RSS, zero idle CPU
   ticks) intact; extend idle measurement to the UI pid rather than weakening
   the gate, and record explicit 5 µs governance-decision measurements only
   through new receipts.
