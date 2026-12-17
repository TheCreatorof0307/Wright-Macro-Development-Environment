---
title: "MDE Catastrophe Remediation Plan (CDDRM Discovery, Recovery and Management)"
status: active
date: 2026-12-17
operator: "M"
repo: "/home/kira0/wright-sde"
scope: "Wright MDE repository only; no non-MDE repositories"
sources:
  - "docs/swarm/catastrophe/SYNTHESIS.md"
  - "docs/swarm/catastrophe/FRONTIER_REFERENCE.md"
  - "docs/swarm/MEGA_SWARM_CHECKLIST.md"
  - "docs/swarm/SWARM_AUDIT_MATRIX.json"
owner: "Coordinator (initial plan drafted by Pod R9; coordinator updates after builds)"
---

# MDE Catastrophe Remediation Plan — CDDRM Discovery, Recovery and Management

## 1. Purpose and current state

This plan converts the 12-pod catastrophe sweep (`docs/swarm/catastrophe/01_KERNEL_CRASH_RECOVERY.md` through `12_CHAOS_SWEEP_MATRIX.md`) and its consolidated invariant clusters **C1-C10** in `docs/swarm/catastrophe/SYNTHESIS.md` into concrete, owned remediation tasks for `/home/kira0/wright-sde`.

**Naming:** **CDDRM** means **Catastrophe & Disaster Discovery, Recovery and Management System/s**. Discovery is a first-class pillar alongside Recovery and Management. Earlier "CDRM" wording in draft contracts and sweep reports is an alias only.

**Verified baseline at plan time (2026-12-17):**

- The 12-pod Discovery sweep is complete and consolidated into C1-C10 across Tiers 0-3 in `docs/swarm/catastrophe/SYNTHESIS.md`.
- Source edits are approved to unfreeze **sequentially from Step 1 (C1/C2/C8)**; `git push` is paused until final M sign-off.
- The Kinematic Ledger legacy rollback-token replay fix is verified in `SYNTHESIS.md` (11/11 `oss_kinematics` tests pass; real workspace RPC returns `ok:true`, `total_executions=3`, bytes untouched). The permanent regression test `legacy_rb_rollback_token_ledger_replays_with_mac_intact` must be retained.
- Proven strengths to preserve without regression: sealed-journal MAC integrity, crash consistency, concurrency controls, deny-by-default RBAC/tier gating, path/symlink refusal, child environment scrubbing, and acyclic/no-idle-timer behavior where verified.
- Hardware-gated boundaries in `docs/swarm/SWARM_AUDIT_MATRIX.json` (TPM/TXT/SEV, Intel CAT, PCIe IDE/TDISP, FPGA, ChipWhisperer, hardware anti-tamper) remain unchanged and unclaimed.

This plan is bookkeeping and ownership guidance. **Pod R9 performs no source edits while remediation pods run.** Only the owning pod edits its single-writer files; shared integration files are owned by the Coordinator. See `docs/swarm/catastrophe/REMEDIATION_STATUS.md` for the live tracker.

---

## 2. Guardrails and locked amendments

These amendments are binding for every task below. They may not be weakened, bypassed, or deferred to a later pass.

| ID | Locked amendment |
|---|---|
| LA-1 | **C5/C7 `request_id` contract:** multiplex responses by `request_id`. FIFO ordering is required only within the same lane/session, never across lanes. Lane A gets a dedicated bounded fast path/worker/stream so slow bulk RPCs can never head-of-line block PTY/Lane A work. Do not impose cross-lane FIFO. |
| LA-2 | **Recovery state machine:** DISCOVERY is not on the live hot path; it is an external/on-demand feeder (DST sweeps, integrity probes, startup checks, seed corpus) injecting findings into DETECTED and the mainline Diagnostics/AST surfaces. Live runtime faults jump directly `MONITORING -> DETECTED -> CONTAINMENT` in microseconds. `RECOVERY` fault or `VERIFICATION` failure returns explicitly to `CONTAINMENT` with strict retry ceiling **max 2 attempts** plus flap guard before latching into absorbing `BREAK_GLASS`. Higher-severity Tier 0 faults preempt `RECOVERY`/`VERIFICATION` back to `CONTAINMENT`; active containment is never downgraded. Normal closure is `VERIFIED_FAILBACK -> CLOSED`; containment and verified failback are distinct. |
| LA-3 | **Zero-persistence break-glass:** `wright-kerneld` binds its UDS with zero dependency on `frontier_cddrm.db`, `principals.db`, `capabilities.db`, `settings.json`, or `last_session.json`; holds diagnostics strictly in bounded RAM, blocks all normal workspace mutations, and exposes only `frontier_cddrm_diagnostics` plus explicit operator-acknowledged repair/re-init commands. |
| LA-4 | **C2 path/read guardrails:** allowlist `SYS_openat2` in the SeccompBPF profile in the same commit as C2 path confinement and verify with seccomp active so it cannot silently `EPERM`. Arbitrary audit/file reads open with `O_NONBLOCK` and verify `fstat` `S_ISREG` before reading so FIFOs cannot hang a worker. Pin `.wright` once as verified dirfd (`O_PATH | O_DIRECTORY | O_CLOEXEC`) and resolve children via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` or equivalent dirfd-relative no-symlink open; enforce denylist by fd/inode. |
| LA-5 | **C3 SIGXFSZ guardrail:** install `SIG_IGN` for `SIGXFSZ` at daemon startup so `RLIMIT_FSIZE` returns `EFBIG` into the fail-closed error path instead of killing the process before `write()` can handle it. |
| LA-6 | **C8 sensor semantics:** never fabricate `55 C`/`0 C` on missing hwmon or `100%`/`8 GiB` on missing meminfo. `SensorState::Unavailable` sheds Tier 2 background/swarm concurrency to 0 and emits a CDDRM diagnostic; full kill-switch latching is reserved for mid-session sensor dropout (was live, then vanished) or explicit strict-hardware mode, so headless CI/VMs do not brick. Use one authoritative fail-closed kill-switch latch persisted in the trust root, one thermal/memory policy table, and truthful telemetry enforcement state. |
| LA-7 | **CDDRM Discovery diagnostics integration:** emit standard `ipc::DiagnosticItem` records (`file`, `line`, `col`, `severity`, `code` = finding/invariant ID, `tool` = `CDDRM Discovery`/`CDDRM Recovery`, `message`) into the existing MDE Diagnostics tree (`panel.diagnostics`, `diagTree_` Severity/Tool/Location/Code/Message, fed by `WrightMainWindow::runWorkspaceCheck()`), inline editor diagnostics, and AST panel (`AstProximityPanel` summary/findings). Add bounded kernel RPC `frontier_cddrm_diagnostics`; merge findings with compiler/Premise-AST diagnostics; update dock badge via existing `diagnosticCountChanged`. No idle timers; on-demand/push only. |
| LA-8 | **Repo hygiene path scrub:** before committing/pushing, scrub machine-specific paths (`/home/kira0/...`, `/tmp/opencode/...`) from committed docs/tests. Every regression test/seed uses synthetic temp workspaces, never hardcoded user directories; no non-MDE repos/files in commits. |
| LA-9 | **Pause before push:** commit and push strictly MDE-only verified work to `origin/main` only after all gates are green **and final M sign-off is obtained before `git push`**. No force-push, `git reset`, or `git clean`. |
| LA-10 | **Evidence and retention:** every fixed finding leaves a permanent deterministic regression test/seed under `tests/catastrophe/` (planned) or an existing Rust/C++ suite; tests, seeds, and probes are never deleted after verification. Builder pods do not self-certify; the Coordinator (or an independent verifier pod) records raw receipts: exact commands, verbatim stdout/stderr, and `git diff --stat`. Never weaken tolerances, assertions, latency gates, or memory ceilings. |

**Hardware/build constraints:** CPU-only PolyARCH; cap parallel builds/tests at `-j 2` / `GOMAXPROCS=2`; serial verification; no global package installs; no `sudo`; loopback only; no secrets read. Hardware-gated claims stay honest.

---

## 3. Remediation pod roster and single-writer file ownership

R1-R12 are remediation pods. **Each existing file below has one owning pod** (or the Coordinator) as single writer. Where a cluster needs a change in another pod's file, the cluster owner supplies the requirement and regression seed; the file owner implements it under Coordinator review. New planned paths are marked `(planned)`.

| Writer | Role | Owned existing files / planned paths |
|---|---|---|
| **Coordinator** | Integration, shared choke points, serial verification, final sign-off gate | `CMakeLists.txt`, `Cargo.toml`, `crates/wright-kerneld/src/lib.rs`, `crates/wright-kerneld/src/main.rs`, `ui/src/main.cpp`, `docs/swarm/MEGA_SWARM_CHECKLIST.md`; build/test target wiring for planned tests |
| **R1** | C1 — No Silent Genesis / fail-open trust boundary | `crates/wright-kerneld/src/cicd.rs`, `crates/wright-kerneld/src/flight_recorder.rs`, `crates/wright-kerneld/src/integrity.rs`, `crates/wright-kerneld/src/oss_audit_sentinel.rs`, `crates/wright-kerneld/src/oss_state_continuum.rs`; `tests/catastrophe/test_c1_trust_boundary.py` (planned) |
| **R2** | C2 — Path confinement and trust-root binding | `crates/wright-kerneld/src/rbac.rs`, `crates/wright-kerneld/src/crud.rs`, `crates/wright-kerneld/src/vcs.rs`, `crates/wright-kerneld/src/git_workbench.rs`, `crates/wright-kerneld/src/swarm_vcs.rs`, `crates/wright-kerneld/src/workspace_scan.rs`, `crates/wright-kerneld/src/workspace_customizations.rs`, `crates/wright-kerneld/src/synthesis.rs`, `crates/wright-kerneld/src/ring1_core.rs`; `tests/catastrophe/test_c2_path_confinement.py` (planned), `tests/catastrophe/test_c2_fifo_nonblock.py` (planned) |
| **R3** | C3 — Recovery/startup poison pills and bounded boot parsing | `crates/wright-kerneld/src/cli.rs`, `ui/src/wright_settings.cpp`, `ui/src/wright_settings.hpp`; `tests/catastrophe/test_c3_boot_config.py` (planned), `tests/catastrophe/test_c3_socket_cli.py` (planned) |
| **R4** | C4 — Process/job ownership and generation reconciliation | `crates/wright-kerneld/src/supervisor.rs`, `crates/wright-kerneld/src/swarm_pipeline.rs`; `tests/catastrophe/test_c4_process_ownership.py` (planned) |
| **R5** | C5 — IPC/protocol pre-auth bounds and semantics | `ui/src/kernel_client.cpp`, `ui/src/kernel_client.hpp`; `tests/catastrophe/test_c5_ipc_bounds.py` (planned) |
| **R6** | C6 — Resource lifecycle, SHM, and session reaping | `crates/wright-kerneld/src/shm_mux.rs`, `crates/wright-kerneld/src/surfaces.rs`, `crates/wright-kerneld/src/wright_bus.rs`; `tests/catastrophe/test_c6_resource_lifecycle.py` (planned) |
| **R7** | C7 — Lane A isolation plus RRG/TTS runtime wiring | `crates/wright-kerneld/src/rapid_governance.rs`, `crates/wright-kerneld/src/oss_cognitive_scheduler.rs`, `ui/src/wright_fluid.cpp`, `ui/src/wright_fluid.hpp`, `ui/src/wright_resource_governor.cpp`, `ui/src/wright_resource_governor.hpp`, `ui/src/wright_resource_governor_test.cpp`, `ui/src/wright_test_time_scaling.cpp`, `ui/src/wright_test_time_scaling.hpp`, `ui/src/wright_test_time_scaling_test.cpp`; `tests/catastrophe/test_c7_lane_a.py` (planned) |
| **R8** | C8 — Sensor/thermal/kill-switch authority | `crates/wright-kerneld/src/resource_lease.rs`, `crates/wright-kerneld/src/oss_kinematics.rs`, `crates/wright-kerneld/src/oss_sentinel.rs`, `crates/wright-kerneld/src/oss_sys_governor.rs`, `crates/wright-kerneld/src/mde_policy.rs`, `crates/wright-kerneld/src/oss_compute_mesh.rs`, `crates/wright-kerneld/src/artifacts.rs`; `tests/catastrophe/test_c8_governance_authority.py` (planned) |
| **R9** | Audit matrix and docs sync only (no source edits) | `docs/swarm/SWARM_AUDIT_MATRIX.json`, `docs/swarm/catastrophe/REMEDIATION_PLAN.md`, `docs/swarm/catastrophe/REMEDIATION_STATUS.md` |
| **R10** | C9 — UI/terminal deterministic rendering and input safety; sole writer for UI docking/session restore tasks shared with C3/C4 | `ui/src/wright_docking.cpp`, `ui/src/wright_docking.hpp`, `ui/src/wright_dock_test.cpp`, `ui/src/wright_terminal.cpp`, `ui/src/wright_terminal.hpp`, `ui/src/wright_terminal_test.cpp`, `ui/src/wright_theme.hpp`, `ui/src/wright_settings_panel.cpp`, `ui/src/wright_settings_panel.hpp`; `tests/catastrophe/test_c9_ui_terminal.py` (planned) |
| **R11** | C10 — Active liveness, launch hygiene, and diagnostics surface integration | `scripts/build_release.py`, `scripts/verify_release.py`, `scripts/ci_gate.sh`, `oss-session/install_desktop_entry.sh`, `oss-session/wright-oss-v5.desktop.in`, `ui/src/sde_docks.cpp`, `ui/src/wright_window.hpp`; `tests/catastrophe/test_c10_launch_liveness.py` (planned) |
| **R12** | CDDRM Discovery/Recovery/Management program and DST harness | `contracts/frontier_cddrm.h`, `contracts/frontier_cdr.h` (legacy shim), `crates/wright-kerneld/src/frontier_cdr.rs`; planned CDDRM kernel/contract/UI modules and tests under `tests/catastrophe/` (planned): `tests/catastrophe/conftest.py` (planned), `tests/catastrophe/dst_harness.py` (planned), `tests/catastrophe/test_cddrm_lifecycle.py` (planned), `tests/catastrophe/test_cddrm_breakglass.py` (planned), `tests/catastrophe/test_cddrm_diagnostics.py` (planned) |

**Shared-file routing (explicit):**

- `crates/wright-kerneld/src/main.rs` (Coordinator): RPC handlers, startup, kill-switch gate, attach-audit failure, boot timeouts, heartbeat, CDDRM RPC, and wiring of pod-owned modules (`frontier_cdr.rs`, `rapid_governance.rs`, etc.). Pods submit exact handler requirements and tests.
- `ui/src/main.cpp` (Coordinator): `runWorkspaceCheck()` CDDRM merge, layout reset/restore UI calls, CLI launch behavior, and new UI panel wiring.
- `ui/src/wright_docking.cpp/.hpp` (R10): R10 implements the C3 corrupt `last_session.json` bounded-read task and the C4 layout restore/reset freeze task against R3/R4 seeds, in addition to C9 collapse fixes.
- `ui/src/wright_settings.cpp/.hpp` (R3): R3 implements bounded fallible config reads for C3 and strict typed schema/no-coercion rules for C9 against R10 tests.
- `ui/src/kernel_client.cpp/.hpp` (R5): R5 implements C5 protocol/request_id changes plus C4 async cancel and C10 heartbeat/liveness client contracts against R4/R11 acceptance tests.
- `crates/wright-kerneld/src/resource_lease.rs` and `oss_kinematics.rs` (R8): R8 owns thermal/memory/sensor policy; R6/R7 consume it through explicit interfaces without direct edits.
- `docs/swarm/SWARM_AUDIT_MATRIX.json`, `REMEDIATION_PLAN.md`, `REMEDIATION_STATUS.md` (R9): Coordinator requests status/evidence updates; Coordinator may update `REMEDIATION_STATUS.md` directly after builds.

---

## 4. Cluster-to-task map

### Phase 1 (P0, Step 1 unfreeze) — C1, C2, C8

#### C1 — No Silent Genesis / fail-open trust boundary (Owner: R1; Coordinator main.rs wiring)

- **Concrete tasks:**
  - Separate provisioning from runtime open; never auto-create genesis (`seq=1`) or rotate `anchor.key` during normal startup/request handling.
  - Missing/tampered/unsigned dedicated stores (`principals.db`, `capabilities.db`, `mde_policy.*`, kill-switch latch, `cicd.db`, sealed journals) fail closed to Quarantined/Break-Glass with structured error and `healthy:false, chain_valid:false`.
  - Bind auxiliary stores under the journal trust root (`anchor.key` + monotonic epoch/MAC envelope); offline edits/moves fail verification instead of resetting kill switch or escalating roles/tier.
  - Replace persistence-failure `ok:true` + advisory `ledger_error` with mutually exclusive `Result<CommitReceipt, HardError>` semantics; corrupt `cicd.db` signed/unsigned rows reject; cached search cannot return `ok:true` when stale/corrupt.
  - Coordinator wires attach-audit failure and commit result propagation in `main.rs`.
- **Files:** R1-owned `cicd.rs`, `flight_recorder.rs`, `integrity.rs`, `oss_audit_sentinel.rs`, `oss_state_continuum.rs`; Coordinator `main.rs`, `lib.rs`; cross-file trust bindings in R2 `rbac.rs` and R8 `mde_policy.rs` via owner patches.
- **Planned permanent tests:** `tests/catastrophe/test_c1_trust_boundary.py` (planned) plus Rust unit tests in owned modules covering missing/tampered/unsigned stores, attach failure, move/replay, and no `ok:true` on persistence failure.
- **Acceptance gate:** Every Tier 0 attack (attach-failure, missing/corrupt/unsigned/translocated store) returns structured fail-closed error with no silent genesis or seq reset; kill switch reset/move is rejected; `git diff --stat` and raw test receipts recorded.

#### C2 — Path confinement and trust-root binding (Owner: R2; Coordinator main.rs wiring)

- **Concrete tasks:**
  - Open `.wright` once as verified dirfd (`O_PATH | O_DIRECTORY | O_CLOEXEC`); resolve children with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` or equivalent verified no-symlink dirfd open across `crud_*`, `vcs_*`, `apply_verified_transaction`, `principals.db`, `capabilities.db`, and `WRIGHT_*` override paths.
  - Enforce secret denylist by opened fd/inode, covering search/quarantine/transaction and symlink alias; reject pre-workspace arbitrary path reads; require explicit operator-only verified workspace-root identity rebinding for rename.
  - Allowlist `SYS_openat2` in the SeccompBPF profile in the same commit and verify with seccomp active (no silent `EPERM`); open arbitrary audit/file reads with `O_NONBLOCK` and verify `fstat` `S_ISREG` before reading FIFOs.
- **Files:** R2-owned `rbac.rs`, `crud.rs`, `vcs.rs`, `git_workbench.rs`, `swarm_vcs.rs`, `workspace_scan.rs`, `workspace_customizations.rs`, `synthesis.rs`, `ring1_core.rs`; Coordinator `main.rs` RPC handlers; R8 `mde_policy.rs` for policy path binding.
- **Planned permanent tests:** `tests/catastrophe/test_c2_path_confinement.py` (planned) and `tests/catastrophe/test_c2_fifo_nonblock.py` (planned); Rust tests for symlink/dirfd/seccomp/denylist/rebinding.
- **Acceptance gate:** Symlink `.wright`, principals/capabilities, `WRIGHT_*` overrides, FIFO reads, and denylist symlink aliases fail closed without external writes/hangs; seccomp-active test proves `openat2` allowed; rename fails until explicit operator rebinding.

#### C8 — Sensor/thermal/kill-switch authority (Owner: R8; Coordinator main.rs wiring)

- **Concrete tasks:**
  - Implement one authoritative fail-closed kill-switch latch persisted in trust root and consulted before all mutation/execution side effects across RPC handlers.
  - Implement `SensorState` with explicit `Unavailable`; missing hwmon/meminfo never fabricates `55 C`, `0 C`, `100%`, or `8 GiB`. `Unavailable` sheds Tier 2 background/swarm concurrency to 0 and emits a CDDRM diagnostic. Full kill-switch latch only for mid-session sensor dropout or explicit strict-hardware mode.
  - Consolidate thermal/memory policy table and thresholds/hysteresis across `resource_lease.rs`, `oss_kinematics.rs`, `oss_sys_governor.rs`, `oss_sentinel.rs`; make sentinel/rebalance telemetry report real `thermal_dt`, `active_background_jobs`, `backpressure_total` (queue rejections not retries), and enforce `thermal_ceiling_mc`.
- **Files:** R8-owned `resource_lease.rs`, `oss_kinematics.rs`, `oss_sentinel.rs`, `oss_sys_governor.rs`, `mde_policy.rs`, `oss_compute_mesh.rs`, `artifacts.rs`; Coordinator `main.rs` kill-switch gate; R7 core integration interface.
- **Planned permanent tests:** `tests/catastrophe/test_c8_governance_authority.py` (planned) plus Rust unit tests for unavailable sensors, mid-session dropout, threshold hysteresis, latch persistence, and audit/telemetry truthfulness.
- **Acceptance gate:** Missing sensors produce `Unavailable` + diagnostic + Tier 2 shed but do not brick headless CI/VMs; mid-session dropout/strict mode latches kill switch; any kill switch active blocks privileged mutations or enters break-glass; no fabricated telemetry.

### Phase 2 (P0) — C3, C4

#### C3 — Recovery/startup poison pills and bounded boot parsing (Owner: R3; R10 docking parse; Coordinator main.rs/socket)

- **Concrete tasks:**
  - Bounded `fstat` byte-capped fallible config reads for `settings.json`/`last_session.json`/corrupt files; reject `/dev/zero`, 64 MiB, corrupt JSON and oversized inputs without `std::bad_alloc` abort.
  - One deterministic config hierarchy (`--config` > `XDG_CONFIG_HOME` > `$HOME/.config`, no split-brain); fail closed with actionable diagnostics for missing/read-only/unwritable paths and invalid `WRIGHT_KERNELD` override.
  - Acquire non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on sibling `.lock` before any socket unlink/bind; duplicate daemon exits cleanly "already running" without socket theft/orphaning. Validate empty/relative `--socket` and socket/CLI/binary paths synchronously; install `SIGXFSZ SIG_IGN` at daemon startup and route `EFBIG` into fail-closed path.
  - R10 implements bounded corrupt `last_session.json` parsing in `ui/src/wright_docking.cpp`; Coordinator wires startup/socket validation and signal setup in `main.rs`.
- **Files:** R3-owned `cli.rs`, `wright_settings.cpp`, `wright_settings.hpp`; R10 `wright_docking.cpp/.hpp`; Coordinator `main.rs`; `ui/src/main.cpp` CLI launch handling.
- **Planned permanent tests:** `tests/catastrophe/test_c3_boot_config.py` (planned), `tests/catastrophe/test_c3_socket_cli.py` (planned); extend existing `ui/src/wright_dock_test.cpp` and Rust startup/CLI tests.
- **Acceptance gate:** Corrupt/oversized/zero-device config never aborts; duplicate daemon never steals socket; invalid socket/CLI/binary paths fail fast with actionable error; `SIGXFSZ`/RLIMIT_FSIZE cannot kill daemon leaving orphan DB/temp lockout.

#### C4 — Process/job ownership and generation reconciliation (Owner: R4; R5 client; R10 docking; Coordinator main.rs/main.cpp)

- **Concrete tasks:**
  - Bind daemon generation IDs to jobs, PTYs, and surfaces; on reconnect reconcile/respawn live shells instead of stale `bash #1` or `job 1 not found`; duplicate daemons/UI races cannot orphan live processes.
  - Arm `PR_SET_PDEATHSIG` + closed-pipe parent-death monitor for spawned kerneld/Ring-1/PTY children; UI `SIGKILL`/`SIGTERM` leaves zero orphans; disconnect reconciliation explicit.
  - Fix UI layout restore/reset freeze (`QScrollArea::setWidget`, `resetLayout` >20 s) off/bypassing critical UI thread with deterministic bounded state; surface cancel for `cancelAllAsyncRpc` callbacks/latches; fix `watch_workspace` parameter contract mismatch silently no-op.
- **Files:** R4-owned `supervisor.rs`, `swarm_pipeline.rs`; R5 `kernel_client.cpp/.hpp` (async cancel/client reconciliation); R10 `wright_docking.cpp/.hpp` (restore/reset); Coordinator `main.rs`, `ui/src/main.cpp`, `lib.rs`.
- **Planned permanent tests:** `tests/catastrophe/test_c4_process_ownership.py` (planned); extend existing Rust supervisor tests and `ui/src/wright_dock_test.cpp`.
- **Acceptance gate:** Daemon restart reconciles jobs/PTY; duplicate daemon exits cleanly; UI kill leaves zero orphan processes; corrupt/large layout restore and reset complete without freeze; `watch_workspace` contract matches; async cancellation leaves no dangling callbacks.

### Phase 3 (P1) — C5, C6, C7 (+ RRG/TTS runtime wiring)

#### C5 — IPC/protocol pre-auth bounds and semantics (Owner: R5; Coordinator main.rs framing/decoder)

- **Concrete tasks:**
  - Enforce pre-auth per-client/per-frame partial-frame ceilings and bounded queues before allocation; reject zero-length frames before queue; cap unknown-method name and static error code with zero payload echo; bound invalid-token ping amplification.
  - Strict typed parameter decoding (`workspace_root` etc.): reject wrong types/duplicate keys/missing required fields; no lenient coercion; handle malformed `slot_id` fail-closed instead of global SHM fallback; enforce tight per-client read timeouts and client caps.
  - Implement `request_id` response multiplexing and ensure ordering contract only within lane/session (LA-1); expose decode diagnostics/backpressure truthfully.
- **Files:** R5-owned `kernel_client.cpp/.hpp`; Coordinator `main.rs` framing/decoder/RPC handlers; shared Lane A with R7.
- **Planned permanent tests:** `tests/catastrophe/test_c5_ipc_bounds.py` (planned); Rust protocol unit tests; errno/status checks for zero-length, oversize, unknown-method, duplicate-key, wrong-type inputs.
- **Acceptance gate:** Unauth frames/zero-length/unknown methods bounded with zero response echo and low RSS; invalid-token ping does not amplify; wrong-type/duplicate input fails closed; responses match `request_id`; same-lane FIFO preserved, cross-lane blocking prohibited.

#### C6 — Resource lifecycle, SHM, and session reaping (Owner: R6; R10 terminal placements; Coordinator main.rs)

- **Concrete tasks:**
  - Bind SHM slot leases to peer lifecycle (`EPOLLHUP`/`EPOLLRDHUP`/pidfd exit) with generation-tagged slot handles so abrupt disconnect deterministically reclaims slots and concurrent reap cannot double-release; 17th client returns explicit busy/limit error, never silent `ok:true, shm_attached:false`.
  - Cap sessions (`rde_session_open`), completed-job eventfds (reap at cap), kitty placements, repeated `open_buffer` image bytes/cache, and per-client queues; align `crud_create` >4 MiB rule with update limits.
  - Eliminate EMFILE busy-spin: retain spare FD or disarm listener readiness on `EMFILE`/`ENFILE` with bounded backoff.
- **Files:** R6-owned `shm_mux.rs`, `surfaces.rs`, `wright_bus.rs`; R10 `wright_terminal.cpp/.hpp` (kitty placement cap); Coordinator `main.rs` session/SHM/eventfd handlers; R8 `resource_lease.rs` budgets interface.
- **Planned permanent tests:** `tests/catastrophe/test_c6_resource_lifecycle.py` (planned); Rust SHM/lease/reaping tests; extend `ui/src/wright_terminal_test.cpp` placement cap tests.
- **Acceptance gate:** Abrupt disconnect reclaims slots every iteration; generation tags prevent double release; 17th client/session/placement/image/eventfd caps enforce explicit limits; EMFILE path shows no busy-spin and recovers; image/buffer RSS bounded.

#### C7 — Lane A isolation (Owner: R7; Coordinator main.rs/Lane A worker; R8 policy interface)

- **Concrete tasks:**
  - Give Lane A/FastControl its own bounded high-priority queue/worker/stream with strict budgets for lower lanes; no FastControl lock contention with slow bulk RPC/PTY bursts and no cross-lane FIFO (LA-1).
  - Wire standalone cores into MDE build/runtime: compile and declare `rapid_governance.rs` / `oss_cognitive_scheduler.rs` via Coordinator `lib.rs`, wire `wright_resource_governor.*` and `wright_test_time_scaling.*` into `CMakeLists.txt`/UI runtime; expose pressure/queue telemetry RPC (Coordinator `main.rs`) and subsystem budgets (terminal paint, agent streaming, swarm graph animation, workspace index, layout) with hysteresis.
  - Preserve zero idle timers (event/on-demand scheduling), no heap allocation on decision hot path, and truthful backpressure counters.
- **Files:** R7-owned `rapid_governance.rs`, `oss_cognitive_scheduler.rs`, `wright_fluid.cpp/.hpp`, `wright_resource_governor.cpp/.hpp`, `wright_resource_governor_test.cpp`, `wright_test_time_scaling.cpp/.hpp`, `wright_test_time_scaling_test.cpp`; Coordinator `main.rs`, `lib.rs`, `CMakeLists.txt`, `ui/src/main.cpp`; R8 `resource_lease.rs`.
- **Planned permanent tests:** `tests/catastrophe/test_c7_lane_a.py` (planned); existing Rust `rapid_governance` tests, `ui/src/wright_resource_governor_test.cpp`, `ui/src/wright_test_time_scaling_test.cpp`; new runtime integration and p50 starvation benchmark tests.
- **Acceptance gate:** Under 8 flood writers + bulk traffic, operator PTY/Lane A p50 stays sub-millisecond (baseline 0.37 ms target, not 366 ms class); RRG/TTS cores are built and referenced by runtime; pressure hysteresis and fail-closed deferral observed; zero idle timers; memory/latency gates intact.

### Phase 4 (P1) — C9, C10, and CDDRM program

#### C9 — UI/terminal deterministic rendering and input safety (Owner: R10; R3 settings; Coordinator main.cpp)

- **Concrete tasks:**
  - Fix horizontal dock collapse pinning height; guard non-zero minimum sizes and collapse orientation; restore/reset geometry deterministic under corrupt sessions.
  - Cap font scaling effects on capture window geometry (no 1366x704 -> 1793x1418/1977x1550 blowups); deterministic empty fontconfig header/minHint and control count.
  - Enforce strict typed settings schema (no silent coercion of `"14"`, `"no"`, `"abc"`, oversized tier); explicit error on read-only migration instead of silent success.
  - Correct terminal Unicode cell widths for CJK/emoji/combining/ZWJ using UAX #29 grapheme clusters + Mode 2027; bound paste queued work before emitting full 4 MiB signal (match 256 KiB pump cap).
- **Files:** R10-owned `wright_docking.cpp/.hpp`, `wright_terminal.cpp/.hpp`, `wright_theme.hpp`, `wright_settings_panel.cpp/.hpp`, `wright_dock_test.cpp`, `wright_terminal_test.cpp`; R3 `wright_settings.cpp/.hpp` (strict schema/no coercion task); Coordinator `ui/src/main.cpp`.
- **Planned permanent tests:** `tests/catastrophe/test_c9_ui_terminal.py` (planned); extend `ui/src/wright_dock_test.cpp`, `ui/src/wright_terminal_test.cpp`; geometry/settings/Unicode test hooks.
- **Acceptance gate:** Collapse keeps horizontal width; capture geometry stays within deterministic bounds across font sizes; invalid settings rejected without state drift; read-only migration reports failure; CJK/emoji/combining/ZWJ cell layout matches expected widths; paste signal bounded; controls count stable.

#### C10 — Active liveness, launch hygiene, and diagnostics surfaces (Owner: R11; R5 client; Coordinator main.rs/main.cpp)

- **Concrete tasks:**
  - Kernel main loop bumps SHM monotonic heartbeat counter + timestamp each tick; UI flips to `STALLED`/`FROZEN` when heartbeat misses 2-3 intervals (catches `SIGSTOP`); replace generic 30 s boot timeout with per-phase boot heartbeats/tight phase timeouts and actionable errors.
  - Strict CLI parsing: UI `--help` prints help and exits without launching UI; wrong/unknown CLI flags rejected; launch PATH/SHELL hijack mitigated; session TTL/expiry enforced.
  - Validate desktop/installer path generation: `oss-session/install_desktop_entry.sh` and `oss-session/wright-oss-v5.desktop.in` resolve current kernel binary/manifest, never stale `/mnt/kira1` build or repo as workspace; validate `Exec`/`TryExec`/`Path` generation.
  - Surface CDDRM diagnostics on mainline UI (with R12/Coordinator): merge `frontier_cddrm_diagnostics` into `runWorkspaceCheck()`, `panel.diagnostics` `diagTree_`, inline diagnostics, `AstProximityPanel`, and `diagnosticCountChanged`; no hidden log, no idle timers.
- **Files:** R11-owned `scripts/build_release.py`, `scripts/verify_release.py`, `scripts/ci_gate.sh`, `oss-session/install_desktop_entry.sh`, `oss-session/wright-oss-v5.desktop.in`, `ui/src/sde_docks.cpp`, `ui/src/wright_window.hpp`; R5 `kernel_client.cpp/.hpp`; Coordinator `main.rs`, `ui/src/main.cpp`; R12 CDDRM diagnostics provider.
- **Planned permanent tests:** `tests/catastrophe/test_c10_launch_liveness.py` (planned), `tests/catastrophe/test_cddrm_diagnostics.py` (planned, shared with R12); Rust heartbeat/CLI tests; release/installer dry-run checks.
- **Acceptance gate:** `SIGSTOP` daemon renders `STALLED`/`FROZEN` within bounded intervals; cold-start freeze raises phase-specific actionable timeout; `--help` does not launch UI; desktop/installer references current binary/manifest; diagnostics tree shows CDDRM findings alongside compiler/AST diagnostics and badge updates on demand.

#### CDDRM Discovery/Recovery/Management program (Owner: R12; Coordinator wiring; R9 docs/audit; R11 UI surfaces)

- **Concrete tasks:**
  - **Discovery:** Maintain failure register/invariant mapping C1-C10; build deterministic simulation/testing (DST) harness (virtual clock, seeded RNG, scripted IPC delivery/drop/reorder, storage crash-point injection, external invariant checkers on raw post-crash state) and permanent minimal regression seeds. Every fixed finding gets a permanent deterministic test under `tests/catastrophe/` (planned) or Rust/C++ suite; never delete tests.
  - **Mainline AST/Diagnostics integration (LA-7):** implement `frontier_cddrm_diagnostics` bounded RPC/provider emitting `ipc::DiagnosticItem` records for Discovery/Recovery findings with deterministic finding/invariant IDs and tool names; wire Coordinator `main.rs`/UI `runWorkspaceCheck()` merge, inline diagnostics, `AstProximityPanel`, badge count; on-demand/push only, no idle timers.
  - **Recovery:** current tree (2026-12-17) carries canonical contract `contracts/frontier_cddrm.h` (ABI 2.0) with `contracts/frontier_cdr.h` as legacy compatibility shim, while `crates/wright-kerneld/src/frontier_cdr.rs` remains the unintegrated legacy CDRM module; revise/wire to CDDRM and implement bounded state machine per LA-2 (DISCOVERY off hot path; live fault jumps `MONITORING -> DETECTED -> CONTAINMENT`; `RECOVERY`/`VERIFICATION` fail returns to `CONTAINMENT` with max 2 attempts/flap guard -> absorbing `BREAK_GLASS`; monotonic severity preemption; `VERIFIED_FAILBACK -> CLOSED`). Implement zero-persistence break-glass per LA-3 binding UDS independent of `frontier_cddrm.db`, `principals.db`, `capabilities.db`, `settings.json`, `last_session.json`, bounded-RAM diagnostics, mutation blocking, and operator-ack repair/re-init commands only.
  - **Management:** sealed incident ledger `frontier_cddrm.db/.anchor/.lock` (planned) with MAC-chained assessment/drill/recovery/verification/closure events and `Result<CommitReceipt, HardError>` semantics; per-store RTO/RPO budgets (sealed journals/ledgers RPO=0; policy/principals/kill-switch fail-closed never reset; rebuildable caches RPO>0); operator tables/UI panel showing posture, class, severity, phase, RTO/RPO, plan steps, operator-ack, break-glass entry, diagnostics-linked findings; explicit containment vs verified failback distinction.
  - **Hardware-gated honesty:** no fabricated TPM/DRTM, remote standby, power/fabric, or physical anti-tamper claims; keep them explicitly hardware-gated.
  - Coordinator wires `frontier_cddrm` modules into `lib.rs`, `CMakeLists.txt`, `main.rs` RPCs, planned operator UI panel, and build targets only after draft revision review.
- **Files:** R12-owned `contracts/frontier_cddrm.h`, `contracts/frontier_cdr.h` (shim), `crates/wright-kerneld/src/frontier_cdr.rs`, planned CDDRM kernel/contract/UI modules and `tests/catastrophe/` (planned) harness/tests; Coordinator `main.rs`, `lib.rs`, `CMakeLists.txt`, `ui/src/main.cpp`; R11 UI surfaces; R9 docs/audit matrix.
- **Planned permanent tests:** `tests/catastrophe/dst_harness.py` (planned), `tests/catastrophe/test_cddrm_lifecycle.py` (planned), `tests/catastrophe/test_cddrm_breakglass.py` (planned), `tests/catastrophe/test_cddrm_diagnostics.py` (planned), plus Rust tests in revised `frontier_cdr.rs` and Coordinator RPC tests.
- **Acceptance gate:** State transitions enforce retry ceiling/preemption/failback/closed; break-glass boots and emits bounded diagnostics with zero dependency on upper stores and blocks mutations; sealed ledger tamper/transplant rejects and persistence returns typed error; RTO/RPO budgets explicit and operator-acknowledged; diagnostics appear in mainline Diagnostics tree/inline/AST with badge updates and zero idle timers; all hardware claims remain gated.

---

## 5. Execution order and gates

| Order | Phase | Clusters / program | Gate before next phase |
|---|---|---|---|
| 1 | P0 Tier 0 (Step 1 unfreeze) | C1 (R1), C2 (R2), C8 (R8) | Tier 0 fail-closed tests pass (no silent genesis, path/FIFO/seccomp, kill-switch/sensor authority); Coordinator reviews raw diff and test receipts; hardware boundaries untouched |
| 2 | P0 Tier 1 | C3 (R3), C4 (R4) | Bounded boot/config/socket/CLI/`SIGXFSZ` tests pass; lifecycle/duplicate daemon/orphan/layout/docking tests pass |
| 3 | P1 Tier 2 | C5 (R5), C6 (R6), C7 (R7) | Protocol bounds/idempotence, SHM/session/EMFILE caps/reaping, Lane A sub-ms p50 flood tests pass; RRG/TTS cores built and wired with zero idle timers |
| 4 | P1 Tier 3 + CDDRM | C9 (R10), C10 (R11), CDDRM (R12) | UI/terminal/geometry/settings/Unicode tests pass; heartbeat `STALLED/FROZEN`, CLI/installer/launch hygiene pass; CDDRM state machine/ledger/break-glass/diagnostics/DST tests pass; AST/Diagnostics merge verified |
| 5 | Verification | R1-R12 tests + Coordinator serial suite | Permanent tests present and passing; `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test`, `wright-ipc-test` pass; full `wright-ui --smoke-test` green under existing 160 MiB RSS / <10 us SHM p50 / 0 idle-CPU gates; temporary instrumentation removed; no gate weakened; raw receipts archived |
| 6 | Publish | Coordinator with final M sign-off | Path scrub complete; strictly MDE-only verified changes; **pause before `git push` for final M sign-off**; no non-MDE repos/files; no reset/clean/force-push |

**Money/intent invariant:** none of these phases permits changing numerical tolerances, assertions, latency/memory ceilings, or test coverage to pass. Failures are reported raw and fixed in source.

---

## 6. Verification receipt requirements

Every status change in `docs/swarm/catastrophe/REMEDIATION_STATUS.md` must cite at least:

```bash
git status --short && git diff --stat
# exact build/test command(s), for example:
cargo test --workspace -j 2
# plus verbatim stdout/stderr from each owned regression test binary
bash scripts/ci_gate.sh --fast
```

and, where built, existing gates: `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test`, `wright-ipc-test`, and `wright-ui --smoke-test` under existing memory/latency/idle gates. Raw output is never paraphrased or truncated to hide failures. Builder pods do not mark their own cluster VERIFIED; Coordinator/independent verifier records receipts and updates status.
