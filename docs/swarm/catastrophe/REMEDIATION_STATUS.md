---
title: "MDE Catastrophe Remediation Status Tracker"
status: active
date: 2026-12-17
operator: "M"
repo: "wright-sde"
source_plan: "docs/swarm/catastrophe/REMEDIATION_PLAN.md"
source_synthesis: "docs/swarm/catastrophe/SYNTHESIS.md"
owner: "Coordinator (initial tracker by Pod R9; updated by Coordinator after builds/tests)"
---

# MDE Catastrophe Remediation Status Tracker

Initial tracker for the C1-C10 catastrophe remediation and CDDRM program. The Coordinator updates this file after builds and verification. The owning task/file map and locked amendments live in `docs/swarm/catastrophe/REMEDIATION_PLAN.md`.

## 1. Operating notes (binding)

- **No source edits while pods run:** this tracker is bookkeeping only. Pod R9 performed docs-only sync and no source edits while remediation/verification pods run. No pod may edit another pod's files; only the designated owner edits its single-writer paths, and shared integration files (`CMakeLists.txt`, `Cargo.toml`, `crates/wright-kerneld/src/lib.rs`, `crates/wright-kerneld/src/main.rs`, `ui/src/main.cpp`) are Coordinator-owned.
- **Permanent-test retention guardrail:** every fixed finding leaves a permanent deterministic regression test/seed under `tests/catastrophe/` (planned) or an existing Rust/C++ suite; tests and probes are never deleted after verification. Regression tests use synthetic temp workspaces, never hardcoded user directories; path scrub applies before commit/push.
- **No self-certification:** a builder pod cannot mark its own cluster VERIFIED. The Coordinator (or an independent verifier pod) runs serial verification and records raw receipts: exact commands, verbatim unedited stdout/stderr, and `git diff --stat`. Never weaken assertions, tolerances, latency gates, or memory ceilings to claim a pass.
- **Status honesty:** `pending` means not started/unfrozen; `in-progress` means edits/builds are underway and no verified receipt exists yet; `remediated` means scoped remediation edits landed in a pod but behavior is still unproven; `verified` is recorded only after Coordinator receipts are attached. Until then, every verification receipt is **TBD**.
- **Wave M1 status (2026-12-17):** R1-R12 remediation pods have completed their scoped work (R4 landed per the M1 coordinator ledger). M1 remediation reports (F, G, T, K, C, D pods) are under `docs/swarm/waves/M1/reports/`. Verification is not yet green: the serial cargo library pass is in progress with no raw receipts recorded, the CMake clean rebuild is pending, and the full smoke gate is pending. The M2 whole-repo frontier baseline remains planned (`docs/swarm/waves/M2/MANIFEST.md`).
- **Publish gate:** strictly MDE-only verified changes; hardware-gated boundaries remain unchanged and unclaimed; **pause before `git push` for final M sign-off**.

## 2. Cluster tracker (Wave M1 status)

| Cluster | Owner pod | Primary files / planned tests | Status | Verification receipts |
|---|---|---|---|---|
| **C1** No Silent Genesis / fail-open trust boundary | R1 | `cicd.rs`, `flight_recorder.rs`, `integrity.rs`, `oss_audit_sentinel.rs`, `oss_state_continuum.rs`; `tests/catastrophe/test_c1_trust_boundary.py` (planned); Coordinator `main.rs` wiring | **remediated** - verification pending (G1/G2/G4/G8/G9 fixes landed; no build/test receipts) | TBD - Coordinator attaches commands + verbatim stdout/stderr + `git diff --stat` after builds |
| **C2** Path confinement and trust-root binding | R2 | `rbac.rs`, `crud.rs`, `vcs.rs`, `git_workbench.rs`, `swarm_vcs.rs`, `workspace_scan.rs`, `workspace_customizations.rs`, `synthesis.rs`, `ring1_core.rs`; `test_c2_path_confinement.py` (planned), `test_c2_fifo_nonblock.py` (planned) | **remediated** - verification pending (G1/G2/G5/G7 fixes landed; no build/test receipts) | TBD - Coordinator attaches commands + verbatim stdout/stderr + `git diff --stat` after builds |
| **C3** Recovery/startup poison pills and bounded boot parsing | R3 | `cli.rs`, `ui/src/wright_settings.cpp/.hpp` (plus R10 docking shared task); `tests/catastrophe/test_c3_boot_config.py` (planned), `test_c3_socket_cli.py` (planned) | **remediated** - verification pending (G1 CLI, F4 settings fixes landed; no build/test receipts) | TBD |
| **C4** Process/job ownership and generation reconciliation | R4 | `supervisor.rs`, `swarm_pipeline.rs` (plus R5 client, R10 docking, Coordinator `main.rs`/`ui/src/main.cpp`); `tests/catastrophe/test_c4_process_ownership.py` (planned) | **remediated** - verification pending (R4 pod landed per M1 MANIFEST; supervisor/swarm_pipeline tests added) | TBD |
| **C5** IPC/protocol pre-auth bounds and semantics | R5 | `ui/src/kernel_client.cpp/.hpp` (plus Coordinator `main.rs`); `tests/catastrophe/test_c5_ipc_bounds.py` (planned) | **remediated** - verification pending (F7 kernel_client fixes landed; no build/test receipts) | TBD |
| **C6** Resource lifecycle, SHM, and session reaping | R6 | `shm_mux.rs`, `surfaces.rs`, `wright_bus.rs` (plus R10 kitty placement cap, Coordinator `main.rs`); `tests/catastrophe/test_c6_resource_lifecycle.py` (planned) | **remediated** - verification pending (M1 remediation per wave record; F7 SHM/session fixes landed; no build/test receipts) | TBD |
| **C7** Lane A isolation (+ RRG/TTS runtime wiring) | R7 | `rapid_governance.rs`, `oss_cognitive_scheduler.rs`, `ui/src/wright_fluid.cpp/.hpp`, `ui/src/wright_resource_governor.cpp/.hpp` (+ test), `ui/src/wright_test_time_scaling.cpp/.hpp` (+ test); `tests/catastrophe/test_c7_lane_a.py` (planned) | **remediated** - verification pending (cores exist; runtime wiring remains a planned P2 track) | TBD |
| **C8** Sensor/thermal/kill-switch authority | R8 | `resource_lease.rs`, `oss_kinematics.rs`, `oss_sentinel.rs`, `oss_sys_governor.rs`, `mde_policy.rs`, `oss_compute_mesh.rs`, `artifacts.rs` (plus Coordinator `main.rs`); `tests/catastrophe/test_c8_governance_authority.py` (planned) | **remediated** - verification pending (G6/G8/G9 sensor, thermal and kill-switch fixes landed; no build/test receipts) | TBD - Coordinator attaches commands + verbatim stdout/stderr + `git diff --stat` after builds |
| **C9** UI/terminal deterministic rendering and input safety | R10 | `ui/src/wright_docking.cpp/.hpp`, `ui/src/wright_terminal.cpp/.hpp`, `ui/src/wright_theme.hpp`, `ui/src/wright_settings_panel.cpp/.hpp`, `ui/src/wright_dock_test.cpp`, `ui/src/wright_terminal_test.cpp` (plus R3 settings shared task); `tests/catastrophe/test_c9_ui_terminal.py` (planned) | **remediated** - verification pending (F3/F4/F8 UI fixes landed; K4 dock regression tests added; CMake rebuild pending) | TBD |
| **C10** Active liveness, launch hygiene, and diagnostics surfaces | R11 | `scripts/build_release.py`, `scripts/verify_release.py`, `scripts/ci_gate.sh`, `oss-session/install_desktop_entry.sh`, `oss-session/wright-oss-v5.desktop.in`, `ui/src/sde_docks.cpp`, `ui/src/wright_window.hpp` (plus R5 client, Coordinator `main.rs`/`ui/src/main.cpp`); `tests/catastrophe/test_c10_launch_liveness.py` (planned) | **remediated** - verification pending (R11 M1 remediation per wave record; no build/test receipts) | TBD |
| **CDDRM program** Discovery/Recovery/Management + DST harness | R12 | `contracts/frontier_cddrm.h` (canonical ABI), `contracts/frontier_cdr.h` (legacy shim), `crates/wright-kerneld/src/frontier_cdr.rs` (draft held unintegrated); `tests/catastrophe/` (planned) harness and `test_cddrm_lifecycle.py` (planned), `test_cddrm_breakglass.py` (planned), `test_cddrm_diagnostics.py` (planned); Coordinator build/RPC wiring; R9 docs/audit | **in-progress** - integration blockers open (C3 verification report: module unintegrated, no sealed journal adapter, no break-glass boot path); verification pending | TBD |

**Status basis at 2026-12-17 (Wave M1):** R1-R12 remediation pods have completed their scoped work; R4 landed (`docs/swarm/waves/M1/MANIFEST.md` coordinator ledger). M1 reports (F1-F9 compile/UI, G1-G9 security, T4-T6c journal provisioning tests, K1-K4 integration, C1-C3 verification commands, D1-D6 audits) are under `docs/swarm/waves/M1/reports/`. Verification is not yet green: the serial cargo library pass is in progress with no raw receipts recorded, the CMake clean rebuild is pending, and the full smoke gate is pending. `remediated` does not imply verification. The 12-pod catastrophe sweep remains complete (`SYNTHESIS.md`), and push remains paused for final M sign-off.

## 3. Verified pre-remediation baseline (preserve; not a pending cluster)

| Item | Status | Evidence / permanent test | Verification receipt |
|---|---|---|---|
| Kinematic Ledger legacy `rb_<16 lowercase hex>` replay fix | **VERIFIED** (per `SYNTHESIS.md:27-33`) | `crates/wright-kerneld/src/oss_kinematics.rs`; permanent test `legacy_rb_rollback_token_ledger_replays_with_mac_intact` | `SYNTHESIS.md:32`: 11/11 `oss_kinematics` tests pass; real workspace RPC `ok:true`, `total_executions=3`, bytes untouched (not re-executed by docs-sync pod) |
| Sealed-journal integrity / crash consistency / concurrency strengths | **VERIFIED baseline to not regress** (per `SYNTHESIS.md:27-33`) | Sealed journal tamper/transplant tests; crash-cycle tests; existing `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test` | Raw sweep receipts recorded in `SYNTHESIS.md` and pod reports; rerun and record receipts in final verification |

## 4. Update protocol for Coordinator

1. Run serial builds/tests under PolyARCH caps (`-j 2`, `GOMAXPROCS=2`) after each cluster gate; do not edit source while another pod owns the affected paths.
2. Confirm permanent regression test exists and passed; never delete tests or probes; reject any change that weakens a gate.
3. Replace `TBD` in the tracker with command list, verbatim stdout/stderr excerpt/location, and `git diff --stat`; move status to `verified` only when receipts support it (`remediated` never counts as `verified`).
4. Before commit/push: path scrub, MDE-only file check, remove temporary instrumentation, rerun full gates, then **pause for final M sign-off before `git push`**.
