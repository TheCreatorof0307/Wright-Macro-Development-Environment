# Mega Swarm Checklist — Wright Stack / Wright MDE

Status: active — created 2026-12-17
Operator: M
Repo: `wright-sde` (MDE repository root; repo-relative paths)
Rule: **Terminal fix is P0. Do not drift into Mega Swarm frontier waves before P0, P1 UI, and current-batch verification are green.**
Publish rule (M, 2026-12-17): **commit/push strictly MDE (`wright-sde`) verified work to GitHub; never include or push non-MDE ecosystem repos (Konektika, Manta-Ray, TENSA, SaaS.Dex, Wright OSS, etc.).**

## Wave status (2026-12-17)

Current wave: **M1** (`docs/swarm/waves/M1/MANIFEST.md`, Status: ACTIVE). The finished R-wave pod roster is kept at the bottom of this file.

| Track | Status | Evidence |
|---|---|---|
| R1-R12 remediation pods | complete - scoped edits landed; R4 landed | M1 wave record; `docs/swarm/waves/M1/MANIFEST.md` coordinator ledger |
| M1 remediation pods F1-F9, G1-G9, T4-T6c | reports delivered | `docs/swarm/waves/M1/reports/` |
| W1 contracts (crypto ABI, MILS policy) | delivered | `contracts/crypto_abi.h`, `contracts/mils_policy.h` |
| Serial cargo library pass | in progress - no raw receipts recorded | UNVERIFIED; Coordinator attaches receipts |
| CMake clean rebuild (UI/test targets) | pending | `docs/swarm/waves/M1/MANIFEST.md` |
| Full smoke gate (RSS/SHM/idle CPU) | pending | `docs/swarm/waves/M1/MANIFEST.md` |
| M2 whole-repo frontier baseline | planned | `docs/swarm/waves/M2/MANIFEST.md` |

No remediation cluster is VERIFIED yet - runtime receipts are absent. "Remediated" means scoped edits landed, not that behavior is proven.

## Hard Operating Constraints

- M's 2026-12-17 instruction authorizes committing and pushing the verified MDE-only work in this repo to GitHub. Still no `git reset`, `git clean`, force-push, or commits of unrelated/non-MDE work.
- No `rm -rf` and no irreversible deletion. Archive instead.
- Never read/print secrets or credential files.
- Build/test caps: `-j 2`, `GOMAXPROCS=2`, serial verification.
- Disjoint file ownership per pod. No pod edits another pod's files.
- Raw receipts required for every claimed fix (commands + verbatim stdout/stderr + `git diff --stat`).
- Do not weaken assertions, latency gates, or memory ceilings to pass.

## P0 — Terminal & Launch (do first)

- [x] Reproduce the fresh-launch **Offline / `Reconnect Offline`** state (normal/desktop-style launch with temp HOME + copied config/audit log: window showed Offline during the ~6 s auto-spawn/replay; connected afterwards).
- [x] Fix kernel auto-spawn / connection so a normal launch reaches `Kernel v4.0.0` and `SHM · <10 µs` (launcher probe: `version=4.0.0 platform=offscreen transport=SHM`; capture header `SHM · 3–4 µs`).
- [x] Ensure the interactive shell auto-starts on kernel connect **even when launched with no workspace folder** (cwd=$HOME probe connected, shell active, prompt + typed `a` echoed).
- [x] Keep PTY I/O isolated from workspace graph indexing (`watch_workspace` / `index_workspace_graph`) via the dedicated fast async lane; prompt and typed echo verified.
- [x] Terminal status row must never show `#0 pid=0` as a normal state; status now `bash · 53x29 · #1`, initial `waiting for kernel…` / `starting shell…`, spawn failures reported via banner + label.
- [x] Terminal panel renders prompt + cursor + typed echo (VERIFIED by capture).
- [ ] Ctrl+C / Restart / Kill / Clear and TIOCSWINSZ resize explicitly exercised in final verification (not yet done).
- [x] Fix clipped/truncated status bar text (`Kernel vunknown` / missing version) — current normal-launch capture shows `Wright MDE v4.0.0 (Kernel v4.0.0) SHM · 4 µs ... SeccompBPF · Tier A · clangd` in full.
- [x] Fix startup shell resize race: auto-start now uses settle timer + grid-resize debounce; normal launch probe spawns directly at final `53x29`, zero post-spawn `TTYRESIZE`, fastfetch startup output no longer garbled (rendered screenshot inspected).
- [x] Fix terminal status-row overlap: `ShellProfileCombo` was created parented to the panel but never added to the row layout (overlapped label at 0,0); added to `statusRow` with bounded size and elide-friendly label sizing; verified in capture.
- [ ] Remove temporary `WRIGHT_CAPTURE_READY_PATH` capture hook and debug terminal/tty probes before final verification (D5 audit complete; removal pending the rebuilt-binary receipts).
- [x] Live screenshot verification of the fixed terminal (`<tmp>/launch_new_346567/shot.png`, `<tmp>/ffprobe_356321/shot.png`; inspected natively; ephemeral capture paths, not reproducible). User also confirmed terminal works in desktop app after rebuild.

## P1 — Editor Workspace UI Repair (after terminal)

- [x] Audit default, restored-session, and reset layouts: Pod U found hidden-QSplitter synthetic sizes poisoning save/reset (`[0,1316]`, `[1316,0]`), stale collapse baselines, non-structural restore.
- [x] Fix layout save/restore and collapse-baseline behavior (Pod U `wright_docking.cpp`: normalized positive sizes, preserved expanded spans, defensive restore, atomic `QSaveFile` save). Built and capture-layout verified: visible groups 263x635 / 779x595 / 270x635 / collapsed 779x38, zero zero-size visible panels.
- [ ] Verify editor workspace empty/open-folder flow and Reset Default Layout visual/geometry test; ensure default ratios captured after first layout (Pod U noted `defaultLayoutJson_` captured hidden).
- [x] Dock header tab overflow/clipping test passes (`wright-dock-test`) after rebuild.
- [ ] Geometry regression tests for corrupt-session restore + reset default + collapse/expand: K4 added five tests to `ui/src/wright_dock_test.cpp` (collapse geometry, JSON round-trip, 35 restore/reset cycles, reentrancy); CMake build/run pending.

## P1 — Current Batch Verification & Cleanup

- [ ] Remove temporary smoke memory instrumentation (`smokeMemTrace`/`smokeMemDumpAnon`/`WRIGHT_SMOKE_MEM_TRACE`) and ctor tracing before final build.
- [ ] Fix UI RSS regression under the existing `160 MiB` smoke gate without relaxing the gate (Pod MEM report at `docs/swarm/RSS_MEMORY_ANALYSIS.md`; implemented so far: half-res backdrop cache, cached codicon icons; pending: lazy-load remaining inactive panels if needed, remove instrumentation, re-measure full smoke).
- [x] `wright-ui` + terminal/swarm/dock tests rebuilt after Pod U/T fixes (`wright-dock-test`, `wright-terminal-test`, `wright-swarm-test` PASS per earlier receipts).
- [ ] `wright-kerneld` rebuild for the Kinematic Ledger fix and serial kernel verification (cargo library pass in progress; no raw receipts recorded yet).
- [ ] Run `wright-ipc-test`; full `wright-ui --smoke-test` green with raw receipts (SHM p50 < 10 µs, UI RSS < 160 MiB, idle CPU delta 0, all gates pass). Pending the CMake clean rebuild and smoke run.
- [ ] Commit/push strictly MDE-only verified implementation to GitHub after gates pass, with raw receipts (no non-MDE repos/files).

## P0.5 — Kinematic Ledger Repair (M reported errors / not working)

- [x] Root cause VERIFIED from `.wright/oss_kinematics.db` + reducer: the 3 sealed journal events store legacy compact rollback tokens (`rb_<16 hex>`), while `KinematicLedger::apply` required 64-hex digests; replay fails closed as `INTEGRITY_ERROR: invalid authenticated journal transition`, so `oss_kinematic_ledger_list` and the Kinematic Ledger tab error out.
- [x] Patch `crates/wright-kerneld/src/oss_kinematics.rs`: accept MAC-authenticated legacy `rb_<16 lowercase hex>` tokens on replay, keep new writes 64-hex BLAKE3, reject all other malformed tokens; add legacy-journal replay regression test.
- [ ] Rebuild kerneld, run `oss_kinematics` tests, verify real workspace `oss_kinematic_ledger_list` returns 3 records, verify OSS panel Kinematic Ledger renders/refreshes. (Sweep record in `SYNTHESIS.md`: 11/11 tests pass, RPC `ok:true`, `total_executions=3`; not re-executed since - re-verify in the final serial pass.)

## P1.5 — Frontier Catastrophe & Disaster Discovery, Recovery and Management System/s (CDDRM) (M, 2026-12-17)

> Naming (M, 2026-12-17): this program is **CDDRM — Catastrophe & Disaster Discovery, Recovery and Management System/s**. Earlier "CDRM" references are superseded; Discovery is a first-class pillar alongside Recovery and Management (12-pod catastrophe sweep, deterministic simulation/fault-schedule discovery, failure register, permanent regression seeds, invariant clustering).

- [x] **Gate 0 (M directive, 2026-12-17): run a 12-pod Catastrophe Sweep Swarm that actually attempts to break the MDE (fault injection, real crashes/corruption/exhaustion/races/protocol abuse) BEFORE implementing CDDRM.** Each pod writes its own report/scripts under `docs/swarm/catastrophe/`; no source edits; sandboxed temp envs only; raw receipts required. (12 pod reports complete per `SYNTHESIS.md`.)
- [x] Consolidate sweep findings into threat/failure register (`docs/swarm/catastrophe/SYNTHESIS.md`) clustered by root-cause invariant and tiered by blast radius: Tier 0 silent corruption/durability lies, Tier 1 poison-pill recovery loops, Tier 2 cascading exhaustion/leaks, Tier 3 observability/degraded-mode drift. Deduplicate cross-pod overlaps; derive hard CDDRM requirements from reproducible failures. (`SYNTHESIS.md` delivered; open items are tracked in `REMEDIATION_STATUS.md`.)
- [ ] Remediation guardrails (coordinator-owned): every patched finding must leave a permanent deterministic regression test/DST seed in the repo (`tests/catastrophe/` or Rust unit tests) that fails before/passes after; never delete probes/tests after verification. Implementer and verifier roles stay separate (builder pod does not self-certify); cross-component fixes (kerneld/journal/UI) get coordinator invariant review. Any identical-fault repetition loop triggers a fresh focused session rather than continuing the stuck thread.
- [ ] Add a deterministic catastrophe simulation harness (seeded/virtual time, fault schedules, storage-write/crash-point injection, external invariant checkers on post-crash raw state). Every discovered seed becomes a permanent regression seed; shrink failing schedules to minimal repros.
- [ ] CDDRM management layer must be anchored to ISO/IEC 27031 / ISO 22301 / NIST SP 800-34 concepts: explicit per-subsystem RTO/RPO budgets (sealed journals/ledgers RPO=0; rebuildable caches RPO>0), containment vs verified failback, and a minimal break-glass recovery mode that boots with zero dependency on workspace config/layout/theme/active swarm state.
- [ ] Draft CDDRM scaffold (`contracts/frontier_cdr.h`, `crates/wright-kerneld/src/frontier_cdr.rs`) is held unintegrated until the sweep gate is complete; revise against findings before wiring.
- [ ] Add frontier-grade Catastrophe & Disaster Discovery, Recovery and Management (CDDRM) capability to the MDE ecosystem: catastrophe classification, incident lifecycle, RTO/RPO budgets, checkpoint/failover/rollback/restore orchestration, sealed recovery evidence journal, deterministic tests, kernel RPC, UI surface, and updated audit/contracts/docs.
- [ ] Keep it strictly inside the MDE repo and hardware-gated claims honest (no fake verified DR/TPM/remote-site claims).

## P2 — Internal Research Then Implement: Rapid Resource Governance + Test-Time Scaling (for the MDE itself)

- [x] Write `docs/swarm/RRG_TTS_RESEARCH.md` from MDE + Wright OSS ecosystem inspection (Pod R delivered, 528 lines, verified).
  - existing UI `FramePacer`, async RPC lanes, `WrightSwarmPanel`, `WrightAgentChatPanel`, terminal streaming
  - kernel `ResourceLeaseManager`, `oss_sys_governor`, `oss_cognitive_scheduler`, `oss_compute_mesh`
  - Wright OSS bare-metal `resource_governor.c`, `lease_manager.c`, `maia_runtime.c`, `maia_vm.c`
- [x] Core modules implemented by pods (unintegrated): `rapid_governance.rs` (Pod G, 25 tests), `wright_resource_governor.*` (Pod RRG-UI; 1598 checks claimed, 385 static `CHECK(...)` invocations in source), `wright_test_time_scaling.*` (Pod TTS; 693 checks claimed, 201 static `CHECK(...)` invocations in source); header contracts W1/W2 compile C11/C++20 clean. Runtime check counts require raw test output.
- [ ] Wire cores into MDE runtime/build + implement **Rapid Resource Governance** for MDE runtime:
  - fast-path admission/priority for interactive Lane A vs background Lane B/C
  - live thermal/memory/queue-pressure circuit breakers with fail-closed behavior
  - measurable budget enforcement, runaway-work deferral, zero idle timers
- [ ] Implement **Test-Time Scaling** for MDE runtime:
  - target-frame/operation budget pressure controller adapted from Manta-Ray TTS model
  - subsystem budgets (terminal paint, agent streaming, swarm graph animation, workspace index, layout)
  - pressure hysteresis + deterministic scaling + tests
- [ ] Wire governance/telemetry into existing MDE surfaces without breaking smoke/latency/memory gates.
- [ ] Add deterministic tests and raw receipts.

## P2.1 — Next Track (queued by M after current remediation/frontier work): Native OpenCode Integration into Wright MDE

- [ ] Integrate M OpenCode directly into Wright MDE as a first-class agent backend (not a detached terminal-only launch).
- [ ] Preferred primary transport: spawn `opencode acp` (Agent Client Protocol JSON-RPC over stdio) per workspace/session; secondary fallback: `opencode serve --stdio` v2 API or bounded `opencode run` subprocess. Never read/print OpenCode credentials or config secrets; do not hardcode machine paths.
- [ ] Wire into `WrightAgentChatPanel` (provider/backend selector, session mapping, streaming transcript, model list via `opencode models`, abort/stop, reconnection/session resume) and kernel agent gate (`attach_agent`/`submit_agent_proposal`, RBAC/tier, kill switch, airgap/egress policy).
- [ ] Make the MDE workspace agent-operable: expose MDE-native capabilities to the embedded agent through ACP client capabilities and/or a bounded MDE MCP server — workspace tree/search, AST/proximity/diagnostics (`panel.diagnostics`), editor read/patch/verified-transaction flow, PTY/job terminal, VCS, panel focus/refresh, CDDRM diagnostics, RRG/TTS telemetry — all routed through kernel RBAC/Tier/policy/kill-switch/audit with explicit operator permission prompts and fail-closed defaults. Verify an embedded agent can inspect/fix/test code end-to-end using MDE surfaces, not only raw shell.
- [ ] Keep optional lazy initialization (no startup RSS/network cost; respects existing 160 MiB RSS gate) and zero idle timers; route tool-permission prompts and cancellation through MDE UI.
- [ ] Delegate implementation to a dedicated disjoint-ownership swarm after R1–R12 remediation closes; require permanent integration/regression tests and final M sign-off before `git push`.

## P2.2 — NBS + Computer-Use Tools + Rapid Delegation & Agent Ecosystem Management (RDAEM)

- [ ] Design/implement **Native Bootstrapping System (NBS)** **on top of existing BOUND MetaMCP** (do NOT rebuild BOUND's registry/supervisor/health/audit/skills/meta-tools): reuse `bound mcp` stdio meta-tools (`bound`, `bound_find`, `bound_describe`, `bound_list`, `bound_health`), `bound serve` HTTP API (:8792), privacy tiers, audit, skills indexing, `desktop-commander`/`puppeteer-local`/`filesystem-local` backends and capability search; MDE adds thin signed bootstrap manifest/session binding, context bootstrap (workspace/AST/diagnostics/checklist/SYNTHESIS/CDDRM findings), MDE policy/RBAC/Tier/kill-switch grants and workspace confinement; register MDE-native tools as a BOUND local backend (MDE MCP server) rather than duplicating the catalog. No BOUND repo edits/push; integrate only from MDE via MCP/HTTP; never read/print BOUND token.
- [ ] Add MDE **Computer-Use tools** for agents using BOUND where backends already exist (`desktop-commander` and `puppeteer-local` were healthy in live BOUND health; verify schemas via `bound_describe`/`bound_list`) plus MDE-native Tier-1 Qt accessibility/panel tools for internal MDE UI. Enforce bounded screenshots/secret-window redaction, click/type/key, window/clipboard/accessibility/app-launch actions on-demand only, audited, explicit operator approval for intrusive actions, Wayland-verified tooling only (no X11 xdotool).
- [ ] Build **Rapid Delegation & Agent Ecosystem Management (RDAEM)** on top of existing SWARM foundations (`WrightSwarmPanel`/`wright_swarm_graph.*`, `swarm_pipeline.rs` `depends_on`, `POD_LEASES.json` disjoint leases, `agent_providers.rs`, `resource_lease.rs`, `rapid_governance.rs`, `wright_test_time_scaling.*`, `wright_resource_governor.*`, `WrightAgentChatPanel`): agent registry/capability catalog, task DAG + delegation policy (min 3-worker swarm rule, implementer/verifier separation), worker spawn adapters (OpenCode ACP first, others via NBS), lease/ownership enforcement, RBAC/Tier attenuation, RRG/TTS budgets/queues/backpressure, heartbeat/health/progress, cancel/retry flap guard/resume, report/artifact contracts, permanent verification gates + sealed audit/DST seeds, Fleet/Deck UI panel, MCP/ACP/RPC surfaces.
- [ ] Phase order (after P2.1 OpenCode bridge + current CDDRM remediation): contracts & pure cores/tests → NBS handshake + OpenCode adapter + read-only computer-use → RDAEM registry/leases/panel/RPC → delegation automation + budgets wired + verification integration → full end-to-end receipts; no gate weakening/no idle polling/no secret access; pause before git push for final sign-off.

## P2.3 — Bespoke Data Management Infrastructure (DMI) for Wright MDE

- [ ] Design/implement an MDE-native bespoke data management/data fabric derived from M's existing architectures (read-only reference: SaaS.Dex `docs/DATALAKE_AND_TRILLION_SCALE_ARCHITECTURE.md` tiering/invariant/streaming patterns + Konektika `docs/NEXTGEN_DATABASES_COMPLETE.md` multi-engine router/compaction patterns; no non-MDE edits/pushes):
  - unified dataset catalog + schema/version registry with classification labels, workspace-root binding, RPO/RTO per dataset class, retention, provenance/hashes;
  - embedded-first backends (sealed SQLite journals; DuckDB analytics/mmap/log/object tiers via the Python module only - no CLI, pkg-config, header or libtbb found; LMDB 0.9.35 headers/lib for the KV tier; vector (ChromaDB, Python-only) and graph adapters only after availability verification) with optional operator-configured PostgreSQL tier (never touch SaaS.Dex DBs/tenants or production families); bounded queries/streaming, exact fixed-point numeric checks for financial/compliance data;
  - deterministic tier escalation/migration engine (byte/row/age thresholds, schema reflection/type safety, chunked streaming, pre/post invariant checks/e.g. exact conservation equations, atomic switch + rollback, dry-run receipts, migration DST/crash-recovery seeds);
  - compaction/retention/archive/offload (hot→cold `/mnt/kira1`, content-addressed blobs, cache budgets respecting 160 MiB UI RSS), event-driven/no idle timers;
  - policy/RBAC/MILS classification + secret-denylist enforcement per dataset/column/cell; all hashes/anchors sealed under CDDRM journals;
  - MDE integration: register existing sealed stores (`flight_recorder`, `oss_kinematics`, `artifacts`, `oss_fleet`, `oss_operator_model`, `cicd`, `principal`, `capabilities`, `frontier_cddrm`) as cataloged datasets; kernel/RPC/CLI/Diagnostics integration; BOUND MDE backend tools; RRG/TTS budgets; RDAEM delegation for ETL/compaction; agent-operable via NBS.
- [ ] See `docs/swarm/DATA_MANAGEMENT_INFRASTRUCTURE.md`; delegate implementation to disjoint-ownership swarms after current R1–R12/P2.1/P2.2 gates close; permanent tests/DST seeds; no existing gates weakened.

## P3 — Mega Swarm Frontier Waves (critical infrastructure + military grade)

- [ ] Wave 0 audit matrix (`docs/swarm/SWARM_AUDIT_MATRIX.json`), contracts (`contracts/*`), `docs/swarm/POD_LEASES.json` — only after P0–P2 are verified.
- [ ] Wave 1 Pods A/B/C with disjoint ownership and hardware-gated boundaries clearly marked.
- [ ] Waves 2–4 only after each prior gate passes.
- [ ] Hardware-dependent items (TPM 2.0/TXT/SEV, Intel CAT, PCIe IDE/TDISP, FPGA, ChipWhisperer) remain explicitly hardware-gated; no fabricated HW-verified claims.

## P4 — Next Major Update (M, 2026-12-17): Video Editing + Full Creativity Suite(s)

- [ ] Plan/implement a full MDE Creative Suite, starting with a non-linear video editor (NLE): media bin/ingest with content hashes + proxies/waveforms/thumbnails, multi-track timeline (clips, trims, transitions, filters, keyframes, color/audio controls), frame-accurate preview, undo/redo, autosave/recovery (CDDRM checkpoints), export/render queue with sealed render receipts.
- [ ] Backend verification/use: FFmpeg/ffprobe/ffplay, MLT `melt`, GStreamer (base/good/bad/gl/va/transcoder), ImageMagick (`convert`/`magick`), Qt6Multimedia/Quick/OpenGL/OpenGLWidgets, SDL2 verified present; CPU-first (Intel UHD integrated, no discrete GPU; verify VAAPI/QSV before enabling, never assume GPU), cap FFmpeg/render threads (`-j 2`/equivalent), disk-offload proxies/caches, bounded memory/mmap; no idle timers; keep existing 160 MiB RSS / 10 µs SHM / 0 idle-CPU gates.
- [ ] Expand to full creativity suite surfaces (lazy-loaded dock/activity-rail panels respecting LazyPanelHost/RSS): raster/vector image editing, audio waveform/basic DAW + resampling (`soxr`/GStreamer), 3D/mesh viewing/editing reusing existing 3D surface, motion graphics/titles/effects, asset/storyboard/script library, procedural/shaders; consistent theme/typography/accessibility/keymaps.
- [ ] Integrate with MDE governance/agents: register creative tools as an MDE-native BOUND backend, let OpenCode/RDAEM agents drive timeline/asset/render workflows through scoped tools + permissions; route preview/render through RRG admission and Test-Time Scaling budgets (Lane A protected), with background render delegation bounded and cancellable.
- [ ] Add deterministic headless tests using synthetic ffmpeg lavfi fixtures (testsrc/color/sine), timeline edit invariants, crash/recovery DST seeds, proxy cache/project sealing; verify full existing smoke/unit/security gates unchanged.
- [ ] See `docs/swarm/CREATIVE_SUITE_ROADMAP.md`; no source edits until current R1–R12 remediation + P2.1/P2.2 integration gates close.

## Completed R-wave pods (12 pods + Coordinator; coordinator owns M1 integration/verification)

These are completed ownership records, not the active wave. The active wave is M1 (`docs/swarm/waves/M1/MANIFEST.md`); the M2 whole-repo frontier baseline is planned (`docs/swarm/waves/M2/MANIFEST.md`).

- **Pod T (Terminal & Launch):** `ui/src/main.cpp`, `ui/src/sde_docks.cpp`, `ui/src/wright_terminal.cpp/.hpp`, `ui/src/kernel_client.cpp/.hpp`, `ui/src/wright_window.hpp`
- **Pod U (Editor Workspace UI):** `ui/src/wright_docking.cpp/.hpp`, `ui/src/wright_theme.hpp`, `ui/src/wright_settings.cpp/.hpp`, `ui/src/wright_settings_panel.cpp/.hpp`, `ui/src/wright_agent_chat_panel.cpp/.hpp`, `ui/src/wright_compliance_panel.cpp/.hpp`, `ui/src/wright_mde_panel.cpp/.hpp`
- **Pod R (RRG + TTS Research):** `docs/swarm/RRG_TTS_RESEARCH.md` only (read-only source)
- **Pod W0 (Wave 0 Audit Matrix):** `docs/swarm/SWARM_AUDIT_MATRIX.json`
- **Pod W1 (Contracts Crypto/MILS):** `contracts/crypto_abi.h`, `contracts/mils_policy.h`
- **Pod W2 (Contracts Maia/DDIL/Telemetry):** `contracts/maia_ir_ext.h`, `contracts/ddil_bundle.h`, `contracts/telemetry_audit.h`
- **Pod W3 (Pod Leases):** `docs/swarm/POD_LEASES.json`
- **Pod G (Rust Rapid Governance Core):** `crates/wright-kerneld/src/rapid_governance.rs`
- **Pod TTS (MDE Test-Time Scaling Core):** `ui/src/wright_test_time_scaling.hpp/.cpp`, `ui/src/wright_test_time_scaling_test.cpp`
- **Pod RRG-UI (MDE Resource Governor Core):** `ui/src/wright_resource_governor.hpp/.cpp`, `ui/src/wright_resource_governor_test.cpp`
- **Pod MEM (RSS Memory Analysis):** `docs/swarm/RSS_MEMORY_ANALYSIS.md`
- **Pod OSS (OSS Governance Audit):** `docs/swarm/OSS_GOVERNANCE_AUDIT.md`
- **Coordinator (main):** checklist, integration, memory/RSS verification, serial builds/tests, raw receipts, no push without signoff
