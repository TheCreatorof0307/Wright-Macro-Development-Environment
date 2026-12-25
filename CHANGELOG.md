# Changelog

All notable changes to Wright MDE, derived from the repository history.
Versions follow the SDE -> RDE -> MDE lineage; the newest section is on top.

## Unreleased

- **License**: relicensed Wright MDE to the Apache License, Version 2.0 (SPDX: `Apache-2.0`); replaced HUPL 1.1 Draft 1 in `LICENSE`, `NOTICE`, README, CONTRIBUTING and Cargo metadata, and archived the superseded HUPL license package unchanged
- **Workload Interconnect and replicated general ledger of load** (`workload_interconnect.rs`): three independent child replica processes with separate journals, 2-of-3 quorum, BLAKE3 hash-chained records (`wright-workload-ledger-v1`), fail-closed quorum loss, restart consensus verification/quarantine and orphan-lease reconciliation; per-domain kernel/UI budgets from Effort Profiles with queueing (never disabling); RPC `workload_status`/`workload_ledger`/`workload_allocate`/`workload_release`; CLI `workload status|ledger|allocate|release`; `scripts/wright_effort_audit.py` records profiles
- **Shared semantic-graph cache** (`graph_cache.rs`): heavy workers share one workload-leased `Arc<SemanticGraph>` per workspace generation (128 MiB accounting unit), LRU eviction releases leases, pinned entries protect in-flight queries, recorded inotify deltas refresh in place, and duplicate concurrent builds collapse into the existing cached graph
- **F6 UI memory fixed structurally**: hidden dock panels are lazy, workload-lease-gated hosts (LRU-unloaded when idle/hidden under budget pressure), backdrops acquire `ui:backdrop` leases, and UI client calls `workloadAllocate`/`workloadRelease` with reconnect reconciliation. Full smoke passes all gates at **135.35 MiB** UI `VmRSS` vs the unchanged 160 MiB ceiling (after-ctor heap dropped ~44.8 → ~22.9 MiB)
- **Signed extension ecosystem** (`extensions.rs`, `docs/EXTENSIONS.md`, `integrations/extensions/com.mallard.hello-viewer/`): `wright-extension-manifest-v1` manifests with permissions and entry BLAKE3 hash, ML-DSA-65 publisher signatures (domain `wright-extension-manifest-v1`), publisher fingerprint trust store, `extension_list` (Tier 0) and `extension_run` (Tier 2, audited, kill-switch blocked) with process-group isolation, cleared env, bounded output and timeout; CLI `extension list|run`
- **Tier-B LSP coverage**: `intel_hover`, `intel_definition` and `intel_diagnostics` now accept `use_lsp=true` and merge bounded (25–250 ms) Tier-B stdio LSP hover/definition/publishDiagnostics results with deterministic Tier A output; UI explicit hover/definition requests consult Tier B; `lsp_status` counters cover all query types
- **Portability**: removed compile-time `/home/kira0/wright-sde` grammar/data paths; grammar dirs resolve at runtime from `WRIGHT_GRAMMAR_DIRS`, `WRIGHT_SDE_DATA_DIR`, executable/CWD ancestors, XDG and system dirs; `PipelineEngine::default` and `default_data_path` resolve via env/executable/CWD/XDG instead of an operator home path; UI repo root/OSS launcher/bare-metal ELF resolve via env/relative discovery
- **License/notice**: added `NOTICE` with licensing contact channel, governing-law note and third-party component boundary; linked from README License section
- fix(policy): allow `workspace_provision` to initialize a brand-new workspace whose sealed policy and sensor stores do not exist yet, instead of letting the fail-closed kill-switch precheck block the only RPC that can create them; provisioning still rejects tampered/uninitialized stores and daemon-wide latches still apply
- Effort Profiles (`Micro`, `Meso`, `Macro`, `Hyper`, `Frontier`, `Extreme`, `Titan`): free operator preference for how much proactive work the environment performs (no paid tiers; no permission or correctness-gate changes at any profile; default `Macro` preserves prior behavior)
- Kernel `effort` module and RPCs: `effort_status` (Tier 0) and `effort_set_profile` (Tier 3, audited, excluded from the MCP bridge allowlist); profile persistence at `$XDG_CONFIG_HOME/wright-sde/effort-profile` (fail-closed load, isolated `<socket>.effort-profile` for custom sockets, `WRIGHT_EFFORT_PROFILE_FILE` override)
- Effort Profiles (`Micro`, `Meso`, `Macro`, `Hyper`, `Frontier`, `Extreme`, `Titan`): Extreme inserted between Frontier and Titan for sustained heavy projects (32 graphs / 1024 buffers per worker); Titan now targets large workstations and extensive work with 64 graphs / 2048 buffers per worker
- Real Effort Profile knobs: per-profile FastControl/HeavyIo worker thread counts and bounded queue depths, per-heavy-worker semantic-graph and parsed-buffer cache sizes, always-available queued Tier-B LSP (never disabled), auto-watch on workspace open, eager parser/AST engine initialization, verified grammar preloading, and synchronous semantic-graph pre-index on workspace open (Frontier/Extreme/Titan); fast-path inline ping remains microsecond-scale at every profile and worker/queue topology reports `worker_topology_restart_required` when changed live; switching to a higher profile warms an already-open workspace immediately (auto-watch, eager parser/AST, grammar preload, graph pre-index)
- CLI `wright-kerneld effort status` and `wright-kerneld effort set <profile>`; UI `Settings > Effort > Effort Profile`, `View > Effort Profile` radio menu, and status-bar `Effort: <Profile>` indicator synced with the kernel
- `scripts/wright_effort_audit.py`: isolated per-profile resource audit recording microsecond inline-ping latency, startup threads/RSS, workspace-open latency/RSS, peak VmHWM and semantic-graph query boundaries; README documents the measured allocation and explicit benefit of every Effort Profile
- CAD Studio physics: deterministic `simulate` op with gravity levels and custom gravity vectors, fixed-timestep integration, optional ground plane with restitution/friction, mass from mesh volume x density, an `op_report` receipt (contacts, energy drift/gain, max speed), and a fail-closed energy invariant
- CAD Studio: SketchUp `.skp` import through the pure-Rust `openskp` parser, one format-agnostic import path for files or asset directories, millimetre unit normalization (explicit `source_units`, SketchUp OBJ header units, SKP metres rotated to Z-up), and drag-and-drop of files/folders onto the main window and the CAD Studio
- `workspace_objects` kernel engine and 13 MCP RPCs: unified local notes/tasks/projects object model (stable IDs, tags, wiki links, backlinks, comments, unified LIKE search) with BLAKE3-manifested Markdown+JSON+attachment export and transactional, conflict-checked, idempotent import; store is provisioned only via `workspace_provision`, WAL + `synchronous=FULL`, workspace-confined file links, and a 1,000-object round-trip test preserving 100% of links
- Preserve remote initial commit as ancestor (tree superseded by MDE)
- detailed README (architecture, kerneld module map, session tools, security model, build/test/run)
- License: HUPL 1.0 (custom source-available; human use permitted, AI Use prohibited, total ban on Prohibited Entities and Prohibited Persons, commercial use restricted to SMEs below the applicable threshold or under a Commercial License)
- License: adopt the supplied HUPL 1.1 Draft 1 package (`LICENSE`, README summary, adoption guide at `docs/HUPL-1.1-ADOPTION.md`); ordinary customers stay eligible, complete exclusion covers listed groups and current insiders/shareholders/ambassadors, AI Use needs written permission with limited section 4.9 human-directed assistance, SMEs and general internal operations have defined commercial-use rules
- README visuals (banner, Mermaid architecture + WOSB sequence) and plain-language concept explanations
- Mallard Company logo in README header (assets/mallard-logo.png)
- correct MDE expansion to Macro Development Environment
- README scoped to Wright MDE only (remove other project references)
- README tells the SDE -> RDE -> MDE journey; remove bridge references
- sanitize MDE repo - remove external-project bridge code and its E2E tests
- Create codeql.yml
- run all workflows on the self-hosted runner (full system library set present on PolyARCH)
- derive CHANGELOG from git history
- full lifecycle graph (boot -> bring-up -> subsystems -> secure-boot gate -> desktop -> bridge -> governance)
- MDE-only lifecycle graph + SDE->RDE->MDE evolution graph with canonical definitions
- journey bullets use canonical SDE/RDE/MDE definitions
- MDE journey bullet uses canonical definition
- elaborate journey narrative (SDE proving grounds -> RDE recursion -> MDE scale)
- elaborate every README section (lifecycle in prose, daemon role, module groups, tooling, security)
- license: copyright holder Marius Chua
- repository cleanup, portability and verification pass

## 4.0.0

- Wright MDE v4.0.0: Super Kernel, Post-Quantum ML-DSA-65/X25519MLKEM768, M29 Daily-Driver Frontier Suite
- Wright MDE v4.0.0: complete documentation (README, CHANGELOG) + session work: WOSB COM2 bridge, event fabric, desktop composer, Qt6 Frontier widgets, audit sentinel sweep

## 2.3.0

- Wright RDE M23 — vertical control bus with eventfd push, bare-metal hardware lease allocator, 10-actor Swarm Merkle-AST WrightVCS & isolated Ring 1 co-processor

## 2.2.0

- Wright RDE M22 — atomic surface lifecycle (open/close/force-kill), sovereign transactional CRUD with OCC & trash restore, full-scale air-gapped CI/CD DAG engine & eventfd PTY wake-up

## 2.1.0

- architectural hardening & infrastructure lock — concurrent kernel scheduler, non-blocking Qt6 UI, rollback transactions, RBAC/SHM/audit integrity & crash recovery

## 2.0.0

- Wright SDE v2.0.0 flagship release — native GDB/MI debugger, visual Git workbench, VT100 terminal grid, multi-cursor, workspace search/replace & custom keymaps

## 1.6.0

- Wright SDE v1.6.0 language-agnostic code intelligence, air-gapped LSP mux & inline quick-fixes

## 1.5.1

- v1.5.1 persistent interactive shell, live diagnostics, async indexing & pipeline repair

## 1.5.0

- Wright SDE v1.5.0 autonomous synthesis DAG pipeline and NMI SHM bridge

## 1.4.0

- Wright SDE v1.4.0 universal format-agnostic rendering engine & 3D CAD viewport

## 1.3.1

- v1.3.1 ground-truth hwmon thermal, host RAM & canonical PATH telemetry
- v1.3.1 ground-truth telemetry and adaptive layout

## 1.3.0

- Release v1.3.0 (Milestone 16): BSP spatial docking engine, hierarchical Explorer & decoupled telemetry

## 1.2.0

- v1.2.0 Frontier Architectural Shell, kernel hardening & visual overhaul

## 1.1.1

- survive EACCES dirs in semantic/VCS walks, guard binary files, fix tab close & dock mnemonics

## 1.1.0

- Wright SDE Milestone 14 — live Qt6 Wayland UI, kerneld v1.1.0 & verified IPC/ECC/synthesis baseline
