# Wright MDE

<p align="center">
  <img src="assets/mallard-company-cover.png" alt="Mallard Company" width="100%">
</p>

<p align="center"><strong>Wright Macro Development Environment</strong> · v4.1.0</p>

Wright Macro Development Environment (MDE) v4.1.0 is a local-first
development, operations and cognition environment: a long-running Rust
daemon (`wright-kerneld`) owns policy and state, a Qt6 operator surface
(`wright-ui`) renders it, and a Python toolbox performs field work - all
behind one policy and audit model. The daemon's control plane is a local
Unix-domain socket with peer-credential checks; mutating RPCs are
policy-checked, tier-gated and appended to a local keyed audit chain.
`docs/EGRESS.md` inventories outbound paths; telemetry, analytics, update
checks and crash reporting are off by default.

Verified inventory (2026-12-18): the daemon is 75 Rust modules
(~143,300 code lines) plus native C shims; the operator UI is ~82,100
code lines of C++20/Qt6; the session toolbox is ~17,900 code lines of
Python. Every layer is real code with real tests, checked by the same
gate a release must pass.

## The Atelier

Wright is an atelier, not just an editor: a calm, precise workspace for
developers, creatives, and engineers to read code, shape ideas, and verify
every step locally. Actual captures from the current UI:

| Welcome + live telemetry | Real-repo split editors |
|---|---|
| ![Wright welcome workspace with live kernel telemetry](assets/screenshots/atelier-welcome-telemetry.png) | ![Wright split editors over the kerneld workspace](assets/screenshots/atelier-split-editors.png) |

| Pipeline Studio: staged bundle, live graph and terminal |
|---|
| ![Wright Pipeline Studio with a staged CI/CD bundle, semantic graph and persistent terminal](assets/screenshots/atelier-pipeline-studio.png) |

### Every surface, explained

**Editor surfaces** - one viewport per file, classified automatically by
`ui/src/wright_surfaces.hpp`:

| Surface | What it gives you |
|---|---|
| Code | Syntax-highlighted editor with AST spans, diagnostics and premise-gated saves |
| Markdown | Editable Markdown with rendered preview |
| HTML | Sandboxed preview: active markup, event handlers, dangerous URIs and remote/CSS loads are stripped |
| PDF | Native Qt PDF document viewer (read-only) |
| Image / SVG | Raster image and vector preview surfaces |
| Data | Structured viewer for JSON, TOML and CSV |
| 3D mesh | Mesh preview for the CAD and asset formats |
| Binary | ELF64 and binary inspector: header, sections, symbols, hex |
| Terminal | Persistent PTY shell in the dock, streamed diagnostics beside it |

**Activity rail** - the left rail, grouped exactly as in the UI:

| Group | Entry | What it opens |
|---|---|---|
| WORKSPACE | Explorer | Workspace tree with CRUD, optimistic concurrency and trash/restore |
| WORKSPACE | AST Symbols | Active-buffer AST proximity (0-hop and 1-hop) |
| WORKSPACE | Search | Bounded workspace search |
| WORKSPACE | Git | Offline Git workbench: status, hunks, branches, log graph, blame |
| WORKSPACE | Debug | GDB/MI3 debugger: breakpoints, stepping, registers |
| DELIVERY | CI/CD | Air-gapped CI/CD DAG runs, releases and rollback |
| DELIVERY | Artifacts | Signed artifact heads and reviews |
| DELIVERY | Policy | Policy matrix and MDE policy posture |
| DELIVERY | Tools | PATH capability inventory and tool tiers |
| DELIVERY | OSS | Operator model, ecosystem and telemetry snapshots |
| WINDOWS | OpenCode | Local OpenCode ACP agent in its own window |
| WINDOWS | Creative | Creative Studio: video, audio and image processing |
| WINDOWS | CAD 3D | Full 3D CAD studio (see the CAD Studio section) |
| WINDOWS | Frontier | Frontier Assurance: crypto, MILS, DDIL, audit, CDDRM, governance |
| WINDOWS | Agents | Agent chat and proposals in its own window |
| WINDOWS | Swarm | Frontier Mega-Swarm deck |
| WINDOWS | Compliance | Compliance controls and evidence |
| WINDOWS | Settings | Settings (`Ctrl+,`) |
| VIEW | Terminal | Focus the Terminal panel (``Ctrl+` ``) |
| VIEW | Inspector | Focus the Graph/Inspector panel (`Ctrl+B`) |
| VIEW | System Probe | Run the system integrity probe |

**Dock panels** - every panel the dock layout can host:

| Panel | Explainer |
|---|---|
| Welcome | Landing surface with project/file shortcuts, workspace signals and live telemetry |
| Explorer | Workspace tree and file operations |
| AST | Syntax tree of the active buffer with proximity highlights |
| Graph | Semantic graph: N-hop FFI, find references, AST audit |
| Swarm | Mega-Swarm runs: DAG topology, containment, quorum and frontier posture |
| VCS | WrightVCS snapshots, diffs and commit history |
| Synth | Deterministic AST synthesis: transform, target symbol, guarded patch |
| Stage | Patch staging with premise verification before apply |
| RDE / MDE | Session authority and development-environment panels |
| Git | Git workbench |
| Debug | Debugger console |
| Pipe | WrightPipeline seven-stage DAG: observe, plan, execute, synthesize, verify, stage, commit |
| CI/CD | CI/CD run and release control |
| Terminal | Persistent interactive shell |
| Diagnostics | Compiler and language-server diagnostics |
| Search | Workspace search results |
| Artifacts | Artifact ledger |
| Policy | Policy posture and rule resolution |
| Compliance | Compliance status and evidence packs |
| Tools | Tool inventory |
| OSS | OSS fabric, ecosystem and telemetry |
| Agents | Agent chat/proposals |
| Kernel | Kernel session and telemetry readout |

The command header carries the workspace chip, command palette (`Ctrl+K`),
save, and the live SHM round-trip figure; the status bar carries kernel
identity, transport/op timing, graph status, cursor position and the security
posture.

### Milestone gallery - one section per capture

Full-window captures from the current UI across the milestone surfaces.

#### Code intelligence
![Code intelligence](assets/screenshots/showcase/code-intelligence.png)
Tier-A AST and cross-FFI intelligence with autocomplete, hover, peek, wave
underlines, `Ctrl+.` quarantine quick-fix and the Tier-B LSP multiplexer.

#### Debugger and VT100 terminal
![Debugger and VT100](assets/screenshots/showcase/debug-vt100.png)
GDB/MI3 breakpoints, stepping and registers beside a true VT100 grid with
multi-cursor editing and an async pipeline.

#### Git workbench and search
![Git workbench and search](assets/screenshots/showcase/git-search.png)
Visual Git hunks, blame and commit flow next to workspace search with
quarantined replace and JSON keymaps.

#### RDE mux and RBAC
![RDE mux and RBAC](assets/screenshots/showcase/rde-mux-rbac.png)
K=16 SHM mux, tier-based RBAC denials, the BLAKE3 audit trail and agnostic
shell profiles.

#### Atomic surfaces, CRUD and CI/CD
![Atomic surfaces, CRUD and CI/CD](assets/screenshots/showcase/atomic-crud-cicd.png)
Atomic open/close/force-kill with no orphaned windows, Explorer CRUD with
optimistic concurrency and trash restore, and the CI/CD panel's DAG,
provenance, rollback and premise blocks.

#### Superkernel: bus, leases, swarm and Ring 1
![Superkernel surfaces](assets/screenshots/showcase/superkernel-swarm.png)
Zero-poll eventfd bus wakeups, 10-actor Swarm Merkle-AST merge/conflict,
hardware leases, and an isolated Ring 1 that survives panics.

#### Swarm pipeline, quorum and optimizer
![Swarm pipeline and optimizer](assets/screenshots/showcase/swarm-quorum-optimizer.png)
DAG containment status, a committed quorum, and the thermal-clamp optimizer.

#### Daily-driver hardening
![Daily driver](assets/screenshots/showcase/daily-driver.png)
v2.0.0 parity surface: async indexing, locked Explorer geometry, persistent
shell, encrypted binary guard, readable AST, workspace-check diagnostics and
the spaces path pipeline.

#### Frontier assurance preview
![Frontier preview](assets/screenshots/showcase/frontier-preview.png)
The Frontier Assurance studio: crypto, MILS, DDIL, audit and governance
posture.

#### MDE frontier deck
![MDE frontier deck](assets/screenshots/showcase/frontier-deck.png)
The MDE frontier deck with live kernel telemetry and workspace signals.

### Official Video

[![Wright MDE — official film poster](assets/video/wright-flight-poster.jpg)](assets/video/Wright-Flight.mp4)

**Wright-Flight.mp4** — the official Wright MDE film: 32 seconds, 1920x1080
at 60 fps, H.264/AAC (~40 MiB). Click the poster or open
[`assets/video/Wright-Flight.mp4`](assets/video/Wright-Flight.mp4) to watch.

### Atelier Motion Film

The featured GitHub trailer is the **Atelier Motion Film**:
[`docs/atelier-motion-film.html`](docs/atelier-motion-film.html). Open it in
a browser for the 112 BPM, eight-scene walkthrough of the monograph,
workbench, signals, reading surface, CAD 3D horological study, diptychs,
integrity ledger, and isolation signature. It is a standalone presentation
artifact (Three.js + Tone.js + Tailwind via CDN); the product itself remains
fully local and air-gap capable.

## The journey: SDE → RDE → MDE

Three eras of one lineage. Each name records what the environment made
possible, and each era kept everything the previous one earned.

**Wright SDE (v1.x → v2.0.0) — System Development Environment.**
The proving grounds: an enhanced IDE experience with deterministic
tooling systems, seamless and powerful logic. Determinism came first —
a persistent interactive shell, live diagnostics, async indexing and a
repaired build pipeline (v1.5.1) — and by v2.0.0 the flagship release
carried a native GDB/MI debugger, a visual Git workbench, a VT100
terminal grid, multi-cursor editing, workspace search/replace and custom
keymaps. The lesson of this era: a development environment must be
reproducible before it can be powerful.

**Wright RDE (v2.2.0 – v2.3.0, milestones M22/M23) — Recursive
Development Environment.**
Where the SDE served one operator on one machine, the RDE turned the
environment on itself: a Development Environment used for inter-user
work on multiple fields. M22 delivered atomic surface lifecycle
(open/close/force-kill), sovereign transactional CRUD with optimistic
concurrency control and trash restore, a full-scale air-gapped CI/CD DAG
engine and eventfd-based PTY wake-up. M23 went vertical: a control bus
with eventfd push, a bare-metal hardware lease allocator, a 10-actor
Swarm Merkle-AST WrightVCS and an isolated Ring-1 co-processor. The
lesson: multiple users and multiple fields demand isolation and
concurrency primitives at every layer, not at the edges.

**Wright MDE (v4.1.0) — Macro Development Environment.**
All of that and so much more, built to handle scale. "Macro" is the
claim that the unit of work is no longer a file, a field or a machine
but the whole estate: a Rust kernel daemon supervising the stack, a Qt6
operator surface, Python session tools, post-quantum security
(ML-DSA-65 / X25519MLKEM768), the Maia language host, federation across
nodes and policy over everything. The environment that started as an
IDE now governs a million-line sovereign stack — and this
repository's history contains all three eras.

```mermaid
flowchart LR
    SDE["SDE<br/>System Development Environment<br/><i>the proving grounds</i>"]
    RDE["RDE<br/>Recursive Development Environment<br/><i>inter-user, multi-field</i>"]
    MDE["MDE<br/>Macro Development Environment<br/><i>built to handle scale</i>"]
    SDE --> RDE --> MDE
```

## How this was built with SubQ Savant

This repository was developed in a single long-context session with
**SubQ Savant** running inside OpenCode - no chunking, no RAG. Savant held
the whole estate in one conversation (the MDE itself plus the bare-metal
kernels, the Maia language, the defense stack and the SEI - over 1.5M
lines across seven trees) and worked directly on it: reading source,
patching Rust/C/C++/Python/Maia, running builds and QEMU acceptance gates,
and auditing the results end to end. The context-dependence is real: the
changes span module boundaries (a VM opcode touched by a checker, a code
generator, a kernel dispatcher and a Maia program at once), which a
short-context model with retrieval could not hold together in one pass.

## Full lifecycle (Wright MDE)

```mermaid
flowchart TD
    CLI[Operator CLI / UI launch] --> RES["Path resolution<br/>flags > XDG runtime + data > checkout data/"]
    RES --> IDX[Capability indexer<br/>tools classified into tiers<br/>capabilities.db]
    IDX --> REC[Transaction recovery<br/>replay incomplete .wright/tx]
    REC --> SHM[Sealed memfd SHM arena<br/>keyed BLAKE3 MAC]
    SHM --> UDS[Unix-socket RPC server<br/>peer credentials]
    UDS --> RBAC[RBAC broker<br/>4 actor tiers<br/>keyed BLAKE3 audit chain]
    RBAC --> WRK[Kernel worker<br/>per-connection state]
    WRK --> SURF[Surface registry<br/>atomic lifecycle + reaper]
    WRK --> BUS[Control bus<br/>eventfd zero-poll push]
    WRK --> SUP[Job supervisor<br/>PTY process groups]
    WRK --> VCS[WrightVCS<br/>+ 10-actor swarm overlays]
    WRK --> CI[Air-gapped CI/CD<br/>topological DAG]
    WRK --> PQ[PQ trust<br/>ML-DSA-65 + TLS 1.3 mesh]
    WRK --> SENT[Audit sentinel<br/>policy matrix]
    CI --> WD[--ci-run headless dogfood<br/>receipts + artifacts]
    UDS -- "SIGTERM / SIGINT / --once" --> DOWN([Graceful shutdown])
```

The lifecycle in words: an operator starts the daemon from the CLI or the
UI. Every path resolves in a fixed order - explicit flag first, then the
XDG runtime/data directories, then the checkout's own `data/` - so a
deployment can always be pinned and nothing is tied to one home
directory. On start the capability indexer classifies the available
tools into RBAC tiers inside `capabilities.db` (re-indexed when the index
is stale, or on `--reindex`/`--index-only`), incomplete `.wright/tx`
transactions from a previous crash are replayed, and the daemon creates a
sealed memfd shared-memory arena with a per-boot keyed BLAKE3 MAC.
It then serves a Unix-domain socket: each connection is admitted through
the RBAC broker, whose audit ledger is a keyed hash chain over every
event. Workers expose the surface registry (atomic open/close/force-kill
with a deterministic reaper), the eventfd control bus, the PTY job
supervisor, the WrightVCS and swarm overlays, the air-gapped CI/CD DAG
engine, post-quantum trust and the audit sentinel. The CI engine can also
run headless via `wright-kerneld --ci-run <workspace>`, which is how the
repository gates itself. `SIGTERM`, `SIGINT` or `--once` unwind the
server gracefully.

## Architecture

```mermaid
flowchart LR
    KD[wright-kerneld<br/>Rust daemon]
    UI[Qt6 operator UI<br/>Frontier widgets]
    TB[Session toolbox<br/>Python]
    KD --> UI
    KD --> TB
    KD -- "policy / intent" --> UI
```

| Layer | Path | Language | Role |
|---|---|---|---|
| Daemon core | `crates/wright-kerneld/` | Rust (+ `pq_shim.c`) | Long-running supervisor: RBAC, policy, VCS, CI/CD, PQ trust, audit |
| Operator UI | `ui/` | C++20 / Qt6 | Live Frontier widgets, tools panels, docking, terminal, event-bus inspector |
| Session toolbox | `oss-session/` | Python 3 (stdlib) | Probes, preflight audits, benchmarks, doctor, desktop/container launchers |
| Automation | `scripts/` | Python / shell | CI gate, release build and verification |
| CI/CD | `.github/` | YAML | Frontier CI and tag-driven release workflows |

The daemon is the brain stem: every other component either reads its
state or asks it to act. The UI is a pure view-plus-intent surface - it
renders Frontier widgets (zero-poll live views of the event bus,
metrics, paradigms and workspaces) and sends intents back over the
framed Unix-socket protocol. The session toolbox is the field kit:
probes that ask live services what they think, preflight audits that
refuse to start a session in a bad state, benches that keep performance
honest.

## `wright-kerneld` module map (verified inventory)

76 modules (plus the nested `vcs::bridge` and the inline `wire` codec), grouped by the job they do. Every one is compiled into the
daemon (`lib.rs` declares them all).

- **Governance & policy:** `mde_policy.rs` (compliance proofs; rule
  additions, operator decisions and certificates ordered by one exclusive
  transaction), `policy_matrix.rs` (effective policy resolution -
  explains constraints, never mints authority), `rbac.rs` (actor identity,
  capability-tier RBAC and the keyed BLAKE3-MAC hash-chained audit
  ledger), `quorum.rs` (M-of-N quorum quarantine with role diversity),
  `modalities.rs` (immutable domain packs; a switch appends an
  authenticated selection), `workspace_customizations.rs` (read-only
  discovery and cryptographic inventory of workspace governance rules).
- **Federation, trust & provenance:** `mde_federation.rs` (append-only
  SBOM provenance; eligible organizations frozen at proposal time),
  `pq.rs` (post-quantum provenance receipts), `pq_trust.rs` (ML-DSA-65
  trust runtime + live PQ TLS 1.3 mesh peering), `mesh_tls.rs`
  (post-quantum TLS 1.3 transport for the peered mesh), `sync_mesh.rs`
  (offline-first, transport-independent delta journal; State B is an
  admission gate), `super_system.rs` (signed release-artifact and
  telemetry handoff).
- **Digital twin & resource planning:** `mde_twin.rs` (physical, material
  and logistics twin with a resilience simulator), `scheduled_tasks.rs`
  (air-gapped deterministic schedules evaluated against an explicit
  epoch), `resource_lease.rs` (bare-metal hardware lease allocator with
  temporal deadlines), `oss_cognitive_scheduler.rs` (thermal- and
  pressure-adaptive scheduling decisions), `oss_kinematics.rs` (adaptive
  kinematic primitives from live host pressure).
- **Runtime core:** `supervisor.rs` (process supervision, PTY job ring,
  shell-profile discovery), `surfaces.rs` (Ring 0 transactional surface
  registry and deterministic resource reaper), `shm_mux.rs` (bounded K=16
  SHM arena multiplexer), `shm_simd.rs` (SIMD frame helpers and MACs),
  `wright_bus.rs` (vertical control bus with eventfd push and
  `SCM_RIGHTS`), `ring1_core.rs` (capability-scoped, process-isolated
  Ring 1 cognitive plane), `ffi_arena.rs` (borrowed FFI buffers and
  universal parser arena), `registry.rs` (capability registry and
  confirmation tokens), `workspace_scan.rs` (shared secret-safe workspace
  scanner, ignore engine, canonical confinement).
- **Version control & synthesis:** `vcs.rs` (WrightVCS engine),
  `vcs_bridge.rs` (Git import/export and merge), `swarm_vcs.rs`
  (10-actor Merkle-AST overlays, N-way structural auto-merge),
  `swarm_pipeline.rs` (multi-actor DAG orchestrator, runaway containment),
  `pipeline.rs` (7-stage autonomous synthesis DAG), `synthesis.rs`
  (quarantined patches, FFI shim synthesis, sandboxed plugin workers),
  `semantic.rs` (semantic graph and AST queries), `artifacts.rs`
  (signed artifact heads), `flight_recorder.rs` (deterministic execution
  journal and standby recovery).
- **Developer surface & tooling:** `cli.rs` (the operator CLI),
  `lsp_mux.rs` (air-gapped stdio LSP multiplexer + code intelligence),
  `debugger.rs` (GDB/MI3 supervisor), `git_workbench.rs` (offline Git
  workbench, blame, search/replace), `maia_compiler.rs` and
  `maia_ir.rs` (Maia compiler, disassembler and symbol/contract graph),
  `crud.rs` (transactional workspace CRUD with OCC and trash restore),
  `cicd.rs` (air-gapped CI/CD DAG executor), `integrity.rs` (ECC scrub,
  air-gap probes, type enforcement), `workspace_objects.rs` (unified local
  notes/tasks/projects object model with wiki links, backlinks, tags,
  comments, unified search and integrity-checked Markdown+JSON export/import).
- **Operator model & environment:** `oss_adaptive_env.rs` (sovereign
  operator model and evolving desktop environment), `oss_ecosystem.rs`
  (ecosystem intelligence aggregator), `oss_fleet.rs` (fleet + live
  QEMU A/B OTA), `oss_intent_capability.rs` (intent-native scoped
  capability leases), `oss_live_fabric.rs` (live local ecosystem
  fabric), `oss_metrics_export.rs` (OpenMetrics 1.0 formatter),
  `oss_nls.rs` and `oss_nls_v2_router.rs` (natural-language intent
  compilation, fail-closed), `oss_sentinel.rs` (never-sleeping security
  and resource sentinel), `oss_sovereign_workflow.rs` (multi-engine
  intent-graph orchestrator), `oss_state_continuum.rs` (Merkle workspace
  continuum and time-travel state), `oss_sys_governor.rs` (procfs/sysfs
  and cgroup v2 governor), `oss_telemetry_bridge.rs` (substrate
  telemetry), `oss_compute_mesh.rs` (cgroup-v2 compute mesh
  orchestrator).
- **Immune & external-system integration:** `oss_tensa_immune.rs`
  (read-only immune posture aggregation), `oss_konektika_feeder.rs`
  (sanctioned, credential-blocking SEI ingest), `oss_konektika_native.rs`
  (native synthesis, NLG health, governance, SSE bridge),
  `oss_konektika_stream_telemetry.rs` (read-only SEI telemetry),
  `oss_saasdex_bridge.rs` (fixed-point ledger bridge),
  `oss_audit_sentinel.rs` (anti-hallucination source auditor with a
  tamper-evident receipt chain), `oss_wros_v2.rs` (signed handoff wire
  image, ML-DSA-65 packer and structural verifier).
- **Frontier studios & assurance:** `creative_suite.rs` (media
  ingest, timeline projects, edits, renders, audio/image processing and
  sealed render receipts), `cad_core.rs` (authenticated CAD documents,
  8 primitives, extrude/revolve sketches, CSG booleans, transforms,
  duplicate/mirror/pattern operations, format-agnostic mesh import including
  SketchUp SKP via the pure-Rust `openskp` parser with millimetre
  normalization, mesh export, measurement and mesh hashing), `compliance.rs` (compliance status/evidence-pack state),
  `frontier_crypto_policy.rs` (CNSA 2.0 / CSfC suite policy, CBOM,
  negotiation), `frontier_mils_policy.rs` (lattice MAC, IEC 62443, ARINC
  653, covert barriers, data diodes, RTB), `frontier_ddil_maia.rs` (BPv7
  /BPSec/EAT/CRDT/MAIA/WCET/precision/AIR/RTL/capability validators),
  `frontier_audit_assurance.rs` (evidence chain, PMU/RAPL, Lyapunov,
  attestation gate, zeroization, CIP-010/015, DO-178C, supply-chain),
  `frontier_cddrm.rs` (catastrophe discovery/recovery state machines and
  tabletop diagnostics), `frontier_cdr.rs` (legacy CDR compatibility core),
  `rapid_governance.rs` (thermal/memory/queue/latency hysteresis and
  circuit-breaker plan ticks), plus `agent_providers.rs` (provider registry
  and encrypted credential vault).
- **Wire format:** `wire` (inside `lib.rs`): the framed message codec
  (`MsgValue` maps/arrays/scalars) shared by daemon, CLI and UI.

## Frontier studios and assurance cores

### Creative Studio (full-scale local NLE)

`ui/src/wright_creative_panel.{hpp,cpp}` + `crates/wright-kerneld/src/creative_suite.rs`.

- **Media ingest and derivation:** content-addressed ingestion for video/audio
  (`mp4`, `mov`, `mkv`, `webm`, `avi`, `m4v`, `mp3`, `wav`, `flac`, `ogg`,
  `m4a`, `aac`, `opus`), ffprobe metadata, thumbnail/proxy generation, and
  FFmpeg waveform peak extraction.
- **Timeline editing:** video/audio tracks; add/move/split/delete clips;
  ripple delete; left/right trim handles and drag-to-move clips directly on
  the timeline; click-to-seek playhead; undo/redo snapshots; markers on the
  timeline ruler.
- **Clip transitions and grades:** fade and directional slide transitions
  (`slide_left`, `slide_right`, `slide_up`, `slide_down`); per-clip filter
  rack (`none`, `grayscale`, `sepia`, `invert`, `high_contrast`, `cinematic`,
  `blur`); color grading for brightness, contrast, saturation, gamma, hue and
  temperature; opacity, fades and volume controls.
- **Audio DSP:** per-clip 3-band EQ (low/mid/high dB), compressor, fades,
  volume; audio processing tab for trim/fades/normalize; output formats
  `wav`, `mp3`, `flac`; playback of processed output.
- **Captions/subtitles:** timestamped caption CRUD with overlap/order
  validation, burned into renders through FFmpeg/libass `subtitles` with
  bounded temp SRT and deterministic cleanup.
- **Preview and render:** `Preview Timeline` renders a low-resolution
  composite preview and plays it; `Render & Seal Receipt` supports
  `preview`/`balanced`/`high` presets (H.264/AAC, CPU-only two-thread bounded
  graph) with content-addressed output and sealed receipt verification.
- **Image tab:** ImageMagick effects (`grayscale`, `sepia`, `invert`, `blur`,
  `resize`) with preview and bounded dimensions.

### 3D CAD Studio (P4 full coverage)

`ui/src/wright_cad_panel.cpp` + `crates/wright-kerneld/src/cad_core.rs`.

- Authenticated CAD documents (`cad_doc_create/load/save/list`) with
  snapshot hashes, sequence numbers, document rename, and a 32-step
  authenticated undo/redo history.
- **Codeless shape creation:** structured numeric forms for box, cylinder,
  cone, sphere, torus, wedge, tube, and capsule; plus sketch-style point
  tables for simple-polygon extrusion (`add_extrude`) and profile
  revolution (`add_revolve`). Color picker and name fields are built in.
- **Modeling operations:** CSG booleans (union, difference, intersection)
  with a keep-tool option and 4,096-triangle operand cap; rigid transforms
  (translate / rotate / scale); duplicate; mirror X/Y/Z (in-place or copy);
  linear patterns (2–128 instances with per-step translation); body rename,
  recolor, and delete (`rename_body`, `set_body_color`, `delete_body`).
- **Exchange coverage:** one format-agnostic import path for files or
  asset directories (a SketchUp OBJ export folder with its MTL and textures
  resolves to its single mesh): native import of OBJ, STL, PLY, plus SKP
  (pure-Rust `openskp`), OFF, glTF/GLB, FBX, DAE, 3DS, X, and BLEND through
  the Assimp fallback; source units are normalized to millimetres (an
  explicit `source_units` wins, SketchUp OBJ headers are honored, SKP is
  metres converted to mm and rotated from glTF Y-up to SketchUp Z-up);
  native export of STL (ASCII and compact binary `stlb`), OBJ, PLY, OFF,
  and glTF 2.0 (embedded base64 buffer with per-body `COLOR_0` vertex
  colors), with all-bodies or selected-body export.
- **Drag and drop:** files or folders dropped on the main window or the CAD
  Studio import directly - mesh formats and mesh asset directories into the
  active CAD document, everything else into the editor viewport.
- **World physics (`simulate`):** deterministic fixed-timestep integration
  (semi-implicit Euler, the same force -> velocity -> contact -> position
  order Manta uses) with gravity levels (`earth`, `moon`, `mars`,
  `jupiter`, `zero`, or a custom mm/s^2 vector), an optional ground plane
  with restitution and friction, and mass derived from mesh volume x
  density. The op returns an `op_report` receipt (contacts, energy drift,
  max energy gain, max speed) and fails closed if any step adds energy
  beyond the ground-penetration correction budget.
- **Efficiency & world envelope:** up to 512 bodies, 200,000 triangles,
  300,000 vertices, 2 MB document manifests, and 128-instance patterns per
  document; exports merge selected bodies in one linear pass; CAD Studio
  previews use the compact colored `WCPV` format with a generation guard
  that drops stale previews; binary STL (`stlb`) exports are ~4.3–4.7×
  smaller than ASCII; `cad_status` reports live limits (`max_bodies`,
  `max_triangles`, `max_vertices`, `max_pattern_count`, `max_doc_bytes`,
  `max_dim_mm`).
- **Manta rasterizer integration:** the viewport's `Manta` pill enables
  Manta's Rust CPU z-buffer triangle rasterizer through `libmanta_ecs.so`
  (`manta_rasterizer_render_mesh`), rendering per-body colored WCPV previews
  with perspective/orthographic projection, two-light shading, and an alpha
  mask composited over the reference planes/grid/HUD. When the library is
  unavailable or the pill is unchecked, the native colored QPainter
  renderer provides the fallback. Library search order:
  `WRIGHT_MANTA_ECS_LIB`, `~/konektika-unified/manta/rust/target/release/`,
  `/mnt/kira1/build/cargo/release/`, and the application directory.
- **Intelligent world modelling:** the MANTA INTELLIGENT WORLD panel
  (`seed`, `rooms`, `size (m)`) generates an authenticated CAD world in one
  transaction via the new `generate_world` CAD op and Manta's procedural
  `WorldGenerator` bridge (`manta/wright_world.py`, overridable with
  `WRIGHT_MANTA_BRIDGE`): ground slab, buildings with wedge roofs, corridors
  as road strips, trees and crates — up to 180 bodies for a 24-room 80 m
  world. All layout is deterministic per seed and dimensionally bounded.
- **Measurements:** overall bounds, volume, surface area, per-body metrics,
  centroid, and watertight status via `cad_doc_measure` with a readable
  summary panel (raw JSON remains available from the RPC).
- Native `Mesh3DSurface` preview with world-space reference planes
  (XY/XZ/YZ), origin axes X/Y/Z with origin marker, adaptive construction
  grid on the active plane (XY/XZ/YZ selector), plus orbit, wireframe,
  orthographic, Grid/Planes toggles, fit, and camera presets
  (Iso/Front/Top/Right); no external renderer or idle timers required.

### Frontier Assurance panel

`ui/src/wright_frontier_panel.{hpp,cpp}` calls the kernel
`frontier_status` RPC and runs the native C++ governance controllers. The
panel has a CDDRM tabletop scenario selector and displays a full structured
report for all six Frontier cores:

| Core | Source | Live checks exposed |
|---|---|---|
| Crypto agility / CNSA 2.0 / CSfC | `frontier_crypto_policy.rs` | 27-suite registry (`SuiteId`), CNSA 2.0 approval counts, CBOM generation, honest current-stack gaps; POST/PCT, key/signature-size, dual-layer and negotiation validators remain available in the module |
| MILS / critical infrastructure | `frontier_mils_policy.rs` | BLP+Biba lattice MAC sample, IEC 62443 SL-4 zone/conduit validation, ARINC 653 schedule validation, covert-channel barrier validation, unidirectional data-diode validation, RTB cross-domain guard |
| DDIL / MAIA | `frontier_ddil_maia.rs` | BPv7 bundle, BPSec targets, EAT claims, custody/revocation epochs, CRDT delta, MAIA extension header, WCET bound, precision/overflow, conservation law, AIR/STARK descriptor, RTL lowering tag, capability/non-interference |
| Audit assurance / safety / supply chain | `frontier_audit_assurance.rs` | Evidence-chain callback verification, PMU/RAPL hardware gate, Lyapunov infinity-norm contraction, hardware attestation gate (TPM/DRTM/IOMMU/PCRs), zeroization plan, dual-rail consistency, constant-time evidence, CIP-010 config lock, CIP-015 behavior baseline, DO-178C traceability, MC/DC coverage, <5 µs WCET gate, in-toto/SLSA, TUF root, DDC build, reproducible build, formal/fuzz evidence |
| CDDRM | `frontier_cddrm.rs` | Tabletop scenarios (`nominal`, `thermal`, `memory`, `storage`, `storage_corruption`, `journal`, `workspace`, `security`, `kernel_crash`, `sensor_unavailable`, `sensor_dropped`) producing assessment class/severity/phase, RTO/RPO budgets, recovery plan summary/steps, and deterministic diagnostics count |
| Rapid resource governance | `rapid_governance.rs` + `ui/src/wright_resource_governor.*`, `wright_test_time_scaling.*` | Rust governor tick plan/checksum and lane cap, plus native C++ RRG lane admission decisions, pressure snapshot hysteresis/circuit breaker, and TTS frame-pressure scale/budget/afford checks |

Hardware-gated controls (TPM/DRTM/IOMMU/PCR evidence, PMU counters, CNSA
2.0 production ceremonies, RRG/TTS physical enforcement, full CDDRM sealed
journal/break-glass persistence) are reported honestly as gated/pending
rather than self-certified. The legacy `frontier_cdr.rs` core remains
compiled and tested in the library for compatibility.

### OpenCode ACP panel

`ui/src/wright_opencode_panel.cpp` launches the local `opencode acp`
JSON-RPC agent directly over stdio (no credentials read or stored by the
panel). It negotiates `initialize`/`session/new`, streams
`session/update` text and tool events, exposes model/mode config options,
and queues `session/request_permission` requests for explicit operator
approval. The GUI resolves `opencode` from `PATH` first and falls back to
the user install at `~/.opencode/bin/opencode`, prepending its directory
to the child process `PATH` so systemd-launched desktop sessions work.

### Wright Super-Agent MCP bridge (consent-gated local agent attach)

Wright exposes its local tool surface to MCP-capable agents over stdio:

- `scripts/wright_mcp_server.py` — stdlib-only MCP server exposing **297 tools**:
  all 283 allowlisted Wright kernel RPCs (workspace confinement/CRUD,
  AST/semantic graph, VCS/Git, terminal/job supervisor, debugger, CI/CD,
  artifacts, policy, compliance, agent/swarm/quorum/RDE flows, hierarchical
  Mega-Swarm delegation, Creative NLE, CAD 3D, Frontier assurance and
  telemetry) as `wright_<method>` tools, plus 14 ergonomic tools
  (`wright_set_workspace`, `wright_read_file`, `wright_write_file`,
  `wright_update_file`, `wright_search_workspace`, `wright_run_command`,
  `wright_health`, `wright_rpc`, `wright_bridge_status`,
  `wright_list_rpc_methods`, `wright_super_agent_guide`, and aliases) and
  MCP server instructions that teach agents the local workflow.
- `scripts/wright_mcp_autoconfig.py` — detects installed agent CLIs and
  **only with explicit consent** registers the bridge through each agent's
  own CLI (OpenCode `mcp add --global`, Claude Code, Codex, Gemini). Without
  `--yes` or an interactive `y`, it prints/logs the plan and changes nothing.
  The Wright UI invokes it in plan-only (`--quiet`) mode on normal launch and
  never mutates agent configuration silently. Registration records the server
  script path, its SHA-256, the command and the default `readonly` profile in
  `~/.local/share/wright-sde/mcp-autoconfig.json` (`0600`);
  `python3 scripts/wright_mcp_autoconfig.py --check` reports hash drift and
  current attachment state. The local OpenCode harness is verified attached:
  `✓ wright-super-agent connected` (`opencode mcp list`), and the MCP
  namespace is live in-session with 297 tools.
- **Hierarchical Mega-Swarm delegation:** `mega_swarm_create` (bounded run
  with `max_depth` and `max_workers`), `mega_swarm_delegate` (recursive
  subtask creation with role, mission, disjoint `file_scope`, dependencies),
  `mega_swarm_claim`, `mega_swarm_complete`, `mega_swarm_status`,
  `mega_swarm_list`, and `mega_swarm_cancel`. A Frontier Agent creates and
  delegates; delegates can delegate further subagents up to the run depth and
  worker ceilings; completed children bubble their parent task back to
  `PENDING` for synthesis; claims are deterministic (depth-first nested
  branches, task-id tie-break) and every transition is audited.
- **Security posture (hardened):**
  - `WRIGHT_MCP_PROFILE` selects the least-privilege session the bridge mints:
    `readonly` (default; `ReadOnlyObserver`, Tier 0), `worker` (`VerifierNode`,
    Tier 2), or `elevated` (`HumanOperator`, Tier 3). Invalid profiles fail
    closed at startup.
  - The bridge never sends the bootstrap operator token on RPCs. It reads
    `<socket>.token` in memory (regular file, own UID, `0600`), exchanges it
    for a scoped revocable kernel session via `rde_session_open`, then
    discards it; `rde_session_open` is not in the tool allowlist. Alternatively
    set `WRIGHT_MCP_TOKEN_FILE` to a pre-minted `0600` session token file.
  - The default `readonly` profile gates even generic `wright_rpc` to **121
    read-only inspection methods** (kernel RBAC remains the final authority
    for every profile).
  - Workspace roots are confined to the startup workspace plus explicit
    `WRIGHT_MCP_WORKSPACE_ALLOWLIST` entries; unbounded/system/sensitive
    roots (`/`, `/proc`, `/sys`, `$HOME`, `~/.ssh`, `~/.gnupg`, `~/.aws`,
    `~/.kube`, `~/.docker`, top-level system directories) are rejected in the
    bridge and in the kernel `workspace_scan` check. When the bridge starts
    outside a bounded workspace, `wright_set_workspace` must select an
    allowlisted directory before workspace tools run.
  - Command policy rejects destructive, privileged, network, and shell-wrapper
    executables and force-push; shell execution is off unless
    `WRIGHT_MCP_ALLOW_SHELL=1` is explicitly set.
  - File, search, graph, artifact, and event outputs carry a
    `content_trust: "untrusted-workspace-data"` provenance marker. Tokens and
    secret-like values are redacted from responses and denial logs. Policy
    denials append redacted JSONL receipts to
    `~/.local/state/wright-sde/mcp-policy-denials.jsonl` (override with
    `WRIGHT_MCP_DENIAL_LOG`).
  - Credential-vault, principal-enrollment, kill-switch and test RPCs are
    excluded from the allowlist; all calls remain subject to kernel RBAC,
    workspace confinement, premise gates and the local audit journal.
  - `tests/safety/` contains the regression suite (`test_mcp_bridge_security`,
    `test_autoconfig_consent`, `test_backup`); run with
    `python3 -m unittest discover -s tests/safety -v`.

### Workspace and isolated-kernel provisioning

New workspaces are provisioned explicitly through the `workspace_provision`
RPC (Tier 3), which initializes the MDE policy store, VCS anchor root,
Maia IR, artifacts, CI/CD, flight recorder, federation, twin, modalities,
super-system, fleet, policy matrix, scheduled tasks, sync mesh, creative
and CAD stores. The UI invokes this when opening a workspace whose
`.wright-mde-policy.initialized` marker is absent. Isolated test/capture
kernels also explicitly run `wright-kerneld --provision-audit-log` before
startup; the default workstation audit journal lives in the persistent
per-user XDG state directory (`~/.local/state/wright-sde/audit-journal.jsonl`)
and is provisioned once, then continuously head-anchored by the running
kernel. Keeping it out of `/run/user/...` tmpfs makes the production daemon
survive reboots while explicit/isolated test sockets keep socket-adjacent
journals.

## Operator surfaces

### CLI (`wright-kerneld <command>`)

Global flags: `--socket <path>`, `--json`. Commands:

| Command | Purpose |
|---|---|
| `ping` | Liveness and version check over the socket |
| `vcs <init\|snapshot\|diff\|commit\|log\|restore\|merge\|git-export\|git-import\|attest\|reanchor\|reanchor-local>` | WrightVCS operations; `reanchor-local` runs without a daemon |
| `graph <index\|nhop\|refs>` | Query the semantic/workspace graph |
| `premise check --path <file> --before <file> --after <file>` | Validate a patch against the premise rules |
| `enroll-principal --actor-id --role --tier` | Enroll an actor principal (local, signed) |
| `revoke-principal --principal-id` | Revoke an actor principal through the daemon |
| `compliance status --workspace <dir>` | Evaluate compliance controls and audit head (exit codes distinguish FAIL / NOT_CONFIGURED) |
| `compliance evidence-pack --workspace <dir> --confirm` | Produce a bounded evidence-pack artifact |
| `pq-sign --input <file> --domain <domain> [--key-dir <dir>]` | ML-DSA-65 sign an artifact with detached envelope output |
| `pq-verify --input <file> --domain <domain> --root <hex> --signature <hex> --public-pem <file>` | Fail-closed ML-DSA-65 signature verification |
| `help` / `--help` | Usage |

Daemon flags (no subcommand): `--index-only`, `--reindex`, `--once`,
`--socket <path>`, `--db <path>`, `--shm <name>`, `--ci-run <workspace>
[--spec <id>] [--deploy]`, `--provision-workspace <dir>`,
`--provision-audit-log`, `--provision-machine-anchor`,
`--migrate-legacy-audit-log`.

### Environment

| Variable | Effect |
|---|---|
| `XDG_RUNTIME_DIR` | Where the control socket lives (`wright-sde.sock`) |
| `WRIGHT_SDE_DATA_DIR` | Overrides the `data/` directory (capabilities DB, premise rules, grammars) |
| `WRIGHT_SDE_DB_PATH` | Overrides the capability database path |
| `WRIGHT_SDE_PREMISE_PATH` | Overrides the premise-rules path |
| `WRIGHT_SESSION_TOKEN` | Session authentication token for privileged RPCs |

### Operator UI (Qt6)

`wright-ui` is a single native Qt6 Widgets application with a collapsible
Atelier rail and dockable BSP workspace:

- **Workspace:** Explorer, AST Symbols, Search, Git, Debug, editor surfaces
  (code, Markdown, sanitized offline HTML sandbox, PDF, Image, SVG,
  JSON/TOML/CSV data, ELF64 binary, 3D mesh), terminal/PTY, inspector,
  system probe.
- **Delivery:** CI/CD pipeline studio, sealed Artifacts plane, Policy-as-Data
  overrides, Tools capability inventory, OSS mission deck.
- **Windows:** OpenCode (ACP), Creative Studio, 3D CAD Studio, Frontier
  Assurance, Agents (provider vault chat), Swarm deck, Compliance, Settings.
- **View/Chrome:** liquid-glass palette and bundled backdrops/fonts,
  command palette, layout presets, and live status telemetry (SHM transport,
  IPC latency, FFI count, air-gap and tier state).

## Agent chat and the credential vault

The **Agents** panel in the operator UI is provider-agnostic. It lists the
presets from `agent_providers.rs` - OpenAI, Anthropic, Google Gemini,
OpenRouter, Groq, DeepSeek, xAI, Mistral, local Ollama and llama-server,
plus a custom OpenAI-compatible endpoint - and the operator supplies
their own credential for whichever they use: an API key, a pasted OAuth
access token, or an arbitrary header pair. Model ids are discovered from
the provider's own model-list endpoint, and chat streams over SSE in the
provider's dialect (OpenAI `chat/completions` or Anthropic `messages`).

Credentials are never stored in plaintext. The daemon owns an encrypted
vault at `$XDG_CONFIG_HOME/wright-sde/credentials.vault` (`0600` inside a
`0700` directory), sealed with a scrypt-derived key and AES-256-GCM. The
operator's passphrase is never written anywhere, and in-memory secrets
are zeroized when the vault locks. A secret is released only over the
peer-credential-checked local socket, to a caller holding the Tier 3
`agent_provider_get_credential` grant.

Vault RPC family: `agent_providers_list`, `agent_vault_status`,
`agent_vault_unlock`, `agent_vault_lock`, `agent_provider_set_credential`,
`agent_provider_clear_credential`, `agent_provider_get_credential`.

## Session toolbox (`oss-session/`)

14 standalone, stdlib-first operator tools plus their pytest suites:

- `wright_oss_cli.py` - unified operator CLI (inventory, probes, reports).
- `wright_oss_doctor.py` - sovereign ecosystem health diagnostics.
- `wright_oss_preflight_audit.py` - fail-closed static verifier before
  integration or release (hallucinated endpoints, honeypot dials, raw SEI
  database writes, production stubs).
- `wright_oss_sovereignty_gate.py` - fail-closed enforcement of the seven
  sovereignty invariants.
- `wright_oss_manifest.py` - artifact attestation manifest.
- `wright_oss_chain_verify.py` - hash-chain audit verifier.
- `wright_oss_drift_sentinel.py` - read-only cryptographic drift sentinel.
- `wright_oss_bench.py` - UDS/IPC and ecosystem latency benchmarks.
- `wright_oss_paradigm_bench.py` / `wright_oss_paradigm_demo.py` -
  paradigm attestation and showcase.
- `wright_oss_immune_probe.py` - read-only immune posture sweep.
- `wright_oss_konektika_probe.py` - native SEI governance probe.
- `wright_oss_bound_probe.py` - BOUND tool-gateway probe.
- `wright_oss_ui_audit.py` - Qt6 UI consistency and decoupling auditor.

Session packaging: `launch_nested_oss_session.sh` (isolated nested
KWin session under a cgroup scope), `Containerfile` + `build_podman_oss.sh`
(rootless Podman image), `install_desktop_entry.sh` (XDG desktop
entries), `smoke_nested_wayland.sh`, `verify_oss_session.sh`, plus
`maia_examples/` with the sovereign example programs.

## Security model

- **Scoped cryptography:** ML-DSA-65 detached signatures for release artifacts
  and audit checkpoints, X25519MLKEM768 + ML-DSA-65 on opt-in mesh TLS 1.3
  peering, and BLAKE3 for content addressing and chain hashes. This is not a
  claim that every subsystem or stored file is post-quantum encrypted.
- **Fail-closed gates:** the sovereignty gate and preflight audit reject
  before work starts; secret-bearing data is blocked at the workspace feeder;
  workspace roots must be bounded (home/system roots and sensitive
  dot-directories are rejected).
- **Audit trail:** keyed hash-chained audit journal with local witness and
  rollback detection; no cloud telemetry, analytics, update checks or crash
  reporting by default (`docs/EGRESS.md`).
- **Least privilege at the boundary:** local Unix-domain sockets under the
  operator's runtime directory, peer-credential checks on control planes,
  `0600` token files, encrypted credential vault, capability masks on VM
  payloads.
- **Tiered authority:** RBAC actor roles map onto four capability tiers;
  unauthenticated requests are denied by default, and allow/deny decisions
  are appended to the keyed audit chain. `docs/RBAC-MATRIX.md` lists the
  local role matrix, tool-tier examples, MCP bridge profiles, and the
  hosted account controls that are planned but not yet implemented.
- **Agent surface:** the MCP bridge defaults to a `readonly` profile, mints
  scoped sessions instead of using the bootstrap token, restricts executable
  commands, confines workspace roots, marks workspace content as untrusted
  data, and logs policy denials. Consent is required before autoconfig edits
  any agent CLI configuration.
- **Rich content:** the HTML preview surface strips active elements
  (`script`, `iframe`, `object`, `embed`, `svg`, `style`, form controls),
  event-handler attributes, dangerous URI schemes (`javascript:`, `data:`,
  `file:`, remote `http(s):`) and CSS `url()`/`@import` loads before
  rendering in an air-gapped `QTextBrowser`.

### Backup, verify, and restore

`scripts/wright_backup.py` is a stdlib-only whole-workspace data-safety
utility:

```bash
python3 scripts/wright_backup.py create  --workspace ~/project --out /path/backup.tar.gz
python3 scripts/wright_backup.py verify  --archive /path/backup.tar.gz
python3 scripts/wright_backup.py restore --archive /path/backup.tar.gz --into /empty/restore-target
```

- Writes an integrity-manifested archive with per-file SHA-256 hashes and a
  format version (`wright-workspace-backup/v1`).
- Uses SQLite's online backup API for consistent `.db`/`.sqlite` snapshots
  (never raw copies of live WAL/SHM files).
- Excludes secret-bearing paths (`.env*`, `.secrets*`, credentials, keys,
  token files, `.ssh`/`.aws`/`.gnupg`/`.kube`/`.docker` stores), VCS/cache
  directories, symlinks and non-regular files by default.
- Optional client-side encryption with OpenSSL AES-256-CBC/PBKDF2 via
  `--passphrase-env VAR` (no passphrase on the command line; never stored).
- `verify` checks the manifest, every file hash and archive safety; `restore`
  refuses a non-empty target and publishes only after full verification.
- Safety regression tests live in `tests/safety/test_backup.py`.

## System dependencies

`wright-kerneld`'s build script verifies these via `pkg-config` at
compile time and fails with the exact missing package:

| Dependency | Minimum | Used for |
|---|---|---|
| `liburing` | 2.0 | io_uring async I/O |
| `tree-sitter` | 0.22 | Incremental parsing arena |
| `libblake3` | 1.5 | Content addressing, chain hashes |
| `libzstd` | 1.5 | Compressed artifacts |
| `libgit2` | 1.7 | Git import/export bridge |
| `openssl` | 3.5 | ML-DSA-65, PQ TLS 1.3 |
| `lld` | - | Linker (`.cargo/config.toml` passes `-fuse-ld=lld`) |

The Qt6 UI additionally needs CMake >= 3.24, Ninja or Make, and Qt6
>= 6.12 (Core, Gui, Widgets, Network, Sql; Svg, Pdf, and Multimedia /
MultimediaWidgets are optional - when Multimedia is present, OpenCode/Creative
QMime preview transport is enabled via `WRIGHT_HAS_QT_MULTIMEDIA`).

## Build

Toolchain: Rust stable (edition 2024), CMake 3.24+, Qt6 (Widgets),
Python 3 (3.14 verified on the reference workstation). Reference machine
caps: `-j 2`.

```bash
cargo build --release -j 2                     # daemon
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2                       # operator UI
```

On the reference workstation, offload build artifacts to the data disk:

```bash
CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo build --release -j 2
```

## Test

```bash
cargo test --workspace -j 2 -- --test-threads 2   # daemon + integration tests
cd oss-session && python3 -m pytest -q            # toolbox suites
./scripts/ci_gate.sh                              # full offline gate (receipted)
```

`scripts/ci_gate.sh` runs the version-consistency stage, the Rust test
suite (with one documented flake retry), clippy under the repo's warnings
policy, the Qt UI smoke harness (F1-F23 + H3 + H5) when the UI is built,
and the `--ci-run` dogfood path. Every run leaves a verbatim receipt and a
JSON summary under `~/.local/share/wright-sde/ci_receipts/`.

## Running a session

```bash
cargo run --release -j 2                      # 1. daemon (serves the UDS)
./build/wright-ui                             # 2. operator UI (connects to it)
cargo run --release -- ping                   # or drive it from the CLI
```

The UI and CLI resolve the same socket: `$XDG_RUNTIME_DIR/wright-sde.sock`
unless `--socket` says otherwise.

## CI/CD

`.github/workflows/frontier-ci.yml` runs the same gate on a self-hosted
runner (it verifies the six system libraries first and fails with the
exact missing package). `release.yml` runs on `v*` tags: it requires the
tag to match `VERSION`, runs the gate, builds release binaries, packages a
deterministic tarball with `SHA256SUMS` and `provenance.json`, verifies the
bundle, and publishes the GitHub Release. `.github/workflows/codeql.yml`
runs CodeQL analysis for actions, C/C++, Python and Rust.

## Provenance and releases

`VERSION` carries the release line (`4.1.0`) and is enforced against the
workspace manifest, the crate manifest and `CMakeLists.txt` by the gate's
first stage. `scripts/build_release.py` produces a deterministic tarball
(tracked + untracked-but-not-ignored files, runtime state excluded) with
`SHA256SUMS`, a Cargo.lock SBOM, commit/toolchain provenance, and detached
ML-DSA-65 signatures via `wright-kerneld pq-sign`. `scripts/verify_release.py
--require-signature` verifies the bundle, and
`scripts/reproducibility_check.py` compares two independent builds.

## Repository layout

```text
crates/wright-kerneld/   Rust daemon (75 modules, module map above)
ui/                      Qt6 C++20 operator interface (studios + Frontier panel)
oss-session/             Python session tools + pytest suites + launchers
scripts/                 CI gate, release build/signing, MCP bridge/autoconfig, backup/restore
assets/                  Brand marks, backdrops, fonts, screenshots
contracts/               C ABI contracts (crypto, MILS, DDIL/MAIA, audit, CDDRM)
docs/                    Frontier docs, catastrophe program, Atelier Motion Film
tests/catastrophe/       Permanent catastrophe regression seeds and harnesses
include/ data/           Shared headers, premise rules, grammar manifests
.github/                 CI/CD workflows and release automation
Cargo.toml Cargo.lock     Rust workspace
CMakeLists.txt           UI build (Qt6 Widgets/Sql/Svg/Pdf/Multimedia)
VERSION                  Release line
```

## License

MIT - see `LICENSE`. Copyright (c) 2026 Marius Chua.
