# Wright MDE

<p align="center">
  <img src="assets/mallard-company-cover.png" alt="Mallard Company" width="100%">
</p>

<p align="center"><strong>Wright Macro Development Environment</strong> · v4.1.0 · Human-Use Public License 1.1 (Draft 1)</p>

Wright MDE is a local-first development and operations environment built
from three cooperating parts:

- **`wright-kerneld`** - a long-running Rust daemon that owns state, policy
  and execution behind a Unix-domain socket.
- **`wright-ui`** - a Qt6/C++20 operator console that renders the daemon's
  state and sends it intents (view plus intent; the UI holds no policy or
  secrets of its own).
- **The session toolbox** - Python and shell scripts in `oss-session/` and
  `scripts/` for diagnostics, probes, releases, backup and agent
  integration.

Everything runs on the operator's machine with no cloud dependency:
telemetry, analytics, update checks and crash reporting are off by default,
and every outbound code path is inventoried in `docs/EGRESS.md`.

```mermaid
flowchart LR
    KD["wright-kerneld<br/>Rust daemon"] <-->|"framed RPC over Unix socket<br/>+ sealed SHM arena"| UI["wright-ui<br/>Qt6 operator UI"]
    KD <-->|"same socket"| CLI["CLI<br/>wright-kerneld subcommands"]
    KD <-->|"same socket"| TB["Session toolbox<br/>Python"]
    KD <-->|"stdio MCP bridge<br/>(consent-gated)"| AG["MCP agents"]
```

## What it is - and what it is not

**It is:**

- A **deterministic** workspace engine. The knowledge the environment
  applies - parsing, the semantic workspace graph, premise checks, hash
  chains, simulation math, CI/CD, verification - is deterministic code, not
  model output. The optional agent surfaces only plug into that.
- A **single-operator, local workstation** tool: one daemon, one or more UI
  windows, one CLI, all on the same machine, talking over one Unix socket.
- **Fail-closed by default**: unknown RPC methods are denied, workspace
  roots must be bounded, destructive operations are gated by RBAC tier and
  the sovereignty kill switch, and the audit trail is a keyed hash chain.
- **Self-contained**: no network service is required for any core feature.

**It is not:**

- A hosted or multi-user cloud product. There is no server component to
  deploy remotely; the daemon listens only on a local Unix socket.
- An AI wrapper. Local or remote models are optional plugins (agent chat
  providers, OpenCode ACP, MCP agents); the environment works fully without
  any model.
- A general-purpose IDE clone. It is a workspace, verification and
  operations environment with its own model of state, policy and proof.

### Verified inventory (2026-12-21)

| Component | Path | Language | Size (tokei) |
|---|---|---|---|
| Kernel daemon | `crates/wright-kerneld/src` | Rust (edition 2024) | 81 `.rs` files; 78 modules declared in `lib.rs`; 167k lines (155k code) |
| Operator UI | `ui/src` | C++20 / Qt6 | 44 `.cpp` + 41 `.hpp`; 93k lines (84k code) |
| Session toolbox | `oss-session/` | Python 3 stdlib | 14 tools plus pytest suites and launchers |
| Automation | `scripts/` | Python / shell | CI gate, release signing/verification, MCP bridge, backup, memory audit, effort-profile audit |
| Tests | `crates/wright-kerneld/tests`, `tests/` | Rust / Python | integration suites, safety suite, catastrophe harness |

`VERSION` (`4.1.0`) is the single release identity; the kernel, UI title,
OpenAPI-style metadata, release manifests and CI gate all read it.

## Contents

1. [The Atelier (the UI in pictures)](#the-atelier)
2. [Quick start](#quick-start)
3. [How it works](#how-it-works)
4. [Effort Profiles](#effort-profiles)
5. [Capabilities](#capabilities)
6. [The kernel module map](#wright-kerneld-module-map)
7. [Frontier studios in detail](#frontier-studios-in-detail)
8. [Operator surfaces: CLI, UI, environment](#operator-surfaces)
9. [Agent surfaces and the MCP bridge](#agent-surfaces-and-the-mcp-bridge)
10. [Security model](#security-model)
11. [Backup, verify, restore](#backup-verify-and-restore)
12. [Testing and verification](#testing-and-verification)
13. [Build, dependencies, run](#build-dependencies-run)
14. [CI/CD and releases](#cicd-and-releases)
15. [Troubleshooting and FAQ](#troubleshooting-and-faq)
16. [Glossary](#glossary)
17. [Repository layout](#repository-layout)
18. [License](#license)

---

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

**Editor surfaces** - one viewport per file, selected automatically by
content type and extension (`ui/src/wright_surfaces.hpp`):

| Surface | What it gives you |
|---|---|
| Code | Syntax-highlighted editor with AST spans, diagnostics and premise-gated saves |
| Markdown | Editable Markdown with rendered preview |
| HTML | Sandboxed offline preview: active markup, event handlers, dangerous URIs and remote/CSS loads are stripped |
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

### The window chrome

- **Command header** (top): workspace chip, command palette field (`Ctrl+K`),
  save, and the live SHM round-trip figure.
- **Status bar** (bottom): kernel identity and version, transport/op
  timing, graph status, cursor position, and the security posture
  (SeccompBPF tier, active language servers).
- **Activity rail** (left): the grouped navigation above.
- **Dock workspace**: arbitrary split layout with drag-to-split, tab
  groups, floating windows and JSON layout presets.

### Milestone gallery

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

### The name lineage: SDE -> RDE -> MDE

The repository history contains three named eras; each name records what
the environment could do at that point.

| Era | Meaning | What it added |
|---|---|---|
| **SDE** (v1.x - v2.0.0) | System Development Environment | The single-operator proving grounds: persistent shell, live diagnostics, async indexing, GDB/MI debugger, Git workbench, VT100 terminal grid, multi-cursor editing, search/replace, custom keymaps |
| **RDE** (v2.2.0 - v2.3.0, M22/M23) | Recursive Development Environment | The environment turned on itself: atomic surface lifecycle, transactional CRUD with OCC and trash restore, air-gapped CI/CD DAG, eventfd PTY wakeups, the control bus, bare-metal hardware leases, 10-actor Swarm Merkle-AST WrightVCS and the Ring 1 co-processor |
| **MDE** (v4.1.0) | Macro Development Environment | The whole estate as the unit of work: Rust kernel daemon, Qt6 console, Python tools, post-quantum trust (ML-DSA-65, X25519MLKEM768), the Maia language host, federation, policy and the Frontier assurance cores |

---

## Quick start

Wright is built and run from a checkout on a local workstation. The
commands below assume an x86-64 Linux machine with the system libraries in
[System dependencies](#system-dependencies).

```bash
# 1. Build the daemon (Rust release) and the operator UI (CMake/Qt6)
cargo build --release -j 2
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2

# 2. Start the daemon (serves $XDG_RUNTIME_DIR/wright-sde.sock)
./target/release/wright-kerneld            # or cargo run --release

# 3. Start the UI in another shell (auto-starts the daemon if absent)
./build/wright-ui

# 4. Or drive it from the CLI
./target/release/wright-kerneld ping --json
```

When the UI opens a workspace for the first time it calls the Tier 3
`workspace_provision` RPC, creating `<workspace>/.wright/` and
initializing the sealed stores (policy, VCS, artifacts, workspace objects,
CAD, creative, etc.). A workspace whose store marker is missing is not
silently initialized by a runtime read; it is provisioned only through this
explicit path.

---

## How it works

### The three processes (plus the daemon's child worker)

| Process | Started by | Owns | Talks to |
|---|---|---|---|
| `wright-kerneld` | operator, CLI, or UI auto-spawn | **All state, policy and execution.** Runs a single-threaded worker loop over UDS; child processes (jobs, LSPs, Ring 1 worker) are supervised | — |
| `wright-ui` | operator | Nothing but the widget tree. Renders kernel state; sends intents | Kernel over UDS; its own local config |
| Session toolbox | operator | Nothing persistent unless explicitly asked | Kernel over UDS, or loopback probes |

When the UI cannot reach a daemon it spawns one for its socket path and
supervises it (with automatic restart attempts). Isolated sockets (tests,
captures) get socket-adjacent audit journals; the normal workstation socket
uses the persistent per-user XDG state journal
(`~/.local/state/wright-sde/audit-journal.jsonl`).

### Transport and protocol

- **Unix-domain socket** at `$XDG_RUNTIME_DIR/wright-sde.sock` (override
  with `--socket`), with peer-credential checks on every connection.
- **Framed MessagePack** (`wire` codec in `lib.rs`): length-prefixed frames,
  16 MiB frame cap, depth cap. Every RPC is a map with `"method"`, params
  and the session token.
- **SHM arena** for the latency path: a sealed memfd arena with per-boot
  keyed BLAKE3 MACs and a K=16 slot multiplexer. The UI shows the live p50
  round-trip time (budget: < 10 microseconds on the reference machine).
- **Events** ride an eventfd control bus and a WebSocket-style push from the
  UI's perspective; the daemon's workers wake on eventfd, not on polling.

### Identity, roles and tiers (RBAC)

Every request is checked against an authenticated session. Sessions are
minted by an authenticated `HumanOperator` via `rde_session_open`; the
bootstrap operator token lives in a `0600` token file next to the socket
and is never sent by the MCP bridge.

| Role | Minimum tier | May do |
|---|---|---|
| `ReadOnlyObserver` | Tier 0 - Observe | Inspections, listings, reads |
| `NmiWorker` | Tier 1 - Propose | Propose into quarantine, snapshots, overlays, premise checks, quorum proposals |
| `VerifierNode` | Tier 2 - Execute | Bounded execution (jobs, shells), debug, CI runs, swarm orchestration, vault unlock/lock, workspace-object mutations, export |
| `HumanOperator` | Tier 3 - Commit | Commits, provisioning, workspace switching, CRUD mutations, credential writes/reads, principal management, kill switch, session revocation, import |

`required_tier_strict()` in `rbac.rs` maps every dispatched method to its
minimum tier; unknown methods fail closed and are denied with the
`POLICY_BLOCKED` error code. Every allow and deny decision is appended to
the keyed BLAKE3-MAC hash-chained audit ledger. The full matrix is in
[`docs/RBAC-MATRIX.md`](docs/RBAC-MATRIX.md).

### Workspace model and state on disk

A workspace is any bounded directory (never `/`, `$HOME`, `/proc`, `/sys`,
`/etc`, ...) that the operator opens. `workspace_provision` creates the
private stores:

| Location | What lives there |
|---|---|
| `<workspace>/.wright/` | Per-workspace sealed stores: `workspace_objects.db`, VCS/CI/artifact/creative/CAD/policy/flight-recorder/federation/twin/modality state, policy marker, anchors |
| `$XDG_RUNTIME_DIR/wright-sde.sock` | Daemon control socket (`0600` token file alongside) |
| `$XDG_RUNTIME_DIR/wright-sde.sock.audit.jsonl` | Audit journal for isolated/test sockets |
| `~/.local/state/wright-sde/audit-journal.jsonl` | Production audit journal (hash-chained, head-anchored) |
| `~/.local/share/wright-sde/` | Capability index (`capabilities.db`), grammar index data, CI receipts, `mcp-autoconfig.json`, archived state |
| `~/.config/wright-sde/credentials.vault` | Encrypted agent credential vault (`0600` in `0700`) |
| `data/` in the checkout | Premise rules (`premise.conf`), grammar libraries, default capability data |

Workspace roots are validated by `verify_workspace_root` and
`workspace_scan.rs` (canonical confinement, ignore engine, secret/protected
path rejection). `.gitignore` keeps `.wright/` out of Git; a private
workspace store is never silently trusted from another root (each store is
opened through the verified `.wright` dirfd with owner/mode checks).

### Crash recovery and durability

- SQLite stores run in WAL mode with `synchronous=FULL` for the workspace
  objects store and strict permissions; transaction state under
  `.wright/tx` is replayed on daemon start.
- The flight recorder journals execution; sealed stores use keyed anchors
  with external witness files and fail closed on missing/tampered anchors.
- The daemon treats a changed workspace root or generation as a stale cache
  and re-derives it rather than serving old data.

### Egress

There is no telemetry, analytics, update check or crash reporting. Every
network-capable module is opt-in and loopback-bound; the only outbound paths
(the local agent chat to a user-configured provider, the MCP bridge, the
peer mesh when explicitly enabled) are listed in
[`docs/EGRESS.md`](docs/EGRESS.md).

---

## Effort Profiles

Effort Profiles are a **free operator preference** - not a paid tier and not
a permission level - describing how much of the machine's CPU, worker
concurrency, queue depth, memory and proactive precomputation Wright
allocates to operator work. The environment's capability set and correctness
gates never change with the profile: RBAC, premise gates, workspace
confinement, audit-chain integrity, the sovereignty kill switch, sandbox
checks and incremental-index correctness are identical at every level.

**Worker, queue and cache allocation** (each heavy worker owns its own
parser, AST engine and buffer cache; the semantic-graph cache is shared
across heavy workers and capped by both the workload budget and the slot
count):

| Profile | Rank | Fast workers | Heavy workers | Fast queue | Heavy queue | Graph cache slots | Buffers per heavy worker |
|---|---|---:|---:|---:|---:|---:|---:|
| Micro | 0 | 1 | 1 | 32 | 8 | 1 | 32 |
| Meso | 1 | 2 | 1 | 64 | 16 | 2 | 64 |
| Macro (default) | 2 | 2 | 2 | 256 | 32 | 8 | 128 |
| Hyper | 3 | 2 | 3 | 256 | 48 | 12 | 256 |
| Frontier | 4 | 3 | 3 | 512 | 64 | 16 | 512 |
| Extreme | 5 | 3 | 4 | 512 | 96 | 32 | 1024 |
| Titan | 6 | 4 | 4 | 1024 | 128 | 64 | 2048 |

**Proactive work allocation:**

| Profile | Auto-watch on open | Eager parser/AST engine | Graph pre-index on open | Preload grammars |
|---|---|---|---|---|
| Micro | no | no | no | no |
| Meso | no | no | no | no |
| Macro (default) | no | no | no | no |
| Hyper | yes | yes | no | no |
| Frontier | yes | yes | yes | yes |
| Extreme | yes | yes | yes | yes |
| Titan | yes | yes | yes | yes |

**Workload budgets** (enforced per owner domain by the replicated workload
interconnect; requests queue rather than disable features):

| Profile | Kernel workload budget | UI workload budget | Max leases per domain |
|---|---:|---:|---:|
| Micro | 128 MiB | 32 MiB | 32 |
| Meso | 192 MiB | 48 MiB | 64 |
| Macro (default) | 256 MiB | 96 MiB | 128 |
| Hyper | 384 MiB | 128 MiB | 192 |
| Frontier | 512 MiB | 160 MiB | 256 |
| Extreme | 768 MiB | 224 MiB | 384 |
| Titan | 1024 MiB | 288 MiB | 512 |

- **Macro is exactly the pre-Effort-Profile behavior.** Two fast and two
  heavy workers, 256/32 queues, 8 semantic graphs and 128 buffers per heavy
  worker, on-demand indexing and explicit Tier-B LSP.
- **Queueing, never disabling.** Every profile keeps Tier-B LSP and all
  features available. Lower profiles queue optional and heavy requests behind
  fewer workers and smaller bounded queues; requests remain viable but wait
  their turn. Higher profiles add worker concurrency and queue depth, letting
  heavy work, LSP queries and precomputation run in parallel.
- **Fast path stays microsecond-scale.** `ping` is dispatched inline on the
  accept loop and is never queued behind heavy work; the profile changes
  optional/resource-heavy work, not fast-path RPC latency.
- **Worker/queue topology is read at daemon startup.** Changing profile via
  Settings, the CLI or RPC applies cache, LSP-queue and precompute changes
  live; if a workspace is already open, the new profile's auto-watch, eager
  parser/AST initialization, grammar preload and graph pre-index run
  immediately for it. A changed worker/queue layout reports
  `worker_topology_restart_required` and takes effect on the next daemon start.
- **Tier-B LSP** still requires an explicit `use_lsp=true` request and a
  trusted workspace at every profile. It is never disabled by a profile.
- **Auto-watch on open** attaches the inotify watcher to the active workspace
  when `set_workspace_root` selects it.
- **Eager parser engine** constructs the tree-sitter parser and AST query
  engine when the workspace opens.
- **Graph pre-index on open** runs the semantic index synchronously during
  `set_workspace_root`. The UI allows up to 120 s for that call on Frontier,
  Extreme and Titan and keeps the normal 3 s timeout on lower profiles; other
  clients should allow a longer RPC timeout for those three profiles on large
  repos.
- **Preload grammars** loads every integrity-verified grammar shared library
  discovered under `data/grammars/` (and the system grammar dirs) into the
  parser registry. Failures are ignored per grammar.

### Measured resource allocation and explicit benefits

Measured on 2026-12-21 on the PolyARCH reference workstation (`i5-10210U`,
4 cores / 8 threads, 23 GiB RAM, CPU-only), release `wright-kerneld`, workspace
`/home/kira0/wright-sde`, one fresh isolated daemon per profile, with
`scripts/wright_effort_audit.py` (rerun it with `--json <path>` for fresh
numbers). VmHWM equalled VmRSS at every sample point; idle ping is the kernel
execution time from 200 sequential pings over one persistent UDS connection.

| Profile | Threads | Idle ping p50 / p99 (kernel) | Startup RSS | Workspace open | RSS after open | First graph query | RSS after first | Second graph query | RSS after second |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Micro | 6 | 1.52 / 4.39 µs | 30.45 MiB | 1.81 ms | 31.34 MiB | 6,597 ms | 176.40 MiB | 0.70 ms | 176.40 MiB |
| Meso | 7 | 1.53 / 4.82 µs | 30.76 MiB | 1.16 ms | 31.59 MiB | 6,651 ms | 176.55 MiB | 0.60 ms | 176.55 MiB |
| Macro | 8 | 1.47 / 6.77 µs | 30.54 MiB | 1.57 ms | 31.43 MiB | 6,550 ms | 177.00 MiB | 0.68 ms | 177.00 MiB |
| Hyper | 9 | 1.53 / 10.26 µs | 30.40 MiB | 40.89 ms | 31.61 MiB | 6,468 ms | 176.74 MiB | 0.88 ms | 176.79 MiB |
| Frontier | 10 | 1.45 / 5.12 µs | 30.47 MiB | 5,807 ms | 176.92 MiB | 0.60 ms | 177.03 MiB | 0.54 ms | 177.07 MiB |
| Extreme | 11 | 1.56 / 4.34 µs | 30.58 MiB | 6,014 ms | 177.55 MiB | 4.16 ms | 177.66 MiB | 1.00 ms | 177.70 MiB |
| Titan | 12 | 1.02 / 3.97 µs | 30.66 MiB | 6,355 ms | 177.36 MiB | 0.59 ms | 177.47 MiB | 0.58 ms | 177.52 MiB |

**Explicit benefits and trade-offs per profile:**

- **Micro** - 1 fast + 1 heavy worker, 32/8 queue depth, 1 graph / 32 buffers
  per heavy worker, 128 MiB kernel / 32 MiB UI workload budget. Lowest thread
  and workload allocation; the single heavy worker serializes graph indexing
  and Tier-B LSP so heavy requests queue. No watcher or precompute; the first
  graph request pays the ~6.6 s cold index once (~145 MiB growth), then the
  shared cache serves the second identical query in 0.70 ms at the same
  176.4 MiB.
- **Meso** - 2 fast + 1 heavy worker, 64/16 queues, 2 graphs / 64 buffers,
  192 MiB kernel / 48 MiB UI budget. Adds a second fast-control worker for
  concurrent control-plane RPCs while keeping one heavy worker and queued
  heavy work; first query 6.65 s, second 0.60 ms, 176.55 MiB.
- **Macro (default)** - 2 fast + 2 heavy workers, 256/32 queues, 8 graphs /
  128 buffers, 256 MiB kernel / 96 MiB UI budget. Exact legacy behavior and
  default parity. Cache/precompute changes apply live; the two heavy workers
  share one workload-leased semantic graph instead of caching duplicate copies
  (first query 6.55 s, second 0.68 ms on the other worker, RSS stays 177.0 MiB
  rather than doubling).
- **Hyper** - 2 fast + 3 heavy workers, 256/48 queues, 12 graphs / 256
  buffers, 384 MiB kernel / 128 MiB UI budget, auto-watch on open and eager
  parser/AST initialization. Costs ~41 ms on workspace open; avoids explicit
  watcher setup and first-use parser initialization, and adds a third heavy
  worker for concurrent LSP/heavy work (first query 6.47 s, second 0.88 ms,
  176.74-176.79 MiB).
- **Frontier** - 3 fast + 3 heavy workers, 512/64 queues, 16 graphs / 512
  buffers, 512 MiB kernel / 160 MiB UI budget, synchronous graph pre-index on
  open and all verified grammars preloaded. Moves the graph-index cost to
  workspace open (5.81 s, 176.92 MiB) and pre-warms the shared cache for all
  three heavy workers; first query 0.60 ms, second 0.54 ms, 177.03-177.07 MiB.
- **Extreme** - 3 fast + 4 heavy workers, 512/96 queues, 32 graphs / 1024
  buffers, 768 MiB kernel / 224 MiB UI budget, all precompute on. Adds a
  fourth heavy concurrency slot and doubles graph/buffer retention at the
  same warm-open cost as Frontier (~6.01 s, 177.55 MiB); queries 4.16 ms then
  1.00 ms, 177.7 MiB.
- **Titan** - 4 fast + 4 heavy workers, 1024/128 queues, 64 graphs / 2048
  buffers, 1024 MiB kernel / 288 MiB UI budget, all precompute on. Deepest
  queues and maximum worker/cache retention for large workstations and
  extensive work; startup 12 threads / 30.66 MiB, workspace open 6.35 s to
  177.36 MiB, queries 0.59 ms then 0.58 ms at 177.52 MiB. Efficiency is not
  prioritized; hard safety ceilings remain unchanged.

Interpretation notes: the shared, workload-leased semantic-graph cache holds
one `Arc<SemanticGraph>` per workspace generation, so all heavy workers reuse
the first cold index (~6.5-6.7 s, ~145 MiB growth from the ~31 MiB baseline to
~177 MiB) and subsequent queries stay sub-millisecond while RSS stays flat at
~176-178 MiB across profiles. Lower profiles never disable features: they
queue heavy work (including Tier-B LSP) behind fewer workers with smaller
bounded queues and workload budgets. The inline `ping` fast path stays at
microsecond-scale kernel time at every profile (1.02-1.56 µs p50 measured),
independent of worker allocation, cache leases or queued heavy work.
`set_workspace_root` is the open measurement; worker/queue topology changes
apply on the next daemon start, while cache/precompute/budget changes apply
live. UI memory (F6) is measured separately by the UI smoke harness: the
lazy, workload-lease-gated panel architecture brought UI `VmRSS` from
161.4 MiB to 135.3 MiB with the 160 MiB ceiling unchanged.

### Workload interconnect, shared graph cache and UI allocation

Memory-heavy work is admitted through a dedicated **Workload Interconnect**
with a replicated general ledger (`workload_interconnect.rs`), separate from
the inline `ping`/`validate_premise` fast path:

- **Three independent replica processes.** `wright-kerneld` starts three
  child processes (`--internal-workload-replica`), each with its own journal
  directory (`replica-1..3/ledger.jsonl`). A commit requires **2-of-3
  quorum**; records are BLAKE3 hash-chained (`wright-workload-ledger-v1`),
  written `O_APPEND` with `fsync`. Losing quorum fails closed; a crashed or
  tampered replica is quarantined at restart; pre-restart leases are closed
  with explicit `release` records so budgets never leak.
- **Per-domain budgets.** Kernel owners (`kernel:*`) use the kernel budget;
  UI owners (`ui:*`) use the UI budget. Full budgets queue requests (within
  `timeout_ms`) instead of disabling features.
- **Shared semantic-graph cache.** Heavy workers share one workload-leased
  `Arc<SemanticGraph>` per workspace generation (`graph_cache.rs`) instead
  of each indexing/caching a private copy. Resident graphs are admitted at a
  128 MiB accounting unit under the kernel budget; LRU eviction releases
  leases, in-flight queries pin entries, and recorded inotify deltas refresh
  unpinned graphs in place.
- **UI lazy, lease-gated panels.** Hidden dock panels are hosts until first
  use; materialising one acquires a `ui:panel` lease from the UI budget.
  Idle hidden panels are LRU-evictable (unloaded and released); visible
  panels are never evicted. Window backdrops acquire a `ui:backdrop` lease.
  The measured full smoke run dropped from **161.4 MiB** to **135.3 MiB**
  UI `VmRSS` at the unchanged 160 MiB F6 ceiling, with every functional gate
  passing.
- **RPC/CLI:** `workload_status` and `workload_ledger` (Tier 0),
  `workload_allocate` and `workload_release` (Tier 2, audited, blocked by
  the kill switch); `wright-kerneld workload status|ledger|allocate|release`.
  `workload_status` reports replica health, ledger head/seq, chain validity,
  domain budgets and graph-cache hit/miss/eviction/refresh counters.
  Journals default to `$XDG_DATA_HOME/wright-sde/workload-ledger` (isolated
  sockets use `<socket>.workload-ledger`; override with
  `WRIGHT_SDE_WORKLOAD_LEDGER_DIR`). Full design:
  [`docs/WORKLOAD-INTERCONNECT.md`](docs/WORKLOAD-INTERCONNECT.md).

Where profiles are stored and changed:

- **Settings panel:** `Effort -> Effort Profile` (schema-driven
  `effort.profile`).
- **View menu:** `View -> Effort Profile -> Micro ... Extreme, Titan`.
- **Status bar:** shows `Effort: <Profile>` with the description and the
  unchanged-safety-ceiling note in its tooltip.
- **CLI:** `wright-kerneld effort status [--json]` and
  `wright-kerneld effort set <micro|meso|macro|hyper|frontier|extreme|titan> [--json]`.
- **RPC:** `effort_status` (Tier 0, read-only) and `effort_set_profile`
  (Tier 3, operator-only, audited like other mutations and excluded from the
  MCP bridge allowlist so agents cannot change the operator's preference).
- **Returned layout:** `effort_status` reports `knobs`, `worker_layout`
  (active fast/heavy worker and queue counts), `boot_profile` and
  `worker_topology_restart_required`.
- **Persistence:** `$XDG_CONFIG_HOME/wright-sde/effort-profile` (a plain
  lowercase profile name, `0600`, written atomically via temp file + rename),
  falling back to `$HOME/.config/wright-sde/effort-profile`. Override with
  `WRIGHT_EFFORT_PROFILE_FILE`. Daemons on custom or isolated sockets use
  `<socket>.effort-profile` instead, so tests and sandboxes never read or
  write the operator's preference.
- **Fail-closed loading:** a missing, symlinked, oversized, unreadable or
  unknown profile file falls back to `Macro`.

---

## Capabilities

### Code intelligence and the editor

- **Syntax highlighting** for the tree-sitter grammars present in
  `data/grammars/` (the repository ships grammars for Rust, C/C++, Python,
  Bash, Fortran, Julia and more; missing grammars degrade to plain text).
- **Semantic graph** (`semantic.rs`): scans a workspace into `SymbolDef`
  and `RefSite` records, builds adjacency by symbol name and file, and
  answers N-hop proximity, find-references, FFI-crossing and AST-audit
  queries. The graph is cached per workspace (up to 8 roots at the default
  Macro Effort Profile; the cap scales with the selected profile) and is
  rebuilt when the file generation changes.
- **AST query engine** (`AstQueryEngine`): tree-sitter queries for symbol
  spans, diagnostics and premise checks; used by the Synth/Stage/AST panels.
- **Code intelligence panel** (Tier A): autocomplete, hover, peek, wave
  underlines and `Ctrl+.` quarantine quick-fix; **Tier B** is the LSP
  multiplexer (`lsp_mux.rs`), an air-gapped stdio bridge that spawns
  installed language servers only for workspaces the user trusts. Tier B
  covers completions, hover, go-to-definition and diagnostics when a request
  sets `use_lsp=true`; results merge with deterministic Tier A output and
  timeouts fall back cleanly without stalling Tier A.

### Workspace CRUD and version control

- **CRUD** (`crud.rs`): transactional create/rename/delete with optimistic
  concurrency (`etag`/generation checks), trash/restore, and a write-ahead
  intent log; refused for secret paths, symlinks, hardlinks and special
  files.
- **WrightVCS** (`vcs.rs`, `vcs_bridge.rs`): content-addressed snapshots,
  Merkle-AST trees, diffs, commits, restore/merge, and Git import/export.
  Git operations use `libgit2`; the VCS never shells out to `git`.
- **Swarm VCS** (`swarm_vcs.rs`): 10-actor overlays with N-way structural
  auto-merge of AST edits.
- **Search** (`workspace_scan.rs` / `semantic.rs`): bounded workspace search
  with ignore rules, binary skipping, secret filtering and optional regex.

### Terminal, jobs and debugger

- **PTY job supervisor** (`supervisor.rs`): bounded process groups with
  PTY ring buffers, interrupt/kill/cancel, shell profiles, and a
  persistent terminal session that survives reconnects.
- **Job tools**: `job_spawn`, `job_read`, `job_write`, `job_resize`,
  `job_cancel`, `job_interrupt`, `job_diagnostics`, plus shell profiles
  (`bash`, `zsh`, `sh`, `fish`, ... found on `PATH`).
- **Debugger** (`debugger.rs`): GDB/MI3 session with breakpoints, stepping,
  registers, variables and console output.
- **Git workbench** (`git_workbench.rs`): offline status, hunks, branches,
  log graph, blame, search and replace; hardened against malicious config
  hooks and `fsmonitor` execution.

### CI/CD, artifacts, policy and compliance

- **CI/CD** (`cicd.rs`): air-gapped topological DAG executor with stages,
  premise gates, provenance, rollback and sealed run receipts. Runs also
  work headless (`wright-kerneld --ci-run <workspace>`).
- **Artifacts** (`artifacts.rs`): signed artifact heads, review/approval,
  revision editing and Tier 3 delete.
- **Policy matrix** (`policy_matrix.rs`): effective policy resolution over
  workspace/tool constraints; explains decisions without minting authority.
- **MDE policy** (`mde_policy.rs`): compliance proofs, rule changes,
  operator decisions and the sovereignty kill switch (armed state is
  latched into a filesystem marker; kill switch blocks mutating RPCs).
- **Compliance** (`compliance.rs`): compliance status, evidence packs and
  the audit head (exit codes distinguish FAIL / NOT_CONFIGURED).
- **Quorum** (`quorum.rs`): M-of-N quarantine approvals with role
  diversity.

### Workspace objects (notes, tasks, projects)

`workspace_objects.rs` is a unified local object model:

- **Objects**: `note`, `task`, `project` with stable IDs, per-kind status
  validation, priority 0-5, due dates (`YYYY-MM-DD`), optional project
  membership, assignee, tags and a canonical JSON properties object.
- **Links**: `[[target]]` / `[[target|label]]` wiki links parsed from
  bodies, plus explicit object/file/url links; file references are
  confined to the workspace and reject protected/symlink targets.
- **Backlinks** with incoming/outgoing/broken link reporting; **comments**;
  **search** across title, body, properties and tags with kind/status/tag/
  project filters and pagination.
- **Archive/restore**, OCC revisions (`expected_revision`), and
  **export/import** as Markdown + `data/objects.json` + linked attachments
  with a BLAKE3 manifest. Import verifies every listed file, merges in one
  transaction, rolls back on conflict and is idempotent; a 1,000-object
  round-trip fixture preserves 100% of links.
- The store is SQLite at `.wright/workspace_objects.db` (WAL,
  `synchronous=FULL`), opened defensively (triggers off, `trusted_schema`
  off, schema allowlist, dirfd checks).

### Signed extensions

The extension registry (`extensions.rs`, [`docs/EXTENSIONS.md`](docs/EXTENSIONS.md))
discovers permission-declared, ML-DSA-65-signed extensions under
`<workspace>/.wright/extensions/<id>/`:

- **Manifest** schema `wright-extension-manifest-v1` pins the entry's BLAKE3
  hash, declared permissions (`command`, `viewer`, `importer`, `exporter`)
  and relative executable entry; symlinked or escaping entries are refused.
- **Signing and trust:** `manifest.pem` + `manifest.sig` carry an ML-DSA-65
  signature over the canonical manifest digest (domain
  `wright-extension-manifest-v1`, signable with `wright-kerneld pq-sign`).
  Unsigned, tampered or unparseable extensions are refused; execution also
  requires the publisher fingerprint in the operator trust store
  (`trusted_publishers` or `$WRIGHT_EXTENSION_TRUSTED_PUBLISHERS`).
- **Runtime:** `extension_list` (Tier 0) reports status, fingerprint and
  permissions without executing code; `extension_run` (Tier 2, audited,
  kill-switch blocked) runs verified trusted entries in a new process group
  with a cleared environment, bounded output and a timeout. CLI:
  `wright-kerneld extension list|run`. A signed sample lives at
  `integrations/extensions/com.mallard.hello-viewer/`; disabling or removing
  an extension never touches workspace files.

### The OSS module family

The `oss_*` modules are local, deterministic operators on the host and
workspace, visible through the OSS panel and their RPCs: the sovereign
operator model and evolving desktop environment (`oss_adaptive_env`),
ecosystem intelligence snapshot (`oss_ecosystem`), fleet/OTA simulation
(`oss_fleet`), intent-native capability leases (`oss_intent_capability`),
the live local fabric snapshot (`oss_live_fabric`), OpenMetrics export
(`oss_metrics_export`), natural-language-intent compilation
(`oss_nls`, `oss_nls_v2_router`), the never-sleeping sentinel
(`oss_sentinel`), the multi-engine workflow orchestrator
(`oss_sovereign_workflow`), the Merkle state continuum / time travel
(`oss_state_continuum`), procfs/sysfs and cgroup v2 governor
(`oss_sys_governor`), substrate telemetry (`oss_telemetry_bridge`) and the
cgroup v2 compute-mesh orchestrator (`oss_compute_mesh`). Their
integration surfaces are read-only (immune posture, stream telemetry) or
explicitly credentialed (feeder), and the audit sentinel
(`oss_audit_sentinel`) is an anti-hallucination source auditor with a
tamper-evident receipt chain.

---

## `wright-kerneld` module map

81 modules are declared in `lib.rs` (84 `.rs` files in `src/` including
`lib.rs` and `main.rs`). Grouped by job:

- **Governance & policy:** `mde_policy.rs` (compliance proofs; rule
  additions, operator decisions and certificates ordered by one exclusive
  transaction), `policy_matrix.rs` (effective policy resolution - explains
  constraints, never mints authority), `rbac.rs` (actor identity,
  capability-tier RBAC and the keyed BLAKE3-MAC hash-chained audit ledger),
  `quorum.rs` (M-of-N quorum quarantine with role diversity),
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
  kinematic primitives from live host pressure), `workload_interconnect.rs`
  (three independent ledger replicas, 2-of-3 quorum, per-domain budgets),
  `graph_cache.rs` (workload-leased shared semantic-graph cache).
- **Runtime core:** `effort.rs` (free Effort Profiles Micro through Titan:
  profile table, strict parsing, fail-closed persistence and the
  performance-only knob set; safety ceilings are structurally outside the
  knob struct), `extensions.rs` (signed extension registry and confined
  runner), `supervisor.rs` (process supervision, PTY job ring,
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
- **Operator model & environment:** `oss_adaptive_env.rs`,
  `oss_ecosystem.rs`, `oss_fleet.rs`, `oss_intent_capability.rs`,
  `oss_live_fabric.rs`, `oss_metrics_export.rs`, `oss_nls.rs`,
  `oss_nls_v2_router.rs`, `oss_sentinel.rs`, `oss_sovereign_workflow.rs`,
  `oss_state_continuum.rs`, `oss_sys_governor.rs`, `oss_telemetry_bridge.rs`,
  `oss_compute_mesh.rs`.
- **Immune & external-system integration:** `oss_tensa_immune.rs`
  (read-only immune posture aggregation), `oss_konektika_feeder.rs`
  (sanctioned, credential-blocking ingest), `oss_konektika_native.rs`
  (native synthesis, health, governance, SSE bridge),
  `oss_konektika_stream_telemetry.rs` (read-only telemetry),
  `oss_saasdex_bridge.rs` (fixed-point ledger bridge),
  `oss_audit_sentinel.rs` (anti-hallucination source auditor with a
  tamper-evident receipt chain), `oss_wros_v2.rs` (signed handoff wire
  image, ML-DSA-65 packer and structural verifier).
- **Frontier studios & assurance:** `creative_suite.rs`,
  `cad_core.rs`, `compliance.rs`, `frontier_crypto_policy.rs`,
  `frontier_mils_policy.rs`, `frontier_ddil_maia.rs`,
  `frontier_audit_assurance.rs`, `frontier_cddrm.rs`,
  `frontier_cdr.rs`, `rapid_governance.rs`, `agent_providers.rs`.
- **Wire format:** `wire` (inside `lib.rs`): the framed message codec
  (`MsgValue` maps/arrays/scalars) shared by daemon, CLI and UI.

An up-to-date `tokei` summary and the exact module list can be regenerated
locally; the numbers above were verified on 2026-12-21.

---

## Frontier studios in detail

### Creative Studio (local NLE)

`ui/src/wright_creative_panel.{hpp,cpp}` + `crates/wright-kerneld/src/creative_suite.rs`.

- **Media ingest and derivation:** content-addressed ingest for video/audio
  (`mp4`, `mov`, `mkv`, `webm`, `avi`, `m4v`, `mp3`, `wav`, `flac`, `ogg`,
  `m4a`, `aac`, `opus`), ffprobe metadata, thumbnail/proxy generation, and
  FFmpeg waveform peak extraction.
- **Timeline editing:** video/audio tracks; add/move/split/delete clips;
  ripple delete; left/right trim handles and drag-to-move clips; click-to-
  seek playhead; undo/redo snapshots; markers on the timeline ruler.
- **Transitions and grades:** fade and directional slide transitions
  (`slide_left`, `slide_right`, `slide_up`, `slide_down`); filter rack
  (`none`, `grayscale`, `sepia`, `invert`, `high_contrast`, `cinematic`,
  `blur`); color grading (brightness, contrast, saturation, gamma, hue,
  temperature); opacity, fades and volume.
- **Audio DSP:** per-clip 3-band EQ, compressor, fades and volume; trim/
  fades/normalize audio tab; output formats `wav`, `mp3`, `flac`.
- **Captions:** timestamped caption CRUD with overlap/order validation,
  burned into renders through libass `subtitles` with bounded temp SRT.
- **Preview and render:** low-resolution composite preview; render presets
  `preview` / `balanced` / `high` (H.264/AAC, CPU-only two-thread graph)
  with content-addressed output and sealed receipt verification.
- **Image tab:** ImageMagick effects (`grayscale`, `sepia`, `invert`,
  `blur`, `resize`) with preview and bounded dimensions.

### 3D CAD Studio

`ui/src/wright_cad_panel.cpp` + `crates/wright-kerneld/src/cad_core.rs`.

- **Documents:** authenticated CAD documents (`cad_doc_create/load/save/
  list`) with snapshot hashes, sequence numbers, rename, and a 32-step
  authenticated undo/redo history.
- **Shapes:** box, cylinder, cone, sphere, torus, wedge, tube, capsule;
  sketch extrusion (`add_extrude`) and revolve (`add_revolve`).
- **Operations:** CSG booleans (union, difference, intersection; 4,096-
  triangle operand cap), transforms (translate/rotate/scale), duplicate,
  mirror X/Y/Z, linear patterns (2-128 instances), rename/recolor/delete.
- **Import (one format-agnostic path):** a file or an asset directory (e.g.
  a SketchUp OBJ export with its MTL and textures resolves to its single
  mesh); native OBJ, STL, PLY, OFF, glTF/GLB, FBX, DAE, 3DS, X, BLEND, and
  SketchUp `.skp` via the pure-Rust `openskp` parser. Source units are
  normalized to millimetres (explicit `source_units` wins; SketchUp OBJ
  headers are honoured; SKP is metres converted and rotated from Y-up to
  Z-up).
- **Export:** STL (ASCII and compact binary `stlb`), OBJ, PLY, OFF, glTF
  2.0 (per-body `COLOR_0` vertex colours), all bodies or selected bodies.
- **Drag and drop:** mesh files/asset directories dropped on the main
  window or CAD Studio import into the active document; other files open in
  the editor viewport.
- **World physics (`simulate`):** fixed-timestep semi-implicit Euler
  (force -> velocity -> ground contact -> position) with gravity levels
  (`earth`, `moon`, `mars`, `jupiter`, `zero`, or custom mm/s²), optional
  ground plane with restitution/friction, mass from volume x density; an
  `op_report` receipt (contacts, energy drift, max energy gain, max speed)
  and a fail-closed energy invariant.
- **Envelope:** up to 512 bodies, 200,000 triangles, 300,000 vertices and a
  2 MB document manifest; `cad_status` reports live limits.
- **Viewport:** native `Mesh3DSurface` with reference planes, origin axes,
  adaptive grid, orbit/wireframe/orthographic toggles, fit and camera
  presets; optional Manta CPU rasterizer through `libmanta_ecs.so`
  (fallback: native QPainter renderer).
- **World generation:** `generate_world` creates an authenticated world
  from a seed through the Manta procedural world bridge
  (`integrations/manta/wright_world.py`, overridable with
  `WRIGHT_MANTA_BRIDGE`), up to 180 bodies.
- **Measurement:** `cad_doc_measure` returns bounds, volume, surface area,
  per-body metrics, centroid and watertight status.

### Frontier Assurance panel

`ui/src/wright_frontier_panel.{hpp,cpp}` calls the kernel `frontier_status`
RPC and runs the native C++ governance controllers. It has a CDDRM
tabletop scenario selector and a structured report for six cores:

| Core | Source | What it checks |
|---|---|---|
| Crypto agility / CNSA 2.0 / CSfC | `frontier_crypto_policy.rs` | 27-suite registry, CNSA 2.0 approval counts, CBOM generation, current-stack gaps; POST/PCT, key/signature-size, dual-layer and negotiation validators |
| MILS / critical infrastructure | `frontier_mils_policy.rs` | BLP+Biba lattice MAC, IEC 62443 SL-4 zone/conduit, ARINC 653 schedule, covert-channel barrier, unidirectional data-diode, RTB cross-domain guard |
| DDIL / MAIA | `frontier_ddil_maia.rs` | BPv7 bundle, BPSec targets, EAT claims, custody/revocation epochs, CRDT delta, MAIA extension header, WCET bound, precision/overflow, conservation law, AIR/STARK descriptor, RTL lowering tag, capability/non-interference |
| Audit assurance / safety / supply chain | `frontier_audit_assurance.rs` | evidence-chain callback verification, PMU/RAPL gate, Lyapunov infinity-norm contraction, hardware attestation gate (TPM/DRTM/IOMMU/PCRs), zeroization plan, dual-rail consistency, constant-time evidence, CIP-010/015, DO-178C traceability and MC/DC, <5 µs WCET gate, in-toto/SLSA, TUF root, DDC build, reproducible build, formal/fuzz evidence |
| CDDRM | `frontier_cddrm.rs` | tabletop scenarios (`nominal`, `thermal`, `memory`, `storage`, `storage_corruption`, `journal`, `workspace`, `security`, `kernel_crash`, `sensor_unavailable`, `sensor_dropped`) with assessment class/severity/phase, RTO/RPO budgets, recovery steps and deterministic diagnostics |
| Rapid resource governance | `rapid_governance.rs` + `ui/src/wright_resource_governor.*`, `wright_test_time_scaling.*` | governor tick plan/checksum and lane caps; C++ RRG lane admission, pressure snapshot hysteresis/circuit breaker, TTS frame-pressure scale and budget |

Hardware-gated controls (TPM/DRTM/IOMMU/PCR evidence, PMU counters, CNSA 2.0
production ceremonies, physical RRG/TTS enforcement, sealed CDDRM
break-glass persistence) are reported as **gated/pending**, not
self-certified. `frontier_cdr.rs` remains compiled for compatibility.

### OpenCode ACP panel

`ui/src/wright_opencode_panel.cpp` launches the local `opencode acp`
JSON-RPC agent over stdio (no credentials are read or stored by the panel).
It negotiates `initialize`/`session/new`, streams `session/update` text and
tool events, exposes model/mode config options, and queues
`session/request_permission` requests for explicit operator approval. The
GUI resolves `opencode` from `PATH`, falling back to
`~/.opencode/bin/opencode`.

---

## Operator surfaces

### CLI (`wright-kerneld <command>`)

Global flags: `--socket <path>`, `--json`.

| Command | Purpose |
|---|---|
| `ping` | Liveness and version check over the socket |
| `vcs <init\|snapshot\|diff\|commit\|log\|restore\|merge\|git-export\|git-import\|attest\|reanchor\|reanchor-local>` | WrightVCS operations; `reanchor-local` runs without a daemon |
| `graph <index\|nhop\|refs>` | Query the semantic workspace graph |
| `premise check --path <file> --before <file> --after <file>` | Validate a patch against the premise rules |
| `effort status` | Show the active Effort Profile, its knobs and the safety-ceiling invariant |
| `effort set <profile>` | Set the operator Effort Profile (`micro`, `meso`, `macro`, `hyper`, `frontier`, `extreme`, `titan`) and persist it |
| `workload status\|ledger\|allocate\|release` | Inspect the replicated workload ledger, allocate/release workload leases |
| `extension list\|run` | List/verify signed workspace extensions or run a verified trusted extension |
| `enroll-principal --actor <id> --role <role> --tier <0..3>` | Enroll a signed local actor principal (`--secret-out` or `--ack-print-secret`) |
| `revoke-principal --principal-id <prn_...>` | Revoke a principal (through the daemon, or `--offline`) |
| `compliance status --workspace <dir>` | Evaluate compliance controls and audit head (exit codes distinguish FAIL / NOT_CONFIGURED) |
| `compliance evidence-pack --workspace <dir> --confirm` | Produce a bounded evidence-pack artifact |
| `pq-sign --input <file> --domain <domain>` | ML-DSA-65 sign an artifact with detached envelope output |
| `pq-verify --input <file> --domain <domain> --root <hex> --signature <hex> --public-pem <file>` | Fail-closed ML-DSA-65 signature verification |
| `help` / `--help` | Usage |

Daemon flags (no subcommand): `--index-only`, `--reindex`, `--once`,
`--socket <path>`, `--db <path>`, `--shm <name>`, `--ci-run <workspace>`
(`--spec <id>`, `--deploy`), `--provision-workspace <dir>`,
`--provision-audit-log`, `--provision-machine-anchor`,
`--migrate-legacy-audit-log`.

### Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `XDG_RUNTIME_DIR` | kernel, UI, MCP bridge | Location of the control socket (`wright-sde.sock`); defaults to `/run/user/<uid>` |
| `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME` | kernel, UI | Base directories for state, audit journal, vault and settings |
| `WRIGHT_SDE_DATA_DIR` | kernel, scripts | Override the `data/` directory (grammars, premise rules, capability data) |
| `WRIGHT_SDE_DB_PATH` | kernel | Override the capability database path |
| `WRIGHT_SDE_PREMISE_PATH` | kernel | Override the premise-rules path |
| `WRIGHT_SDE_VAULT_PATH` | kernel | Override the credential vault path |
| `WRIGHT_EFFORT_PROFILE_FILE` | kernel | Override the persisted Effort Profile file (default `$XDG_CONFIG_HOME/wright-sde/effort-profile`; isolated sockets use `<socket>.effort-profile`) |
| `WRIGHT_SDE_WORKLOAD_LEDGER_DIR` | kernel | Override the workload-ledger replica directory (default `$XDG_DATA_HOME/wright-sde/workload-ledger`; isolated sockets use `<socket>.workload-ledger`) |
| `WRIGHT_GRAMMAR_DIRS` | kernel | Colon-separated grammar search directories (prefixing runtime executable/CWD/XDG data dirs) |
| `WRIGHT_SDE_REPO_ROOT`, `WRIGHT_REPO_ROOT` | kernel, UI smoke | Runtime checkout root for grammar/data discovery and the real-repo smoke gate (no operator home path is compiled in) |
| `WRIGHT_WORKLOAD_REPLICA_BIN` | kernel tests | Override the `wright-kerneld` binary used for child replica integration tests |
| `WRIGHT_EXTENSION_TRUSTED_PUBLISHERS` | kernel | Colon-separated trusted extension publisher fingerprints (adds to workspace/XDG trust files) |
| `WRIGHT_OSS_SESSION_LAUNCHER`, `WRIGHT_OSS_ROOT`, `WRIGHT_OSS_ELF` | UI | Resolve the nested OSS session launcher, OSS checkout root and bare-metal kernel ELF |
| `WRIGHT_SESSION_TOKEN` | CLI, clients | Session token for privileged RPCs |
| `WRIGHT_ENABLE_AGENTS` | kernel | Enables the agent surface (the UI sets it for its own spawned test daemons) |
| `WRIGHT_MANTA_BRIDGE` | kernel (CAD) | Override the Manta world-bridge script; default is `<workspace>/integrations/manta/wright_world.py` |
| `WRIGHT_MANTA_ECS_LIB` | UI (CAD) | Override the Manta ECS rasterizer library path |
| `WRIGHT_TARGET_FPS` | UI | Target frame rate cap |
| `WRIGHT_DISABLE_MCP_AUTOCONFIG` | UI | Skip the plan-only MCP autoconfig check on launch |
| `WRIGHT_SMOKE_MEM_TRACE` | UI smoke | Print per-phase memory trace (`MEMTRACE`/`MEMSNAP`/`MEMMAP` lines) |
| `WRIGHT_SMOKE_SKIP` | UI smoke | Suppress named smoke assertions (reported as SKIP, never PASS) |
| `WRIGHT_MCP_PROFILE` | MCP bridge | `readonly` (default), `worker`, or `elevated` |
| `WRIGHT_MCP_WORKSPACE`, `WRIGHT_MCP_WORKSPACE_ALLOWLIST` | MCP bridge | Startup workspace and additional allowed workspace roots |
| `WRIGHT_MCP_ALLOW_SHELL` | MCP bridge | `1` enables shell-mode commands (still policy-checked) |
| `WRIGHT_MCP_TOKEN_FILE` | MCP bridge | Pre-minted `0600` session token file (alternative to the socket token) |
| `WRIGHT_MCP_DENIAL_LOG`, `WRIGHT_MCP_TIMEOUT_S` | MCP bridge | Denial log path and RPC timeout seconds (default 120) |
| `WRIGHT_SOCKET`, `WRIGHT_WORKSPACE_ROOT` | MCP bridge | Alternate socket and workspace environment |
| `WRIGHT_MEM_AUDIT_WORKSPACE` | Rust memory test | Workspace to index for the semantic-graph memory audit |
| `WRIGHT_SKP_SAMPLE`, `WRIGHT_OBJ_SAMPLE` | CAD tests | External sample files for the opt-in CAD import tests |

(Truncated table: the kernel and UI also read `HOME`, `PATH`, `SHELL`,
`USER`, `DISPLAY`, `WAYLAND_DISPLAY`, `QT_QPA_PLATFORM` for standard
operating-system behavior.)

### Operator UI (Qt6)

`wright-ui` is a single native Qt6 Widgets application:

- **Workspace:** Explorer, AST Symbols, Search, Git, Debug, editor surfaces
  (code, Markdown, sanitized offline HTML sandbox, PDF, Image, SVG,
  JSON/TOML/CSV data, ELF64 binary, 3D mesh), terminal/PTY, inspector,
  system probe.
- **Delivery:** CI/CD pipeline studio, sealed Artifacts plane, Policy-as-Data
  overrides, Tools capability inventory, OSS mission deck.
- **Windows:** OpenCode (ACP), Creative Studio, 3D CAD Studio, Frontier
  Assurance, Agents (provider vault chat), Swarm deck, Compliance, Settings.
- **View/Chrome:** bundled backdrops/fonts, command palette, layout presets,
  live status telemetry (SHM transport, IPC latency, FFI count, air-gap and
  tier state).

The UI builds its own fonts, icons and dark palette and does not depend on
the desktop environment's theme for its look; the content of every panel is
data from the kernel.

### Session toolbox (`oss-session/`)

14 standalone, stdlib-first operator tools plus their pytest suites:

- `wright_oss_cli.py` - unified operator CLI (inventory, probes, reports).
- `wright_oss_doctor.py` - ecosystem health diagnostics.
- `wright_oss_preflight_audit.py` - fail-closed static verifier before
  integration or release.
- `wright_oss_sovereignty_gate.py` - fail-closed enforcement of the seven
  sovereignty invariants.
- `wright_oss_manifest.py` - artifact attestation manifest.
- `wright_oss_chain_verify.py` - hash-chain audit verifier.
- `wright_oss_drift_sentinel.py` - read-only cryptographic drift sentinel.
- `wright_oss_bench.py` - UDS/IPC and ecosystem latency benchmarks.
- `wright_oss_paradigm_bench.py` / `wright_oss_paradigm_demo.py` -
  paradigm attestation and showcase.
- `wright_oss_immune_probe.py` - read-only immune posture sweep.
- `wright_oss_konektika_probe.py` - native governance probe.
- `wright_oss_bound_probe.py` - BOUND tool-gateway probe.
- `wright_oss_ui_audit.py` - Qt6 UI consistency and decoupling auditor.

Session packaging: `launch_nested_oss_session.sh` (isolated nested KWin
session under a cgroup scope), `Containerfile` + `build_podman_oss.sh`
(rootless Podman image), `install_desktop_entry.sh` (XDG desktop entries),
`smoke_nested_wayland.sh`, `verify_oss_session.sh`, and `maia_examples/`.

---

## Agent surfaces and the MCP bridge

### Agent chat and the credential vault

The **Agents** panel is provider-agnostic. It lists the presets from
`agent_providers.rs` - OpenAI, Anthropic, Google Gemini, OpenRouter, Groq,
DeepSeek, xAI, Mistral, local Ollama and llama-server, plus a custom
OpenAI-compatible endpoint - and the operator supplies their own credential
(API key, pasted OAuth token, or an arbitrary header pair). Model ids are
discovered from the provider's own model-list endpoint and chat streams over
SSE in the provider's dialect.

Credentials are never stored in plaintext. The daemon owns an encrypted
vault at `$XDG_CONFIG_HOME/wright-sde/credentials.vault` (`0600` inside a
`0700` directory), sealed with a scrypt-derived key and AES-256-GCM. The
passphrase is never written anywhere; in-memory secrets are zeroized on
lock. Secrets are released only over the peer-credential-checked local
socket to a caller holding the Tier 3 `agent_provider_get_credential` grant.

Vault RPC family: `agent_providers_list`, `agent_vault_status`,
`agent_vault_unlock`, `agent_vault_lock`, `agent_provider_set_credential`,
`agent_provider_clear_credential`, `agent_provider_get_credential`.

### Wright Super-Agent MCP bridge (consent-gated local agent attach)

`scripts/wright_mcp_server.py` is a stdlib-only MCP server over stdio with
**297 tools**: the 283 allowlisted kernel RPCs as `wright_<method>` tools,
plus ergonomic helpers (`wright_set_workspace`, `wright_read_file`,
`wright_write_file`, `wright_update_file`, `wright_search_workspace`,
`wright_run_command`, `wright_health`, `wright_rpc`,
`wright_bridge_status`, `wright_list_rpc_methods`,
`wright_super_agent_guide`, and aliases) and server instructions.

- **Profiles:** `WRIGHT_MCP_PROFILE` selects the least-privilege session
  the bridge mints: `readonly` (default; ReadOnlyObserver, Tier 0 - generic
  `wright_rpc` is limited to the 121 read-only inspection methods), `worker`
  (VerifierNode, Tier 2), or `elevated` (HumanOperator, Tier 3). Invalid
  values fail closed at startup.
- **Authentication:** the bridge reads `<socket>.token` in memory (regular
  file, own UID, `0600`), exchanges it for a scoped revocable session via
  `rde_session_open`, then discards it; `rde_session_open` is not in the
  tool allowlist. Alternatively set `WRIGHT_MCP_TOKEN_FILE` to a pre-minted
  `0600` session token file.
- **Confinement:** workspace roots are confined to the startup workspace
  plus `WRIGHT_MCP_WORKSPACE_ALLOWLIST` entries; `/`, `/proc`, `/sys`,
  `$HOME`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker` and other
  sensitive roots are refused in the bridge and in the kernel
  `workspace_scan` check.
- **Command policy:** destructive, privileged, network and shell-wrapper
  executables and force-push are rejected; shell execution is off unless
  `WRIGHT_MCP_ALLOW_SHELL=1`.
- **Data provenance:** workspace-content results carry
  `content_trust: "untrusted-workspace-data"`; tokens and secret-like
  values are redacted from responses and denial logs. Denials append
  redacted JSONL receipts to
  `~/.local/state/wright-sde/mcp-policy-denials.jsonl`.
- **Excluded RPCs:** credential-vault, principal-enrollment, kill-switch
  and test RPCs are not exposed; all calls remain subject to kernel RBAC,
  workspace confinement, premise gates and the audit journal.
- **Consent-gated autoconfig:** `scripts/wright_mcp_autoconfig.py` detects
  installed agent CLIs and, only with explicit consent (`--yes` or an
  interactive `y`), registers the bridge through each agent's own CLI. The
  UI only runs it in plan-only (`--quiet`) mode on launch. Registration
  pins the server script's SHA-256 and profile in
  `~/.local/share/wright-sde/mcp-autoconfig.json` (`0600`);
  `python3 scripts/wright_mcp_autoconfig.py --check` reports hash drift and
  attachment state.

### Hierarchical Mega-Swarm

`mega_swarm_create` (bounded run with `max_depth` and `max_workers`),
`mega_swarm_delegate` (recursive subtasks with role, mission, disjoint
`file_scope` and dependencies), `mega_swarm_claim`, `mega_swarm_complete`,
`mega_swarm_status`, `mega_swarm_list`, `mega_swarm_cancel`. A Frontier
Agent creates and delegates; delegates can delegate deeper up to the run's
depth and worker ceilings; completed children bubble their parent task back
to `PENDING` for synthesis; claims are deterministic (depth-first nested
branches, task-id tie-break) and every transition is audited.

---

## Security model

- **Scoped cryptography:** ML-DSA-65 detached signatures for release
  artifacts and audit checkpoints, X25519MLKEM768 + ML-DSA-65 on opt-in
  mesh TLS 1.3 peering, BLAKE3 for content addressing and chain hashes.
  This is not a claim that every subsystem or stored file is post-quantum
  encrypted.
- **Fail-closed gates:** the sovereignty gate and preflight audit reject
  before work starts; secret-bearing data is blocked at the workspace
  boundary; workspace roots must be bounded.
- **Audit trail:** keyed hash-chained audit journal with local witness and
  rollback detection; no telemetry, analytics, update checks or crash
  reporting by default (`docs/EGRESS.md`).
- **Least privilege at the boundary:** local Unix-domain sockets under the
  operator's runtime directory, peer-credential checks, `0600` token files,
  encrypted credential vault, capability masks on VM payloads.
- **Tiered authority:** unauthenticated requests are denied by default;
  allow/deny decisions are appended to the keyed audit chain. See
  [`docs/RBAC-MATRIX.md`](docs/RBAC-MATRIX.md) for the local role matrix,
  MCP profiles and the hosted-account controls that are planned, not
  implemented.
- **Agent surface:** the MCP bridge defaults to `readonly`, mints scoped
  sessions instead of using the bootstrap token, restricts executables,
  confines workspace roots, marks workspace content as untrusted and logs
  denials. Autoconfig changes agent configuration only with explicit
  consent.
- **Rich content:** the HTML preview strips active elements (`script`,
  `iframe`, `object`, `embed`, `svg`, `style`, form controls), event-handler
  attributes, dangerous URI schemes (`javascript:`, `data:`, `file:`,
  remote `http(s):`) and CSS `url()`/`@import` loads before rendering in an
  air-gapped `QTextBrowser`.

### Known limits (be honest about them)

- The product is a single-operator local tool; there is no hosted
  multi-tenant service, no SSO/SCIM and no cloud sync.
- Symmetric keys (host KEK, vault passphrase) and the audit journal live on
  the same machine as the data they protect; host compromise defeats both.
  The sealed anchors detect tampering, not a fully compromised host.
- The audit journal is append-only and head-anchored, but there is no
  offline notarization service.
- Model-backed features depend on local services being installed and
  running (`llama-server`, `ollama`, `opencode`); without them the
  environment remains fully functional but agent surfaces are inert.
- The UI enforces an idle memory budget (`VmRSS < 160 MiB`) in its smoke
  harness; when a build exceeds it the gate reports the measured value
  instead of passing.
- Frontier, Extreme and Titan intentionally trade latency and memory for
  precomputation: synchronous workspace graph indexing during
  `set_workspace_root` can outlast the default 3 s client timeout on large
  repositories, larger graph/buffer caches retain more kernel heap, and
  grammar preloading keeps every verified grammar shared library mapped.
  Lower profiles trade those savings for recomputation on demand. Extreme
  targets sustained heavy projects; Titan targets large workstations and
  extensive work. Each heavy worker owns an independent parser/AST/semantic
  graph cache, so higher worker counts multiply possible graph and buffer
  memory when multiple workers serve graph requests.
- Worker/queue layout changes apply on the next daemon start; cache slots and
  proactive precompute knobs apply live on profile change (`worker_topology_restart_required`
  reports the difference).

---

## Backup, verify and restore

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
  token files, `.ssh`/`.aws`/`.gnupg`/`.kube`/`.docker`), VCS/cache
  directories, symlinks and non-regular files by default.
- Optional client-side encryption with OpenSSL AES-256-CBC/PBKDF2 via
  `--passphrase-env VAR` (no passphrase on the command line; never stored).
- `verify` checks the manifest, every file hash and archive safety;
  `restore` refuses a non-empty target and publishes only after full
  verification.
- Safety regression tests live in `tests/safety/test_backup.py`.

---

## Testing and verification

There are four layers of tests, all runnable locally and offline:

```bash
# 1. Rust: kernel unit/integration tests
cargo test --workspace -j 2 -- --test-threads 2

# 2. Python safety suite (MCP bridge policy, autoconfig consent, backup)
python3 -m unittest discover -s tests/safety -v

# 3. Python toolbox suites
cd oss-session && python3 -m pytest -q

# 4. Full gate: version, safety, Rust tests, clippy, UI smoke, dogfood CI
./scripts/ci_gate.sh
```

- **Rust tests** cover every kernel module (thousands of assertions):
  ledger/policy/RBAC hashing, workspace objects, CAD, creative suite,
  semantic graph, Effort Profiles (parse/knobs/persistence/safety ceiling),
  confinement, CI/CD, PQ, etc. Integration tests in
  `crates/wright-kerneld/tests/` cover cross-engine determinism and
  air-gap contracts. A dedicated
  [`memory_audit.rs`](crates/wright-kerneld/tests/memory_audit.rs) test
  measures the semantic-graph heap footprint with a counting allocator.
- **Qt test binaries** (built alongside the UI): `wright-ipc-test`,
  `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test`,
  `wright-opencode-test`, `wright-resource-governor-test`,
  `wright-test-time-scaling-test`.
- **The UI smoke harness** (`./build/wright-ui --smoke-test`) runs the
  functional gates F1-F23 plus H3/H5 against an isolated sandbox socket:
  editors, semantic graph, debugger, terminal, pipeline, surfaces,
  platform, swarm, RBAC, PQ TLS, OSS and compliance. It enforces budgets
  (SHM p50 < 10 µs, idle CPU ticks zero, UI `VmRSS < 160 MiB`) and prints
  full measurements on every run. `WRIGHT_SMOKE_MEM_TRACE=1` adds
  per-phase memory traces and mapping dumps.
- **The memory audit script** (`scripts/wright_mem_audit.py`) is a
  full-stack steady-state audit: it starts a UI+kernel pair on an isolated
  socket, samples both processes and categorizes every mapping:

  ```bash
  python3 scripts/wright_mem_audit.py --workspace /home/kira0/wright-sde \
      --json /tmp/mem_audit.json --check
  ```
- **The Effort Profile audit script** (`scripts/wright_effort_audit.py`)
  starts one isolated daemon per profile, opens a workspace, and records
  startup RSS, workspace-open time and RSS, peak VmHWM, and first/second
  semantic-graph query boundaries:

  ```bash
  python3 scripts/wright_effort_audit.py \
      --workspace /home/kira0/wright-sde \
      --json /tmp/opencode/effort-profile-audit.json
  ```
- **Catastrophe harness** (`tests/catastrophe/`): permanent regression
  seeds and matrix-consistency checks for destructive scenarios.

`scripts/ci_gate.sh` runs the gate serially and leaves verbatim receipts
plus a JSON summary under `~/.local/share/wright-sde/ci_receipts/`.

---

## Build, dependencies, run

### System dependencies

`wright-kerneld`'s build script verifies these via `pkg-config` at compile
time and fails with the exact missing package:

| Dependency | Minimum | Used for |
|---|---|---|
| `liburing` | 2.0 | io_uring async I/O |
| `tree-sitter` | 0.22 | Incremental parsing arena |
| `libblake3` | 1.5 | Content addressing, chain hashes |
| `libzstd` | 1.5 | Compressed artifacts |
| `libgit2` | 1.7 | Git import/export bridge |
| `openssl` | 3.5 | ML-DSA-65, PQ TLS 1.3 |
| `lld` | - | Linker (`.cargo/config.toml` passes `-fuse-ld=lld`) |
| `sqlite3` | - | Workspace stores |
| `tree-sitter` language grammars | - | `data/grammars/` (cpp, rust, python, bash, fortran, julia, ...) |
| `ffmpeg`, `ffprobe`, `assimp`, `magick` (ImageMagick) | - | Optional Creative/CAD features; health is reported by `creative_status` / `cad_status` |

The Qt6 UI needs CMake >= 3.24, Ninja or Make, and Qt6 >= 6.12 (Core, Gui,
Widgets, Network, Sql; Svg, Pdf, Multimedia/MultimediaWidgets are optional -
when Multimedia is present, the Creative QMime preview transport is
enabled via `WRIGHT_HAS_QT_MULTIMEDIA`).

### Build

```bash
cargo build --release -j 2                     # daemon -> target/release/wright-kerneld
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2                       # operator UI -> build/wright-ui
```

On the reference workstation (CPU-only i5-10210U, 23 GiB), build
parallelism is capped at `-j 2`. To offload artifacts to the data disk:

```bash
CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo build --release -j 2
```

### Running a session

```bash
cargo run --release -j 2                      # 1. daemon (serves the UDS)
./build/wright-ui                             # 2. operator UI (connects/spawns)
cargo run --release -- ping                   # 3. or drive it from the CLI
```

Both UI and CLI resolve the same socket: `$XDG_RUNTIME_DIR/wright-sde.sock`
unless `--socket` says otherwise. Starting the UI when no daemon is running
spawns one for the socket.

---

## CI/CD and releases

- `.github/workflows/frontier-ci.yml` runs the same gate on a self-hosted
  runner (it verifies the six system libraries first and fails with the
  exact missing package).
- `release.yml` runs on `v*` tags: the tag must match `VERSION`; it runs
  the gate, builds release binaries, packages a deterministic tarball with
  `SHA256SUMS` and `provenance.json`, verifies the bundle and publishes the
  GitHub Release.
- `.github/workflows/codeql.yml` runs CodeQL for actions, C/C++, Python and
  Rust.

### Provenance and releases

`VERSION` carries the release line (`4.1.0`) and is enforced against the
workspace manifest, crate manifest and `CMakeLists.txt` by the gate's first
stage. `scripts/build_release.py` produces a deterministic tarball (tracked
+ untracked-but-not-ignored files, runtime state excluded) with
`SHA256SUMS`, a Cargo.lock SBOM, commit/toolchain provenance, and detached
ML-DSA-65 signatures via `wright-kerneld pq-sign`.
`scripts/verify_release.py --require-signature` verifies the bundle, and
`scripts/reproducibility_check.py` compares two independent builds.

---

## Troubleshooting and FAQ

**The UI shows "Disconnected" and no daemon starts.**
Check that `wright-kerneld` is built at `target/release/wright-kerneld`,
that `$XDG_RUNTIME_DIR` is writable (0700), and that no other process owns
`wright-sde.sock`. The UI looks for the binary next to itself, in
`../cargo/release/`, then `PATH`. Start the daemon manually with `--socket
<path>` to see its stderr.

**`POLICY_BLOCKED` on an RPC.**
The method needs a higher RBAC tier than the current session, or the
sovereignty kill switch is armed, or the workspace root failed confinement.
The error message carries the specific reason; the audit journal records
the denial. Use `rde_session_open` with a sufficient role or the CLI with
the operator token (the UI handles this for its own session).

**`workspace_objects_status` says NOT_PROVISIONED.**
Run `workspace_provision` (Tier 3) for that workspace, or open it once
through the UI. Runtime RPCs never silently initialize sealed stores.

**The MCP bridge says a method is not allowlisted / profile-limited.**
The default `readonly` profile only allows the 121 read-only inspection
methods. Set `WRIGHT_MCP_PROFILE=worker` or `elevated` and restart the
bridge; the kernel RBAC still applies. Check `wright_bridge_status` for the
active profile and `~/.local/state/wright-sde/mcp-policy-denials.jsonl` for
denials.

**`wright_mcp_autoconfig.py --check` reports drift.**
The server script changed since registration; re-run the autoconfig with
explicit consent to re-pin its SHA-256.

**The smoke test fails F6 (`wright-ui VmRSS >= 160 MiB`).**
F6 now passes at ~135 MiB with lazy, workload-lease-gated panels and the
shared graph cache. If a regression reappears, enable
`WRIGHT_SMOKE_MEM_TRACE=1` for the per-phase memory trace and use
`scripts/wright_mem_audit.py` for a steady-state UI+kernel breakdown;
`workload_status` shows active UI/kernel leases and graph-cache counters.

**`cargo build` fails on a missing system library.**
Install the packages named in the error message (the build script reports
the exact `pkg-config` package).

**Platform is Wayland but the UI opens offscreen or fails.**
Set `QT_QPA_PLATFORM=wayland` (or `xcb` on X11) explicitly; in headless CI
the harness picks `offscreen` when no display is present.

**Can I run without any AI model?**
Yes. The kernel, UI, CLI, VCS, CI/CD, CAD, creative suite and all
verification gates are deterministic code. Agent chat, OpenCode and the MCP
bridge are optional surfaces that require the operator to supply a model
endpoint or agent CLI.

---

## Glossary

| Term | Meaning in Wright |
|---|---|
| **MDE / RDE / SDE** | Macro / Recursive / System Development Environment - the three eras of the product line (see *The name lineage*) |
| **Kernel / daemon** | `wright-kerneld`, the Rust process that owns state, policy and execution |
| **RPC** | A method call over the framed MessagePack protocol on the Unix socket |
| **Tier 0-3** | RBAC capability tiers: Observe, Propose, Execute, Commit |
| **Effort Profile** | Free operator preference (Micro, Meso, Macro, Hyper, Frontier, Extreme, Titan) controlling cache retention and proactive indexing/watcher/LSP/grammar precomputation; never a paid tier, permission or safety relaxation |
| **SHM arena** | Sealed shared-memory segment (memfd) for the low-latency transport path |
| **Session** | An authenticated, scoped, revocable capability token minted by `rde_session_open` |
| **Workspace** | A bounded directory opened by the operator; the unit of state, confinement and provisioning |
| **Sealed store** | A file/database whose integrity is anchored by a keyed hash or signature and verified on every read |
| **Frontier** | The assurance/verification family: crypto policy, MILS, DDIL/MAIA, audit assurance, CDDRM, rapid governance |
| **Mega-Swarm** | Hierarchical, bounded agent task delegation managed by the kernel |
| **MCP bridge** | `scripts/wright_mcp_server.py`, which exposes a filtered RPC surface to external MCP agents over stdio |
| **WrightVCS** | The content-addressed, Merkle-AST version control engine and its Git import/export bridge |
| **Premise gate** | The rule check that a patch must pass before it can be staged or applied |
| **Workspace objects** | Notes, tasks and projects with wiki links, backlinks, tags, comments, search, export/import |
| **OSS modules** | The `oss_*` deterministic operator/host engines (operator model, fleet, fabric, sentinel, workflow, compute mesh, ...) |
| **Creative Studio** | Local non-linear video/audio/image editing studio |
| **CAD Studio** | Local 3D CAD modeling, import/export, measurement and physics simulation studio |

---

## Repository layout

```text
crates/wright-kerneld/   Rust daemon (81 src files, 78 modules; module map above)
  src/                   daemon implementation
  tests/                 integration tests (determinism, memory audit, frontier e2e)
  build.rs               pkg-config verification of system dependencies
ui/                      Qt6 C++20 operator interface (44 cpp + 41 hpp)
  src/                   UI panels, surfaces, kernel client, tests
scripts/                 CI gate, release/verify/reproducibility, MCP bridge/autoconfig,
                         backup, memory audit, effort-profile audit, monograph compiler
oss-session/             Python session toolbox, pytest suites, launchers, examples
integrations/manta/      integrated Manta-Ray engine copy (world model, physics, ECS, renderer)
assets/                  Brand marks, backdrops, fonts, screenshots, video
contracts/               C ABI contracts (crypto, MILS, DDIL/MAIA, audit, CDDRM)
docs/                    RBAC matrix, EGRESS, ADRs, synthesis monograph, research, redteam,
                         swarm reports, motion film, harness contracts
tests/                   safety (MCP bridge, autoconfig, backup) and catastrophe harnesses
include/ data/           Shared headers, premise rules, grammars, default data
.github/                 CI/CD workflows and release automation
Cargo.toml Cargo.lock    Rust workspace
CMakeLists.txt           UI build (Qt6)
VERSION                  Release identity (4.1.0)
CHANGELOG.md             Narrative history derived from git
SECURITY.md              Security reporting and posture notes
```

---

## License

**Human-Use Public License 1.1, Draft 1 (HUPL 1.1)** by Marius Chua (Mallard
Company) - see [`LICENSE`](LICENSE) for the full terms (1,756 lines; 26
articles and Schedules A-E; identifier `LicenseRef-HUPL-1.1-draft.1`). The
author and adopter guide is in
[`docs/HUPL-1.1-ADOPTION.md`](docs/HUPL-1.1-ADOPTION.md) and the release
[`NOTICE`](NOTICE) (licensing contact, governing-law note and third-party
component boundary).

HUPL 1.1 is source-available. Eligible users may run, study, copy, modify and
redistribute the software under the included terms.

- **Ordinary customers** may use products from the listed companies without
  losing eligibility on that basis alone. Product use gives the supplier no
  rights to the project.
- **Complete exclusion** applies to the OpenAI, Alphabet/Google, Anthropic and
  NVIDIA groups, the other businesses defined in Article 5, and current
  insiders, shareholders and ambassadors. They receive no rights under HUPL,
  even for personal or unpaid use. You may not use the software for them.
- **Share ownership** includes any direct or beneficial holding, even a
  fraction of a share. Pooled-fund exposure alone, a past role alone or a
  family or household connection alone does not trigger the ban.
- **AI Use** requires prior written permission. Section 4.9 permits limited
  human-directed assistance under specific conditions. The exclusion always
  applies, including when a provider offers zero retention.
- **Commercial use** is available to qualifying SMEs. Other businesses need a
  commercial license unless the transition in section 8.10 applies. Eligible
  organisations of any size may use the software for general internal
  operations under sections 8.6-8.7.
- **Redistribution** requires the license, notices and attribution.
  Distributed covered derivatives must retain the applicable HUPL terms.
  Identify any modifications.

Read the full [`LICENSE`](LICENSE) for the conditions, exclusions and examples.
The license controls if this summary differs. This draft is source-available,
not OSI open source, and is not legal advice; have qualified counsel review
the terms for your jurisdiction before relying on them commercially.
