# Wright MDE

<p align="center">
  <img src="assets/mallard-logo.png" alt="Mallard Company" width="340">
</p>

<p align="center"><strong>Wright Macro Development Environment</strong> · v4.0.0</p>

Wright Macro Development Environment (MDE) v4.0.0 is the sovereign
development, operations and cognition environment of the Mallard Company
stack. It is not an editor with plugins bolted on: it is a governed system
in which a long-running Rust daemon owns policy and state, a Qt6 operator
surface renders it, and a Python toolbox performs field work - all behind
one audit model. Everything it does is recorded; nothing it does is
silently best-effort.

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

**Wright MDE (v4.0.0) — Macro Development Environment.**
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
    SDE["SDE<br/>System Development Environment<br/><i>an enhanced IDE experience with<br/>deterministic tooling systems,<br/>seamless and powerful logic -<br/>proving grounds</i>"]
    RDE["RDE<br/>Recursive Development Environment<br/><i>inter-user work<br/>on multiple fields</i>"]
    MDE["MDE<br/>Macro Development Environment<br/><i>all of that and so much more -<br/>built to handle scale</i>"]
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
    CLI[Operator CLI / UI launch] --> CFG[Config resolution<br/>explicit path > env > default]
    CFG --> SUP[Daemon supervisor]
    SUP --> MON[Monitor fleet<br/>process / ports / connections / filesystem /<br/>users / kernel / resources / logs / cloud edges]
    SUP --> SOC[Control socket server<br/>peer-credential gated]
    SUP --> WAL[WAL writer<br/>hash-chain verify on start<br/>append + retention]
    SUP --> SHM[SHM status writer]
    SUP --> PGS[PG sync<br/>deprecated - disabled by policy]
    SOC --> CMD[CLI commands<br/>status / monitors / tail / wal]
    MON --> SNAP[Monitor snapshots]
    WAL --> STATE[State + telemetry]
    SHM --> STATE
    SNAP --> STATE
    STATE --> UI[Qt6 operator UI<br/>Frontier widgets]
    STATE --> POLICY[Policy engine<br/>sovereignty gate]
    POLICY --> AUD[Audit chain]
    CMD --> AUD
    AUD --> RECEIPT[Receipts / manifests]
    SUP -- "SIGTERM" --> DOWN([Graceful shutdown])
```

The lifecycle in words: an operator starts the daemon (or the UI, which
talks to it). Configuration resolves in a fixed order - explicit path
first, then the environment variable, then the compiled default - so a
deployment can always be pinned. The supervisor then owns everything:
it spawns the monitor fleet, the control socket, the append-only WAL
writer (which verifies its hash chain before accepting a single new
entry and prunes only after a successful verification), the shared-memory
status writer, and the PostgreSQL sync loop, which is disabled by policy
on this deployment. Monitors feed snapshots into shared state; state
feeds both the operator UI and the policy engine; the policy engine and
every command line land in the audit chain, whose receipts are the
record of what happened. SIGTERM unwinds the supervisor gracefully.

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
| Daemon core | `crates/wright-kerneld/` | Rust (+ `pq_shim.c`) | Long-running supervisor: policy, federation, kernel integration, audit |
| Operator UI | `ui/` | C++20 / Qt6 | Live Frontier widgets, tools panels, event-bus inspector |
| Session toolbox | `oss-session/` | Python 3 | Probes, preflight audits, benchmarks, doctor |
| Automation | `scripts/` | Python / shell | Release verification, artifact checks |
| CI/CD | `.github/` | YAML | Frontier CI/CD workflows |

The daemon is the brain stem: every other component either reads its
state or asks it to act. The UI is a pure view-plus-intent surface - it
renders Frontier widgets (zero-poll live views of the event bus,
metrics, paradigms and workspaces) and sends intents back. The session
toolbox is the field kit: probes that ask live services what they think,
preflight audits that refuse to start a session in a bad state, benches
that keep performance honest.

## `wright-kerneld` module map (verified inventory)

- **Policy & federation:** `mde_policy.rs` (the policy engine that every
  action passes through), `mde_twin.rs` (digital twin of the deployment -
  a model of reality kept in step), `mde_federation.rs` (multi-node
  federation), `workspace_customizations.rs` (per-workspace settings).
- **Kernel integration:** `oss_fleet.rs` (the fleet model),
  `oss_ecosystem.rs` (component wiring), `oss_adaptive_env.rs` (adaptive
  environment profiles; the operator-model stream), `oss_metrics_export.rs`,
  `oss_intent_capability.rs` (intent -> capability mapping),
  `oss_state_continuum.rs`, `oss_cognitive_scheduler.rs`,
  `oss_compute_mesh.rs`, `oss_kinematics.rs`.
- **SEI interface:** `oss_konektika_feeder.rs` (credential-blocking
  ingest with quality gates), `oss_konektika_stream_telemetry.rs`.
- **Security & audit:** `integrity.rs` (artifact integrity),
  `oss_audit_sentinel.rs` (stub/secret sentinel), `mesh_tls.rs` (mesh
  transport security), `pq_shim.c` (post-quantum shim: ML-DSA-65 /
  X25519MLKEM768 via the system crypto backend).
- **Tooling:** `maia_compiler.rs` + `maia_ir.rs` (Maia front-end host),
  `lsp_mux.rs` (language-server multiplexing), `debugger.rs`,
  `flight_recorder.rs` (ring-buffer event capture), `git_workbench.rs`,
  `artifacts.rs`, `cicd.rs`, `modalities.rs`, `crud.rs`, `supervisor.rs`
  (process supervision), `cli.rs` (command surface; session auth via
  `WRIGHT_SESSION_TOKEN`).

## Session toolbox (`oss-session/`)

- `wright_oss_preflight_audit.py` - preflight checks before a session;
  refuses bad states instead of discovering them mid-work.
- `wright_oss_doctor.py` - environment diagnostics.
- `wright_oss_sovereignty_gate.py` - fail-closed sovereignty screening.
- `wright_oss_manifest.py` - artifact manifest handling.
- `wright_oss_konektika_probe.py`, `wright_oss_bound_probe.py`,
  `wright_oss_immune_probe.py` - live service probes.
- `wright_oss_paradigm_bench.py`, `wright_oss_paradigm_demo.py` - benches
  and demos.
- `tests/` - pytest suites for every tool.

## Security model

- **Post-quantum by default:** ML-DSA-65 signatures and X25519MLKEM768 key
  exchange on the wire; BLAKE3 for content addressing and chain hashes.
- **Fail-closed gates:** the sovereignty gate and preflight audit reject
  before work starts; secret-bearing data is blocked at the feeder.
- **Audit trail:** hash-chained event history; no cloud telemetry.
- **Least privilege at the boundary:** local sockets under the
  operator's runtime directory, peer-credential checks on control
  planes, capability masks on VM payloads.

## Build

Toolchain: Rust stable, CMake 3.20+, Qt6 (Widgets), Python 3.11+.
Reference machine caps: `-j 2`.

```bash
cargo build --release -j 2                     # daemon
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2                       # operator UI
```

## Test

```bash
cargo test -j 2
cd oss-session && python3 -m pytest -q
```

## Running a session

```bash
cargo run --release -- daemon          # 1. daemon
./build/ui/wright-ui                  # 2. operator UI
```

## Provenance and releases

`VERSION` carries the release line (`4.0.0`). Deployment artifacts are
tracked by SHA-256 manifests; `scripts/` holds the release verification
that checks deployed binaries against the source that built them.

## Repository layout

```text
crates/wright-kerneld/   Rust daemon (module map above)
ui/                      Qt6 C++ operator interface
oss-session/             Python session tools + pytest suites
scripts/                 Release / artifact automation
assets/                  Brand marks
include/ data/           Shared headers and data assets
.github/                 CI/CD workflows
Cargo.toml Cargo.lock     Rust workspace
CMakeLists.txt           UI build
VERSION                  Release line
```

## License

MIT - see `LICENSE`. Copyright (c) 2026 David Mallard.
