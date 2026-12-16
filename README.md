# Wright MDE

<p align="center">
  <img src="assets/mallard-logo.png" alt="Mallard Company" width="340">
</p>

<p align="center"><strong>Wright Macro Development Environment</strong> · v4.0.0</p>

Wright Macro Development Environment (MDE) v4.0.0 - the sovereign
development, operations and cognition environment of the Mallard Company
stack. It pairs a Rust kernel daemon (`wright-kerneld`), a Qt6 operator
interface and a Python session toolbox behind one policy and audit model.

## The journey: SDE -> RDE -> MDE

One environment, three eras - all visible in this repository's history:

- **Wright SDE** (v1.x - v2.0.0): the developer-environment era - native
  GDB/MI debugger, visual Git workbench, VT100 terminal grid, multi-cursor
  editing, workspace search/replace and custom keymaps.
- **Wright RDE** (v2.2.0 - v2.3.0, milestones M22/M23): the systems era -
  atomic surface lifecycle (open/close/force-kill), sovereign transactional
  CRUD with OCC and trash restore, a full-scale air-gapped CI/CD DAG engine
  with eventfd wake-up, a vertical control bus, a bare-metal hardware lease
  allocator, a 10-actor Swarm Merkle-AST WrightVCS and an isolated Ring-1
  co-processor.
- **Wright MDE** (v4.0.0): the macro-development era - everything as one
  governed environment: post-quantum security, the Maia language host,
  federation and policy, and the Frontier operator interface.

Each era kept the previous one's power and added a layer: tools, then
systems, then environment.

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

## Full lifecycle

```mermaid
flowchart TD
    subgraph BOOT["Boot"]
        FW[Firmware: SeaBIOS / UEFI] --> LD[Loader: Multiboot stub / stage1+2 / BOOTX64.EFI]
        LD --> LM[Long mode + 4 GiB identity map]
        LM --> BI[Bootinfo handoff<br/>E820 / cmdline / WROS module]
    end
    subgraph BRINGUP["Kernel bring-up"]
        BI --> PG[Paging init + self-test]
        PG --> HP[Heap arena<br/>reserved frames]
        HP --> AR[arch: GDT / TSS / IDT<br/>PIC / PIT 100 Hz / PS2]
        AR --> PT[PIT tick probe]
    end
    subgraph SUBSYS["Subsystems (11 suites)"]
        PT --> EB[Event bus + hash-chained ledger]
        EB --> R3[Ring-3 hardware isolation]
        R3 --> UN[Init units / procfs / governor / leases]
        UN --> VF[VFS + plant + shell]
        VF --> TG[TENSA guard / NII correlator]
        TG --> MA[Maia VM + live runtime / UI metrics]
    end
    subgraph BUNDLE["Secure boot gate"]
        BI --> WV{WROS v2 verify<br/>ML-DSA-65 + BLAKE3}
        WV -- accept --> PL[Ring-2 payload task<br/>Maia load + OTA health]
        WV -- reject --> RC[Recovery mode]
    end
    subgraph DESKTOP["Desktop lifecycle"]
        MA --> DE[fb init -> desktop init]
        PL --> DE
        DE --> WM[Maia WM slot<br/>focus / drag / resize / max]
        WM --> LOOP[100 Hz world tick<br/>~25 FPS render<br/>input drain]
        LOOP --> WM
    end
    subgraph BRIDGE["Sovereign bridge"]
        LOOP --> WB[WOSB COM2 client<br/>signed ops rotation]
        WB --> HB[Host bridge -> kerneld]
        HB --> AU[Audit chain append]
    end
    subgraph GOV["Governance"]
        AU --> PO[Policy / sovereignty gate]
        PO --> OP[Operator UI + receipts]
    end
    LOOP -- "halt / reboot" --> END([Shutdown or A/B OTA rollback])
```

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
| Session toolbox | `oss-session/` | Python 3 | Bridges, probes, preflight audits, benchmarks, doctor |
| Automation | `scripts/` | Python / shell | Release verification, artifact checks |
| CI/CD | `.github/` | YAML | Frontier CI/CD workflows |

## `wright-kerneld` module map (verified inventory)

- **Policy & federation:** `mde_policy.rs`, `mde_twin.rs`,
  `mde_federation.rs`, `workspace_customizations.rs`.
- **Kernel integration:** `oss_fleet.rs`, `oss_ecosystem.rs`,
  `oss_adaptive_env.rs`,
  `oss_metrics_export.rs`, `oss_intent_capability.rs`,
  `oss_state_continuum.rs`, `oss_cognitive_scheduler.rs`,
  `oss_compute_mesh.rs`, `oss_kinematics.rs`.
- **SEI interface:** `oss_konektika_feeder.rs` (credential-blocking
  ingest with quality gates), `oss_konektika_stream_telemetry.rs`.
- **Security & audit:** `integrity.rs`, `oss_audit_sentinel.rs`,
  `mesh_tls.rs`, `pq_shim.c` (post-quantum shim:
  ML-DSA-65 / X25519MLKEM768 via the system crypto backend).
- **Tooling:** `maia_compiler.rs` + `maia_ir.rs` (Maia front-end host),
  `lsp_mux.rs`, `debugger.rs`, `flight_recorder.rs`, `git_workbench.rs`,
  `artifacts.rs`, `cicd.rs`, `modalities.rs`, `crud.rs`, `supervisor.rs`,
  `cli.rs` (command surface; session auth via `WRIGHT_SESSION_TOKEN`).

## Session toolbox (`oss-session/`)

- `wright_oss_preflight_audit.py` - preflight checks before a session.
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
- **Fail-closed gates:** sovereignty gate and preflight audit reject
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
python3 oss-session/wright_oss_com2_bridge.py \
  --socket /run/user/1000/wright-oss-com2.sock   # 3. host-side bridge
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
