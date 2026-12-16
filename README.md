# Wright MDE

```text
 __      __    _       _   _
 \ \    / /   (_)     | | | |
  \ \  / /_ _ _  __ _| |_| |__
   \ \/ / _` | |/ _` | __| '_ \
    \  / (_| | | (_| | |_| | | |
     \/ \__,_|_|\__, |\__|_| |_|
                |___/  M D E  v4.0.0
```

Wright Meta Development Environment (MDE) v4.0.0 - the development,
operations and cognition environment for the Wright OSS stack. It pairs a
Rust kernel daemon (`wright-kerneld`), a Qt6 operator interface and a
Python session toolbox behind one policy and audit model.

The MDE is the workbench where the sovereign stack is built, observed and
governed: it hosts the Maia toolchain, talks to the bare-metal Wright OSS
kernels over the WOSB bridge, feeds the Konektika SEI, and keeps a
hash-chained record of what happened.

## How the pieces fit

```mermaid
flowchart LR
    subgraph Guest["Wright OSS guest (bare metal / QEMU)"]
        K[Kernel 32/64-bit]
        M[Maia VM + WM]
        S[Shell / desktop]
    end
    subgraph Host["Host machine"]
        B[oss-session<br/>WOSB COM2 bridge]
        KD[wright-kerneld<br/>Rust daemon]
        UI[Qt6 operator UI]
        SEI[Konektika SEI<br/>:8767]
    end
    K -- "int 0x80" --> M
    K --> S
    S -- "COM2 0x2F8<br/>WOSB1 frames" --> B
    B --> KD
    KD --> UI
    KD --> SEI
    KD -- "policy / intent" --> UI
```

## What each piece is

| Piece | Plain-language explanation |
|---|---|
| **wright-kerneld** | The always-on Rust daemon. It owns policy, supervises the stack, integrates with the OSS kernels and the Konektika SEI, and keeps the audit trail. Everything else talks to it or through it. |
| **WOSB** | "Wright OSS Sovereign Bridge": a signed, framed serial protocol over COM2. The guest kernel and a host agent exchange capability-checked requests (`PING`, `IMMUNE_STATUS`, `MESH_STATUS`, `SEI_TELEMETRY`, ...) with BLAKE3 MACs and strictly increasing sequence numbers. No network needed - it is a wire, not a cloud. |
| **WROS** | "Wright OSS signed bundle": the boot artifact format. ML-DSA-65 post-quantum signature plus BLAKE3 hashes; the kernel refuses to run anything unsigned. |
| **Maia** | The Wright systems language and VM. The desktop window manager itself is a Maia program driving capability-gated host calls. |
| **Frontier widgets** | The Qt6 widget suite in `ui/`: zero-poll live views of the event bus, metrics, paradigms and workspaces. |
| **Sovereignty gate** | A fail-closed screen that rejects a session or request before work starts when it would cross a sovereignty boundary. |
| **Audit sentinel** | Scans for stubs and credential-bearing content so neither enters the tree silently. |

## The WOSB conversation

```mermaid
sequenceDiagram
    participant G as Guest kernel
    participant H as Host bridge
    participant D as wright-kerneld
    G->>H: WOSB1 REQ <seq> PING 00000000 payload <mac16>
    H-->>G: WOSB1 RSP <seq> OK HOST payload <mac16>
    G->>H: WOSB1 REQ <seq> IMMUNE_STATUS 00000000 - <mac16>
    H-->>G: WOSB1 RSP <seq> OK TENSA - <mac16>
    H->>D: verified events
    D->>D: audit chain append
```

Both directions MAC every frame; a tampered byte is rejected, a
replayed sequence is refused, and a silent host is a timeout the guest
survives.

## Architecture

| Layer | Path | Language | Role |
|---|---|---|---|
| Daemon core | `crates/wright-kerneld/` | Rust (+ `pq_shim.c`) | Long-running supervisor: policy, federation, OSS integration, audit |
| Operator UI | `ui/` | C++20 / Qt6 | Live Frontier widgets, tools panels, event-bus inspector |
| Session toolbox | `oss-session/` | Python 3 | Bridges, probes, preflight audits, benchmarks, doctor |
| Automation | `scripts/` | Python / shell | Release verification, artifact checks |
| CI/CD | `.github/` | YAML | Frontier CI/CD workflows |

## `wright-kerneld` module map (verified inventory)

- **Liveries & policy:** `mde_policy.rs` (the policy engine), `mde_twin.rs`
  (digital twin of the deployment), `mde_federation.rs` (multi-node
  federation), `workspace_customizations.rs`.
- **Wright OSS integration:** `oss_fleet.rs` (fleet model), `oss_ecosystem.rs`,
  `oss_vm_bridge.rs` (WOSB v1 COM2 engine), `oss_adaptive_env.rs`
  (adaptive environment profiles, operator-model stream), `oss_metrics_export.rs`,
  `oss_intent_capability.rs` (intent -> capability mapping),
  `oss_state_continuum.rs`, `oss_cognitive_scheduler.rs`, `oss_compute_mesh.rs`,
  `oss_kinematics.rs`.
- **Konektika SEI:** `oss_konektika_feeder.rs` (credential-blocking ingest
  with quality gates), `oss_konektika_stream_telemetry.rs`.
- **Security & audit:** `integrity.rs`, `oss_audit_sentinel.rs` (stub/secret
  sentinel), `mesh_tls.rs`, `pq_shim.c` (post-quantum shim: ML-DSA-65 /
  X25519MLKEM768 via the system crypto backend).
- **Tooling:** `maia_compiler.rs` + `maia_ir.rs` (Maia front-end host),
  `lsp_mux.rs`, `debugger.rs`, `flight_recorder.rs`, `git_workbench.rs`,
  `artifacts.rs`, `cicd.rs`, `modalities.rs`, `crud.rs`, `supervisor.rs`,
  `cli.rs` (command surface; session auth via `WRIGHT_SESSION_TOKEN`).

## `oss-session` tools (verified inventory)

- `wright_oss_com2_bridge.py` - Dialect-A host reference for the WOSB v1
  COM2 protocol (self-test; `--socket` path).
- `wright_oss_preflight_audit.py` - preflight checks before a session.
- `wright_oss_doctor.py` - environment diagnostics.
- `wright_oss_sovereignty_gate.py` - sovereignty screening gate.
- `wright_oss_manifest.py` - artifact manifest handling.
- `wright_oss_konektika_probe.py`, `wright_oss_bound_probe.py`,
  `wright_oss_immune_probe.py` - live service probes.
- `wright_oss_paradigm_bench.py`, `wright_oss_paradigm_demo.py` -
  paradigm benchmarks and demos.
- `tests/` - pytest suites for every tool.

## Security model

- **Post-quantum by default:** ML-DSA-65 signatures and
  X25519MLKEM768 key exchange on the wire; BLAKE3 for content addressing
  and chain hashes.
- **Fail-closed gates:** the sovereignty gate and preflight audit reject
  before work starts; secret-bearing data is blocked at the feeder.
- **Audit trail:** hash-chained event history (see `oss_audit_sentinel`
  and the event fabric), with no cloud telemetry.
- **Least privilege at the boundary:** local sockets under the
  operator's runtime directory, peer-credential checks on control
  planes, capability masks on VM payloads.

## Build

Toolchain: Rust stable, CMake 3.20+, Qt6 (Widgets), Python 3.11+.
Resource caps for the reference machine: `-j 2`.

```bash
# Rust daemon
cargo build --release -j 2

# Qt6 operator interface
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
```

## Test

```bash
cargo test -j 2                       # Rust suites
cd oss-session && python3 -m pytest -q  # Python suites
```

## Running a session

```bash
# 1. Start the daemon (supervises the stack)
cargo run --release -- daemon

# 2. Open the operator UI
./build/ui/wright-ui

# 3. Talk to a Wright OSS guest over WOSB (host side)
python3 oss-session/wright_oss_com2_bridge.py --socket /run/user/1000/wright-oss-com2.sock
```

The QEMU side of the WOSB link (guest COM2 wiring) is documented with the
Wright OSS project: `-serial stdio` is COM1, the second `-serial` is COM2.

## Provenance and releases

`VERSION` carries the release line (`4.0.0`). Deployment artifacts are
tracked by SHA-256 manifests; `scripts/` holds the release verification
that checks deployed binaries against the source that built them. The
changelog records per-release changes.

## Repository layout

```text
crates/wright-kerneld/   Rust daemon (see module map above)
ui/                      Qt6 C++ operator interface
oss-session/             Python session tools + pytest suites
scripts/                 Release / artifact automation
include/ data/           Shared headers and data assets
.github/                 CI/CD workflows
Cargo.toml Cargo.lock     Rust workspace
CMakeLists.txt           UI build
VERSION                  Release line
```

## License

MIT - see `LICENSE`. Copyright (c) 2026 David Mallard.
