# Wright MDE

Wright Meta Development Environment (MDE) v4.0.0 - the development,
operations and cognition environment for the Wright OSS stack. It pairs a
Rust kernel daemon (`wright-kerneld`), a Qt6 operator interface and a
Python session toolbox behind one policy and audit model.

The MDE is the workbench where the sovereign stack is built, observed and
governed: it hosts the Maia toolchain, talks to the bare-metal Wright OSS
kernels over the WOSB bridge, feeds the Konektika SEI, and keeps a
hash-chained record of what happened.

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
