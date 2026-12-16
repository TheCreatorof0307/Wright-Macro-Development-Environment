# Wright MDE

Wright Meta Development Environment (MDE) v4.0.0 - the development and
operations environment for the Wright OSS stack, built around a Rust
kernel daemon, a Qt6 operator interface, and a Python session toolbox.

## Components

| Path | Role |
|---|---|
| `crates/wright-kerneld/` | Rust daemon crate: the MDE core (fleet, OSS integration, Maia compiler host, WOSB bridge, audit sentinel, schedulers and feeders) |
| `ui/` | Qt6 operator interface (C++ widgets and windows) |
| `oss-session/` | Python session tools (WOSB COM2 bridge, preflight audit, doctor, probes, paradigm benches) |
| `scripts/` | Build, release and CI/CD helpers |
| `include/`, `data/` | Shared headers and data assets |
| `.github/` | Frontier CI/CD workflows |

## Build

```bash
cargo build --release          # Rust kerneld (see Cargo.toml workspace)
cmake -S . -B build && cmake --build build -j 2   # Qt6 UI
```

Resource caps for the reference machine: `-j 2` / `GOMAXPROCS=2`.

## Test

```bash
cargo test -j 2
cd oss-session && python3 -m pytest -q
```

## Versioning

`VERSION` carries the release line; the changelog records per-release
changes. Deployment artifacts are tracked by SHA-256 manifests and
verified with provenance checks against the source that built them.
