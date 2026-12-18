# Manta-Ray World Model & Game Engine (integrated copy)

This directory is a **copy** of Manta-Ray integrated into Wright MDE. The
original tree (`~/konektika-unified/manta`) is never edited from here; all
work happens on this copy.

- Copied: 2026-12-18, source tree of Manta-Ray (world model, physics, ECS,
  renderer, game engine).
- Included: Python core (`core/`, `physics/`, `ecs/`, `engine/`, `cognitive/`,
  `scoring/`, `perception/`, `npc/`, `navigation/`, `control/`, `ai/`,
  `input/`, `security/`, `world/`), the Rust `ray` crate, C renderer/audio/
  compositor sources, Fortran numerics/manifold sources, Go gateway sources,
  Julia physics engine (`julia/src/MantaPhysics.jl`), tests and the
  `wright_world.py` CAD bridge.
- Excluded: `__pycache__`, `*.pyc`, `.pytest_cache`, `.ruff_cache`,
  `*.egg-info`, `manta_sim.log`, Fortran `.mod` files, `build/` outputs
  (shared objects) and the compiled `go/manta-gateway` binary. Rebuild those
  locally with `Makefile`.

## Changes made to the copy

- Author metadata normalized to `M` (`__init__.py`, `ray/Cargo.toml`).
- Hard-coded private paths replaced with relative or environment-driven
  defaults: `go/daemon.sh` (`MANTA_GW_BIN`), `manta_ctl_mcp.py`,
  `test_phase0.py`, `__main__.py`, and `cognitive/mcp_client.py`
  (`MANTA_MCP_SERVER`).
- The optional Rust RAY binding warning now goes to stderr instead of
  stdout, so `wright_world.py` emits clean JSON.

Remaining references to the wider private stack are **optional integrations
only**: `~/.qwen/konektika.db` (cognitive feedback storage) and
`konektika_mcp.py` (MCP client; unset by default). They are inert on a
machine without those paths.

## Using it

Python works directly from this directory tree:

```bash
cd integrations
python3 manta/wright_world.py --seed 42 --rooms 8 --size-m 80
```

The Wright kernel uses the bridge through `WRIGHT_MANTA_BRIDGE`; point it at
this copy to use the integrated engine:

```bash
export WRIGHT_MANTA_BRIDGE="$PWD/integrations/manta/wright_world.py"
```

Other languages build in place: `make` (C/Fortran), `cargo build` in
`rust/` and `ray/`, `julia --project` for the physics engine, and `go build`
in `go/`.

## Verification

- `wright_world.py --seed 42 --rooms 4 --size-m 80` emits a valid JSON plan
  (31 bodies, keys `bodies`, `bounds_mm`, `corridors`, `generator`, `objects`,
  `rooms`, `seed`, `size_m`, `source`).
- `from manta.core.world_generator import WorldGenerator` and
  `manta.core.physics_integration` import successfully from the copy.
- Not yet verified: full multi-language build and the complete Manta test
  suite inside this copy.

## License

The source tree carried no LICENSE file. Manta-Ray is M's work and M
explicitly chose to publish this integrated copy in the public Wright MDE
repository. The repository is MIT-licensed; M should confirm the final
license text for this integration before distribution.
