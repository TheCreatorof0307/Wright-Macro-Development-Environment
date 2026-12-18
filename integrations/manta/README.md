# Manta-Ray World Model & Game Engine

Manta-Ray is the world model and game engine integrated into Wright MDE at
`integrations/manta/`. It carries the Python core, the Rust `ray` crate, the C
renderer/audio/compositor, Fortran numerics and manifold kernels, the Go
gateway, the Julia physics engine and the `wright_world.py` CAD bridge.

- Python core: `core/`, `physics/`, `ecs/`, `engine/`, `cognitive/`,
  `scoring/`, `perception/`, `npc/`, `navigation/`, `control/`, `ai/`,
  `input/`, `security/`, `world/`.
- Compiled layers: Rust (`rust/`, `ray/`), C (`c/`), Fortran (`fortran/`),
  Go (`go/`), Julia (`julia/`).
- Build outputs (`c/build`, `fortran/build`, `go/manta-gateway`, Rust
  `target/`) are git-ignored and rebuilt locally with `Makefile`.

## Integration notes

- Author metadata is `M`.
- Language-specific paths are relative or environment-driven: `go/daemon.sh`
  (`MANTA_GW_BIN`), `manta_ctl_mcp.py`, `test_phase0.py`, `__main__.py`, and
  `cognitive/mcp_client.py` (`MANTA_MCP_SERVER`).
- The optional Rust RAY binding warning goes to stderr, so
  `wright_world.py` emits clean JSON.
- References to the underlying proprietary model are neutralized to
  "undisclosed proprietary model". Identifiers are consistent
  (`ModelCognitiveState`, `ModelLightingEvents`, `MANTA_GO_URL`, `model_db`,
  ...), and the storage/soul bridges are optional fallbacks configured by
  environment (`MANTA_MODEL_DB`, `MANTA_MCP_SERVER`) or module import; they
  are inert when unset.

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

Built and tested inside this copy on 2026-12-19 (PolyARCH, CPU-only, `-j 2`):

- **Python:** `python3 -m pytest -q` -> `31 passed` (world generation, physics,
  cognition, gateway/MCP end-to-end, shared-library dependency checks).
- **Go:** `go build ./cmd` and `go test ./...` -> `ok manta-gateway/cmd`.
- **C:** all four libraries build (`libmanta_renderer`, `libmanta_audio`,
  `libmanta_compositor`, `libmanta_sdl2`).
- **Fortran:** `libmanta_numerics` and `libmanifold_geometry` build.
- **Rust:** `manta-ecs` and `manta-ray` release builds succeed (warnings only).
- **Julia:** `MantaPhysics` loaded with the Fortran solver; a 100 ms free-fall
  step gives velocity `-0.981 m/s` and a 49.5 mm drop (analytic 49.05 mm).

Notes for builders: `go/go.mod` is required for the gateway; the two Rust
manifests carry an empty `[workspace]` table so they stay standalone inside the
Wright Cargo workspace. Build outputs are git-ignored.

## Wright integration

The kernel's CAD `generate_world` op resolves the bridge in this order:
`WRIGHT_MANTA_BRIDGE` (explicit override), then
`<workspace>/integrations/manta/wright_world.py`. Running Wright with the
repository as the workspace uses the integrated engine with no extra
configuration.

## License

The source tree carried no LICENSE file. Manta-Ray is M's work and M
explicitly chose to publish this integrated copy in the public Wright MDE
repository. The repository is MIT-licensed; M should confirm the final
license text for this integration before distribution.
