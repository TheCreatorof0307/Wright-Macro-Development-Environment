# R2E — M1 Verifier-Driven Remediation: Kinematics Hysteresis Consistency

- Pod: R2E
- Wave: M1
- Scope edited: `crates/wright-kerneld/src/oss_kinematics.rs` only. Report: this file.
- Inputs read: `docs/swarm/waves/M1/reports/V2.md` (V2-6), `docs/swarm/waves/M1/reports/G6.md`, `oss_kinematics.rs`, shared helper call sites in `oss_sentinel.rs` and `resource_lease.rs`.

## Finding addressed

V2-6 (residual C1-10): `oss_kinematics.rs` exposed the shared `HARDWARE_POLICY` table and `thermal_clamp_engaged` / `memory_guard_engaged` helpers, but `compute_resource_rebalance` / `compute_resource_rebalance_with_state` remained stateless, clamping only at `>= 84.0 C` (dropping at `83.999 C`) and guarding only at `< 20%`. Lease and sentinel latch the thermal clamp through `80.0 C` and release below `80.0 C`.

## Changes

- Added bounded, deterministic `ResourceRebalanceLatch { thermal_clamped, memory_guarded }` (`Copy`, two booleans, no history or I/O) with `new()` and `observe(inputs...)`.
- Added pure `compute_resource_rebalance_with_hysteresis(thermal_state, mem_state, active_jobs, previous) -> (ResourceRebalancePlan, ResourceRebalanceLatch)`. It delegates base decision semantics to `compute_resource_rebalance_with_state` then applies the shared helpers:
  - thermal: fresh enter at `>= 84_000 mC`, latched hold at `>= 80_000 mC`, release at `79_999 mC` and below;
  - memory: fresh enter at `< 20%`, latched hold at `< 28%` (including 27%), release at `>= 28%`.
  - If either sensor is `Unavailable`: plan remains `SENSOR_UNAVAILABLE` with `lane_b_max_jobs == 0` and `PACING_CLAMP_MS`; latch is preserved unchanged (matching sentinel tracker and lease behavior that do not overwrite latch state on unavailability). Hysteresis resumes when the sensor returns.
  - Rationale strings report the actual measured value and shared enter/hold/release band without fabricating readings. Lane A stays protected.
- Added `live_resource_rebalance_with_hysteresis(active_background_jobs, &mut latch)` for callers evaluating consecutive live windows. Existing stateless `compute_resource_rebalance`, `compute_resource_rebalance_with_state`, and `live_resource_rebalance` keep their signatures and behavior (fresh latch / enter thresholds only). `compute_resource_rebalance_with_state` body is unchanged, preserving catastrophe static source-semantics checks.
- Existing `shared_hardware_policy_boundaries_and_hysteresis_are_unified` kept all shared threshold/helper assertions (including G6's corrected `memory_guard_engaged(19, true) == true`). Corrected two mistaken expectations in that test that contradicted existing warm-band semantics: `compute_resource_rebalance(83_999, 20, 0)` and `(55_000, 20, 0)` both pace at `250 ms` (`ADAPTIVE_PACE`, lane 2), because `20% < 25%` cache-trim warm threshold. Added assertions on pacing and lanes; thresholds unchanged.
- Added tests:
  - `kinematics_hysteresis_state_matches_shared_policy_band`: stateful `observe` boundary walk for thermal `83_999 / 84_000 / 80_000 / 79_999 / 83_999` and memory `20 / 19 / 27 / 28`, re-entry gating, pure `compute_resource_rebalance_with_hysteresis` transition equivalence, Lane B/pacing/posture checks.
  - `kinematics_unavailable_sensor_preserves_latch_without_fabrication`: dropout sheds Tier-2 to 0 without fabricated values and preserves both thermal and memory latches; returning at `82_000 mC` / `27%` remains latched.

## Validation (per pod instruction: no cargo/CMake builds or tests)

Verified commands:

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/oss_kinematics.rs >/dev/null && echo "rustfmt-parse: OK" && git diff --check -- crates/wright-kerneld/src/oss_kinematics.rs && echo "git-diff-check: OK"
rustfmt-parse: OK
git-diff-check: OK
```

`git diff --check` emitted no whitespace/conflict errors for the owned source file. Rustfmt parsed the file successfully.

## Unverified

- Compile and unit-test execution are **UNVERIFIED** by instruction: no `cargo` build/test was run. Static reasoning covers all asserted boundary branches against the current source, but execution needs a coordinator build/test pass.
- `main.rs` RPC callers still call stateless `live_resource_rebalance(0)` per request; wiring them to a persistent bounded `ResourceRebalanceLatch` is outside this pod's file scope (cross-file hand-off). Existing stateless behavior remains safe and unchanged until that wiring occurs.
