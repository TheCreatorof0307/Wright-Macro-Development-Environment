# SENT1 — Fail-Closed Sensor Kill-Switch Store Provisioning

## Scope

- `crates/wright-kerneld/src/main.rs`
- `docs/swarm/waves/M1/reports/SENT1.md`

## Change

`provision_workspace_stores` now explicitly calls
`wright_kerneld::oss_sentinel::initialize_sensor_killswitch_store(&canon)`
with error context (`initialize_sensor_killswitch_store: {e}`), immediately
after `initialize_kinematic_ledger_store` and before `provision_cicd_store`.

No runtime check was weakened, and guarded RPCs still do not auto-initialize
the store. The CLI `--provision-workspace <dir>` path invokes
`provision_workspace_stores(&ws)` and exits non-zero on provisioning error.

## Verification

- Static inspection of `crates/wright-kerneld/src/main.rs` line 17090 onward.
- `git diff --check` clean.
- No builds or tests were run (per task constraint).
