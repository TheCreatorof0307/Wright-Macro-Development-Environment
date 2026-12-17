# T6a — M1 Fleet/Policy Journal Provisioning Report

**Scope:** `crates/wright-kerneld/src/oss_fleet.rs`, `crates/wright-kerneld/src/policy_matrix.rs`, this report only.

## Changes (VERIFIED)

- Added public `initialize_fleet_store(ws_root)` in `oss_fleet.rs`, provisioning the journal stream via `provision_journal_named(ws_root, <FleetRegistry as Stream>::NAME)` (`"oss_fleet"`), mapped to `OssFleetError`.
- Added public `initialize_policy_matrix_store(ws_root)` in `policy_matrix.rs`, provisioning via `<Rules as Stream>::NAME` (`"policy_matrix"`), mapped to `PolicyMatrixError`.
- Updated all scratch fixtures in both files to provision explicitly before reads/writes. Tamper and missing-db/anchor cases still provision first, then tamper/rename, preserving fail-closed assertions.

## Validation (VERIFIED static)

`rustfmt --edition 2024 --emit stdout` passed for both files; `git diff --check` passed; diff: 2 files, 18 insertions. No cargo build/test run.

## main.rs callers requiring provisioning wiring

No `initialize_*_store` call exists in `main.rs`. Call sites: `policy_matrix` at lines ~11810, 11890, 11980, 12025, 12112, 14027, 14035; `oss_fleet` at ~12391–14451. Compile/test remains UNVERIFIED.
