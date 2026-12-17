# TH3 — M1 Test Hermeticity Remediation (Group 3)

- Wave: M1
- Pod: TH3
- Repo root: `wright-sde` (relative paths only)
- Write scope: only `crates/wright-kerneld/src/integrity.rs`, `crates/wright-kerneld/src/quorum.rs`, and this report.
- Constraint: no cargo/CMake builds or tests, no git writes, no network/sudo/secrets. Validation limited to rustfmt parse and `git diff --check`.

## Changes

### `crates/wright-kerneld/src/integrity.rs`
- `rs_km_tests::test_m26_rs_km_heal_up_to_m_shards_fail_closed_m_plus_1_and_manifest_mac` now calls `crate::vcs::ensure_test_machine_anchor_key()` before RS-KM write/recover paths that load the machine anchor key, isolating state from real HOME/XDG state.
- `rs_km_tests::test_m26_rs_km_rejects_dot_artifact_id_symlink_dir_and_cross_dir_transplant` same isolated test anchor provisioning before RS-KM manifest MAC paths.
- `tests::test_m11b_f1_rs42_1shard_2shard_heal_and_3shard_abort` now calls `crate::vcs::ensure_test_machine_anchor_key()` before `VcsEngine::init_repo`/`snapshot`/`restore`, so VCS external HEAD anchors and anchor key use the helper's isolated temp state directory and are explicitly provisioned.
- All existing negative tamper/ECC-uncorrectable assertions unchanged.

### `crates/wright-kerneld/src/quorum.rs`
- Added cfg(test) thread-local `TEST_QUORUM_STATE_HOME_OVERRIDE`; `quorum_anchor_file_path` uses the override when set, otherwise the existing production `$XDG_STATE_HOME` / `$HOME/.local/state` lookup (refactored into `quorum_anchor_state_home()`). No process-wide env mutation.
- `QuorumSandbox` now creates a sandbox base containing `workspace` and `state` directories; `state` is installed as the thread-local quorum state-home override and restored on drop. Anchor cleanup and sandbox removal use the sandbox base path. Real HOME/XDG state is untouched.
- `make_quorum_stack` explicitly ensures the isolated test machine anchor key (`ensure_test_machine_anchor_key()`), builds `RbacBroker::try_new()` (fail-closed anchor-backed constructor), and provisions the workspace principals DB via `attach_principals_db_for_provisioning`.
- Existing test still calls `ensure_test_machine_anchor_key()` before VcsEngine setup; all negative missing/tampered anchor, deleted DB, policy tamper, attestation deletion/laundering, and in-flight commit guard assertions preserved.

## Validation receipts (verbatim)

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/integrity.rs >/dev/null
integrity_rustfmt_rc=0
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/quorum.rs >/dev/null
quorum_rustfmt_rc=0
$ git diff --check -- crates/wright-kerneld/src/integrity.rs crates/wright-kerneld/src/quorum.rs
diffcheck_rc=0
```

## Status / residual

- Compile and test execution status is UNVERIFIED (builds/tests forbidden for this pod).
- `integrity.rs` working tree already contained prior M1 changes outside this pod's edits; this pod added only the three `ensure_test_machine_anchor_key()` test lines.
- `quorum.rs` working tree already contained fixture provisioning edits (`RbacBroker::try_new`, `attach_principals_db_for_provisioning`, initial `ensure_test_machine_anchor_key`); this pod added the thread-local anchor state-home isolation and defensive fixture provisioning.
