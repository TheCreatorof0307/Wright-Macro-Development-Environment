# TH1 — M1 test hermeticity remediation (group 1)

- Wave: M1
- Pod: TH1
- Repo root (relative paths only): `wright-sde`
- Write scope: `crates/wright-kerneld/src/lib.rs`, `crates/wright-kerneld/src/semantic.rs`, `crates/wright-kerneld/src/pipeline.rs`, `crates/wright-kerneld/src/frontier_cdr.rs`, plus this report.
- Date: 2026-12-17
- No builds/tests, Git writes, secrets, sudo, network, or non-owned file edits were performed.

## Epistemic status

- **VERIFIED (static):** `rustfmt --edition 2024 --emit stdout` parses all four owned source files with exit 0; `git diff --check` exits 0 for the three tracked files. `frontier_cdr.rs` is untracked in this repo (`??`), so `git diff --stat` omits it; its syntax was still checked by `rustfmt`.
- **UNVERIFIED:** Compile, typecheck, clippy, and runtime test execution were not run because builds/tests are prohibited for this pod. Correctness of test behavior under the new fail-closed provisioning is therefore not empirically confirmed.

## Changes

### `crates/wright-kerneld/src/lib.rs` (VCS tests)

Added `super::vcs::ensure_test_machine_anchor_key();` at the start of all six VCS tests before `VcsEngine::new()` / `init_repo`:

- `test_vcs_fastcdc_blake3_zstd_roundtrip_and_corruption`
- `test_vcs_subfile_dedup_2mib_proof`
- `test_vcs_merkle_ast_reorder_invariance_proof`
- `test_vcs_premise_commit_gate_proof`
- `test_vcs_nondestructive_time_travel_proof`
- `test_vcs_latency_bench_n200`

### `crates/wright-kerneld/src/semantic.rs` (VCS tests)

Added `crate::vcs::ensure_test_machine_anchor_key();` at the start of the two tests that construct and initialize a `VcsEngine`:

- `test_m8_executable_proof_attestation`
- `test_m11a_f1_toctou_attest_mutation_abort`

### `crates/wright-kerneld/src/pipeline.rs` (VCS test provisioning)

- Added `crate::vcs::ensure_test_machine_anchor_key();` at the start of `test_m18_dag_recipes_quarantine_and_nmi_bridge`.
- Replaced ignored `let _ = vcs.init_repo(&sb.root);` with `vcs.init_repo(&sb.root).expect("init vcs repo with isolated test anchor key");` so initialization failure is deterministic instead of silently continuing.

### `crates/wright-kerneld/src/frontier_cdr.rs` (sealed journal provisioning)

- Added public wrapper `initialize_frontier_cdr_store(workspace_root: &Path) -> Result<(), CdrError>` that calls `crate::maia_ir::sealed::provision_journal_named(workspace_root, CdrLedger::NAME)` and maps errors with `CdrError::from`. This matches the explicit-provisioning wrappers in sibling modules (`initialize_flight_recorder_store`, `initialize_federation_store`, etc.).
- Added test helper `provisioned_scratch()` that explicitly calls `crate::vcs::ensure_test_machine_anchor_key()`, obtains an isolated `scratch()` workspace, and calls `initialize_frontier_cdr_store(&root)` to provision the sealed journal.
- Replaced all `scratch()` root creations in ledger tests with `provisioned_scratch()` so `sealed_ledger_records_lists_and_verifies`, `ledger_rejects_lane_a_unprotected_and_unknown_fail_open`, `ledger_tamper_and_transplant_fail_closed`, `tabletop_unknown_scenario_fails_closed`, and `invalid_identifiers_and_details_reject` run against explicitly provisioned stores. In the transplant test both `a` and `b` are provisioned before the cross-workspace copy, preserving the fail-closed transplant assertion.
- All negative fail-closed assertions remain intact; no tests were deleted, disabled, or ignored.

## Validation receipts (verbatim)

```text
$ for f in crates/wright-kerneld/src/lib.rs crates/wright-kerneld/src/semantic.rs crates/wright-kerneld/src/pipeline.rs crates/wright-kerneld/src/frontier_cdr.rs; do rustfmt --edition 2024 --emit stdout "$f" >/dev/null; echo "rustfmt $f rc=$?"; done
rustfmt crates/wright-kerneld/src/lib.rs rc=0
rustfmt crates/wright-kerneld/src/semantic.rs rc=0
rustfmt crates/wright-kerneld/src/pipeline.rs rc=0
rustfmt crates/wright-kerneld/src/frontier_cdr.rs rc=0
$ git diff --check -- crates/wright-kerneld/src/lib.rs crates/wright-kerneld/src/semantic.rs crates/wright-kerneld/src/pipeline.rs crates/wright-kerneld/src/frontier_cdr.rs
diffcheck_rc=0
$ git diff --stat -- crates/wright-kerneld/src/lib.rs crates/wright-kerneld/src/semantic.rs crates/wright-kerneld/src/pipeline.rs crates/wright-kerneld/src/frontier_cdr.rs
 crates/wright-kerneld/src/lib.rs      | 11 +++++++++++
 crates/wright-kerneld/src/pipeline.rs |  4 +++-
 crates/wright-kerneld/src/semantic.rs |  2 ++
 3 files changed, 16 insertions(+), 1 deletion(-)
$ git status --short -- crates/wright-kerneld/src/lib.rs crates/wright-kerneld/src/semantic.rs crates/wright-kerneld/src/pipeline.rs crates/wright-kerneld/src/frontier_cdr.rs docs/swarm/waves/M1/reports/TH1.md
 M crates/wright-kerneld/src/lib.rs
 M crates/wright-kerneld/src/pipeline.rs
 M crates/wright-kerneld/src/semantic.rs
?? crates/wright-kerneld/src/frontier_cdr.rs
```
