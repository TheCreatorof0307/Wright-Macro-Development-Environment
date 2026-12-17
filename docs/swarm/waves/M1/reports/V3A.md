# V3A — M1 verifier-driven CICD residual remediation

- Pod: V3A
- Owned source file: `crates/wright-kerneld/src/cicd.rs`
- Report: `docs/swarm/waves/M1/reports/V3A.md`
- Date: 2026-12-17
- Scope honored: only `cicd.rs` and this report written; no cargo/CMake build/test, no Git writes, no secrets/network/sudo, no `rm -rf`.

## Residual fixes

1. **Premise-scan skipped inputs fail closed (C1-18):** `execute_verify_premise_stage` now converts scanner `truncated`, `skipped_unreadable`, `skipped_oversized`, and `skipped_cycles` into explicit `PREMISE_SCAN_*` violations before file AST checks instead of silently passing. Existing per-file `PREMISE_READ_FAILED` / `PREMISE_FILE_TOO_LARGE` handling remains. Extended the premise test with a sparse >16 MiB scanner-skipped file and a workspace symlink, both asserting `PREMISE_GATE_FAILED`.
2. **Durable release-swap intent, lock, and crash reconciliation:** `swap_with_transactional_ledger` now holds `.cicd-release-swap.lock` across reconciliation, snapshot, pending insert, symlink swap, finalize, and restore; writes and fsyncs `.cicd-release-swap.intent` (0600, owner/mode/length verified) before the pending ledger commit; removes it only after success or successful restore+compensation. `reconcile_pending_release_swap` cleans completed `ACTIVE` swaps, compensates `PENDING` half-swaps back to prior symlink + ledger status (`FAILED` for deploy or captured prior status for rollback), clears pre-pending markers, and returns `INTEGRITY_ERROR` on any divergent marker/ledger/symlink state. Deploy and rollback invoke reconciliation under the lock; rollback reconciles before verification and `verify_local_release` fails closed when an unreconciled marker exists. Added crash-window recovery and mismatch fail-closed tests; existing finalize/pending/tampered tests updated and assert marker persistence/cleanup.
3. **Zero build-concurrency values rejected and bounded:** added `bounded_build_env_concurrency`; `0` returns `THERMAL_SENSOR_UNAVAILABLE` before spawn (stage fails closed, never exports `CARGO_BUILD_JOBS=0` / `GOMAXPROCS=0`), positive caps clamp to `1..=2`. Worker uses the bounded value for both env vars. Boundary test covers 0 rejection and 1/2/3/`usize::MAX` clamping.

## Pass 4 H3 thread-state inheritance update

- `start_run_async` (async orchestrator thread) and `execute_dag_blocking` (nested stage worker threads) now capture `#[cfg(test)] let parent_state = crate::vcs::ensure_test_machine_anchor_key();` on the parent immediately before each ledger-using `thread::spawn`, then install `#[cfg(test)] let _state_guard = crate::vcs::inherit_test_state_data_dir(&parent_state);` inside the child. This preserves the parent's isolated test machine anchor key across threads so nested CI stage/terminal ledger writes verify against the same `cicd.db` anchor; production paths have no test override.
- H3 keeps the >256 KiB UTF-8 payload (`'A' + 'é' * 150000`) and strict success/log-bound/UTF-8 assertions. Failure reporting now uses bounded `truncate_utf8_prefix` summaries instead of formatting the full stage snapshot/log. Added deterministic verification of persisted terminal completion (`status == PASSED`, spec name, completed timestamp) through a fresh `CiCdManager` with no in-memory run state, via `CiCdManager::load_persisted_run_summary` reading only the sealed SQLite ledger.

## Preserved G8 fixes

Thermal cap 0 fail-closed, persistence-before-publication with `LEDGER_PERSIST_FAILED`, PQ trust-authority pinning, H3 UTF-8 log test, and explicit `cicd.provisioned` marker behavior remain intact; no tests weakened.

## Unverified

Compile/type/borrow correctness and runtime tests are **UNVERIFIED** because cargo builds/tests are forbidden in this pod. Only rustfmt syntax parsing and `git diff --check` were run. Other repository modified files existed before this pod and were not edited.

## Validation receipts (verbatim)

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/cicd.rs >/dev/null
rustfmt_exit=0
$ git diff --check
diff_check_exit=0
```
