# R2C — M1 Verifier-Driven Remediation: Adaptive Env Hook Reconciliation

- Wave: M1
- Pod: R2C
- Date: 2026-12-17
- Write scope: `crates/wright-kerneld/src/oss_adaptive_env.rs`, this report only.
- Excluded per instruction: `cargo`/CMake builds and tests, git writes, `rm -rf`, secrets, `sudo`, network, non-Frontier paths.

## Epistemic summary

- **VERIFIED (static):** `rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/oss_adaptive_env.rs >/dev/null` exited 0 and `git diff --check -- crates/wright-kerneld/src/oss_adaptive_env.rs` exited 0. No cargo/CMake build, test, clippy, or runtime execution was performed, so compile and runtime test behavior remains **UNVERIFIED**. No staging, commit, or push was performed.
- **VERIFIED (scope):** Only `crates/wright-kerneld/src/oss_adaptive_env.rs` was edited, plus this report. Explicit provisioning behavior (`initialize_operator_model_store` and fail-closed uninitialized reads/writes) is preserved.

## Fixes implemented (V2-5)

- **Hook-error reconciliation marker and fail-closed pending state:**
  - `preflight_kinematic_ledger` now returns the verified kinematic ledger `anchor_mac`; apply/revert capture it before the hook runs.
  - On a hook error (`apply_evolution_with_hook` / `revert_last_evolution_with_hook`), the kinematic ledger anchor is re-read and compared:
    - **Anchor verified unchanged:** the durable `evolve_abort` / `revert_abort` event is appended as before, leaving visible model state unchanged (authenticated anchor still advances); the original hook error is returned.
    - **Anchor changed or unverifiable (or post-check read fails):** the phase-1 pending intent is retained, a durable `evolve_hook_failed` / `revert_hook_failed` marker (bounded sanitized error detail) is appended, and the function returns an error stating that the durable pending intent requires explicit reconciliation. Normal reads/writes fail closed with `INTEGRITY_ERROR`.
    - **Abort/marker persistence itself fails:** the durable phase-1 pending intent remains and the returned error states that reconciliation is required.
  - Reducer replay accepts the new durable hook-failure marker events only while a matching pending intent exists, rejects duplicate markers, and continues to block all non-reconciliation events while pending.
- **Explicit reconcile/confirm semantics:**
  - Existing `reconcile_pending_evolution(workspace_root, confirm)` remains the only explicit confirm/abort path; documentation now states it never guesses, never re-runs the hook, and never mutates or rolls back the external ledger.
  - Added read-only `pending_evolution_reconciliation(workspace_root) -> Result<Option<PendingEvolutionReconciliation>, AdaptiveEnvError>` exposing `action` (`apply`/`revert`), `evolution_id`, and optional `hook_failure` detail so operators can inspect why normal reads/writes are blocked.
  - Updated apply/revert doc comments to remove any distributed-atomicity claim and state that mutations outside the kinematic ledger are not observable or assumed rolled back.
- **Tests (deterministic, in-file):**
  - Renamed the two legacy unchanged-ledger abort tests to `failed_ledger_hook_with_unchanged_ledger_aborts_after_verification` and `failed_revert_hook_with_unchanged_ledger_aborts_after_verification`; their assertions/coverage are preserved and still exercise the verified-unchanged anchor abort path.
  - Added `hook_error_after_partial_ledger_mutation_survives_restart_and_confirm_reconciles`: hook mutates the external kinematic ledger to `APPLIED` then returns `Err`; verifies durable pending marker survives explicit provisioning verification/fresh replay, reads/writes fail closed, external ledger stays intact, and `reconcile_pending_evolution(root, true)` aligns the model to the external APPLIED entry.
  - Added `revert_hook_error_after_partial_ledger_mutation_survives_restart_and_confirm_reconciles`: hook records `ROLLED_BACK` in the external ledger then returns `IO_ERROR`; verifies pending revert marker/restart fail-closed and explicit confirm reconciliation restores reverted state with reject decay.
  - Added `hook_error_after_partial_ledger_mutation_with_failed_marker_persistence_keeps_pending`: hook mutates external ledger then forces marker commit failure via test-only `fail_next_commit()`; verifies the phase-1 pending intent survives fail-closed with `hook_failure == None`, and explicit abort reconciliation restores normal operation.
  - Existing confirm-failure/reconciliation, tamper, provisioning, ring-bound, and signal classification tests are preserved.

## Residual risks / limits

- **UNVERIFIED compile/runtime:** Only rustfmt parsing and `git diff --check` were run; no typechecking, tests, or clippy were permitted.
- The post-hook check observes only the kinematic ledger anchor. Hook side effects outside that ledger are not detectable here; callers must route durable external mutations through the kinematic ledger or treat such side effects as unreconciled.
- If a hook errors with the kinematic ledger unchanged, the durable abort proceeds; if the anchor changed, fail-closed reconciliation is mandatory. `reconcile_pending_evolution` resolves only the operator-model journal side; the operator/reconciler must still reconcile the external ledger outcome explicitly.
- No cross-model adversarial audit was performed; no non-owned files were touched.
