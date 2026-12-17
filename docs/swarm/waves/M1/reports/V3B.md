# V3B — M1 Verifier-Driven Remediation: `mde_policy` Latch Rollback

- Wave: M1
- Pod: V3B
- Repo root: `wright-sde`
- Owned source file changed: `crates/wright-kerneld/src/mde_policy.rs`
- Report written: `docs/swarm/waves/M1/reports/V3B.md`
- Write scope respected: only the owned source file and this report were edited.

## Finding addressed

V3 finding 1 (latch-rollback portion): after latch deletion, restoring an older disarmed policy store that still has a switch record caused `read_policy` to drop the daemon-local `armed_latches` entry without comparing authenticated state lineage, bypassing the `has_armed_latch()` fail-closed block in `main.rs`.

## Implementation

- Added `Policy::armed_switch_macs`, populated during authenticated journal replay/apply for every active `"switch"` event. It records the exact armed `state_mac` values present in the validated journal chain.
- Reworked the in-memory latch update in `read_policy`:
  - Existing daemon latch entries are only advanced or cleared when `policy.armed_switch_macs` contains the exact `existing.state_mac` (`sealed::matches_mac` constant-time comparison).
  - Rolled-back disarmed or armed stores, latch deletion plus store rollback, or daemon/store state-MAC conflicts now return `INTEGRITY_ERROR` without removing or overwriting the in-memory armed latch.
  - Verified active-state advancement updates the daemon entry to the authenticated newer armed state; verified arm-to-disarm journal lineage clears the daemon entry on the legitimate disarm read path (preserving cross-manager/shared-daemon disarm behavior).
- Hardened `set_sovereignty_kill_switch` post-commit memory update:
  - Latch write/clear remains inside the `journal::update` transaction closure before commit.
  - Only a committed journal transition updates `armed_latches`.
  - Failed arm/disarm or transaction rollback never mutates in-memory armed latch state.
  - A newer concurrently recorded armed state is not overwritten by a stale transition, and disarm removal only removes the exact prior armed state.

## Tests added (all in owned file)

- `rollback_to_disarmed_store_preserves_in_memory_armed_latch`:
  - Creates a legitimate disarmed snapshot with switch record, arms again, then deletes the latch and rolls back the sealed store DB/anchor snapshot.
  - Verifies status/evaluate/disarm fail closed and `armed_latches` map plus `has_armed_latch()` remain unchanged; latch is not recreated.
- `failed_disarm_keeps_daemon_and_persisted_latch_across_restart`:
  - Injects latch clear failure on disarm.
  - Verifies in-memory latch map and persisted latch bytes are preserved, restart still observes the armed kill-switch, and a later authorized disarm succeeds.
- `failed_transaction_commit_preserves_daemon_latch_and_restarts_fail_closed`:
  - Uses `sealed::fail_next_commit()` for deterministic commit rollout failures on disarm, re-arm, and initial arm.
  - Verifies daemon latch state is not cleared/mutated on failure and restarted managers fail closed against the resulting store/latch conflict.

## Validation receipts

Command:
```bash
rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/mde_policy.rs >/dev/null && echo RUSTFMT_OK; git diff --check -- crates/wright-kerneld/src/mde_policy.rs && echo DIFFCHECK_OK
```
Output:
```text
RUSTFMT_OK
DIFFCHECK_OK
```

No cargo/CMake build or test was run (prohibited for this pod). Compile/test runtime verification is **UNVERIFIED** by Pod V3B; deterministic tests were added for coordinator-run verification.

## Scope notes / residual risks

- Marker binding authentication and `initialize_policy_store` ignoring an existing latch are other parts of V3 finding 1 and were not changed by this pod.
- Full rollback of marker + store + latch to a valid older snapshot remains a G9 documented residual risk; this fix prevents a rollback or latch deletion from clearing a daemon-observed armed latch whose state MAC is absent from the authenticated store chain.
- G9 markers and existing tests were left intact; no tests or assertions were weakened.
