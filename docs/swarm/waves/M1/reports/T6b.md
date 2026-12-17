# T6b — M1 Integration: Scheduled Tasks and Sync Mesh Provisioning

- Wave: M1
- Pod: T6b
- Date: 2026-12-17
- Write scope: `crates/wright-kerneld/src/scheduled_tasks.rs`, `crates/wright-kerneld/src/sync_mesh.rs`, this report only.
- Excluded per instruction: `cargo`/`cmake` builds and tests, git writes, secrets, network, non-Frontier paths.

## Epistemic summary

- **VERIFIED (static):** Both owned source files pass `rustfmt --edition 2024 --emit stdout <file> >/dev/null` and `git diff --check` with exit 0. No build or test was run, so compile/runtime behavior remains **UNVERIFIED**.

## Changes

- `scheduled_tasks.rs`: added public `initialize_scheduled_tasks_store(root)` wrapping `crate::maia_ir::sealed::provision_journal_named(root, Registry::NAME)` (`"scheduled_tasks"`) with `ScheduledTaskError`. Test fixtures provision before first journal read/update: `one_shot_and_interval_fire_until_max_runs_auto_disables`, `non_human_or_low_tier_sessions_are_policy_blocked`, `tampered_database_or_orphan_anchor_fails_closed` (both root and orphan), `due_tasks_orders_earliest_due_then_id_and_excludes_disabled`.
- `sync_mesh.rs`: added public `initialize_sync_mesh_store(root)` wrapping `sealed::provision_journal_named(root, Mesh::NAME)` (`"sync_mesh"`) with `SyncError`. Test fixtures provision before first journal read/update: `mesh_airgap_reconnect_conflict_and_replay`, `rejected_raw_bytes_never_enter_history`, `mesh_channel_authentication_and_peer_revocation` (both `a` and `b`), `mesh_tampering_and_orphan_anchor_block_reads_and_writes`. Negative tamper/orphan tests keep provisioning then tampering/moving the DB, so they assert `INTEGRITY_ERROR` on initialized state.
- The public sync helper is callable by T6c tests in `mesh_tls.rs` (`scratch()` at lines ~767–769, three roots) and `pq_trust.rs` (`scratch()` at lines ~938–939, two roots).

## Main/RPC callers requiring provisioning

No caller invokes the new wrappers yet; `main.rs` was outside write scope. Existing journal callers that need explicit provisioning before first access:

- Sync mesh (`state.shared.sync_mesh`): RPC `sync_status`, `sync_set_state`, `sync_register_peer`, `sync_queue_delta`, `sync_ingest_delta`, `sync_list_deltas` (handlers around lines 9293–9560); RPC `sync_mesh_tls_exchange` (~9568) and airgap status check (~10842).
- Scheduled tasks (`ScheduledTaskManager`): RPC `scheduled_task_upsert` (~12162), `scheduled_task_set_enabled` (~12233), `scheduled_task_record_run` (~12269), `scheduled_task_list` (~12297), `scheduled_task_due` (~12320).

## Residual risk

- Compile and test behavior is UNVERIFIED due to the no-build constraint.
- Existing unprovisioned workspaces will fail closed until provisioning calls are wired into startup or the relevant RPC handlers.
