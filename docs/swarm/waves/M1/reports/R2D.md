# R2D — M1 Remediation Report: Sensor Kill-Switch Latch Authentication

- Wave: M1
- Pod: R2D
- Repo root: `wright-sde`
- Write scope: only `crates/wright-kerneld/src/oss_sentinel.rs` and this report. `resource_lease.rs` was **not touched** by R2D (working-tree changes there are from G6).
- Finding addressed: **V2-2 (MEDIUM-HIGH)** — unauthenticated plaintext `.wright-sensor-killswitch.latch` allowed silent reset by deletion, with no MAC/trust-root/initialization binding.
- Out of scope and not edited: V2-7 (`artifacts.rs`), V2-8 (`maia_ir.rs`), V2-9 production wiring outside owned file.

## Fix implemented

### Authenticated workspace/stream-bound latch store

- Upgraded latch format to `wright-sensor-killswitch-latch-v2` with fields: state (`ARMED` or `CLEARED`), reason, epoch, and 64-hex keyed MAC.
- MAC uses the existing machine anchor key (`crate::vcs::load_or_create_machine_anchor_key`) through the existing `wright_blake3_keyed_hash_parts` shim, framed via `crate::maia_ir::sealed::frame` and compared with `sealed::matches_mac`. Binding covers the domain, stream name `oss_sentinel`, canonical workspace root, state, reason, epoch, and initialization-marker anchor.
- Added an authenticated provisioning marker `.wright-sensor-killswitch.initialized` (`wright-sensor-killswitch-init-v1`) bound to the same machine key, stream, and canonical workspace root.
- Added explicit provisioning API `initialize_sensor_killswitch_store` (plus alias `initialize_sensor_killswitch_latch_store`): atomically creates the marker and a signed `CLEARED` baseline latch; idempotent on an already-provisioned workspace without disarming or rewriting state; refuses to adopt an unmarked latch and refuses an initialized store whose latch is missing.
- `read_persisted_sensor_killswitch_latch` now fails closed on: uninitialized workspace/missing marker, initialized workspace missing its latch, tampered marker/latch MAC, cross-workspace transplant, unsafe metadata (symlink/owner/mode/nlink/oversize), and malformed content. It returns `Ok(None)` only for a valid authenticated `CLEARED` record.
- `write_persisted_sensor_killswitch_latch` requires a valid marker and valid existing latch record; it never creates a marker or adopts/recreates a missing latch.
- `clear_persisted_sensor_killswitch_latch` replaces an armed latch with a signed `CLEARED` tombstone record instead of deleting the file, so a subsequent missing latch remains detectable as deletion; it fails closed on uninitialized/tampered/missing stores and never auto-creates/disarms.
- Tracker behavior remains fail-closed: any latch read error engages the in-memory kill switch with `SENSOR_KILLSWITCH_LATCH_PERSISTENCE_ERROR`, does not overwrite tampered evidence, and does not auto-create files.
- Write hardening: temp path uses `create_new`/0600/`O_NOFOLLOW`/`O_CLOEXEC`, `fchmod` via the open file handle (`File::set_permissions`) instead of path-based `set_permissions`, dir-relative `libc::renameat` via the opened root directory fd, then `sync_all` on file and directory.

## Tests added/updated (`oss_sentinel.rs`)

- Added `deleted_persisted_latch_fails_closed_for_initialized_workspace`: deletion returns an error, restart tracker enters `SOVEREIGNTY_HALT`, does not recreate latch, and clear refuses to auto-disarm.
- Added `tampered_latch_or_marker_fails_closed`: MAC-mismatch tamper of latch and initialization marker both fail closed; tracker does not overwrite tampered latch evidence.
- Added `transplanted_latch_from_other_workspace_fails_closed`: valid armed latch copied to another initialized workspace fails MAC/workspace binding and halts; source workspace remains valid.
- Added `uninitialized_workspace_fails_closed_without_auto_create_and_initializes_explicitly`: uninitialized read/write/clear/tracker fail closed without creating marker/latch; explicit init creates signed baseline and allows healthy evaluation; idempotent init does not reset; marker deletion and marker+latch deletion fail closed without recreation.
- Updated restart-persistence test to initialize explicitly and assert the signed `CLEARED` tombstone remains after operator clear; updated strict-hardware and hysteresis tests to initialize explicitly while preserving all existing assertions.
- Test hermeticity: `temp_workspace()` calls `crate::vcs::ensure_test_machine_anchor_key()` (isolated per-thread temp state, never real `HOME`), uses a unique sequence in workspace names, and cleanup removes only owned test marker/latch files before removing the temp directory.

## Validation receipts

Commands executed (no cargo/CMake build, test, clippy, or runtime execution):

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/oss_sentinel.rs >/dev/null; rc1=$?; git diff --check -- crates/wright-kerneld/src/oss_sentinel.rs; rc2=$?; git diff --check; rc3=$?; echo "rustfmt_exit=$rc1 diff_check_owned_exit=$rc2 diff_check_all_exit=$rc3"
rustfmt_exit=0 diff_check_owned_exit=0 diff_check_all_exit=0
```

- **VERIFIED (static):** `rustfmt` parse exit 0; `git diff --check` exit 0 for owned file and whole working tree.
- **UNVERIFIED:** Compile, type-check, and unit-test execution (including new tests) were not run because cargo/CMake builds and tests are prohibited for this pod.

## Cross-file handoffs / residual risks

- `crates/wright-kerneld/src/main.rs`: production workspace provisioning must call `initialize_sensor_killswitch_store` (or the alias) before sentinel tracker/read paths run. Uninitialized workspaces now fail closed on latch read and will report kill-switch halt + latch persistence error rather than silently operating without persistence.
- Pre-existing workspaces with the old plaintext v1 latch are intentionally rejected fail-closed (no silent migration); explicit provisioning/recovery is required.
- Same-UID attacker who deletes both marker and latch leaves the workspace fail-closed (no genesis disarm), but an explicit provisioning call on a fully erased workspace can establish a fresh baseline; this is the documented trust-root boundary analogous to other workspace stores.
- Tracker still keeps an in-memory engaged latch after external operator clear until restart, preserving prior semantics.
- No cross-model adversarial audit or git writes were performed in this pod.
