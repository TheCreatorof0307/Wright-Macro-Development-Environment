# R1A — M1 Verifier-Driven RBAC/CLI Remediation

- Wave: M1
- Pod: R1A
- Repo root: `wright-sde` (relative paths below)
- Write scope: `crates/wright-kerneld/src/rbac.rs`, `crates/wright-kerneld/src/cli.rs`, and this report only.
- Validation performed: `rustfmt --edition 2024 --emit stdout` parse on both owned source files and `git diff --check -- crates/wright-kerneld/src/rbac.rs crates/wright-kerneld/src/cli.rs`. **No cargo/CMake build, clippy, or tests were run** (forbidden by pod scope).

## Fixes implemented

### V1 HIGH — cold rollback of principals/audit DB+anchor pairs
- Added a persistent external monotonic state witness stored outside the workspace in the per-user MDE state directory:
  - `$XDG_STATE_HOME/wright-sde/rbac-state` when `XDG_STATE_HOME` is set;
  - else `$HOME/.local/state/wright-sde/rbac-state`;
  - else temp-dir per-uid fallback.
- The state directory is traversed/created no-follow, owner-checked, and required to be mode `0700` with no group/other bits (`0600` files, owner/nlink verified, atomic replace via `atomic_write_atomic_child`).
- Witness files are keyed by store kind (`principals` / `audit`) plus the hash of the canonical path binding and are keyed-MAC bound to the machine anchor key and canonical workspace/path identity:
  - Principals witness: `wright-principals-external-witness-v1` containing `store_id`, `row_count`, chain `head`, `epoch`.
  - Audit witness: `wright-audit-external-witness-v1` containing `seq`, `head`, `bytes`.
- Explicit provisioning (`attach_principals_db_for_provisioning` on a new store, `provision_audit_log_path`) installs the initial external witness and refuses to overwrite an existing external witness, preserving monotonicity.
- Runtime attach now requires the external witness to exist and exactly match the verified on-disk anchor/journal witness. Missing, tampered, malformed, mismatched, or older workspace epoch/sequence fails closed. This detects cold restart rollback of workspace-only `principals.db + anchor` and `audit.jsonl + anchor` pairs.
- Principals attach, enrollment, and revocation hold a cross-process blocking exclusive `flock` on a per-store lock file in the external state directory across verification, SQLite transaction commit, anchor rewrite, and external witness update.
- Audit `AuditSink` keeps the external state directory fd and advances the external witness after the durable workspace witness. If external witness persistence fails, journal bytes are truncated back and the prior workspace witness is restored; the broker remains poisoned fail-closed.
- Live in-process epoch/head rollback detection and all G1 anchor/MAC/row-chain/tier-ceiling invariants are preserved.

### V1 MEDIUM — `enroll_principal` invalid `actor_id`
- Added strict identifier validation (`valid_strict_identifier`: non-empty, bounded, ASCII alphanumeric plus `_ - . :`) used by both hydration (`validate_principal_row`) and enrollment.
- `enroll_principal` validates `actor_id` (max 256 bytes) before any DB/state write and returns the new `RbacError::InvalidActorId` fail-closed.
- `principal_id` hydration uses the same strict identifier rule (max 128 bytes).

### V4 hermeticity (rbac.rs / cli.rs tests)
- Added test-only `ensure_test_rbac_state_dir()` in `rbac.rs`: installs the isolated VCS machine anchor override (`crate::vcs::ensure_test_machine_anchor_key()`) and a process-private RBAC external state directory under the OS temp dir (never real `HOME`, `XDG_DATA_HOME`, or `XDG_STATE_HOME`).
- All 17 tests in `rbac.rs` tests call `ensure_test_rbac_state_dir()` before constructing brokers or provisioning audit/principals stores.
- `cli.rs` enrollment test now sets isolated temp `XDG_DATA_HOME` and `XDG_STATE_HOME` via an RAII restore guard and provisions the test machine anchor key through the public provisioning API. No real `~/.local/share` or XDG state dependency remains in owned tests.

## Permanent tests added
In `rbac.rs`:
- `cold_rollback_of_principals_db_and_anchor_fails_closed_via_external_witness`
- `cold_rollback_of_audit_journal_and_anchor_fails_closed_via_external_witness`
- `enroll_principal_rejects_invalid_actor_id_before_store_writes`

No existing tests were deleted, ignored, or weakened; G1 security assertions remain intact.

## Validation receipts

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/rbac.rs >/dev/null
rustfmt rbac exit=0

$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/cli.rs >/dev/null
rustfmt cli exit=0

$ git diff --check -- crates/wright-kerneld/src/rbac.rs crates/wright-kerneld/src/cli.rs
git diff --check exit=0

$ git diff --stat -- crates/wright-kerneld/src/rbac.rs crates/wright-kerneld/src/cli.rs
 crates/wright-kerneld/src/cli.rs  |  871 +++++++++-
 crates/wright-kerneld/src/rbac.rs | 3384 +++++++++++++++++++++++++++++++++----
 2 files changed, 3898 insertions(+), 357 deletions(-)
```

Note: the diff stat includes prior M1/G1 changes already present in the working tree; this pod added only the changes described above.

## Residual / hardware-gated boundary

- The external monotonic witness now rejects workspace-only rollback (including cold restart), missing/tampered external witnesses, and counter resets through the provisioning guard. However, an attacker capable of coherently rolling back or forging both the workspace pairs and the per-user MDE state directory (for example, a whole-host/home snapshot rollback or disk restore) cannot be detected by filesystem state alone. Detecting that requires an off-host monotonic witness, TPM/secure-counter-backed NV storage, or remote attestation. This is an honest hardware-gated residual boundary.
- **UNVERIFIED compile/tests**: per pod constraints, no cargo build, clippy, or test execution was run. Only `rustfmt` parsing and `git diff --check` passed. Compile/test behavior of the new witness code, new tests, and out-of-scope callers (notably `main.rs` fixtures that must provision principals/audit stores through the normal provisioning path and isolate `XDG_STATE_HOME` for hermetic runs) remains UNVERIFIED and requires the coordinator's build/test pass.
