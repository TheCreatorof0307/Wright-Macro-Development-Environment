# LEG1 Report — Legacy Audit Log Migration API

## Scope
Owned file changed: `crates/wright-kerneld/src/rbac.rs`.

## Public API
- `pub fn migrate_legacy_audit_log_path(&self, path: &Path) -> std::io::Result<()>` on `RbacBroker`.

## Behavior
- Calls `ensure_initialized`; opens verified parent and existing file without creating; verifies regular/owned/0600/nlink1; acquires exclusive non-blocking audit flock.
- Replays every JSONL line with `read_bounded_audit_line`, `AuditEvent::from_journal`, and `valid_link`; computes seq/head/byte length; rejects incomplete or corrupt chains.
- Refuses existing local `.anchor` or external state witness (`AlreadyExists`) without overwrite/reset.
- Writes local witness via `encode_audit_witness` + `atomic_write_atomic_child`, external witness via `write_audit_external_witness`, syncs journal, and removes partial witnesses on failure.
- `attach_audit_log_path` remains fail-closed with no auto-migration.

## Tests Added
- `legacy_audit_log_migration_preserves_signed_chain_and_enables_attach`
- `legacy_audit_log_migration_refuses_existing_local_or_external_witness`
- `legacy_audit_log_migration_refuses_tampered_or_corrupt_chain`
- `legacy_audit_log_migration_refuses_locked_active_writer`
- `legacy_audit_log_migration_refuses_missing_file`

## Verification
- `rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/rbac.rs > /dev/null`: STATIC_PARSE_OK
- `git diff --check -- crates/wright-kerneld/src/rbac.rs`: DIFF_CHECK_OK
- No builds, tests, or git writes performed per task constraints.
