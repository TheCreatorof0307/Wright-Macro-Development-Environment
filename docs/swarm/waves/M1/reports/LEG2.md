# LEG2 Report

Scope: `crates/wright-kerneld/src/main.rs` only.

- Added explicit bool flag `--migrate-legacy-audit-log` alongside the existing provisioning flags and parsed it in `main()`.
- Included the flag in the provisioning early-exit condition.
- Requires an already-initialized trust root via `RbacBroker::try_new()`; never auto-provisions anchor or RBAC.
- Derives the audit path with `bootstrap_audit_log_path(&sock_path)` and calls `broker.migrate_legacy_audit_log_path(&audit_path)`.
- Prints clear success and returns normally (exit 0) after the provisioning action; exits 1 with explicit error if the trust root is uninitialized or migration fails.
- Ordinary runtime attach/provisioning flags are unchanged. No focused test added because there is no existing easy argument-parsing seam in the binary tests.
- Validation: static parse and `git diff --check` only. No builds or tests run.
