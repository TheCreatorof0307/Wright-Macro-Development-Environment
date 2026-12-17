# M1 R2A Remediation Report — CRUD `.wright` Mode Validation (V2-1)

Status: implementation complete; compile/test execution NOT RUN (pod rule forbids cargo/CMake builds/tests).

## Write scope

- `crates/wright-kerneld/src/crud.rs`
- `docs/swarm/waves/M1/reports/R2A.md`

## V2-1 remediation (VERIFIED by source inspection)

- Added `is_safe_wright_dir_mode`, `wright_dir_identity_ok`, and `validate_wright_dir_handle` in `crud.rs`. An opened `.wright` directory handle is now rejected fail-closed unless it is a directory, owned by the current euid, and has no group/other bits (`mode & 0o077 == 0`) and no setuid/setgid/sticky special bits (`mode & 0o7000 == 0`). No chmod-repair is performed on pre-existing directories; `open_wright_dir_verified` calls remain unchanged and are followed by handle validation on both the read/resolve path (`resolve_crud_path`) and the mutation/lock path (`acquire_crud_flock`).
- Preserved G5 dirfd/no-follow confinement and all public CRUD APIs/signatures.
- Updated existing CRUD tests that created `.wright` with default/0755 modes so they exercise their intended conditions under a private `.wright` (chmod 0700 in the trash-symlink and lock-FIFO fixtures; roundtrip test now first asserts 0755 is rejected with `POLICY_BLOCKED` and left unchanged, then proceeds with 0700 and asserts 0700 is preserved).
- Added deterministic test `crud_rejects_unsafe_wright_modes_foreign_and_symlink_without_chmod_repair` covering modes 0755, 0777, 000, 555 (rejection plus mode unchanged, and no target mutation), positive 0700 acceptance/preservation, symlinked `.wright` rejection without touching outside target or modes, and foreign-ownership rejection via the pure identity predicate (unprivileged tests cannot chown a real directory to another uid).

## Validation receipts (verbatim)

Command:

```
cd /home/kira0/wright-sde && rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/crud.rs > /tmp/opencode/crud_r2a_rustfmt.out 2> /tmp/opencode/crud_r2a_rustfmt.err; rc=$?; echo "rustfmt_exit=$rc"; wc -c /tmp/opencode/crud_r2a_rustfmt.out; cat /tmp/opencode/crud_r2a_rustfmt.err; git diff --check; echo "git_diff_check_exit=$?"
```

Output:

```
rustfmt_exit=0
93934 /tmp/opencode/crud_r2a_rustfmt.out
git_diff_check_exit=0
```

## Residual / unverified

- Compile and test status is UNVERIFIED because builds/tests are forbidden in this pod; verify with the M1 serial verification step.
