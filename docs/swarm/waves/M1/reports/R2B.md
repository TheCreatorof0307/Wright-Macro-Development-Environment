# R2B — M1 Verifier-Driven Remediation: Workflow Target Handle

- Wave: M1
- Pod: R2B
- Repo: `wright-sde`
- Write scope: `crates/wright-kerneld/src/oss_sovereign_workflow.rs`, this report only.
- Inputs: `docs/swarm/waves/M1/reports/V2.md` (V2-3, V2-4), `docs/swarm/waves/M1/reports/G7.md`.
- Constraints honored: no `cargo`/`CMake` builds or tests, no git writes, no `rm -rf`, no secrets, no `sudo`, no network, no edits outside owned files.

## Fixes

### V2-3 — Target descriptor owner, hardlink, and safe-mode enforcement

- Added internal `validate_sovereign_target_descriptor(meta, euid)` and applied it to every opened target descriptor:
  - `meta.uid() == euid` (foreign-owned targets rejected);
  - regular targets require `meta.nlink() == 1` (hardlink aliases such as `innocent.rs` -> `.env` rejected);
  - safe mode requires group/other write bits clear and setuid/setgid special bits clear (`meta.mode() & 0o022 != 0 || meta.mode() & 0o6000 != 0` rejected).
- Enforced at initial open in `open_confined_sovereign_target` (`ERR_WORKFLOW_PATH_DENIED`) and at operation-time `reverify()` on both reopened target metadata and the held `target_handle` (`ERR_WORKFLOW_PATH_CHANGED`). This detects mode drift and post-validation hardlink introduction.
- Directory targets are subject to owner and safe-mode checks; their directory link count is intentionally not required to be 1.

### V2-4 — Conservative protected-path classification independent of existence/kind

- Added internal `is_protected_workflow_target(relative_path)` that denies when `is_protected_workspace_path(relative_path, false)` OR `is_protected_workspace_path(relative_path, true)` matches.
- Replaced all existing protected-path checks (pre-open, post-open observed target, and `reverify` rewalk) with the conservative check. Absent targets are no longer treated as files (`is_dir=false`) for policy decisions; protected directory names such as `target`, `node_modules`, `build`, and `dist` are rejected whether absent or existing, and regardless of observed target kind.
- Existing `SovereignTargetKind` enum and public API/signature surface remain unchanged; `Absent` is still preserved as the observed kind for planned targets.

## Permanent tests added

- `confined_target_rejects_hardlink_aliases_and_unsafe_modes`:
  - `innocent.rs` hardlink to protected `.env` rejected by both `open_confined_sovereign_target` and `validate_sovereign_target_path` (`ERR_WORKFLOW_PATH_DENIED`), secret contents unchanged;
  - file modes `0666`, `0664`, and `04755` rejected;
  - group/world-writable directory target mode `0777` rejected;
  - `reverify()` detects target mode drift (`0666`) and post-validation hardlink introduction (`ERR_WORKFLOW_PATH_CHANGED`), and succeeds again after restoring mode before the hardlink.
- `protected_directory_names_rejected_absent_and_existing`:
  - `target`, `node_modules`, `build`, `dist` rejected for both absent and existing-directory cases via both public entry points (`ERR_WORKFLOW_PATH_DENIED`).

## Caller impacts

- `validate_sovereign_workspace_root`, `validate_sovereign_target_path`, and `open_confined_sovereign_target` signatures are unchanged.
- Targets are now stricter: regular files with multiple hard links, foreign-owned targets, group/other-writable or setuid/setgid targets/directories, and protected paths that are absent are rejected fail-closed.
- Existing G7 dirfd holding, `.wright` trust-root reverify, parent identity checks, and symlink/FIFO rejection behavior are preserved.

## Residual risks / unverified

- **UNVERIFIED:** Compile, type-check, tests, clippy, and runtime behavior were not executed (builds/tests prohibited by pod instruction). Validation was syntax-only via `rustfmt --edition 2024 --emit stdout` plus `git diff --check`.
- `nlink == 1` rejects hardlink aliases; it does not track inode denylists across a same-UID rename where a protected secret is renamed to an innocuous path and reduced back to a single link (general same-UID rename boundary noted in G7).
- UID ownership checks rely on `libc::geteuid`, matching the existing module pattern; foreign ownership is enforced in code but not directly exercised by tests because changing ownership requires privilege.

## Validation receipts (verbatim)

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/oss_sovereign_workflow.rs >/dev/null && git diff --check -- crates/wright-kerneld/src/oss_sovereign_workflow.rs && echo VALIDATION_OK && git diff --stat -- crates/wright-kerneld/src/oss_sovereign_workflow.rs
VALIDATION_OK
 .../wright-kerneld/src/oss_sovereign_workflow.rs   | 1204 +++++++++++++++++++-
 1 file changed, 1203 insertions(+), 1 deletion(-)
```

Note: the working tree already contained uncommitted changes in this file relative to `HEAD`; the stat above is the full file diff, not only this pod's delta.
