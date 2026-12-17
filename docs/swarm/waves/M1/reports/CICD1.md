# CICD1 Report — Explicit Legacy `cicd.db` Anchor Adoption

## Scope

Owned files only:

- `crates/wright-kerneld/src/cicd.rs`
- `docs/swarm/waves/M1/reports/CICD1.md`

No builds, tests, git writes, network, secrets, or other file edits were performed; validation was limited to static parse and `git diff --check`.

## Problem

`provision_cicd_store` calls `open_cicd_db_inner(..., true, true)`. An existing `.wright/cicd.db` without `.wright/cicd.anchor` previously hit the `exists != anchor_present` guard and failed `cicd.db integrity anchor is missing`, leaving the legacy workspace unrecoverable through the explicit provisioning path.

## Changes

### `publish_cicd_anchor`

- Added `replace_existing: bool` parameter while preserving atomic temp-create (`0600`, `O_EXCL`/`O_NOFOLLOW`), fsync, metadata verification, and directory fsync.
- `replace_existing == true` keeps the existing `fs::rename` behavior for verified transitions and initialization.
- `replace_existing == false` uses `libc::renameat2(..., RENAME_NOREPLACE)`, so an existing anchor (valid or invalid) is never overwritten; `AlreadyExists` maps to `INTEGRITY_ERROR` and temp cleanup runs.
- All existing callers pass `true`; only legacy adoption passes `false`.

### `open_cicd_db_inner`

- Removed the blanket `exists != anchor_present` rejection and split the cases:
  - `!exists && anchor_present` still fails closed as orphan anchor.
  - `exists && !anchor_present && !allow_bootstrap` still fails closed with `cicd.db integrity anchor is missing`; runtime reads/writes (`allow_bootstrap=false`) never adopt.
  - `!exists && !allow_bootstrap` still rejects missing genesis.
  - `exists && !anchor_present && allow_bootstrap` sets `adopt_legacy_anchor` for explicit provisioning only.
- Existing database path remains unchanged: acquire `cicd.lock`, verify db metadata before/after open (regular, owned, `nlink=1`, `0600`), open without `SQLITE_OPEN_CREATE`, enforce WAL journal mode, `PRAGMA quick_check = ok`, then:
  - normal verified path calls `verify_cicd_anchor` unchanged;
  - adoption path computes `cicd_db_mac(canon_root, &conn)` (which reads schema plus all ledger tables, proving schema/data readability) and calls `publish_cicd_anchor(canon_root, &mac, false)`.
- Legacy adoption never creates/recreates `cicd.db`, never runs schema init, never quarantines, and never touches an existing anchor.

## Tests Added

- `legacy_cicd_db_without_anchor_requires_explicit_provisioning`
  - seeds a store with existing rows and provisioning marker, removes only `cicd.anchor`;
  - verifies runtime `list_persisted_runs`, `list_persisted_releases`, `persist_run_snapshot`, `with_cicd_write`, and `open_cicd_db` all fail closed and never publish an anchor;
  - verifies explicit `provision_cicd_store` publishes a `0600`/`nlink=1` 64-byte anchor, rows remain readable, a second provisioning call is idempotent (anchor bytes unchanged), and a verified write works and rotates the anchor through normal transitions.
- `legacy_cicd_adoption_refuses_corrupt_db_without_publishing_anchor`
  - corrupts an existing legacy db after removing its anchor and sidecars;
  - verifies explicit provisioning is refused, no anchor is published, and corrupt db bytes are not rewritten.
- `legacy_cicd_adoption_refuses_existing_invalid_or_orphan_anchor`
  - verifies an invalid existing 64-hex anchor is refused and byte-preserved;
  - verifies an orphan anchor without db is refused and no db is created.

## Verification (static only)

- `rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/cicd.rs > /dev/null` -> exit 0 (`STATIC_PARSE_OK`)
- `git diff --check -- crates/wright-kerneld/src/cicd.rs` -> exit 0 (`DIFF_CHECK_OK`)

No cargo/cmake build or runtime test execution was performed per pod constraints.
