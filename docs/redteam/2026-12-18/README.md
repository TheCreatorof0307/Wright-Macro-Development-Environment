# Workspace Objects Red-Team Register (2026-12-18)

- Target: `workspace_objects` engine, RPC surface and MCP bridge at commit `59193cd`.
- Method: four disjoint read-only adversarial reviews (validation/parsers,
  filesystem confinement, transaction integrity, RPC/RBAC/MCP surface) with
  probe crates under `/tmp/opencode`; no repository files were modified by the
  reviewers.
- Outcome: no P0/P1. Fix batch shipped in `8ace88b`. Full reports are in this
  directory.

## Fixed in `8ace88b`

| Area | Finding |
|---|---|
| Status query | Quadratic broken-link scan (unindexed `lower(title)` correlated subquery) -> expression index plus indexable split predicates |
| Export | Whole corpus plus a second JSON copy materialized before the 4 MiB limit -> corpus pre-check, early abort, single snapshot transaction |
| Import | `MAX_OBJECTS` bypass -> final count enforced inside the import transaction |
| Import | Overwrite could orphan a `project_id` -> post-merge reference validation inside the transaction |
| Concurrency | Deferred read-to-write upgrade failed instantly with `SQLITE_BUSY` -> `BEGIN IMMEDIATE` |
| Store open | Pre-existing `-wal`/`-shm`/`-journal` used before verification; `nlink` check was a no-op; `.wright` mode unchecked; check-then-open race -> pre-open sidecar verification, `nlink == 1`, `.wright` write-bit check, dirfd pre/post inode identity |
| Store open | Planted database schema executed its own triggers -> defensive mode, triggers disabled, `trusted_schema=OFF`, `cell_size_check`, schema allowlist, `quick_check` on provisioning |
| Parsing | Quadratic duplicate-key detection in the shared JSON parser -> `HashSet` |
| Parsing | Canonical float expansion before the 16 KiB check -> size cap during canonicalization |
| Validation | `.` tags and host-less URLs (for example `http://?x`) accepted -> rejected |
| RPC surface | `workspace_provision` not halted by the kill switch -> added |
| RPC surface | Wrong-typed optional string params silently ignored -> rejected |
| Bridge | Object-returning mutations not marked untrusted -> marked |
| Bridge | Injected `repo_root` could diverge from a caller-supplied `workspace_root` -> kept consistent |
| Bridge | HOME-descendant mode admitted agent/config dot-dirs -> refused |

## Known residuals (not fixed; documented for future work)

- Export remains capped at a 4 MiB `data/objects.json`; very large workspaces
  need a chunked export format.
- A pre-existing WAL can still be replayed by SQLite (no external anchor).
  Restore a store together with its sidecars. The `.wright` write-bit and
  hardlink checks limit this to same-owner access.
- `SQLITE_OPEN_NOFOLLOW` cannot be combined with the `/proc/self/fd` magic path;
  the pre/post inode comparison narrows but does not close the swap race.
- `.wright` group/other read bits (for example `0755`) are still accepted;
  only write bits are rejected.
- Workspace-root denylist gaps in the shared `workspace_scan` (for example
  `/mnt/kira1`), non-atomic multi-file export, ASCII-only title folding,
  same-title backlink ambiguity, source-preserved import revisions
  (`i64::MAX` freezes an object), unkeyed export manifest, and several
  low-severity parser quirks (links inside code fences, nested `[[` merging,
  backslash filename normalization).
- Tier-0 reads still open the store read-write, so WAL/SHM creation and
  sidecar tightening happen on read RPCs.

Each residual is described with repro steps in the corresponding report.
