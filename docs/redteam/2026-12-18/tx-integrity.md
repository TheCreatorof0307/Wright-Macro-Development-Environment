# Red-team report: transactions, concurrency, durability and data integrity

**Target:** Wright MDE at `/home/kira0/wright-sde`, commit `59193cd` (`feat(workspace): unified local notes/tasks/projects object model ...`), branch `main`, clean tree.

**Scope:** `crates/wright-kerneld/src/workspace_objects.rs` (5,255 lines) with its wiring in `crates/wright-kerneld/src/main.rs` (RPC arms 15931-16289), `crates/wright-kerneld/src/rbac.rs`, and `scripts/wright_mcp_server.py`. Mission: SQLite durability, transaction rollback, concurrency, idempotency/overwrite semantics, limits/overflow, backlinks, search, export/import determinism.

**Method:** read-only code analysis plus an external probe crate (`/tmp/opencode/redteam-59193cd/probe`, path dependency on `wright-kerneld`, no repo files modified) that exercises the public API and the database directly. The 5 existing unit tests in `workspace_objects::tests` were run first and all passed:

```
$ CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -j 2 -p wright-kerneld --lib workspace_objects -- --test-threads 1
running 5 tests
test workspace_objects::tests::export_import_roundtrip_idempotency_conflict_and_tamper_detection ... ok
test workspace_objects::tests::fails_closed_until_provisioned_and_enforces_crud_validation ... ok
test workspace_objects::tests::import_comment_id_conflict_rolls_back_entire_transaction ... ok
test workspace_objects::tests::rejects_symlinked_store_and_policy_violations ... ok
test workspace_objects::tests::thousand_object_fixture_roundtrip_preserves_all_links ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 837 filtered out; finished in 2.91s
```

Probe run: `cd /tmp/opencode/redteam-59193cd/probe && CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo run -j 2 --offline -q`. Every check below labelled VERIFIED was executed by that probe (or by the command shown); REASONED findings are from code reading only.

**Context that matters for reachability:** the daemon runs 2 fast + 2 heavy worker threads (`main.rs:18935-18950`), and the workspace-object RPCs go to the `HeavyIo` lane (`main.rs:18540-18594`). Two concurrent workspace-object RPCs are therefore normal, each opening its own SQLite connection.

---

## Findings at a glance

| # | Sev | Status | Title |
|---|-----|--------|-------|
| F1 | P2 | VERIFIED | Import bypasses `MAX_OBJECTS` |
| F2 | P2 | VERIFIED | Overwrite import can change `kind` and orphan other objects' `project_id` |
| F3 | P2 | VERIFIED | Overwrite import replaces instead of merging: local comments/links/tags and archive state are silently destroyed |
| F4 | P2 | VERIFIED | Concurrent writers get an immediate `SQLITE_BUSY` mapped to `IO_ERROR`; `busy_timeout` does not apply to read-then-write RPCs and there is no retry |
| F5 | P2 | REASONED | Export is not a consistent snapshot (no read transaction) |
| F6 | P2 | VERIFIED | Export is impossible for a legitimate store once `data/objects.json` exceeds 4 MiB |
| F7 | P3 | VERIFIED | An imported `revision = i64::MAX` permanently freezes the object |
| F8 | P3 | VERIFIED | Backlinks attribute one link to every object sharing a title |
| F9 | P3 | VERIFIED | Title resolution and search are ASCII-only case-insensitive |
| F10 | P3 | VERIFIED | Export is not deterministic: `manifest.json` embeds `exported_ms` |
| F11 | P3 | REASONED | Provisioning is not atomic; a crash or concurrent provision can leave the store unopenable (`INTEGRITY_ERROR`) |
| F12 | P3 | REASONED | `with_tx` can report failure after the commit is already durable |
| F13 | P3 | REASONED | Unkeyed BLAKE3 manifest detects corruption, not tampering by a workspace writer |
| F14 | P3 | REASONED | Attachment path uses a 64-bit hash prefix; a collision makes import fail closed |
| F15 | P3 | REASONED | MCP/RBAC mismatch: import is exposed to the Tier-2 `worker` profile but the kernel requires Tier 3 |

---

## F1 - P2 - Import bypasses `MAX_OBJECTS` (VERIFIED)

**Location:** `workspace_objects.rs:43` (`MAX_OBJECTS = 10_000`), enforced by `create_object` at `1568-1577`, but the import path only checks the number of *incoming* items at `3883-3888` and never checks the resulting total inside the merge transaction at `3992-4107`.

**Failure scenario:** a workspace is at (or near) the object cap. `workspace_objects_import` adds objects anyway. Since there is no delete RPC (only archive, and archived objects still count toward the cap at `1569-1571`), the store's documented bound is effectively unenforceable.

**Repro:** seed 10,000 objects, then import 2.

**Receipt:**
```
max_objects_import_bypass | object_count after bulk seed = 10000
max_objects_import_bypass | create_object at 10_000 -> Err(LIMIT_EXCEEDED: workspace object limit 10000 reached)
max_objects_import_bypass | import of 2 objects into 10_000-object store -> Ok(imported=2, object_count=10002)
max_objects_import_bypass | final object_count = 10002 (MAX_OBJECTS = 10_000)
```

**Expected vs actual:** expected `LIMIT_EXCEEDED` once the total would exceed 10,000; actual 10,002 and repeatable upward.

**Fix:** inside the import transaction (after re-reading the current count, before inserting), reject when `current_count + number_of_new_ids > MAX_OBJECTS`. Add a test that imports into a store seeded at `MAX_OBJECTS - 1` (one object succeeds, two fail and roll back).

---

## F2 - P2 - Overwrite import can change `kind` and orphan other objects' `project_id` (VERIFIED)

**Location:** `workspace_objects.rs:4031-4045` (overwrite copies `source.kind` and `source.project_id` unconditionally), `3959-3989` (pre-import project validation only inspects the *imported* objects against `final_kinds`), `1679` (`validate_project_ref` runs on update), `2308-2311` (status only checks links, not `project_id`).

**Failure scenario:** object `proj_x` is a project referenced by task `task_y.project_id`. A backup from another workspace (or an earlier state) contains `proj_x` as a note. `import overwrite=true` changes `proj_x.kind` to `note`. `project_id` has no foreign key (`SCHEMA_SQL:92`), no post-import revalidation, and no status report, so the orphan is silent - until the next unrelated edit of `task_y`, which fails because `validate_project_ref` sees `proj_x` is no longer a project. The task is then un-editable unless the client knows to clear `project_id`.

**Repro:** create `proj_x` (project) and `task_y` (`project_id=proj_x`); import a hand-built export containing `proj_x` as a note with `overwrite=true`; then update `task_y`'s title.

**Receipt:**
```
project_orphan_after_kind_overwrite | overwrite import changed proj_x kind -> overwritten=1 skipped=0
project_orphan_after_kind_overwrite | proj_x kind now = note
project_orphan_after_kind_overwrite | task_y.project_id still = Some("proj_x") (no FK, no post-import validation)
project_orphan_after_kind_overwrite | status reports object_count=2 broken_link_count=0 (orphan project_id invisible)
project_orphan_after_kind_overwrite | update task_y (unrelated title edit) -> Err(INVALID_ARGUMENT: project_id 'proj_x' does not reference a project object)
```

**Expected vs actual:** expected the import to reject (or repair/clear/report) the kind change that invalidates existing references; actual import succeeds and poisons the child object.

**Fix:** before applying an overwrite that changes `kind`, validate every existing object whose `project_id` references it (or simply reject `project -> non-project` transitions while referrers exist), and add the same orphan check to `workspace_objects_status`. Test: import a project as a note while a task references it; expect `CONFLICT`/`INVALID_ARGUMENT`, or assert the reference is cleared and reported.

---

## F3 - P2 - Overwrite import replaces instead of merging; local state is silently destroyed (VERIFIED)

**Location:** `workspace_objects.rs:4020-4074` (overwrite deletes all links `4048-4052` and all comments `4056-4060`, replaces tags `4047`, and resets `archived`/`archived_ms`/`revision` from the source `4041-4045`), `3947-3954` (the conflict message says "pass overwrite=true to merge"), `4027` (`existing_object_equivalent` skips only byte-identical objects).

**Failure scenario:** the common restore flow - export, keep working (archive an object, add a comment), re-import the backup with `overwrite=true`. Any local change makes the object non-equivalent, so it is overwritten: the local comment, tags, explicit links and archive state are gone, and the revision even moves backwards. Without `overwrite`, the whole import is refused, even though only one object differs.

**Receipts:**
```
reimport_after_archive_resurrects | after archive: archived=true revision=2
reimport_after_archive_resurrects | re-import overwrite=false -> Err(CONFLICT: 1 object id(s) already exist (note_z); pass overwrite=true to merge)
reimport_after_archive_resurrects | re-import overwrite=true -> imported=0 overwritten=1 skipped=0
reimport_after_archive_resurrects | after overwrite import: archived=false revision=1 (local archive undone)
overwrite_import_discards_local_comment | comments before re-import = 1
overwrite_import_discards_local_comment | overwrite import (overwritten=1 skipped=0) -> comments after = 0
```

**Expected vs actual:** the message promises a merge; the implementation is a per-object replace with no merge and no report of what was discarded (`ImportReport` has no lost-comment/lost-link counters).

**Fix:** either implement merge semantics (union tags, append comments by id, keep local archive state unless the source is newer) or rename the wording to "replace" and make the report list overwritten ids plus discarded comment/link counts. At minimum, never move `revision` backwards. Test: archive + comment locally, re-import, assert the documented semantic.

---

## F4 - P2 - Concurrent writers get an immediate `SQLITE_BUSY` mapped to `IO_ERROR`; `busy_timeout` is ineffective for read-then-write RPCs (VERIFIED)

**Location:** `workspace_objects.rs:599-600` (`busy_timeout(5s)`), `620-629` (`with_tx` uses `unchecked_transaction`, i.e. `BEGIN DEFERRED`), `182-187` (`db_err` maps every SQLite failure to `IO_ERROR`).

**Failure scenario:** every write RPC reads before it writes (`create_object` counts, `update_object`/`archive_object`/`add_link`/`add_comment` load the row, `import_objects` loads existing rows). In WAL mode, once a transaction has a read snapshot, the write-lock upgrade does **not** invoke the busy handler: it fails immediately with `SQLITE_BUSY` (extended code 5), or `SQLITE_BUSY_SNAPSHOT` (517) if a competing writer committed after the snapshot. The 5 s busy timeout only helps a "blind" write. The RPC surfaces a generic `IO_ERROR: ... database is locked`; the client has no retry hint and the `expected_revision` OCC path never gets a chance to report `CONFLICT`.

**Repro:** hold `BEGIN IMMEDIATE; UPDATE ...` on the store from a second connection, then call `update_object`; then repeat with raw connections to compare a blind write and a read-then-write.

**Receipts:**
```
busy_error_mapping | update_object under active writer -> Err(IO_ERROR: workspace objects store update object: database is locked) after 804.848µs
busy_error_mapping | blind write (no prior read) -> Some("database is locked") after 5.011446059s
busy_error_mapping | read-then-write under active writer -> code=DatabaseBusy extended=5 after 15.678µs (busy_timeout=5s)
busy_error_mapping | summary: update_object failed in 804.848µs; busy_timeout only applies to writes without a prior read
busy_snapshot_immediate | deferred read-then-write after competing commit -> code=DatabaseBusy extended=517 msg=Some("database is locked") after 24.405µs
```

**Expected vs actual:** expected either serialization (wait up to 5 s) or a retryable `CONFLICT`/`RETRY` code; actual immediate `IO_ERROR` with no retry. No data is lost (the failed transaction rolls back), but concurrent clients see spurious failures.

**Fix:** begin write transactions with `TransactionBehavior::Immediate` (the busy handler then serializes writers properly), or retry on `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT` with a bounded backoff, and map exhaustion to a distinct retryable code. Test: two threads updating the same object with distinct fields and `expected_revision`; assert one succeeds and the other returns `CONFLICT`, never `IO_ERROR`.

---

## F5 - P2 - Export is not a consistent snapshot (REASONED)

**Location:** `workspace_objects.rs:2904-2938` - `export_objects` reads the id list (`2914-2923`) and then each object (`load_object`, `1326-1333`: base row, tags, links as three separate statements) with no surrounding read transaction. WAL gives a snapshot per statement, not per export.

**Failure scenario:** an export running while another RPC updates an object can serialize a mixed state: e.g. the base row (body/revision/title) from before the update with tags or links from after it, or object A at an old revision and object B at a new one. The manifest then hashes exactly that mixture, so the resulting backup verifies as intact and imports cleanly - it is internally consistent but was never a state of the database. Same class: `query_summaries` counts and pages in separate statements (`2156-2167`), and `workspace_objects_status` aggregates many separate reads (`2274-2400`).

**Repro/test proposal:** in a test-only loop, export a large workspace while a writer alternates an object's body+tags; assert every exported object's `(body, tags, links)` are mutually consistent. Currently there is no read transaction that would guarantee it.

**Expected vs actual:** expected a point-in-time backup; actual a possibly torn one, silently.

**Fix:** wrap the whole export in one `BEGIN DEFERRED` read transaction (snapshot in WAL) and commit/rollback at the end. Same for the status/count aggregation if exact counts matter.

---

## F6 - P2 - Export is impossible once `data/objects.json` exceeds 4 MiB (VERIFIED)

**Location:** `workspace_objects.rs:2950-2957` (export refuses when the serialized object file exceeds `MAX_IMPORT_JSON_BYTES = 4 MiB`, line 64), while a single body may be 1 MiB (line 45) and the store may hold 10,000 objects (line 43).

**Failure scenario:** a perfectly valid store - here only 5 notes with 1 MB bodies out of 10,000 allowed - cannot be exported at all. Since export is the only backup/portability path for objects, the effective usable workspace is far below the documented limits, and `workspace_objects_import` can never restore what was never exportable.

**Receipt:**
```
export_size_cap_blocks_backup | object_count=5 (MAX_OBJECTS=10000), body bytes each=1_000_000
export_size_cap_blocks_backup | export -> Err(LIMIT_EXCEEDED: export data/objects.json exceeds 4194304 bytes; reduce objects or body size)
```

**Expected vs actual:** expected a workspace within the object/body limits to be exportable; actual hard failure at ~4 MiB.

**Fix:** raise or remove the 4 MiB cap (the importer already reads up to 16 MiB per file and 64 MiB total), or shard `objects.json` into multiple manifest-listed chunks. Test: 5 MB of objects round-trips.

---

## F7 - P3 - Imported `revision = i64::MAX` permanently freezes the object (VERIFIED)

**Location:** `workspace_objects.rs:378-380` (`u64_to_i64`), `1352` (revision stored), `1716`, `1765`, `1817` (`revision.saturating_add(1)`), `3523-3526` (import accepts any `revision >= 1`).

**Failure scenario:** an import (or a future RPC) stores `revision = i64::MAX`. The next update saturates to `2^63`, which `u64_to_i64` rejects: the whole transaction rolls back and the object can never be updated, archived, restored, or linked again. Only comments still work (they do not touch the object row), and re-importing with `overwrite=true` and a lower revision is the only escape.

**Receipt:**
```
revision_overflow_freezes_object | imported revision = 9223372036854775807
revision_overflow_freezes_object | update -> Some(("INVALID_ARGUMENT", "revision exceeds i64 range"))
revision_overflow_freezes_object | archive -> Some(("INVALID_ARGUMENT", "revision exceeds i64 range"))
revision_overflow_freezes_object | add_link -> Some(("INVALID_ARGUMENT", "revision exceeds i64 range"))
revision_overflow_freezes_object | add_comment -> Ok
```

**Fix:** cap imported `revision` at `i64::MAX - 1` (or clamp on read), and treat saturation as `LIMIT_EXCEEDED` with a recoverable path instead of a generic conversion error. Test: import at the cap, update once succeeds.

---

## F8 - P3 - Backlinks attribute one link to every object sharing a title (VERIFIED)

**Location:** `workspace_objects.rs:1840-1846` (incoming query matches `l.dst_target = id OR lower(l.dst_target) = lower(title)` for the requested object), versus `1159-1176` (resolution picks a single object: exact id first, else the lowest id among title matches).

**Failure scenario:** two objects are titled "Shared Page" (titles are not unique). One link `[[Shared Page]]` resolves to the lower id, but `backlinks` reports it as incoming for both. Renaming the first object silently retargets the link to the second. Backlink lists can therefore not be trusted as an ownership record when titles collide.

**Receipt:**
```
backlink_duplicate_title_ambiguity | [[Shared Page]] resolved=true resolved_id=Some("aaa_shared")
backlink_duplicate_title_ambiguity | backlinks(aaa_shared).incoming = 1 ; backlinks(bbb_shared).incoming = 1
backlink_duplicate_title_ambiguity | after renaming aaa_shared: [[Shared Page]] resolved_id=Some("bbb_shared") (link silently retargeted)
backlink_duplicate_title_ambiguity | backlinks(aaa_shared).incoming after rename = 0
```

**Fix:** make the backlink query use the same resolution rule as `resolve_object_link` (exact id, else only the lowest-id title match), or forbid duplicate titles at create/update. Test: two same-title objects, one link, exactly one backlink owner.

---

## F9 - P3 - Title resolution and search are ASCII-only case-insensitive (VERIFIED)

**Location:** `workspace_objects.rs:1170` and `1843` (`lower(title)` in SQLite, which folds ASCII only), `2104-2110` (search lowercases the term in Rust with `to_ascii_lowercase` and compares with SQLite `lower()`).

**Failure scenario:** a title `Éclair` cannot be reached with `[[éclair]]` or searched as `éclair`; `Eclair`/`eclair` works. This is an inconsistency users will hit with non-ASCII titles, tags or bodies.

**Receipt:**
```
unicode_case_folding | [[éclair]] vs only title 'Éclair' resolved=false ; [[eclair]] vs only title 'Eclair' resolved=true
unicode_case_folding | search 'éclair' total=1 includes_title_Éclair=false ; search 'Éclair' total=1
```

**Fix:** store a normalized (Unicode case-folded) title/search column and match on it, or document ASCII-only matching explicitly. Test with `É`/`é`, `İ`, `ß`.

---

## F10 - P3 - Export is not byte-deterministic: `manifest.json` embeds `exported_ms` (VERIFIED)

**Location:** `workspace_objects.rs:3067` (`exported_ms = now_ms()`), `3102` (written into the manifest), `3122-3129` (manifest hashed and written last).

**Failure scenario:** two exports of the same unchanged database produce different `manifest.json` (and therefore different `manifest_blake3`), which defeats reproducible backups and content-addressed comparisons. `data/objects.json` and the Markdown files are deterministic.

**Receipt:**
```
export_determinism | data/objects.json identical=true ; notes/det_a.md identical=true ; manifest.json identical=false
export_determinism | manifest.json identical after normalizing exported_ms = true
```

**Fix:** drop `exported_ms` from the hashed manifest (or move it to a non-hashed sidecar), or accept the non-determinism explicitly in the docs. Test: two exports compare byte-identical.

---

## F11 - P3 - Provisioning is not atomic; crash or concurrency leaves an unopenable store (REASONED)

**Location:** `workspace_objects.rs:438-477` (`ensure_schema` runs `CREATE TABLE IF NOT EXISTS` and two unconditional `INSERT`s outside a transaction; `workspace_id` uses `INSERT OR REPLACE`).

**Failure scenario:**
- Crash after the DDL but before `meta.schema_version`/`workspace_id`: the next non-provisioning open reports `INTEGRITY_ERROR: schema_version metadata is missing` (line 516-521) rather than the documented `NOT_PROVISIONED`, so a client will not know to re-run `workspace_provision`.
- Two concurrent provisions both read "missing" and both insert: one gets a `UNIQUE` failure surfaced as `IO_ERROR` despite the documented idempotency (line 631).
- Both read a missing `workspace_id`: the second `INSERT OR REPLACE` changes the workspace identity (line 470-474), which is embedded in every later export manifest.

**Fix:** wrap `ensure_schema` in one `IMMEDIATE` transaction with `INSERT OR IGNORE` for the meta keys. Test: provision from two threads; kill -9 style fault injection between DDL and meta insert.

---

## F12 - P3 - `with_tx` can report failure after the commit is durable (REASONED)

**Location:** `workspace_objects.rs:620-629` - `tx.commit()` runs, then `tighten_sidecars(&store.wright_path)` runs; a chmod/stat error there is returned to the caller even though the data is committed. A client that retries an import then sees `CONFLICT` (or a skip) for data that was actually applied.

**Fix:** treat post-commit sidecar tightening as best-effort (log, do not fail the RPC), or tighten before the commit.

---

## F13 - P3 - The manifest is unkeyed BLAKE3: corruption detection, not tamper detection (REASONED)

**Location:** `workspace_objects.rs:3099-3129` and the verification at `3788-3857`.

An attacker who can write into the export directory can rewrite `data/objects.json` and recompute the manifest hashes; the test at `5020-5065` only proves detection of accidental/naive corruption. This is fine for the stated "integrity" purpose but should not be sold as tamper-proofing. If tamper evidence is required, sign the manifest (the project already has PQ signing infrastructure).

---

## F14 - P3 - Attachment path uses a 64-bit hash prefix; collision makes import fail closed (REASONED)

**Location:** `workspace_objects.rs:3022-3030` (`attachments/{hash[..16]}_{sanitized_name}`), `3027` (second path with the same name is not written), `3038-3044` (files map keeps only the first entry per path), `3842-3857` (each attachment entry must match the single verified file).

If two different attachments share the same 16-hex BLAKE3 prefix *and* the same sanitized basename, only one file is written while both entries are listed in `manifest.attachments`; import then rejects the whole export because the second entry does not match. Fail-closed, but a backup that can never be restored. Fix: use the full hash or a per-entry disambiguator, and verify that `attachments` paths are unique at export time.

---

## F15 - P3 - MCP/RBAC mismatch for `workspace_objects_import` (REASONED)

**Location:** `rbac.rs:1573-1574` (`workspace_objects_import` requires `Tier3Commit`), `rbac.rs:1667-1672` (`workspace_objects_export` and the mutating object RPCs are `Tier2Execute`), `scripts/wright_mcp_server.py:1090-1102` (import tool advertised), `1184-1226` (`_READONLY_RPC_METHODS`), `1448-1453` (generic dispatch) and `596-648` (the `worker` profile mints a `VerifierNode`, tier 2).

The `worker` MCP profile can call `wright_workspace_objects_import`, but the kernel will always deny it (tier 2 < tier 3), while `workspace_objects_export` works. That is fail-closed (no integrity risk) but the tool surface is misleading; either gate import on `PROFILE_TIER >= 3` in the bridge or document that imports require the `elevated` profile. `workspace_provision` is correctly only called from the elevated profile (`1280-1288`).

---

## Minor observations (not ranked)

- **New DB file is fsync'd but not its directory entry** (`workspace_objects.rs:552-580`): a crash right after first provisioning can lose the file name; provisioning is idempotent, so impact is limited to having to re-run it.
- **No link removal / no delete-object RPC**: labels of duplicate links cannot be changed (`add_link` returns early on `link_exists`, `1793-1795`) and archived objects keep occupying `MAX_OBJECTS` slots (`1569-1571`).
- **Wiki-link extraction ignores Markdown code fences** (`1093-1127`): `[[...]]` inside a code block becomes a real link/backlink.
- **Search with an empty query returns the whole page set** (`2229-2232`), and a match only in title/tags/properties yields a snippet from the start of the body rather than the match (`2197-2220`).
- **Import accepts `updated_ms < created_ms` and `archived_ms` on non-archived objects** (`3515-3532`: `archived_ms` is only read when `archived` is true, but the inverse ordering is never validated). List ordering by `updated_ms` can then be surprising.

---

## Areas examined and found clean

- **Import transaction rollback:** the entire merge (objects, tags, links, comments, overwrite deletes) runs in one `with_tx` (`3992-4107`). The existing comment-id conflict test passes, and I added a mid-merge failure that the suite does not cover: a second object with `revision = u64::MAX` fails after the first object was inserted -
  `import_revision_overflow_rolls_back | import -> Err(INVALID_ARGUMENT: revision exceeds i64 range)` and `after failed import: object_count=0 tag_count=0 link_count=0 comment_count=0`. Untested-looking paths (duplicate tag, link PK collision) are safe by construction because they use `INSERT OR IGNORE` (`1391-1418`) and the comment conflict is mapped to `CONFLICT` (`4143-4153`).
- **Uniqueness pre-checks:** duplicate object ids and duplicate comment ids inside one import are rejected before the transaction (`3903-3919`).
- **Project references within an import:** validated against the post-import kind map (`3959-3989`).
- **Crash consistency of the database:** WAL + `synchronous=FULL` (`601-605`), one transaction per import; the WAL is checkpointed at connection close, and every RPC opens/closes its own connection, so no unbounded WAL growth was found in normal operation.
- **Export file atomicity:** every file is written to a private temp file, fsync'd, renamed, and the parent directory fsync'd (`2501-2569`); the manifest is written last. A crash leaves a partial directory, which fails closed on import because the manifest is missing or does not match.
- **Import source verification:** size and BLAKE3 of every manifest-listed file are checked before parsing (`3788-3840`); `read_file_bounded_regular` checks dev/ino and re-checks lengths (`2571-2647`).
- **LIKE escaping:** `%`, `_` and `\` are escaped and `ESCAPE '\'` is used (`2064-2073`, `2103-2113`); verified with `100%`, `_`, `\` (each total=1).
- **Per-object limits and list clamps:** 32 tags, 256 links, 1000 comments, list limit 500 (default 100), search limit 100, offset pass-through - verified (`limits_and_clamps`: 33 tags -> `LIMIT_EXCEEDED`, 257th link -> `LIMIT_EXCEEDED`, 1001st comment -> `LIMIT_EXCEEDED`, `limit=u32::MAX` -> 500 rows, `limit=0` -> 100 rows, `offset=550` -> 50 rows).
- **Idempotency of an unmodified export:** re-import with `overwrite=true` yields `skipped_count == object_count` and 100% link preservation (existing unit test and RPC test at `main.rs:27719-27720`).
- **RBAC tiers:** reads are Tier 0, mutations/export Tier 2, import/provision Tier 3 (`rbac.rs:1573-1574`, `1667-1672`, `1835-1840`); unknown methods fail closed (`1853-1855`).

## Review limits

- No repo files were modified; all experiments ran from `/tmp/opencode/redteam-59193cd`.
- F5 (torn export) and F11-F15 are reasoned from the code and SQLite's documented snapshot semantics; they were not reproduced with a deterministic interleaving.
- IO-error injection (ENOSPC/EIO) was not performed; rollback on mid-transaction errors was verified with a logic error instead, which exercises the same `with_tx` drop-and-rollback path.
