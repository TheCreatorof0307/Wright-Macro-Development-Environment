# Red-Team Report — Workspace Object Model RPC/RBAC/MCP Wiring

- Target: `wright-sde` @ `59193cd` (main), clean tree at start of review
- Scope: RPC surface, authorization, and bridge policy of the workspace object model
  (`crates/wright-kerneld/src/workspace_objects.rs`,
  `crates/wright-kerneld/src/main.rs` dispatch/allowlists/converters,
  `crates/wright-kerneld/src/rbac.rs`,
  `scripts/wright_mcp_server.py`)
- Mode: read-only analysis. No repo files modified. One report file written.
- Method: full code reading of the target surface, SQLite query-plan and timing
  experiments in `/tmp/opencode` against the exact schema/query text, execution of the
  existing kernel unit tests, and execution of the bridge module with its transport
  stubbed (no daemon contact, no live state touched).

Legend: **VERIFIED** = executed during this review with a receipt; **REASONED** = proven
by code reading only (exact file:line cited).

---

## Summary

| # | Sev | Title | State |
|---|-----|-------|-------|
| 1 | **P2** | Tier-0 `workspace_objects_status` is quadratic in objects x links (unindexed `lower(title)` correlated subquery); single read call can pin a worker for minutes to hours | Plan + timing VERIFIED; end-to-end REASONED |
| 2 | **P2** | Tier-2 `workspace_objects_export` loads every object (and a second full JSON copy) before enforcing the 4 MiB objects-file limit — memory amplification up to ~2-3x the stored corpus | REASONED |
| 3 | **P3** | Bridge validates only `workspace_root`/`repo_root`/`ws_root`; with no active workspace, `open_buffer`/`query_proximity` accept any absolute `path` (kernel falls back to unrestricted local-file behavior) | Bridge forwarding VERIFIED; kernel fallback REASONED |
| 4 | **P3** | `workspace_provision` is audited but not in `KILL_SWITCH_BLOCKED_METHODS`, although it creates the workspace-objects store (and all other sealed stores) | REASONED |
| 5 | **P3** | `workspace_objects_import` does not enforce the `MAX_OBJECTS` (10 000) bound on the final store size; repeated imports grow the store without limit | REASONED |
| 6 | **P3** | Wrong MsgValue types for optional workspace-object parameters are silently treated as "absent" (e.g. `title: 5` on update is a successful no-op; `body: 5` on create stores an empty body) | REASONED |
| 7 | **P3** | Bridge does not mark mutation responses as untrusted content even though update/archive/link echo the full pre-existing object body into model context | VERIFIED (set membership) |
| 8 | **P3** | Tier-0 "read" RPCs write filesystem state: WAL/SHM creation and `chmod 0600` of DB sidecars in `open_store` | chmod REASONED; WAL behavior VERIFIED |
| 9 | **P3** | Bridge injects `repo_root = ACTIVE_WORKSPACE` even when the caller supplied a different `workspace_root`; methods that read `repo_root` then operate on a different workspace than the one validated | REASONED |
| 10 | **P3** | `docs/RBAC-MATRIX.md` has no entry for any of the 13 new workspace-object RPCs | VERIFIED (grep) |
| 11 | **P3** | Bridge HOME-descendant fallback mode treats `~/.gemini`, `~/.qwen`, `~/.hermes`, `~/.local/share` etc. as selectable workspaces (only `.ssh/.gnupg/.aws/.kube/.config/.docker/.netrc/keyrings/wright-sde` are refused) | REASONED |

No P0/P1 (authorization bypass, cross-boundary file read of content, or privilege
escalation) was found in the audited workspace-object surface.

---

## Findings

### 1. P2 — Tier-0 `workspace_objects_status` is quadratic in objects x links

**Where**
- `crates/wright-kerneld/src/workspace_objects.rs:2308-2311` (broken-link count)
- `crates/wright-kerneld/src/workspace_objects.rs:2313-2338` (broken-link list, same subquery, `ORDER BY` forces full evaluation before `LIMIT 100`)
- `crates/wright-kerneld/src/workspace_objects.rs:2339-2385` (per distinct file target: `resolve_confined_existing_or_target` + two statements)
- Same unindexed title lookup per link: `workspace_objects.rs:1169-1175` (`resolve_object_link`), reached from `get_object`, `backlinks`, and `export_objects`.

**Why it is reachable at Tier 0:** `rbac.rs:1835-1840` maps `workspace_objects_status` (and all reads) to `Tier0Observe`; the bridge allows it in the readonly profile (`scripts/wright_mcp_server.py:1218-1220`).

**Attack scenario:** A Tier-2 worker creates up to 10 000 objects whose bodies contain up to 256 wiki links each (`MAX_LINKS_PER_OBJECT`, `workspace_objects.rs:50`), pointing at non-existent targets ("ghost" links). Any later Tier-0/readonly caller calls `workspace_objects_status`; each link row triggers a full scan of `objects` because the correlated `lower(o.title)=lower(l.dst_target)` branch has no index.

**Repro (VERIFIED query plan + scaling, representative schema):**
```
EXPLAIN QUERY PLAN
SELECT COUNT(*) FROM links l WHERE l.dst_kind='object' AND NOT EXISTS
 (SELECT 1 FROM objects o WHERE o.id = l.dst_target OR lower(o.title) = lower(l.dst_target))
  SEARCH l USING COVERING INDEX idx_links_dst (dst_kind=?)
  CORRELATED SCALAR SUBQUERY 1
    SCAN o                      <-- full objects scan per link row

1000 objects x 1000 links:  385.1 ms
2000 objects x 2000 links: 1514.7 ms   (x4)
4000 objects x 4000 links: 5815.8 ms   (x4)
```
Time is proportional to `objects x links`. Extrapolation (REASONED): 1 000 objects x 256 links (~98 s), 10 000 x 2.56 M links (~2.5 h) of CPU inside one RPC. The `broken_links` list query and the file-target canonicalization loop add further work on top; the status handler runs two such scans.

**Expected vs actual:** Expected a bounded status query. Actual: an unauthenticated-content-driven quadratic scan that blocks the serving worker and holds the SQLite connection.

**Fix:** Add an expression index `CREATE INDEX idx_objects_title_lower ON objects(lower(title));` (and use it in `resolve_object_link`), replace the correlated `NOT EXISTS` with a single pass (`LEFT JOIN objects` on id/lower(title)), and cap the number of links inspected by status (or paginate). Optionally add a per-RPC wall-clock budget.
**Test:** Seed 1 000 objects with 1 000 ghost links, assert `workspace_objects_status` completes under 500 ms and returns correct `broken_link_count`; assert no `SCAN o` appears in `EXPLAIN QUERY PLAN`.

---

### 2. P2 — `workspace_objects_export` memory amplification before the size limit

**Where:** `crates/wright-kerneld/src/workspace_objects.rs:2912-2957`
- `2912-2938`: all object ids, then every full object (body up to 1 MiB each) and all comments are loaded into memory.
- `2940-2949`: each object is cloned again into a JSON tree (`object_to_export_json`), then `stringify()` produces one more full copy.
- `2950-2957`: the 4 MiB `objects.json` limit is checked only after all of that.

**Attack scenario:** A Tier-2 caller creates e.g. 3 000 objects with 1 MiB bodies (limit `MAX_BODY_BYTES`, `workspace_objects.rs:45`). A later `workspace_objects_export` allocates ~9 GiB (objects + JSON tree + serialized string) on a 23 GiB laptop, OOM-killing the kernel daemon (which also hosts TENSA/NII-adjacent security state). Even a 1 000-object/1 GiB corpus allocates ~3 GiB before being rejected by the 4 MiB check.

**Expected vs actual:** Expected `LIMIT_EXCEEDED` before large allocation. Actual: full corpus is materialized, then rejected.

**Fix:** Before loading, run `SELECT COUNT(*), COALESCE(SUM(length(body)),0) FROM objects` and reject if over a memory budget; or stream objects one at a time, appending to the objects file and aborting as soon as the accumulated size exceeds `MAX_IMPORT_JSON_BYTES`. Keep the manifest hashing incremental.
**Test:** Build a workspace with 100 objects x 1 MiB bodies; assert export returns `LIMIT_EXCEEDED` and peak RSS delta stays under e.g. 64 MiB (or assert the pre-check SQL rejects before `load_object` is called).

---

### 3. P3 — Bridge allowlist covers only workspace-root keys, not bare path parameters

**Where**
- `scripts/wright_mcp_server.py:768-785` (`rpc_call` validates only `workspace_root`, `repo_root`, `ws_root`, then injects `ACTIVE_WORKSPACE` when non-empty)
- `scripts/wright_mcp_server.py:1184-1226` (`open_buffer` is readonly-allowed)
- `crates/wright-kerneld/src/main.rs:2917-2976` (`enforce_workspace_confinement`); `2947-2971`: when no workspace root is supplied and the kernel has no active root, the path is canonicalized and returned **without confinement**
- `crates/wright-kerneld/src/main.rs:4274-4381` (`open_buffer`); `active_workspace_root` starts as `None` (`main.rs:768`) and is only set by the Tier-3 `set_workspace_root` RPC.

**Attack scenario:** The MCP bridge is launched from `$HOME` (or any unbounded root), so `ACTIVE_WORKSPACE == ""`; the kernel has not had `set_workspace_root` called. A readonly model calls `wright_rpc` (or `wright_open_buffer`) with `{"method":"open_buffer","params":{"path":"/home/kira0/.ssh/id_ed25519"}}`. The bridge forwards it unchanged; the kernel reads the file (up to 16 MiB, `MAX_BUFFER_READ_BYTES`) and returns language, size, SHA-256, and AST span labels.

**Repro (VERIFIED bridge side):**
```python
# cwd=/home/kira0, default env, _wire_call stubbed to record the request
w.ACTIVE_WORKSPACE == ''
w._call_tool("wright_rpc", {"method": "open_buffer", "params": {"path": "/etc/passwd"}})
# -> wire calls: [('open_buffer', {'path': '/etc/passwd'})]
```
Kernel side (REASONED from `main.rs:2931-2971`): no `workspace_root` in params and `active_workspace_root == None` -> `Ok(fs::canonicalize("/etc/passwd"))`, no root check.

**Impact limit (honest):** `open_buffer` returns metadata, hashes and AST labels, not raw content; `query_proximity` returns span kinds/hashes. Content is cached in the daemon but no allowlisted RPC returns it. Impact is arbitrary-file fingerprinting/AST-identifier disclosure plus daemon-side reads of any file the daemon user can read (up to 16 MiB, 128 cached entries = up to 2 GiB per worker).

**Fix:** In `rpc_call`, fail closed for every method that accepts a filesystem path (`path`, `target_path`, `cwd`, ...) when `ACTIVE_WORKSPACE` is empty, or validate those keys with `_check_workspace_root`/`_resolve_rel`. Kernel-side, remove the unrestricted fallback for non-Tier-3 callers or require an explicit `allow_external` (already Tier-3) for paths outside any root.
**Test:** `tests/safety/test_mcp_bridge_security.py`: with `ACTIVE_WORKSPACE=''`, assert `_call_tool("wright_rpc", {"method":"open_buffer","params":{"path":"/etc/passwd"}})` is `POLICY_BLOCKED` and that `_wire_call` is never called.

---

### 4. P3 — `workspace_provision` is not halted by the sovereignty kill switch

**Where:** `crates/wright-kerneld/src/main.rs:3044` (in `MUTATING_RPC_AUDIT_ALLOWLIST`), absent from `KILL_SWITCH_BLOCKED_METHODS` (`main.rs:3056-3092`); handler `main.rs:4635-4659` calls `provision_workspace_stores`, which calls `workspace_objects::provision_workspace_objects_store` (`main.rs:19292`).

**Attack scenario:** With the kill switch armed for a workspace (so `workspace_object_create` etc. are blocked), a Tier-3 caller still runs `workspace_provision` and creates/initializes `.wright/workspace_objects.db` and all other sealed stores in that workspace. The kill switch is documented as halting "mutations/executions" (`main.rs:3480`).

**Expected vs actual:** Expected the same halt as `workspace_replace_quarantine`/`set_workspace_root`; actual: provisioning proceeds.

**Fix:** Add `"workspace_provision"` to `KILL_SWITCH_BLOCKED_METHODS` (it already resolves `workspace_root` via `rpc_workspace_root`).
**Test:** Arm the policy kill switch for a temp workspace, call `workspace_provision`, assert `POLICY_BLOCKED` and that `.wright/workspace_objects.db` was not created.

---

### 5. P3 — `workspace_objects_import` bypasses the `MAX_OBJECTS` bound

**Where:** `crates/wright-kerneld/src/workspace_objects.rs:3883-3888` checks only `items.len() <= MAX_OBJECTS` (per-import), and the final store count is merely reported at `4109` (`count_objects`) with no limit check. Compare `create_object`, which enforces the store limit at `1568-1577`.

**Attack scenario:** A Tier-3 caller imports 10 000 new ids into a store that already holds 10 000 objects (or repeats imports), growing the store without bound. Combined with finding 2 this is the enabler for the export memory blow-up; it also invalidates the documented store bound used for sizing assumptions.

**Fix:** Inside the import transaction, compute `existing_count + new_ids` and reject when it exceeds `MAX_OBJECTS`; or enforce per-import as well as a final `SELECT COUNT(*)`.
**Test:** Fill a store to `MAX_OBJECTS`, import one new object with `overwrite=false`, expect `LIMIT_EXCEEDED` and zero rows added.

---

### 6. P3 — Wrong MsgValue types are silently treated as absent

**Where:** `main.rs:16141-16150` (`workspace_object_update`), `main.rs:16084-16094` (`workspace_object_create`), `main.rs:16230` (`author`), plus `as_str` (`main.rs:1540-1545`).
- `title: MsgValue::Uint(5)` on update -> `as_str` = None -> title unchanged, response `ok:true`.
- `body: MsgValue::Uint(5)` on create -> body stored as `""`.
- `id: 5` on create -> a generated id is used instead of erroring.
- `author: 5` on comment_add -> author becomes `"operator"`.

**Expected vs actual:** Expected `INVALID_ARGUMENT` for a present-but-wrong-typed field (as `priority`, `line`, `expected_revision`, `tags` already do). Actual: silent fallback to default/keep-old, which can mask a caller bug and produce a successful RPC with unexpected state.

**Fix:** Add `as_str_checked(map, key) -> Result<Option<&str>, String>` that errors on present non-string/non-null values and use it for every optional field.
**Test:** `workspace_object_update` with `title: Uint(5)` -> `ok:false`, `code:"INVALID_ARGUMENT"`, title unchanged.

---

### 7. P3 — Mutation responses can carry untrusted workspace content without the trust marker

**Where:** `scripts/wright_mcp_server.py:1173-1179` (`_UNTRUSTED_CONTENT_METHODS`) and `1448-1453` (marking happens only for that set). `workspace_object_update`/`archive`/`link` return the full object (`workspace_objects.rs:1744,1769,1821` -> `main.rs:2241-2265` includes `body` and links). **VERIFIED** set membership:
```
reads untrusted-marked: all 6 True
muts  untrusted-marked: all 7 False
```
**Attack scenario:** Object A was created by another agent with an injected body. Agent B calls `workspace_object_update` on A to change a tag; the response contains A's body and link targets without `content_trust`, so the harness/model treats them as trusted tool output.

**Fix:** Add the object-returning mutations to `_UNTRUSTED_CONTENT_METHODS` (or mark only the `body`/`links` fields of those responses).
**Test:** Assert `_call_tool("wright_workspace_object_update", ...)` result carries `content_trust == "untrusted-workspace-data"` (with `_wire_call` stubbed).

---

### 8. P3 — Tier-0 reads write filesystem state (WAL/SHM creation, sidecar chmod)

**Where:** `workspace_objects.rs:538-618` (`open_store`): `Connection::open_with_flags(... SQLITE_OPEN_READ_WRITE ...)` at `594-597`, `PRAGMA journal_mode=WAL` at `603-605`, `tighten_sidecars` at `611`; `tighten_sidecars` chmods sidecars to `0600` at `404-436`. `with_tx` also chmods at `627`.
**Reachability:** All six read RPCs (`workspace_objects_status` etc., Tier 0) call `open_store`; the readonly MCP profile allows them.

**VERIFIED (SQLite behavior):** reopening a WAL database read-write and reading creates `-wal`/`-shm`:
```
after reopen+read: ['wal.db', 'wal.db-shm', 'wal.db-wal']
```
The chmod is REASONED from code (`fs::set_permissions` only when `mode & 0o077 != 0`; only tightens to 0600, never loosens).

**Impact:** Low: a "read-only" profile mutates `.wright` metadata and can force a `0600` on a hardlinked sidecar owned by the same user. It cannot escalate permissions and cannot modify object rows.

**Fix:** For read RPCs open with `SQLITE_OPEN_READ_ONLY` (skip `journal_mode=WAL` and sidecar chmod), or document that reads may initialize WAL. Keep the RW path for mutations.
**Test:** Provision a store, chmod `-wal` to 0644, call `workspace_objects_status` as a Tier-0 session and assert the mode is still 0644 and no `-shm`/`-wal` was created (this test fails against current code, which sets 0600).

---

### 9. P3 — Bridge can pair a validated `workspace_root` with a different injected `repo_root`

**Where:** `scripts/wright_mcp_server.py:771-785`: explicit roots are validated, then
```
if "workspace_root" not in p and "repo_root" not in p and ACTIVE_WORKSPACE:
    p["workspace_root"] = ACTIVE_WORKSPACE
    p["repo_root"] = ACTIVE_WORKSPACE
```
If the caller passes only `workspace_root=X` and `ACTIVE_WORKSPACE=Y`, then `repo_root=Y` is injected. Handlers that read `repo_root` (e.g. `vcs_init`, `main.rs:4660-4665`) operate on Y while the caller (and the kill-switch check, `main.rs:3094-3104`, which prefers `workspace_root`) reasoned about X.
**Impact:** Workspace confusion; a kill switch armed on Y can be evaded by passing an unarmed X as `workspace_root` for a `repo_root`-consuming method (only when the global latch is not set). Both roots remain allowlisted.
**Fix:** Inject `repo_root` only when the method is known to consume it, and inject the caller-validated `workspace_root` value (not `ACTIVE_WORKSPACE`) when it was provided.
**Test:** Stub `_wire_call`, call `wright_rpc("vcs_init", {"workspace_root": X})` with `ACTIVE_WORKSPACE=Y`, assert the forwarded params contain `repo_root == X` (or no `repo_root`).

---

### 10. P3 — RBAC matrix documentation has no workspace-object rows

**Where:** `docs/RBAC-MATRIX.md` (grep for `workspace_object` returns nothing) while `rbac.rs` registers 13 methods (`rbac.rs:1574, 1667-1672, 1835-1840`).
**Impact:** Operators cannot see that `workspace_objects_import` is Tier 3 (destructive merge) while export is Tier 2, or that reads are Tier 0. Documentation drift in a security-critical matrix.
**Fix:** Add the 13 methods with tiers and a note that import can overwrite objects/comments/links.

---

### 11. P3 — HOME-descendant fallback treats agent/config dot-dirs as workspaces

**Where:** `scripts/wright_mcp_server.py:413-416` (`_HOME_SENSITIVE_SUBDIRS`), `456-520` (`_build_allowed_roots`/`_workspace_allowed`). Only `.ssh .gnupg .aws .kube .config .docker .netrc .local/share/keyrings .local/share/wright-sde` are refused.
**Scenario:** Bridge launched from `$HOME` with no `WRIGHT_MCP_WORKSPACE_ALLOWLIST` -> `HOME_DESCENDANTS_ALLOWED=True`. The model calls `wright_set_workspace` with `~/.gemini` or `~/.qwen` (both accepted), then reads their files at Tier 0 via `crud_read`.
**Fix:** Extend the sensitive list (`.gemini`, `.qwen`, `.hermes`, `.local`, `.cache`, `.mozilla`, `.thunderbird`, `.password-store`, `.git-credentials`, ...) or require an explicit allowlist whenever the initial workspace is `$HOME`.
**Test:** `_workspace_allowed(os.path.join(home, ".gemini"))` must be `False`.

---

## Areas reviewed and found clean

1. **Tier mapping (VERIFIED by code + passing test):** all 13 workspace-object methods are registered exactly once in `required_tier_strict`; the 6 reads are Tier 0 (`rbac.rs:1835-1840`), create/update/archive/link/comment_add/export are Tier 2 (`1667-1672`), import is Tier 3 (`1574`). Import's Tier 3 is justified: with `overwrite=true` it replaces object fields, deletes and re-inserts all links/comments (`workspace_objects.rs:4048-4073`). This matches `creative_*`/`cad_*` (mutations Tier 2, reads Tier 0). Unknown methods fail closed (`rbac.rs:1854`).
2. **Kill-switch and audit coverage of the 7 mutating workspace-object RPCs:** all present in both `MUTATING_RPC_AUDIT_ALLOWLIST` (`main.rs:3048-3050`) and `KILL_SWITCH_BLOCKED_METHODS` (`main.rs:3089-3091`). The only gap is `workspace_provision` (finding 4).
3. **Export/import path confinement:** `dest_dir`/`src_dir` resolve through `resolve_confined_existing_or_target` (rejects `..`, absolute escapes, symlink components, protected paths), export dirs/files are owner-checked, non-group/world-writable, `O_NOFOLLOW`, 0700/0600; import verifies every manifest file's size and BLAKE3 before applying one transaction, requires owner and non-world-writable files, and rejects duplicate manifest paths/object ids/comment ids. Covered by the passing tests (`export_import_roundtrip_idempotency_conflict_and_tamper_detection`, `rejects_symlinked_store_and_policy_violations`).
4. **Duplicate MsgValue map keys:** `map_get` is first-match (`main.rs:1533-1538`) and is used consistently by the kill-switch check and every workspace-object handler; the bridge collapses duplicates to last-wins before encoding (`MsgMap` from `dict`), so no check/use mismatch can be produced through the MCP path.
5. **Numeric/type validation of the strictly parsed fields:** `priority` rejects negative `Int`, oversized `Uint`, strings and floats (`main.rs:1547-1553, 16073-16081, 16119-16127`); `line` is capped to `u32` at the RPC layer and to `MAX_LINE` (10 000 000) in the kernel; `limit` is clamped (list 1..500, search 1..100, comments 1..1000); `offset` is a `u32` and work is bounded by the store size; `expected_revision` is type-checked and used only for comparison. `tags` rejects non-string elements (`main.rs:1609-1624`).
6. **Store hardening:** DB must be a regular owner-owned 0600 file, `.wright` opened with `O_NOFOLLOW`, sidecars verified, foreign/symlinked stores rejected; unbounded workspace roots rejected via `verify_workspace_root` + `is_unbounded_workspace_root`.
7. **Body/JSON/tag bounds:** 1 MiB body, 16 KiB properties, JSON depth 32, 32 tags, 256 links, 4 MiB import JSON, 64 MiB import total, 8/32 MiB attachment caps all enforced before or during parse.

## Test receipt

```
$ CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -j 2 -p wright-kerneld --bin wright-kerneld test_p4_workspace_objects_rpc_roundtrip -- --test-threads 1
test tests::test_p4_workspace_objects_rpc_roundtrip ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 86 filtered out; finished in 0.75s

$ CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -j 2 -p wright-kerneld --lib workspace_objects -- --test-threads 1
test workspace_objects::tests::export_import_roundtrip_idempotency_conflict_and_tamper_detection ... ok
test workspace_objects::tests::fails_closed_until_provisioned_and_enforces_crud_validation ... ok
test workspace_objects::tests::import_comment_id_conflict_rolls_back_entire_transaction ... ok
test workspace_objects::tests::rejects_symlinked_store_and_policy_violations ... ok
test workspace_objects::tests::thousand_object_fixture_roundtrip_preserves_all_links ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 837 filtered out; finished in 2.79s
```
