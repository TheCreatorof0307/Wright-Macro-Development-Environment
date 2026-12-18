# Red-team report: validation and parsing

- **Target:** Wright MDE, commit `59193cd` ("feat(workspace): unified local notes/tasks/projects object model ...")
- **Worker mission:** validation & parsing attacks only (properties JSON, wiki-link parser, snippets, field validators, file-link normalization, error-message content, JSON export/import fidelity), plus the RBAC/MCP gating of the new `workspace_object_*` RPCs.
- **Constraints honoured:** read-only analysis; no repo file modified (`git status --short` is empty after the work); no commit/push; builds wrote only to `/mnt/kira1/build/wright-sde/cargo`; the one report is this file.
- **Repo:** `/home/kira0/wright-sde` on PolyARCH (Linux, 4C/8T, 23 GiB RAM).

## Method and receipts

1. **Code reading** of `crates/wright-kerneld/src/workspace_objects.rs` (4,367 lines read in full), `creative_suite.rs` (JSON parser and workspace-root checks), `workspace_scan.rs` (`resolve_confined_existing_or_target`), `vcs.rs` (protected-name policy), `main.rs` (RPC arms), `rbac.rs` (tier mapping), `scripts/wright_mcp_server.py` (allowlist/readonly gating).
2. **Existing engine tests** (baseline, unmodified repo):
   `CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -p wright-kerneld --lib workspace_objects -j 2 -- --test-threads 2`
   → `5 passed; 0 failed ... finished in 3.55s`.
3. **Live probe against the real crate** (`/tmp/opencode/redteam-59193cd/validation-parser-probe`, a cargo project that depends on `wright-kerneld` by path and calls only the public API: `create_object`, `update_object`, `add_link`, `add_comment`, `search_objects`, `export_objects`, `import_objects`, ...). Full probe output: `/tmp/opencode/redteam-59193cd/probe-output.log`. Build/run:
   `CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo CARGO_NET_OFFLINE=true cargo run -j 2`
   Cases labelled **VERIFIED** below were actually executed through this probe (or the test suite); cases labelled **REASONED** are code-reading conclusions only.
4. No secret store, no unrelated project, and no destructive command was touched.

## Summary

| # | Sev | Finding | State |
|---|---|---|---|
| 1 | P2 | Quadratic duplicate-key scan in the JSON parser: a 4 MiB import can hang the daemon for tens of minutes | VERIFIED (timed) |
| 2 | P2 | Canonical float re-serialization allocates before the 16 KiB check: ~197 MB peak RSS from a 3.5 MB import | VERIFIED (VmHWM) |
| 3 | P3 | Ordinary note body content can make `create`/`update` fail (link target 257..400 B, label >128 B, 257 links counting duplicates) | VERIFIED |
| 4 | P3 | Wiki links inside fenced/inline code are extracted as real links | VERIFIED |
| 5 | P3 | Nested `[[` merges into one bogus target (`[[a [[b]]` → `a [[b`) | VERIFIED |
| 6 | P3 | File-link normalization rewrites `\` to `/`: a link to `a\b.txt` is silently stored as `a/b.txt` (different file) | VERIFIED |
| 7 | P3 | Import overwrite can change a project object's kind, orphaning existing children (`project_id` dangles, child becomes un-updatable) | VERIFIED |
| 8 | P3 | Error messages embed the canonical absolute workspace path and double the `POLICY_BLOCKED:` prefix | VERIFIED |
| 9 | P3 | Import does not enforce `MAX_OBJECTS` on the final object count | REASONED |
| 10 | P3 | URL host validation is a string split: `http://?x` is accepted as a URL | VERIFIED |
| 11 | P3 | Tag quirks: `.` is a valid tag; >64 raw tag inputs rejected even if they dedup to ≤32 | VERIFIED (`"."`) / REASONED (65 inputs) |
| 12 | P3 | JSON integer asymmetry: `u64::MAX` round-trips, `i64::MIN` is rejected (`-0` also canonicalizes to `0`) | VERIFIED |
| 13 | P3 | File-link trailing slash is silently dropped (`newdir/` → `newdir`) | VERIFIED |
| 14 | P3 | Tier-0 read RPCs open the store read-write and run `PRAGMA journal_mode=WAL` + chmod sidecars | REASONED |
| 15 | P3 | `workspace_objects_export` is Tier 2 although it writes arbitrary files under the workspace (`vcs_git_export` is Tier 3) | REASONED |
| 16 | P3 | Search LIKE over full 1 MiB bodies at Tier 0: bounded but expensive CPU amplification | REASONED |
| 17 | P3 | Object links resolve by title with `LIMIT 1`: duplicate titles make resolution ambiguous/shadowable | REASONED |

Areas that came out clean are listed at the end.

---

## P2 findings

### 1. P2 - Quadratic duplicate-key detection in `JsonCursor::parse_object` (import DoS)

- **Location:** `crates/wright-kerneld/src/creative_suite.rs:334` (`if fields.iter().any(|(existing, _)| existing == &key)`), reachable from `crates/wright-kerneld/src/workspace_objects.rs:3639` (manifest) and `:3863` (objects.json).
- **Why exploitable:** for every object key the parser linearly scans all previously parsed keys, so a JSON object with `k` keys costs O(k²) string comparisons. `workspace_objects_import` parses attacker-supplied `manifest.json` and `data/objects.json` (each up to 4 MiB, `MAX_IMPORT_JSON_BYTES`) before any per-object limit is applied. A properties object is only rejected for exceeding 16 KiB *after* it has been parsed, so the quadratic work is unavoidable. The same scan also runs on `manifest.json`, which has no canonicalization step at all.
- **Repro (VERIFIED, real `import_objects` through a valid manifest):** one object whose `properties` is `{"0":0,"1":0,...}` with `k` unique short keys, wrapped in a valid `manifest.json` with correct BLAKE3.

  | k unique keys | objects.json | measured import time |
  |---|---|---|
  | 10,000 | 85,757 B | 0.96 s |
  | 20,000 | 175,757 B | 4.21 s |
  | 40,000 | 355,757 B | 17.53 s |

  Scaling is exactly quadratic (4x per doubling). At the 4 MiB cap (~470k keys at 8.9 B/key) the extrapolated time is **~40 minutes of a pinned daemon thread** for one import call. A 1 MiB manifest object costs minutes by the same curve.
- **Expected vs actual:** expected a linear parse with a fast rejection; actual is unbounded quadratic CPU before the size check.
- **Fix:** replace the linear scan with a `HashSet<&str>`/`BTreeSet<&str>` of seen keys (O(1)/O(log n) per key), or reject objects whose key count exceeds a small bound tied to the 16 KiB properties limit before parsing values.
- **Test:** craft a 4 MiB objects.json with ~400k unique keys and assert `import_objects` returns `LIMIT_EXCEEDED` in < 1 s; or a unit test on `parse_json` asserting time/limit behaviour.

### 2. P2 - Canonical float expansion allocates far beyond the 16 KiB limit before checking it

- **Location:** `crates/wright-kerneld/src/workspace_objects.rs:943-949` (`canonical_json_string` fully builds `canon` before `canon.len() > MAX_PROPERTIES_BYTES`) and `:3386-3392` (import path does the same for `properties`).
- **Why exploitable:** `Json::Float` is re-serialized with Rust `f64` `Display`, which prints full decimal notation: `1e300` (5 bytes) becomes a 301-byte decimal string, `1e-7` becomes `0.0000001`. The string is materialized for the entire properties object before the length check rejects it. Import caps the *input* at 4 MiB but not the *expanded output*.
- **Repro (VERIFIED):** import an object with `"properties":{"a":[1e300,1e300,...]}` of 3.5 MB total. `VmHWM` grew from 22,652 kB to 219,372 kB (**+196,720 kB, ~56x amplification**) and the call took 1.25 s before returning `LIMIT_EXCEEDED: objects[0].properties exceeds 16384 bytes`. At the 4 MiB cap this is ~225 MB per call; concurrent calls multiply it.
- **Expected vs actual:** expected the canonical writer to stop at the limit; actual is a full expansion first.
- **Fix:** make `write_canonical_json` take a byte budget and return `LIMIT_EXCEEDED` as soon as `out.len()` exceeds `MAX_PROPERTIES_BYTES`, or use a short round-trip float formatter that preserves value but not full decimal notation.
- **Test:** import the 3.5 MB array fixture and assert peak allocation (or time) stays bounded, e.g. via an allocator counter in a unit test.

---

## P3 findings

### 3. P3 - Body text can block object creation/update (inconsistent wiki-link bounds)

- **Location:** `workspace_objects.rs:1104` (inner accepted up to 400 bytes), `:1135` (`validate_link_fields`), `:1118` (link-count error).
- **Why buggy:** `parse_wiki_links` accepts an inner payload up to 400 bytes, but the downstream validators reject targets > 256 bytes and labels > 128 bytes, and the whole `create_object`/`update_object` fails with an error instead of skipping the offending link. Duplicate links also count toward the 256 limit even though they are deduplicated afterwards.
- **Repro (VERIFIED):**
  - body `[[<300 a's>]]` → `INVALID_ARGUMENT: object link target exceeds 256 bytes` (object not created).
  - body `[[<400 a's>]]` → same error (inner is exactly 400, accepted by the parser).
  - body `[[<401 a's>]]` → created with zero links (silently ignored) - so a 1-byte change flips between hard failure and silence.
  - body `[[t|<129-char label>]]` → `INVALID_ARGUMENT: link label must be 1..=128 bytes`.
  - body = `[[dup]] ` repeated 300 times → `LIMIT_EXCEEDED: object exceeds 256 wiki links`, although dedup would leave one link.
- **Expected vs actual:** expected malformed embedded links to be skipped (as the >400 case is), not to abort the write; expected dedup before the limit check.
- **Fix:** parse with the same bounds used for storage (target ≤ 256, label ≤ 128), skip over-long links, dedup before enforcing `MAX_LINKS_PER_OBJECT`, and/or truncate rather than error.
- **Test:** unit tests for `parse_wiki_links` with 257/400/401-byte inners, 129-byte label and 300 duplicates, asserting a created object instead of an error.

### 4. P3 - Wiki links are extracted from code fences and inline code

- **Location:** `workspace_objects.rs:1093-1127` (`parse_wiki_links` has no fence/code-span state machine).
- **Why buggy:** a note that documents Markdown syntax (` ```\n[[example]]\n``` `) gets a real backlink to `example`, polluting backlinks/broken-link reports; if the code sample contains a long `[[...]]` it triggers finding 3 and blocks the save.
- **Repro (VERIFIED):** body `` ```\n[[inside_fence]]\n``` `` → one stored link to `inside_fence`; body `` `[[inside_code]]` `` → one link to `inside_code`.
- **Fix:** track fenced blocks and inline code spans while scanning (or document the behaviour and bound the inner payload).
- **Test:** assert code-fenced `[[x]]` produces no link.

### 5. P3 - Nested `[[` merges into a bogus target

- **Location:** `workspace_objects.rs:1096-1103`: after the first `[[` the parser looks only for the next `]]`, so another `[[` inside is treated as target text.
- **Repro (VERIFIED):** body `[[a [[b]]` → stored link target `a [[b` (one link), instead of two opens being rejected or the inner one being parsed. `[[a[b]c]]` → `a[b]c` (expected, single brackets).
- **Why it matters:** creates surprising broken links and makes the code-fence/long-inner failure mode easier to trigger from ordinary text.
- **Fix:** treat a nested `[[` as terminating the outer (invalid) link, or restart scanning at the inner open.
- **Test:** unit test for `[[a [[b]]`.

### 6. P3 - Backslash in a Linux filename is rewritten to `/`, silently retargeting the link

- **Location:** `workspace_scan.rs:332` (`clean_rel.to_string_lossy().replace('\\', "/")`), consumed by `workspace_objects.rs:970-1019`.
- **Why buggy:** on Linux `\` is a legal filename byte. The resolver normalizes it to a path separator, so the stored link no longer names the file the user selected; it can point at a different, unrelated file (and `file_link_resolves`/attachment export then act on the wrong file).
- **Repro (VERIFIED):** create `a\b.txt` (intended) and `a/b.txt` (different), then `workspace_object_link(src_id, dst_kind="file", dst_target="a\\b.txt")` → stored target is `a/b.txt`. Also, a file literally named `..\x` becomes a traversal-shaped `../x` and is rejected.
- **Fix:** do not rewrite `\` on Unix (only normalize separators on Windows), or reject backslashes explicitly with a clear error rather than rewriting silently.
- **Test:** file named `a\b.txt` → link target stored verbatim and resolves to that file.

### 7. P3 - Import overwrite can orphan existing project references

- **Location:** `workspace_objects.rs:4031-4046` (overwrite copies `source.kind` over an existing object) vs `:3959-3989` (project-reference validation only covers objects in the import payload).
- **Why buggy:** a Tier-3 import with `overwrite=true` can replace an existing project object with a note/task. Existing children keep `project_id = <that id>` in the DB; no validation runs over the pre-existing objects. Afterwards those children can no longer be updated (every update re-runs `validate_project_ref` on the retained `project_id`).
- **Repro (VERIFIED):**
  1. create project `proj_x`, task `task_x` with `project_id=proj_x`;
  2. import a valid export whose object `proj_x` has `kind:"note"` with `overwrite=true` → import succeeds (`imported=0`);
  3. `workspace_object_update(id=task_x, title=renamed)` → `INVALID_ARGUMENT: project_id 'proj_x' does not reference a project object`;
  4. re-assigning `project_id=proj_x` fails identically; `list project_id=proj_x` still returns the task.
- **Expected vs actual:** expected either a rejection of kind-changing overwrites or a re-validation/repair of dependants; actual is a silently dangling reference.
- **Fix:** forbid kind changes on overwrite (or reject when other objects reference the id), and run `validate_project_ref` over all affected rows inside the import transaction.
- **Test:** the repro above, asserting the import is rejected (or children are repaired).

### 8. P3 - Error messages embed absolute workspace paths (and a doubled prefix)

- **Location:** `workspace_objects.rs:971-972` (`map_err(|e| WorkspaceObjectError::new("POLICY_BLOCKED", e))` where `e` already starts with `POLICY_BLOCKED:`), resolver messages at `workspace_scan.rs:235-240` and `:322-330`, and `verify_db_file_meta` at `workspace_objects.rs:398`.
- **Why it matters:** kernel RPC errors are returned to the caller (`domain_error_response`), and the MCP bridge injects `ACTIVE_WORKSPACE` when the caller omits `workspace_root`, so a caller that did not know the server-side path receives it in the error text. It is also inconsistent/ugly:
  `POLICY_BLOCKED: POLICY_BLOCKED: path '/etc/passwd' escapes workspace root '/tmp/.../ws/...'` (VERIFIED via `add_link`).
- **Expected vs actual:** expected a caller-relative message; actual includes the canonical absolute root. No secrets or DB internals were observed in messages (only paths, SQLite's own error text, and user-supplied values).
- **Fix:** strip the root prefix from resolver errors (return a relative path or a generic message) and avoid double-prefixing.
- **Test:** assert the returned message does not contain the workspace root.

### 9. P3 - Import does not enforce the final `MAX_OBJECTS` bound

- **Location:** `workspace_objects.rs:3883` (`if items.len() > MAX_OBJECTS`) - only the payload size is checked, never `existing + imported`.
- **Why it matters:** the 10,000-object storage bound can be exceeded (e.g. 9,999 existing + 10,000 imported = 19,999), after which normal `create_object` fails with `LIMIT_EXCEEDED`. REASONED from code; a full repro would need 10k objects and is slow.
- **Fix:** inside the transaction, count existing objects not overwritten and reject when the final count exceeds `MAX_OBJECTS`.
- **Test:** a small-cap unit test with a lowered constant.

### 10. P3 - URL "host" validation accepts non-hosts

- **Location:** `workspace_objects.rs:1074-1081`: `rest.split('/').next()` is treated as a host; only empty/`.`/`..` are rejected.
- **Repro (VERIFIED):** `add_link(..., dst_kind="url", dst_target="http://?x")` → accepted. Also accepted by inspection: `http://#frag`, `http://user@`, `http://:8080`, `http://[::1` (no structural validation).
- **Why it matters:** low - the URL is only stored/reported, never dialed. But "resolved: true" is reported for any string starting with `http://`, so broken-link reports lie about these.
- **Fix:** parse with a minimal authority check (non-empty host of `[A-Za-z0-9.-]` or `[..]`, optional port), or mark URLs as unresolved until structurally valid.
- **Test:** table of `http://?x`, `http://`, `http://user@`, `http://host:8080/path`.

### 11. P3 - Tag edge cases

- **Location:** `workspace_objects.rs:827-848` (`normalize_tag`) and `:850-856` (`normalize_tags`).
- **Repro (VERIFIED):** `"tag-dot"` - the tag `"."` is accepted. `".."`, `"/x"`, `"x/"`, `"a//b"`, `"a/../b"`, `"täg"`, 65-byte tags are correctly rejected; 64-byte tags are accepted; `"#Work"` → `work`.
- **REASONED:** `normalize_tags` rejects more than 64 *raw* inputs even though dedup could reduce them to ≤32; a single-character tag `"."` is stored and is confusing in `tags` filters.
- **Fix:** reject `"."`/`"-"`/`":"`-only tags and dedup before the raw-count check.
- **Test:** unit tests for the boundary table.

### 12. P3 - JSON integer asymmetry: `u64::MAX` ok, `i64::MIN` rejected, `-0` → `0`

- **Location:** `creative_suite.rs:302-314` (`strip_prefix('-')`, parse as `u64`, then `i64::try_from`).
- **Repro (VERIFIED):** properties `{"a":-9223372036854775808}` → `INVALID_ARGUMENT: JSON integer out of range`; `{"a":18446744073709551615}` → stored verbatim; `{"a":-0}` → stored as `0`.
- **Why it matters:** a valid i64 cannot be represented, and the range is asymmetric; no crash, but surprising and unroundtrippable.
- **Fix:** parse the magnitude as `u64` and map `-n` with `i64::checked_neg` after handling `n == 1<<63`, or parse to `i128` then narrow.
- **Test:** `-9223372036854775808` round-trips.

### 13. P3 - File-link trailing slash silently dropped

- **Location:** `workspace_scan.rs:248-256` (components) → `workspace_objects.rs:1018`.
- **Repro (VERIFIED):** `dst_target="newdir/"` (nonexistent) is stored as `newdir`; `"docs/readme.md/"` is stored as `docs/readme.md`; `"docsdir/"` is rejected as a directory. A user who wrote a trailing slash gets a different target than requested (usually harmless, but it can change meaning between a file and a future directory).
- **Fix:** reject a trailing slash explicitly, or preserve it in the stored form.
- **Test:** assert an explicit rejection for `"newdir/"`.

### 14. P3 - Tier-0 read RPCs perform write side effects

- **Location:** `workspace_objects.rs:594-611` (`OpenFlags::READ_WRITE`, `PRAGMA journal_mode=WAL`, `tighten_sidecars` chmod) used by `workspace_objects_status`, `get`, `list`, `search`, `backlinks`, `comment_list` (all `RdeTier::Tier0Observe` at `rbac.rs:1835-1840`).
- **Why it matters:** a `ReadOnlyObserver` session causes DB-header writes (journal mode), WAL/SHM creation and permission changes. No object data is mutated, but it contradicts a pure read-only role. REASONED (the code path is unambiguous; I did not instrument syscalls).
- **Fix:** open read-only (`SQLITE_OPEN_READ_ONLY`) and skip WAL/chmod for observe-tier calls.
- **Test:** open a fresh store with mode 0600, call `workspace_objects_status` as Tier 0, assert the DB header and modes are unchanged.

### 15. P3 - `workspace_objects_export` sits at Tier 2 while writing files

- **Location:** `rbac.rs:1672` (`workspace_objects_export => Tier2Execute`) vs `rbac.rs:1550` (`vcs_git_export => Tier3Commit`).
- **Why it matters:** with `overwrite=true` and an arbitrary confined `dest_dir`, a Tier-2 `VerifierNode` can create/overwrite files under the workspace (`manifest.json`, `data/objects.json`, `notes/<id>.md`, `attachments/...`), which is a filesystem write comparable to `vcs_git_export`. This may be intentional ("bounded execution"), but the inconsistency should be a written decision. REASONED.
- **Fix:** either raise export to Tier 3 or document why it is Tier 2 in `docs/RBAC-MATRIX.md`.
- **Test:** RBAC matrix test asserting the chosen tier.

### 16. P3 - Search LIKE over full bodies at Tier 0

- **Location:** `workspace_objects.rs:2103-2114` (`lower(o.body) LIKE ?` for every term), `:2197-2220` (snippet copies each body).
- **Why it matters:** up to 10,000 objects x 1 MiB bodies x 8 terms x 4 patterns can be scanned per call by a Tier-0 observer, plus `make_snippet` allocates a full lowercase copy of each returned body (up to 100 MiB per search). Bounded, but a cheap CPU amplifier. REASONED (the 1 MiB wiki scan measured 13 ms, so a full-body scan is on the order of seconds per term).
- **Fix:** cap the number of search terms/body bytes scanned, or index a bounded prefix.
- **Test:** a 10k x 1 MiB fixture with a p95 latency assertion.

### 17. P3 - Title-based object link resolution is ambiguous

- **Location:** `workspace_objects.rs:1169-1175` (`lower(title)=lower(?1) ... ORDER BY id ASC LIMIT 1`), titles are not unique (`normalize_title` has no uniqueness check).
- **Why it matters:** any object with a matching title can shadow a wiki link; `[[Note]]` resolves to an arbitrary (lowest-id) object, and `backlinks()` matches `dst_target` against the title, so the report and the resolution can disagree after a second object with the same title appears. REASONED.
- **Fix:** resolve only by id, or require unique titles per workspace, or return all matches.
- **Test:** two objects titled "Same" → link resolution is deterministic and documented.

---

## Areas that are clean (verified)

- **JSON export/import round-trip fidelity is clean for the tested corpus (VERIFIED).** Export then import into a second workspace reproduced exactly: title (unicode + quotes), body (control chars, multibyte `é😀`), `properties_json` (floats `1.5`, `1e300`, `1e-7`, `u64::MAX`, negative int, `null`/`true`, escaped `\n`/`\u0001`), tags, `due_date`, `priority`, links (file/url/object with line and label), comments, `archived` and `archived_ms`, and properties ordering (canonical sort). Re-import with `overwrite=true` reported `skipped=3`, `imported=0`, `overwritten=0`; a one-byte tamper of `data/objects.json` was rejected with `INTEGRITY_ERROR: BLAKE3 mismatch`.
- **`make_snippet` is panic-free and char-boundary correct (VERIFIED).** 100 `é`s / 40 emoji before the match, non-ASCII terms (`é`, `😀`), and terms `%`, `_`, `\` (LIKE escaping) all produced snippets that are exact substrings of the body; no case hit a non-boundary slice. The `start`/`end` backtracking loops are correct.
- **`due_date` calendar validation is correct (VERIFIED):** leap rules (`2024-02-29` ok, `2026-02-29` err, `2000-02-29` ok, `1900-02-29` err), year `0000` rejected, months 0/13 rejected, day 0 and `2026-04-31` rejected, `9999-12-31` accepted, multibyte/short forms rejected without panicking.
- **Project-reference cycles are structurally impossible (VERIFIED):** a project may never have a parent (`project objects cannot have a parent project_id`), self-reference is rejected (`object cannot reference itself as project_id`), task→task and missing targets are rejected, and `update` re-validates.
- **Field validators are correct at their boundaries (VERIFIED):** title 256 B ok / 257 B, newline, empty and whitespace-only rejected; body 1 MiB ok / 1 MiB+1 rejected and NUL rejected; ids 64 B ok / 65 B and bad first chars rejected; status per kind enforced; priority 6 rejected; assignee 128 B ok / 129 B and control chars rejected; comment author/body (8192 ok / 8193 rejected, NUL and blank rejected).
- **File-link confinement is correct (VERIFIED):** `..` traversal, absolute paths outside the root, `.wright`, `.git`, `.env`, `sub/.env`, `*.key`, symlinks and directories are all rejected; an absolute path inside the root is accepted and stored relative; nonexistent targets are accepted (resolution reports them broken later).
- **Parser limits are enforced without stack overflow (VERIFIED):** 4 MiB objects.json cap (`LIMIT_EXCEEDED`), 16 KiB raw and canonical properties caps, depth error at 48 nested arrays (parser limit) and at 33 (canonical limit), 10,000-deep manifest nesting rejected with `JSON nesting too deep` instead of crashing.
- **Parser robustness (VERIFIED):** duplicate keys (including nested), non-finite floats (`1e400`, `-1e400`, huge exponents), lone surrogates, raw control characters, leading zeros, integer overflow and trailing content are all rejected; surrogate pairs and `\u0000` are decoded correctly; an 8,000-byte key parses.
- **No secret leakage in errors (VERIFIED):** messages contain paths, SQLite's own error strings and caller-supplied values only - no credential values, no DB internals beyond the store path (see finding 8 for the path leak).
- **RBAC/MCP gating of the new methods (VERIFIED by reading):** all 13 methods are registered (`rbac.rs:1574, 1667-1672, 1835-1840`); import is Tier 3, writes are Tier 2, reads Tier 0; the MCP readonly allowlist contains exactly the six read methods (`wright_mcp_server.py:1184-1226`) and the read outputs are marked untrusted (`:1173-1179`). No missing method and no readonly bypass was found.

## Notes and non-findings

- `parse_wiki_links` is linear: 1 MiB of `[` took 13.7 ms (VERIFIED); the `find("]]")` scans don't overlap because the cursor advances past each terminator.
- The 400-byte inner bound is effectively unreachable for valid links (target 256 + pipe + label 128 = 385); the real bounds are enforced later (finding 3).
- `normalize_due_date` slices `s[0..4]`, `s[5..7]`, `s[8..10]` only after every non-separator byte has been proven an ASCII digit, so no char-boundary panic exists (VERIFIED by the embedded-multibyte case).
- The engine test suite covers the happy path and storage security well (`5 passed in 3.55s`); it has no unit tests for `parse_wiki_links`, `make_snippet`, `normalize_tag`, `normalize_due_date` or the JSON parser limits - the findings above all live in that untested gap.
