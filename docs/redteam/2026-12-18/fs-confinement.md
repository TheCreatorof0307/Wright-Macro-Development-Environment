---
title: "Red-team report: filesystem, store and confinement security of the unified workspace object model"
target: "Wright MDE, commit 59193cd (main)"
scope: "crates/wright-kerneld/src/workspace_objects.rs, main.rs RPC wiring, rbac.rs, scripts/wright_mcp_server.py"
mode: "read-only analysis; no repository files modified"
verdict: "No P0/P1. Export/import confinement is solid. The store-open path has 3 P2 and 6 P3 findings."
---

# Red-team report: workspace object model (commit 59193cd)

## 1. Summary

The unified workspace object model (`workspace_objects.rs`, 5255 lines) was reviewed end to end
together with its supporting confinement helpers (`vcs.rs::open_wright_dir_verified`,
`workspace_scan.rs::resolve_confined_existing_or_target` and `is_unbounded_workspace_root`,
`creative_suite.rs::verify_workspace_root` and `parse_json`), the RPC arms and RBAC mapping, and
the Python MCP bridge. Behaviour was probed with an external harness that links the real
`wright_kerneld` library; no repository file was touched.

**No P0 or P1 issue was found.** The export/import path confinement is well built and held up
against every attack I tried. The weak area is the *store open* path: it trusts pre-existing
filesystem state (sidecars, DB identity, SQLite schema) without the fd-anchored verification and
SQLite hardening that sibling stores in the same codebase apply.

| ID | Severity | Finding | Status |
|---|---|---|---|
| WSO-FS-01 | P2 | Pre-existing `-wal` is replayed into the store before any verification (WAL poisoning) | VERIFIED |
| WSO-FS-02 | P2 | Store DB opened without `SQLITE_OPEN_NOFOLLOW` and without post-open identity verification | VERIFIED (SQLite semantics), REASONED (race) |
| WSO-FS-03 | P2 | Pre-existing SQLite store executed without DEFENSIVE, trigger-off, `trusted_schema=OFF`, `quick_check`, schema allowlist or anchor | VERIFIED |
| WSO-FS-04 | P3 | `.wright` directory mode is never checked (0777 accepted) | VERIFIED |
| WSO-FS-05 | P3 | `nlink()` check is a no-op (`nlink() < 1`); hardlinked DB is accepted and written through | VERIFIED |
| WSO-FS-06 | P3 | Workspace-root denylist is incomplete and `$HOME`-dependent | VERIFIED |
| WSO-FS-07 | P3 | Export is not atomic; mid-export failure leaves a mixed tree (stale manifest, new data) | VERIFIED |
| WSO-FS-08 | P3 | Sidecar verification and chmod are path-based and happen after SQLite opened the files | REASONED (ordering VERIFIED) |
| WSO-FS-09 | P3 | Quadratic duplicate-key scan in the JSON parser (manifest CPU amplification) | REASONED |

Line numbers refer to the pristine commit 59193cd (`git show 59193cd:...`). During the analysis a
concurrent session modified the working tree (`workspace_objects.rs`, `docs/RBAC-MATRIX.md`);
those edits are not mine and are not part of this review.

---

## 2. Findings

### WSO-FS-01 (P2) Pre-existing `-wal` is replayed into the store before any verification

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:594-611` (open at 594, `PRAGMA journal_mode=WAL` at 604, `tighten_sidecars` only at 611), sidecar code at `404-436`.

**Why it is exploitable.** SQLite consumes an existing `-wal` file when the database is opened,
before `tighten_sidecars()` ever inspects it. A WAL copied from another database is replayed
into the store: its pages overwrite the target database and its header can change the database
size (content injection, deletion or corruption). A WAL placed by anyone whose file the daemon
can open read-write is enough - a same-uid process, or another local user when `.wright` is
group/world-writable (which is accepted today, WSO-FS-04). There is no external anchor, so the
poisoning is not detectable afterwards.

**Repro (harness test `probe_wal_api::probe_wal_replay_through_api`):**

1. Provision workspaces A and B.
2. In A, insert object `injected` and copy A's committed `.wright/workspace_objects.db-wal` over B's `-wal` as a regular 0600 file.
3. Call `workspace_objects_status(B)`.

Observed:

```text
PROBE wal_replay_api: status=Ok("Ok") injected_in_b=1 wal_len 28872->None ...
```

A raw cross-database variant (Python `sqlite3`, same system SQLite 3.54.1) showed database B's
rows becoming `[('FROM-A',)]` after the foreign WAL was put in place.

A *symlinked* sidecar is not exploitable: SQLite itself opens the WAL with
`O_NOFOLLOW` (verified with strace: `openat("db-wal", O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC) = -1 ELOOP`),
and the probe showed the victim file untouched (`PROBE sidecar-wal: status=Err("IO_ERROR") victim_mode=644 victim_len=31`).
The attack needs a real file or hardlink, which the code never checks.

**Expected vs actual.**

- Expected: a pre-existing WAL is rejected or verified (owner, mode, nlink, regular file, via the `.wright` dirfd) before SQLite uses it, and/or the resulting DB is anchored.
- Actual: SQLite replays it and the RPC returns `Ok` with the injected object present.

**Proposed fix.**

1. Before `Connection::open`, `fstatat(AT_SYMLINK_NOFOLLOW)` each of `-wal`, `-shm`, `-journal` relative to the `.wright` dirfd; reject non-regular files, foreign owners, `nlink != 1`, or mode wider than 0600.
2. Refuse to open when a non-empty WAL exists unless the operator explicitly requests recovery; checkpoint through a verified connection first.
3. Add an external keyed-BLAKE3 anchor over the database content, as the other sealed stores do, so poisoning is detected.

**Test to add:** fixture WAL copied from another database -> expect `INTEGRITY_ERROR` and the injected object absent; the existing roundtrip test must still pass.

---

### WSO-FS-02 (P2) Store DB opened without `SQLITE_OPEN_NOFOLLOW` and without post-open identity verification

**Status: VERIFIED for the SQLite open semantics; REASONED for the race.**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:543-544` (pre-check) and `589-598` (open).

**Why it is exploitable.** `verify_db_file_meta` inspects the path with `symlink_metadata`
(which does not follow the final component), then `Connection::open_with_flags` opens
`/proc/self/fd/<dirfd>/workspace_objects.db` with only `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_NO_MUTEX`.
SQLite follows a symlinked main database and writes through it - verified:

```text
PROBE sqlite_symlink_open: open+write via symlink = Ok(2); rows now in real.db = 2
```

A process that can write to `.wright` can swap the DB for a symlink in the window between the
check and the open; `PRAGMA journal_mode=WAL` and `ensure_schema` then write into the chosen
user-writable SQLite file (for example another application's database). The check is also done
on `root.join(".wright")` (a path) while the open uses the dirfd, so a concurrent rename of
`.wright` desynchronizes what is checked from what is opened.

**Expected vs actual.**

- Expected: the discipline used by `cicd.rs:1875-1903`: `SQLITE_OPEN_NOFOLLOW` plus a post-open metadata verification (symlink/owner/mode/nlink).
- Actual: no `NOFOLLOW`, no post-open `fstat`/identity comparison.

**Proposed fix.** Add `OpenFlags::SQLITE_OPEN_NOFOLLOW`; after opening, re-stat the DB and compare
`dev`/`ino`/`uid`/`mode`/`nlink` against the pre-open metadata (the `read_file_bounded_regular`
helper at `2571-2647` already demonstrates the dev/ino pattern). Keep the dirfd-based path.

**Test to add:** symlinked DB -> error; a swap loop while calling `workspace_objects_status` must never modify the victim DB (compare contents and mtime).

---

### WSO-FS-03 (P2) Pre-existing SQLite store executed without defensive configuration or integrity checks

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:594-611` (`ensure_schema` at 607, `verify_schema` at 609). Compare `cicd.rs:1908-1909` (`DEFENSIVE`, `ENABLE_TRIGGER=false`), `cicd.rs:1922-1926` (`trusted_schema=OFF`), `cicd.rs:1939-1950` (`quick_check`), and the invariant statement in `mde_twin.rs:12`.

**Why it is exploitable.** A pre-existing database is treated as trusted: no `SQLITE_DBCONFIG_DEFENSIVE`,
no `ENABLE_TRIGGER=false`, no `trusted_schema=OFF`, no `quick_check`, no schema allowlist, no
external anchor. Attacker schema objects are executed by the daemon's own statements, and SQLite
parses attacker-controlled pages in-process. The file only needs to be user-owned and 0600, which
happens naturally with `umask 077` clones or archive extraction that preserves modes; a writable
`.wright` (WSO-FS-04) makes it cross-user.

**Repro (harness test `probe_deep::probe_malicious_db_schema_exec`):** craft a 0600 database with
`meta` and `objects` tables plus

```sql
CREATE TRIGGER meta_insert_amplify AFTER INSERT ON meta BEGIN
  INSERT INTO amplification(n)
  SELECT x FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 20000) SELECT x FROM c);
END;
```

then call `provision_workspace_objects_store`. Observed:

```text
PROBE malicious_db_schema_exec: provision=Ok(()) amplification_rows=40000
```

`ensure_schema` inserted `schema_version` and `workspace_id`, firing the trigger twice. The same
mechanism can run an unbounded recursive CTE (hang/disk fill), rewrite other tables, or drive any
schema-permitted SQL function; views and virtual tables named `meta`/`objects` are evaluated by
the daemon's SELECTs. A corrupt header currently surfaces only as a generic `IO_ERROR`.

**Expected vs actual.**

- Expected: fail closed on corrupt or hostile databases; schema objects from the database cannot execute.
- Actual: attacker schema executes and the content is trusted.

**Proposed fix.** Before any query:

```rust
let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false);
conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
let qc: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
if qc != "ok" { return Err(WorkspaceObjectError::new("INTEGRITY_ERROR", "store failed quick_check")); }
```

Additionally verify `sqlite_master` against an allowlist of the expected tables/indexes, and bind
the store to an external keyed-BLAKE3 anchor (the `workspace_id` is self-generated and stored in
the same file, so it binds nothing).

**Test to add:** malicious fixture with a trigger -> `INTEGRITY_ERROR` and the amplification table empty.

---

### WSO-FS-04 (P3) `.wright` directory mode is never checked

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/vcs.rs:604-610` (`open_wright_dir_verified` checks only `is_dir` and owner), `vcs.rs:359-366` (`open_dir_path_nofollow` checks only `is_dir` and owner). Caller: `workspace_objects.rs:540`.

**Why it matters.** The `.wright` directory contains the 0600 store, its sidecars and (for other subsystems) more state. A group/world-writable `.wright` lets another local user rename or replace entries, plant sidecars (WSO-FS-01) and race the open (WSO-FS-02); a readable one leaks metadata. The code deliberately never chmods a pre-existing `.wright` (`vcs.rs:537`), but it does not verify it either, unlike other state directories (`vcs.rs:793-800`, `rbac.rs:134` both require `mode & 0o077 == 0`).

**Repro:**

```text
PROBE wright_dir_mode: provision(0777 .wright) = Ok(()), mode after = 777
PROBE symlinked_wright: Err("INTEGRITY_ERROR: unsafe .wright directory")   # correct
```

**Expected vs actual.** Expected: `INTEGRITY_ERROR` for any group/other bits. Actual: any mode accepted when the owner matches.

**Proposed fix.** In `open_wright_dir_verified`, after `dir.metadata()`, reject when `dir_meta.mode() & 0o077 != 0` (at minimum `& 0o022`). Do not chmod.

**Test to add:** `.wright` at 0755 and 0777 -> `INTEGRITY_ERROR`; 0700 -> Ok.

---

### WSO-FS-05 (P3) `nlink()` check is a no-op; hardlinked store DB is accepted and written through

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:393` (`|| md.nlink() < 1`).

**Why it matters.** `nlink()` is at least 1 for any existing regular file, so the condition can never be true. A hardlinked DB (backup tools such as `cp -al`, `rsync --link-dest`, snapshot rotation) shares one inode, and the daemon writes schema and data into every other name.

**Repro:**

```text
PROBE db_hardlink: nlink=2, status = Ok("Ok")
PROBE hardlinked_db_shared_inode: provision=Ok("Ok") victim_tables=["comments","links","meta","objects","other_app","tags"]
```

(The victim database `other-app.db` gained all Wright tables.)

**Expected vs actual.** Expected: `INTEGRITY_ERROR` for `nlink != 1` (as `cicd.rs:1888` and `vcs.rs:699`). Actual: accepted.

**Proposed fix.** `md.nlink() != 1`.

**Test to add:** hardlink the store DB -> `workspace_objects_status` and provisioning fail.

---

### WSO-FS-06 (P3) Workspace-root denylist is incomplete and `$HOME`-dependent

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/workspace_scan.rs:66-106`; used by `creative_suite.rs:1477-1493` and `workspace_objects.rs:539`.

**Why it matters.** The guard rejects exact top-level names and a short list of home subtrees, but accepts very broad or sensitive roots:

```text
PROBE root_bounds (true means blocked):
/mnt/kira1=false /var/tmp=false /etc/ssl=false /usr/local=false
/home/kira0/.gemini=false /home/kira0/.local/share=false /home/kira0/Konektika-Journal=false
/dev/shm=true /home/kira0=true
```

`/mnt/kira1` is an entire 916G data disk, `/etc/ssl` a system configuration tree, `~/.gemini` agent configuration. In addition, the home-dir guards read `HOME` from the environment (`workspace_scan.rs:89`), so an unset or spoofed `HOME` silently disables them.

**Expected vs actual.** Expected: broad/sensitive roots are rejected. Actual: only exact top-level names and a short home list are.

**Proposed fix.** Resolve the home directory with `getpwuid_r`; treat every direct child of the listed system roots as unbounded unless explicitly allowlisted; add XDG config/data directories.

**Note:** the MCP bridge has its own allowlist (`wright_mcp_server.py:502-544`) which is the primary control in normal operation; the kernel bound is the backstop.

---

### WSO-FS-07 (P3) Export is not atomic; mid-export failure leaves a mixed tree

**Status: VERIFIED (ran).**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:2904-3140` (writes at 3028, 3046, 3062, 3124).

**Why it matters.** Files are written one by one and the manifest last. When a later write fails, the directory keeps a stale `manifest.json` next to new data, which looks like a valid backup but is not. Import fails closed on the mismatch (verified: `BLAKE3 mismatch ... export is corrupt or tampered`), so this is robustness and operator confusion, not a bypass.

**Repro:**

```text
PROBE export_partial: second export = Err("INTEGRITY_ERROR"); manifest_new=false objects_new=true
PROBE export_partial tree: ["dir data/", "dir note_b.md/", "dir notes/", "file manifest.json (684 bytes, mode 600)", "file note_a.md (255 bytes, mode 600)", "file objects.json (667 bytes, mode 600)"]
```

**Proposed fix.** Stage the export in a fresh temporary directory next to the destination and rename it into place after the manifest is written and fsynced; remove the temporary tree on failure.

**Test to add:** inject a write failure and assert no partial files remain (or that the manifest always matches the data).

---

### WSO-FS-08 (P3) Sidecar verification and chmod are path-based and happen after SQLite opened the files

**Status: REASONED (the ordering is VERIFIED).**

**Location:** `crates/wright-kerneld/src/workspace_objects.rs:404-436` (`tighten_sidecars`), called at `611` (every open, including read-only RPCs), `627` (every write transaction) and `641`.

**Why it matters.** `tighten_sidecars` runs only after the connection is opened and the schema queried, so it cannot protect the open (WSO-FS-01). It checks `symlink_metadata` (`407`) and then calls `fs::set_permissions(&p, ...)` (`416`) on the path: a same-uid process can swap the entry for a symlink between the two calls and the daemon then chmods the target. It also does not check `nlink`, so a hardlinked sidecar gets its mode changed on every read RPC.

**Expected vs actual.** Expected: pre-open, dirfd-based verification with `AT_SYMLINK_NOFOLLOW`, and `fchmod` on an `O_NOFOLLOW` fd. Actual: post-open, path-based stat and chmod.

**Proposed fix.** Verify sidecars before opening the DB (see WSO-FS-01), open each with `O_NOFOLLOW` and `fchmod` the descriptor, and reject `nlink != 1`.

---

### WSO-FS-09 (P3) Quadratic duplicate-key scan in the JSON parser

**Status: REASONED (code reading).**

**Location:** `crates/wright-kerneld/src/creative_suite.rs:317-340` (`fields.iter().any(|(existing, _)| existing == &key)` for every key), used for the 4 MiB manifest and the 4 MiB `objects.json`.

**Why it matters.** A 4 MiB object with many short unique keys costs O(n^2) string comparisons before any validation rejects it - a CPU DoS on the import path. Import is Tier3, so this is minor.

**Proposed fix.** Use a `HashSet` or a sorted check. **Test:** a 4 MiB manifest with roughly 200k keys completes in milliseconds.

---

## 3. Areas verified clean

Everything below was tested against the real library and behaved correctly.

- **Import bundle path confinement (VERIFIED).** Traversal, absolute paths, protected paths, duplicates, dot segments and symlinked bundle files are all rejected:
  - `notes/../note_i.md` -> `POLICY_BLOCKED: unsafe relative path component`
  - `/etc/passwd` -> `POLICY_BLOCKED: unsafe relative path`
  - `.env` -> `POLICY_BLOCKED: secret or protected path rejected`
  - `.wright/workspace_objects.db` -> `POLICY_BLOCKED: protected relative path rejected`
  - duplicate `data/objects.json` -> `INVALID_ARGUMENT: duplicate manifest file path`
  - `notes/./note_i.md` -> `POLICY_BLOCKED: unsafe relative path component`
  - symlinked `notes/note_i.md` -> `POLICY_BLOCKED: symlink path component rejected`
- **Import integrity (VERIFIED).** BLAKE3 mismatch, declared-size mismatch and a missing `data/objects.json` all fail closed before any database write. Extra unlisted bundle files are ignored. Attachment `export_path` values must consist of safe components and match a verified manifest entry (`workspace_objects.rs:3740-3857`); a traversal value was rejected.
- **Export attachment sources (VERIFIED).** With hostile rows injected directly into the `links` table (bypassing link-time normalization), export copied only the ordinary in-workspace file; targets `.ssh/id_rsa`, `/etc/passwd`, a symlink, `.wright/workspace_objects.db` and `sub/../private.txt` were all skipped:
  `PROBE export_hostile_links tree: ["file e0802d0461718e97_private.txt (15 bytes, mode 600)"]`
- **File-link normalization (VERIFIED).** FIFOs are rejected (`PROBE fifo_link: Err("POLICY_BLOCKED")`), as are symlinks, directories, protected components and traversal. Dangling targets are accepted by design and re-validated at export.
- **Symlink rejection on the checked paths (VERIFIED).** Symlinked `.wright`, export destination and import source are rejected; a symlinked store DB is rejected by the shipped test suite.
- **WAL/SHM symlinks (VERIFIED).** SQLite opens them with `O_NOFOLLOW` (strace); the victim file is untouched. Hardlinked garbage WALs were also left intact in my probe. Only real/valid WAL files replay (WSO-FS-01).
- **Workspace root canonicalization.** `verify_workspace_root` canonicalizes before use, so `..` and symlink prefixes cannot escape the bounds check (the bounds list itself is WSO-FS-06).
- **RBAC and MCP wiring.** All 13 new RPCs are registered in `required_tier_strict` (`rbac.rs:1574`, `1667-1672`, `1835-1840`): reads Tier0, mutations/export Tier2, import Tier3. All seven mutating methods appear in `MUTATING_RPC_AUDIT_ALLOWLIST` (`main.rs:3048-3050`) and in `KILL_SWITCH_BLOCKED_METHODS` (`main.rs:3089-3091`). The Python bridge's readonly allowlist contains exactly the six read methods (`wright_mcp_server.py:1218-1220`), and its workspace-root allowlist is applied before dispatch (`755-799`). No unregistered-method gap was found.
- **Shipped tests.** All five workspace-objects tests pass on this commit:

```text
$ CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -p wright-kerneld --lib -j 2 workspace_objects -- --test-threads 2
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 837 filtered out; finished in 3.88s
```

## 4. Limitations and notes

- The protected-path policy is **name-based**, not inode-based: a hardlink to a protected file under an innocent name would be copied by export. Creating such a link requires same-uid filesystem access (or `CAP_FOWNER`, or `fs.protected_hardlinks=0`), so no privilege boundary is crossed, but it is worth knowing that `is_protected_workspace_component` is a naming convention.
- `prepare_export_directory` accepts pre-existing parent directories with 0711/0755 (only `mode & 0o022` is checked). Exported files are 0600 and newly created directories 0700, so exposure is limited to path traversal and metadata. A trailing slash in `dest_dir` is normalized by `Path::components` (a CONFLICT was observed, not a policy error) - not a security issue.
- Attachment entries in the import manifest carry a `target` field that is validated but unused; `attachments_verified` counts entries that match verified manifest files, and an entry may alias `data/objects.json`. No file is extracted, so this is cosmetic.
- The store has no external anchor: `workspace_id` is generated and stored in the same database, so it binds nothing. This is part of WSO-FS-03.
- Repo state: no changes were made by this review. `git status` at the end showed concurrent edits by another session in `crates/wright-kerneld/src/workspace_objects.rs` and `docs/RBAC-MATRIX.md`; they were left untouched, and line numbers here refer to 59193cd.

## 5. Appendix: probe harness

The harness lives at `/tmp/opencode/redteam-59193cd/work/harness` (its own Cargo workspace, path
dependency on the Wright library) with tests `probe_fs.rs`, `probe_deep.rs`, `probe_import2.rs`,
`probe_hardlink.rs`, `probe_sqlite_open.rs`, `probe_wal_api.rs`, `probe_final.rs`. It was run with:

```text
cd /tmp/opencode/redteam-59193cd/work/harness
CARGO_TARGET_DIR=/mnt/kira1/build/wright-sde/cargo cargo test -j 2 --offline -- --nocapture --test-threads 1
```
