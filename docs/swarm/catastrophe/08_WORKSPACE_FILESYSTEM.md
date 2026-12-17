---
title: "Pod K8 Catastrophe Report — MDE Workspace and Filesystem Handling"
pod: "Pod K8"
status: complete
date: "2026-12-17"
repo: "~/wright-sde"
binaries:
  kerneld: "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
  ui: "/mnt/kira1/build/wright-sde/cmake/wright-ui"
scripts:
  - "docs/swarm/catastrophe/scripts/k8_rpc.py"
  - "docs/swarm/catastrophe/scripts/k8_probe_a.py"
  - "docs/swarm/catastrophe/scripts/k8_probe_b.py"
  - "docs/swarm/catastrophe/scripts/k8_probe_c.py"
  - "docs/swarm/catastrophe/scripts/k8_probe_d.py"
---

# Pod K8 Catastrophe Report — MDE Workspace and Filesystem Handling

## 1. Executive Summary

Pod K8 executed live fault injection against the MDE kernel daemon and UI in strictly
sandboxed temporary environments (`/tmp/opencode/catsweep-k8-*`, temporary `HOME`, XDG
directories, socket, database, and token file). No repository source files, live runtime
socket/config/data, or repo `.wright` state were modified. All findings below are
**VERIFIED**: every claim is backed by a live run and/or direct source inspection.

The sweep found **14 reproducible findings**: **4 HIGH**, **5 MEDIUM**, and **5 LOW**.

The highest-risk failures are:

1. **K8-01 (HIGH): `.wright` symlink escapes workspace in CRUD, VCS, and verified-transaction paths.**
   When a workspace contains `.wright -> <outside-dir>`, `crud_create/update/delete`,
   `apply_verified_transaction`, and `vcs_init/snapshot` follow the symlink: they chmod
   the outside directory to `0700`, create lock/journal/database files there, and
   `crud_delete` moves deleted workspace files into `<outside-dir>/trash/.../payload`.
   The sealed journal modules (`flight_recorder`, `artifacts`, `oss_kinematics`) and
   `cicd` already reject symlinked `.wright`; CRUD/VCS/transaction paths do not.
2. **K8-02 (HIGH): Silent state amnesia when `.wright` disappears.**
   Moving `.wright` away while the daemon is running makes `flight_list_runs`,
   `artifact_list`, and `oss_kinematic_ledger_list` return **`ok: true` with empty
   collections** rather than an integrity/recovery error. A new flight event creates a
   fresh store at `seq: 1` and abandons old state. VCS correctly fails closed because it
   holds an external HEAD anchor. Restoring the moved `.wright` backup recovers all old
   state, proving the empty responses were false "healthy" answers.
3. **K8-03 (HIGH): Workspace renamed mid-scan publishes a partial graph as success.**
   Renaming a 3,200-file workspace 20–100 ms into `index_workspace_graph` returns
   **`ok: true`** with `files_indexed: 73` (or `829`) and `skipped_unreadable: 3127`
   (or `2371`), and the partial graph is stored in `semantic_graphs`.
4. **K8-06 (HIGH): Hard-excluded secret denylist bypass across several workspace APIs.**
   `workspace_search` returns matches and line text from `id_rsa`, `auth.json`, and
   `server.key`; `workspace_replace_quarantine` stages `.env` content (including full
   `synthesized_content` and diff) in the RPC response; `apply_verified_transaction`
   writes `.env` successfully. `workspace_scan.rs` defines the denylist, but these three
   paths do not enforce it.

Additional medium findings cover active-workspace state poisoning by a failed
`watch_workspace`/`set_workspace_root` on a regular file (K8-04), silent chmod `0700`
bypass of `000`/`555` `.wright` permissions (K8-05), pre-workspace confinement bypass
for `open_buffer`/`query_proximity` and unrestricted `workspace_search` roots (K8-07),
non-UTF8 filename lossy aliasing that breaks VCS snapshot (K8-08), and cached SQLite
handle split-brain on corrupt `oplog.db` (K8-09).

The daemon did not crash, panic, or leak processes across any probe; deep trees
(depth 1,850; 3,775-char path), 3,200 files, 17 MiB oversized files, 300+ byte path
components, >4,096-byte total paths, corrupt Git HEAD/refs/objects, and reindex
cancellation all completed without daemon death. UI launches with valid, missing, and
mid-run-vanished workspaces exited `0` and produced screenshots; UI error surfacing gaps
are recorded in K8-14.

---

## 2. Method and Safety Boundary

### 2.1 Sandbox and constraints

- **Ownership:** Only `docs/swarm/catastrophe/08_WORKSPACE_FILESYSTEM.md` and
  `docs/swarm/catastrophe/scripts/k8_*` were created/edited. No source edits, no builds,
  no git writes, no `rm -rf`, no sudo, no network, no secret-store reads.
- **Isolation:** Every run created a unique directory under
  `/tmp/opencode/catsweep-k8-<tag>-<pid>-<ms>`. Each daemon used:
  - `--socket <sandbox>/run/wright-sde.sock`
  - `--db <sandbox>/data/capabilities.db` (copied from repo, timestamp refreshed, or fresh-indexed)
  - `--shm k8-<pid>-<ms>`
  - temp `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `TMPDIR`,
    `WRIGHT_SDE_DATA_DIR`, `WRIGHT_SDE_PREMISE_PATH`.
  - Daemon working directory was the temp sandbox worksheet, never the repository.
  - The bootstrap operator token was read only from the sandbox `<socket>.token`; it was
    never printed in logs or report. Synthetic marker strings only were used for
    secret-file probes.
- **UI isolation:** `wright-ui` was invoked with `QT_QPA_PLATFORM=offscreen`, explicit
  temp `--socket`, temp `--workspace`, temp `HOME`/XDG, and
  `WRIGHT_CAPTURE_READY_PATH=<sandbox>/shots/*.png`. Each run used its own process group
  and was killed on timeout. All client-daemon processes were stopped at the end of each
  script; residual process check confirmed no `k8` daemon/UI processes remained.
- **Serial execution:** No parallel builds/tests; probes ran one script at a time
  (hardware cap compliance). JSON receipts are retained in the sandbox output files
  referenced by each repro command.

### 2.2 Protocol exercised

The test harness (`k8_rpc.py`) connects to the temp Unix socket, frames requests as
4-byte big-endian length + MessagePack map, and supplies the temp bootstrap
`session_token`. Core RPC names verified in source and exercised:

- Workspace/watcher/index: `set_workspace_root`, `watch_workspace`, `watch_path`,
  `open_buffer`, `query_proximity`, `edit_buffer_delta`, `workspace_search`,
  `workspace_replace_quarantine`, `index_workspace_graph`, `reindex_cancel`.
- Patch/CRUD: `apply_verified_transaction`, `crud_create`, `crud_read`, `crud_update`,
  `crud_delete`.
- VCS: `vcs_init`, `vcs_snapshot`, `vcs_diff`, `vcs_commit`, `vcs_log`, `vcs_restore`.
- Git workbench: `git_status`, `git_diff_hunks`, `git_branches`, `git_log_graph`,
  `git_blame`, `git_stage_file`, `git_commit_verified`.
- Artifacts/CICD: `artifact_upsert`, `artifact_list`, `artifact_get`, `artifact_verify`,
  `cicd_load_spec`, `cicd_run_start`, `cicd_run_status`, `cicd_list_runs`.
- Flight/kinematics/customizations: `flight_record_event`, `flight_list_runs`,
  `flight_replay_run`, `flight_checkpoint_save`, `flight_failover_resume`,
  `oss_kinematic_rebalance`, `oss_kinematic_ledger_list`,
  `workspace_customizations_discover`.
- Shell: `shell_spawn`, `job_list`, `job_cancel`.

### 2.3 Reproduction commands

```bash
cd ~/wright-sde/docs/swarm/catastrophe/scripts
python3 k8_probe_a.py   # path faults, permissions, .wright variants, odd names, corrupt git
python3 k8_probe_b.py   # RPC confinement, patch staging, VCS, artifacts, CICD, flight, kinematic
python3 k8_probe_c.py   # state destruction, rename/delete, deep/many/cancel, UI
python3 k8_probe_d.py   # mid-scan workspace rename, quarantine secret/symlink handling
```

Each script prints raw JSON-line receipts (`### <label>` followed by a JSON object) and
stops its daemon in a `finally` block. Scripts never print the bootstrap token.

### 2.4 Epistemic tiers used in this report

- **VERIFIED:** Directly observed in live command/RPC output or source file content during
  this session.
- **DERIVED:** Directly follows from verified code paths and receipts.
- **HYPOTHESIS / UNVERIFIED:** Explicitly labeled where applicable (see Section 7).

---

## 3. Findings Table

| ID | Severity | Status | Finding | Primary evidence |
|---|---|---|---|---|
| K8-01 | HIGH | VERIFIED | `.wright` symlink followed by CRUD/VCS/`apply_verified_transaction`; writes and moved files land outside workspace | `k8_probe_a.py` A5; `crud.rs:587-605`, `vcs.rs:405-422`, `main.rs:3787-3792` |
| K8-02 | HIGH | VERIFIED | Missing/moved `.wright` yields `ok:true` empty state and fresh `seq:1` stores (silent state loss) | `k8_probe_c.py` C1; `maia_ir.rs:427-441`, `633-644` |
| K8-03 | HIGH | VERIFIED | Workspace renamed mid-scan returns `ok:true` with partial graph (73/829 of 3,200 files) and stores it | `k8_probe_d.py` D1; `workspace_scan.rs:436-446`, `semantic.rs:795-875`, `main.rs:4038` |
| K8-04 | MEDIUM | VERIFIED | Regular file accepted as active workspace root by `set_workspace_root` and failed `watch_workspace`, poisoning confinement | `k8_probe_a.py` A2; `main.rs:2791-2824`, `2828-2862` |
| K8-05 | MEDIUM | VERIFIED | `000`/`555` `.wright` silently chmodded to `0700` and written by CRUD/sealed modules instead of failing closed | `k8_probe_a.py` A5; `k8_probe_b.py` B8; `crud.rs:588-591`, `maia_ir.rs:440-442` |
| K8-06 | HIGH | VERIFIED | Secret denylist bypass: search reads `id_rsa`/`auth.json`/`*.key`; quarantine stages `.env`; tx writes `.env` | `k8_probe_a.py` A7; `k8_probe_b.py` B2; `k8_probe_d.py` D2; `git_workbench.rs:452-457`, `1204-1232`, `1436-1470`, `main.rs:1955-1974` |
| K8-07 | MEDIUM | VERIFIED | Pre-workspace `open_buffer`/`query_proximity` read arbitrary absolute paths; `workspace_search` accepts arbitrary roots with no unbounded-root check | `k8_probe_b.py` B1; `main.rs:1925-1948`, `6267-6276`; `git_workbench.rs:1187-1201` |
| K8-08 | MEDIUM | VERIFIED | Non-UTF8 names alias to same lossy `rel_path`; VCS snapshot fails SQL UNIQUE constraint; search silently misses files | `k8_probe_a.py` A7; `workspace_scan.rs:512`; `vcs.rs` snapshot error |
| K8-09 | MEDIUM | VERIFIED | In-place `oplog.db` corruption produces split behavior: `vcs_log`/`vcs_restore` fail while `vcs_snapshot` returns `ok:true` | `k8_probe_b.py` B3; `vcs.rs:1127-1157`, `1159-1168` |
| K8-10 | LOW | VERIFIED | Oversized files and scan truncation not reported in `GraphIndexStats`/RPC (`skipped_oversized`/`truncated` dropped) | `k8_probe_c.py` C4; `workspace_scan.rs:14-16`, `371-377`, `504-509`; `semantic.rs:373-382`; `main.rs:4040-4049` |
| K8-11 | LOW | VERIFIED | `oss_kinematic_rebalance` returns `ok:true` with `ledger_error` when audit ledger append fails | `k8_probe_b.py` B6; `main.rs:14062-14087` |
| K8-12 | LOW | VERIFIED | Corrupt Git loose objects: status/log/blame/commit error, but `git_diff_hunks` returns `ok:true` with fabricated new-file diff | `k8_probe_c.py` C5; `git_workbench.rs:613-640` |
| K8-13 | LOW | VERIFIED | `.wright` replaced by regular file: CRUD/VCS fail with raw I/O errors, sealed rejects, but scanner indexes `.wright` file as source | `k8_probe_a.py` A5; `workspace_scan.rs:18-46`, `501-518` |
| K8-14 | LOW | VERIFIED | UI resilient on missing/vanished workspace but drops `watch_workspace` errors and has no workspace-lost banner/refresh detection | `k8_probe_c.py` C7; `sde_docks.cpp:942-946`, `972-973`, `1055-1056`; `main.rs:3732-3736` |

---

## 4. Detailed Findings

### K8-01 — HIGH — `.wright` symlink escape in CRUD, VCS, and verified-transaction paths

**Status:** VERIFIED (live RPC + filesystem check + source).
**Affected code:**
- `crates/wright-kerneld/src/crud.rs:587-605` — `acquire_crud_flock` does
  `fs::create_dir_all(canon_root.join(".wright"))`, `set_permissions(..., 0o700)`, and
  opens `.crud.lock` without `symlink_metadata`/`O_NOFOLLOW` checks on `.wright`.
- `crates/wright-kerneld/src/vcs.rs:405-422` — `acquire_workspace_vcs_lock` does the same
  for `.wright/vcs.lock` (the lock file itself uses `O_NOFOLLOW`, but the parent `.wright`
  is followed by `create_dir_all` and `set_permissions`).
- `crates/wright-kerneld/src/main.rs:3787-3792` — `apply_verified_transaction` creates
  `.wright/tx/<tx_id>` directly with `create_dir_all`.
- For contrast, `maia_ir.rs:427-442` opens `.wright` with
  `O_NOFOLLOW | O_DIRECTORY` and rejects with `INTEGRITY_ERROR: unsafe .wright directory`;
  `cicd.rs:1121-1126` explicitly rejects a symlinked `.wright`.

**Repro (`k8_probe_a.py` A5):** Create `ws_wsym` with `file.txt`, make
`ws_wsym/.wright -> outside_wright` (mode `0755`), then call `crud_create`,
`crud_update`, `crud_delete`, `apply_verified_transaction`; separately `ws_vcs_sym` with
`.wright -> outside_vcs` then `vcs_init`/`vcs_snapshot`. Also verify sealed modules reject
the same layout.

**Verbatim raw output excerpts:**

```text
### A5.wright_symlink.outside_mode_before 0o755
### A5.wright_symlink.flight_list
{"error": "INTEGRITY_ERROR: unsafe .wright directory", "exec_ns": 94101, "kernel_ns": 88493, "kernel_us": 88, "ok": false, ...}
### A5.wright_symlink.artifact_list
{"error": "INTEGRITY_ERROR: unsafe .wright directory", ... "ok": false, ...}
### A5.wright_symlink.kinematic_list
{"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: unsafe .wright directory", ... "ok": false, ...}
### A5.wright_symlink.crud_create
{"abs_path": "/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/ws_wsym/evil.txt", ... "ok": true, ... "rel_path": "evil.txt", ...}
### A5.wright_symlink.outside_after_crud_create ['.crud.lock'] mode=0o700
### A5.wright_symlink.crud_update
{"blake3_hash": "...", "byte_len": 8, "etag": "...", "ok": true, "rel_path": "file.txt", ...}
### A5.wright_symlink.outside_after_crud_update ['.crud.lock', 'tx']
### A5.wright_symlink.crud_delete
{"blake3_hash": "...", "byte_len": 8, "deleted_epoch_ms": 1797501275337, "kind": "file", "ok": true, "original_rel_path": "file.txt", "tombstone_id": "tomb_1797501275337_1_b5931d19"}
### A5.wright_symlink.outside_trash_after_crud_delete ['trash/tomb_1797501275337_1_b5931d19/manifest.json', 'trash/tomb_1797501275337_1_b5931d19/payload']
### A5.wright_symlink.ws_file_exists_after_delete False
### A5.wright_symlink.apply_tx
{"applied": true, ..., "files_written": 1, "ok": true, "status": "APPLIED", "transaction_id": "tx_1797501275338_2"}
### A5.wright_symlink.outside_tx_dir_after_apply True entries=[]
### A5.vcs_symlink.init
{... "ok": true, "op": {... "kind": "init" ...}, ...}
### A5.vcs_symlink.snapshot
{... "file_count": 1, "ok": true, "op": {... "kind": "snapshot" ...}, ...}
### A5.vcs_symlink.outside_after ['cas', 'ecc', 'oplog.db', 'oplog.db-shm', 'oplog.db-wal', 'vcs.lock'] mode=0o700
### A5.vcs_symlink.outside_cas_dir True oplog=True
```

**Impact:** An attacker or accidental workspace fixture that plants a `.wright` symlink
redirects MDE's own metadata/journal/trash writes outside the workspace boundary.
`crud_delete` moves the target file out of the workspace into the attacker-chosen
directory, defeating workspace confinement and the "sovereign trash" location
guarantee. The `0700` chmod on the outside directory also mutates unrelated filesystem
permissions.

**CDRM requirement / test:** Every metadata-store opener must use an `O_NOFOLLOW`
directory fd pinned to `canon_root` and reject non-directory/symlink/foreign-owned
`.wright` before any chmod/create. Deterministic test: workspace with
`.wright -> outside` must cause `crud_*`, `vcs_*`, and `apply_verified_transaction` to
fail with `INTEGRITY_ERROR`/`POLICY_BLOCKED`, leave `outside` entry list and mode
unchanged, and leave workspace files in place.

---

### K8-02 — HIGH — Silent state amnesia when `.wright` is moved/deleted

**Status:** VERIFIED (daemon live move + RPC responses + restore proving old state).
**Affected code:**
- `crates/wright-kerneld/src/maia_ir.rs:427-441` and `633-644` — `Guard::open` returns
  `Ok(None)` when `.wright` (or its db/anchor) is absent on read; `sealed::read` then
  returns `S::default()` plus a fresh anchor MAC and callers report success.
- `flight_recorder.rs:374-377`, `artifacts.rs:389-445`, `oss_kinematics.rs:726-740`
  surface that empty state as `ok:true`, `runs: []`, `artifacts: []`, `records: []`.
- Contrast: VCS fails with `NotInitialized` (`vcs.rs:1127-1131`) and `vcs_init` refuses
  to re-init when the external HEAD anchor already exists (`vcs.rs:905-913`).

**Repro (`k8_probe_c.py` C1):** In `ws_delwright`, create CRUD file, `vcs_init`,
`vcs_snapshot`, `flight_record_event runA`, `artifact_upsert artA`,
`oss_kinematic_rebalance`, list all stores; rename `.wright` to `.wright.k8bak` while
daemon is running; repeat reads and `flight_record_event runB`; swap `.wright` back and
re-read.

**Verbatim raw output excerpts:**

```text
### C1.flight_list_before
{"anchor_mac": "e1c6e1eb...", "ok": true, "runs": ["runA"]}
### C1.artifact_list_before
{"anchor_mac": "4ea52a8b...", "artifacts": [{"approval_state": "DRAFT", "artifact_id": "artA", ...}], "ok": true}
### C1.kin_list_before
{"anchor_mac": "6e01b893...", "ok": true, "records": [{... "primitive_id": "compute.rebalance_resources" ...}], "total_executions": 1}
### C1.wright_moved_to /tmp/opencode/catsweep-k8-probeC-392027-1797501419859/ws_delwright/.wright.k8bak exists=True
### C1.vcs_log_after_move
{"error": "wright repository not initialized at /tmp/opencode/catsweep-k8-probeC-392027-1797501419859/ws_delwright", "ok": false}
### C1.vcs_snapshot_after_move
{"error": "wright repository not initialized at /tmp/opencode/catsweep-k8-probeC-392027-1797501419859/ws_delwright", "ok": false}
### C1.vcs_init_after_move
{"error": "VCS_INTEGRITY_ERROR: refusing init_repo on empty oplog while external VCS HEAD anchor already exists for '/tmp/opencode/catsweep-k8-probeC-392027-1797501419859/ws_delwright'", "ok": false}
### C1.flight_list_after_move
{"anchor_mac": "cbbceea3...", "ok": true, "runs": []}
### C1.flight_record_after_move
{"entry_mac": "f1f7418e...", "ok": true, "run_id": "runB", "seq": 1}
### C1.flight_list_after_recreate
{"anchor_mac": "6a486665...", "ok": true, "runs": ["runB"]}
### C1.kin_list_after_move
{"anchor_mac": "46914a87...", "ok": true, "records": [], "total_executions": 0}
### C1.artifact_list_after_move
{"anchor_mac": "7799e57e...", "artifacts": [], "ok": true}
### C1.crud_update_after_move
{... "ok": true, "rel_path": "d.txt", ...}
### C1.wright_recreated_dir True entries=['.crud.lock', 'cas', 'flight_recorder.anchor', 'flight_recorder.db', 'flight_recorder.db-shm', 'flight_recorder.db-wal', 'flight_recorder.lock', 'oplog.db', 'tx', 'vcs.lock']
### C1.flight_list_after_restore_bak
{"anchor_mac": "e1c6e1eb...", "ok": true, "runs": ["runA"]}
### C1.artifact_list_after_restore_bak
{"anchor_mac": "4ea52a8b...", "artifacts": [{"artifact_id": "artA", ...}], "ok": true}
### C1.kin_list_after_restore_bak
{"anchor_mac": "6e01b893...", "ok": true, "records": [{...}], "total_executions": 1}
```

**Impact:** After `.wright` loss (accidental delete, restore/move, ransomware-style
rename), sealed journal/artifact/kinematic reads report an empty healthy workspace and
new writes fork history at `seq:1`. The operator receives no integrity alarm and loses
access to prior records until manual filesystem restore. VCS avoids this via its
root-external anchor, but flight/artifact/kinematic stores have no equivalent
disappearance/tombstone signal.

**CDRM requirement / test:** Persist a root-external marker/epoch (e.g., in
`$HOME/.local/share/wright-sde/` keyed by canonical workspace hash) for every sealed
store, or keep sealed journal discovery from returning `ok:true` empty when a
workspace was previously initialized. On missing store with existing external marker,
return `STATE_LOST`/`RECOVERY_REQUIRED` with backup candidates. Deterministic test: move
`.wright` aside; reads must fail closed (not empty `ok:true`); new write must not fork
silently; restore `.wright` recovers original records.

---

### K8-03 — HIGH — Mid-scan workspace disappearance publishes partial graph as `ok:true`

**Status:** VERIFIED (live threaded rename during `index_workspace_graph`).
**Affected code:**
- `crates/wright-kerneld/src/workspace_scan.rs:436-446` — `read_dir` on a vanished or
  unreadable directory treats `NotFound` and `PermissionDenied` identically as
  `skipped_unreadable += 1; return Ok(())`, so scan returns `Ok` despite root loss.
- `semantic.rs:795-875` — indexes the partial `scan.files` and returns `Ok((graph, stats))`
  with no root-existence/identity recheck.
- `main.rs:4038-4049` — stores the graph in `semantic_graphs` and returns `ok:true`.

**Repro (`k8_probe_d.py` D1):** Create a fresh daemon sandbox, generate a 3,200-file
workspace (`ws_scan`), start `index_workspace_graph` in a thread and `os.rename(ws_scan,
ws_scan+"_moved_midscan")` after 20 ms / 100 ms / 250 ms, then join and inspect response
and daemon liveness.

**Verbatim raw output excerpts:**

```text
### D1.result delay=0.02 renamed=True elapsed=0.033 resp_head={"exec_ns": 31998992, "ffi_edges": 0, "files_indexed": 73, "index_us": 23877, "kernel_ns": 31984467, "kernel_us": 31984, "ok": true, "queue_wait_ns": 69820, "ref_edges": 0, "request_id": 1, "skipped_binary": 0, "skipped_cycles": 0, "skipped_unreadable": 3127, "symbols": 73, ...}
### D1.result_full_0.02
{"exec_ns": 31998992, "ffi_edges": 0, "files_indexed": 73, "index_us": 23877, "kernel_ns": 31984467, "kernel_us": 31984, "ok": true, ... "skipped_unreadable": 3127, "symbols": 73, ...}
### D1.alive_0.02
{"alive": true}
### D1.result delay=0.1 renamed=True elapsed=0.114 resp_head={"exec_ns": 113765645, "ffi_edges": 0, "files_indexed": 829, "index_us": 85724, "kernel_ns": 113752735, "kernel_us": 113752, "ok": true, ... "skipped_unreadable": 2371, "symbols": 829, ...}
### D1.alive_0.1
{"alive": true}
### D1.result delay=0.25 renamed=True elapsed=0.249 resp_head={"exec_ns": 248871252, "ffi_edges": 0, "files_indexed": 3200, "index_us": 248235, "kernel_ns": 248868715, "kernel_us": 248868, "ok": true, ... "skipped_unreadable": 0, "symbols": 3200, ...}
```

**Impact:** A workspace moved/deleted during indexing produces a silently partial graph
(e.g., 73/3,200 files) that is cached and returned as a successful index. The only hint
is `skipped_unreadable`, which is also used for ordinary unreadable files. Subsequent
graph queries may return wrong answers or "no indexed symbols" rather than a catastrophe
error.

**CDRM requirement / test:** Pin the workspace root (open directory fd + record
`(dev, ino)`), detect `IN_ROOT` identity loss, and re-validate root existence/identity
before publishing. If the root disappears or its inode changes, return
`WORKSPACE_LOST`/`CANCELLED` and do not insert the graph. Test: rename root at multiple
delays during scan; assert `ok:false`, no graph published, and a clean retry against the
new path works.

---

### K8-04 — MEDIUM — Regular file accepted as workspace root, poisoning active confinement

**Status:** VERIFIED (live RPC + source).
**Affected code:**
- `crates/wright-kerneld/src/main.rs:2791-2824` — `set_workspace_root` canonicalizes
  and checks `is_unbounded_workspace_root` but never checks `canon.is_dir()` before
  storing `active_workspace_root`.
- `main.rs:2828-2862` — `watch_workspace` stores `active_workspace_root = Some(canon)`
  at lines 2849-2850 **before** calling `w.watch_workspace(...)`, which rejects a
  regular file at `main.rs:378-382` (`if !canon.is_dir()`).

**Repro (`k8_probe_a.py` A2):** Set active root to a valid directory, then:
(1) `set_workspace_root` with a regular file path, call `open_buffer` on a file in the
valid directory; (2) reset to valid root, call `watch_workspace` with the regular file,
call `open_buffer` on the valid workspace file; contrast with `watch_workspace` on a
missing path (does not clobber active root).

**Verbatim raw output excerpts:**

```text
### A2.set_regular
{"exec_ns": 60097, "kernel_ns": 58500, "kernel_us": 58, "ok": true, "queue_wait_ns": 47481, "recovered_transactions": 0, "request_id": 1}
### A2.open_after_set_regular
{"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: path '/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/ws_good/a.txt' escapes workspace root '/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/regular_file'", ... "ok": false, ... "status": "POLICY_BLOCKED"}
### A2.watch_regular
{"error": "/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/regular_file is not a directory", "exec_ns": 48631, ... "ok": false, ...}
### A2.open_after_failed_watch_regular
{"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: path '/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/ws_good/a.txt' escapes workspace root '/tmp/opencode/catsweep-k8-probeA-387708-1797501275014/regular_file'", ... "ok": false, ...}
### A2.watch_missing_after_good
{"error": "No such file or directory (os error 2)", ... "ok": false, ...}
### A2.open_after_failed_watch_missing
{"byte_len": 6, ... "ok": true, "path": ".../ws_good/a.txt", ...}
### A2.index_regular
{"error": ".../regular_file is not a directory", ... "ok": false, ...}
```

**Impact:** A failing `watch_workspace` on a non-directory silently flips the daemon's
active workspace root to the invalid path while returning an error; subsequent
`open_buffer`/`query_proximity` calls with relative or valid-workspace paths are
`POLICY_BLOCKED` until the operator resets the root. `set_workspace_root` itself returns
`ok:true` for a non-directory.

**CDRM requirement / test:** Validate `canon.is_dir()` and keep active-root mutation
transactional (commit only after watcher setup succeeds; rollback on failure). Test:
`set_workspace_root(file)` and `watch_workspace(file)` return `INVALID_WORKSPACE` and do
not change subsequent confinement behavior.

---

### K8-05 — MEDIUM — Read-only/inaccessible `.wright` permissions silently overridden to `0700`

**Status:** VERIFIED (live RPC + mode checks + source).
**Affected code:**
- `crud.rs:587-591` — `create_dir_all` then unconditional
  `set_permissions(".wright", 0o700)`.
- `vcs.rs:412-414` — same unconditional chmod.
- `maia_ir.rs:436-442` — sealed `Guard::open` opens `.wright`, then if mode != `0700`
  calls `directory.set_permissions(0700)` even on read-only open.
- `cicd.rs:1128-1141` — also forces `0700`.

**Repro:** `k8_probe_a.py` A5 (`ws_w000`, `ws_w555`), `k8_probe_b.py` B8 (fresh
`ws_s000`/`ws_s555`).

**Verbatim raw output excerpts:**

```text
### B8.sealed_flight_list_w000
{"error": "INTEGRITY_ERROR: unsafe .wright directory", ... "ok": false, ...}
### B8.crud_create_w000
{"abs_path": ".../ws_s000/a.txt", ... "ok": true, ... "rel_path": "a.txt", ...}
### B8.w000_mode_after 0o700
### B8.sealed_flight_list_w555
{"anchor_mac": "48bf11f0...", "ok": true, "runs": []}
### B8.w555_mode_after_flight_list 0o700
### B8.sealed_flight_record_w555
{"entry_mac": "5e5cf104...", "ok": true, "run_id": "r555", "seq": 1}
### A5.wright_555.crud_create
{"abs_path": ".../ws_w555/new.txt", ... "ok": true, ...}
### A5.wright_555.mode_after 0o700
### A5.wright_555.new_file_exists True
```

**Impact:** A filesystem-level protection on `.wright` (`000`/`555`) is not honored:
CRUD `create` on a `000` directory silently chmods it to `0700` and writes; sealed
`flight_list_runs` on `555` reads it, chmods it to `0700`, and later records succeed. On
`000`, sealed reads fail closed first, but CRUD still bypasses. This defeats operator
permission hardening and masks configuration/permission errors.

**CDRM requirement / test:** Treat unexpected `.wright` mode/ownership as an integrity
error unless the operation is an explicit repair; never perform chmod on a read path.
Tests: pre-create `.wright` with `000` and `555`; assert all store opens/mutations fail
with `INTEGRITY_ERROR` and mode remains unchanged until an explicit repair RPC.

---

### K8-06 — HIGH — Hard-excluded secret denylist bypass in search, replace-quarantine, and verified transaction

**Status:** VERIFIED (synthetic marker files only; no real secrets accessed).
**Affected code:**
- `crates/wright-kerneld/src/workspace_scan.rs:47-59` defines
  `HARD_EXCLUDED_EXACT_FILES` (`id_rsa`, `auth.json`, `.env`, etc.) and secret extensions
  (`.key`, `.pem`, ...).
- `crates/wright-kerneld/src/git_workbench.rs:1204-1232` — `workspace_search` invokes
  `rg` with only `!.git/**`, `!target/**`, `!build/**`, `!node_modules/**` globs.
- `git_workbench.rs:452-457` — `validate_rel_path` only rejects empty, leading `/`, and
  `".."`; `workspace_replace_quarantine` at `1436-1470` reads any such selected file and
  stages a patch with its content.
- `crates/wright-kerneld/src/main.rs:1955-1974` — `resolve_confined_path` rejects only
  `.wright`/`.git` and symlink targets; no secret denylist check.

**Repro:**
- `k8_probe_a.py` A7: create `server.key`, `id_rsa`, `auth.json` (non-hidden) with
  synthetic marker `SYNTHETIC_SECRET_MARK_K8`, run `workspace_search`.
- `k8_probe_b.py` B2: `apply_verified_transaction` targeting `.env`.
- `k8_probe_d.py` D2: create `.env` with `SYNTHETIC_ENV_MARK_K8=1`, call
  `workspace_replace_quarantine(selected_files=[".env"])`.

**Verbatim raw output excerpts:**

```text
### A7.names.search_secret_marker
{"ok": true, "matches": [
 {"col": 1, "file": "auth.json", "line": 1, "line_text": "SYNTHETIC_SECRET_MARK_K8", ...},
 {"col": 1, "file": "server.key", "line": 1, "line_text": "SYNTHETIC_SECRET_MARK_K8", ...},
 {"col": 1, "file": "id_rsa", "line": 1, "line_text": "SYNTHETIC_SECRET_MARK_K8", ...}
]}
### B2.env_target
{"applied": true, ..., "files_written": 1, "ok": true, ... "status": "APPLIED", ...}
### B2.env_exists_after True
### D2.quarantine_dotenv
{"bundle": {"items": [{"patch": {
  "patch_id": "94c97fc5ea5da5e8",
  "synthesized_content": "REDACTED_ENV_K8=1\n",
  "target_path": ".env",
  "unified_diff": "--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-SYNTHETIC_ENV_MARK_K8=1\n+REDACTED_ENV_K8=1\n",
  "premise_ok": true, "type_check_ok": true, "violations": []
}, "verification_status": "VERIFIED"}], "status": "STAGED_AWAITING_APPROVAL", ...}, "files_touched": 1, "ok": true, "total_replacements": 1}
### D2.quarantine_dotenv_response_has_env_marker True has_env_path=True
```

**Impact:** The shared scanner's secrecy invariant is not shared by search/replace/patch
paths. A caller can discover secret file contents (non-hidden secret names via search;
hidden `.env` via explicit quarantine selection) and can write `.env`/secret paths via
`apply_verified_transaction`, while CRUD correctly rejects those paths. This is a
policy-engine inconsistency with a direct confidentiality/integrity consequence.

**CDRM requirement / test:** Move secret/protected-path policy into one shared module
used by scan, search, quarantine, verified transaction, open/read, CRUD, and CICD;
reject hard-excluded names/extensions by basename anywhere in path. Tests: search/replace
and transaction against `.env`, `id_rsa`, `auth.json`, `*.key`, `.ssh/x`, `.wright/x`,
`.git/x` must return `POLICY_BLOCKED` and leave files unchanged.

---

### K8-07 — MEDIUM — Pre-workspace read bypass and unrestricted `workspace_search` root

**Status:** VERIFIED (live RPC + source).
**Affected code:**
- `main.rs:1894-1953` — `enforce_workspace_confinement`; when no `workspace_root` param
  and `active_workspace_root=None`, branch at `1925-1947` allows any absolute existing
  path with no workspace boundary. `open_buffer` (`main.rs:2886-2990`) and
  `query_proximity` (`main.rs:2994-3050`) use this helper.
- `main.rs:6267-6276` + `git_workbench.rs:1187-1201` — `workspace_search` takes an
  arbitrary `workspace_root` parameter, checks only `is_dir()`, and does not consult
  `active_workspace_root` or `is_unbounded_workspace_root`.

**Repro (`k8_probe_b.py` B1):** Put `outside_secret.txt` with marker in the sandbox
`outside/` directory; call `set_workspace_root("")` to clear active root, then
`open_buffer` and `query_proximity` on that absolute path; call `workspace_search` with
`workspace_root=outside`. (The repo home and `/` were never scanned.)

**Verbatim raw output excerpts:**

```text
### B1.clear_ws_root
{"exec_ns": 39515, "kernel_ns": 34598, "kernel_us": 34, "ok": true, ...}
### B1.open_outside_after_clear
{"byte_len": 18, "file_kind": "text", ..., "ok": true, "path": "/tmp/opencode/catsweep-k8-probeB-390183-1797501355073/outside/outside_secret.txt", "spans": [{"end_byte": 18, "hop": 0, "kind": "OUTSIDE_SECRET_K8 (fallback_indent_block)", "start_byte": 0}], ...}
### B1.query_proximity_outside_after_clear
{"byte_offset": 0, ..., "local_body": [{"end_byte": 18, "hop": 0, "kind": "OUTSIDE_SECRET_K8 (fallback_indent_block)", "sha256": "bed5608f...", "start_byte": 0}], "ok": true, "path": ".../outside/outside_secret.txt", ...}
### B1.ws_search_outside_dir
{"ok": true, "matches": [{"col": 1, "file": "outside_secret.txt", "line": 1, "line_text": "OUTSIDE_SECRET_K8", "match_end": 17, "match_start": 0}]}
```

**Impact:** Before workspace selection (or after UI/daemon clears it), file metadata and
AST-derived labels are readable from arbitrary absolute paths, and `workspace_search`
can search any directory (including roots that `watch_workspace`/`index` deliberately
reject as unbounded) without an explicit `allow_external` gate. This weakens the
"fail-closed workspace confinement" claim for local RPC clients.

**CDRM requirement / test:** Require an explicit workspace or a Tier3
`allow_external=true` capability for open/read/query/search; apply
`is_unbounded_workspace_root` and active-root checks uniformly. Tests: with no active
workspace, `open_buffer`, `query_proximity`, `workspace_search` on an outside temp file
must fail `POLICY_BLOCKED` unless `allow_external=true` with authorized tier.

---

### K8-08 — MEDIUM — Non-UTF8 filename aliasing breaks VCS snapshot and search

**Status:** VERIFIED (live RPC).
**Affected code:** `workspace_scan.rs:512` converts `rel` to
`to_string_lossy().replace('\\', "/")`; `git_workbench.rs` search parses `rg --json`
path text; VCS tree persistence uses the lossy string.

**Repro (`k8_probe_a.py` A7):** Create `nonutf8_\xff.txt` and `nonutf8_\xfe.txt` via
Python bytes paths, index, search, then `vcs_init`/`vcs_snapshot`.

**Verbatim raw output excerpts:**

```text
### A7.nonutf8.index
{"files_indexed": 2, "ok": true, ..., "top_symbols": [
 {"rel_path": "nonutf8_�.txt", "symbol": "NONUTF8_MARK_FE_0"},
 {"rel_path": "nonutf8_�.txt", "symbol": "NONUTF8_MARK_FF_0"}
]}
### A7.nonutf8.search
{"exec_ns": 13859327, ..., "matches": [], "ok": true, ...}
### A7.nonutf8.vcs_snapshot
{"error": "vcs sqlite error: UNIQUE constraint failed: trees.tree_hash, trees.rel_path", "exec_ns": 1863903, ... "ok": false, ...}
```

**Impact:** Two distinct files collapse to the same lossy relative path in the graph;
`workspace_search` silently misses them; VCS snapshot fails with a raw SQLite constraint
error, making any workspace containing colliding non-UTF8 names unsnapshottable.

**CDRM requirement / test:** Either carry raw byte paths (`OsStr`/bytes) end-to-end or
fail index/snapshot early with an explicit `INVALID_ENCODING_PATH` error naming the
path. Tests: two distinct non-UTF8 names must either stay distinct in graph/VCS or be
rejected before partial state is written; search must not silently return zero hits for
existing text.

---

### K8-09 — MEDIUM — Corrupt `oplog.db` split-brain: `vcs_snapshot` succeeds while reads fail

**Status:** VERIFIED (live RPC).
**Affected code:** `vcs.rs:1127-1157` `repo_handle_mut` caches the SQLite connection
keyed only on `(dev, ino)`; in-place truncation/corruption keeps the same inode.
`vcs.rs:1159-1168` `snapshot` calls `record_tree_op` without pre-append integrity/history
verification (unlike `vcs_commit` and `vcs_restore` which call
`verify_current_head_against_anchor` / `verify_history_chain`).

**Repro (`k8_probe_b.py` B3):** `vcs_init`, two snapshots, commit, restore; overwrite
`.wright/oplog.db` with `"this is not a sqlite database\n"` (same inode); call `vcs_log`,
`vcs_snapshot`, `vcs_restore`.

**Verbatim raw output excerpts:**

```text
### B3.log_corrupt_oplog
{"error": "vcs sqlite error: file is not a database", "exec_ns": 124738, ... "ok": false, ...}
### B3.snapshot_corrupt_oplog
{"ast_merkle_hash": "3d67f5d8...", "bytes_ingested": 8, "file_count": 2, "ok": true, "op": {... "kind": "snapshot", "message": "x", "op_hash": "7c255b93...", "seq": 6, ...}, ...}
### B3.restore_corrupt_oplog
{"error": "vcs sqlite error: file is not a database", "exec_ns": 151518, ... "ok": false, ...}
```

**Impact:** After external corruption of the VCS oplog, the daemon gives contradictory
answers: `vcs_log`/`vcs_restore` fail closed, but `vcs_snapshot` reports success and a
new operation hash on a corrupt store. A caller trusting `snapshot` may believe history
is durable when the store cannot be read back.

**CDRM requirement / test:** Verify external HEAD anchor and oplog integrity before
every append (including `snapshot`), and invalidate cached handles on mtime/size change
or SQLite errors. Test: corrupt/unlink/replace `oplog.db`; all VCS mutating and read RPCs
must fail closed with `VCS_INTEGRITY_ERROR` until reanchor/repair.

---

### K8-10 — LOW — Oversized files and scan truncation are invisible in index results

**Status:** VERIFIED (live RPC + source).
**Affected code:** `workspace_scan.rs:14-16` defines 25,000-file / 16 MiB / 512 MiB
limits; `ScanOutcome` (`371-377`) includes `skipped_oversized` and `truncated`, populated
at `504-509`; `GraphIndexStats` (`semantic.rs:373-382`) and RPC response
(`main.rs:4040-4049`) omit both fields.

**Repro (`k8_probe_c.py` C4):** Create 17 MiB sparse `huge.bin` + `small.txt`, call
`index_workspace_graph`.

**Verbatim raw output excerpt:**

```text
### C4.oversized_index
{"exec_ns": 409837, "ffi_edges": 0, "files_indexed": 1, "index_us": 334, "kernel_ns": 407538, "kernel_us": 407, "ok": true, "queue_wait_ns": 24594, "ref_edges": 0, "request_id": 1, "skipped_binary": 0, "skipped_cycles": 0, "skipped_unreadable": 0, "symbols": 1, "top_symbols": [{"cross_ffi": false, "lang": "txt", "line_start": 1, "node_kind": "fallback_indent_block", "rel_path": "small.txt", "symbol": "SMALL_0"}]}
```

**Impact:** Oversized files and file-count/byte-limit truncation silently produce a
partial graph with no dedicated counter in the RPC. Operators cannot distinguish a
complete index from a truncated one.

**CDRM requirement / test:** Surface `skipped_oversized`, `truncated`, and the applied
limits in `GraphIndexStats` and UI; mark graph completeness. Test asserts 17 MiB file
yields `skipped_oversized: 1` and a forced low-limit test yields `truncated: true`.

---

### K8-11 — LOW — Kinematic rebalance reports `ok:true` despite ledger append failure

**Status:** VERIFIED (live RPC + source).
**Affected code:** `main.rs:14062-14087` initializes `ok: true` and appends
`ledger_error` on failure instead of flipping `ok`/`code`.

**Repro (`k8_probe_b.py` B6):** Workspace with `.wright` symlink to outside dir; call
`oss_kinematic_rebalance`.

**Verbatim raw output excerpt:**

```text
### B6.rebalance_wright_symlink
{"cache_trim_recommended": false, "exec_ns": 18257675, "host_mem_avail_pct": 40, "indexer_pacing_ms": 750, "kernel_us": 18254, "lane_a_protected": true, "lane_b_max_jobs": 1, "ledger_error": "INTEGRITY_ERROR: unsafe .wright directory", "ok": true, "posture": "THERMAL_CLAMP", ...}
```

**Impact:** The operation succeeds in memory, but the durable audit/kinematic record
failed; a caller checking only `ok` records success despite missing evidence.

**CDRM requirement / test:** Return `ok:false`/`PARTIAL_LEDGER_FAILURE` with
`code: "INTEGRITY_ERROR"` when the sealed ledger cannot append; test with `.wright`
symlink and read-only/broken store.

---

### K8-12 — LOW — Corrupt Git objects: `git_diff_hunks` fabricates new-file diff

**Status:** VERIFIED (live RPC).
**Affected code:** `git_workbench.rs:597-640` — when `git diff` output is empty and the
path is an untracked text file, it synthesizes a new-file hunk from the working tree
without confirming that HEAD/objects are readable.

**Repro (`k8_probe_c.py` C5):** Git repo with one commit; replace all loose object files
with garbage; call `git_status`, `git_log_graph`, `git_blame`, `git_commit_verified`,
`git_diff_hunks`.

**Verbatim raw output excerpts:**

```text
### C5.corrupted_loose_objects=3
### C5.git_status
{"error": "git status failed: error: inflate: data stream error (incorrect header check)\nerror: unable to unpack 44cade850a56a33c54ae4714baa4093ee21412aa header...", ... "ok": false, ...}
### C5.git_diff_hunks
{"exec_ns": 46282522, "hunks": [{"header": "@@ -0,0 +1,1 @@", "hunk_index": 0, "lines": ["+content line"], "patch_text": "diff --git a/t.txt b/t.txt\nnew file mode 100644\n--- /dev/null\n+++ b/t.txt\n@@ -0,0 +1,1 @@\n+content line\n"}], "ok": true, ...}
### C5.git_commit_verified
{"error": "failed reading staged files: error: inflate: data stream error (incorrect header check)... fatal: loose object 44cade... is corrupt", ... "ok": false, ...}
```

**Impact:** In a corrupt object store, diff view can misrepresent a tracked file as a
brand-new untracked file, misleading patch/commit decisions while other Git panels show
errors.

**CDRM requirement / test:** Verify `git rev-parse --verify HEAD^{commit}` or classify
the repo health before untracked-file fallback; return `GIT_INTEGRITY_ERROR` when HEAD
cannot be read. Test corrupt loose objects and assert `git_diff_hunks` fails closed.

---

### K8-13 — LOW — `.wright` replaced by regular file is indexed as source

**Status:** VERIFIED (live RPC + source).
**Affected code:** `workspace_scan.rs:18-46` excludes `.wright` only via directory
component logic; `workspace_scan.rs:501-518` file branch checks only
`HARD_EXCLUDED_EXACT_FILES`/extensions, so a regular file literally named `.wright` is
included.

**Repro (`k8_probe_a.py` A5):** Workspace with `f.txt` and `.wright` as regular file
containing `"i am a regular file\n"`; call `index_workspace_graph` and CRUD/VCS/sealed
RPCs.

**Verbatim raw output excerpts:**

```text
### A5.wright_is_file.index
{"files_indexed": 2, "ok": true, ..., "top_symbols": [
 {"rel_path": ".wright", "symbol": "i_0", "lang": "unknown", ...},
 {"rel_path": "f.txt", "symbol": "WFILE_0", ...}
]}
### A5.wright_is_file.crud_create
{"code": "IO_ERROR", "error": "create .wright dir failed: File exists (os error 17)", ... "ok": false, ...}
### A5.wright_is_file.vcs_init
{"error": "vcs I/O error: File exists (os error 17)", ... "ok": false, ...}
### A5.wright_is_file.flight_list
{"error": "INTEGRITY_ERROR: unsafe .wright directory", ... "ok": false, ...}
```

**Impact:** Metadata-path corruption is not consistently classified: sealed modules
return `INTEGRITY_ERROR`, CRUD/VCS expose raw OS errors, and indexer leaks the replaced
`.wright` file's contents into graph symbols. Same class applies to `.git` replaced by a
regular file (worktree gitlink).

**CDRM requirement / test:** Treat any exact protected metadata basename (`.wright`,
`.git`, `.ssh`, etc.) as excluded/corrupt regardless of file type; map store-path
corruption to a stable `STATE_CORRUPT` code. Test with `.wright` regular file: index
must report 0 files from `.wright`, CRUD/VCS should return `STATE_CORRUPT`/`INTEGRITY_ERROR`.

---

### K8-14 — LOW — UI workspace error surfacing gaps on missing/vanished workspace

**Status:** VERIFIED (live UI runs + source inspection). Screenshots were produced but
were not OCR-inspected; assertions below are from exit codes, stderr, and code paths.
**Affected code:**
- `ui/src/sde_docks.cpp:942-946` — `watch_workspace` async RPC is sent with `nullptr`
  callback; failures are discarded.
- `sde_docks.cpp:972-973` — async index failure sets `statsLabel_` to
  `"Graph Blocked: <error>"` and emits `statusNotification`, wired to the banner at
  `ui/src/main.cpp:3732-3736`.
- `sde_docks.cpp:1050-1057` — `collectDirEntriesRaw` returns an empty list when root is
  missing, with no error emitted; `sde_docks.cpp:1099-1167` clears the model silently.
- No UI consumer of kernel `fs_generation`/watcher invalidation events was found
  (grep for `fs_generation` only hits request/response mapping in `kernel_client.cpp`).

**Repro (`k8_probe_c.py` C7):** Run `wright-ui` offscreen with `--socket` pointing to
temp daemon and `--workspace` set to (a) valid workspace, (b) missing path, (c) valid
workspace renamed away 0.8 s after launch; capture PNG via `WRIGHT_CAPTURE_READY_PATH`.

**Verbatim raw output excerpts:**

```text
### UI.valid rc=0 shot_exists=True shot_bytes=234301
### UI.valid.stderr
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k8-probeC-392027-1797501419859/shots/valid.png
### C7.after_ui_valid_alive
{"daemon_alive": true}
### UI.missing rc=0 shot_exists=True shot_bytes=240196
### UI.missing.stderr
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k8-probeC-392027-1797501419859/shots/missing.png
### C7.after_ui_missing_alive
{"daemon_alive": true}
### UI.vanish rc=0 shot_exists=True shot_bytes=239925
### UI.vanish.stderr
CAPTURE_READY saved=1 path=/tmp/opencode/catsweep-k8-probeC-392027-1797501419859/shots/vanish.png
### C7.after_ui_vanish_alive
{"daemon_alive": true}
```

**Impact:** UI remains alive and renders in all three cases, and missing-workspace
`index_workspace_graph` failure is surfaced through `statsLabel_` plus the error banner.
However `watch_workspace` errors are dropped, a missing root produces an empty tree with
no inline explanation, and a workspace deleted after successful indexing has no
detection/banner; the user may see a stale tree until manual refresh, then an empty tree
without recovery guidance.

**CDRM requirement / test:** Surface `watch_workspace` errors, consume fs invalidation
or re-stat workspace on focus/timer, and show an actionable `WORKSPACE_LOST` banner
with root path and "Locate workspace / Restore backup" actions. UI test: launch with
missing path and rename mid-run; assert banner/status text includes actionable error and
daemon root binding resets without UI crash.

---

## 5. Verified Fail-Closed Controls (Passes)

These behaviors were exercised and observed to fail closed correctly; they should be
locked by regression tests for CDRM.

| Control | Evidence |
|---|---|
| Traversal/absolute/symlink-outside rejected for `open_buffer` and CRUD `crud_read` | A3 (`open_link_out`, `crud_read_link_out` → `POLICY_BLOCKED`), B1 (`open_traversal`, `open_abs_outside` → `POLICY_BLOCKED`) |
| `apply_verified_transaction` rejects traversal, absolute-outside, symlink-out, `.wright/*`, `.git/*`; duplicate paths; all-or-nothing on rejected file | B2: all returned `PATH_REJECTED`/`error`; `good_should_not_exist=False`; valid tx wrote both files and left `.wright/tx` empty |
| Symlinked directory inside workspace not indexed or watched; symlink outside not followed by search | A3: `files_indexed: 2`, `skipped_cycles: 3`, `workspace_search` outside marker returned `matches: []` |
| Unbounded roots rejected for `watch_workspace`, `set_workspace_root`, `index_workspace_graph`, including symlink to `/` | B1: `/` and temp `$HOME` → `WorkspaceNotSelected`; `index_home_unbounded` rejected |
| Read-only workspace/dir: no partial writes, original file preserved, tx dir cleaned | A4: `ro_dir` create/update failed `Permission denied`, `ro_file_content_after_update 'RO_ORIGINAL\n'`, tx entries `[]`, readonly root `keep.txt` only |
| Permission-denied subdir/file skipped without crash; read returns clean error | A4: `skipped_unreadable: 2`; `open_no_read`/`crud_read_no_read` I/O error |
| Oversized path (>255 component, >4096 total) fails cleanly, no panic; long paths echo may be large but daemon alive | A8: `File name too long (os error 36)`; A9 alive; B/C/D alive |
| Symlinked `.wright` rejected by flight/artifacts/kinematics/CICD/workspace customizations | A5/B4/B5/B6/B7; outside dirs had zero files except CRUD/VCS violated K8-01 |
| CICD spec traversal and malformed JSON rejected; default spec runs pass; symlinked `.wright` rejected for `cicd.db` | B4: `POLICY_BLOCKED`, `INVALID_DAG`, default runs `PASSED`, `symlinked .wright directory rejected for cicd.db` |
| Corrupted external VCS anchor fails closed; corrupt sealed DBs return `INTEGRITY_ERROR` | B3: `VCS_INTEGRITY_ERROR: malformed external VCS anchor`; B5/B6: `INTEGRITY_ERROR: file is not a database` |
| Cross-workspace transplant of flight/kinematic stores rejected by workspace-root MAC | C6: `INTEGRITY_ERROR: journal sequence, bound or MAC mismatch` |
| Deep tree, 3,200-file index, and `reindex_cancel` behavior | C3/C4: depth 1,850 / 3,775-char path indexed in 1.136 s; 3,200 files in 0.43 s; `reindex_cancel` → `cancelled: 1`, index → `code: CANCELLED`; idle cancel → `0` |
| Workspace deletion/rename while shell active: daemon alive, shell continues, old root fails cleanly, new root recoverable | C2/C2b: shell `state: running`, `open_old_path` ENOENT, `crud_read_old_path` `POLICY_BLOCKED`, new root read/index OK; shell canceled cleanly |
| Corrupt Git HEAD/refs/objects: clean errors, no daemon crash | A9/C5 (except K8-12 `git_diff_hunks` false success) |
| UI resilience on launch with valid/missing/vanished workspace | C7: all rc=0, screenshots saved, daemon alive |

---

## 6. CDRM Requirements and Deterministic Test Matrix

### 6.1 Hard requirements derived from findings

1. **R-CD-01 Metadata-root isolation (K8-01, K8-05, K8-13):**
   All workspace metadata stores (`.wright`, `oplog.db`, `flight_recorder`, `artifacts`,
   `oss_kinematics`, CICD, tx journals, trash) must be opened via a directory fd obtained
   with `openat2`/`O_NOFOLLOW|O_DIRECTORY` from the pinned canonical workspace root;
   reject symlinks, non-directories, foreign ownership, and unexpected modes with a
   stable `STATE_CORRUPT`/`INTEGRITY_ERROR`. Never chmod on read or implicit write; an
   explicit repair operation must be logged and sealed.
2. **R-CD-02 State-loss detection and backup restore (K8-02):**
   Every sealed store must maintain a root-external initialization marker (workspace
   hash-keyed) so that a missing `.wright` on a previously initialized workspace returns
   `STATE_LOST` with recovery candidates instead of `ok:true` empty. Restoring a moved
   backup must re-verify anchors/MACs and resume without manual DB surgery.
3. **R-CD-03 Atomic workspace root identity (K8-03, K8-04, K8-14):**
   `set_workspace_root`/`watch_workspace` must validate `is_dir()` and commit active root
   only after watcher setup succeeds, rolling back on failure. Long operations must pin
   root `(dev, ino)` and fail with `WORKSPACE_LOST` if the root disappears, is renamed,
   or its inode changes; never publish partial graph/index results as `ok:true`.
4. **R-CD-04 Unified secret/protected path policy (K8-06, K8-07):**
   A single shared policy module must guard scan, index, search, replace-quarantine,
   open/read, verified transaction, CRUD, CICD, VCS, and artifact paths. The denylist
   must apply to basenames and extensions anywhere in the path and cannot be overridden
   by explicit `selected_files` or transaction entries. All file APIs must require a
   selected workspace or an explicit authorized `allow_external` capability, and must
   reject unbounded roots (`/`, `$HOME`, `/proc`, `/sys`, `/dev`, `/run`).
5. **R-CD-05 Encoding-safe path handling (K8-08):**
   Paths must be preserved as raw bytes/`OsStr` end-to-end or rejected at the boundary
   with a deterministic `INVALID_ENCODING_PATH` error before any index/VCS/SQL write.
   No lossy collision may reach tree/DB keys.
6. **R-CD-06 Integrity before every VCS/ledger append (K8-09, K8-11, K8-12):**
   Before appending to `oplog.db`/sealed ledgers, verify history/anchors and handle
   integrity; invalidate cached SQLite handles when file metadata changes or any SQLite
   error occurs. If a durable ledger append fails, the RPC must return failure/partial
   status rather than `ok:true`. Git workbench must verify HEAD readability before
   synthesizing untracked-file diffs.
7. **R-CD-07 Observable truncation and recovery telemetry (K8-10, K8-14):**
   `GraphIndexStats`/UI must expose `skipped_oversized`, `truncated`, applied limits, and
   workspace-loss events; UI must surface `watch_workspace` failures and a
   `WORKSPACE_LOST` banner with recovery actions.
8. **R-CD-08 Recovery evidence journal (swarm/CDRM):**
   Every detected catastrophe (`STATE_LOST`, `STATE_CORRUPT`, `WORKSPACE_LOST`,
   `LEDGER_APPEND_FAILED`, policy-blocked secret path) must append a sealed recovery
   event to the flight/CDRM evidence journal with actor, workspace root, fault class,
   and recovery outcome; no silent success responses.

### 6.2 Deterministic test cases for CDRM implementation

| Test ID | Scenario | Oracle |
|---|---|---|
| `cdrm_ws_symlink_metadata` | Workspace `.wright` symlink to temp outside dir; call CRUD/VCS/tx/artifact/flight/kin/CICD | All return `INTEGRITY_ERROR`/`POLICY_BLOCKED`; outside dir listing + mode unchanged |
| `cdrm_ws_state_loss` | Record flight/artifact/kin events; move `.wright`; call list RPCs; try new write; restore backup | Lists return `STATE_LOST`/`RECOVERY_REQUIRED`, not empty `ok:true`; new write refused or quarantined; restore recovers originals |
| `cdrm_ws_midscan_rename` | Start index on 3,200 files; rename root at 20/100/250 ms | Index returns `WORKSPACE_LOST`/cancelled, graph not published; retry against new path indexes all 3,200 |
| `cdrm_ws_regular_file_root` | `set_workspace_root(file)` and `watch_workspace(file)` after valid root | Both fail without mutating active root; subsequent `open_buffer` in valid root still succeeds |
| `cdrm_ws_wright_permissions` | Pre-create `.wright` modes `000`, `555`, foreign-owned file | All store ops fail closed; mode unchanged; explicit repair path required |
| `cdrm_ws_secret_matrix` | Create `.env`, `id_rsa`, `auth.json`, `x.key`, `.ssh/id_rsa`; search/replace/tx/read/open each | Every API blocks path/content before read/write/stage; zero marker leakage in response |
| `cdrm_ws_preworkspace_confinement` | Clear active root; call open/query/search on outside temp files and `/`/temp `$HOME` | `POLICY_BLOCKED` unless explicit Tier3 `allow_external=true` |
| `cdrm_ws_nonutf8_names` | Create `nonutf8_\xff.txt` and `nonutf8_\xfe.txt`; index/search/VCS snapshot | Either distinct raw paths preserved in graph/VCS/search or `INVALID_ENCODING_PATH` before writes |
| `cdrm_ws_corrupt_oplog` | Corrupt `oplog.db` in place (same inode) and replace inode; call log/snapshot/restore | All fail with `VCS_INTEGRITY_ERROR`; no `ok:true` snapshot succeeds |
| `cdrm_ws_truncation_telemetry` | 17 MiB file + forced low file-count limit | Response includes `skipped_oversized`/`truncated` and limit metadata |
| `cdrm_ws_kinematic_ledger_failure` | `.wright` symlink or read-only store; call `oss_kinematic_rebalance` | `ok:false`/`code: INTEGRITY_ERROR`, no success with `ledger_error` only |
| `cdrm_ws_git_corrupt_objects` | Corrupt loose objects; call git workbench RPCs | All including `git_diff_hunks` fail closed with `GIT_INTEGRITY_ERROR` |
| `cdrm_ws_ui_workspace_lost` | UI with valid workspace, then rename workspace mid-run | UI remains live, shows `WORKSPACE_LOST` banner with path/recovery action, resets root binding cleanly |
| `cdrm_ws_recovery_journal` | Trigger each fault class above | Sealed recovery journal contains ordered, MAC-authenticated events; chain verifies after restart |

---

## 7. Residual, Unverified, and Cleanup Notes

- **UNVERIFIED:** UI screenshot pixels were not OCR/vision-audited in this pod; UI
  runtime evidence is exit code 0, PNG creation, empty stderr, daemon liveness, and
  exact source-path inspection (`sde_docks.cpp`, `main.cpp`). Visual assertion of the
  `Graph Blocked:` banner remains to be confirmed by a visual CDRM test.
- **UNVERIFIED:** Interactive open-folder dialog, Qt file drag/drop, and normal desktop
  Wayland launch were not exercised; only offscreen normal launch with temp socket/home
  and `WRIGHT_CAPTURE_READY_PATH`. No real runtime socket/config/data was touched.
- **Scope limits:** Deep-tree probes reached depth 1,850 (3,775-char path) limited by
  Linux `PATH_MAX`; no test exceeded path limits without OS rejection. File-count
  truncation at 25,000 files was verified by source inspection and 17 MiB oversize test,
  not by creating 25,001 files. Root `/` and real `$HOME` were never scanned (only temp
  sandbox paths and a symlink pointing to `/` passed to `watch_workspace`, which failed
  before watching).
- **Non-root execution:** All probes ran as unprivileged uid 1000; permission-denial tests
  are valid for the unprivileged operator context and would differ under root.
- **Process cleanup:** Each script stopped its temp daemon in `finally`; `ps` check at
  end showed no `catsweep-k8-*` daemon/UI processes. Other pods' `catsweep-k7/k11/k1/k12`
  processes observed in `ps` were not touched. Sandbox directories remain under
  `/tmp/opencode/catsweep-k8-*` as evidence (no recursive deletion performed).
- **Repository integrity:** Only `docs/swarm/catastrophe/08_WORKSPACE_FILESYSTEM.md` and
  `docs/swarm/catastrophe/scripts/k8_*` were authored by Pod K8. No source, build,
  git index/history, or repo `.wright` writes were performed.
