---
title: "Pod K2 - State, Database and Journal Persistence Corruption Sweep"
status: active
date: "2026-12-17"
pod: "K2"
scope: "MDE catastrophe sweep: state, database, anchor and audit persistence faults"
operator: "M"
host: "PolyARCH"
kernel_binary_sha256: "ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8"
---

# Pod K2 - State, Database and Journal Persistence Corruption Sweep

## 1. Verdict

The sealed `.wright` journal integrity guard is strong against direct file tampering, truncation, permission faults, sidecar anomalies, hardlinks, symlinks and schema injection: every tested tamper vector returned `INTEGRITY_ERROR` with the daemon alive and the bytes unchanged. `SIGKILL` mid-write was crash-consistent in 4/4 attempts, and restored valid backups recovered all tested journals.

However, the persistence layer fails open in five important areas:

1. **The persistent RBAC audit journal silently detaches on any corruption.** `main.rs:16013` discards the result of `attach_audit_log_path`. A corrupt, truncated, reordered, UTF-8-broken, symlinked, hardlinked or mode-000 audit log lets the daemon start normally; `rde_audit_log` then reports `chain_valid:true` on a fresh in-memory chain starting at `seq:1`, while the corrupt file is left untouched on disk. Live truncation/rename and `RLIMIT_FSIZE` partial writes also produce silent chain resets after restart.
2. **Wholesale deletion of a `.wright` journal is indistinguishable from a fresh workspace and is accepted as empty with `ok:true`.** Deleting db + anchor + lock + sidecars silently returns an empty ledger; a subsequent write creates a fresh genesis ledger (`total_executions:1`) with no data-loss error or incident. Orphan sidecars are also bypassed when the lock file is removed with db/anchor.
3. **Shadow state ignores persistence failures.** A corrupt `principals.db` yields an empty principal list with `ok:true`; new enrollment returns `ok:true` plus a secret while persisting nothing, and is lost on restart (`POLICY_BLOCKED` afterwards). Kinematic RPCs return outer `ok:true` with only a `ledger_error` field when the ledger write fails.
4. **A capabilities database with intact fresh `meta` but a dropped `capabilities` table is accepted as fresh.** Startup prints `using fresh capabilities.db (<300s, 8348 tools)`, `ping` reports `indexed_tools:8348`, searches return 0 results, and `exec_capability` reports `capability not found`. Runtime corruption of `capabilities.db` leaves cached searches returning stale `ok:true` results.
5. **Anchor-key and premise-config damage are silently auto-handled.** Zero/truncated/missing `anchor.key` silently rotates the key (journals fail closed with MAC mismatch; audit silently detaches); mode `0644` on `anchor.key` is accepted. Corrupt/empty/mode-000 `default.premise.conf` silently falls back to built-in defaults, and a missing premise file is recreated mode `0644`.

The biggest CDRM requirement is therefore: **a persistence attachment/validation failure must never be discarded, and missing state must be distinguishable from fresh state with an explicit sealed incident record.**

## 2. Scope, Safety and Method

- **Kernel binary:** `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`, `9,387,544` bytes, mtime `2026-12-17 17:36:43 +0800`, SHA-256 `ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8`. `ping` reported `version:"4.0.0"`.
- **Isolation:** Every daemon ran with temp `--socket`, temp `--db`, temp `--shm`-independent memfd, `HOME`/`XDG_DATA_HOME`/`XDG_RUNTIME_DIR` under a per-run temp sandbox (`<temp-sandbox>/catsweep-k2-*`), and `WRIGHT_SDE_DATA_DIR` / `WRIGHT_SDE_PREMISE_PATH` in temp. `PATH` was an empty temp directory so capability indexing was fast. The live runtime socket, user config/data directories, and repo `.wright` were not modified. One legacy daemon instance (`k2_extra_state.py`, copied-repo-ledger test) read the operator's pre-existing `anchor.key` from the real data directory (absolute path intentionally omitted); its socket, db, principals path, audit log, premise and workspaces were all temp paths. Do not reproduce that pattern: committed probe commands must create a synthetic trust root with a newly generated or copied synthetic `anchor.key` in a per-test temp `HOME`/`XDG_DATA_HOME` and must never point `HOME`/`XDG_*` at the operator's live data directory.
- **No source/config edits:** Only this report and `scripts/k2_*.py` were created. No builds, no sudo, no network/package installs, no `rm -rf` or unlink of state (temp files were moved into `trash/` directories). Tokens were read from temp `<sock>.token` to sign RPCs and never logged or printed. Secrets returned by `rde_principal_enroll` were never logged; probes printed only booleans and public metadata.
- **Protocol:** 4-byte big-endian length + MessagePack map, bootstrap token from `<sock>.token`. RPCs exercised: `ping`, `rde_audit_log`, `oss_kinematic_rebalance`, `oss_kinematic_ledger_list`, `flight_record_event`, `flight_list_runs`, `artifact_upsert`, `artifact_list`, `oss_target_register`, `oss_target_list`, `search_capabilities`, `exec_capability`, `rde_principal_enroll`, `rde_principal_list`, `rde_principal_auth`.
- **Probe scripts** (all repo-relative under `docs/swarm/catastrophe/scripts/`):
  - `k2_rpc.py` - isolated daemon harness and RPC client.
  - `k2_state_matrix.py` - journal corruption matrix, backup, restore, recovery anchor checks.
  - `k2_extra_state.py` - hardlink, directory mode repair, live sidecar deletion, runtime restore, schema view, anchor key corruption, copied-repo ledger.
  - `k2_capabilities_probe.py` - capabilities DB and premise startup corruption, runtime DB corruption.
  - `k2_audit_probe.py` - audit journal corruption, permission, symlink, hardlink, live truncate/rename, recovery.
  - `k2_rde_probe.py` - `principals.db` corruption and persistence.
  - `k2_crash_limits.py` - `SIGKILL` mid-write and `RLIMIT_FSIZE` write exhaustion.
- **Raw receipt logs** (verbatim stdout of the scripts, with sandbox paths normalized to `<temp-sandbox>` placeholders): `<temp-sandbox>/catsweep-k2-receipts/{state_matrix,extra_state,capabilities,audit,rde,crash_limits}.log`.
- **Status vocabulary:** `BROKEN` = silent acceptance, crash, data loss, or integrity/security failure; `FAIL_CLOSED_OK` = corruption rejected safely with consistent state; `DEGRADED` = continues with reduced fidelity or silent auto-repair; `GAP` = missing control, observability, or partial weakness; `UNVERIFIED` = not exercised in this pod.

Note on matrix execution: the first matrix run's `kin/db_hardlink` vector accidentally unlinked its own extra link before the RPC, leaving `nlink=1` (so it returned `ok:true`). The corrected probe in `k2_extra_state.py` kept `nlink=2` and returned `INTEGRITY_ERROR` (K2-05). All other matrix vectors behaved as reported.

## 3. Findings Table

| ID | Severity | Status | Finding | Repro command / vector | Verbatim raw output excerpt | Verified source |
|---|---|---|---|---|---|---|
| K2-01 | High | BROKEN | Corrupt/tampered/truncated/symlinked/hardlinked/mode-000 audit log is silently detached; daemon starts and reports fresh `chain_valid:true` | `python3 docs/swarm/catastrophe/scripts/k2_audit_probe.py` (`corrupt_tail_line`, `tamper_middle_line`, `invalid_utf8_in_middle`, `duplicate_tail_record`, `symlink_audit_log`, `hardlink_audit_log_nlink2`, `valid_log_mode000`, `audit_path_is_directory`) | `"alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}` | `crates/wright-kerneld/src/main.rs:16013`; `crates/wright-kerneld/src/rbac.rs:1115-1182` |
| K2-02 | High | BROKEN | Live audit truncation writes a lone seq-6 line then restart silently resets to seq-1 chain; live rename leaves path missing and new daemon starts a new chain | `k2_audit_probe.py` (`live_truncate_while_daemon_running`, `live_rename_while_daemon_running`) | `"after_restart_file": {"exists": true, "lines": 1, "mode": "0o600", "parse_ok": true, "seqs": [6], "size": 344}, "after_restart_rpc": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}` | `crates/wright-kerneld/src/rbac.rs:1224-1271` |
| K2-03 | Medium | BROKEN | Audit append hitting `RLIMIT_FSIZE` leaves a 10-byte partial line and kills daemon with `SIGXFSZ` (`-25`); restart silently reports fresh valid chain | `k2_crash_limits.py` (`fsize-audit`, limit `s0+10`) | `FSIZE_AUDIT_AFTER_WRITE: {"audit_size": 354, "daemon_alive": false, "daemon_poll_rc": -25, "exception": "ConnectionError: eof after 0/4 bytes", "response": null, "stderr": ""}` | `crates/wright-kerneld/src/rbac.rs:1262-1271` |
| K2-04 | High | BROKEN | Deleting all journal files silently yields empty ledger (`ok:true`, 0 records); write recreates genesis with old history gone; orphan sidecars bypass when lock absent | `k2_state_matrix.py` (`missing_all_journal_files`, `orphan_sidecar_only`) | `MISSING_ALL_READ_BEFORE_WRITE: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0}` | `crates/wright-kerneld/src/maia_ir.rs:431-480`, `633-641` |
| K2-05 | Info | FAIL_CLOSED_OK | All tested journal corruption vectors fail closed with `INTEGRITY_ERROR`, daemon stays alive, state bytes unchanged | `k2_state_matrix.py` full matrix; `k2_extra_state.py` (`HARDLINK_DB_READ`, `ANCHOR_192_BOGUS`, `EXTRA_SCHEMA_VIEW`) | `CASE kin/anchor_edit_1hex: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: database differs from its external anchor","ok":false} daemon_alive=True` | `crates/wright-kerneld/src/maia_ir.rs:356-369`, `411-525`, `570-628` |
| K2-06 | Low | DEGRADED | `.wright` directory mode `0755`/`0555` silently chmod-repaired to `0700` and operation continues; `000` rejected | `k2_extra_state.py` (`DIR_0755_READ`, `DIR_0555_WRITE`); `k2_state_matrix.py` (`dir_mode_0755`) | `DIR_MODE_BEFORE_READ_0755: 0o755` then `DIR_MODE_AFTER_READ_0755: 0o700` | `crates/wright-kerneld/src/maia_ir.rs:437-442` |
| K2-07 | Medium | GAP | `oss_kinematic_rebalance` (and `oss_kinematic_adapt_firmware`) return outer `ok:true` even when authenticated ledger write fails; only adds `ledger_error` | `k2_state_matrix.py` (`TAMPERED_WRITE`) | `"ledger_error":"INTEGRITY_ERROR: database differs from its external anchor","ok":true,"posture":"THERMAL_CLAMP"` | `crates/wright-kerneld/src/main.rs:14051-14087`, `14089-14149` |
| K2-08 | High | BROKEN | Zeroed/truncated/missing `anchor.key` is silently replaced with a new random key; journals fail closed but audit silently detaches; restore of original key recovers both | `k2_extra_state.py` (`KEY_ZERO32_*`, `KEY_TRUNC0_*`, `KEY_MISSING_*`, `KEY_RESTORED_*`) | `KEY_ZERO32_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}` and `KEY_ZERO32_AUDIT_FILE: {"size_before": 1404, "size_after": 1404}` | `crates/wright-kerneld/src/vcs.rs:133-176`; `crates/wright-kerneld/src/rbac.rs:725-726` |
| K2-09 | Low | GAP | `anchor.key` mode `0644` is accepted (no mode/owner/nlink check); symlink key is rejected; RBAC silently falls back to ephemeral key if load fails | `k2_extra_state.py` (`KEY_MODE_0644_KIN_LIST`, `KEY_SYMLINK_*`, `KEY_SYMLINK_DIAG_PING`) | `KEY_SYMLINK_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: machine anchor key unavailable","ok":false}` | `crates/wright-kerneld/src/vcs.rs:146-158`; `crates/wright-kerneld/src/rbac.rs:725-726` |
| K2-10 | Info | FAIL_CLOSED_OK | Truncated/junk/random/corrupt-page/mode-000/dir/RO-missing capabilities DB fails indexing and exits `1`; failed file hash/size unchanged | `k2_capabilities_probe.py` (`db_junk_ascii`, `db_half_truncated`, `db_random_4k`, `db_corrupt_page2*`, `db_path_is_directory`, `db_fresh_mode000`) | `"stderr":"capability indexing failed: registry SQLite error: file is not a database","stdout":"","tag":"db_junk_ascii"}` | `crates/wright-kerneld/src/main.rs:16378-16406`; `crates/wright-kerneld/src/registry.rs:202-241`, `396-403` |
| K2-11 | Low | DEGRADED | Zero-byte capabilities DB is silently overwritten with a fresh 32 KiB index; missing DB is created mode `0644` | `k2_capabilities_probe.py` (`db_zero_byte`, `baseline_missing_db`) | `"db_after":{"exists":true,"mode":"0o600","sha16":"086433b084726924","size":32768},"db_before":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0}` | `crates/wright-kerneld/src/registry.rs:241-293`, `396-403` |
| K2-12 | High | BROKEN | Fresh `meta` with dropped `capabilities` table passes `is_index_fresh`; daemon reports 8348 tools, search returns 0, exec says `capability not found` | `k2_capabilities_probe.py` (`db_fresh_drop_capabilities_table`) | `"stdout":"using fresh capabilities.db (<300s, 8348 tools)"` with `"search_bash":{"count":0,"ok":true,"results":[]}` | `crates/wright-kerneld/src/registry.rs:241-293`; `crates/wright-kerneld/src/main.rs:16378-16402`, `1385-1415` |
| K2-13 | Medium | GAP | Runtime corruption of `capabilities.db` leaves cached search returning stale results `ok:true`; `exec_capability` returns misleading `capability not found` | `k2_capabilities_probe.py` (`RUNTIME_AFTER_DB_CORRUPT_*`) | `RUNTIME_AFTER_DB_CORRUPT_exec_capability: {"error": "capability not found: bash", "ok": false}` | `crates/wright-kerneld/src/registry.rs:744-823`; `crates/wright-kerneld/src/main.rs:1077`, `3176-3206` |
| K2-14 | Low | GAP | `--db` capabilities path follows symlinks and rewrites target; fresh mode-0444 DB accepted and starts | `k2_capabilities_probe.py` (`db_symlink_to_fresh_target`, `db_symlink_to_zero_target`, `db_fresh_mode0444`) | `"db_after":{"exists":true,"mode":"0o600","sha16":"9b7a015fcc0d0a4b","size":32768},"db_before":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0}` | `crates/wright-kerneld/src/registry.rs:402`, `246-250`; `crates/wright-kerneld/src/main.rs:16378-16406` |
| K2-15 | Medium | GAP | Invalid UTF-8, empty or mode-000 `default.premise.conf` silently falls back to built-in rules; missing file is created mode `0644`; daemon starts with empty stderr | `k2_capabilities_probe.py` (`premise_invalid_utf8`, `premise_empty`, `premise_mode000`, `premise_missing`) | `"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"premise_invalid_utf8"}` | `crates/wright-kerneld/src/lib.rs:158-176`; `crates/wright-kerneld/src/main.rs:201-211` |
| K2-16 | High | BROKEN | Corrupt `principals.db` is silently ignored: list returns empty `ok:true`; enrollment returns `ok:true` + secret but persists nothing and is lost after restart | `python3 docs/swarm/catastrophe/scripts/k2_rde_probe.py` (`RDE_CORRUPT_*`) | `RDE_CORRUPT_RESTART_LIST: {"actors": [], "count": 0, "ok": true}` | `crates/wright-kerneld/src/main.rs:621`; `crates/wright-kerneld/src/rbac.rs:786-862`, `900-945`, `948-963` |
| K2-17 | Info | FAIL_CLOSED_OK | `SIGKILL` mid-write (`artifact_upsert` 200 KiB) 4/4 restarts clean; artifact revisions and kinematic ledger consistent, no torn state | `python3 docs/swarm/catastrophe/scripts/k2_crash_limits.py` (`KILL9_1..4`) | `"artifact_list": {"anchor_mac": "9e2f7e2245ad796bdcd3bdd0ebec4f20185db2b61919b07875e766075aa59c22", "code": null, "count": 2, "error": null, "ok": true, "revs": [1, 1]}` | `crates/wright-kerneld/src/maia_ir.rs:646-670` |
| K2-18 | Medium | GAP | `RLIMIT_FSIZE` on journal write kills daemon with `SIGXFSZ (-25)` rather than returning a storage error; restart state intact | `k2_crash_limits.py` (`FSIZE_4096_WRITE`, `FSIZE_100_WRITE`) | `FSIZE_4096_WRITE: {"daemon_alive": false, "daemon_poll_rc": -25, "exception": "ConnectionError: eof after 0/4 bytes", "response": null, "stderr": ""}` | `crates/wright-kerneld/src/maia_ir.rs:570-628`, `646-670` |
| K2-19 | Info | FAIL_CLOSED_OK | Restoring valid backup restores all 4 journals with matching anchor MACs and audit chain resumes | `k2_state_matrix.py` (`RECOVERY_*`); `k2_audit_probe.py` (`restore_valid_backup_recovers`) | `RECOVERY_ANCHOR_MATCH: {"artifact": true, "fleet": true, "flight": true, "kin": true}` | Probe evidence |
| K2-20 | Info | FAIL_CLOSED_OK | Copied repo `.wright` moved to temp path fails root-bound MAC even with the pre-existing anchor key; legacy replay on the canonical repo root not exercised | `k2_extra_state.py` (`REPO_COPY_WITH_REAL_KEY_KIN_LIST`) | `REPO_COPY_WITH_REAL_KEY_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}` | `crates/wright-kerneld/src/maia_ir.rs:288-304` |
| K2-21 | Low | GAP | After `SIGKILL`, stale `<sock>` and `<sock>.token` files remain on disk until restart overwrites them; readiness race possible | `k2_crash_limits.py` (`KILL9_*`) | `"stale_sock_exists_after_kill": true, "stale_token_exists_after_kill": true` | `crates/wright-kerneld/src/main.rs:15934-16013` |

## 4. Detailed Evidence

### K2-01 and K2-02 - Audit journal corruption and live identity changes silently reset the chain

`serve_uds_with_stop` calls:

```rust
16013:    let _ = shared.rbac.attach_audit_log_path(&bootstrap_audit_log_path(sock_path));
```

`attach_audit_log_path` correctly rejects malformed JSON, invalid UTF-8, duplicate/non-monotonic `seq`, wrong `prev_hash`, bad MAC, symlink (`O_NOFOLLOW`), nlink != 1, non-regular path, and owner mismatch (`rbac.rs:1115-1182`). The error is discarded by the caller, so no sink is attached and RBAC keeps a fresh in-memory chain.

Raw receipts from `python3 docs/swarm/catastrophe/scripts/k2_audit_probe.py`:

```text
GEN_RESPONSES: {"invocations": 4, "last_chain_valid": true, "last_seqs": [1, 2, 3, 4]}
GEN_LOG_SUMMARY: {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4], "size": 1412}
AUDIT_CASE {"after": {"exists": true, "lines": 5, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 5], "size": 1756}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log"], "event_seqs": [1, 2, 3, 4, 5], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4], "size": 1412}, "exit_code_at_start": null, "ping_ok": true, "start_exception": null, "stderr_tail": "", "tag": "valid_restart_continues"}
AUDIT_CASE {"after": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": false, "seqs": [1, 2, 3, "BAD"], "size": 1422}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": false, "seqs": [1, 2, 3, "BAD"], "size": 1422}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "corrupt_tail_line"}
AUDIT_CASE {"after": {"exists": true, "lines": 5, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 4], "size": 1756}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 5, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 4], "size": 1756}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "duplicate_tail_record"}
AUDIT_CASE {"after": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 4, 3], "size": 1412}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 4, 3], "size": 1412}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "swapped_middle_lines"}
AUDIT_CASE {"after": {"exists": true, "lines": 3, "mode": "0o600", "parse_ok": true, "seqs": [2, 3, 4], "size": 1056}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 3, "mode": "0o600", "parse_ok": true, "seqs": [2, 3, 4], "size": 1056}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "missing_first_line"}
AUDIT_CASE {"after": {"exists": true, "lines": -1, "mode": "0o600", "parse_ok": false, "seqs": [], "size": 1412}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": -1, "mode": "0o600", "parse_ok": false, "seqs": [], "size": 1412}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "invalid_utf8_in_middle"}
AUDIT_CASE {"after": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4], "size": 1420}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4], "size": 1420}, "exit_code_at_start": null, "start_exception": null, "stderr_tail": "", "tag": "tamper_middle_line"}
AUDIT_CASE {"alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "path_is_symlink": true, "stderr_tail": "", "tag": "symlink_audit_log", "target_size": 0}
AUDIT_CASE {"alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "still_dir": true, "tag": "audit_path_is_directory"}
AUDIT_CASE {"after": {"exists": true, "lines": 4, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4], "size": 1412}, "alive": true, "audit": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "nlink": 2, "tag": "hardlink_audit_log_nlink2"}
AUDIT_CASE {"after_restart_file": {"exists": true, "lines": 1, "mode": "0o600", "parse_ok": true, "seqs": [6], "size": 344}, "after_restart_rpc": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "live_file": {"exists": true, "lines": 1, "mode": "0o600", "parse_ok": true, "seqs": [6], "size": 344}, "live_rpc": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log", "rde_audit_log"], "event_seqs": [2, 3, 4, 5, 6], "ok": true, "policy_blocked_total": 0}, "size_before_rpc_after_truncate": 0, "tag": "live_truncate_while_daemon_running"}
AUDIT_CASE {"after_restart_rpc": {"chain_valid": true, "error": null, "event_methods": ["rde_audit_log"], "event_seqs": [1], "ok": true, "policy_blocked_total": 0}, "before_rpc": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log"], "event_seqs": [1, 2, 3, 4, 5], "ok": true, "policy_blocked_total": 0}, "live_rpc": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log", "rde_audit_log"], "event_seqs": [2, 3, 4, 5, 6], "ok": true, "policy_blocked_total": 0}, "moved_file": {"exists": true, "lines": 6, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 5, 6], "size": 2100}, "new_path_file": {"exists": true, "lines": 1, "mode": "0o600", "parse_ok": true, "seqs": [1], "size": 344}, "path_exists_while_live": false, "tag": "live_rename_while_daemon_running"}
AUDIT_CASE {"after": {"exists": true, "lines": 5, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 5], "size": 1756}, "audit": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log"], "event_seqs": [1, 2, 3, 4, 5], "ok": true, "policy_blocked_total": 0}, "tag": "restore_valid_backup_recovers"}
```

A valid `0644` audit log is silently chmod-repaired to `0600` and resumed (`tag":"valid_log_mode0644"`, `after.mode":"0o600"`, seq continues to 5). A zero-byte file is accepted as a normal empty genesis (`tag":"zero_byte_empty_log"`, seq 1). Manual restart after a valid log continues correctly (`seq 1..5`). Recovery from a valid backup after corrupt tests restores events 1..5 and `chain_valid:true`.

**Impact:** An attacker or bit-flip can delete/corrupt the entire persisted audit history and still get a green `chain_valid:true` RPC and normal daemon operation; subsequent events are not written anywhere on disk. The corrupt file remains intact but unattached.

### K2-03 - Audit write limit leaves partial line and kills daemon

Raw receipt from `python3 docs/swarm/catastrophe/scripts/k2_crash_limits.py`:

```text
FSIZE_AUDIT_BEFORE: {"audit_size": 344, "chain_valid": true, "last_seqs": [1], "limit": 354, "rlimit_before": [-1, -1]}
FSIZE_AUDIT_AFTER_WRITE: {"audit_size": 354, "daemon_alive": false, "daemon_poll_rc": -25, "exception": "ConnectionError: eof after 0/4 bytes", "response": null, "stderr": ""}
FSIZE_AUDIT_RESTART: {"alive": true, "audit_size": 354, "chain_valid": true, "event_seqs": [1]}
```

The next append grew the file by exactly 10 bytes and the process died from `SIGXFSZ` (`-25`) before Rust could handle the `Err` branch that sets `audit_sink = None` (`rbac.rs:1262-1271`). On restart, the partial 354-byte tail causes attach failure, which is ignored by K2-01, yielding fresh `chain_valid:true`, `event_seqs:[1]` with the partial file untouched.

### K2-04 - Wholesale journal deletion accepted as empty

Raw receipts from `python3 docs/swarm/catastrophe/scripts/k2_state_matrix.py`:

```text
CASE kin/missing_db_anchor_keep_sidecars: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: orphaned SQLite sidecar","ok":false} daemon_alive=True
CASE kin/missing_all_journal_files: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0} daemon_alive=True
CASE kin/orphan_sidecar_only: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0} daemon_alive=True
MISSING_ALL_READ_BEFORE_WRITE: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0}
MISSING_ALL_WRITE_RECREATES: {"cache_trim_recommended":false,"host_mem_avail_pct":41,"indexer_pacing_ms":750,"lane_a_protected":true,"lane_b_max_jobs":1,"ok":true,"posture":"THERMAL_CLAMP","rationale":"Thermal clamp at 92.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","thermal_c_milli":92000}
MISSING_ALL_READ_AFTER_WRITE: {"anchor_mac":"79fb91788c6be274b41e15fe9a075862c01f9947a71ac2251a345ddbe7445f68","ok":true,"records_count":1,"total_executions":1}
CASE flight/missing_all_journal_files: {"anchor_mac":"208498c3a792b3a1ad0fa7815e3c483164e09ddbd7c03bd2bc4d2f326fcce552","ok":true,"runs":[]} daemon_alive=True
CASE artifact/missing_all_journal_files: {"anchor_mac":"ddaff73d48345c30056c92fad384a0fb943684c1965dbaaea6fee67f6e106985","artifacts":[],"artifacts_count":0,"ok":true} daemon_alive=True
CASE fleet/missing_all_journal_files: {"anchor_mac":"4332e9d0c8ea9183fa541ebfcc9cf043b4445dd83a87dc3582ec1fc32203872b","ok":true,"targets":[],"targets_count":0} daemon_alive=True
```

`Guard::open` returns `Ok(None)` early at `maia_ir.rs:449-451` when lock/db/anchor are absent (read path), before the sidecar loop at `maia_ir.rs:471-476`. If the lock exists, the same missing db+anchor triggers `orphaned SQLite sidecar`; removing the lock along with db+anchor bypasses that check. `sealed::read` then returns `S::default()` and a freshly computed empty anchor (`maia_ir.rs:633-640`), and `update` recreates a genesis database. Deletion is silent, not fail-closed.

### K2-05 - Journal tamper matrix (positive control)

All of the following vectors returned `ok:false` with `code:INTEGRITY_ERROR` while the daemon stayed alive (`daemon_alive=True`, no stderr) and identical test files remained unchanged between resets:

| Journal | Vectors that failed closed |
|---|---|
| `oss_kinematics` | db truncated to 0 / half / junk / 32 MiB+1 sparse / 33 MiB zeros / mode 000 / mode 0644 / symlink / directory / nlink=2; anchor empty / one-hex-edit / oversize / non-hex / symlink / mode 000 / 0644; lock mode 0644 / nonempty / symlink; wal 65 MiB sparse; `.wright` mode 000 / symlink / regular file; 192-byte bogus transition; extra SQLite view; missing db or anchor alone |
| `flight_recorder` | truncate 0, junk, anchor zero, anchor one-hex edit, db mode 000, db symlink, missing anchor |
| `artifacts` | truncate 0, junk, anchor zero, anchor one-hex edit, db mode 000, db symlink, missing anchor |
| `oss_fleet` | truncate 0, junk, anchor zero, anchor one-hex edit, db mode 000, db symlink, missing anchor |

Representative exact receipts:

```text
CASE kin/truncate_db_zero: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: expected SQLite WAL","ok":false} daemon_alive=True
CASE kin/truncate_db_half: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: database disk image is malformed","ok":false} daemon_alive=True
CASE kin/db_junk: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: file is not a database","ok":false} daemon_alive=True
CASE kin/anchor_zero: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: invalid anchor encoding or length","ok":false} daemon_alive=True
CASE kin/anchor_edit_1hex: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: database differs from its external anchor","ok":false} daemon_alive=True
CASE kin/anchor_oversize: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unsafe state file type, ownership, mode or size","ok":false} daemon_alive=True
CASE kin/db_oversize_sparse: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unsafe state file type, ownership, mode or size","ok":false} daemon_alive=True
CASE kin/chmod_db_000: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unsafe state file type, ownership, mode or size","ok":false} daemon_alive=True
CASE kin/db_symlink: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unsafe state file type, ownership, mode or size","ok":false} daemon_alive=True
CASE kin/missing_anchor: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: database and external anchor must exist together","ok":false} daemon_alive=True
CASE kin/missing_db_anchor_keep_sidecars: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: orphaned SQLite sidecar","ok":false} daemon_alive=True
CASE kin/missing_all_journal_files: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0} daemon_alive=True
CASE kin/orphan_sidecar_only: {"anchor_mac":"1ddec083da9e6b29102a191b21f8c357b3aff5ea9f3078b99d7ca6bd5fca36a6","ok":true,"records_count":0,"total_executions":0} daemon_alive=True
HARDLINK_STAT: {"nlink": 2}
HARDLINK_DB_READ: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unsafe state file type, ownership, mode or size","ok":false}
ANCHOR_192_BOGUS: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: invalid anchor transition","ok":false}
EXTRA_SCHEMA_VIEW: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: unexpected database schema","ok":false}
LIVE_DELETE_WAL_SHM_READ: {"anchor_mac":"02d916b5977b3621889b5ef0aefafd8d4734f2cc3c44855bb100d5ece1fd93c3","ok":true,"records":[{"actor_id":"local-operator","detail":"Thermal clamp at 96.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"6ad7a81c01dc724ac30c6a87609626372a37c2720caa5feb95a80d7028449048","epoch_ms":1797501310859,"exec_id":"akp-000001a2836d578b-0002","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"615e3dc49d45a85414161e264871f33a818ddce7d842eb32e8a577b3711de056","status":"APPLIED"},{"actor_id":"local-operator","detail":"Thermal clamp at 96.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"126b9186956aff754e10d73ad03fd2f5bef60756204f88ebd8cb66a6e6977443","epoch_ms":1797501310838,"exec_id":"akp-000001a2836d5776-0001","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"37911474c7e79e98122c425b306948773f5ce1f084be272c7ff674e9b4323f66","status":"APPLIED"}],"total_executions":2}
SIDECARS_PRESENT_AFTER_READ: ["oss_kinematics.anchor", "oss_kinematics.db", "oss_kinematics.db-shm", "oss_kinematics.db-wal", "oss_kinematics.lock"]
```

Deleting `-wal`/`-shm` alone is benign and SQLite recreates them on the next read/write. The failed validations map to `maia_ir.rs` regular-file checks (`356-369`), allowlisted schema and anchor MAC (`570-628`), and SQLite WAL/quick_check/limits (`500-560`).

### K2-06 - `.wright` mode auto-repair

Raw receipt from `k2_extra_state.py`:

```text
DIR_MODE_BEFORE_READ_0755: 0o755
DIR_0755_READ: {"anchor_mac":"4c1b77de309aec73a4d1c07b29f7de93ba1f12dca69a363e13825e8d1b917df0","ok":true,"records":[{"actor_id":"local-operator","detail":"Thermal clamp at 96.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"126b9186956aff754e10d73ad03fd2f5bef60756204f88ebd8cb66a6e6977443","epoch_ms":1797501310838,"exec_id":"akp-000001a2836d5776-0001","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"37911474c7e79e98122c425b306948773f5ce1f084be272c7ff674e9b4323f66","status":"APPLIED"}],"total_executions":1}
DIR_MODE_AFTER_READ_0755: 0o700
DIR_MODE_BEFORE_WRITE_0555: 0o555
DIR_0555_WRITE: {"cache_trim_recommended":false,"host_mem_avail_pct":40,"indexer_pacing_ms":750,"lane_a_protected":true,"lane_b_max_jobs":1,"ok":true,"posture":"THERMAL_CLAMP","rationale":"Thermal clamp at 96.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","thermal_c_milli":96000}
DIR_MODE_AFTER_WRITE_0555: 0o700
```

`Guard::open` chmods any owned `.wright` not mode `0700` back to `0700` (`maia_ir.rs:437-442`) before every read/write. This preserves availability and denies a world-readable window, but it silently erases evidence of permission tampering and has no incident/audit event.

### K2-07 - Kinematic RPC reports `ok:true` when ledger persistence fails

Raw receipt from `k2_state_matrix.py`:

```text
TAMPERED_WRITE: {"cache_trim_recommended":false,"host_mem_avail_pct":41,"indexer_pacing_ms":750,"lane_a_protected":true,"lane_b_max_jobs":1,"ledger_error":"INTEGRITY_ERROR: database differs from its external anchor","ok":true,"posture":"THERMAL_CLAMP","rationale":"Thermal clamp at 92.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","thermal_c_milli":92000}
TAMPERED_WRITE_BYTES_UNCHANGED: {"anchor_same": true, "db_same": true, "anchor_size": 64}
TAMPERED_READ_AFTER_WRITE: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: database differs from its external anchor","ok":false}
```

The handler sets `ok:true` before recording the ledger event and only appends a `ledger_error` field on failure (`main.rs:14051-14087` for rebalance; `14089-14149` for adaptive firmware). A caller checking only `ok` believes the authenticated ledger recorded an execution that does not exist.

### K2-08 and K2-09 - `anchor.key` corruption

Raw receipts from `k2_extra_state.py` (isolated XDG):

```text
ANCHOR_KEY_META: {"exists": true, "size": 32, "mode": "0o600", "sha16": "6c225eb75c77289a"}
KEY_ZERO32_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}
KEY_ZERO32_AUDIT_AFTER_RESTART: {"chain_valid":true,"events":[{"actor_id":"local-operator","decision":"ALLOW","detail":"","entry_hash":"c3e43f5ec7a637f5d1385e79e609d51be26439e52747717848c4087635ef3683","method":"oss_kinematic_ledger_list","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","role":"HumanOperator","seq":1,"tier":3},{"actor_id":"local-operator","decision":"ALLOW","detail":"","entry_hash":"56cd338c7e5bec68cffc25d9d7589774f1e02b7cb0c6c93137744ffea571051c","method":"rde_audit_log","prev_hash":"c3e43f5ec7a637f5d1385e79e609d51be26439e52747717848c4087635ef3683","role":"HumanOperator","seq":2,"tier":3}],"ok":true,"policy_blocked_total":0}
KEY_ZERO32_AUDIT_FILE: {"size_before": 1404, "size_after": 1404}
KEY_TRUNC0_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}
KEY_TRUNC0_AFTER: {"size": 32, "changed": true, "sha16": "2c5c9c7b1d52b445"}
KEY_MISSING_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}
KEY_MISSING_AFTER: {"exists": true, "size": 32}
KEY_SYMLINK_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: machine anchor key unavailable","ok":false}
KEY_SYMLINK_DIAG_PING: {"canonical_path_dirs":1,"duplicate_path_dirs_skipped":0,"fs_generation":1,"indexed_tools":0,"ok":true,"raw_path_entries_skipped":0,"status":"ok","unique_inodes":0,"version":"4.0.0"}
KEY_MODE_0644_KIN_LIST: {"anchor_mac":"5ebb7a1a91d95565be167511d80c25acd92b69472e4c0523daa6f047b30df349","ok":true,"records":[{"actor_id":"local-operator","detail":"Thermal clamp at 91.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"66c0dcd7613acafb5cd69d33526213bd0c42ec0b76243b72b5439772849f5920","epoch_ms":1797501311708,"exec_id":"akp-000001a2836d5adc-0001","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"0ad42546767e2a2152a95dd48dbca0b1d41281f6ecc7bd3a8196df9cc4b4b60c","status":"APPLIED"}],"total_executions":1}
KEY_MODE_0644_AUDIT_ATTACH: {"chain_valid":true,"events":[{"actor_id":"local-operator","decision":"ALLOW","detail":"","entry_hash":"d18922e9b0bc02eaf1deb7f3ba0cdb0a9c39dde99eaf1ffd53709e88e2bd917a","method":"rde_audit_log","prev_hash":"d958bbe62a80854d438ae06a16b23c1496d6a8c8ce363ae2527f356b560e5999","role":"HumanOperator","seq":6,"tier":3}],"ok":true,"policy_blocked_total":0}
KEY_RESTORED_KIN_LIST: {"anchor_mac":"5ebb7a1a91d95565be167511d80c25acd92b69472e4c0523daa6f047b30df349","ok":true,"records":[{"actor_id":"local-operator","detail":"Thermal clamp at 91.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"66c0dcd7613acafb5cd69d33526213bd0c42ec0b76243b72b5439772849f5920","epoch_ms":1797501311708,"exec_id":"akp-000001a2836d5adc-0001","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"0ad42546767e2a2152a95dd48dbca0b1d41281f6ecc7bd3a8196df9cc4b4b60c","status":"APPLIED"}],"total_executions":1}
KEY_RESTORED_AUDIT: {"chain_valid":true,"events":[{"actor_id":"local-operator","decision":"ALLOW","detail":"","entry_hash":"0a01c8c211f986ec46f3a3804711a176fc6304b553e985b8406e44a9c5c47a96","method":"oss_kinematic_ledger_list","prev_hash":"d18922e9b0bc02eaf1deb7f3ba0cdb0a9c39dde99eaf1ffd53709e88e2bd917a","role":"HumanOperator","seq":7,"tier":3},{"actor_id":"local-operator","decision":"ALLOW","detail":"","entry_hash":"ea9fa00f32b58e737d8a2ffd7cbd498a4d38e8153470bf72930f860c279c4990","method":"rde_audit_log","prev_hash":"0a01c8c211f986ec46f3a3804711a176fc6304b553e985b8406e44a9c5c47a96","role":"HumanOperator","seq":8,"tier":3}],"ok":true,"policy_blocked_total":0}
```

`load_or_create_machine_anchor_key` (`vcs.rs:133-176`) treats only `len == 32` as valid; any other length (including 0) silently generates a new random key and renames it over `anchor.key`. It rejects symlinks/non-regular files but does not check ownership, nlink or mode, so `0644` is accepted and works. RBAC uses `load_or_create_machine_anchor_key().unwrap_or_else(|_| read_urandom32().expect("failed reading /dev/urandom for RBAC MAC key"))` (`rbac.rs:725-726`), so a rejected anchor key still lets the daemon start with an ephemeral audit MAC key while journal reads fail closed. Restoring the original 0600 key recovered both journal and the old audit file (which had not been overwritten during failed attaches), showing audit persistence is recoverable only if the key and log are both preserved.

### K2-10 through K2-14 - Capabilities database and premise corruption

Raw receipts from `python3 docs/swarm/catastrophe/scripts/k2_capabilities_probe.py` (sandbox paths normalized to `<temp-sandbox>` placeholders; all other bytes unchanged):

```text
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"086433b084726924","size":32768},"db_before":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":1,"indexed_tools":0,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_zero_byte-1797501410419-391650","search_bash":{"count":0,"ok":true,"results":[]},"stderr":"","stdout":"indexed 0 capabilities in 266 ms (Tier0=14, Tier1=0, Tier2=0, Tier3=0, collisions=0/0, bound=14)","tag":"db_zero_byte"}
CAP_CASE {"alive":false,"db_after":{"exists":true,"mode":"0o600","sha16":"db8e2bfa684c1d16","size":671744},"db_before":{"exists":true,"mode":"0o600","sha16":"db8e2bfa684c1d16","size":671744},"exit_code_at_start":1,"final_rc":1,"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_half_truncated-1797501410855-391650","stderr":"capability indexing failed: registry SQLite error: database disk image is malformed","stdout":"","tag":"db_half_truncated"}
CAP_CASE {"alive":false,"db_after":{"exists":true,"mode":"0o600","sha16":"958c74af171e9bc5","size":7000},"db_before":{"exists":true,"mode":"0o600","sha16":"958c74af171e9bc5","size":7000},"exit_code_at_start":1,"final_rc":1,"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_junk_ascii-1797501410936-391650","stderr":"capability indexing failed: registry SQLite error: file is not a database","stdout":"","tag":"db_junk_ascii"}
CAP_CASE {"alive":false,"db_after":{"exists":true,"mode":"0o444","sha16":"ae16797c912b2f31","size":1343488},"db_before":{"exists":true,"mode":"0o444","sha16":"ae16797c912b2f31","size":1343488},"exit_code_at_start":1,"final_rc":1,"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_corrupt_page2_mode0444-1797501412684-391650","stderr":"capability indexing failed: registry I/O error: registry SQLite quick_check failed: *** in database main ***\\nTree 3 page 3 cell 66: Offset 43520 out of range 1043..4092\\nTree 3 page 3 cell 65: Offset 43023 out of range 1043..4092\\nTree 3 page 3 cell 64: Offset 41464 out of range 1043..4092\\nTree 3 page 3 cell 63: Offset 43374 out of range 1043..4092\\nTree 3 page 3 cell 62: Offset 41239 out of range 1043..4092\\nTree 3 page 3 cell 61: Offset 41265 out of range 1043..4092\\nTree 3 page 3 cell 60: Offset 44861 out of range 1043..4092\\nTree 3 page 3 cell 59: Offset 41427 out of range 1043..4092\\nTree 3 page 3 cell 58: Offset 41281 out of range 1043..4092\\nTree 3 page 3 cell 57: Offset 43352 out of range 1043..4092\\nTree 3 page 3 cell 56: Offset 43428 out of range 1043..4092\\nTree 3 page 3 cell ","stdout":"","tag":"db_corrupt_page2_mode0444"}
CAP_CASE {"alive":false,"db_after":{"exists":true,"mode":"0o0","sha16":null,"size":1343488},"db_before":{"exists":true,"mode":"0o0","sha16":null,"size":1343488},"exit_code_at_start":1,"final_rc":1,"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_fresh_mode000-1797501413093-391650","stderr":"capability indexing failed: registry SQLite error: unable to open database file: <temp-sandbox>/catsweep-k2-db_fresh_mode000-1797501413093-391650/capabilities.db","stdout":"","tag":"db_fresh_mode000"}
CAP_CASE {"alive":false,"db_after":{"exists":true,"mode":"0o700","sha16":null,"size":40},"db_before":{"exists":true,"mode":"0o700","sha16":null,"size":40},"exit_code_at_start":1,"final_rc":1,"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_path_is_directory-1797501413174-391650","stderr":"capability indexing failed: registry SQLite error: unable to open database file: <temp-sandbox>/catsweep-k2-db_path_is_directory-1797501413174-391650/capabilities.db","stdout":"","tag":"db_path_is_directory"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"b97f879b79aecfee","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"b97f879b79aecfee","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_fresh_ok-1797501411224-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"db_fresh_ok"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"406a3ea2a47c09f8","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"406a3ea2a47c09f8","size":1343488},"exec_capability_after_drop":{"error":"capability not found: definitely-not-a-real-capability-xyz","ok":false},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_fresh_drop_capabilities_table-1797501411481-391650","search_bash":{"count":0,"ok":true,"results":[]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"db_fresh_drop_capabilities_table"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"741fcebf979cd1d0","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"741fcebf979cd1d0","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_symlink_to_fresh_target-1797501413267-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"db_symlink_to_fresh_target"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"9b7a015fcc0d0a4b","size":32768},"db_before":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":1,"indexed_tools":0,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_symlink_to_zero_target-1797501413512-391650","search_bash":{"count":0,"ok":true,"results":[]},"stderr":"","stdout":"indexed 0 capabilities in 309 ms (Tier0=0, Tier1=0, Tier2=0, Tier3=0, collisions=0/0, bound=0)","tag":"db_symlink_to_zero_target"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o444","sha16":"660a547fac6da4d6","size":1343488},"db_before":{"exists":true,"mode":"0o444","sha16":"660a547fac6da4d6","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":true,"mode":"0o600","sha16":"840d29f99996eba1","size":845},"root":"<temp-sandbox>/catsweep-k2-db_fresh_mode0444-1797501412804-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"db_fresh_mode0444"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"e8f4c69a36564397","size":20},"prem_before":{"exists":true,"mode":"0o600","sha16":"e8f4c69a36564397","size":20},"root":"<temp-sandbox>/catsweep-k2-premise_invalid_utf8-1797501414325-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"premise_invalid_utf8"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0},"prem_before":{"exists":true,"mode":"0o600","sha16":"e3b0c44298fc1c14","size":0},"root":"<temp-sandbox>/catsweep-k2-premise_empty-1797501414529-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"premise_empty"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o0","sha16":null,"size":845},"prem_before":{"exists":true,"mode":"0o0","sha16":null,"size":845},"root":"<temp-sandbox>/catsweep-k2-premise_mode000-1797501414763-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"premise_mode000"}
CAP_CASE {"alive":true,"db_after":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"db_before":{"exists":true,"mode":"0o600","sha16":"e4fd5c3f6d2a6c1a","size":1343488},"exit_code_at_start":null,"final_rc":0,"ping":{"canonical_path_dirs":25,"indexed_tools":8348,"ok":true,"version":"4.0.0"},"prem_after":{"exists":true,"mode":"0o644","sha16":"840d29f99996eba1","size":845},"prem_before":{"exists":false,"stat_error":"FileNotFoundError"},"root":"<temp-sandbox>/catsweep-k2-premise_missing-1797501414989-391650","search_bash":{"count":2,"ok":true,"results":[{"canonical_path":"/usr/bin/bash","name":"bash","path":"/usr/bin/bash","sha256":null,"shadowed":false,"source":"path","tier":2}]},"stderr":"","stdout":"using fresh capabilities.db (<300s, 8348 tools)","tag":"premise_missing"}
RUNTIME_BEFORE_SEARCH: {"count": 2, "first": [{"canonical_path": "/usr/bin/bash", "name": "bash", "path": "/usr/bin/bash", "sha256": null, "shadowed": false, "source": "path", "tier": 2}], "ok": true}
RUNTIME_AFTER_DB_CORRUPT_SEARCH: {"count": 2, "first": [{"canonical_path": "/usr/bin/bash", "name": "bash", "path": "/usr/bin/bash", "sha256": null, "shadowed": false, "source": "path", "tier": 2}], "ok": true}
RUNTIME_AFTER_DB_CORRUPT_exec_capability: {"error": "capability not found: definitely-not-a-real-capability-xyz", "ok": false}
RUNTIME_AFTER_DB_CORRUPT_exec_capability: {"error": "capability not found: bash", "ok": false}
RUNTIME_DAEMON_ALIVE: True
RUNTIME_DB_STATE: {"after": {"exists": true, "mode": "0o600", "sha16": "299a5df894b83a27", "size": 2800}, "before": {"exists": true, "mode": "0o600", "sha16": "4addb686804d4dcf", "size": 1343488}}
RUNTIME_STDERR: ""
RUNTIME_STOP_RC: 0
```

Interpretation:

- Junk, half-truncated, random, corrupt-page, mode-000, directory and read-only missing DBs all fail closed at startup with exit `1` and do not modify the failed file (K2-10).
- A zero-byte DB is treated by SQLite as an empty database and reinitialized by `index_capabilities`, overwriting it with a fresh 32 KiB file; a missing DB is created mode `0644` by SQLite default (`Connection::open`, `registry.rs:402`) (K2-11).
- `is_index_fresh` (`registry.rs:241-293`) verifies `quick_check`, `cache_version`, and fresh `last_indexed_epoch`, then trusts `meta.unique_tools` without verifying the `capabilities` table exists or matches the meta count. Dropping `capabilities` leaves startup reporting fresh `8348 tools`, while `load_caps_cache` (`main.rs:1385`) silently returns an empty cache and searches return 0. `exec_capability` then returns `capability not found` (K2-12).
- Runtime overwrite of `capabilities.db` does not affect `search_capabilities` because it reads the in-RAM cache (`main.rs:1077`, `3176-3206`); `exec_capability` opens the DB per call (`registry.rs:744-823`). With an empty test `PATH`, lookup ended as `capability not found: bash`. Source inspection shows a DB open/query failure falls through to a raw `PATH` scan (`registry.rs:806-820`), which in a normal `PATH` could resolve an unverified binary without the DB SHA-256 pin; this PATH-fallback consequence is DERIVED from source, not executed in the probe.
- Capabilities `--db` uses plain `Connection::open` without `O_NOFOLLOW`; symlinks are followed and, for a zero-byte target, the daemon rewrites the target through the symlink (K2-14). A fresh mode-0444 DB starts read-only; a zero-byte 0444 DB fails with `attempt to write a readonly database`.
- `load_or_init_premise_rules` (`lib.rs:158-176`) silently returns `default_premise_rules()` on read failure or empty parse, and writes defaults via `fs::write` if missing (default umask mode `0644`). Invalid UTF-8, empty, and mode-000 premise files left the daemon running normally with empty stderr and unchanged premise file; missing file was created `0644` (K2-15). The exact enforcement of the fallback rules was not probed through a violation RPC; the fallback path is verified from source and observable only by daemon startup and file state.

### K2-16 - `principals.db` corruption silently empties RDE principal state

Raw receipt from `python3 docs/swarm/catastrophe/scripts/k2_rde_probe.py`:

```text
RDE_ENROLL_VALID: {"actor_id": "auditor1", "created_epoch_ms": 1797501622458, "has_secret": true, "key_fingerprint": "93ca150a772a84d3c6bbd37aae58274e1fd0e264e8e1374ce1eef8fd2cf08f96", "ok": true, "principal_id": "prn_7090970205aaaa5f", "revoked": false, "role": "ReadOnlyObserver", "tier": 0}
RDE_LIST_VALID: {"actors": ["auditor1"], "count": 1, "ok": true}
RDE_PDB_AFTER_ENROLL: {"exists": true, "size": 16384, "mode": "0o600"}
RDE_RESTART_LIST: {"actors": ["auditor1"], "count": 1, "ok": true}
RDE_RESTART_AUTH_OK: {"code": null, "ok": true}
RDE_CORRUPT_PING: {"alive": true, "ok": true}
RDE_CORRUPT_LIST_BEFORE: {"actors": [], "count": 0, "ok": true}
RDE_CORRUPT_ENROLL: {"actor_id": "auditor2", "created_epoch_ms": 1797501622813, "has_secret": true, "key_fingerprint": "2e00b28830fabae96a5e8d5e05bce14642a07dd79756ba8b81291138bd2587d5", "ok": true, "principal_id": "prn_b1aec9b69a65ff1f", "revoked": false, "role": "ReadOnlyObserver", "tier": 0}
RDE_CORRUPT_PDB_AFTER_ENROLL: {"exists": true, "size": 1650, "mode": "0o600"}
RDE_CORRUPT_LIST_AFTER_ENROLL: {"actors": ["auditor2"], "count": 1, "ok": true}
RDE_CORRUPT_RESTART_LIST: {"actors": [], "count": 0, "ok": true}
RDE_CORRUPT_RESTART_AUTH: {"code": "POLICY_BLOCKED", "ok": false}
RDE_RESTORED_LIST: {"actors": ["auditor1"], "count": 1, "ok": true}
RDE_RESTORED_AUTH_OK: {"code": null, "ok": true}
```

`SharedKernelContext::load` discards `rbac.attach_principals_db(&principals_path)` (`main.rs:621`). When attach fails on the junk file (`rbac.rs:786-862`), `principals_db_path` is never set, so `enroll_principal` (`rbac.rs:900-945`) inserts only into the in-memory map while returning `ok:true` and a principal secret; the junk file size stayed exactly `1650` bytes (33*50 junk bytes). `list_principals` also swallows re-attach failure (`rbac.rs:948-963`), returning an empty list with `ok:true`. Restoring the valid 16 KiB DB recovered `auditor1` and authentication.

### K2-17 and K2-21 - `SIGKILL` crash consistency and stale runtime files

Raw receipts from `python3 docs/swarm/catastrophe/scripts/k2_crash_limits.py`:

```text
KILL9_1_BASELINE: {"artifact_ok": true, "kin_ok": true}
KILL9_1_RESULT: {"artifact_list": {"anchor_mac": "9e2f7e2245ad796bdcd3bdd0ebec4f20185db2b61919b07875e766075aa59c22", "code": null, "count": 2, "error": null, "ok": true, "revs": [1, 1]}, "client_errors": ["ConnectionError: eof after 0/4 bytes"], "client_ok_writes": 1, "kin_list": {"error": null, "ok": true, "records": 1}, "leftover_temp_files": [], "restart_alive": true, "stale_sock_exists_after_kill": true, "stale_token_exists_after_kill": true, "wright_files": ["artifacts.anchor", "artifacts.db", "artifacts.db-shm", "artifacts.db-wal", "artifacts.lock", "oss_kinematics.anchor", "oss_kinematics.db", "oss_kinematics.db-shm", "oss_kinematics.db-wal", "oss_kinematics.lock"]}
KILL9_2_BASELINE: {"artifact_ok": true, "kin_ok": true}
KILL9_2_RESULT: {"artifact_list": {"anchor_mac": "12b5015f297e45bf4330e10eb7e2f4730946cea384f2cd9a2ed855baa367b787", "code": null, "count": 2, "error": null, "ok": true, "revs": [1, 1]}, "client_errors": ["ConnectionError: eof after 0/4 bytes"], "client_ok_writes": 1, "kin_list": {"error": null, "ok": true, "records": 1}, "leftover_temp_files": [], "restart_alive": true, "stale_sock_exists_after_kill": true, "stale_token_exists_after_kill": true, "wright_files": ["artifacts.anchor", "artifacts.db", "artifacts.db-shm", "artifacts.db-wal", "artifacts.lock", "oss_kinematics.anchor", "oss_kinematics.db", "oss_kinematics.db-shm", "oss_kinematics.db-wal", "oss_kinematics.lock"]}
KILL9_3_BASELINE: {"artifact_ok": true, "kin_ok": true}
KILL9_3_RESULT: {"artifact_list": {"anchor_mac": "f48dbbed38e811821341c07ab4e2151227491d550e87f6f60e6bc479371b95bf", "code": null, "count": 2, "error": null, "ok": true, "revs": [2, 1]}, "client_errors": ["ConnectionResetError: [Errno 104] Connection reset by peer"], "client_ok_writes": 2, "kin_list": {"error": null, "ok": true, "records": 1}, "leftover_temp_files": [], "restart_alive": true, "stale_sock_exists_after_kill": true, "stale_token_exists_after_kill": true, "wright_files": ["artifacts.anchor", "artifacts.db", "artifacts.db-shm", "artifacts.db-wal", "artifacts.lock", "oss_kinematics.anchor", "oss_kinematics.db", "oss_kinematics.db-shm", "oss_kinematics.db-wal", "oss_kinematics.lock"]}
KILL9_4_BASELINE: {"artifact_ok": true, "kin_ok": true}
KILL9_4_RESULT: {"artifact_list": {"anchor_mac": "696cd7ef3f56a61a53d09f0f5f6f0b1fd2e3c534d1d942ec1a6472afcfe273cd", "code": null, "count": 1, "error": null, "ok": true, "revs": [1]}, "client_errors": ["ConnectionError: eof after 0/4 bytes"], "client_ok_writes": 0, "kin_list": {"error": null, "ok": true, "records": 1}, "leftover_temp_files": [], "restart_alive": true, "stale_sock_exists_after_kill": true, "stale_token_exists_after_kill": true, "wright_files": ["artifacts.anchor", "artifacts.db", "artifacts.db-shm", "artifacts.db-wal", "artifacts.lock", "oss_kinematics.anchor", "oss_kinematics.db", "oss_kinematics.db-shm", "oss_kinematics.db-wal", "oss_kinematics.lock"]}
```

All 4 kill attempts left valid ledgers (`ok:true`) after restart; acknowledged write counts matched revision bounds except expected unacknowledged commit uncertainty, with no torn replay, no leftover `.m25-*`/`.tmp` files, and no error. Stale socket and token files remain after `SIGKILL` (removed/overwritten by the next daemon startup; a client could race stale token publication during restart).

### K2-18 - `RLIMIT_FSIZE` journal write kills daemon

Raw receipt from `k2_crash_limits.py`:

```text
FSIZE_4096_BASELINE: {"ok": true}
FSIZE_4096_SET: {"before": [-1, -1], "after": [4096, 4096], "pid": 399398}
FSIZE_4096_WRITE: {"daemon_alive": false, "daemon_poll_rc": -25, "exception": "ConnectionError: eof after 0/4 bytes", "response": null, "stderr": ""}
FSIZE_4096_RESTART_READ: {"code": null, "error": null, "ok": true, "records": [{"detail": "Thermal clamp at 93.0C (>= 84.0C): backg", "status": "APPLIED"}], "total_executions": 1}
FSIZE_100_BASELINE: {"ok": true}
FSIZE_100_SET: {"before": [-1, -1], "after": [100, 100], "pid": 399455}
FSIZE_100_WRITE: {"daemon_alive": false, "daemon_poll_rc": -25, "exception": "ConnectionError: eof after 0/4 bytes", "response": null, "stderr": ""}
FSIZE_100_RESTART_READ: {"code": null, "error": null, "ok": true, "records": [{"detail": "Thermal clamp at 92.0C (>= 84.0C): backg", "status": "APPLIED"}], "total_executions": 1}
```

The daemon does not ignore/handle `SIGXFSZ`, so hitting RLIMIT_FSIZE terminates it with no error response. Restart integrity is preserved. This is a proxy for write exhaustion; actual ENOSPC/EDQUOT/EIO were not reproducible without privileged mount/loop control (see Section 6).

### K2-19 - Recovery from valid backup

Raw receipts from `k2_state_matrix.py` and `k2_audit_probe.py`:

```text
RECOVERY_CORRUPT_PRE: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: file is not a database","ok":false}
RECOVERY_RESTORED: {"anchor_mac":"af960519200be9d10a6c3d3f6f7db47b37f73457bf6b2d96d82f5879cbba8d98","ok":true,"records_count":2,"total_executions":2}
RECOVERY_ANCHOR_MATCH: {"artifact": true, "fleet": true, "flight": true, "kin": true}
AUDIT_CASE {"after": {"exists": true, "lines": 5, "mode": "0o600", "parse_ok": true, "seqs": [1, 2, 3, 4, 5], "size": 1756}, "audit": {"chain_valid": true, "error": null, "event_methods": ["oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "oss_kinematic_ledger_list", "rde_audit_log", "rde_audit_log"], "event_seqs": [1, 2, 3, 4, 5], "ok": true, "policy_blocked_total": 0}, "tag": "restore_valid_backup_recovers"}
```

Backup restoration works when an operator supplies the correct db/anchor/lock/sidecar set (matching anchor MACs) and audit file. There is no built-in automatic backup/quarantine/CRDM incident flow in the daemon.

### K2-20 - Copied repo ledger is root-bound

Raw receipt from `k2_extra_state.py` at the pre-existing-key daemon (temp workspace path; key read-only, path omitted):

```text
REPO_COPY_WITH_REAL_KEY_KIN_LIST: {"code":"INTEGRITY_ERROR","error":"INTEGRITY_ERROR: journal sequence, bound or MAC mismatch","ok":false}
REAL_KEY_FRESH_WORKSPACE_WRITE: {"cache_trim_recommended":false,"host_mem_avail_pct":40,"indexer_pacing_ms":750,"lane_a_protected":true,"lane_b_max_jobs":1,"ok":true,"posture":"THERMAL_CLAMP","rationale":"Thermal clamp at 91.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","thermal_c_milli":91000}
REAL_KEY_FRESH_WORKSPACE_LIST: {"anchor_mac":"e6dfd3f8dd4015ef9292a6cc15da9b52c5bfb5e174a26a10159bb8fb65c589ce","ok":true,"records":[{"actor_id":"local-operator","detail":"Thermal clamp at 91.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.","domain":"Compute","entry_mac":"c440c117a251bd77b7e048ae339c4a3cce038eac55f47d1448ffbdb0d56cdd70","epoch_ms":1797501311288,"exec_id":"akp-000001a2836d5938-0001","primitive_id":"compute.rebalance_resources","reversible":true,"rollback_token":"7ed7ee4c9693e7f9da32755711f17ecfe3f506315102e2a5e3595b42e1537fd8","status":"APPLIED"}],"total_executions":1}
```

The useful security property is confirmed: copying the repo `.wright` to another canonical path (even when the same pre-existing machine anchor key is supplied) fails closed because the MAC binds the canonical workspace root (`maia_ir.rs:288-304`). The rebuilt legacy `rb_<16hex>` replay fix on the real repo ledger could not be directly exercised this way without touching the real repo `.wright` or re-deriving the root bound MAC; it remains UNVERIFIED in this pod (Section 6).

## 5. UNVERIFIED / Privilege- or Environment-Gated Items

- **True ENOSPC, EDQUOT, EIO, disk failure:** Not tested; only `RLIMIT_FSIZE` (4096, 100 byte limits) and `SIGXFSZ` behavior were verified. Real filesystem-full and I/O-error injection require privileged mounts/loop devices/fault layers not available to this pod.
- **Foreign UID/GID ownership, ACLs, immutable/xattr:** `chown` is unavailable without privilege; `owned()` checks were verified by code read and same-UID tests only. `.wright` 000, 0555, 0755, symlink, regular-file and `.db`/anchor/lock mode 000/0644 were executed.
- **Other `.wright` journals:** `sync_mesh.db`, `super_system.db`, `mde_federation.db`, `mde_twin.db`, `maia_ir.db`, `oplog.db`, `cicd.db`, `oss_operator_model.db`, `vcs_anchors` were not individually corrupted via RPC. Source inspection shows `sync_mesh`, `super_system`, `mde_federation`, `mde_twin` and `maia_ir` use the same `maia_ir::sealed`/journal guard; treat individual corrupt-vector status as unverified beyond the shared implementation.
- **`oss_kinematic_adapt_firmware` full path:** Not executed because it reaches the QEMU deployment path; only its `ledger_error` envelope handling was verified by code reading (`main.rs:14089-14149`). `oss_kinematic_rebalance` was executed across all kinematic corruption cases.
- **Real repo `.wright` legacy replay fix:** Copying to a temp path cannot validate legacy journal replay due to root-binding MAC; real `.wright` was intentionally not modified. Verify via an approved root-preserving test mechanism or M-operated check.
- **Premise rule enforcement effect:** The fallback path is verified (source + startup), but no deliberate policy violation RPC was issued to observe which rules are active after fallback. Health/status RPCs do not currently expose premise hash; noted as a CDRM requirement.
- **Audit parent-directory symlink:** Not runtime-tested; `attach_audit_log_path` code explicitly rejects a symlinked parent (`rbac.rs:1117-1125`). The ignored-result flaw would swallow that error too.
- **Audit log write failure without process death:** The source `Err` branch (`rbac.rs:1268-1271`) was not reachable under `SIGXFSZ` (signal terminated first); behavior with `ENOSPC` returning `Err` rather than signal remains unverified.
- **Hardware/firmware/TPM/secure boot, power-loss reordering, remote site:** Out of scope for this pod; no such claim is made.

## 6. CDRM Requirements and Deterministic Tests

| Req ID | Derived from | Requirement | Deterministic test / acceptance criterion |
|---|---|---|---|
| CDRM-REQ-01 | K2-01, K2-08 | Audit journal attach failure MUST NOT be ignored. Startup must either fail closed (clear nonzero exit + diagnostic) or enter an explicit, sealed CDR incident/degraded mode that is visible over health RPC and blocks silently claiming `chain_valid:true`. Corrupt file must be preserved/quarantined with checksum. | Pre-seed `<sock>.audit.jsonl` with tail/mid/UTF8/MAC/seq/symlink/hardlink/mode-000 corruption; launch kerneld; assert startup fails closed or health reports explicit `AUDIT_INTEGRITY_FAILURE` incident, `rde_audit_log` never returns fresh `chain_valid:true`, corrupt file unchanged/quarantined. |
| CDRM-REQ-02 | K2-01, K2-02, K2-03 | Audit continuity must survive or explicitly detect file identity/offset changes while running: track `(dev, ino, offset)`, detect truncation/rename/unlink/short write, refuse to append a split chain, and on restart require a complete MAC-valid chain or explicit sealed recovery marker. | While daemon runs: truncate audit log to 0, rename it, unlink/recreate, and lower RLIMIT_FSIZE to force partial append. Assert each event returns explicit integrity/storage error, no lone mid-chain line is appended, daemon stays usable or cleanly fails closed, restart surfaces the incident rather than silently resetting to seq 1. |
| CDRM-REQ-03 | K2-03, K2-18 | Handle storage-limit/full errors (`EFBIG`, `ENOSPC`, `SIGXFSZ`) without process death and without silent data loss; ignore/handle `SIGXFSZ` or block writes with explicit RPC error; partial records must be framed/tail-recoverable only to last authenticated record with incident record. | Run `RLIMIT_FSIZE` tests on journal and audit; assert daemon remains alive, RPC returns typed `STORAGE_FULL/EFBIG` error, subsequent restart validates chain/ledger and records explicit recovery incident. |
| CDRM-REQ-04 | K2-04 | Missing state must be distinguishable from fresh workspace. Maintain an external account/workspace manifest (or per-journal initialization receipt) listing expected journal ids/head anchors; wholesale deletion must raise `STATE_MISSING`/rollback incident, never silently return empty `ok:true` or reinitialize genesis without explicit recovery/approval. Orphan sidecar check must not be bypassable by removing lock. | Populate all 4 journals; delete all journal files (with and without lock); assert read fails closed with `STATE_MISSING`, write refuses genesis until explicit `--init-fresh`/recovery command, and audit records deletion incident. Repeat with orphan sidecars only. |
| CDRM-REQ-05 | K2-07 | Authoritative ledger persistence failure must set outer RPC `ok:false` (typed code e.g. `LEDGER_INTEGRITY_ERROR`) or explicit non-success envelope; never `ok:true` with only optional field. UI must treat ledger_error as failure. | Tamper anchor then call `oss_kinematic_rebalance` and `oss_kinematic_adapt_firmware`; assert top-level `ok:false` and code/error, or structured partial-result type that is not boolean success. Verify UI rejects. |
| CDRM-REQ-06 | K2-06 | Do not silently chmod-repair security-relevant directory/file modes. Either fail closed or repair while appending an authenticated incident receipt and incrementing a tamper counter; expose in health. | chmod `.wright` to 0755/0555; assert explicit incident/audit entry and `ok:false` or documented repair with incident; no silent repair. |
| CDRM-REQ-07 | K2-08, K2-09 | Verify `anchor.key` owner, mode `0600`, nlink and regular file; never silently auto-regenerate/overwrite corrupted or missing key. Fail closed on zero/truncated/wrong-size/missing/symlink; require explicit key recovery/rotation command with backup/escrow and sealed incident. RBAC must not fall back to ephemeral key silently. | Mutate isolated `anchor.key`: 32 zeros, truncate 0, delete, symlink, mode 0644; launch; assert startup refuses `ANCHOR_KEY_INVALID` (or explicit recovery mode), no file rewritten, audit attach fails visibly. Restore original key and assert recovery. |
| CDRM-REQ-08 | K2-10, K2-11, K2-14 | Capabilities DB startup must verify schema/table existence and content digest/count consistency, not just meta freshness. Existing corrupt/non-database/zero-byte DB must be quarantined (never silently overwritten) and rebuilt atomically via temp+fsync+rename; create new files mode `0600`; reject symlinks (`O_NOFOLLOW`) and unsupported read-only path. | Test zero-byte, truncated, junk, corrupt page, dropped table with fresh meta, symlink target, mode 0444/000; assert corrupt file quarantined with incident, new DB 0600, no target overwrite through symlink; zero-byte does not silently disappear. |
| CDRM-REQ-09 | K2-12, K2-13 | Ping/health/registry counts must be derived from verified live state, not stale meta; runtime DB divergence/corruption must surface explicit integrity error from search/exec and must never silently fall back to unverified PATH lookup. | Start daemon; overwrite capabilities DB with junk; assert `search_capabilities` and `exec_capability` return explicit `INTEGRITY_ERROR` (not cached success or `capability not found`), health flips unhealthy/incident; drop capabilities table with fresh meta and assert reindex/incident not fresh 8348. |
| CDRM-REQ-10 | K2-15 | Premise configuration must be integrity-protected (canonical hash recorded/signed); invalid/empty/unreadable premise must fail closed or start explicit incident mode rather than silently default. Missing initialization must create mode `0600` and record canonical hash; expose effective premise hash/rules count in health. | Corrupt premise bytes/empty/000/missing; launch; assert explicit `PREMISE_INVALID`/incident or declared recovery mode, never silent defaults; verify file mode 0600 and health hash. |
| CDRM-REQ-11 | K2-16 | `principals.db` attach failure must fail closed/explicit incident, never empty list `ok:true`. Enrollment/revocation must return error if persistence is unavailable; no secret may be returned for non-persisted principal. Provide backup/quarantine and restore. | Corrupt principals DB; call list/enroll/revoke/auth; assert errors and no `ok:true` nonpersistent enrollment; restart shows incident; restore backup restores principal and auth. |
| CDRM-REQ-12 | K2-17, K2-21 | Preserve two-phase journal crash consistency under `SIGKILL`; clean stale socket/token after unclean shutdown and make readiness publication atomic (no stale token usable). Add soak kill matrix across all journals. | 50x kill at randomized points during artifact/kin/flight writes; assert every restart yields one of the two valid anchored states (no `INTEGRITY_ERROR`), no temp files, stale socket/token removed/invalid before readiness. |
| CDRM-REQ-13 | K2-19 | First-class CDR snapshot/backup/restore with manifest of all journals, anchors, audit/principals, checksums and schema versions; quarantine corrupt artifacts; restore must verify anchor MACs and audit chain and write sealed recovery evidence. | Snapshot -> corrupt each store -> restore -> assert anchor MACs, record counts, audit continuity, principal auth; negative test rejects mismatched/corrupt backup and records incident. |
| CDRM-REQ-14 | K2-20 | Retain canonical-root MAC binding; provide approved root-preserving verification or defined re-anchor migration for legacy `rb_<16hex>` replay so the legacy fixture is tested without weakening workspace binding. | Fixture test with legacy tokens at canonical root verifies replay accepts legacy MAC-authenticated tokens, rejects malformed tokens, rejects cross-root transplant; no copy-to-temp bypass. |
| CDRM-REQ-15 | All above | Sealed CDR incident/recovery journal and classification: every detected corruption maps to incident class, RTO/RPO evidence recorded, health surface reports degraded/critical state; no daemon may report global healthy after fail-open state loss. | Fault-injection integration suite asserts incident record with cause, affected store, action taken, hash; health endpoint state matches; replay of incident journal valid. |

## 7. Artifact Index

- Report: `docs/swarm/catastrophe/02_STATE_CORRUPTION.md`
- Scripts:
  - `docs/swarm/catastrophe/scripts/k2_rpc.py`
  - `docs/swarm/catastrophe/scripts/k2_state_matrix.py`
  - `docs/swarm/catastrophe/scripts/k2_extra_state.py`
  - `docs/swarm/catastrophe/scripts/k2_capabilities_probe.py`
  - `docs/swarm/catastrophe/scripts/k2_audit_probe.py`
  - `docs/swarm/catastrophe/scripts/k2_rde_probe.py`
  - `docs/swarm/catastrophe/scripts/k2_crash_limits.py`
- Receipt logs: `<temp-sandbox>/catsweep-k2-receipts/state_matrix.log`, `extra_state.log`, `capabilities.log`, `audit.log`, `rde.log`, `crash_limits.log`
- Temp roots preserved under `<temp-sandbox>/catsweep-k2-*`; each corrupt test workspace has a `trash/` directory containing moved originals/corrupt copies. No `rm -rf` was used.
