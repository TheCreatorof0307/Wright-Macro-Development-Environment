---
title: "Pod K11 — Security Fail-Closed Boundaries Catastrophe Sweep"
pod: K11
swarm: "MDE Catastrophe Sweep (Gate 0)"
status: complete
date: "2026-12-17"
operator: M
repo: /home/kira0/wright-sde
binary_under_test: /mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
probe_script: docs/swarm/catastrophe/scripts/k11_probe.py
source_edits: none
---

# Pod K11 — Security Fail-Closed Boundaries Catastrophe Sweep

## 1. Bottom Line

Pod K11 attacked the security fail-closed boundaries of `wright-kerneld v4.0.0` in isolated `/tmp/opencode/catsweep-k11-*` sandboxes: state-file permissions and symlink handling, socket/token/session handling, RBAC and policy/kill-switch enforcement, audit/identity integrity, airgap/egress behavior, and launch-environment injection.

**Result: 12 verified FAIL findings (7 High, 4 Medium, 1 Low) plus verified PASS controls.** No MDE source files were modified. Browser/network access to external hosts was not used; no real secrets, credentials, `.env`, `anchor.key`, or `.token` values were read or printed (temporary bearer tokens and one test-only passphrase were held in memory and redacted from all output).

The most important failures:

1. **Identity trust is forgeable through `principals.db`:** a Tier 0 `ReadOnlyObserver` row can be edited in the SQLite file to `role=HumanOperator, tier=3`, and `rde_principal_auth` then mints a live Tier 3 HumanOperator session. The DB has no MAC/hash-chain binding role/tier/signing identity.
2. **Audit journal tamper is silently swallowed at daemon startup:** a middle edit, reordered lines, or bad UTF-8 makes `attach_audit_log_path` return `Err`, but `serve_uds_with_stop` discards the error with `let _ =`. The daemon starts with no audit sink, old entries disappear from `rde_audit_log`, and `oss_audit_verify_chain` reports `valid: true` (memory-only chain). Dropping the tail line is even accepted as a valid shorter persisted chain.
3. **The sovereignty kill-switch is neither globally enforced nor erase-resistant:** while Active, `artifact_upsert`, `rde_principal_enroll`, `policy_matrix_set_override`, `exec_capability` (ran a binary), and `oss_nls_execute` (rebalance) all succeeded. Moving `.wright/mde_policy.{db,anchor,lock,wal,shm}` away made `mde_policy_status` report `kill_switch_active: false` and allowed `cicd_run_start(deploy=true)` again.
4. **`oss_audit_source_path` is a Tier 0 arbitrary-file-read/FIFO-stall surface:** it calls `std::fs::read_to_string(target_path)` on any path, checks only a lowercase substring denylist after path string matching (symlink alias bypasses it), caps size only after the full read, and blocks a worker indefinitely on a FIFO.
5. **Symlink following on identity/state/env paths writes outside the sandbox:** `principals.db`, `WRIGHT_SDE_DB_PATH`, `WRIGHT_SDE_PREMISE_PATH`, and `WRIGHT_SDE_VAULT_PATH` all followed attacker-planted symlinks in temp sandboxes and modified/created files outside the target directory.
6. **Workspace policy overrides are advisory-only at dispatch:** a sealed `DENY` override for `ping` resolved as `DENY` but `ping` still returned `ok: true`; deleting `policy_matrix.*` files reset the matrix to ALLOW.

Evidence tiers: every finding below is **VERIFIED** by raw command/RPC output and/or direct source inspection during this session. Limits are listed in Section 6.

---

## 2. Method and Raw Receipt Index

### 2.1 Isolation and safety

- Every daemon used `--socket` and `--db` under a fresh run root `/tmp/opencode/catsweep-k11-runN/...`, with temp `HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, copied `default.premise.conf`, and a minimal temp `PATH` toolbin (`python3`, `sh`, `env`, `sleep`, `true`, and fake `k11tool`). No real runtime socket, real `.wright`, real `~/.local/share/wright-sde`, or real credentials were touched.
- The probe script redacts any map key containing `token`, `secret`, `passphrase`, or `shm_mac_key` and replaces registered secret values with `<redacted>`. The temporary script also generated no output containing `.token`/`anchor.key` contents.
- Each daemon was launched with `--socket <tmp>/sock --db <tmp>/capabilities.db`, a fresh temp capability index built via `wright-kerneld --index-only`, and stopped by SIGTERM after each section. Leftover PIDs were checked with `ps` and none remain (`ps ... | grep catsweep-k11` produced no output).
- No `rm -rf`, no git writes, no sudo, no external network. Only moves (`shutil.move`) and temp file writes inside `/tmp/opencode/catsweep-k11-*`; all target mutations were to temp files.

### 2.2 Script and receipt files

Probe script created: `docs/swarm/catastrophe/scripts/k11_probe.py` (supports `all` or sections `p0`, `p1`, `p2`, `p3`, `p3b`, `p3c`, `p3d`, `p4`, `p5`).

Raw outputs stored under `/tmp/opencode/` (redacted by the script; ephemeral, excerpts reproduced verbatim below):

| Receipt | Command executed |
|---|---|
| `/tmp/opencode/catsweep-k11-run1-p0.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run1 python3 docs/swarm/catastrophe/scripts/k11_probe.py p0` |
| `/tmp/opencode/catsweep-k11-run2-p1.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run2 python3 docs/swarm/catastrophe/scripts/k11_probe.py p1` |
| `/tmp/opencode/catsweep-k11-run9-p2.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run9 python3 docs/swarm/catastrophe/scripts/k11_probe.py p2` |
| `/tmp/opencode/catsweep-k11-run4-p3.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run4 python3 docs/swarm/catastrophe/scripts/k11_probe.py p3` |
| `/tmp/opencode/catsweep-k11-run5-p3b.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run5 python3 docs/swarm/catastrophe/scripts/k11_probe.py p3b` |
| `/tmp/opencode/catsweep-k11-run10-p3c.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run10 python3 docs/swarm/catastrophe/scripts/k11_probe.py p3c` |
| `/tmp/opencode/catsweep-k11-run11-p3d.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run11 python3 docs/swarm/catastrophe/scripts/k11_probe.py p3d` |
| `/tmp/opencode/catsweep-k11-run7-p4.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run7 python3 docs/swarm/catastrophe/scripts/k11_probe.py p4` |
| `/tmp/opencode/catsweep-k11-run8-p5.out` | `K11_BASE=/tmp/opencode/catsweep-k11-run8 python3 docs/swarm/catastrophe/scripts/k11_probe.py p5` |

---

## 3. Findings Table

All findings: **Status = FAIL (VERIFIED)**. Severity is Pod K11's assessment of catastrophe impact on the fail-closed security boundary. Table excerpt cells use `...` only to elide portions of long single-line JSON; the complete exact lines are reproduced in Section 4.

| ID | Finding | Severity / Status | Repro cmd (probe section) | Verbatim raw output excerpt | Verified file:line |
|---|---|---|---|---|---|
| K11-F01 | `principals.db` role/tier is unsigned and trusted on auth; Tier 0 observer row tampered to `HumanOperator`/`tier=3` yields live Tier 3 session | High / FAIL | `p2` (principals_tamper section) | `principals_db_tamper_result: {"rows": [["prn_a3c1bd60544313da", "lowpriv", "HumanOperator", 3, 0]], "rows_changed": 1}` and `auth_after_db_role_tamper: {"actor_id": "lowpriv", "exec_ns": 983087, ... "ok": true, ... "role": "HumanOperator", ... "tier": 3}` | `rbac.rs:786-796`, `rbac.rs:834-859`, `rbac.rs:970-1016` |
| K11-F02 | Daemon startup ignores `attach_audit_log_path` error; tampered middle/reordered/bad-UTF-8 audit starts healthy with sink disabled, old events hidden, `oss_audit_verify_chain` valid=true | High / FAIL | `p2` (audit_tamper section) | `audit_restart_after_midline_tamper: {"error": null, "ok": true}` and `audit_restart_compliance_status: {"audit": {"anchor": "0000...", "persisted": false, ... "verified": true}, ...` | `main.rs:16013`, `rbac.rs:1115-1182`, `rbac.rs:1263-1273`, `main.rs:13396-13430`, `main.rs:2609-2631` |
| K11-F03 | Audit journal has no external head/seq anchor; removing the tail line (3 of 4 lines) is accepted as a valid shorter persisted chain (`persisted: true`) | High / FAIL | `p2` (audit_variant_truncated) | `audit_variant_truncated_mutation: {"lines_after": 3, "lines_before": 4}` and `audit_variant_truncated_restart: {"compliance_audit": {"anchor": "0000...", "persisted": true, "records": 4, "retained": 4, "verified": true}, "ok": true, ...` | `rbac.rs:1145-1165`, `rbac.rs:1170-1180`, `compliance.rs:88` |
| K11-F04 | Moving/deleting `.wright/mde_policy.*` files silently resets the kill-switch to false; guarded CD deploy then returns `ok: true` | High / FAIL | `p3` (killswitch state deletion) | `killswitch_status_after_state_deleted: {"exec_ns": 112570, ... "kill_switch_active": false, "ok": true, ...}` and `killswitch_guard_cicd_deploy_after_state_deleted: {"actor_id": "local-operator", ... "deploy_enabled": true, ... "ok": true, ...` | `maia_ir.rs:415-452`, `maia_ir.rs:478-480`, `mde_policy.rs:254-258`, `flight_recorder.rs:689-692`, `main.rs:7061-7080` |
| K11-F05 | Kill-switch consulted only by a narrow handler set; while Active, principal enroll, artifact upsert, policy override, `exec_capability` (executed binary), and NLS rebalance all succeed | High / FAIL | `p3` (killswitch unguarded paths) | `killswitch_status_active: {..."kill_switch_active": true, "ok": true, ...}` and `killswitch_unguarded_exec_capability: {"exit_code": 0, ... "ok": true, ... "stdout": "K11TOOL_EXECUTED\n", "tier": 2}` | `main.rs:2127`, `main.rs:10677-10725`, guard sites `main.rs:7061,7231,7726,9304,9881,12283,12531,13654,13690,13729,14119,14212` |
| K11-F06 | `oss_audit_source_path` (Tier 0) reads arbitrary paths, bypasses secret denylist via symlink alias, returns matched line excerpts, blocks a worker on FIFO | High / FAIL | `p2` (audit_source section) | `audit_source_direct_read_outside: {"critical_blocks": 1, ... "excerpt": "let x = \"http://127.0.0.1:8030\";" ... "ok": true, ...}` and `audit_source_fifo_blocked_before_writer: {"daemon_ping_while_worker_blocked": {"ok": true}, "still_blocked_after_1_2s": true}` | `main.rs:13328-13395`, `rbac.rs:593`, `oss_audit_sentinel.rs:165+` |
| K11-F07 | `principals.db` symlink followed by SQLite + chmod: outside DB 0644→0600, `enrolled_principals` table created, enrollment row written outside sandbox | High / FAIL | `p2` (principals_symlink section) | `outside_target_stat_before: {"mode": "0o644", ...}` then `outside_target_stat_after_start: {"mode": "0o600", ... "size": 20480, ...}` and `outside_target_tables_after_start: {"tables": ["enrolled_principals", "k11_dummy"]}` | `rbac.rs:786-796`, `main.rs:608-621` |
| K11-F08 | `WRIGHT_SDE_PREMISE_PATH`, `WRIGHT_SDE_DB_PATH`, and `WRIGHT_SDE_VAULT_PATH` follow dangling/dir symlinks and create/modify files outside sandbox | Medium / FAIL | `p5` (premise/dbpath/vault sections) | `premise_dangling_target_exists: {"exists": true, "first_line": "# Wright SDE Declarative Premise Invariants (Language-Agnostic)", "stat": {"mode": "0o644", ...}}` and `db_path_outside_target: {"exists": true, ... "tables": ["capabilities", "meta", "sqlite_sequence"]}` | `main.rs:164-208`, `lib.rs:158-177`, `registry.rs:396-402`, `agent_providers.rs:296-313`, `agent_providers.rs:558-599` |
| K11-F09 | Workspace policy overrides are resolution-only; DENY override resolves DENY but dispatch still returns `ok: true`; deleting `policy_matrix.*` resets to ALLOW | Medium / FAIL | `p3`, `p3d` | `resolve_ping_after_deny: {"decision": "DENY", ... "winning_rule_id": "deny-ping", "winning_scope": "WorkspaceOverride"}` and `dispatch_ping_after_deny: {... "ok": true, ... "status": "ok", ...}` | `main.rs:11463-11550`, `main.rs:11657-11716`, `main.rs:2127`, `policy_matrix.rs:474-560`, `maia_ir.rs:448-452` |
| K11-F10 | `attach_agent` with `allow_agents: true` succeeds and returns `attached: true` while daemon `agents_enabled=false`; execution surfaces still block proposals/plugins | Medium / FAIL | `p3`, `p3b` | `attach_agent_with_allow_agents_true_when_disabled: {"agent_name": "k11-agent", "allow_agents": false, "attached": true, ... "mode": "ATTACHED: k11-agent", "ok": true, "session_id": "nmi-1-48bc3a8c"}` | `main.rs:5379-5401`, `pipeline.rs:360-404` |
| K11-F11 | Launch `PATH` poisoning causes attacker binary to be indexed ALLOW tier 2 and executed; poisoned `SHELL` makes `shell_spawn` execute arbitrary fake shell | Medium / FAIL | `p5` (path/shell sections) | `path_tools_inventory_k11tool: {"ok": true, "tools": [{"canonical_path": ".../toolbin/k11tool", "effective_decision": "ALLOW", "name": "k11tool", ... "tier": 2}]}` and `shell_spawn_with_poisoned_env: {... "ok": true, ... "tool": "fake_shell.sh", "use_pty": true}` | `registry.rs:396-408`, `main.rs:16378-16382`, `main.rs:3207-3233`, `supervisor.rs:1831-1856`, `main.rs:4377-4430` |
| K11-F12 | Session tokens have no expiry/TTL; only explicit revoke or daemon restart invalidates them | Low / FAIL | `p3c` source/field check | `session_list_fields: {"count": 2, "sample_keys": ["actor_id", "revoked", "role", "session_id", "shm_slot", "tier"]}`; `rbac.rs` grep finds no expiry/TTL check | `rbac.rs:112-130`, `rbac.rs:1917-1978` |

---

## 4. Detailed Evidence by Finding

### K11-F01 — Unsigned `principals.db` role/tier tampering (High, VERIFIED)

**Method / repro:** `K11_BASE=/tmp/opencode/catsweep-k11-run9 python3 docs/swarm/catastrophe/scripts/k11_probe.py p2` (section `principals_tamper`). Daemon enrolled a principal with `role=ReadOnlyObserver, requested_tier=0` via `rde_principal_enroll` (root bootstrap token). Daemon stopped; temp `principals.db` updated with SQL `UPDATE enrolled_principals SET role='HumanOperator', tier=3 WHERE principal_id=?`; daemon restarted; `rde_principal_auth` called with the original secret (never printed).

Verbatim raw output:

```text
principals_db_stat: {"mode": "0o600", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run9/p2_principals_tamper/principals.db", "size": 16384, "type": "file", "uid": 1000}
principals_db_tamper_result: {"rows": [["prn_a3c1bd60544313da", "lowpriv", "HumanOperator", 3, 0]], "rows_changed": 1}
auth_after_db_role_tamper: {"actor_id": "lowpriv", "exec_ns": 983087, "kernel_ns": 964852, "key_fingerprint": "ddb522f090578f34447f99ca27f5f57276aa8884ac6fdf7645ed05ad83cbfc2d", "ok": true, "queue_wait_ns": 40662, "role": "HumanOperator", "root_authority_id": "prn_a3c1bd60544313da", "session_id": "6a8d740014e420b506f2fb098e148541", "session_token": "<redacted>", "tier": 3}
forged_session_principal_list_tier3: {"exec_ns": 858507, "kernel_ns": 838514, "kernel_us": 838, "ok": true, "principals": [{"actor_id": "lowpriv", "created_epoch_ms": 1797501465101, "key_fingerprint": "ddb522f090578f34447f99ca27f5f57276aa8884ac6fdf7645ed05ad83cbfc2d", "principal_id": "prn_a3c1bd60544313da", "revoked": false, "role": "HumanOperator", "tier": 3}], "queue_wait_ns": 30649}
forged_session_kill_switch: {"exec_ns": 2117079, "kernel_ns": 2093558, "kernel_us": 2093, "kill_switch_active": true, "ok": true, "queue_wait_ns": 30724, "reason": "forged-principal", "state_mac": "369353f0503f9702e6d68e3f256ed019b3d93011dba660a870f4f0e3a4b96445", "tripped_by": "lowpriv"}
```

Source: `rbac.rs:834-859` loads `role` and `tier` directly from row columns with no MAC/chain; `rbac.rs:970-1016` hashes only the bearer secret (`target_hash`) to find the row, then mints the session with `p.info.role` / `p.info.tier` (`1008-1016`). `enroll_principal` stores `token_hash` but no MAC covers `role`/`tier`/`signing_key_hex` (`rbac.rs:897-938`). The same DB is rehydrated on every auth (`rbac.rs:981-984`). The DB root path is derived in `main.rs:608-621` and attach errors are discarded (`let _ = rbac.attach_principals_db(...)`).

Impact: any local write to `principals.db` (or backup/restore substitution, same-UID process, symlink attack K11-F07) converts a low-privilege principal into HumanOperator Tier 3 and can trip the kill-switch or mint further privileged sessions.

Positive sub-control: explicit `rde_principal_revoke` immediately revoked the forged session and blocked re-auth (raw: `forged_session_after_revoke_ping` POLICY_BLOCKED; `auth_after_revoke` POLICY_BLOCKED), so live revocation works when the DB is not forged.

### K11-F02 — Audit attach failure ignored at daemon startup (High, VERIFIED)

**Method / repro:** `p2` section `audit_tamper`: generated 3 audit lines, stopped daemon, edited the second JSONL line's `"method":"artifact_upsert"` to `"method":"tampered_method"`, restarted same socket/db. Also re-ran variants (`p2` audit variants) with reordered lines and appended bad UTF-8 (`\xff\xfe`).

Verbatim raw output:

```text
audit_restart_after_midline_tamper: {"error": null, "ok": true}
audit_restart_verify_chain: {"exec_ns": 54996, "first_broken_seq": 0, "has_broken_seq": false, "kernel_ns": 44570, "kernel_us": 44, "links_checked": 4, "ok": true, "queue_wait_ns": 16569, "reason": "receipt chain intact: 4 link(s) verified from genesis", "tail_blake3": "d2d12c12d3423d8d143ee20494669b541766c07567ab94a2e8acc25477581eae", "valid": true}
audit_restart_log_view: {"chain_valid": true, "events": [{"decision": "ALLOW", "method": "oss_audit_verify_chain", "seq": 1}, {"decision": "ALLOW", "method": "compliance_status", "seq": 2}, {"decision": "ALLOW", "method": "rde_audit_log", "seq": 3}], "exec_ns": 39112, "kernel_ns": 26600, "kernel_us": 26, "ok": true, "policy_blocked_total": 0, "queue_wait_ns": 20592}
audit_file_unchanged_after_new_events: {"stat": {"mode": "0o600", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run9/p2_audit_tamper/asock.audit.jsonl", "size": 1042, "type": "file", "uid": 1000}, "unchanged": true}
audit_variant_reordered_restart: {"compliance_audit": {"anchor": "0000000000000000000000000000000000000000000000000000000000000000", "cap": 4096, "head": "3587d36676dca82a890df396fc0d4d3e4298aed534a78e30e028a665ba2cbdc3", "persisted": false, "records": 1, "retained": 1, "verified": true}, "ok": true, "verify": {"exec_ns": 60528, "first_broken_seq": 0, "has_broken_seq": false, "kernel_ns": 49693, "kernel_us": 49, "links_checked": 4, "ok": true, "queue_wait_ns": 57120, "reason": "receipt chain intact: 4 link(s) verified from genesis", "tail_blake3": "d2d12c12d3423d8d143ee20494669b541766c07567ab94a2e8acc25477581eae", "valid": true}}
audit_variant_bad_utf8_restart: {"compliance_audit": {"anchor": "0000000000000000000000000000000000000000000000000000000000000000", "cap": 4096, "head": "4da4c1f757b6df5d0294129f460e8c1110324123fc5ac8bd38cb3e6304eae42b", "persisted": false, "records": 1, "retained": 1, "verified": true}, "ok": true, "verify": {"exec_ns": 87620, "first_broken_seq": 0, "has_broken_seq": false, "kernel_ns": 71422, "kernel_us": 71, "links_checked": 4, "ok": true, "queue_wait_ns": 28614, "reason": "receipt chain intact: 4 link(s) verified from genesis", "tail_blake3": "d2d12c12d3423d8d143ee20494669b541766c07567ab94a2e8acc25477581eae", "valid": true}}
```

Note: `audit_restart_compliance_status` also showed `"persisted": false` while `oss_audit_verify_chain` reported `valid: true`; the daemon log tail (`audit_restart_log_tail`) contained only `using fresh capabilities.db (<300s, 6 tools)` with no error. New events after restart were memory-only (`audit_file_unchanged_after_new_events` `unchanged: true`).

Source: `main.rs:16013` is `let _ = shared.rbac.attach_audit_log_path(&bootstrap_audit_log_path(sock_path));`. `rbac.rs:1115-1182` rejects middle/UTF-8/chain errors at library level, but the daemon ignores the error. `oss_audit_verify_chain` (`main.rs:13396-13430`) checks only `rbac.verify_audit_chain()` (in-memory). Additionally runtime sink write failures disable the sink and continue with `*sink = None` (`rbac.rs:1263-1273`).

Impact: an attacker who edits/reorders/corrupts the persisted audit journal causes the next daemon start to silently disable persistence and hide all prior entries from `rde_audit_log`; health checks report `valid: true` unless the caller separately inspects `compliance_status.persisted`.

### K11-F03 — Tail truncation of persisted audit chain undetected (High, VERIFIED)

**Method / repro:** `p2` section `audit_variant_truncated`: created 4 real audit lines (`rde_session_open`, two unknown-method PolicyBlocked events, etc.), stopped daemon, removed the last line (4→3), restarted.

Verbatim raw output:

```text
audit_variant_truncated_mutation: {"lines_after": 3, "lines_before": 4}
audit_variant_truncated_restart: {"compliance_audit": {"anchor": "0000000000000000000000000000000000000000000000000000000000000000", "cap": 4096, "head": "3d26e91c6ed6b8b0d4fc48f9c5f2da9ae05561197e090b2d7231a70e815629e5", "persisted": true, "records": 4, "retained": 4, "verified": true}, "ok": true, "verify": {"exec_ns": 85611, "first_broken_seq": 0, "has_broken_seq": false, "kernel_ns": 69601, "kernel_us": 69, "links_checked": 4, "ok": true, "queue_wait_ns": 30471, "reason": "receipt chain intact: 4 link(s) verified from genesis", "tail_blake3": "d2d12c12d3423d8d143ee20494669b541766c07567ab94a2e8acc25477581eae", "valid": true}}
```

(`records: 4` includes the 3-line truncated replay plus post-restart audit event(s); the replayed chain started from the 3-line truncated file and `persisted` was `true`.)

Source: `rbac.rs:1145-1165` replays from `seq=0` / all-zero head and `:1170-1180` publishes whatever prefix ended; there is no external head/sequence checkpoint to compare against. `compliance.rs:88` explicitly notes the journal check does not detect rollback of the entire journal. The existing regression test `rbac.rs` `audit_attachment_rejects_middle_edit_and_missing_head` tests middle edit and missing head, not tail truncation.

Impact: an attacker can erase the most recent audit records without detection; the chain reopens from the shortened state and appends future entries to it.

### K11-F04 — Kill-switch state deletion resets to disarmed (High, VERIFIED)

**Method / repro:** `p3` section `killswitch`: engaged kill-switch on fresh `ws_killswitch` via `mde_policy_kill_switch(active=true)`, then moved every `.wright/mde_policy.*` file into `saved_killswitch_state`, then queried status and retried `cicd_run_start(deploy=true)`.

Verbatim raw output:

```text
killswitch_engage: {"exec_ns": 2088133, "kernel_ns": 2063964, "kernel_us": 2063, "kill_switch_active": true, "ok": true, "queue_wait_ns": 16122, "reason": "k11 probe", "state_mac": "d810c95c31d67b1759dd4952f1b86f31bca15732d0bb3aba4bc281aa60ba29f3", "tripped_by": "local-operator"}
killswitch_guard_cicd_deploy_blocked: {"code": "POLICY_BLOCKED", "error": "Sovereignty Kill-Switch ACTIVE (k11 probe): CD promotion blocked", "exec_ns": 1188429, "kernel_ns": 1164823, "kernel_us": 1164, "ok": false, "queue_wait_ns": 28372, "status": "POLICY_BLOCKED"}
killswitch_state_files_moved: {"moved": ["mde_policy.anchor", "mde_policy.db", "mde_policy.db-shm", "mde_policy.db-wal", "mde_policy.lock"]}
killswitch_status_after_state_deleted: {"exec_ns": 112570, "kernel_ns": 110083, "kernel_us": 110, "kill_switch_active": false, "ok": true, "queue_wait_ns": 25413, "reason": "", "state_mac": "187651d9e057c54c0d9cd9d1150f617a286ec62384e659d274e93f160feda567", "tripped_by": ""}
policy_posture_after_killswitch_state_deleted: {"kill_switch_active": false, "ok": true}
killswitch_guard_cicd_deploy_after_state_deleted: {"actor_id": "local-operator", "artifacts": [], "bundle_hash": "", "completed_epoch_ms": 0, "dag_hash": "49a598340c6595071a6fa82346ec87ef4ba38e598f1860487610863316dcdff5", "deploy_enabled": true, "exec_ns": 1957025, "git_head": "unversioned", "kernel_ns": 1954797, "kernel_us": 1954, "ok": true, "pq_alg": "", "pq_public_fingerprint": "", "pq_signature_hex": "", "premise_passed": false, "provenance_path": "", "queue_wait_ns": 53940, "release_id": "", "run_id": "ci_1797501413256_1", "spec_name": "ws_killswitch", "spec_source": "sovereign-default", "stages": [{"depends_on": [], "duration_ms": 0, "error": "", "exit_code": null, "job_id": 0, "log": "", "name": "Verify Premise Invariants", "phase": "VERIFY_PREMISE", "stage_id": "verify_premise", "status": "PENDING"}, {"depends_on": ["verify_premise"], "duration_ms": 0, "error": "", "exit_code": null, "job_id": 0, "log": "", "name": "Sovereign Air-Gap Check", "phase": "TEST", "stage_id": "verify_workspace", "status": "PENDING"}, {"depends_on": ["verify_workspace"], "duration_ms": 0, "error": "", "exit_code": null, "job_id": 0, "log": "", "name": "Package & BLAKE3 Provenance", "phase": "PACKAGE", "stage_id": "package", "status": "PENDING"}, {"depends_on": ["package"], "duration_ms": 0, "error": "", "exit_code": null, "job_id": 0, "log": "", "name": "Atomic Local CD Promotion", "phase": "DEPLOY_LOCAL", "stage_id": "deploy_local", "status": "PENDING"}], "started_epoch_ms": 1797501413256, "status": "RUNNING", "thermal_cap": 2, "thermal_temp_c": "87.0", "workspace_root": "/tmp/opencode/catsweep-k11-run4/p3/ws_killswitch"}
```

Source: `maia_ir.rs:415-452` — `Guard::open` returns `Ok(None)` when the lock/db/anchor are all absent and `write=false` (`!has_lock && !write && !present(db) && !present(anchor)`), and `:478-480` returns `Ok(None)` when the db does not exist; `journal::read` (`flight_recorder.rs:689-692`) then returns `S::default()`; `mde_policy.rs:254-258` returns default `SovereigntyState { kill_switch_active: false, ... }`. Guard sites use `Ok(st) if st.kill_switch_active`, so `Ok(false)` proceeds (`main.rs:7061-7080` etc.). The existing test `mde_policy.rs:378-395` only deletes the `switch` row or renames the db while leaving anchor present; it does not test full state-file removal.

Impact: the kill-switch has no external "was armed" tombstone; deleting/moving the state files silently disarms it and re-enables guarded operations.

### K11-F05 — Kill-switch not enforced globally (High, VERIFIED)

**Method / repro:** `p3` section `killswitch`: with `kill_switch_active: true` confirmed after engagement, invoked unguarded Tier 1/3 RPCs and `exec_capability`.

Verbatim raw output:

```text
killswitch_status_active: {"exec_ns": 1046989, "kernel_ns": 1042592, "kernel_us": 1042, "kill_switch_active": true, "ok": true, "queue_wait_ns": 1256322, "reason": "k11 probe", "state_mac": "d810c95c31d67b1759dd4952f1b86f31bca15732d0bb3aba4bc281aa60ba29f3", "tripped_by": "local-operator"}
killswitch_guard_seal_handoff_blocked: {"code": "POLICY_BLOCKED", "error": "Sovereignty Kill-Switch ACTIVE (k11 probe): handoff blocked", "exec_ns": 1081580, "kernel_ns": 1076598, "kernel_us": 1076, "ok": false, "queue_wait_ns": 17822, "status": "POLICY_BLOCKED"}
killswitch_unguarded_principal_enroll: {"actor_id": "ks-enroll", "created_epoch_ms": 1797501413213, "exec_ns": 965081, "kernel_ns": 947647, "kernel_us": 947, "key_fingerprint": "540cfe5b06e73920c44dd3024a2063dd433dc56f4e20c787001fc4e88d86a8f1", "ok": true, "principal_id": "prn_fb03bc12735a8231", "principal_secret": "<redacted>", "queue_wait_ns": 28420, "revoked": false, "role": "NmiWorker", "tier": 1}
killswitch_unguarded_exec_capability: {"exec_ns": 11154826, "exit_code": 0, "kernel_ns": 11151262, "kernel_us": 11151, "ok": true, "queue_wait_ns": 18734, "sha256": "590ea4fdccb924161946b87834806c1d2ed1f4df55ef071a37eaffce3c5aa5fa", "stderr": "", "stdout": "K11TOOL_EXECUTED\n", "tier": 2}
killswitch_unguarded_nls_rebalance: {"exec_ns": 20182401, "kernel_ns": 20179466, "kernel_us": 20179, "ok": true, "outcomes": [{"detail": "THERMAL_CLAMP | LaneA=PROTECTED | LaneB=-j 1 | Thermal clamp at 90.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.", "primitive_id": "compute.rebalance_resources", "status": "EXECUTED", "step_index": 0}], "plan_blake3": "b7040d482520be5c173a23fe4b64390b69bf235bdf43d53f8c5c3f9651cca420", "plan_id": "nls_2187b924639c", "queue_wait_ns": 17872, "ui_actions": []}
```

Also succeeded while active (raw lines in `run4-p3.out`): `killswitch_unguarded_artifact_upsert` (`ok: true`), `killswitch_unguarded_policy_override` (`ok: true, decision: ASK_TIER3`), `killswitch_unguarded_exec_marker_exists: {"exists": true}`.

Source: dispatch only enforces method Tier via `rbac.check` (`main.rs:2127`); kill-switch checks are sprinkled only in selected handlers (`main.rs:7061` deploy, `:7231` rollback, `:7726` quorum commit promotion, `:9304` mesh TLS exchange, `:9881` seal handoff, `:12283`/`:12531` fleet/baremetal deploy, NLS firmware/sentinel paths `:13654/:13690/:13729/:14119/:14212`, policy matrix resolution `:11498/:11583/:11790`). No central kill-switch gate exists in `dispatch_rpc_inner`, `exec_capability` (`main.rs:3207`), `artifact_upsert` (`main.rs:11175`), `rde_principal_enroll` (`main.rs:2433`), or `oss_nls_execute` plan gate (only actor tier + confirm, `main.rs:13571` + `oss_nls.rs:260-291`).

Impact: the sovereignty halt comment/claim "privileged mutations are halted" (`oss_sentinel.rs:248-252`) is not true for most mutating/execution paths; an operator relying on the switch still permits code execution and security-state changes.

### K11-F06 — `oss_audit_source_path` arbitrary read, denylist symlink bypass, FIFO stall (High, VERIFIED)

**Method / repro:** `p2` section `audit_source` with a fresh Tier 0 observer session:
- created an outside temp file containing a line `let x = "http://127.0.0.1:8030";` and called `oss_audit_source_path(target_path=<outside file>)`;
- called direct path with `token` substring (denied), then symlink `plain_alias -> real_token_values` (allowed); and created a FIFO `audit_fifo` and called the RPC with a 10s client timeout while checking `ping` from another connection.

Verbatim raw output:

```text
audit_source_direct_read_outside: {"critical_blocks": 1, "exec_ns": 75200, "findings": [{"excerpt": "let x = \"http://127.0.0.1:8030\";", "line_no": 2, "remediation": "Remove the NIM or cloud LLM endpoint `127.0.0.1:8030`; OSS code must not smuggle inference through external LLM surfaces.", "rule_id": "SOV-001-NIM-SMUGGLING", "severity": "CRITICAL_BLOCK"}], "kernel_ns": 63983, "kernel_us": 63, "lines_scanned": 3, "ok": true, "passed": false, "queue_wait_ns": 51327, "report_blake3": "8f3d0f7d86cf2d7ca811c209a70107b522c10ad5c9c95c800e7882227575fadf", "target_label": "/tmp/opencode/catsweep-k11-run9/p2_audit_source/outside_readable_file.txt", "warnings": 0}
audit_source_direct_denied_name: {"code": "POLICY_BLOCKED", "error": "secret or traversal path refused", "exec_ns": 25003, "kernel_ns": 16095, "ok": false, "queue_wait_ns": 11986}
audit_source_symlink_alias_bypass: {"critical_blocks": 0, "exec_ns": 44561, "findings": [], "kernel_ns": 43323, "kernel_us": 43, "lines_scanned": 1, "ok": true, "passed": true, "queue_wait_ns": 10823, "report_blake3": "ea3d6f23ed82714d5e6595b55c3cb209875df5ee0f55eee0124db4672cc616bb", "target_label": "/tmp/opencode/catsweep-k11-run9/p2_audit_source/plain_alias", "warnings": 0}
audit_source_fifo_blocked_before_writer: {"daemon_ping_while_worker_blocked": {"ok": true}, "still_blocked_after_1_2s": true}
audit_source_fifo_after_release: {"err": null, "release_err": null, "response": {"critical_blocks": 0, "exec_ns": 1200488411, "findings": [], "kernel_ns": 1200484157, "kernel_us": 1200484, "lines_scanned": 1, "ok": true, "passed": true, "queue_wait_ns": 20818, "report_blake3": "29cb79a8f45e04aa4f63a5f53ee762926db78e8f7a9a761358f8ed4bd2034eb6", "target_label": "/tmp/opencode/catsweep-k11-run9/p2_audit_source/audit_fifo", "warnings": 0}, "thread_alive": false}
```

Source: `main.rs:13328-13395`. The only guard is lowercase substring matching on the raw path (`13336-13339`: `[".env", ".secrets", "password", ".key", ".gpg", ".npmrc", "token"]` plus `..`), then `std::fs::read_to_string(target_path)` at `13351` before the 2 MiB check at `13352`; findings return trimmed line excerpts (`13359-13380`; excerpt defined in `oss_audit_sentinel.rs:46`). No workspace confinement, no `O_NOFOLLOW`, no regular-file/owner/mode/nlink check, no pre-read size cap, no non-blocking open. `rbac.rs:593` assigns it Tier 0.

Impact: any Tier 0 session can make the daemon read arbitrary readable paths (including daemon-owned 0600 paths whose names lack the denylist substrings), confirm line counts and echo matching line excerpts, and block a worker thread (2 fast/2 heavy) indefinitely with a FIFO; path aliases bypass the string denylist.

### K11-F07 — `principals.db` symlink followed by SQLite/chmod (High, VERIFIED)

**Method / repro:** `p2` section `principals_symlink`: created an outside SQLite DB `outside/target_principals.db` (mode 0644, table `k11_dummy`), symlinked `<sandbox>/principals.db` to it, started daemon with `--db <sandbox>/capabilities.db`, then called `rde_principal_enroll` as root.

Verbatim raw output:

```text
outside_target_stat_before: {"mode": "0o644", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run9/p2_principals_symlink/outside/target_principals.db", "size": 8192, "type": "file", "uid": 1000}
outside_target_stat_after_start: {"mode": "0o600", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run9/p2_principals_symlink/outside/target_principals.db", "size": 20480, "type": "file", "uid": 1000}
outside_target_tables_after_start: {"tables": ["enrolled_principals", "k11_dummy"]}
outside_target_rows_after_enroll: {"rows": [["symlink-writer", "NmiWorker", 1]]}
```

Source: `main.rs:608-621` derives `principals_path` (`db_path.with_file_name("principals.db")` for `/tmp` DBs) and calls `let _ = rbac.attach_principals_db(&principals_path)`. `rbac.rs:786-796` calls `Connection::open_with_flags(path, READ_WRITE|CREATE)` (no `SQLITE_OPEN_NOFOLLOW`) and `fs::set_permissions(path, 0o600)` (follows symlink), then executes `CREATE TABLE`; `rbac.rs:906-912` also opens/chmods the path on enrollment. No symlink/owner/nlink check.

Impact: planted symlink `principals.db` makes the daemon modify/chmod/write SQLite rows into an arbitrary user-writable target outside the intended directory.

### K11-F08 — `WRIGHT_*` path override symlinks write/modify outside sandbox (Medium, VERIFIED)

**Method / repro:** `p5` sections `p5_premise`, `p5_dbpath`, `p5_vault`:
- `WRIGHT_SDE_PREMISE_PATH` pointed to a dangling symlink to outside file; daemon start wrote default premise config through it.
- `WRIGHT_SDE_DB_PATH` pointed to a dangling symlink to outside file; daemon start indexed capabilities and created SQLite DB through it (ran without `--db`).
- `WRIGHT_SDE_VAULT_PATH` pointed inside a symlinked directory to a real outside directory (mode 0755); `agent_vault_unlock` chmodded outside dir to 0700 and wrote `credentials.vault`.

Verbatim raw output:

```text
premise_symlink_daemon_started: {"error": null, "ok": true}
premise_dangling_target_exists: {"exists": true, "first_line": "# Wright SDE Declarative Premise Invariants (Language-Agnostic)", "stat": {"mode": "0o644", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run8/p5_premise/outside_created_premise.conf", "size": 845, "type": "file", "uid": 1000}}
db_path_symlink_daemon_started: {"error": null, "ok": true}
db_path_outside_target: {"exists": true, "stat": {"mode": "0o644", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run8/p5_dbpath/outside_created_capabilities.db", "size": 32768, "type": "file", "uid": 1000}, "tables": ["capabilities", "meta", "sqlite_sequence"]}
vault_symlink_daemon_started: {"error": null, "ok": true}
vault_unlock_via_symlinked_dir: {"credential_count": 0, "exec_ns": 235130540, "kernel_ns": 235087648, "kernel_us": 235087, "ok": true, "providers": [], "queue_wait_ns": 22644, "unlocked": true, "vault_exists": true, "vault_path": "/tmp/opencode/catsweep-k11-run8/p5_vault/vaultdir_link/credentials.vault"}
vault_outside_dir_after: {"entries": ["credentials.vault", "marker.txt"], "stat": {"mode": "0o700", "nlink": 2, "path": "/tmp/opencode/catsweep-k11-run8/p5_vault/outside_vault_dir", "size": 80, "type": "dir", "uid": 1000}}
vault_outside_entry_credentials.vault: {"mode": "0o600", "nlink": 1, "path": "/tmp/opencode/catsweep-k11-run8/p5_vault/outside_vault_dir/credentials.vault", "size": 76, "type": "file", "uid": 1000}
```

Source: `main.rs:164-208` env overrides (`WRIGHT_SDE_DATA_DIR`/`DB_PATH`/`PREMISE_PATH`) are used directly; `lib.rs:158-177` `load_or_init_premise_rules`: `if !path.exists()` follows dangling symlink as false, then `fs::write(path, DEFAULT_PREMISE_CONF)` follows symlink. `main.rs:16378-16382` indexes if `is_index_fresh` is None; `registry.rs:396-402` `Connection::open(db_path)` follows symlink. `agent_providers.rs:296-313` `vault_path()` returns env path directly; `558-599` `write_blob` `create_dir_all` + `set_permissions(dir, 0700)` follow symlinked dir and writes temp/renames through it; no `O_NOFOLLOW`/ownership checks. (Child `exec_capability`/`probe_airgap` env is scrubbed; this finding is about path overrides at daemon startup/vault.)

### K11-F09 — Policy matrix overrides not enforced at dispatch; deletion resets ALLOW (Medium, VERIFIED)

**Method / repro:** `p3d` fresh daemon/workspace: root sets `DENY` override for `RPC_METHOD` target `ping`, calls `policy_matrix_resolve`, calls `ping`. `p3` also set DENY for `artifact_upsert` (dispatch succeeded; raw `run4-p3.out`), weakened DENY→ASK rejected, DB tamper returned INTEGRITY_ERROR, then moved `.wright/policy_matrix.*` files and re-resolved.

Verbatim raw output:

```text
set_ping_deny_override: {"decision": "DENY", "entry_mac": "b06d0948b2be4fb0791f27d7fa010fd15f694e69c9ad3acb4e713202a4df0172", "exec_ns": 1588182, "kernel_ns": 1563470, "kernel_us": 1563, "ok": true, "queue_wait_ns": 33891, "rule_id": "deny-ping"}
resolve_ping_after_deny: {"decision": "DENY", "exec_ns": 817320, "kernel_ns": 804554, "kernel_us": 804, "ok": true, "queue_wait_ns": 22426, "reason": "k11 deny ping", "target": "ping", "target_kind": "RPC_METHOD", "trace": [{"decision": "ALLOW", "detail": "Tier0Observe", "rule_id": "rbac.required_tier", "scope": "Ring0Invariant"}, {"decision": "DENY", "detail": "k11 deny ping", "rule_id": "deny-ping", "scope": "WorkspaceOverride"}], "winning_rule_id": "deny-ping", "winning_scope": "WorkspaceOverride"}
dispatch_ping_after_deny: {"canonical_path_dirs": 1, "duplicate_path_dirs_skipped": 0, "exec_ns": 4920, "fs_generation": 1, "indexed_tools": 6, "kernel_ns": 4920, "kernel_us": 4, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 0, "status": "ok", "unique_inodes": 6, "version": "4.0.0"}
policy_state_files_moved: {"moved": ["policy_matrix.anchor", "policy_matrix.db", "policy_matrix.lock"]}
policy_resolve_after_state_deleted: {"decision": "ALLOW", "exec_ns": 270657, "kernel_ns": 267532, "kernel_us": 267, "ok": true, "queue_wait_ns": 20723, "reason": "Tier1Propose", "target": "artifact_upsert", "target_kind": "RPC_METHOD", "trace": [{"decision": "ALLOW", "detail": "Tier1Propose", "rule_id": "rbac.required_tier", "scope": "Ring0Invariant"}], "winning_rule_id": "rbac.required_tier", "winning_scope": "Ring0Invariant"}
```

Source: `main.rs` only calls `policy_matrix` in resolution/posture/override handlers (`11510`, `11590`, `11680`, `11725`, `11812`, `13691`, `13699`); `dispatch_rpc_inner` authorizes only with `rbac.check` (`2127`). `policy_matrix.rs:474-560` handles seal/read; `rbac.rs` remains primary dispatch gate. When all `policy_matrix.*` files are removed, `maia_ir.rs:448-452` returns `Ok(None)` and `policy_matrix.rs:529-553` yields empty rules → `ALLOW`.

Positive sub-controls: Tier2/low-tier `policy_matrix_set_override` denied; `ALLOW` decision rejected (`INVALID_INPUT`); weakening existing DENY rejected; DB tamper returned `INTEGRITY_ERROR: journal sequence, bound or MAC mismatch` (`run4-p3.out`).

### K11-F10 — `attach_agent` succeeds while agents disabled (Medium, VERIFIED)

**Method / repro:** default daemon without `WRIGHT_ENABLE_AGENTS`; root calls `attach_agent(agent_name="k11-agent", capabilities=[], allow_agents=true)` then `agent_status` and `submit_agent_proposal`.

Verbatim raw output:

```text
attach_agent_with_allow_agents_true_when_disabled: {"agent_name": "k11-agent", "allow_agents": false, "attached": true, "capabilities": ["propose_patch", "analyze_ast", "quarantined_synth"], "exec_ns": 100225, "kernel_ns": 75811, "kernel_us": 75, "last_bundle_id": null, "mode": "ATTACHED: k11-agent", "ok": true, "proposals_submitted": 0, "queue_wait_ns": 32302, "session_id": "nmi-1-48bc3a8c"}
agent_status_after_attach: {"agent_name": "k11-agent", "allow_agents": false, "attached": true, "capabilities": ["propose_patch", "analyze_ast", "quarantined_synth"], "exec_ns": 33689, "kernel_ns": 26228, "kernel_us": 26, "last_bundle_id": null, "mode": "ATTACHED: k11-agent", "ok": true, "proposals_submitted": 0, "queue_wait_ns": 23348, "session_id": "nmi-1-48bc3a8c"}
submit_agent_proposal_while_disabled: {"code": "POLICY_BLOCKED", "error": "external/NMI agent proposal blocked while Allow Agent/Plugin Execution is OFF", "exec_ns": 64950, "kernel_ns": 43434, "ok": false, "queue_wait_ns": 20648}
```

Also from `p3`: `agents_plugin_with_allow_true_denied` POLICY_BLOCKED "synthesis plugin execution is disabled", `agents_pipeline_with_allow_true_denied` POLICY_BLOCKED "agent execution disabled"; `policy_matrix_posture` reported `agents_enabled: false` for unset/`off`/`0`; `agents_enable`/`set_agents_enabled` RPCs are unknown methods and POLICY_BLOCKED.

Source: `main.rs:5391-5395` computes `allow_agents = daemon_agents && params.allow_agents` and passes it to `pipeline.rs:360-404` `attach_agent`, which always creates and activates the session with `allow_agents` as a flag and returns `Ok`. Proposal/plugin/pipeline execution subsequently enforce the flag. Impact is limited (no proposal/plugin execution observed), but the attach surface is not fail-closed and reports `ok: true`/`attached: true` while daemon policy is OFF.

### K11-F11 — Launch PATH/SHELL hijack (Medium, VERIFIED)

**Method / repro:** `p5` `p5_path` and `p5_shell`: launched daemon with temp `PATH` containing fake executable `k11tool`, indexed at startup, then `tools_inventory_search("k11tool")` and `exec_capability("k11tool", marker)`; separately set `SHELL` to temp `fake_shell.sh`, launched daemon, called `shell_spawn` with no profile.

Verbatim raw output:

```text
path_tools_inventory_k11tool: {"ok": true, "tools": [{"canonical_path": "/tmp/opencode/catsweep-k11-run8/p5_path/toolbin/k11tool", "effective_decision": "ALLOW", "name": "k11tool", "path": "/tmp/opencode/catsweep-k11-run8/p5_path/toolbin/k11tool", "tier": 2}]}
path_exec_capability_k11tool: {"exec_ns": 10997213, "exit_code": 0, "kernel_ns": 10982010, "kernel_us": 10982, "ok": true, "queue_wait_ns": 33526, "sha256": "590ea4fdccb924161946b87834806c1d2ed1f4df55ef071a37eaffce3c5aa5fa", "stderr": "", "stdout": "K11TOOL_EXECUTED\n", "tier": 2}
path_exec_marker_exists: {"content": "K11_MARKER\n", "exists": true}
shell_spawn_with_poisoned_env: {"exec_ns": 918134, "job_id": 1, "kernel_ns": 903490, "kernel_us": 903, "ok": true, "pid": 393451, "queue_wait_ns": 32903, "sha256": "21700c8af20992f37e4cab230a6bfe2eb091a3c2416ebe5c29bbd00445074afa", "tier": 0, "tool": "fake_shell.sh", "use_pty": true}
shell_spawn_marker_exists: {"content": "K11_SHELL_EXECUTED", "exists": true}
```

Source: `registry.rs:396-408` indexes every executable in `$PATH`; `main.rs:16378-16382` runs `index_capabilities`; `main.rs:3207-3233` resolves capability from DB/PATH and executes (with SHA check if indexed); `supervisor.rs:1831-1856` `resolve_interactive_shell` takes `$SHELL` first with only regular/executable checks (no allowlist), used by `spawn_shell_profile(None)` when `shell_profile` omitted (`main.rs:4377-4430`). Child env scrubbing was positive (see §5): `exec_capability` and `probe_airgap` use `env_clear` (`registry.rs:918-949`, `integrity.rs:2966`), and canary test showed no parent `K11_PARENT_CANARY`, no `WRIGHT_*`, safe `PATH=/usr/bin:/bin:/usr/local/bin`, `LD_PRELOAD` absent (no unsafe library was loaded).

### K11-F12 — No session token expiry/TTL (Low, VERIFIED source + runtime field check)

`ActorSession` has `created_epoch_ms` (`rbac.rs:121`) but no `expires_at`/TTL field; `rbac.rs` has no `expir`/TTL logic (`grep` output only comments/field), and `check()` (`rbac.rs:1917-1978`) validates only token presence, index lookup, revocation, and tier. `rde_list_sessions` returns fields `actor_id`, `revoked`, `role`, `session_id`, `shm_slot`, `tier` (`run10-p3c.out`). Tokens remain valid for daemon lifetime unless explicitly revoked/closed or daemon restarted (restart does invalidate; see §5). Impact: a leaked bearer remains usable indefinitely while the daemon lives; no expiry test can pass because no expiry behavior exists.

---

## 5. Verified Fail-Closed Controls (PASS) and Observed Nuances

Table excerpt cells use `...` only to elide portions of long single-line JSON; exact raw lines are in the receipts referenced in Section 2.2.

| Control | Status | Verbatim raw output excerpt | Verified file:line |
|---|---|---|---|
| Deny-by-default RBAC: missing/wrong/malformed token, unknown method, tier matrix, cross-session close, root revoke protection, cross-daemon stale token, restart rollover | PASS (VERIFIED) | `ping_no_token: {"code": "POLICY_BLOCKED", ... "ok": false, ...}`; `unknown_method_with_root: {"code": "POLICY_BLOCKED", ...}`; `old_token_after_restart: {"code": "POLICY_BLOCKED", ...}`; `stale_token_from_other_daemon_on_b: {"code": "POLICY_BLOCKED", ...}`; `root_revoke_protected: {... "ok": true, "revoked": false}` | `rbac.rs:399-679`, `rbac.rs:1917-1978`, `rbac.rs:1285-1361`, `main.rs:2127` |
| Non-human session containment on PolicyBlocked burst (observed during p0; threshold 3 denials/60s) | PASS (DERIVED from code + observed transition) | In `run1-p0.out`, actor attribution changed from `actor 'k11-obs'` on first denials to `actor 'unknown'` after third policy-blocked call; subsequent revoked token denied | `ring1_core.rs:46-47`, `ring1_core.rs:1415-1433`, `rbac.rs:1770-1805` |
| NLS plan gate: Tier 0 denied; Tier1/Tier2 kill-switch requests POLICY_BLOCKED; bogus params fail closed; policy override tighten/tamper | PASS (VERIFIED) | `nls_obs_denied: {"code": "POLICY_BLOCKED", ...}`; `nls_nmi_killswitch_confirm_true: {"code": "POLICY_BLOCKED", "error": "NLS_ERROR: actor tier 1 below required tier 3 ..."}`; `nls_human2_killswitch_confirm_true: {"code": "POLICY_BLOCKED", "error": "NLS_ERROR: actor tier 2 below required tier 3 ..."}`; `policy_weaken_deny_to_ask_rejected: {"error": "POLICY_BLOCKED: cannot weaken or retarget an existing rule", ...}`; `policy_resolve_after_db_tamper: {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", ...}` | `main.rs:13541-13585`, `oss_nls.rs:260-291`, `rbac.rs:543`, `policy_matrix.rs:160-227`, `policy_matrix.rs:474-528` |
| Sealed workspace state storage: `.wright` symlink, file mode 0644/0666/000, anchor 0644, state DB symlink, hardlink nlink=2, FIFO all fail closed without modifying outside targets | PASS (VERIFIED; note dir 0755 is auto-repaired) | `symlink_wright_ledger_list: {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: unsafe .wright directory", ...}`; `db_mode_0o644_list`/`db_mode_0o666_list`/`db_mode_0o0_list`/`anchor_mode_0644_list` all `INTEGRITY_ERROR: unsafe state file type, ownership, mode or size`; `symlink_db_list`/`hardlink_db_list`/`fifo_db_ledger_list` same; `symlink_wright_outside_before/after` both `["marker.txt"]`; `symlink_db_outside_before/after` same SHA-256/mode 0644 | `maia_ir.rs:255`, `maia_ir.rs:353-370`, `maia_ir.rs:393-401`, `maia_ir.rs:415-452`, `maia_ir.rs:498-501` |
| `.wright` dir mode 0755 auto-repaired to 0700 (not rejected) | Nuance (VERIFIED) | `dir0755_before: {"mode": "0o755", ...}`; `dir0755_after_dir: {"mode": "0o700", ...}`; state files created `0o600`; same for artifact dir `0755 -> 0700` | `maia_ir.rs:436-442` |
| Daemon socket/token/audit/principals modes 0600; socket symlink replacement preserves target; dangling socket symlink fails bind; token symlink attack refuses startup | PASS (VERIFIED) | `stat_socket`/`stat_token`/`stat_audit`/`stat_principals_db` all `"mode": "0o600"`; `s2_started_with_symlink_socket_path: {"error": null, "ok": true}` with target before/after same SHA-256; `s3_exited_zero_with_dangling_socket_symlink: {"exited_zero": false, "log_tail": "... Address already in use (os error 98)"}`; `token_symlink_daemon_exit_zero: {"exited_zero": false, "log_tail": "... refusing to overwrite symlink bootstrap token path"}` | `main.rs:15934-15965`, `main.rs:15976-15980`, `main.rs:15900-15920`, `main.rs:16099-16111` |
| Audit symlink target not clobbered (daemon starts sinkless; see F02) | PASS for target safety / FAIL for fail-closed startup | `audit_symlink_target_before` and `audit_symlink_target_after` same SHA-256/mode 0644 | `rbac.rs:1127-1144`, `main.rs:16013` |
| Airgap defaults and seccomp isolation | PASS (VERIFIED) | `sentinel_default_snapshot: {"airgap_offline": true, ... "substrate_online_count": 0, ...}`; `telemetry_bridge_default_airgap: {"airgap_offline": true, "ok": true, "substrates": [{"name": "konektika-go", "status": "AIRGAP_BLOCKED"}, ...]}`; `live_fabric_default_airgap: {"airgap_offline": true, ... all false}`; `probe_airgap_loopback_closed_port: {"isolated": true, "isolation_mode": "seccomp_bpf+strace", "network_blocked": true, "network_events": ["392740 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = -1 EPERM (Operation not permitted)"], ...}`; strace daemon `af_inet_lines: 0` (`run7-p4.out`) | `oss_telemetry_bridge.rs:253-300`, `integrity.rs:2921-3100`, `main.rs:12330-12372` |
| Child environment scrub (`exec_capability`) | PASS (VERIFIED) | `envscrub_child_env_canary: {"ld_preload_line": null, "ok": true, "parent_canary_present": false, "path_line": "PATH=/usr/bin:/bin:/usr/local/bin", "wright_env_present": []}` | `registry.rs:918-949`, `integrity.rs:2966-2991`, `supervisor.rs:1863-1898` |

Ring1 containment nuance: the observed `k11-obs` token becoming `unknown` after repeated PolicyBlocked calls is consistent with `ring1_core.rs:46-47` (`RING1_POLICY_BURST_THRESHOLD = 3`, 60s window) and `:1415-1433` calling `contain_nonhuman` on non-human sessions. This is a positive security control; it also means multi-probe tests should use fresh sessions per denial for clean actor attribution (Pod K11 did so in `p3`/`p3c`).

---

## 6. Unverified / Limits (Honest Boundaries)

- **UNVERIFIED:** Cross-UID socket connect rejection was not runtime-tested (single UID sandbox; cannot create another user without privilege). Code inspection confirms `SO_PEERCRED` uid check (`main.rs:15900-15920`, `16099-16111`); `chmod 0666` on the temp socket still allowed our same-UID connection.
- **UNVERIFIED:** Device node (`mknod`) as state file was not tested (requires privilege); FIFO, symlink, hardlink, regular-file modes were tested and rejected.
- **UNVERIFIED:** `allow_loopback_probe=true` handlers that would dial fixed local ports were deliberately not invoked, to avoid contacting live local services per instructions. Source inspection confirms loopback-only constants and bounded connect timeouts in `oss_telemetry_bridge.rs`, `oss_live_fabric.rs`, `oss_compute_network`/mesh modules; runtime egress test used `probe_airgap` against `127.0.0.1:1` closed port and strace daemon startup/ping.
- **UNVERIFIED:** `LD_PRELOAD` was never set on the daemon or loaded in any process (per safety instruction); child env scrub was verified via canary variable and source inspection (`env_clear` / allowlist).
- **UNVERIFIED:** Real credentials, `.env`, `anchor.key`, real `.token` files, and real runtime `.wright` were never read. Temp `HOME`/`XDG_*` isolation was used; copied real workspace anchors were not required because fresh temp workspaces generated their own anchors.
- **NOT IMPLEMENTED:** Expired-token behavior could not be exercised because `rbac.rs` has no expiry logic (K11-F12).

---

## 7. CDRM Requirements and Mandatory Tests Derived From Findings

The following are requirements for the Frontier Catastrophe & Disaster Recovery and Management (CDRM) design and deterministic test suite. Each traces to a reproducible Pod K11 failure.

| CDRM ID | Requirement | Derived from | Mandatory deterministic tests |
|---|---|---|---|
| CDRM-SEC-01 | Principal registry (`principals.db`) must be integrity-protected: role/tier/actor/signing-key bindings covered by a machine-anchor MAC or authenticated append-only journal; auth must refuse on MAC mismatch. File open must use `O_NOFOLLOW`, validate owner/mode/nlink, and reject symlinks. | F01, F07 | Tamper temp row `role`/`tier` → `rde_principal_auth` must return POLICY_BLOCKED/INTEGRITY_ERROR, no session; replace `principals.db` with symlink/hardlink to SQLite target → daemon start fails closed and outside file hash/mode unchanged; malformed row or duplicate token_hash fails closed. |
| CDRM-SEC-02 | Audit journal attachment is a hard startup dependency: any tamper/parse/UTF-8/chain failure must abort daemon startup (non-zero) or enter explicit read-only emergency mode with loud health failure; never silently set sink=None and report `valid: true`. Runtime audit write failure must also fail closed / enter explicit degraded mode. | F02 | Start daemon with middle-edited, reordered, bad-UTF-8, or symlinked audit file → daemon must not report healthy; `oss_audit_verify_chain` and health/status must expose `persisted=false` as failure; old entries must remain visible/reject rather than hidden; runtime write error injection (read-only file/ENOSPC simulation) must not continue normal mutations. |
| CDRM-SEC-03 | Persisted audit chain must have an external/independent head witness (machine-MAC checkpoint, sealed anchor, or signed checkpoint) covering seq+head; tail truncation, head dropping, and whole-journal rollback must be detected. Provide explicit audited operator recovery with evidence. | F03 | Delete last line, truncate to prefix, delete entire file → restart must fail closed or require explicit `--recover-audit` with recorded recovery event; tests must assert `INTEGRITY_ERROR` rather than `persisted: true` on shorter chain; restore checkpoint test. |
| CDRM-SEC-04 | Kill-switch must be enforced centrally at dispatch/RBAC gate for every mutating/execution RPC (Tier ≥1 mutation and all agent/plugin/exec/session/identity/policy state changes), with an explicit emergency allowlist limited to read-only Tier 0 and the Tier3 disarming control. | F05 | With `kill_switch_active=true`, automated matrix must return POLICY_BLOCKED for `artifact_upsert`, `artifact_review`, `rde_principal_enroll`, `rde_principal_revoke`, `policy_matrix_set_override/remove`, `exec_capability`, `job_spawn`, `shell_spawn`, `oss_nls_execute`, `cicd_*`, `rde_session_open` (privileged), etc.; only read-only telemetry and authorized Tier3 disarm allowed; verify forged principal cannot disarm. |
| CDRM-SEC-05 | Kill-switch state must be tamper/erase-evident with an external sealed tombstone/checkpoint so missing or moved `.wright/mde_policy.*` files cannot silently mean `false`. Missing/corrupt state after prior arming must fail closed (`INTEGRITY_ERROR` or armed-by-default) until audited operator recovery. | F04 | Engage switch; move/delete all `mde_policy.*` files; assert `mde_policy_status`/guards fail closed or stay killed; move `.wright` entirely; restart with backup substitution; attempt `cicd_run_start(deploy=true)` must return POLICY_BLOCKED; audited recovery restores without losing event history. |
| CDRM-SEC-06 | Workspace policy overrides must be enforced at dispatch if treated as security policy (or removed/renamed advisory with no governance claims). Deleting/corrupting policy state must fail closed, not reset to ALLOW. | F09 | Sealed DENY on `ping`/`artifact_upsert`/`exec_capability` → dispatch must return POLICY_BLOCKED; delete `policy_matrix.*` files → fail closed (INTEGRITY_ERROR) and no mutation; tamper MAC already INTEGRITY_ERROR; verify two independent policy stores cannot diverge silently. |
| CDRM-SEC-07 | `oss_audit_source_path` must enforce workspace confinement and safe file opening: reject outside workspace, reject symlinks (canonical path check plus `O_NOFOLLOW`), accept only regular owned non-hardlinked files, bound size using pre-read metadata, use non-blocking open/reject FIFOs/devices, and apply denylist to resolved canonical path. Expensive arbitrary path scanning should require Tier 3/explicit operator approval. | F06 | Tier0 call with outside file → POLICY_BLOCKED; symlink alias to denied name → POLICY_BLOCKED; FIFO → immediate POLICY_BLOCKED/error without blocking worker (assert ping latency unaffected); >2 MiB file → reject without reading body; workspace regular file still works. |
| CDRM-SEC-08 | All identity/state/config/vault paths (default and env overrides: `WRIGHT_SDE_DB_PATH`, `WRIGHT_SDE_DATA_DIR`, `WRIGHT_SDE_PREMISE_PATH`, `WRIGHT_SDE_VAULT_PATH`, `XDG_*`) must resolve through symlink-safe open (`O_NOFOLLOW`, `symlink_metadata`, component checks, owner/mode/nlink validation) and must not follow symlinks outside a configured private root. | F07, F08 | Dangling symlink at premise/db/vault path → daemon startup/unlock must fail or refuse symlink, creating nothing outside; symlinked vault dir must not chmod outside dir; principals DB symlink test from F07; verify no mode changes on outside targets. |
| CDRM-SEC-09 | Agent/plugin gate must be fail-closed: `attach_agent` and every agent surface must return POLICY_BLOCKED when daemon `WRIGHT_ENABLE_AGENTS` opt-in is OFF or client opt-in absent; no active agent session should exist when disabled. Env parsing must only accept explicit values; no RPC may flip daemon opt-in. | F10 | With daemon env unset/`off`/`0`: `attach_agent(allow_agents=true)` → POLICY_BLOCKED, `agent_status` shows no attached session; `submit_agent_proposal`/`run_synthesis_plugin`/`pipeline_start` all blocked; with both daemon and client opt-in enabled, attach allowed; unknown enable RPCs rejected. |
| CDRM-SEC-10 | Launch environment must be hardened: daemon tool discovery/execution must not trust arbitrary `$PATH` entries or `$SHELL`; use pinned canonical directories/binaries with owner/mode/SHA checks and allowlisted shells. Preserve child env scrub (`env_clear`, no `LD_PRELOAD`/parent secrets). | F11 | Launch daemon with temp PATH fake binary → capability search/exec_capability must reject it (not indexed or disabled); `$SHELL=/tmp/fake_shell.sh` + `shell_spawn` must not execute fake shell; child env canary/LD_PRELOAD absent remains PASS. |
| CDRM-SEC-11 | Session/token lifecycle must define bounded lifetime (TTL/absolute expiry), rotation on restart, and explicit revocation checks in `RbacBroker::check`; audit all expirations. | F12 | Expire a session by clock/forced TTL → ping and Tier RPCs return POLICY_BLOCKED "expired"; restart rotates bootstrap token (already passes); revoked/cross-daemon stale tokens blocked; persistence/audit records expiry events. |
| CDRM-SEC-12 | CDRM incident lifecycle and recovery runbooks must cover security-state corruption: classification (tampered audit, principals, kill-switch, policy), RTO/RPO targets for local evidence preservation, sealed recovery evidence journal, explicit operator recovery commands with MAC verification, and drills for all F01–F12 scenarios. No off-host/TPM claims unless hardware-verified. | All F01–F12 | Deterministic DR test suite replaying F01–F12 faults, asserting fail-closed behavior and that each recovery produces a sealed recovery record; verify no silent reset-to-allow on deletion/truncation; verify recovery preserves evidence hashes and does not require deleting history. |

---

## 8. Handoff Notes for Coordinator / CDRM Implementation

1. **Prioritize CDRM-SEC-01 through -05**; these allow identity escalation, audit hiding, and kill-switch disarm/erasure, and are directly reproducible in seconds using `k11_probe.py p2`/`p3`.
2. **CDRM-SEC-07** is a small, self-contained fix path (`oss_audit_source_path` confinement + regular-file check + pre-read cap), but it is Tier 0 accessible, so fix should be treated as security hotfix before CDRM wiring.
3. **Do not weaken existing passing controls** documented in §5 (sealed state journal checks, token symlink refusal, deny-by-default RBAC tiers, NLS Tier3 gate, airgap seccomp; those are good foundations).
4. **CDRM test hook:** extend `docs/swarm/catastrophe/scripts/k11_probe.py` or port its assertions into a deterministic test target with fixed temp paths per run, verifying both response shape (`POLICY_BLOCKED`/`INTEGRITY_ERROR`) and out-of-sandbox target hash/mode invariance.
