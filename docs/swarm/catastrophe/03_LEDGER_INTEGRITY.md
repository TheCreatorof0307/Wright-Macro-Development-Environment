---
title: "Pod K3 — Ledger, Replay and Audit Integrity Catastrophe Report"
status: active
pod: "K3"
date: "2026-12-17"
operator: "M"
repo: "wright-sde"
binary: "/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"
binary_sha256: "ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8"
scope: "Flight recorder, OSS kinematics, artifacts, OSS fleet, operator model, CI/CD ledger, RDE/RBAC sessions, principals registry, persisted RBAC audit journal"
---

# Pod K3 — Ledger, Replay and Audit Integrity Sweep

## 1. Verdict

**Overall:** The shared sealed-journal family (`sealed::Signer` / `sealed::Guard` in
`crates/wright-kerneld/src/maia_ir.rs` with `flight_recorder::journal`) is strong and
fail-closed. Across more than 80 independent tamper attempts on temp workspaces, every
inside-ledger mutation (field/MAC edit, middle/tail row deletion, duplicate/reorder seq,
truncation, anchor flip/removal, permission change, hardlink, symlink, `.wright` directory
symlink, extra schema object, oversize file, cross-workspace transplant) was rejected with
`INTEGRITY_ERROR`, and the daemon remained responsive to `ping` in every case. Legacy
`rb_<16 lowercase hex>` rollback tokens replay correctly against the existing repository ledger
read-only under a temp daemon using the pre-existing machine key directory (absolute path
intentionally omitted); SHA-256, mtime and size of the ledger files were unchanged before and
after.

**However, the sweep found 8 confirmed gaps outside the sealed-journal core (3 High, 3 Medium,
2 Low):**

1. **K3-01 (High):** `principals.db` is unsigned SQLite. A direct SQLite edit un-revokes a
   revoked principal and escalates a `NmiWorker` Tier 1 principal to `HumanOperator` Tier 3;
   `rde_principal_auth` reloads the edited DB and issues an elevated session that passes a
   Tier 3 RPC.
2. **K3-02 (High):** Daemon startup ignores `attach_audit_log_path` failure
   (`let _ =`). A one-byte tamper in `<sock>.audit.jsonl` is silently ignored on restart: the
   daemon runs with an in-memory-only chain, reports `chain_valid: true`, stops appending to
   the persisted file, and can sign a checkpoint over the reset chain.
3. **K3-03 (High):** The persisted audit JSONL has no external anchor/head file. Clean deletion
   of the tail line or truncation of the whole file is accepted on restart; audit history is
   silently lost and sequence numbers restart.
4. **K3-04 (Medium):** Mutation/ledger split-brain. With a corrupted
   `oss_kinematics.db`, `oss_workspace_evolve` persists an operator-model evolution and
   returns `ok: true` with only an advisory `ledger_error`; `oss_kinematic_rebalance`
   likewise returns `ok: true` plus `ledger_error`.
5. **K3-05 (Medium):** `cicd.db` run/release rows are unauthenticated SQLite rows.
   Direct edits to `cicd_runs.status`, `artifacts_count`, `bundle_hash` (and fields the
   list query reads without cross-check, including `premise_passed`) are returned with
   `ok: true` by `cicd_list_runs`; direct `cicd_releases.bundle_hash` tamper is likewise
   returned with `ok: true` by `cicd_list_releases` (release status is recomputed from the
   `releases/current` symlink). `cicd_verify_release` does catch a release `bundle_hash`
   mismatch (partial control).
6. **K3-06 (Medium):** `flight_replay_run` does not reject a stale or mismatched
   `expected_bundle_blake3`; it returns `ok: true`, `chain_valid: true`,
   `bit_exact_match: false`. A client checking only `ok` accepts a stale replay.
7. **K3-07 (Medium):** No session expiry/TTL exists in RBAC. `ActorSession` has no expiry
   field and `RbacBroker::check` performs no time check; a stolen bearer token remains valid
   until close/revoke or daemon restart. Restart invalidation was verified.
8. **K3-08 (Low):** Error-shape inconsistency: flight and artifact integrity failures omit
   structured `code`/`status` fields, while kinematics/fleet/operator return them.

The pod made **no source edits**, used only per-run temp sandboxes (`<temp-sandbox>/catsweep-k3-*`) and the
existing built binary, never printed token/secret/key contents, and did not touch the repo
`.wright` contents (verified by SHA-256/mtime/size comparison for the read-only real ledger
check).

---

## 2. Method and Environment

### 2.1 Binaries and build identity

- Kernel binary: `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld`
  (built 2026-12-17 17:36:43 +0800, SHA-256
  `ffe074c938418178198379d98f13c7d2440816164381a5c2285c368e2f3a3fb8`, reports
  `Wright Kernel CLI v4.0.0`).
- Source line references are against the working tree at HEAD
  `ebbb31a477050ea430bc6bd4d83b9987606b78a6` (dirty working tree with parallel pod edits;
  kernel binary was built after the cited `main.rs`, `rbac.rs` and `oss_kinematics.rs`
  timestamps).

### 2.2 Sandbox harness

- All daemons ran as temp instances under `<temp-sandbox>/catsweep-k3-*` with temp workspace,
  `HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR`, `--socket <temp>/run/k.sock` and
  `--db <temp>/capabilities.db`; no real runtime socket or repo `.wright` writes.
- RPC wire format: 4-byte big-endian length + MessagePack map (`method`, `params`,
  `session_token` read from temp `<sock>.token`, never printed). Validated with
  `ping` (`reading 4.0.0`) and `rde_list_sessions`.
- Token/secret redaction: harness prints `session_token`, `principal_secret`,
  `shm_mac_key` only as `<redacted>[len=N]`.
- Real-key mode was used **only** for `k3_probe_kinematics.py` to read the repository's existing
  ledger through a temp daemon whose `HOME`/`XDG_DATA_HOME` pointed at the operator's live data
  directory (absolute path intentionally omitted; do not commit or reuse it), and to test a
  copied real ledger in a temp workspace. Key file contents were never read or printed; real
  `.wright/oss_kinematics.*` SHA-256/mtime/size were identical before and after. Committed probe
  commands must use a synthetic trust root with a newly generated or copied synthetic
  `anchor.key` under temp `HOME`/`XDG_DATA_HOME`; never point `HOME`/`XDG_*` at the operator's
  live HOME/anchor path.
- Scripts (all under `docs/swarm/catastrophe/scripts/`):
  - `k3_rpc.py` — sandbox `Kernel` launcher, RPC client, restart/recovery helper.
  - `k3_probe_flight.py` — flight recorder clean/checkpoint/determinism/tamper/transplant suite.
  - `k3_probe_kinematics.py` — kinematics tamper suite, split-brain probe, real repo
    read-only replay, real-copy transplant.
  - `k3_probe_state.py` — artifacts / fleet / operator model / RDE+RBAC / principals DB
    tamper, plus persisted audit-log tamper/truncation (`state` and `audit` modes).
  - `k3_probe_extra.py` — replay determinism, operator transplant, real CI run plus
    `cicd.db` direct-SQLite tamper, session ownership.
  - `k3_probe_recovery.py` — anchor restore recovery, deterministic anchor MAC, old token
    replay across daemon restart.
  - `k3_probe_gaps.py` — sealed-file attack matrix on artifacts/fleet/operator and audit
    tamper-to-checkpoint path.
- Sandbox paths in raw receipt excerpts later in this report are normalized to
  `<temp-sandbox>` placeholders; all other receipt bytes are unchanged. Absolute host
  HOME/anchor paths are intentionally omitted.

### 2.3 Limitations and epistemic labels

- **VERIFIED:** directly observed in command output or read from source during this session.
- **DERIVED:** reasoned from VERIFIED facts (stated as such).
- **HYPOTHESIS / UNVERIFIED:** not used for findings below.
- This pod made no builds and ran no Rust unit tests. No QEMU/firmware deployment was
  executed (it spawns QEMU); the adapt-firmware split-brain observation is from source
  reading and marked accordingly. UI rendering/panel behavior and the real runtime `:8767`
  daemon were not exercised; all runtime results are from temp kerneld instances.

---

## 3. Findings Register

| ID | Severity | Status | Surface | Finding | Verified source location | Repro command |
|---|---|---|---|---|---|---|
| K3-01 | High | VERIFIED | RBAC principals persistence (`principals.db`) | Unsigned SQLite; direct edit un-revokes and escalates `NmiWorker` Tier 1 to `HumanOperator` Tier 3; auth mints elevated session that passes Tier 3 RPC | `crates/wright-kerneld/src/rbac.rs:786-862`, `969-1015`, `1028-1050`; `crates/wright-kerneld/src/main.rs:607-621` | `python3 docs/swarm/catastrophe/scripts/k3_probe_state.py state` |
| K3-02 | High | VERIFIED | RBAC persisted audit journal startup | `attach_audit_log_path` error ignored at startup; tampered JSONL silently bypassed, daemon runs in-memory only, reports chain valid, stops appending, signs reset-chain checkpoint | `crates/wright-kerneld/src/main.rs:16013`, `2609-2630`, `9471-9505`; `crates/wright-kerneld/src/rbac.rs:1115-1181` | `python3 docs/swarm/catastrophe/scripts/k3_probe_state.py audit`; `python3 docs/swarm/catastrophe/scripts/k3_probe_gaps.py` |
| K3-03 | High | VERIFIED | RBAC persisted audit journal at-rest truncation | No external anchor/head; clean tail-line removal or zero truncation accepted on restart; history silently lost and sequence restarts | `crates/wright-kerneld/src/rbac.rs:1115-1181`; `crates/wright-kerneld/src/main.rs:16013` | `python3 docs/swarm/catastrophe/scripts/k3_probe_state.py audit` |
| K3-04 | Medium | VERIFIED | Kinematics ledger sealing vs state mutation | Corrupted `oss_kinematics.db` yields `ok: true` plus advisory `ledger_error`; `oss_workspace_evolve` persists evolution in operator model while ledger rejects | `crates/wright-kerneld/src/main.rs:13948-13991`, `14000-14050`, `14051-14088`; `crates/wright-kerneld/src/oss_kinematics.rs:684-718` | `python3 docs/swarm/catastrophe/scripts/k3_probe_state.py state`; `python3 docs/swarm/catastrophe/scripts/k3_probe_kinematics.py` |
| K3-05 | Medium | VERIFIED | CI/CD workspace ledger (`cicd.db`) | Runs/releases rows unauthenticated; direct SQLite edits returned `ok: true` by list RPCs; `cicd_verify_release` catches release `bundle_hash` mismatch only | `crates/wright-kerneld/src/cicd.rs:1119-1175`, `1382-1423`, `1425-1471`; `crates/wright-kerneld/src/main.rs:7128-7165` | `python3 docs/swarm/catastrophe/scripts/k3_probe_extra.py` |
| K3-06 | Medium | VERIFIED | Flight recorder replay verdict | Stale/mismatched `expected_bundle_blake3` returns `ok: true`, `chain_valid: true`, `bit_exact_match: false`; not rejected | `crates/wright-kerneld/src/flight_recorder.rs:286-311`; `crates/wright-kerneld/src/main.rs:9589-9614` | `python3 docs/swarm/catastrophe/scripts/k3_probe_flight.py` |
| K3-07 | Medium | VERIFIED (source+behavior) | RBAC session lifetime | No expiry/TTL fields or checks; token valid until close/revoke/restart; restart invalidation confirmed | `crates/wright-kerneld/src/rbac.rs:111-130`, `1917-1977` | `python3 docs/swarm/catastrophe/scripts/k3_probe_recovery.py` |
| K3-08 | Low | VERIFIED | RPC error contract | Flight/artifact integrity errors omit structured `code`/`status`; fleet/kinematics/operator include them | `crates/wright-kerneld/src/main.rs:9615-9618`, `11365-11368`, `11457-11460` | `python3 docs/swarm/catastrophe/scripts/k3_probe_flight.py`; `k3_probe_state.py state` |

---

## 4. Detailed Findings and Raw Receipts

### K3-01 — `principals.db` is unsigned; direct SQLite edit un-revokes and escalates principals

**Class:** Auth/RBAC persistent state tampering (not detected by design).
**Severity:** High.

**Observed sequence (temp daemon, temp `principals.db`):**
1. Enrolled principal `prn_a54bd7c091c3b708` (`p-worker`, `NmiWorker`, tier 1) with
   `rde_principal_enroll`; authenticated with `rde_principal_auth`; then revoked with
   `rde_principal_revoke`. The revoked principal immediately failed auth and its live session
   was rejected.
2. Opened temp `principals.db` directly with Python `sqlite3`; schema columns observed:
   `principal_id, actor_id, role, tier, token_hash, signing_key_hex, key_fingerprint, revoked, created_epoch_ms`
   (no MAC/anchor column or row).
3. Executed `UPDATE enrolled_principals SET revoked=0 WHERE principal_id=?`; re-authenticated
   with the original `principal_secret` -> `ok: true`, new Tier 1 session.
4. Executed `UPDATE enrolled_principals SET role='HumanOperator', tier=3 WHERE principal_id=?`;
   re-authenticated -> `ok: true`, `role: HumanOperator`, `tier: 3`; called Tier 3
   `rde_principal_list` with the new session -> `ok: true`.

**Verbatim raw output excerpts (token values redacted by harness):**

```text
[rbac.principal_revoke] {"exec_ns": 771517, "kernel_ns": 758210, "kernel_us": 758, "ok": true, "principal_id": "prn_a54bd7c091c3b708", "queue_wait_ns": 20801, "revoked_sessions": 1}
[rbac.principal_auth_after_revoke] {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: invalid or revoked principal_secret", "exec_ns": 543637, "kernel_ns": 540802, "kernel_us": 540, "ok": false, "queue_wait_ns": 26238, "status": "POLICY_BLOCKED"}
[rbac.principals_db_exists] True size 16384
[rbac.principals_db_columns] ['principal_id', 'actor_id', 'role', 'tier', 'token_hash', 'signing_key_hex', 'key_fingerprint', 'revoked', 'created_epoch_ms']
[rbac.tampered_db_unrevoked_auth] {"actor_id": "p-worker", "exec_ns": 778334, "kernel_ns": 774316, "key_fingerprint": "ed89d616ecd41e25436adecf6593f1d0cba1e88858707ec5acd7bf205afecf30", "ok": true, "queue_wait_ns": 26292, "role": "NmiWorker", "root_authority_id": "prn_a54bd7c091c3b708", "session_id": "6d1861aac233e36a4a84faaea0058c07", "session_token": "<redacted>[len=64]", "tier": 1}
[rbac.tampered_db_escalated_auth] {"actor_id": "p-worker", "exec_ns": 529865, "kernel_ns": 526948, "kernel_us": 526, "key_fingerprint": "ed89d616ecd41e25436adecf6593f1d0cba1e88858707ec5acd7bf205afecf30", "ok": true, "queue_wait_ns": 20318, "role": "HumanOperator", "root_authority_id": "prn_a54bd7c091c3b708", "session_id": "e7ae486d4c3ecf7fad55457829cba31e", "session_token": "<redacted>[len=64]", "tier": 3}
[rbac.tampered_db_escalated_tier3_rpc] {"exec_ns": 548392, "kernel_ns": 545948, "kernel_us": 545, "ok": true, "principals": [{"actor_id": "p-worker", "created_epoch_ms": 1797501321798, "key_fingerprint": "ed89d616ecd41e25436adecf6593f1d0cba1e88858707ec5acd7bf205afecf30", "principal_id": "prn_a54bd7c091c3b708", "revoked": false, "role": "HumanOperator", "tier": 3}], "queue_wait_ns": 16386}
```

**Affected code (VERIFIED by read):**

- `crates/wright-kerneld/src/rbac.rs:786-862` — `attach_principals_db_locked` creates/opens
  plain SQLite `enrolled_principals`, loads `role`, `tier`, `revoked` directly with no MAC or
  external anchor.
- `crates/wright-kerneld/src/rbac.rs:982-984` — `authenticate_principal` calls
  `let _ = self.attach_principals_db_locked(p);` on every auth, so on-disk edits are trusted
  immediately and hydration errors are also ignored.
- `crates/wright-kerneld/src/rbac.rs:1035-1050` — `revoke_principal_detailed` updates only the
  plain SQLite `revoked` flag; no authenticated sealing prevents rollback of that flag.
- `crates/wright-kerneld/src/main.rs:607-621` — `principals.db` path and ignored attach
  result (`let _ = rbac.attach_principals_db(&principals_path);`).

**Impact:** A same-UID local attacker (or any process that can write the state directory,
which is the threat model the sealed workspace journals already defend against) can
re-enable revoked principals and grant Tier 3 `HumanOperator` across all privileged RPCs.
Deleting `principals.db` is **DERIVED** to empty the in-memory registry silently because
`attach_principals_db_locked` runs `CREATE TABLE IF NOT EXISTS` and replaces the map.

**CDRM fix direction:** Wrap `principals.db` in the same `sealed` Signer/Guard scheme (or
HMAC authenticated rows plus a signed external anchor keyed to the state path), fail closed
on any mismatch or missing anchor, make `attach_principals_db_locked` errors fatal/returned
to the startup gate, and add revocation/role/tier tamper tests.

---

### K3-02 — Daemon ignores audit journal attach failure; tampered audit log silently bypassed

**Class:** Persistent audit evidence fail-open at startup.
**Severity:** High.

**Observed sequence:**
1. Temp daemon generated 3 audit JSONL lines (`rde_audit_log` calls). Stopped daemon.
2. Flipped one hex character in `entry_hash` of line 2 of `<sock>.audit.jsonl`.
3. Restarted daemon on same temp root/socket. `ping` returned `ok: true`; `rde_audit_log`
   returned `chain_valid: true`; `pq_posture_status` returned `audit_chain_valid: true` with a
   fresh in-memory `audit_seq`.
4. File size remained exactly 1032 bytes after restart and further audited calls — no error
   logged, no append occurred (sink is `None`). `pq_sign_audit_checkpoint` still returned
   `ok: true` with `audit_seq: 2` over the reset chain.

**Verbatim raw output excerpts:**

```text
[audit1.before] exists=True bytes=1032 lines=3
[audit1.restarted_ping] {"ok": true, "status": "ok"}
[audit1.rde_audit_log] {"chain_valid": true, "ok": true, "policy_blocked_total": 0}
[audit1.pq_posture_audit] {"audit_chain_valid": true, "audit_seq": 2, "ok": true}
[audit1.after] bytes=1032 unchanged_after_tamper=True daemon_log_tail=['indexed 8348 capabilities in 1711 ms (Tier0=39, Tier1=29, Tier2=8183, Tier3=198, collisions=85/172, bound=14)', 'using fresh capabilities.db (<300s, 8348 tools)']
```

Gap probe reproduction (same class, plus checkpoint over reset chain):

```text
[gaps_audit.files] run_dir_files=['k.sock', 'k.sock.audit.jsonl', 'k.sock.token'] lines_before=3
[gaps_audit.ping_after_tampered_restart] {"ok": true}
[gaps_audit.audit_log] {"chain_valid": true, "ok": true}
[gaps_audit.sign_checkpoint_on_reset_chain] {"alg": "ML-DSA-65", "audit_seq": 2, "domain": "wright-audit-checkpoint-v1", "ok": true, "public_fingerprint": "dffce7cbd7df265702cdd5a98ab879eb2ce5aeba3ace9778045aec8a831156a4"}
[gaps_audit.file_unchanged] True
```

**Affected code:**

- `crates/wright-kerneld/src/main.rs:16013` —
  `let _ = shared.rbac.attach_audit_log_path(&bootstrap_audit_log_path(sock_path));`
  discards the `io::Result`; the daemon proceeds with `audit_sink = None`.
- `crates/wright-kerneld/src/rbac.rs:1115-1181` — `attach_audit_log_path` correctly verifies
  the JSONL chain and returns `InvalidData` on mismatch, but its caller ignores the error.
- `crates/wright-kerneld/src/main.rs:2609-2630` — `rde_audit_log` reports `chain_valid` from
  the in-memory ring only; no persisted/degraded state is exposed.
- `crates/wright-kerneld/src/main.rs:9471-9505` — `pq_sign_audit_checkpoint` signs the
  in-memory audit head even when the persisted journal was rejected.

**Impact:** Offline tampering or corruption of the persisted audit journal is silently
converted into an in-memory-only audit trail. Operators and compliance checks see a valid
chain and signed checkpoints, while the on-disk evidence is frozen at its tampered state and
history continuity is lost.

**CDRM fix direction:** Propagate attach failure to the startup gate (refuse to start, or
enter an explicit read-only/degraded mode with RPC-visible `audit_persisted=false` and block
privileged mutations until recovery). Never ignore the `Result`; make
`pq_sign_audit_checkpoint` fail closed when `audit_sink.is_none()` or persistence is
degraded; record the attach failure in stderr/log and status.

---

### K3-03 — Persisted audit JSONL has no external anchor; clean truncation accepted

**Class:** Audit journal rollback/truncation at rest.
**Severity:** High.

**Observed sequence:**
1. Temp daemon wrote 4 audit lines (seqs 1..4). Stopped; deleted the last JSONL line;
   restarted. `ping` `ok: true`; one new audited call produced seq 4 again:
   `lines=4 seqs=[1, 2, 3, 4] accepted=True` (the dropped tail was not detected).
2. Separate temp daemon wrote 3 lines; stopped; truncated `<sock>.audit.jsonl` to 0 bytes;
   restarted. `ping` `ok: true`; one new audited call produced `lines=1 seqs=[1]`:
   `old_history_lost=True`.

**Verbatim raw output excerpts:**

```text
[audit2.before] bytes=1376 lines=4 seqs=[1, 2, 3, 4]
[audit2.restarted_ping] {"ok": true}
[audit2.after_tail_drop] lines=4 seqs=[1, 2, 3, 4] accepted=True
[audit3.before] bytes=1032 lines=3
[audit3.restarted_ping] {"ok": true}
[audit3.after_zero_trunc] lines=1 seqs=[1] old_history_lost=True
```

**Affected code:**

- `crates/wright-kerneld/src/rbac.rs:1115-1181` — `attach_audit_log_path` replays only the
  lines present in the JSONL file, starting from `seq = 0` and `head = "0".repeat(64)`;
  there is no external anchor, monotonic checkpoint file, or independent expected head/seq.
- `crates/wright-kerneld/src/main.rs:16013` — startup has no other persisted head check.

**Impact:** Anyone who can truncate or delete lines from `<sock>.audit.jsonl` while the
daemon is stopped can erase audit history; restart resumes silently from the truncated
prefix (or from empty) with a valid in-memory chain. `pq_sign_audit_checkpoint` will sign
the truncated chain. This is distinct from K3-02: even with attach errors propagated, clean
valid-prefix truncation would still pass an unanchored replay.

**CDRM fix direction:** Persist a signed audit head `(seq, head_hash)` in a separate
authenticated anchor file (or sealed SQLite/journal with external anchor), verify
monotonic continuity against it at startup, and treat missing anchor with non-empty log (or
lower seq) as `INTEGRITY_ERROR` requiring operator recovery.

---

### K3-04 — Split-brain: state mutation succeeds with `ok: true` while kinematics ledger fails

**Class:** Cross-ledger atomicity / silent ledger write failure.
**Severity:** Medium.

**Observed sequence:**
1. Temp workspace observed a signal and rebalanced once (valid ledger).
2. Directly tampered `.wright/oss_kinematics.db` (`UPDATE events SET fields=x'00' WHERE seq=1`).
3. `oss_workspace_evolve` with explicit `context: "SecurityAndAudit"` returned `ok: true`,
   a new `entry_mac`/`evolution_id`, and an advisory
   `"ledger_error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch"`.
4. `oss_operator_model_snapshot` afterwards showed `evolutions_applied: 1` and
   `SecurityAndAudit accepts: 1`, proving the mutation was applied and persisted while the
   kinematics execution ledger remained unreadable.
5. Separately, `oss_kinematic_rebalance` on a tampered ledger returned `ok: true` plus
   `ledger_error`, and `oss_kinematic_ledger_list` returned `INTEGRITY_ERROR`.

**Verbatim raw output excerpts:**

```text
[gap.rebalance_after_tamper] {"cache_trim_recommended": false, "exec_ns": 18407186, "host_mem_avail_pct": 41, "indexer_pacing_ms": 750, "kernel_ns": 18404180, "kernel_us": 18404, "lane_a_protected": true, "lane_b_max_jobs": 1, "ledger_error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": true, "posture": "THERMAL_CLAMP", "queue_wait_ns": 840537, "rationale": "Thermal clamp at 90.0C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.", "thermal_c_milli": 90000}
[gap.ledger_list_after] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 872629, "kernel_ns": 869696, "kernel_us": 869, "ok": false, "queue_wait_ns": 206683}
[op_split.evolve_with_bad_kin_ledger] {"context": "SecurityAndAudit", "entry_mac": "6be29474edfba939c7ca95f2912b0a6af7d6baa549380241346ef2a2d63f811c", "evolution_id": "evo-1-2b7ee0a1818a6d40", "exec_ns": 1599442, "kernel_ns": 1595788, "kernel_us": 1595, "ledger_error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "morph": {"bottom_pct": 28, "center_pct": 62, "context": "SecurityAndAudit", "left_pct": 21, "primary_bottom_panel": "panel.policy", "primary_left_panel": "panel.ast", "primary_right_panel": "panel.vcs", "rationale": "Audit posture: policy matrix, sentinel receipts and signed VCS evidence surround the editor.", "right_pct": 17}, "ok": true, "previous_context": "SystemsKernel", "queue_wait_ns": 34029, "reverted": false}
```

Model snapshot after the failed ledger seal (selected fields from the full response, exact
values from `[op_split.model_snapshot_after]`):

```text
ok=True evolutions_applied=1 dominant_context=SystemsKernel total_observations=1
scores: [{'accepts': 0, 'context': 'SystemsKernel', 'observations': 1, 'rejects': 0, 'weight_milli': 6}, {'accepts': 0, 'context': 'FirmwareAndOss', 'observations': 0, 'rejects': 0, 'weight_milli': 0}, {'accepts': 1, 'context': 'SecurityAndAudit', 'observations': 0, 'rejects': 0, 'weight_milli': 0}, {'accepts': 0, 'context': 'MacroFederation', 'observations': 0, 'rejects': 0, 'weight_milli': 0}, {'accepts': 0, 'context': 'DeepFlowFocus', 'observations': 0, 'rejects': 0, 'weight_milli': 0}]
```

**Affected code:**

- `crates/wright-kerneld/src/main.rs:13948-13991` — `oss_workspace_evolve` calls
  `apply_evolution` first, then `record_kinematic_execution`; on ledger error it appends
  `ledger_error` but leaves `ok` as `Bool(true)`.
- `crates/wright-kerneld/src/main.rs:14000-14050` — same pattern in
  `oss_workspace_revert_evolution`.
- `crates/wright-kerneld/src/main.rs:14051-14088` — same pattern in
  `oss_kinematic_rebalance`; `oss_kinematic_adapt_firmware` likewise records the ledger
  after `deploy_qemu_with_caps_and_session` and turns ledger failure into `ledger_error`
  while returning `ok: true` (read at `main.rs:14089-14161`; not executed because it
  spawns QEMU).
- `crates/wright-kerneld/src/oss_kinematics.rs:684-718` — sealed ledger append is a separate
  journal update from the operator-model journal (`oss_adaptive_env`).

**Impact:** Callers/UI keying on `ok` treat the operation as successful, while the
signed execution ledger missed an execution. For evolve/revert the desktop model mutates
despite broken ledger; for firmware adaptation the deployment would occur before the ledger
failure is discovered (DERIVED from handler order). This defeats the "every primitive
execution is sealed" guarantee.

**CDRM fix direction:** Make ledger sealing part of the transaction outcome: either reverse
the applied mutation when `record_kinematic_execution` fails, use a single transactional
journal covering both stores, or return `ok: false` with explicit `code: "INTEGRITY_ERROR"`
and a `state_applied: true/false` marker, and block dependent operations while ledger is
degraded. Add tests asserting no persistent state change on failed seal.

---

### K3-05 — `cicd.db` runs and releases are unauthenticated SQLite rows

**Class:** Unsealed workspace ledger / direct SQLite tamper undetected by list RPCs.
**Severity:** Medium.

**Observed sequence:**
1. Ran the real kernel CLI `--ci-run <temp ws> --deploy` with a minimal temp CI spec
   (`premise`, `build`, `pkg`, `deploy`); exit 0, `status=PASSED`.
2. `cicd_list_runs` and `cicd_list_releases` returned clean rows with valid PQ signature
   fields.
3. Direct SQLite edits on `.wright/cicd.db`:
   - `UPDATE cicd_runs SET status='PASS', premise_passed=1, bundle_hash='deadbeef', artifacts_count=999`
   - `UPDATE cicd_releases SET status='FORGED_STATUS', bundle_hash='deadbeef'`
4. `cicd_list_runs` returned `ok: true` with tampered `status: "PASS"`,
   `bundle_hash: "deadbeef"`, `artifacts_count: 999`. `cicd_list_releases` returned
   `ok: true` with tampered `bundle_hash: "deadbeef"`; its `status` field was recomputed to
   `ACTIVE` from the `releases/current` symlink rather than read from the row.
5. `cicd_verify_release` did fail closed on the release `bundle_hash` mismatch with
   `code: "INTEGRITY_ERROR"`. The run list/status endpoints do not verify.

**Verbatim raw output excerpts:**

```text
[ci.cli] rc=0 stdout_head=WRIGHT_CI_RUN run_id=ci_1797501411383_1 status=PASSED premise_passed=true thermal_cap=1 release_id=rel_1797501411544_1_3dc6b642 bundle_hash=5a3f6da6fd747b3bb28dffc866b46fcf21794bda stderr_head=
[ci.db.runs_before] [('ci_1797501411383_1', 'PASSED', 1, '5a3f6da6fd747b3bb28dffc866b46fcf21794bdaca03967f01367ffe72e6acb8', 'rel_1797501411544_1_3dc6b642')]
[ci.db.releases_before] [('rel_1797501411544_1_3dc6b642', 'ci_1797501411383_1', 'ACTIVE', '5a3f6da6fd747b3bb28dffc866b46fcf21794bdaca03967f01367ffe72e6acb8')]
[ci.list_runs.after_tamper] {"exec_ns": 1195880, "kernel_ns": 1192605, "kernel_us": 1192, "ok": true, "queue_wait_ns": 25171, "runs": [{"artifacts_count": 999, "bundle_hash": "deadbeef", "completed_epoch_ms": 1797501411562, "git_head": "unversioned", "premise_passed": true, "release_id": "rel_1797501411544_1_3dc6b642", "run_id": "ci_1797501411383_1", "spec_name": "k3-ci", "started_epoch_ms": 1797501411383, "status": "PASS", "workspace_root": "<temp-sandbox>/catsweep-k3-extra-391640-9949/ws"}]}
[ci.verify_release.after_tamper] {"code": "INTEGRITY_ERROR", "error": "release bundle_hash differs from cicd.db release ledger: db=deadbeef actual=5a3f6da6fd747b3bb28dffc866b46fcf21794bdaca03967f01367ffe72e6acb8", "exec_ns": 1664073, "kernel_ns": 1658483, "kernel_us": 1658, "ok": false, "queue_wait_ns": 43446}
```

`cicd_list_releases` after the same tamper returned `ok: true` with
`"bundle_hash": "deadbeef"` in the release entry (its `pq_signature_hex` field remains the
old signature; the full line was in the ephemeral probe receipt, which is not committed and
is no longer guaranteed present).

**Affected code:**

- `crates/wright-kerneld/src/cicd.rs:1119-1175` — `open_cicd_db` checks symlink/owner/nlink,
  permissions, `trusted_schema=OFF`, `defensive`, `quick_check`; no MAC/anchor over rows.
- `crates/wright-kerneld/src/cicd.rs:1382-1423` — `list_persisted_runs` directly
  `SELECT`s `cicd_runs` columns and returns them.
- `crates/wright-kerneld/src/cicd.rs:1425-1471` — `list_persisted_releases` directly
  `SELECT`s `cicd_releases` columns; only status is overridden from `releases/current`.
- `crates/wright-kerneld/src/main.rs:7128-7165` — `cicd_list_runs` / `cicd_list_releases`
  RPCs return rows with `ok: true`; `cicd_verify_release` (`main.rs:7186-7220`) has the
  provenance/PQ check that caught the release bundle hash mismatch.

**Impact:** Run history, claimed pass status, premise gate, artifact counts and release
metadata can be forged in `cicd.db` and are served as trusted state by list RPCs; only the
separate `cicd_verify_release` path cross-checks release provenance. (CI run tamper did not
trigger verification.)

**CDRM fix direction:** Seal `cicd.db` (or run/release rows and provenance index) with the
shared sealed journal or a signed anchor over a canonical row digest; make list RPCs verify
integrity (fail closed with `INTEGRITY_ERROR`); ensure `verify_release` also verifies
`cicd_runs` status/premise/artifacts linkage, not only release bundle hash.

---

### K3-06 — `flight_replay_run` accepts stale/mismatched expected bundle digest as `ok: true`

**Class:** Replay verification semantics (fail-open for callers checking only `ok`).
**Severity:** Medium.

**Observed sequence:**
1. Recorded 3 events for `runA`; replay without expected digest gave
   `reproduced_bundle_blake3 = fbe1b377...` (`ok: true`, `chain_valid: true`).
2. Replay with matching expected digest gave `bit_exact_match: true`, `ok: true`.
3. Appended a 4th event (`deploy`); replay with the old digest (and with `"0"*64`) returned
   `ok: true`, `chain_valid: true`, `events_replayed: 4`, `bit_exact_match: false` — not
   rejected.
4. Malformed expected digest shape (`"not-a-digest"`) was correctly rejected with
   `INVALID_ARGUMENT: invalid run or reference digest`.

**Verbatim raw output excerpts:**

```text
[clean.replay] {"bit_exact_match": false, "chain_valid": true, "events_replayed": 3, "exec_ns": 1222721, "kernel_ns": 1219925, "kernel_us": 1219, "ok": true, "queue_wait_ns": 228293, "reproduced_bundle_blake3": "fbe1b377901e614ecd39a8fe7e7fe495d3410afe42ee6ebc9d65d243d93067d6", "run_id": "runA"}
[clean.replay_expected_match] {"bit_exact_match": true, "chain_valid": true, "events_replayed": 3, "exec_ns": 944229, "kernel_ns": 941822, "kernel_us": 941, "ok": true, "queue_wait_ns": 23988, "reproduced_bundle_blake3": "fbe1b377901e614ecd39a8fe7e7fe495d3410afe42ee6ebc9d65d243d93067d6", "run_id": "runA"}
[clean.replay_bad_expected] {"error": "INVALID_ARGUMENT: invalid run or reference digest", "exec_ns": 34909, "kernel_ns": 30090, "kernel_us": 30, "ok": false, "queue_wait_ns": 479150}
[stale_digest_replay_explicit] {"bit_exact_match": false, "chain_valid": true, "events_replayed": 4, "exec_ns": 1147977, "kernel_ns": 1144083, "kernel_us": 1144, "ok": true, "queue_wait_ns": 197729, "reproduced_bundle_blake3": "94fe4a18ef1d0cddf82e1b1d158909de6241ac8be64cdca4d4c5fa5d6f967a33", "run_id": "runA"}
```

**Affected code:**

- `crates/wright-kerneld/src/flight_recorder.rs:286-311` — `replay_run` computes
  `bit_exact_match` with `is_some_and` and always returns `Ok(FlightReplayReport)` when the
  run exists and chain is valid.
- `crates/wright-kerneld/src/main.rs:9589-9614` — RPC always returns `"ok": true` in the
  `Ok(rep)` branch regardless of `bit_exact_match`.

**Impact:** The daemon verifies the journal MAC/anchor (good), but the RPC contract does
not fail closed on a supplied reference that disagrees with the reproduced bundle. A UI,
automation, or disaster-recovery check that treats `ok: true` as replay verification would
accept a stale/divergent run; callers must inspect `bit_exact_match` manually.

**CDRM fix direction:** When `expected_bundle_blake3` is supplied and does not match, return
`ok: false` with `code: "REPLAY_MISMATCH"` (or `INTEGRITY_ERROR`) and preserve
`bit_exact_match: false`; alternatively make omission of expected digest the only
report-only mode. Add regression tests.

---

### K3-07 — No RBAC session expiry/TTL

**Class:** Session lifecycle / token replay window.
**Severity:** Medium.

**Observed (source read + runtime):**
- `ActorSession` (`crates/wright-kerneld/src/rbac.rs:111-130`) has
  `created_epoch_ms: u64` but no `expires_epoch_ms`; grep for
  `expire|expiry|ttl|expires_at|valid_until` in `rbac.rs` returns only the substring `ttl`
  inside `"oss_sys_throttle_pid"` (method-allowlist entry), not session expiry.
- `RbacBroker::check` (`rbac.rs:1917-1977`) validates token presence, token index
  membership, `revoked`, and tier; it does not compare timestamps.
- Runtime: a session token opened in a temp daemon remained valid across repeated calls; it
  was rejected only after explicit revoke/close or daemon restart.
- Restart invalidation verified (old 64-hex token rejected with `POLICY_BLOCKED`; new
  bootstrap token works).

**Verbatim raw output excerpt (restart invalidation):**

```text
[recover.session_open] ok=True sid_len=32 token_len=64
[recover.old_token_before_restart] {"ok": true}
[recover.old_token_after_restart] {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "ok": false, "status": "POLICY_BLOCKED"}
[recover.new_bootstrap_ping] {"ok": true}
[recover.old_sid_after_restart] {"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'rde_audit_log' (requires Tier0Observe)", "ok": false, "status": "POLICY_BLOCKED"}
```

**Impact:** Bearer session tokens never expire while the daemon runs; a leaked token remains
usable until explicit revocation or daemon restart. There is also no expiry field returned
to clients, so UIs cannot enforce local expiry.

**CDRM fix direction:** Add `expires_epoch_ms` (bounded lifetime per role/tier),
enforce time check in `check()`/`resolve_verified_actor()`/`verify_session_signature*()`,
return expiry in `rde_session_open`, reject expired tokens with `POLICY_BLOCKED:
expired session token`, and add injectable-clock deterministic tests.

---

### K3-08 — Error-code shape inconsistent across ledgers

**Class:** Error contract ergonomics / client misclassification risk.
**Severity:** Low.

**Observed:**
- Flight recorder integrity errors: `{"error": "INTEGRITY_ERROR: ...", "ok": false}`
  (no `code`/`status`).
- Artifact `list`/`get`/`verify`/`upsert` errors: `{"error": "INTEGRITY_ERROR: ...", "ok": false}`
  (no `code`/`status`).
- Kinematics `oss_kinematic_ledger_list` returns
  `{"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: ...", "ok": false}`.
- Fleet `oss_target_list` returns `{"code": "INTEGRITY_ERROR", "error": "journal ...", "ok": false}`.
- Operator `oss_operator_model_snapshot` returns `code: "INTEGRITY_ERROR"` plus prefixed error.

**Verbatim excerpts:**

```text
[tamper.update_fields.replay] {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 1477369, "kernel_ns": 1467656, "kernel_us": 1467, "ok": false, "queue_wait_ns": 191721}
[art.tamper.update_title] {"error": "INTEGRITY_ERROR: invalid artifact revision or signature", "exec_ns": 592260, "kernel_ns": 589324, "kernel_us": 589, "ok": false, "queue_wait_ns": 18276}
[fleet.tamper.update_fields] {"code": "INTEGRITY_ERROR", "error": "journal sequence, bound or MAC mismatch", "exec_ns": 460000, "kernel_ns": 457649, "kernel_us": 457, "ok": false, "queue_wait_ns": 30534}
[op.tamper.update_fields] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 481184, "kernel_ns": 478612, "kernel_us": 478, "ok": false, "queue_wait_ns": 15685}
```

**Affected code:** `crates/wright-kerneld/src/main.rs:9615-9618` (`flight_replay_run`),
`main.rs:11305-11310`, `11365-11368`, `11429-11431`, `11457-11460` (artifact paths) use
`err_response(e.to_string())`; fleet/kinematics handlers construct maps with `code`.

**Impact:** Clients keying on `code == "INTEGRITY_ERROR"` or a uniform status field will miss
integrity failures from flight/artifact handlers and may classify them as transport/unknown
errors.

**CDRM fix direction:** Standardize an `RpcError` envelope with `ok: false`, `code`,
`status`, `error`, `degraded`, and `rollback_performed`; update all handlers and add schema
conformance tests.

---

## 5. Verified Fail-Closed Controls (Positive Results)

### 5.1 Sealed journal attack matrix

All five sealed stores share `sealed::Signer`/`Guard` (`maia_ir.rs:296-343`, `571-630`) and
`flight_recorder::journal` (`flight_recorder.rs:588-823`). The MAC domain binds workspace
canonical root (`maia_ir.rs:314-319`), and the anchor is checked 1:1 against recomputed state
plus an allowlisted schema and `quick_check`.

| Attack on temp workspace | Flight recorder | Kinematics | Artifacts | Fleet | Operator model |
|---|---|---|---|---|---|
| Update journal/row fields (`x'00'`) | Rejected `INTEGRITY_ERROR` | Rejected `INTEGRITY_ERROR` | Rejected `INTEGRITY_ERROR` | Rejected `INTEGRITY_ERROR` | Rejected `INTEGRITY_ERROR` |
| Update MAC / delete middle row | Rejected | Rejected | Rejected (row/chunk/revision) | Rejected | Rejected |
| Delete tail row | Rejected (anchor mismatch) | Rejected | Rejected (DELETE row) | — | — |
| Duplicate sequence / reorder rows | Rejected | Rejected | N/A (PK) | — | — |
| Truncate DB to 0 or 100 bytes | Rejected | Rejected | Rejected (`expected SQLite WAL`) | Rejected | Rejected |
| Flip anchor hex / bad anchor encoding | Rejected | Rejected | Rejected | Rejected | Rejected |
| Remove anchor or DB | Rejected | Rejected | Rejected | Rejected | Rejected |
| DB mode 0644 / hardlink (nlink=2) | Rejected | Rejected | Rejected | Rejected | — |
| Symlink DB / symlink anchor | Rejected | — | Rejected | Rejected | Rejected |
| Symlink `.wright` directory | Rejected (`unsafe .wright directory`) | — | Rejected | Rejected | Rejected |
| Extra schema table | Rejected (`unexpected database schema`) | Rejected | Rejected | — | — |
| Oversize DB (>32 MiB) | Rejected | — | — | — | — |
| Cross-workspace db+anchor transplant | Rejected | Rejected | Rejected | Rejected | Rejected |

Representative raw lines across stores:

```text
[tamper.update_fields.replay] {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[tamper.delete_tail.replay] {"error": "INTEGRITY_ERROR: database differs from its external anchor", "ok": false}
[tamper.truncate_db_0.replay] {"error": "INTEGRITY_ERROR: expected SQLite WAL", "ok": false}
[tamper.anchor_192_zeros.replay] {"error": "INTEGRITY_ERROR: invalid anchor transition", "ok": false}
[tamper.anchor_missing.replay] {"error": "INTEGRITY_ERROR: database and external anchor must exist together", "ok": false}
[tamper.extra_table_schema.replay] {"error": "INTEGRITY_ERROR: unexpected database schema", "ok": false}
[tamper.wright_dir_symlink.replay] {"error": "INTEGRITY_ERROR: unsafe .wright directory", "ok": false}
[transplant.db_anchor_copy_to_other_ws] {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[tamper_mutate.record_after_tamper] {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[tamper_mutate.checkpoint_after_tamper] {"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[tamper.update_fields] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[transplant.copy_to_other_ws] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[op.transplant.snapshot] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "ok": false}
[art.tamper.update_title] {"error": "INTEGRITY_ERROR: invalid artifact revision or signature", "ok": false}
[fleet.tamper.update_fields] {"code": "INTEGRITY_ERROR", "error": "journal sequence, bound or MAC mismatch", "ok": false}
```

Additional positive checks:
- Artifact crypto lifecycle: `artifact_verify` returned `verified: true, mac_valid: true,
  pq_valid: true, pq_alg: "ML-DSA-65"`; stale rev review returned
  `CONFLICT: artifact revision changed`; observer/verifier tiers denied `artifact_upsert`,
  `artifact_review`, `artifact_delete` with `POLICY_BLOCKED`; delete recomputed state and
  later list succeeded.
- Fleet: `oss_target_register`/`list`/`remove`, `remove_missing` -> `ok: true removed: false`;
  path traversal `../../etc/passwd` rejected `INVALID_ARGUMENT`; unknown deploy target
  `NOT_FOUND`; observer/verifier register and observer deploy denied `POLICY_BLOCKED`.
- Operator model: observe/snapshot/evolve/revert worked; observer observe denied
  `POLICY_BLOCKED`.
- Recovery: after anchor flip caused `INTEGRITY_ERROR`, restoring the original 64-hex anchor
  restored RPC reads (`recover.after_anchor_restore` -> `ok: true`) without daemon restart;
  repeated `flight_list_runs` returned identical `anchor_mac` (deterministic).
- Daemon liveness: every tamper case printed `ping_after {"ok": true}` (or equivalent); no
  daemon crash, deadlock, or poisoned mutex was observed on temp instances.

### 5.2 Real repository ledger read-only replay (legacy `rb_` tokens)

`k3_probe_kinematics.py` launched a temp daemon using the operator's pre-existing key directory
(absolute `HOME`/`XDG_DATA_HOME` intentionally omitted) and temp `--socket`/`--db`, then
called `oss_kinematic_ledger_list` with `workspace_root=<repo-root>` (the repository root).
This was read-only; hashes/mtime/size of `.wright/oss_kinematics.{db,anchor,lock}` were
identical before and after. Do not reproduce this by pointing `HOME`/`XDG_*` at operator data;
committed probes must use a synthetic copied trust root with a synthetic key.

```text
[real_repo.summary] ok=True total=3 records=3 tokens=['rb_4799c32b4e9d2429', 'rb_14eb55bcb1000ac3', 'rb_00da954522492ed8'] all_entry_mac_64=True
[real_repo.stat_unchanged] {"oss_kinematics.anchor": {"mtime_ns": true, "sha256": true, "size": true}, "oss_kinematics.db": {"mtime_ns": true, "sha256": true, "size": true}, "oss_kinematics.lock": {"mtime_ns": true, "sha256": true, "size": true}}
[real_repo.hash_before_after] {"oss_kinematics.anchor": ["ce512ed83bb7d731", "ce512ed83bb7d731"], "oss_kinematics.db": ["d809e4ca39d6553f", "d809e4ca39d6553f"], "oss_kinematics.lock": ["e3b0c44298fc1c14", "e3b0c44298fc1c14"]}
```

Copying the same ledger files into a temp workspace and replaying under the same pre-existing
key directory (path omitted) was rejected because the MAC is bound to the canonical workspace root:

```text
[real_copy.temp_ws_replay] {"code": "INTEGRITY_ERROR", "error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 1215877, "kernel_ns": 1197853, "kernel_us": 1197, "ok": false, "queue_wait_ns": 19900}
[real_copy.ping_after] {"ok": true}
```

Legacy token validation is source-verified at `oss_kinematics.rs:515-528`: accepts 64-hex
BLAKE3 digest or `rb_` plus 16 lowercase hex; all other shapes are rejected by the reducer
(`oss_kinematics.rs:593-601`). The unit regression test at `oss_kinematics.rs:973-1048`
covers positive legacy replay and malformed-token rejection (not executed here because this
pod made no builds; daemon runtime replay verified positive real fixture above).

### 5.3 Flight recorder determinism and checkpoints

```text
[det.flight] macA=7ab2737ea08146bf... macB=ab4e72201c8f40c6... bundleA1=6bf1ea58bfea2ffb... bundleA2=6bf1ea58bfea2ffb... bundleB1=6bf1ea58bfea2ffb... same_bundle_A1_A2=True same_bundle_A_B=True mac_differs_by_ws=True eventsA=2 chain_valid=True
[cp.reuse_id] {"error": "POLICY_BLOCKED: checkpoint ID already used", "ok": false}
[cp.dup_task] {"error": "INVALID_ARGUMENT: invalid checkpoint or duplicate pending task", "ok": false}
[cp.failover_wrong_pid] {"error": "POLICY_BLOCKED: standby must claim its own PID", "ok": false}
[cp.failover_claim] {"checkpoint_id": "cp1", "checkpoint_mac": "abb488a59ada6f085d2ddea0d66b8898d6b67e972ce5b7665b8aca87f8322e06", "ok": true, "owner_pid": 382489, "state": "RESUMED"}
[cp.failover_second_claim] {"error": "POLICY_BLOCKED: checkpoint already claimed or unchanged owner", "ok": false}
```

- Same inputs produced identical reproducible bundle digest across repeated replays and
  across two workspaces (`same_bundle_A1_A2=True`, `same_bundle_A_B=True`).
- Workspace-bound MACs differ across workspaces (`mac_differs_by_ws=True`), confirming the
  root-path MAC binding; anchor MAC is repeatable within a workspace
  (`recover.anchor_deterministic same=True`).
- Checkpoint failover enforces dead-owner ESRCH liveness, one-shot claim, and its own PID.

### 5.4 RDE / RBAC session and audit-chain controls

Verified positives:
- Missing token, empty token, bogus 64-hex token -> `POLICY_BLOCKED` on `ping`; unknown RPC
  method -> `POLICY_BLOCKED` (deny-by-default).
- `rde_session_open`: observer Tier 0 caller denied; missing/negative `requested_tier`
  rejected with `POLICY_BLOCKED`; VerifierNode Tier 2 cannot mint HumanOperator Tier 3
  (`POLICY_BLOCKED`), can mint subordinate NmiWorker Tier 1.
- Revoked session (`rde_session_revoke`): `ping`, `rde_audit_log`, `rde_session_open` all
  denied `POLICY_BLOCKED`. Self-close (`rde_session_close`) makes token invalid; live
  NmiWorker attempting to close another active session is denied `POLICY_BLOCKED` and target
  stays alive. Root bootstrap session cannot be revoked (`revoked: false`, still works).
- Enrolled principal lifecycle without DB tampering: enroll -> auth -> revoke -> auth denied
  `POLICY_BLOCKED`; live session from revoked principal rejected.
- In-memory audit chain: `rde_audit_log` `chain_valid: true`; `pq_posture_status`
  `audit_chain_valid: true`; `oss_audit_verify_chain` `valid: true`,
  `links_checked: 4`; `pq_sign_audit_checkpoint` signed with ML-DSA-65.
- Restart invalidates all non-root session tokens (verified above).

---

## 6. CDRM Requirements and Deterministic Tests

### 6.1 Hard requirements derived from findings

| Req ID | Requirement | Source finding |
|---|---|---|
| CR-1 | Every persistent security/audit ledger (`principals.db`, audit JSONL head, `cicd.db`, sealed workspace journals) must be authenticated by a keyed MAC bound to its canonical path and an external anchor; direct SQLite/file edits must fail closed with `INTEGRITY_ERROR`. | K3-01, K3-03, K3-05 |
| CR-2 | Daemon startup must treat audit log attach/hydration failure as fatal or enter an explicit, RPC-visible degraded/read-only mode. Never `let _ =` an integrity Result. | K3-02 |
| CR-3 | No split-brain mutations: if a required execution ledger seal fails, the RPC must return `ok: false` with `code: "INTEGRITY_ERROR"` and either roll back the state mutation or report `state_applied` with an explicit recovery requirement. `ok: true` with only `ledger_error` is prohibited. | K3-04 |
| CR-4 | When `expected_bundle_blake3` is supplied to `flight_replay_run`, mismatch must return `ok: false` with a distinct `REPLAY_MISMATCH`/`INTEGRITY_ERROR` code; report-only mode only when expected digest is omitted. | K3-06 |
| CR-5 | RBAC sessions require explicit bounded expiry (`expires_epoch_ms`) enforced in check/resolve/signature paths and returned to callers; expired tokens are rejected with a distinct reason. Tokens must be invalidated on close/revoke/principal revoke/restart. | K3-07 |
| CR-6 | `principals.db` must be sealed (or migrated into a sealed journal/anchor); hydration errors and missing/corrupt anchors must fail closed; principal revocation/role/tier changes must be tamper-evident. | K3-01 |
| CR-7 | CI runs/releases (`cicd.db`) must be authenticated; list/status RPCs must verify and fail closed; release verification must cross-check run status/premise/artifacts plus provenance/PQ receipt. | K3-05 |
| CR-8 | Audit journal must carry an external signed head/sequence anchor separate from the append-only JSONL; startup replay must verify continuity and reject missing/tampered/truncated history unless an explicit operator recovery flow is invoked. | K3-02, K3-03 |
| CR-9 | Standard RPC error envelope: `ok: false`, `code`, `status`, `error`, plus `degraded` and `rollback_performed` where relevant; every ledger handler uses it. | K3-08 |
| CR-10 | Integrity failure must remain non-wedging: read-only/diagnostic RPCs and `ping` stay responsive, locks release, and a documented recovery path exists after restoring a valid anchor; all failures emit audit evidence (without secrets). | All probes (daemon liveness/recovery) |

### 6.2 Deterministic regression tests (proposed names)

| Test ID | Setup / mutation | Expected assertion |
|---|---|---|
| T-K3-01 | Flight recorder clean 3-event run + replay | `chain_valid=true`; matching digest `bit_exact_match=true`; replay twice identical bundle digest; anchor MAC stable. |
| T-K3-02 | Flight tamper matrix: fields, kind, entry_mac, delete middle/tail, duplicate/reorder seq, truncate 0/100, anchor flip/192-zero/32-hex/nonhex/empty, anchor/db missing, chmod 644, hardlink, DB/anchor/`.wright` symlinks, extra schema, >32 MiB, cross-workspace copy | Every case returns `ok=false` with `INTEGRITY_ERROR`; subsequent `ping` succeeds; no state/ledger write launders tamper; anchor restore recovers reads. |
| T-K3-03 | Stale expected bundle digest after appending event | Must return `ok=false` + `REPLAY_MISMATCH` (after CR-4); test asserts old digest never yields `ok=true`. |
| T-K3-04 | Checkpoint save/failover | Duplicate ID/task, wrong PID, live owner, second claim all `POLICY_BLOCKED`; first claim of dead owner succeeds once; state `RESUMED`. |
| T-K3-05 | Kinematics tamper matrix + cross-workspace transplant + real-copy-at-new-path | Every tamper/transplant returns `code=INTEGRITY_ERROR`; real repo fixture read-only gives 3 records with `rb_` tokens and unchanged file hashes. |
| T-K3-06 | Legacy token unit test (`oss_kinematics.rs:973-1048`) | `rb_<16 lowercase hex>` accepted on replay; 64-hex accepted; malformed/uppercase/short/wrong-token rejected `INTEGRITY_ERROR`. |
| T-K3-07 | Split-brain: corrupt `oss_kinematics.db` then call `oss_workspace_evolve`, `oss_workspace_revert_evolution`, `oss_kinematic_rebalance`, `oss_kinematic_adapt_firmware` | After fix: RPC returns `ok=false`; operator model `evolutions_applied` unchanged; no firmware deploy side effect; ledger remains untouched. |
| T-K3-08 | Artifacts tamper matrix (row/chunk/revision/delete/anchor/perm/schema/symlink/hardlink/transplant) + RBAC review/upsert/delete | All tamper rejected `INTEGRITY_ERROR`; observer/verifier denied; stale rev `CONFLICT`; `artifact_verify` certifies clean state. |
| T-K3-09 | Fleet tamper matrix + RBAC + path traversal | All tamper/transplant rejected `INTEGRITY_ERROR`; traversal `INVALID_ARGUMENT`; observer/verifier denied; unknown deploy `NOT_FOUND`. |
| T-K3-10 | Operator model tamper matrix + transplant | All tamper/transplant rejected `INTEGRITY_ERROR`. |
| T-K3-11 | Principals DB tamper: set `revoked=0`, set `role='HumanOperator', tier=3`, delete DB, corrupt schema | After CR-6: all rejected `INTEGRITY_ERROR`; auth fails closed; no session minted; daemon stays responsive. |
| T-K3-12 | Persisted audit journal tamper: flip one hash char, swap middle lines, delete tail line, truncate to zero, symlink log | After CR-2/CR-8: restart refuses or enters explicit degraded/read-only mode; never reports `chain_valid=true` over reset chain; `pq_sign_audit_checkpoint` fails closed; original tampered file preserved for forensics. |
| T-K3-13 | Session lifecycle: revoked, closed, principal-revoked, expired (injectable clock), post-restart reuse | All rejected `POLICY_BLOCKED`; root session cannot be revoked; unknown method denied. |
| T-K3-14 | CI run with direct SQLite tamper of `cicd_runs` status/premise/artifacts and `cicd_releases` bundle_hash/status | After CR-7: `cicd_list_runs`/`cicd_list_releases` fail `INTEGRITY_ERROR`; `cicd_verify_release` fails; clean run still verifies all layers. |
| T-K3-15 | Error-envelope conformance across all ledger RPCs | Every failure response parses with `ok=false`, string `code`, and matching `status`/`error`; no handler returns bare `error` only. |
| T-K3-16 | Daemon resilience after all integrity failures | `ping` and read-only RPCs return ok; locks release; restoring original anchor allows subsequent read/write; no poison recovery counter increase. |

### 6.3 Measurement commands (reproduce in temp only)

```bash
# Run from the repository root (set WRIGHT_REPO_ROOT to your checkout, or stay in it).
cd "${WRIGHT_REPO_ROOT:-.}"
python3 docs/swarm/catastrophe/scripts/k3_probe_flight.py
python3 docs/swarm/catastrophe/scripts/k3_probe_kinematics.py
python3 docs/swarm/catastrophe/scripts/k3_probe_state.py state
python3 docs/swarm/catastrophe/scripts/k3_probe_state.py audit
python3 docs/swarm/catastrophe/scripts/k3_probe_extra.py
python3 docs/swarm/catastrophe/scripts/k3_probe_recovery.py
python3 docs/swarm/catastrophe/scripts/k3_probe_gaps.py
```

All scripts create fresh `<temp-sandbox>/catsweep-k3-*` directories and print their sandbox
path on exit. `k3_probe_kinematics.py` is the only script that reads the pre-existing machine
key directory (absolute path intentionally omitted; read-only real ledger replay and
temp-workspace copy rejection); committed reproduction must instead use a synthetic key
copied or generated in a temp trust root. It never prints key or token contents. No source
file was modified by Pod K3.
