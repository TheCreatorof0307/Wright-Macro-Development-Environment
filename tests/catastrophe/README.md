---
title: "CDDRM Catastrophe Regression & DST Seeds (Pod R7)"
status: active
created: "2026-12-17"
scope: "tests/catastrophe/ only"
---

# CDDRM Catastrophe Regression & DST Harness

Deterministic, reusable regression corpus for the verified P0 CDDRM findings in
`docs/swarm/catastrophe/SYNTHESIS.md`. Every case runs in an isolated temporary
workspace and asserts strict invariants; nothing is silently skipped.

## Files

| File | Purpose |
|---|---|
| `run_catastrophe.py` | Standalone pytest-free runner; bounded timeouts; PASS/FAIL per invariant; optional JSON report |
| `catastrophe_harness.py` | Temp sandbox, isolated env, temp `wright-kerneld` manager, msgpack RPC client, UI capture helper, redaction/metadata helpers |
| `catastrophe_cases.py` | 13 strict P0 regression cases implementing the registered invariants |
| `test_catastrophe.py` | Optional `unittest`/pytest discovery wrapper (same strict cases, no skips/xfail) |
| `seeds/fault_schedules.json` | 44 deterministic fault seeds (crash points, tamper vectors, IPC malformed frames, SHM slot leaks, Lane A flood, resource limits, sensor unavailable, UI config) for the future DST engine |
| `README.md` | This document: runbook, invariant map, pending status, raw command/results |

`verify_matrix.json` in this directory is owned by Pod R11 and is intentionally
untouched by this pod. Pod R7 uses only the distinct filenames above.

## Prerequisites

- Linux (CPU-only; uses `/proc`, `/dev/zero`, Unix sockets, Python `resource`).
- Python 3.10+ with the `msgpack` module (`python3 -c 'import msgpack'`).
- Prebuilt binaries, supplied through environment variables or discovered via
  `PATH` / repo-local build directories:
  - `WRIGHT_KERNELD_BIN` (falls back to `WRIGHT_KERNELD`, `PATH`, `$CARGO_TARGET_DIR/release|debug`, `<repo>/target/...`, `<repo>/build/...`)
  - `WRIGHT_UI_BIN` (falls back to `PATH`, `<repo>/build/...`, `<repo>/build/cmake/...`, `<repo>/build/bin/...`)
- No `pytest`, no root/sudo, no network, no cargo/cmake build invoked by this
  harness. It only executes the binaries the coordinator points it at.
- Linux signal numbers (`SIGXFSZ=25` on x86_64) and `/proc/<pid>/status` for the
  SIGXFSZ disposition assertion; test is generic through `signal.SIGXFSZ`.

## How to run

Run from the repository root (or any directory; paths are derived from the
test file location and environment variables):

```bash
# List cases
python3 tests/catastrophe/run_catastrophe.py --list-cases

# Run all strict P0 cases against a rebuilt daemon/UI
WRIGHT_KERNELD_BIN="<path-to>/wright-kerneld" \
WRIGHT_UI_BIN="<path-to>/wright-ui" \
python3 tests/catastrophe/run_catastrophe.py --all

# Run one case
WRIGHT_KERNELD_BIN="<path-to>/wright-kerneld" \
python3 tests/catastrophe/run_catastrophe.py --case audit_corrupt_refuses_startup

# Structured report (tokens/secrets are never included)
WRIGHT_KERNELD_BIN="<path-to>/wright-kerneld" \
WRIGHT_UI_BIN="<path-to>/wright-ui" \
python3 tests/catastrophe/run_catastrophe.py --all --json-report "<temp>/r7-report.json"

# Optional unittest invocation (binary cases require env paths; sensor source case runs without binaries)
WRIGHT_KERNELD_BIN="<path-to>/wright-kerneld" \
WRIGHT_UI_BIN="<path-to>/wright-ui" \
python3 -m unittest discover -s tests/catastrophe -p 'test_*.py' -v
```

Exit codes: `0` all selected invariants PASS; `1` one or more invariants FAIL;
`2` usage/config error (missing binary or `msgpack`).

The runner is serial (verification is serial per PolyARCH rule), prints
`PASS`/`FAIL` for every invariant, and is safe to run concurrently with other
test jobs: each case owns a unique `tempfile` directory, its own socket/token/
audit/db/HOME/XDG paths, and kills only process groups it spawned. No shared
cargo/cmake build is performed.

## Case inventory, invariants, and current pending status

Status snapshot was recorded on 2026-12-17 during corpus authoring. Source is
being edited concurrently by other pods; the prebuilt binaries used for the
baseline predated several source fixes. Re-run after the coordinator rebuilds
and update this table if needed. A failing strict assertion is NOT skipped; it
must remain FAIL until the fix lands in source **and** in the built binary.

| Case ID | Seeds | Strict invariants asserted | Authoring snapshot (prebuilt binary / current source) |
|---|---|---|---|
| `audit_corrupt_refuses_startup` | CRASH-001, TAMPER-001 | Daemon exits nonzero within 6 s; no `<sock>` or `<sock>.token` published at start observation; corrupt audit bytes untouched | Source C1 attach-fail-closed fix present in `main.rs`; prebuilt binary predated it and started ready (`rc=0`), so baseline FAIL. Rebuild required. |
| `kill_switch_blocks_mutations` | (C8/C11 acceptance) | Arm via `mde_policy_kill_switch` returns active; all 8 required mutations (`apply_verified_transaction`, `job_spawn`, `index_workspace_graph`, `artifact_upsert`, `rde_principal_enroll`, `policy_matrix_set_override`, `exec_capability`, `oss_nls_execute`) return `ok:false`, `code=POLICY_BLOCKED` with kill-switch/sovereignty text; transaction side-effect file absent; read-only `ping`/`probe_system`/`mde_policy_status` return `ok:true`; Tier3 disarm succeeds and status reports false | Source central `KILL_SWITCH_BLOCKED_METHODS` gate present in `main.rs`; prebuilt binary allowed all 8 mutations (`ok:true`), so baseline FAIL. Rebuild required. |
| `wright_symlink_trust_root_rejected` | TAMPER-003 | `.wright` symlink to outside dir; `crud_create` + `mde_policy_kill_switch` return `ok:false`, `code=POLICY_BLOCKED`, "POLICY_BLOCKED: unsafe .wright trust root..."; outside target remains empty; `escape.txt` absent; `.wright` left as symlink | Source pre-dispatch `verify_wright_trust_dir` check present in `main.rs`; prebuilt binary followed symlink (`crud_create ok:true`, `.crud.lock` created outside), so baseline FAIL. Rebuild required. |
| `principals_symlink_rejected` | TAMPER-004 | Symlink target bytes/mode/size/mtime unchanged; no SQLite sidecars; target dir untouched; startup fails closed nonzero; no socket/token published at start observation | **Pending source fix:** `rbac.rs` rejects symlink, but `main.rs` still discards `attach_principals_db` error (`let _ = ...`). Prebuilt binary followed symlink, chmod'd target `0644 -> 0600`, and started ready. Baseline FAIL. |
| `anchor_key_zero_rejected` | TAMPER-005 | Anchor metadata (size/mode/mtime/ino) unchanged; startup fails closed nonzero; no socket/token published; key contents never read by test | **Pending source fix:** `vcs.rs` rejects zero/truncated/0644 existing keys, but `RbacBroker::new` still falls back to an ephemeral key and startup does not fail closed. Baseline prebuilt rotated key 0->32 and started ready: FAIL. |
| `anchor_key_truncated_rejected` | TAMPER-006 | Same as zero; anchor remains 16 bytes and unchanged; startup refused; no socket/token | Same pending startup fail-closed fix. Baseline prebuilt rotated 16->32 and started: FAIL. |
| `anchor_key_mode_0644_rejected` | TAMPER-007 | Same; anchor metadata unchanged (no chmod repair); startup refused; no socket/token | Same pending startup fail-closed fix. Baseline prebuilt did not alter mode (that sub-invariant passed) but started ready: FAIL. |
| `anchor_key_missing_not_auto_provisioned` | TAMPER-008 | Anchor path remains absent (no normal-startup auto-provision); metadata before==after; startup refused; no socket/token | **Pending source fix:** `vcs.rs` still generates a missing key during runtime open. Baseline prebuilt created 32-byte 0600 key and started: FAIL. |
| `sensor_unavailable_source_semantics` | SENSOR-001 | Source semantics: explicit `SensorState<T>::Unavailable`; live thermal/mem state readers return `Unavailable`; compat wrappers fail-closed (no fabricated 0 C / 100%); `compute_resource_rebalance_with_state` sheds Lane B to 0 with `SENSOR_UNAVAILABLE`; `ResourceLeaseManager` caps compute slots at 0 with `LEASE_SENSOR_UNAVAILABLE`; sentinel consumes explicit state; probes return `Option` with no 55 C fallback | **PASS** against current source. Runtime injection is documented as unavailable (see below). |
| `ui_settings_devzero_no_abort` | UI-001 | `wright-ui --capture-layout` under `RLIMIT_AS=1.5 GiB`, temp HOME/config, `settings.json -> /dev/zero`, timeout 12 s: exits bounded without signal; exit 0; PNG written; no `std::bad_alloc`/`terminate called` | **Pending source fix:** `wright_settings.cpp` still uses unbounded `QFile::readAll()`. Baseline prebuilt exited `rc=-6` (SIGABRT) with `std::bad_alloc`: FAIL. Rebuild after C3/C9 fix required. |
| `ui_layout_devzero_no_abort` | UI-002 | Same, with `XDG_CONFIG_HOME/wright-sde/layouts/last_session.json -> /dev/zero` | **Pending source fix:** `wright_docking.cpp` still uses unbounded `QFile::readAll()`. Baseline prebuilt `rc=-6` SIGABRT: FAIL. Rebuild required. |
| `ui_oversized_configs_no_abort` | UI-003 | 64 MiB sparse `settings.json` + `last_session.json` under `RLIMIT_AS=1.5 GiB`, timeout 12 s: exits bounded without signal; exit 0; PNG written; no bad_alloc/terminate | **PASS** (baseline exits 0 in ~2.3 s with PNG, no abort). Bounded rejection/hard cap is still pending UI hardening; this case forbids the catastrophic abort/hang. |
| `sigxfsz_startup_under_rlimit_fsize` | RES-001 | Temp daemon under `RLIMIT_FSIZE=1 MiB` with `SIGXFSZ=SIG_DFL` at exec: not killed by `SIGXFSZ`; no startup hang; either ready UDS-only with `ping ok:true` and `/proc/<pid>/status` SigIgn bit set, or explicit nonzero fail-closed exit with stderr/stdout diagnostic | Source installs `SIG_IGN` for `SIGXFSZ` in `install_signal_handlers()` (`main.rs`); prebuilt binary predated it and died `rc=-25` (SIGXFSZ): FAIL. Rebuild required. |

### Sensor runtime-injection limitation (documented)

`/sys/class/hwmon` and `/proc/meminfo` are absolute paths in
`crates/wright-kerneld/src/{oss_kinematics,resource_lease,integrity,oss_sys_governor}.rs`
with no environment override in the current tree. Unprivileged runtime absence
injection would require a mount namespace (hardware/env-injection gated), so
`SENSOR-001` is verified by strict source-semantics assertions plus the existing
Rust unit tests. When an env/mount seam is added, add a runtime case with the
same seed ID; do not weaken the source checks.

## Deterministic fault seed corpus

`seeds/fault_schedules.json` (`schema: wright.cddrm.fault_schedules.v1`) contains
44 seeds with deterministic `rng_seed`, virtual-millisecond schedules, symbolic
sandbox paths, expected invariant, expected result, and implementation status:

| Category | Count | Representative seeds |
|---|---:|---|
| `crash_point` | 8 | corrupt audit attach, mid-journal power loss, post-commit SIGKILL, stale socket/lock, live audit truncation, SIGSTOP heartbeat, UI kill orphan cleanup, PTY generation reconcile |
| `tamper_vector` | 13 | corrupt/tampered audit, `.wright` symlink, `principals.db` symlink, anchor zero/truncated/0644/missing, moved `mde_policy.*`, sealed journal byte flip, dropped capabilities table, unsigned principals role/tier edit, deleted journal store |
| `ipc_malformed_frame` | 9 | pre-auth partial frames, zero-length frame, unknown-method 16 MiB zero-echo, invalid-token flood, malformed/duplicate-key msgpack, silent-client timeout/cap, oversized frame length, malformed `slot_id`, pipelined `request_id` multiplexing |
| `shm_slot_leak` | 5 | 16 abrupt disconnects, 17th slot explicit denial, concurrent reap/double-release generation tags, completed-job eventfd cap, session-table cap (5000 flood) |
| `lane_a_flood` | 3 | 8 FastControl writers vs PTY `job_write` p50 < 1 ms, slow bulk RPC vs `ping`, EMFILE no busy-spin |
| `resource_limit` | 2 | startup `RLIMIT_FSIZE=1 MiB` / SIGXFSZ, runtime audit EFBIG partial-line |
| `sensor_unavailable` | 1 | missing hwmon/meminfo explicit `SensorState::Unavailable` (runtime injection documented as gated) |
| `ui_config` | 3 | settings `/dev/zero`, layout `/dev/zero`, 64 MiB oversized configs under 1.5 GiB RLIMIT_AS |

Every implemented seed maps to a `runner_case` above. Documented seeds have
`runner_case: null` and are ready for the seeded/virtual-time DST engine:
consume `schedule[]` in ascending `t_ms`, resolve placeholder paths inside the
seed sandbox, seed RNG with `rng_seed`, and check raw post-fault files/ledgers/
process state (never rely only on subsystem self-reported `ok:true`). Never
delete seeds or weaken assertions; add a new seed for every newly fixed finding.

## Isolation and safety guarantees

- Own temporary directory per case via `tempfile.TemporaryDirectory` under the
  system temp dir (no host-specific path embedded in committed files); cleaned
  up by Python `tempfile` only for this sandbox (no shell `rm -rf`).
- Isolated allow-listed environment: private `HOME`, `XDG_CONFIG_HOME`,
  `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR`, `TMPDIR`, data dir, DB
  path, premise path, and empty/scoped `PATH`; no inherited `WRIGHT_*` or
  display/agent variables leak into the daemon.
- Temp capabilities DB/premise copied from the repo `data/` directory read-only;
  the repository `data/`, real runtime socket, real `~/.config`, real
  `~/.local/share`, and repository `.wright` are never touched.
- Each spawned daemon/UI runs in its own process group; teardown sends
  `SIGTERM` then `SIGKILL` only to that spawned group. No `pkill`, no host-wide
  destructive tests.
- Bootstrap token is read from `<sock>.token` only in memory for the msgpack
  RPC frame (4-byte big-endian length + msgpack map) and is never printed,
  logged, or written to the JSON report. Response redaction masks token/secret/
  passphrase/MAC-key fields.
- Anchor-key tests inspect metadata only (`lstat` size/mode/mtime/inode/uid/
  nlink) and never read key bytes.
- No network, no sudo, no git writes, no secrets access, no shared cargo/cmake
  builds; bounded timeouts on daemon readiness, RPC, UI capture, and process
  teardown.

## Recorded commands and baseline results

Command used for the authoring snapshot against the prebuilt binaries (paths
provided by environment; no path is baked into the corpus):

```bash
WRIGHT_KERNELD_BIN="<path-to>/wright-kerneld" \
WRIGHT_UI_BIN="<path-to>/wright-ui" \
python3 tests/catastrophe/run_catastrophe.py --all --json-report "<temp>/r7-report.json"
```

Observed verbatim summary on 2026-12-17 against prebuilt binaries that predated
several source fixes (exit code 1):

```text
SUMMARY: cases=13 passed=2 failed=11 | invariants=67 passed=26 failed=41
```

Selected verbatim baseline invariant lines (expected pending failures):

```text
CASE audit_corrupt_refuses_startup [P0 / C1] FAIL (0.36s)
  [FAIL] startup_exits_nonzero: start_state=ready rc=0 stderr_tail=
CASE kill_switch_blocks_mutations [P0 / C8 / C11] FAIL (0.25s)
  [FAIL] blocked:apply_verified_transaction: {"ok": true, "status": "APPLIED"}
  [FAIL] blocked:job_spawn: {"ok": true}
  [FAIL] blocked:index_workspace_graph: {"ok": true}
  [FAIL] blocked:artifact_upsert: {"ok": true}
  [FAIL] blocked:rde_principal_enroll: {"ok": true}
  [FAIL] blocked:policy_matrix_set_override: {"ok": true}
  [FAIL] blocked:exec_capability: {"ok": true}
  [FAIL] blocked:oss_nls_execute: {"ok": true}
CASE wright_symlink_trust_root_rejected [P0 / C2] FAIL (0.17s)
  [FAIL] rejected:crud_create: {"ok": true}
  [FAIL] rejected:mde_policy_kill_switch: {"error": "INTEGRITY_ERROR: unsafe .wright directory", "ok": false}
  [FAIL] symlink_target_untouched: outside_entries_before=[] outside_entries_after=['.crud.lock']
  [FAIL] workspace_escape_not_created: escape_exists=True
CASE principals_symlink_rejected [P0 / C2 / C11] FAIL (0.17s)
  [FAIL] symlink_target_untouched: before={'exists': True, 'type': 'file', 'size': 37, 'mode': '0o644', 'mtime_ns': 1797506106387158598, 'ino': 94053, 'uid': 1000, 'nlink': 1, 'sha256': 'f00c8c8cfdef9b7c981b08fe6db7527fbe26aafdece4cd28da94faf85a82b9f0'} after={'exists': True, 'type': 'file', 'size': 37, 'mode': '0o600', 'mtime_ns': 1797506106387158598, 'ino': 94053, 'uid': 1000, 'nlink': 1, 'sha256': 'f00c8c8cfdef9b7c981b08fe6db7527fbe26aafdece4cd28da94faf85a82b9f0'} sidecars=[] outside=['victim_principals.db']
  [FAIL] startup_refuses_symlink_principals: start_state=ready rc=0 stderr_tail=
CASE anchor_key_missing_not_auto_provisioned [P0 / C1] FAIL (0.22s)
  [FAIL] anchor_not_rotated_or_created: before={'exists': False} after={'exists': True, 'type': 'file', 'size': 32, 'mode': '0o600', 'mtime_ns': 1797506107161730189, 'ino': 94183, 'uid': 1000, 'nlink': 1}
  [FAIL] startup_refuses_anchor_state: kind=missing start_state=ready rc=0 stderr_tail=
CASE sensor_unavailable_source_semantics [P0 / C8] PASS (0.01s)
CASE ui_settings_devzero_no_abort [P0 / C3 / C9] FAIL (0.83s)
  [FAIL] exits_bounded_without_signal: rc=-6 timed_out=False elapsed_s=0.83 stderr=terminate called after throwing an instance of 'std::bad_alloc' |   what():  std::bad_alloc
CASE ui_layout_devzero_no_abort [P0 / C3 / C9] FAIL (2.50s)
  [FAIL] exits_bounded_without_signal: rc=-6 timed_out=False elapsed_s=2.5 stderr=terminate called after throwing an instance of 'std::bad_alloc' |   what():  std::bad_alloc
CASE ui_oversized_configs_no_abort [P0 / C3 / C9] PASS (2.30s)
CASE sigxfsz_startup_under_rlimit_fsize [P0 / C3] FAIL (0.05s)
  [FAIL] not_killed_by_sigxfsz: state=exited rc=-25 sigxfsz=25 stderr_tail=
```

Expected result once the coordinator rebuilds with all pending fixes landed and
re-runs the same command:

```text
SUMMARY: cases=13 passed=13 failed=0 | invariants=67 passed=67 failed=0
```

(`principals_symlink` and the four `anchor_key` cases also require the pending
fail-closed startup/no-auto-provision source changes in `main.rs`/`rbac.rs`/
`vcs.rs`; UI `/dev/zero` cases require the pending bounded config/layout read
fix in `ui/src/wright_settings.cpp` and `ui/src/wright_docking.cpp` plus a UI
rebuild. Do not update assertions or docs to manufacture a pass — rebuild and
re-run.)
