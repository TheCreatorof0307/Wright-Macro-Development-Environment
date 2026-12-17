# Catastrophe Sweep Synthesis — CDDRM Discovery, Recovery and Management

Status: amendments locked (M, 2026-12-17); **source edits approved to unfreeze sequentially from Step 1 (C1/C2/C8)**; pause before git push for final sign-off.
Date: 2026-12-17
Scope: `/home/kira0/wright-sde` only (MDE). No non-MDE repositories are in scope.
Naming: **CDDRM** = Catastrophe & Disaster **Discovery**, Recovery and Management System/s. Earlier "CDRM" wording in sweep reports is an alias for CDDRM.

## 1. Sweep inputs (12 pods, all complete)

| Pod | Report | Count / focus |
|---|---|---|
| K1 | `01_KERNEL_CRASH_RECOVERY.md` | 11 findings — daemon crash/restart, stale sockets/tokens, UI reconnect, orphan processes |
| K2 | `02_STATE_CORRUPTION.md` | 21 findings — DB/WAL/anchor/audit/key/capabilities/principals corruption |
| K3 | `03_LEDGER_INTEGRITY.md` | 16 findings — sealed journals, audit chain, replay, unsigned auxiliary stores |
| K4 | `04_RESOURCE_EXHAUSTION.md` | 17 findings — fd/memory/disk limits, terminal/image floods, session caps |
| K5 | `05_PRESSURE_GOVERNANCE.md` | 9 findings — kill switch, SHM leases, queues, Lane A latency, sensors, unintegrated RRG |
| K6 | `06_CONCURRENCY_RACES.md` | 10 findings (+ positives/unverified) — PTY/RPC/SHM/layout/scan races |
| K7 | `07_IPC_PROTOCOL_ABUSE.md` | 10 findings — framing/msgpack/auth/SHM handshake abuse, amplification |
| K8 | `08_WORKSPACE_FILESYSTEM.md` | 14 findings — symlink/permission/move/rename/secret denylist |
| K9 | `09_UI_CATASTROPHE.md` | 12 findings — config/layout/geometry/fonts/terminal Unicode/images |
| K10 | `10_LAUNCH_PACKAGING.md` | Launch/env/CLI/duplicate-instance/desktop-installer drift |
| K11 | `11_SECURITY_FAIL_CLOSED.md` | 12 FAIL findings + pass controls; 12 CDRM-SEC requirements |
| K12 | `12_CHAOS_SWEEP_MATRIX.md` | 25 scenarios; catastrophe-class matrix, strengths, unverified/hardware-gated |

Reference guidance: `FRONTIER_REFERENCE.md`. Raw receipts live inside each report and `/tmp/opencode/catsweep-*` (ephemeral).

## 2. Verified strengths to preserve (do not regress)

- **Sealed-journal durability core is proven solid**: all tamper/truncation/reorder/transplant/anchor attacks on flight recorder, kinematics, artifacts, fleet, operator-model returned `INTEGRITY_ERROR`; bytes unchanged; MAC roots workspace-bound.
- **Crash consistency of sealed journals**: 8/8 power-loss mid-write and 3/3 startup `SIGKILL` recoveries clean; 12/12 alternating SIGTERM/SIGKILL cycles with zero hangs/orphans; warm boot median ~102.6 ms; 92 ms restart in K6.
- **Concurrency controls that hold**: 180-request pipelined + 4×60 concurrent RPC storms with 0 missing/mismatched IDs and explicit backpressure; `index_workspace_graph`/`reindex_cancel` 3/3 clean cancellation + single-flight; SIGKILL child cleanup; stale explorer-scan generation guard; corrupt layout rejection 5/5; terminal/APC/PTY flood bounds; `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test` pass.
- **Kinematic Ledger fix**: legacy MAC-authenticated `rb_<16 hex>` tokens replay (11/11 `oss_kinematics` tests pass; real workspace RPC returns `ok:true`, `total_executions=3` with bytes untouched).
- **Existing security controls**: deny-by-default RBAC/tier gating, token/socket symlink refusal, 0600 socket/token/audit/principals modes, sealed workspace state symlink/mode/hardlink/FIFO rejection, NLS Tier3 gate, airgap/seccomp/strace zero `AF_INET`, child env scrubbing.

## 3. Root-cause invariant clusters (deduplicated)

### Tier 0 — Silent corruption & durability lies (fix first)
**C1 — No Silent Genesis / fail-open trust boundary.**
`attach_audit_log_path` failure ignored at `main.rs:16013` (K1-02, K2, K3, K4, K11, K12); deleted/missing `.wright` stores accepted as `ok:true` empty and next write creates new genesis/seq 1 (K2, K8-02, K12-11); `anchor.key` missing/zero/truncated silently rotates (K2); unsigned `principals.db` lets offline role/tier escalation and corrupt principals silently ignored (K2, K3, K11); corrupt `capabilities.db` dropped table accepted as fresh; stale cached search returns `ok:true` (K2); `mde_policy.*` move resets kill switch to false (K11, K12-11); `ok:true` + advisory `ledger_error` on ledger write failures (K2/K3/K4/K5); corrupt `cicd.db` unsigned rows (K3).
**Fix invariant:** separate provisioning from runtime open; fail to Quarantined/Break-Glass on missing/tampered dedicated stores; bind auxiliary stores under journal trust root; `Result<CommitReceipt, HardError>` (no `ok:true` on persistence failure).

**C2 — Path confinement & trust-root binding.**
`.wright` symlink followed by `crud_*`, `vcs_*`, `apply_verified_transaction` (chmod/write/trash outside sandbox) (K8-01, K11); `principals.db` symlink followed by SQLite/chmod (K11); `WRIGHT_*` path override symlinks write outside sandbox (K11); Tier 0 `oss_audit_source_path` arbitrary path/symlink/FIFO read + excerpt echo (K11); secret denylist bypass via search/quarantine/transaction and symlink alias (K8-06, K11); pre-workspace RPCs read arbitrary paths (K8); workspace rename breaks path-bound journal MACs (K12-09).
**Fix invariant:** open `.wright` once as verified dirfd (`O_PATH|O_DIRECTORY|O_CLOEXEC`); all children via dirfd-relative no-symlink resolution (`openat2 RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS`); fd/inode-based denylist; explicit workspace-root identity rebinding only through verified operator action.
**Implementation guardrails (locked):** allowlist `SYS_openat2` in the SeccompBPF profile in the same commit as C2 path confinement (verify with seccomp active so it cannot silently EPERM); arbitrary audit/file reads open with `O_NONBLOCK` and verify `fstat` `S_ISREG` before reading, so FIFOs cannot hang a worker.

**C8 — Sensor/thermal/kill-switch authority.**
Kill switch not globally enforced across mutation paths (K5-01, K11, K12-11); sensor failure fails open (55 C lease fallback, 0 C kinematics/sentinel, 100% mem available) (K5-06); thresholds disagree (88/84/82/85 C) (K5-06); sentinel/rebalance advisory with hard-coded `thermal_dt_milli_per_sec:0`/`active_background_jobs:0` and ignored kill switch (K5-07); `backpressure_total` counts retries not queue rejections (K5-07); `thermal_ceiling_mc` ignored (K12-13).
**Fix invariant:** one authoritative fail-closed kill-switch latch persisted in trust root; one thermal/memory policy table with explicit `SensorState::Unavailable`; all mutations consult it before side effects; telemetry reports enforcement state truthfully.
**Sensor guardrail (locked):** never fabricate `55 C`/`0 C` on missing hwmon or `100%`/`8 GiB` on missing meminfo. `SensorState::Unavailable` sheds Tier 2 background/swarm concurrency to 0 and emits a CDDRM diagnostic; full kill-switch latching is reserved for mid-session sensor dropout (was live, then vanished) or explicit strict-hardware mode, so headless CI/VMs do not brick.

### Tier 1 — Poison-pill recovery loops & lifecycle ownership
**C3 — Recovery/startup poison pills & bounded boot parsing.**
Corrupt/oversized `settings.json`/`last_session.json` (`/dev/zero`, 64 MiB) abort with `std::bad_alloc` (K9-F1, `wright_settings.cpp:300,506,535`, `wright_docking.cpp:2534`); stale/duplicate daemon socket theft (K10, K12-20A); relative/empty `--socket` hang (K10); `WRIGHT_KERNELD` invalid override silently falls back (K1-05, K10); corrupt/truncated binary generic timeout; stale socket/token leftovers (K1-07); `SIGXFSZ` kills daemon leaving `.wright-tmp`/orphan DB lockout (K4-05/08, K12); RLIMIT_AS abort (K12); first-write failure orphan DB blocks artifacts (K4-08); audit EFBIG partial line + silent reset (K4-09/10); config split-brain `$HOME` vs `XDG_CONFIG_HOME` (K10); missing/read-only config paths silently fail (K10); unwritable HOME/XDG; bad display abort rc=134.
**Fix invariant:** bounded fstat byte-capped fallible config reads; one config hierarchy; pre-bind exclusive `flock`; validate socket/CLI/binary paths before event loop; explicit fail-closed startup into break-glass recovery with actionable diagnostics instead of generic 30 s timeouts.
**Implementation guardrail (locked):** install `SIG_IGN` for `SIGXFSZ` at daemon startup so `RLIMIT_FSIZE` returns `EFBIG` into the fail-closed error path instead of killing the process before `write()` can handle it.

**C4 — Process/job ownership & generation reconciliation.**
UI keeps stale `bash #1` after daemon restart (`job_list` empty) and PTY resize fails `job 1 not found`, no shell respawn (K6-01, K1-01); duplicate daemons/UI races orphan live processes and clobber socket/token (K10, K12-23); UI `SIGKILL`/`SIGTERM` leaves kerneld/Ring-1/PTY orphans (K1-08, K10, K12-23); disconnect leaves spawned jobs running (K6-08); layout restore/reset freeze (`QScrollArea::setWidget`, `resetLayout` >20 s) (K6-02); UI `cancelAllAsyncRpc` silently drops callbacks/latches (K6-06); supervisor fd use after lock release latent (K6-07); `watch_workspace` param contract mismatch silently no-ops (K6-04); scan join UI stall (K6-09).
**Fix invariant:** daemon generation IDs bound to jobs/PTYs/surfaces; reconcile/respawn on reconnect; parent-death signal + closed-pipe monitor for children; one daemon owner; layout restore/reset off critical UI thread or bounded/interruptible with deterministic state; async callback cancellation explicit.

### Tier 2 — Cascading exhaustion & blast-radius leakage
**C5 — IPC/protocol pre-auth bounds & semantics.**
Unauthenticated partial frames buffer unbounded (8×12 MiB → +98 MiB RSS, SIGABRT under low RLIMIT_AS) (K4-02/03); unknown-method name echoed unbounded into response + doubled audit (~16 MiB → >16 MiB response, RSS 237 MiB, audit 52 MB) (K7-F01); invalid-token ping amplification + event-loop audit blocking 9.24 ms (K7-F02); malformed `slot_id` silently falls back to global SHM memfd (K7-F03); zero-length frame queue amplification 20× (K7-F04); no read timeout/client cap (K7-F05); pipelined responses out of order (K7-F06, K6-05); wrong-type `workspace_root` clears root `ok:true`; lenient coercion/dup keys/missing `code` (K7-F07/08).
**Fix invariant:** pre-auth per-frame/queue caps; static error codes with zero echo; reject zero-length frames before queue; strict typed parameter decoding; tight per-client read timeouts and client cap.
**C5/C7 contract resolution (locked):** multiplex responses by `request_id`; FIFO ordering is required only within the same lane/session, never across lanes. Lane A gets a dedicated bounded fast path/worker/stream so a slow bulk RPC can never head-of-line block PTY/Lane A work. Do not impose cross-lane FIFO.

**C6 — Resource lifecycle, SHM & session reaping.**
SHM session slots leak on abrupt disconnect (16 slots + threads 8→24; 17th client silent `ok:true, shm_attached:false`) (K5-02, K8?); SHM lease fd-reuse race (K6-03); SHM timeout HOL blocks ping 179 ms (K6-10); completed-job eventfd retention up to 64 (K4-04); `rde_session_open` no cap (5000 sessions) (K4-17); kitty placements unbounded 500k → +62 MiB/92-110 ms paint (K4-12, K9-F7); repeated 20 MiB `open_buffer` grows daemon 29→95 MiB (K4-11); EMFILE busy-spin 91-98% CPU (K4-01); image caps hold but harness RSS high-water; `crud_create` accepts files >4 MiB that update refuses (K4-11).
**Fix invariant:** peer-lifecycle-bound leases (EPOLLHUP/pidfd) + generation-tagged slot handles; hard caps on per-client queues, sessions, placements, image bytes, eventfds; reserved spare fd / listener disarm on EMFILE; cache/RSS bounds with explicit eviction.

**C7 — Lane A isolation.**
FastControl FIFO shared by PTY `job_write` and bulk fast RPCs: 8 flood writers raise operator PTY p50 0.37→366.5 ms, max 520.6 ms (K5-04); heap evidence `rapid_governance.rs` standalone only, not wired (K5-05); SHM single-worker HOL (K6-10).
**Fix invariant:** dedicated bounded Lane A fast path/worker with strict budgets for lower lanes; never block Lane A behind bulk writes/locks.

### Tier 3 — Observability & degraded-mode drift
**C9 — UI/terminal deterministic rendering & input safety.**
Horizontal dock collapse pins height instead of width (K9-F2); large fonts expand capture window 1366x704→1366x970/1793x1418/1977x1550 (K9-F3); settings type coercion (`"14"`, `"no"`, `"abc"`, oversized tier persists) (K9-F4); read-only migration silent success (K9-F5); terminal Unicode width wrong for CJK/emoji/combining/ZWJ (K9-F6); widget paste emits full 4 MiB signal while pump caps 256 KiB (K9-F8); empty fontconfig header minHint shrink/control count drift (K9-F9).
**Fix invariant:** strict typed settings schema; non-zero minimum sizes / collapse orientation guards; UAX #29 grapheme cluster + Mode 2027 cell widths; bounded paste before signal emission; deterministic capture geometry.

**C10 — Active liveness, launch hygiene & diagnostics integration.**
`SIGSTOP` daemon renders healthy SHM with no watchdog (K1-03); cold-start freeze blocks 30 s generic timeout (K1-04); UI `--help` launches UI (K1-10); desktop/installer drift + stale offloaded paths (K10); wrong/unknown CLI flags ignored; launch PATH/SHELL hijack (K11); no session TTL/expiry (K3, K11).
**Fix invariant:** monotonic SHM heartbeat + UI `STALLED/FROZEN` state; per-phase boot timeouts/retries; strict CLI parsing; desktop/installer path generation validated; mainline diagnostics surfaces CDDRM findings.

## 4. CDDRM architecture (revised)

**CDDRM = Discovery + Recovery + Management**, sealed under `frontier_cddrm` journal + contracts.

### 4.1 Discovery pillar
- **Continuous discovery**: 12-pod fault sweep already executed; convert verified failure clusters into **deterministic simulation/testing (DST) scenarios**: virtual clock, seeded RNG, scripted IPC delivery/drop/reorder, storage crash-point injection, external invariant checkers on raw post-crash state/ledgers.
- **Regression seeds**: every fixed finding gets a permanent deterministic test/seed under `tests/catastrophe/` or Rust unit tests; never delete tests; shrink failing schedules to minimal repro.
- **Mainline AST/Diagnostics integration (M requirement)**: Discovery emits standard `ipc::DiagnosticItem` records (`file`, `line`, `col`, `severity`, `code` = finding/invariant ID, `tool` = `CDDRM Discovery` / `CDDRM Recovery`, `message`) so findings appear in the existing MDE **Diagnostics tree (`panel.diagnostics`, `diagTree_` Severity/Tool/Location/Code/Message, fed by `WrightMainWindow::runWorkspaceCheck()`), inline editor diagnostics, and the AST panel (`AstProximityPanel` summary/findings)** — not a separate hidden log. Add bounded kernel RPC `frontier_cddrm_diagnostics` returning discovery/recovery findings; `runWorkspaceCheck()` merges them with compiler/Premise-AST diagnostics; dock badge count updates via existing `diagnosticCountChanged`. No idle timers; on-demand/push only.
- **Finding classes emitted**: silent genesis/attach failures, missing/tampered anchors, unsigned/aux-store drift, kill-switch/policy mismatch, lease/slot leaks, queue saturation, stale jobs after recovery, layout/settings corruption, heartbeat freeze, etc., each with deterministic seed/test ID.

### 4.2 Recovery pillar (state machine — amended)

**DISCOVERY is not on the live hot path.** It is an external/on-demand feeder (DST sweeps, integrity probes, startup checks, seed corpus) that injects findings into `DETECTED` and the mainline Diagnostics/AST surfaces. Live runtime faults (SIGXFSZ, tampered anchor, thermal spike, kill-switch trip) jump directly `MONITORING -> DETECTED -> CONTAINMENT` in microseconds.

```
[DISCOVERY / PROBES / DST] --(findings/seeds)--> [Diagnostics + AST]

MONITORING --(live fault / trigger)--> DETECTED --> TRIAGE --> CONTAINMENT
                                           ^                        |
                               (higher-sev |                        v
                               preemption) |                     RECOVERY
                                           |                        |
                                           |                        v
                     CLOSED <-- VERIFIED_FAILBACK <--(pass)-- VERIFICATION
                                           ^                        |
                                           |          (fail / retry ceiling 2,
                                           |           flap guard)  v
                                           +-------------------> BREAK_GLASS
                                                              (absorbing; operator-only exit)
```
- **Failure/flap guard**: `RECOVERY` fault or `VERIFICATION` failure returns explicitly to `CONTAINMENT` with a strict retry ceiling (max 2 attempts) before latching into absorbing `BREAK_GLASS`.
- **Monotonic severity preemption**: a Tier 0 catastrophe firing during `RECOVERY`/`VERIFICATION` of a lower incident preempts straight back to `CONTAINMENT`; active containment is never downgraded.
- **Zero-persistence Break-Glass**: `wright-kerneld` binds UDS with zero dependency on `frontier_cddrm.db`, `principals.db`, `capabilities.db`, `settings.json`, or `last_session.json`; holds diagnostics strictly in bounded RAM, blocks all normal workspace mutations, and exposes only `frontier_cddrm_diagnostics` plus explicit operator-acknowledged repair/re-init commands.
- Catastrophe classes: invalid input/unknown fail-closed; security containment/kill switch; journal compromise; workspace loss; thermal runaway; memory exhaustion; storage exhaustion/corruption; kernel crash; operator abort.
- **RTO/RPO per store** (ISO/IEC 27031 / 22301 / NIST SP 800-34 aligned): sealed journals/ledgers RPO=0; policy/principals/kill-switch fail-closed (never reset); rebuildable caches/indexes RPO>0. Budgets explicit per subsystem, acknowledged by operator for Catastrophe; containment vs verified failback distinct.
- **Break-glass recovery mode**: minimal boot path independent of workspace config/layout/theme/active swarm; opens read-only diagnostics/repair shell even when all upper state is corrupt.

### 4.3 Management pillar
- Sealed incident ledger (`frontier_cddrm.db/.anchor/.lock`) with MAC-chained events: assessment, drill, recovery, verification, closure; `Result<CommitReceipt, HardError>` semantics (no `ok:true` on persistence failure).
- Operator tables/UI (OSS/Frontier CDDRM tab or dedicated panel) showing posture, class, severity, phase, RTO/RPO, plan steps, operator-ack, break-glass entry, and diagnostics-linked findings.
- Hardware-gated full-site items (TPM/DRTM, remote standby, power/fabric) remain explicitly hardware-gated; no fabricated claims.

## 5. Proposed remediation order (before unfreezing source edits)

1. **P0 integrity/security gates (C1/C2/C8)**: no silent genesis/attach failure; trust-root bind principals/capabilities/policy/cicd/cddrm; authoritative kill-switch latch; dirfd/no-symlink confinement + fd/inode denylist; fail-closed config/state tests.
2. **P0 lifecycle/recovery (C3/C4)**: pre-bind exclusive lock; config hierarchy + bounded fallible reads; socket/CLI/binary validation; parent-death/orphan cleanup; generation-bound job/PTY reconciliation/respawn; layout restore/reset freeze fix; watch_workspace param fix; explicit async cancel.
3. **P1 IPC/resource/lane A (C5/C6/C7)**: pre-auth caps/static errors/no echo; zero-frame reject; strict typed decode; ordering contract; peer-bound SHM/session/placement reaping with generation tags; EMFILE backoff; Lane A dedicated queue; wire `rapid_governance.rs`/TTS/ResourceGovernor into runtime.
4. **P1 observability/UI/terminal + CDDRM Discovery diagnostics (C9/C10)**: SHM heartbeat + STALLED/FROZEN; per-phase boot timeouts; strict settings schema + collapse/font/Unicode fixes; `frontier_cddrm_diagnostics` → Diagnostics tree / inline / AST panel; CDDRM sealed ledger + state machine + break-glass + RPC/UI.
5. **P1 verification/gates**: permanent regression tests under `tests/catastrophe/` + Rust/C++ tests; rerun `wright-terminal-test`, `wright-swarm-test`, `wright-dock-test`, `wright-ipc-test`; full `wright-ui --smoke-test` under existing 160 MiB/10 µs/0 idle-CPU gates; remove temporary instrumentation.
6. **Publish**: commit/push strictly MDE-only verified work to `origin/main` after green gates **and final M sign-off before `git push`** (no non-MDE repos/files). Before committing/pushing, scrub machine-specific paths (`/home/kira0/...`, `/tmp/opencode/...`) from committed docs/tests; every regression test/seed must use synthetic temp workspaces, not hardcoded user directories (`tests/catastrophe/` or Rust/C++ suites).

## 6. Acceptance gates for CDDRM fixes

- Tier 0 attacks: attach-failure/corrupt/missing/unsigned/symlink/move tests must fail closed with structured error and no silent genesis/seq resets; kill switch blocks all privileged mutations or enters break-glass; audit tamper/truncation rejects.
- Tier 1: daemon restart reconciles jobs/PTY; duplicate daemon exits cleanly; UI kill leaves zero orphan processes; corrupt/oversized config never aborts; corrupt binary/socket path fails fast with actionable error.
- Tier 2: unauth frames/zero-length/unknown methods bounded with zero echo; SHM slots reclaimed on disconnect; generation-tag prevents double release; Lane A p50 stays sub-ms under flood; EMFILE no busy-spin; sessions/placements/fds capped.
- Tier 3: `SIGSTOP` shows STALLED/FROZEN; diagnostics tree shows CDDRM findings alongside AST/compile problems; Unicode widths/geometry/settings strict; zero idle timers; memory gate unchanged.
