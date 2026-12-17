# Pod K12 — Cross-Cutting Chaos Sweep Matrix and CDRM Requirements

Status: active — completed 2026-12-17
Pod: K12 (chaos/DR tabletop scenarios and catastrophe synthesis)
Repo: `/home/kira0/wright-sde`
Scope: isolated temp sandboxes under `/tmp/opencode/catsweep-k12-*` only; no source edits, no builds, no git writes, no real runtime socket/config/`.wright` access, no secrets read or printed, no host-wide fault injection.

---

## 1. Executive summary

Pod K12 executed 24 scripted chaos scenarios (`K12-01` through `K12-24`, including split `K12-20A`/`K12-20B`) against the existing `/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld` and `/mnt/kira1/build/wright-sde/cmake/wright-ui` binaries, each in a fresh temp sandbox with temp `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `WRIGHT_SDE_DATA_DIR`, `WRIGHT_SDE_DB_PATH`, `WRIGHT_SDE_PREMISE_PATH`, and temp workspace copy. All scenarios ran to completion with bounded timeouts and child `RLIMIT_*` caps; every spawned process was terminated and final sweeps reported zero leftovers.

### Highest-priority verified gaps

| ID | Severity | VERIFIED gap | Primary evidence |
|---|---|---|---|
| G1 | CATASTROPHE | Whole `.wright` directory loss is silently treated as nominal empty state: an armed sovereignty kill-switch resets to `kill_switch_active=false` and all flight runs disappear, with `ok:true` and no incident. | K12-11; `crates/wright-kerneld/src/maia_ir.rs:433`, `:449-451`, `:633-640` |
| G2 | CATASTROPHE | A second daemon on the same socket silently unlinks the live daemon's socket, overwrites its token, and leaves the first daemon alive but unreachable as an orphan. | K12-20A; `crates/wright-kerneld/src/main.rs:15976-15977`, `:16012` |
| G3 | CATASTROPHE | Renaming/moving a workspace makes every sealed journal unreadable (`INTEGRITY_ERROR: journal sequence, bound or MAC mismatch`) because the MAC prefix includes the canonical workspace path; there is no authenticated relocation/reanchor path. | K12-09; `crates/wright-kerneld/src/maia_ir.rs:298`, `:314-318` |
| G4 | HIGH | Storage write failure (`RLIMIT_FSIZE` / SIGXFSZ) kills the daemon with exit `-25` (SIGXFSZ): an in-flight 4.5 MiB `crud_create` leaves a 4 MiB `.big.txt.wright-tmp.*` orphan on disk that persists across restart, and any `RLIMIT_FSIZE < 4 MiB` kills startup during SHM memfd `ftruncate`. | K12-15; `crates/wright-kerneld/src/shm_simd.rs:317`, `crates/wright-kerneld/src/crud.rs:676`, `crates/wright-kerneld/src/ffi_arena.rs:265` |
| G5 | HIGH | UI crash (`SIGKILL` of `wright-ui`) leaves the UI-spawned `wright-kerneld` and its `--internal-ring1-worker` orphaned and still serving the socket/token (an earlier run also left the interactive `/usr/bin/bash -i` PTY alive). | K12-23; `ui/src/main.cpp:5900-5903` (QProcess spawn), no parent-death handling observed |
| G6 | HIGH | Memory limit `RLIMIT_AS=48 MiB` makes the daemon panic with exit code `101` at `spawn kernel lane worker: ... Resource temporarily unavailable` instead of failing closed with a structured error; 64 MiB still works. | K12-16; `crates/wright-kerneld/src/main.rs:15891` |
| G7 | HIGH | `probe_system` ignores the supplied `thermal_ceiling_mc`: with `ceiling=1000` and `max_temp_mc=95000`, `thermal_throttled=false` and `throttle_state=WARM`. The missing-sensor path reports `thermal_throttled=false`/`UNAVAILABLE` (derived) with no catastrophe escalation. | K12-13; `crates/wright-kerneld/src/integrity.rs:2625`, `:2636`, `:2638` |
| G8 | HIGH | CDRM draft is not integrated: `cdr_assess`, `frontier_cdr_assess`, `cdr_incident_list`, `cdr_status` are denied as unknown methods (`POLICY_BLOCKED`), and `frontier_cdr.rs` is not listed in `lib.rs`; there is no live incident ledger, operator ack, RTO/RPO budget, or UI surface. | K12-01; `crates/wright-kerneld/src/lib.rs:1-60` (no `frontier_cdr`); `contracts/frontier_cdr.h` |
| G9 | MEDIUM | `wright-kerneld` CLI has no socket read timeout: against a fake peer that accepts and holds open, `ping` hung until externally killed at 2.5 s; a fake peer returning `{"status":"oldv99","ok":true}` was accepted with exit code 0 (no wire/version validation). | K12-17; `crates/wright-kerneld/src/cli.rs:1075-1101`, `:1110-1135` |
| G10 | MEDIUM | `set_workspace_root` hardcodes `recovered_transactions: 0`; startup `.wright/tx` recovery only scans the daemon's cwd (`recover_incomplete_transactions(&cwd)`), not workspaces later attached over RPC. | K12-01; `crates/wright-kerneld/src/main.rs:2821`, `:16410-16414` |

### Verified strengths (do not regress)

- Sealed journal DB/anchor corruption, truncation, interior SQL edits, deletion, symlink swap, and anchor tamper all fail closed with explicit `INTEGRITY_ERROR` on the affected engine (`K12-10`, `K12-12`).
- SIGKILL during active parallel sealed-journal writes recovered cleanly in all 8/8 iterations; both normal 64-byte and crash-intent 192-byte anchors were observed and replay verified `policy_ok=True`, `flight_ok=True` every time (`K12-19`).
- Repeated 12-cycle alternating SIGTERM/SIGKILL: 12/12 start successes, 0 hangs/timeouts, 0 orphan workers, 0 recovery failures; stale socket/token on all 6 SIGKILL cycles only; final journal state intact with 12/12 runs readable (`K12-24`).
- SIGTERM graceful shutdown exits 0 in ~7–16 ms and removes socket + token (`K12-01`, `K12-03`, `K12-24`).
- Token symlink at startup is refused (`exit_code=1`, victim untouched); token chmod 0644/empty/missing causes CLI fail-closed `POLICY_BLOCKED` rc=2; socket symlink at startup is replaced safely with victim untouched (`K12-06`, `K12-07`).
- Malformed RPC frame matrix (15 cases: bad length/tag/depth/trailing/auth/1 MiB junk) returned structured errors and the daemon stayed alive (`K12-05`); 120-connection storm + 160 parallel pings + 4 parallel heavy discharges had 0 errors (`K12-08`).
- Two daemons on the same workspace with different sockets serialized 48 concurrent sealed-journal mutations with 0 errors (`K12-20B`).
- UI settings/layout corruption (truncated JSON, wrong types, huge/negative values, zero-size layouts, unknown panels, symlink layout, broken audit chain) never crashed: every capture exited 0/saved PNG with zero zero-size visible dock groups; layout symlink victim untouched (`K12-21`). UI capture churn and unit tests (`wright-dock-test`, `wright-terminal-test`, `wright-swarm-test`) passed (`K12-22`).
- Power-loss simulation during daemon startup (`SIGKILL` at 50/250/600 ms) restarted cleanly 3/3 (`K12-19`).
- Kill-switch arms and persists, blocks `cicd_run_start(deploy=true)` and `cicd_rollback` with `POLICY_BLOCKED`, and tampered policy anchor fails closed (`K12-12`).

---

## 2. Method and harness

### 2.1 Harness and safety boundaries

Scripts created (owned by Pod K12 only):

- `docs/swarm/catastrophe/scripts/k12_chaos_harness.py` — sandbox/daemon lifecycle, temp env, framed MessagePack RPC client (`4-byte BE len + msgpack`), auth token read in-memory only (never logged/printed), pid/orphan inspection, `RLIMIT_*` child caps, result JSON writer.
- `docs/swarm/catastrophe/scripts/k12_probe_core.py` — K12-01…K12-13 (signals, malformed frames, socket/token tamper, storms, workspace, journal corruption, state loss, kill switch, thermal/airgap).
- `docs/swarm/catastrophe/scripts/k12_probe_resources.py` — K12-14…K12-18 (NOFILE/FD saturation, FSIZE/SIGXFSZ, AS memory, fake socket wire mismatch, operator mistakes).
- `docs/swarm/catastrophe/scripts/k12_probe_power_multi.py` — K12-19, K12-20A, K12-20B (power-loss kill -9 mid-write/startup, socket stealing, concurrent daemons).
- `docs/swarm/catastrophe/scripts/k12_ui_config.py` — K12-21…K12-23 (settings/layout corruption, multi-window/temp-window churn, UI unit tests, offline UI, UI SIGKILL orphan).
- `docs/swarm/catastrophe/scripts/k12_cycles.py` — K12-24 (12 repeated start/stop cycles).

Isolation and discipline:

- Every scenario used a fresh directory `/tmp/opencode/catsweep-k12-runs/<name>-<pid>-<ts>/` with `0700` root/runtime, copied `default.premise.conf`, fresh workspace seed files, and temp XDG/HOME. `WRIGHT_SESSION_TOKEN` was stripped from child env.
- RPC clients read `<sock>.token` in-memory only; no token value appears in logs, JSON, or this report. Only token path, mode, size, and rotation/change booleans were recorded.
- No `rm -rf`, no source edits, no builds, no git writes, no sudo/network, no writes to host `/sys` or real `~/.wright`/`~/.config`. Temp test files were unlinked only inside owned temp sandboxes.
- Child daemons were launched with `start_new_session=True` and per-scenario timeouts; spawned daemons were stopped via SIGTERM/SIGKILL as the test required, followed by sandbox cleanup sweeping any process referencing the sandbox root. Final process table checks showed zero `catsweep-k12` leftovers.
- Result JSON files (full observations): `/tmp/opencode/catsweep-k12-results/{core,resources,power_multi,ui_config,cycles}.json`; raw excerpt digest `/tmp/opencode/catsweep-k12-results/all_raw.txt`.

### 2.2 Verification status vocabulary

- `VERIFIED` — directly observed via scripted execution in this session (raw excerpts below).
- `DERIVED` — deduced from verified source lines and/or observed behavior, with reasoning shown.
- `UNVERIFIED` / `HARDWARE_GATED` — could not be executed within sandbox constraints (real ENOSPC filesystem, physical network loss, missing `/sys` thermal sensors, TPM/TXT/SEV, remote standby/site) and explicitly not claimed as tested.

### 2.3 Limitations

- Host-wide memory pressure, real disk-full (ENOSPC), and thermal/sensor hardware faults were not injected. Bounded substitutes used: child `RLIMIT_AS`, `RLIMIT_FSIZE`, read-only/missing `.wright`, `RLIMIT_NOFILE`, `probe_system` ceiling input, and `probe_airgap`.
- Draft CDRM code (`crates/wright-kerneld/src/frontier_cdr.rs`) was not compiled or executed (no builds allowed); integration status was verified by module list/RPC absence and contract read only.
- Physical airgap/network interface loss was not tested; fake socket servers and the daemon's `probe_airgap` seccomp/strace path were exercised instead.

---

## 3. Scenario matrix

| ID | Event class | Scenario (repro function) | Severity | Verification | Observed outcome (summary) |
|---|---|---|---|---|---|
| K12-01 | baseline | Boot, ping, `probe_system`, seed policy/flight/vcs, `set_workspace_root`, `watch_workspace`, CDR RPC absence, SIGTERM (`k12_probe_core.py:s01_baseline`) | INFO | VERIFIED | Boot 1086 ms cold; all seed RPCs OK; `cdr_*` methods all `POLICY_BLOCKED`; SIGTERM exit 0 in 15.8 ms; socket+token removed, audit JSONL retained. |
| K12-02 | process_crash | SIGKILL running daemon, stale socket/token, ring1 worker orphan check, restart, old token rejection (`s02_sigkill`) | HIGH | VERIFIED | exit -9; stale socket+token left; ring1 worker child exited (0 orphans); restart ready 124.3 ms; token rotated; old token `POLICY_BLOCKED`; kill-switch true + run1 persisted; SIGTERM exit 0. |
| K12-03 | process_crash | SIGTERM graceful cleanup then restart state read (`s03_sigterm`) | INFO | VERIFIED | exit 0 in 7.3 ms; socket/token removed; restart 81.3 ms; policy kill-switch true and runs `["run1"]` intact. |
| K12-04 | frozen_process | SIGSTOP daemon; 1 s RPC timeout; SIGCONT; 3 pause/resume cycles (`s04_sigstop`) | MEDIUM | VERIFIED | RPC timed out at 1005 ms (bounded client); ping after SIGCONT 0.28 ms; 3/3 stop/continue cycles OK. No daemon-side self-detection/failover. |
| K12-05 | protocol_abuse | 15 malformed/abusive RPC frames + wait-timeout + daemon liveness (`s05_malformed`) | MEDIUM | VERIFIED | Zero/deep/trailing/oversized/tag errors structured `decode error`; oversized length closed socket; truncated body waited until client 800 ms timeout; all auth denials `POLICY_BLOCKED`; daemon alive; ping OK. |
| K12-06 | socket_tamper | Unlink socket; replace with regular file; replace with symlink to victim; restart/stop (`s06_socket`) | MEDIUM | VERIFIED | Unlink -> clients ENOENT while daemon alive; SIGTERM removes regular-file socket; restart OK; symlink at socket path removed, victim untouched, new socket bound, ping OK. |
| K12-07 | security_tamper | Remove token; chmod 0644; empty token; symlink token at startup; restart recovery (`s07_token`) | HIGH | VERIFIED | CLI fail-closed rc=2 (`POLICY_BLOCKED`) for missing/empty/insecure-mode token; direct RPC still uses valid in-memory token under 0644; symlink token start exits 1 (`refusing to overwrite symlink bootstrap token path`), victim untouched; restart OK 251.8 ms, token mode 0600. |
| K12-08 | resource_pressure | 120 connect/disconnect + partial frames; 8x20 parallel ping; 4 parallel `rde_audit_log` (`s08_storm`) | MEDIUM | VERIFIED | Storm 0 aborts; 160/160 parallel pings OK, p50 1.37 ms, p99 5.63 ms; 4/4 heavy OK; SIGTERM exit 0. |
| K12-09 | workspace_loss | Rename workspace while running; query old/new paths; restart old cwd fails; restart renamed works (`s09_workspace`) | HIGH | VERIFIED | Ping (Lane A) still OK; old path `IO_ERROR`; `set_workspace_root(old)` invalid; new/renamed path sealed journals fail `INTEGRITY_ERROR: journal sequence, bound or MAC mismatch`; restart at renamed path OK 121.3 ms but state still unreadable. |
| K12-10 | storage_corruption | 8 sealed-journal mutations: truncated DB, truncated/missing anchor, missing DB, interior SQL edit, DB symlink, garbage `oplog.db` (`s10_journal_corrupt`) | HIGH | VERIFIED | Policy tamper/truncation -> `INTEGRITY_ERROR` and clear refused; flight interior edit/symlink/missing anchor -> `INTEGRITY_ERROR`; unrelated engine unaffected; `vcs_init` on garbage oplog -> error; ping/other engines continue. No global incident/UI alert. |
| K12-11 | workspace_loss | Move entire `.wright` away; restart; read policy/flight. Plant unauthenticated and malformed `.wright/tx/journal.json`; startup recovery (`s11_state_loss_tx`) | CRITICAL | VERIFIED | Before: kill_switch=true, runs `["run1"]`. After `.wright` moved: `kill_switch_active:false`, runs `[]`, `ok:true` — silent reset. Planted/malformed tx journals retained/refused with stderr; victim unchanged. |
| K12-12 | security_containment | Arm kill-switch, status, deploy/rollback attempts, restart persistence, tamper anchor, clear attempt, ping (`s12_killswitch`) | HIGH | VERIFIED | Arm OK 1.86 ms; deploy + rollback `POLICY_BLOCKED` (`Sovereignty Kill-Switch ACTIVE (...) blocked`); persists across restart (same MAC); tampered anchor -> `INTEGRITY_ERROR: database differs from its external anchor`; clear refused; ping still OK (Lane A transport). |
| K12-13 | thermal_sensor | `probe_system` normal + `ceiling=1000` + negative ceiling; `probe_airgap /bin/true`, `/bin/echo ok`, missing binary (`s13_thermal`) | HIGH | VERIFIED | `max_temp_mc=95000`, driver coretemp, `thermal_throttled=false`, state WARM; with `ceiling=1000` still `throttled=false`; airgap isolated true (`seccomp_bpf+strace`, `network_blocked=true`) 12–15 ms; missing binary structured error. Missing-sensor path DERIVED/HARDWARE_GATED. |
| K12-14 | resource_exhaustion | Child `RLIMIT_NOFILE` 32/64/128/256; 24 seq + 8 parallel pings; hold 80 idle conns then release (`s14_nofile`) | MEDIUM | VERIFIED | All limits booted and served normal traffic with 17 open fds; under 80 held connections, ping failed at limits 32 and 64 (`ping_sat=False`) and succeeded at 128/256; after release ping recovered True in all cases; SIGTERM exit 0. |
| K12-15 | storage_exhaustion | Child `RLIMIT_FSIZE` 1 MiB/4 MiB; 4.5 MiB `crud_create` at 4 MiB; read-only `.wright`; `.wright` as regular file; state file chmod 0400 (`s15_fsize_storage`) | HIGH | VERIFIED | FSIZE=1 MiB: startup killed exit -25 (SIGXFSZ). FSIZE=4 MiB: boot 124 ms; 4.5 MiB CRUD -> transport EOF, exit -25, leftover `.big.txt.wright-tmp.*` 4194304 B persisting after restart; policy intact, `big.txt` NOT_FOUND. chmod 0500 `.wright` auto-repaired to 0700; state files 0400 -> `INTEGRITY_ERROR: unsafe state file type...`; `.wright` regular file -> `INTEGRITY_ERROR: unsafe .wright directory`, ping OK. True ENOSPC UNVERIFIED. |
| K12-16 | memory_exhaustion | Child `RLIMIT_AS` 1024/256/128/64/48 MiB after seeded workspace (`s16_memory`) | HIGH | VERIFIED | Baseline RSS 27952 KiB. 1024–64 MiB: boot, ping, probe, checkpoint, runs all OK. 48 MiB: start failed exit 101 with Rust panic at `main.rs:15891 spawn kernel lane worker: ... Resource temporarily unavailable`. Host-wide pressure UNVERIFIED. |
| K12-17 | upgrade_wire_mismatch | Fake UDS servers: garbage text, bad tag, huge length, truncated close, wrong version, hold open, close immediately; CLI + direct RPC (`s17_wire`) | MEDIUM | VERIFIED | Malformed/truncated/close cases rejected rc=1 with structured errors; `wrong_version` `{"status":"oldv99","ok":true}` accepted rc=0; `hold_forever` CLI timed out externally at 2503 ms with rc=None (no internal timeout); real daemon ping version 4.0.0. |
| K12-18 | operator_error | CLI bad/missing/duplicate flags, unknown subcommand; daemon unknown arg, read-only runtime, socket under file, >108-char socket, cwd is file (`s18_operator_mistakes`) | LOW | VERIFIED | CLI errors rc=1/2 with usage; daemon unknown arg rc=2; read-only runtime rc=1 Permission denied; socket under file rc=1 File exists; overlong socket rc=1; cwd-is-file Popen `NotADirectoryError`. |
| K12-19 | power_loss | 8 iterations: 4 writer threads sending `mde_policy_kill_switch` + `flight_checkpoint_save`, SIGKILL at 4–200 ms, restart + read; 3 startup SIGKILLs at 50/250/600 ms (`s19_powerloss`) | HIGH | VERIFIED | All 8/8 restarts `policy_ok=True`, `flight_ok=True`, zero INTEGRITY errors; anchors 64 and 192 B observed; runs grew 1→8. Startup kills 3/3 restarted OK (1.75–1.87 s cold) with ping+policy OK. |
| K12-20A | multi_instance | Start second daemon on same socket while first serving (`s20_multi_instance`) | CRITICAL | VERIFIED | d2 ready 165.6 ms, socket inode changed, token rotated; d1 alive but unreachable; d2 SIGTERM exit 0; ping after d2 stop failed; d1 still alive orphan (`d1_still_alive_orphan=True`). |
| K12-20B | multi_instance | Two daemons, same workspace, different sockets, 48 concurrent policy/checkpoint writes (`s20_multi_instance`) | HIGH | VERIFIED | Both started; 48 concurrent ops, 0 errors; wall 55.9 ms; both final status/runs reads OK (`ksA=ksB=false`, runs=1). |
| K12-21 | config_corruption | UI `--capture-layout` with truncated/wrong-type/unreadable settings, truncated/zero-size/unknown/collapsed layouts, layout symlink, broken settings audit chain (`s21_ui_config`) | MEDIUM | VERIFIED | All cases rc=0, `saved=True`, PNG 260688 B (except comparisons), zero zero-size dock groups; baseline 3 visible content groups; zero-size layout gave positive sizes 458/495/362; collapsed gave 36/36/4 + floating 278x218; symlink victim untouched; corrupt settings files left unchanged on disk. |
| K12-22 | multi_window_churn | 4 sequential + 2 concurrent UI capture windows in isolated HOME; `wright-dock-test`, `wright-terminal-test`, `wright-swarm-test` (`s22_ui_churn`) | MEDIUM | VERIFIED | All 4 seq and 2 concurrent captures rc=0/saved, 0 sandbox processes after; unit tests rc=0 (PASS dock-header-overflow; ALL FLUID/KITTY TESTS PASSED; ALL SWARM FRONTIER TESTS PASSED). |
| K12-23 | network_airgap_loss | UI autoSpawn disabled + dead socket; normal UI auto-spawn + SIGKILL only UI PID (`s23_ui_offline`) | MEDIUM | VERIFIED | Offline-no-autospawn: UI alive at 2.5 s, no kerneld spawned, clean SIGTERM exit -15, 0 leftovers. Autospawn UI ready 3709 ms; UI SIGKILL leaves kerneld + ring1 worker alive (`daemon_survived_ui_sigkill=True`), ping still OK, socket/token remain (2 leftover procs); cleaned by sandbox teardown. |
| K12-24 | cycle_stability | 12 alternating SIGTERM/SIGKILL start/stop cycles, state mutation each cycle, final read (`k12_cycles.py`) | INFO | VERIFIED | 12/12 starts, 0 failures, 0 hangs, 0 orphans, 12/12 pings/policy/checkpoint OK, 12/12 final runs readable; stale socket+token exactly on 6/6 SIGKILL cycles; boot min 81.2 ms / median 102.6 ms / max 1088.4 ms (first cold index); cleanup leftovers 0. |

---

## 4. Catastrophe class matrix (detect / contain / recover / Lane A / evidence / RTO-RPO)

Status legend: `VERIFIED` = actual run; `DERIVED` = source/run reasoning; `UNVERIFIED/HARDWARE_GATED` = not executed.

| Catastrophe class | Probe(s) | Detect in current MDE | Contain | Recover | Preserves Lane A | Seals evidence / incident | RTO / RPO behavior | Verdict |
|---|---|---|---|---|---|---|---|---|
| Process crash (SIGTERM/SIGKILL/SIGSTOP) | K12-02, 03, 04, 19, 24 | Client sees EOF/timeout; UI source has 3-attempt auto-recovery banner (`ui/src/main.cpp:5593-5650`); no catastrophe classification. | None beyond process death; no fencing against duplicate daemons (G2). | Warm restart 81–124 ms; cold ~1.1–1.4 s; stale socket/token overwritten on restart; token rotated; SIGKILL mid-write 8/8 clean. | Ping survives SIGSTOP resume; UI PTY orphan on SIGKILL (G5). | RBAC audit JSONL retained; no sealed catastrophe incident record. | Measured daemon RTO ~0.08–0.13 s warm; no explicit RPO budget/ack. | VERIFIED (K12-19/24 clean); G2/G5 unresolved. |
| Power loss mid-journal write | K12-19 | Next `journal::read` validates anchor (64/192 B) and sequence/MAC; observed 8/8 OK. | Sealed intent-anchor protocol (`maia_ir.rs:646`) prevents partial state exposure. | Restart + replay OK all 8 iterations; runs increment 1→8. | Ping works after restart. | Journal+anchor sealed; no separate incident ledger entry noting crash. | Committed writes preserved; no explicit durable-ack/RPO assertion layer. | VERIFIED 8/8; explicit RPO contract DERIVED missing. |
| Storage corruption (`.wright` DB/anchor) | K12-10, 12 | Specific RPC returns `INTEGRITY_ERROR`; daemon stays healthy. | Fail-closed per engine; write/clear refused; tamper not laundered. | Manual restore from copy required; no automatic quarantine/restore orchestration. | Ping/other engines continue. | Sealed anchor detects tamper; no incident record/operator banner. | Recovery time untracked; no checkpoint/rollback orchestration. | VERIFIED fail-closed; recovery orchestration missing (DERIVED). |
| Whole workspace state loss | K12-11, 09 | NOT detected: missing `.wright` returns default nominal; renamed path yields INTEGRITY_ERROR. | None for missing state (kill switch silently clears); rename fails closed. | Cannot recover without external copy; rename fails due path-bound MAC. | Ping stays OK; kill-switch protection lost in missing-state case. | No incident; no external manifest/witness. | Hidden data loss possible; no RTO/RPO tracking. | VERIFIED critical hidden-loss gap (G1/G3). |
| Storage exhaustion / write failure | K12-15 | No preflight or SIGXFSZ handler; write failure terminates daemon (-25) or fails startup (-25). | None; daemon dies mid-write, leaves `.wright-tmp`; kill-switch/fail-closed not applied. | Restart works, uncommitted `big.txt` NOT_FOUND, orphan temp persists. | Ping/UI lose connection during death. | No incident ledger. | Recovery ~124 ms restart but temp leak persists; real ENOSPC UNVERIFIED. | Verified substitute; real disk-full HARDWARE_GATED. |
| Memory exhaustion | K12-16 | `probe_system` reports RSS/host mem but no admission/breaker; 48 MiB raises Rust panic exit 101. | None; panic abort at 48 MiB; 64 MiB+ fully functional. | Manual restart; no automatic degraded mode. | At 64 MiB ping/policy/checkpoint all OK; below floor daemon dies. | No incident. | 64 MiB floor observed; host exhaustion UNVERIFIED. | Verified child-limit behavior; host-wide UNVERIFIED. |
| Thermal runaway / missing sensors | K12-13 | `probe_system` returns temp/throttle state; ignores `thermal_ceiling_mc`; missing sensors derived `unavailable` + `throttled=false`. | No active thermal containment observed beyond status flags. | N/A. | N/A. | No CDRM link. | Draft thresholds (`frontier_cdr.rs:49-53`) unwired. | Ceiling behavior VERIFIED; missing sensor DERIVED/UNVERIFIED. |
| Network / airgap loss | K12-17, 23; K12-13 airgap probe | Malformed/closed fake peers rejected; dead socket UI stays alive with autoSpawn off (source banner); wrong version accepted rc=0; CLI hangs on silent peer. | `probe_airgap` blocks AF_INET/AF_INET6 (`seccomp_bpf+strace`, `network_blocked=true`). | Auto-spawn in UI creates fresh daemon (3.2–3.7 s); CLI needs external timeout. | Offline UI alive; no crash. | No incident; version mismatch not detected. | Retry/backoff source only; no RTO/RPO policy. | Local wire tests VERIFIED; physical loss UNVERIFIED/HARDWARE_GATED. |
| Security lockdown / kill-switch | K12-12, 11 | `mde_policy_status` reports active; deploy/rollback blocked; anchor tamper -> INTEGRITY_ERROR. | Blocks CD promotion/rollback/handoff/policy certify; does not stop all RPC or incident lifecycle. | Persists across restart; tamper fails closed; clearing allowed by operator when intact. | Ping/Lane A transport unaffected. | Policy journal sealed + MAC; no CDRM incident record/ack flow. | No RTO/RPO or operator ack. | VERIFIED core; state-loss bypass via G1. |
| Corrupted config / layout | K12-21 | UI falls back to defaults; source validation/restore checks (`wright_settings.cpp:291`, `wright_docking.cpp:2173`). | No crash; zero zero-size groups; symlink victim unchanged. | UI launches cleanly ~2.2–3.4 s; corrupt files left in place (not repaired/backed up). | Lane A UI usable. | Settings audit `sanityProblems` exists (`wright_settings.cpp:521`); broken chain test rc=0, no visible banner checked via capture. | No RTO/RPO; no incident record. | VERIFIED UI resilience; repair/notice gap. |
| Upgrade / wire mismatch | K12-17 | Malformed frames detected; version/status not validated (`oldv99` accepted); no handshake negotiation. | Bad tags/lengths closed; silent peer holds CLI. | Manual only. | N/A. | No incident. | CLI hang >2.5 s external timeout. | VERIFIED fake-peer; real version upgrade UNVERIFIED. |
| Operator mistake | K12-18 | CLI/daemon validate flags and paths; exit rc=1/2 with error text. | Fail before serving/binding. | Fix args/path and retry. | No impact. | No incident. | Immediate failure (<1 s). | VERIFIED. |
| Multi-window / temp-window churn | K12-20A/B, 22, 23 | UI captures rc=0 with no leftover; second daemon same socket not rejected; UI crash orphans daemon/PTY. | None for duplicate socket (steals); flock protects same-workspace different-socket writes. | Clean captures; orphan requires external cleanup; state readable across restarts. | UI windows render; PTY shell orphaned after UI SIGKILL. | No incident. | Capture ~2.2–3.4 s; UI auto-spawn ready ~3.2–3.7 s. | VERIFIED; G2/G5 unresolved. |
| Standby failover / remote site / TPM | — | Draft CDRM has `standby_available`/failover step, live `flight_failover_resume` source exists (`flight_recorder.rs:338`), not exercised. | — | — | — | — | — | UNVERIFIED / HARDWARE_GATED; must not be claimed as verified. |

---

## 5. Detailed evidence (raw excerpts)

All excerpts below are copied verbatim from the result JSON `raw_excerpt` fields (harness truncation marker `...<truncated>` preserved where present).

### K12-01 — Baseline boot, health, CDR RPC absence, graceful shutdown

Repro: `k12_probe_core.py:s01_baseline`. Source anchors: `crates/wright-kerneld/src/main.rs:15967` (serve loop), `crates/wright-kerneld/src/lib.rs:437` (wire format).

```text
daemon start ok=True boot_ms=1086.1 pid=400217 log=d-start1.log
RPC ping -> transport_ok=True resp_ok=True code=ok latency_ms=0.12 resp={"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 1516, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 1516, "kernel_us": 1, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532...<truncated>
RPC cdr_assess -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=None resp={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'local-operator' (Tier3Commit) denied 'cdr_assess' (requires Tier3Commit)", "exec_ns": 43109, "kernel_ns": 39704, "kernel_us": 39, "ok": false, "queue_wait_ns": 23167, "status": "POLICY_BLOCKED"}
RPC frontier_cdr_assess -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=None resp={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'local-operator' (Tier3Commit) denied 'frontier_cdr_assess' (requires Tier3Commit)", "exec_ns": 66582, "kernel_ns": 63171, "kernel_us": 63, "ok": false, "queue_wait_ns": 24416, "status": "POLICY_BLOCKE...<truncated>
RPC cdr_incident_list -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=None resp={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'local-operator' (Tier3Commit) denied 'cdr_incident_list' (requires Tier3Commit)", "exec_ns": 47937, "kernel_ns": 44588, "kernel_us": 44, "ok": false, "queue_wait_ns": 27233, "status": "POLICY_BLOCKED"...<truncated>
RPC cdr_status -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=None resp={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'local-operator' (Tier3Commit) denied 'cdr_status' (requires Tier3Commit)", "exec_ns": 52931, "kernel_ns": 49021, "kernel_us": 49, "ok": false, "queue_wait_ns": 22101, "status": "POLICY_BLOCKED"}
SIGTERM -> exit_code=0 elapsed_ms=15.8 needed_sigkill=False
post-SIGTERM artifacts socket_exists=False token_exists=False audit_exists=True
```

Also verified: `mde_policy_kill_switch` 1.86–2.74 ms, `flight_checkpoint_save` 2.06 ms, `set_workspace_root` returned `recovered_transactions: 0`, `watch_workspace` watched 2 dirs, `rde_audit_log` `chain_valid: true`, `oss_audit_verify_chain` `valid`/4 links.

### K12-02 — SIGKILL crash, stale artifacts, orphan worker check, token rotation

Repro: `k12_probe_core.py:s02_sigkill`. Source anchors: `main.rs:15967`, `:16159`, `:16286`.

```text
start1 ok=True boot_ms=1429.9 pid=400288
SIGKILL -> exit_code=-9 elapsed_ms=3.2 children_before=[{'pid': 400368, 'cmd': '/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld --internal-ring1-worker --ipc-fd 10'}]
post-SIGKILL stale socket_exists=True token_exists=True orphans_left=0
restart ok=True boot_ms=124.3 pid=400388 log=d2-start1.log
restart token_rotated=True
RPC mde_policy_status -> transport_ok=True resp_ok=True code=OK latency_ms=2.25 resp={"exec_ns": 1480545, "kernel_ns": 1460499, "kernel_us": 1460, "kill_switch_active": true, "ok": true, "queue_wait_ns": 64713, "reason": "k12 drill", "state_mac": "2efd9d459fde9cb34d1df1c90ffd4ac2a20bde247afcfd9a690acb97afb372f3", "tripped_by": "local-oper...<truncated>
RPC flight_list_runs -> transport_ok=True resp_ok=True code=OK latency_ms=1.99 resp={"anchor_mac": "11311eccc18d1dbc256ae5df878c450a4f4cf1cd14ae5b7d49f0b81ed0c58273", "exec_ns": 1312153, "kernel_ns": 1293557, "kernel_us": 1293, "ok": true, "queue_wait_ns": 39539, "runs": ["run1"]}
RPC ping(old_token) -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=2.98 resp={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "exec_ns": 45159, "kernel_ns": 45159, "kernel_us": 45, "ok": false, "queue_wait_ns": 0, "status": "POLICY_BLOCKED"}
SIGTERM post-restart -> exit_code=0
```

Interpretation: crash artifacts are expectedly stale (socket + token remain after SIGKILL), but restart overwrites both safely and rotates the token; prior state survives. The ring1 worker did not survive as an orphan in this run.

### K12-03 / K12-04 — Graceful SIGTERM and frozen SIGSTOP

Repro: `k12_probe_core.py:s03_sigterm`, `s04_sigstop`.

```text
SIGTERM -> exit_code=0 elapsed_ms=7.3 needed_sigkill=False socket_exists=False token_exists=False
restart ok=True boot_ms=81.3
RPC mde_policy_status -> transport_ok=True resp_ok=True code=OK latency_ms=0.96 resp={"exec_ns": 663533, "kernel_ns": 647906, "kernel_us": 647, "kill_switch_active": true, "ok": true, "queue_wait_ns": 13402, "reason": "k12 drill", "state_mac": "0035d201e8cceab559f2485bced7bc6c0599565af925b6d389f6edae8d58ea69", "tripped_by": "local-operator"}
RPC flight_list_runs -> transport_ok=True resp_ok=True code=OK latency_ms=0.76 resp={"anchor_mac": "4c97c78e1dcac5b779057f48f39273f6405a4be35a44097582f4e452368f5697", "exec_ns": 575868, "kernel_ns": 565739, "kernel_us": 565, "ok": true, "queue_wait_ns": 12873, "runs": ["run1"]}

SIGSTOP -> ping with 1.0s timeout: ok=False err=TimeoutError: timed out elapsed_ms=1005.0
RPC ping(after SIGCONT) -> transport_ok=True resp_ok=True code=ok latency_ms=0.28 resp={"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 5663, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 5663, "kernel_us": 5, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532...<truncated>
stop/continue cycles ok=3/3
```

`SIGSTOP` demonstrates a client-side timeout is possible for a direct Python client; the CLI itself lacks a read timeout (K12-17).

### K12-05 — Malformed RPC frames

Repro: `k12_probe_core.py:s05_malformed`. Source anchors: `lib.rs:437` (decoder depth/tag checks), `main.rs:16063` (read buffer/frame handling), `main.rs:16211` (decode error reply).

```text
malformed[close_without_data] len=0 ok=True reply=null elapsed_ms=0.072
malformed[zero_length_frame] len=4 ok=True reply={"error": "decode error: truncated messagepack frame", "kernel_ns": 0, "kernel_us": 0, "ok": false} elapsed_ms=0.146
malformed[invalid_tag_c1] len=5 ok=True reply={"error": "decode error: unsupported messagepack tag: 0xc1", "kernel_ns": 0, "kernel_us": 0, "ok": false} elapsed_ms=0.144
malformed[truncated_body_declared_10] len=12 ok=True reply="TimeoutError: timed out" elapsed_ms=800.955
malformed[oversized_declared_len] len=5 ok=True reply="EOFError: socket closed after 0/4 bytes" elapsed_ms=0.277
malformed[nested_depth_70] len=75 ok=True reply={"error": "decode error: messagepack nesting depth exceeds 64", "kernel_ns": 0, "kernel_us": 0, "ok": false} elapsed_ms=0.226
malformed[trailing_bytes_after_map] len=10 ok=True reply={"error": "decode error: trailing bytes after root value", "kernel_ns": 0, "kernel_us": 0, "ok": false} elapsed_ms=0.167
malformed[text_not_map] len=9 ok=True reply={"error": "request must be a MessagePack map", "exec_ns": 14863, "kernel_ns": 59, "kernel_us": 0, "ok": false, "queue_wait_ns": 22421} elapsed_ms=0.246
malformed[map_missing_method] len=13 ok=True reply={"error": "missing 'method' field", "exec_ns": 14661, "kernel_ns": 121, "kernel_us": 0, "ok": false, "queue_wait_ns": 14394} elapsed_ms=0.189
malformed[method_not_str] len=13 ok=True reply={"error": "missing 'method' field", "exec_ns": 1358, "kernel_ns": 86, "kernel_us": 0, "ok": false, "queue_wait_ns": 16641} elapsed_ms=0.19
malformed[unknown_method] len=43 ok=True reply={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'no_such_method' (requires Tier3Commit)", "exec_ns": 57486, "kernel_ns": 42615, "kernel_us": 42, "ok": false,...<truncated> elapsed_ms=0.299
malformed[missing_token] len=17 ok=True reply={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unauthenticated' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "exec_ns": 23845, "kernel_ns": 23845, "kernel_us": 23, "ok": false, ...<truncated> elapsed_ms=0.202
malformed[wrong_token] len=45 ok=True reply={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "exec_ns": 17010, "kernel_ns": 17010, "kernel_us": 17, "ok": false, "queue_w...<truncated> elapsed_ms=0.183
malformed[params_wrong_type] len=44 ok=True reply={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "exec_ns": 12021, "kernel_ns": 12021, "kernel_us": 12, "ok": false, "queue_w...<truncated> elapsed_ms=0.172
malformed[1MiB_frame_wrong_token] len=1048618 ok=True reply={"code": "POLICY_BLOCKED", "error": "POLICY_BLOCKED: actor 'unknown' (Tier0Observe) denied 'ping' (requires Tier0Observe)", "exec_ns": 42034, "kernel_ns": 42034, "kernel_us": 42, "ok": false, "queue_w...<truncated> elapsed_ms=2.44
RPC ping(after malformed) -> transport_ok=True resp_ok=True code=ok latency_ms=0.2 resp={"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 5137, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 5137, "kernel_us": 5, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532...<truncated>
daemon_alive=True rc=None stderr_tail='indexed 8348 capabilities in 1225 ms (Tier0=39, Tier1=29, Tier2=8183, Tier3=198, collisions=85/172, bound=14)\n'
```

Derived gap: a client that sends only a frame header plus a prefix of the body keeps the connection in `read_buf` until client close; no server-side per-connection idle deadline was observed in the `serve_uds_with_stop` poll loop. This is a bounded-resource risk for many slowloris connections.

### K12-06 / K12-07 — Socket and token tamper

Repro: `k12_probe_core.py:s06_socket`, `s07_token`. Source anchors: `main.rs:15970` (socket bind/remove), `main.rs:15934` (token write/symlink refusal), `cli.rs:1036` (token read & permission check).

```text
unlink socket -> client ping ok=False err=FileNotFoundError: [Errno 2] No such file or directory daemon_alive=True
regular-file socket: before_stop={'is_file': True, 'size': 12} after_sigterm_stop={'socket_exists': False, 'token_exists': False, 'socket_is_file': None} restart_ok=True ping=True
symlink socket -> victim untouched=True sock_is_socket=True restart_ok=True ping_ok=True

remove token -> CLI ping rc=2 stdout='{"ok":false,"code":"POLICY_BLOCKED","status":"POLICY_BLOCKED","error":"POLICY_BLOCKED: actor \'unauthenticated\' (Tier0Observe) denied \'ping\' (requires Tier0Obser' stderr=''
token chmod 0644 -> CLI rc=2 stderr=''; direct RPC ok=True
empty token -> CLI rc=2 stdout='{"ok":false,"code":"POLICY_BLOCKED","status":"POLICY_BLOCKED","error":"POLICY_BLOCKED: actor \'unauthenticated\' (Tier0Observe) denied \'ping\' (requires Tier0Obser' stderr=''
token symlink at startup -> start_ok=True exit_code=1 victim_unchanged=True
log: using fresh capabilities.db (<300s, 8348 tools)
daemon failed on /tmp/opencode/catsweep-k12-runs/s07-token-400211-1797501619092/runtime/wright-sde.sock: refusing to overwrite symlink bootstrap token path

after removing symlink restart ok=True boot_ms=251.8 ping_ok=True token_mode=0o600
```

Note: `start_ok=True` in the harness line for the symlink case reflects wait_ready=False (process launched); the observed exit code is 1. Also note chmod 0644 blocks the CLI token loader but an already-running daemon still accepts the valid token over direct RPC (server validates token hash, not token-file mode); restart restores mode 0600.

### K12-08 — Storm and parallel load

Repro: `k12_probe_core.py:s08_storm`.

```text
connect storm 120 (mix partial/close) aborted=0 post_storm_ping_ok=True err=None
parallel ping 8x20 successes=160/160 errors=0 p50_ms=1.37 p99_ms=5.63 wall_ms=42.0
parallel heavy 4x rde_audit errors=0 alive=True stop={'exit_code': 0, 'elapsed_ms': 7.3, 'needed_sigkill': False}
```

### K12-09 — Workspace rename and path-bound sealed journals

Repro: `k12_probe_core.py:s09_workspace`. Source anchors: `main.rs:2791` (`set_workspace_root`), `maia_ir.rs:298` (`Signer::new` canonicalize), `maia_ir.rs:314-318` (MAC prefix includes workspace root bytes).

```text
RPC ping(after ws rename) -> transport_ok=True resp_ok=True code=ok latency_ms=0.14 resp={"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 2448, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 2448, "kernel_us": 2, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532...<truncated>
RPC mde_policy_status(old_path) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.23 resp={"error": "IO_ERROR: No such file or directory (os error 2)", "exec_ns": 36710, "kernel_ns": 29754, "kernel_us": 29, "ok": false, "queue_wait_ns": 8060}
RPC flight_list_runs(old_path) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.15 resp={"error": "IO_ERROR: No such file or directory (os error 2)", "exec_ns": 27047, "kernel_ns": 24418, "kernel_us": 24, "ok": false, "queue_wait_ns": 10580}
RPC set_workspace_root(old_path) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.18 resp={"error": "invalid workspace_root: /tmp/opencode/catsweep-k12-runs/s09-workspace-400211-1797501624416/ws", "exec_ns": 30396, "kernel_ns": 28166, "kernel_us": 28, "ok": false, "queue_wait_ns": 11193}
RPC mde_policy_status(new_path) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.61 resp={"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 495460, "kernel_ns": 492491, "kernel_us": 492, "ok": false, "queue_wait_ns": 10391}
RPC flight_list_runs(new_path) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.66 resp={"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 496231, "kernel_ns": 492841, "kernel_us": 492, "ok": false, "queue_wait_ns": 13853}
restart with missing old cwd: ok=False exit=None err="FileNotFoundError: [Errno 2] No such file or directory: '/tmp/opencode/catsweep-k12-runs/s09-workspace-400211-1797501624416/ws'\n"
restart at renamed ws ok=True boot_ms=121.3 ping_ok=True
RPC mde_policy_status(renamed) -> transport_ok=True resp_ok=False code=ERR latency_ms=1.41 resp={"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 973388, "kernel_ns": 943876, "kernel_us": 943, "ok": false, "queue_wait_ns": 31964}
```

Derived: because the MAC prefix is `(domain, engine_name, canonical_root_path)` (`maia_ir.rs:314-318`), any workspace moved/restored to a different path (a normal DR restore action) becomes unreadable and fails closed with no relocation mechanism. Restarting at the old (missing) cwd cannot even spawn (`main.rs:16305` process cwd dependency).

### K12-10 — Sealed journal corruption matrix

Repro: `k12_probe_core.py:s10_journal_corrupt`. Source anchors: `flight_recorder.rs:525` (tamper/tail-loss/missing DB tests), `maia_ir.rs:633` (`read`), `mde_policy.rs:385` (tamper tests).

```text
[truncated_policy_db] start_ok=True policy_status=ERR flight_list=OK ks_clear=ERR vcs_init=OK
  policy_status_resp={"error": "INTEGRITY_ERROR: file is not a database", "exec_ns": 321580, "kernel_ns": 304748, "kernel_us": 304, "ok": false, "queue_wait_ns": 45658}
  flight_list_resp={"anchor_mac": "1f77c498e61436c42b31320c781d8ee2b512fb2ee7be67e15d5b1ec1cb54501c", "exec_ns": 599084, "kernel_ns": 585750, "kernel_us": 585, "ok": true, "queue_wait_ns": 11894, "runs": ["run1"]}
[truncated_policy_anchor] start_ok=True policy_status=ERR flight_list=OK ks_clear=ERR vcs_init=OK
  policy_status_resp={"error": "INTEGRITY_ERROR: invalid anchor encoding or length", "exec_ns": 1025389, "kernel_ns": 972971, "kernel_us": 972, "ok": false, "queue_wait_ns": 136503}
[missing_policy_anchor] start_ok=True policy_status=ERR flight_list=OK ks_clear=ERR vcs_init=OK
  policy_status_resp={"error": "INTEGRITY_ERROR: database and external anchor must exist together", "exec_ns": 115278, "kernel_ns": 99439, "kernel_us": 99, "ok": false, "queue_wait_ns": 140699}
[missing_policy_db] start_ok=True policy_status=ERR flight_list=OK ks_clear=ERR vcs_init=OK
  policy_status_resp={"error": "INTEGRITY_ERROR: database and external anchor must exist together", "exec_ns": 267963, "kernel_ns": 240391, "kernel_us": 240, "ok": false, "queue_wait_ns": 26135}
[flight_interior_sql_edit] start_ok=True policy_status=OK flight_list=ERR ks_clear=OK vcs_init=OK
  flight_list_resp={"error": "INTEGRITY_ERROR: journal sequence, bound or MAC mismatch", "exec_ns": 1787844, "kernel_ns": 1737173, "kernel_us": 1737, "ok": false, "queue_wait_ns": 744048}
[flight_db_symlink] start_ok=True policy_status=OK flight_list=ERR ks_clear=OK vcs_init=OK
  flight_list_resp={"error": "INTEGRITY_ERROR: unsafe state file type, ownership, mode or size", "exec_ns": 144415, "kernel_ns": 114753, "kernel_us": 114, "ok": false, "queue_wait_ns": 22294}
[missing_flight_anchor] start_ok=True policy_status=OK flight_list=ERR ks_clear=OK vcs_init=OK
  flight_list_resp={"error": "INTEGRITY_ERROR: database and external anchor must exist together", "exec_ns": 201889, "kernel_ns": 171765, "kernel_us": 171, "ok": false, "queue_wait_ns": 27903}
[garbage_oplog_db] start_ok=True policy_status=OK flight_list=OK ks_clear=OK vcs_init=ERR
```

Good fail-closed per-engine behavior; however isolation means one corrupted engine does not trigger a global catastrophe state, operator alert, or sealed incident record.

### K12-11 — Entire `.wright` loss silently resets state; planted tx journals refused

Repro: `k12_probe_core.py:s11_state_loss_tx`. Source anchors: `maia_ir.rs:433` (`NotFound && !write => Ok(None)`), `maia_ir.rs:449-451` (no lock/db/anchor -> `None`), `maia_ir.rs:633-640` (`read` returns `S::default()`), `main.rs:1786` (`recover_incomplete_transactions`), `mde_policy.rs:254` (`sovereignty_status` reads journal).

```text
moved .wright away: before kill_switch=True after restart={"exec_ns": 176649, "kernel_ns": 160223, "kernel_us": 160, "kill_switch_active": false, "ok": true, "queue_wait_ns": 37854, "reason": "", "state_mac": "bac5ade85444064159cdd4010db7b047998b56ee86f313f3...<truncated>
  runs before=['run1'] after={"anchor_mac": "d3cc64735543311ab4b83ffb4ee334ffc7b2488240fc0e50b2ca1cb09c81a01a", "exec_ns": 117932, "kernel_ns": 116216, "kernel_us": 116, "ok": true, "queue_...<truncated>
planted unauthenticated .wright/tx journal: start_ok=True victim_unchanged=True
  daemon stderr: 'indexed 8348 capabilities in 1697 ms (Tier0=39, Tier1=29, Tier2=8183, Tier3=198, collisions=85/172, bound=14)\nretaining malformed transaction journal: /tmp/opencode/catsweep-k12-runs/s11-tx-tamper-400211-1797501630953/ws/.wright/tx/tx_attacker/journal.json\n'
malformed tx journal: start_ok=True victim_unchanged=True stderr='using fresh capabilities.db (<300s, 8348 tools)\nretaining transaction journal with invalid status: /tmp/opencode/catsweep-k12-runs/s11-tx-tamper-400211-1797501630953/ws/.wright/tx/tx_attacker/journal.json\n'
```

This is the most severe functional gap: safe-state (armed kill switch) and audit/checkpoint evidence vanish silently on directory loss, with the API reporting a healthy nominal state.

### K12-12 — Kill-switch enforcement and tamper fail-closed

Repro: `k12_probe_core.py:s12_killswitch`. Source anchors: `main.rs:10677` (`mde_policy_kill_switch`), `main.rs:7041` (`cicd_run_start` enforcement), `mde_policy.rs:238`.

```text
RPC kill_switch true -> transport_ok=True resp_ok=True code=OK latency_ms=1.86 resp={"exec_ns": 1450393, "kernel_ns": 1430302, "kernel_us": 1430, "kill_switch_active": true, "ok": true, "queue_wait_ns": 105926, "reason": "k12 containment drill", "state_mac": "83acc2608a2cfe1d10706ec4eeaefa99cb95ed4c88f575f297fc6fbdcc54d0f2", "tripped_by": "lo...<truncated>
RPC mde_policy_status -> transport_ok=True resp_ok=True code=OK latency_ms=1.12 resp={"exec_ns": 778818, "kernel_ns": 766758, "kernel_us": 766, "kill_switch_active": true, "ok": true, "queue_wait_ns": 22431, "reason": "k12 containment drill", "state_mac": "83acc2608a2cfe1d10706ec4eeaefa99cb95ed4c88f575f297fc6fbdcc54d0f2", "tripped_by": "local-...<truncated>
RPC cicd_run_start(deploy) -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=1.45 resp={"code": "POLICY_BLOCKED", "error": "Sovereignty Kill-Switch ACTIVE (k12 containment drill): CD promotion blocked", "exec_ns": 592670, "kernel_ns": 577090, "kernel_us": 577, "ok": false, "queue_wait_ns": 14711, "status": "POLICY_BLOCKED"}
RPC cicd_rollback -> transport_ok=True resp_ok=False code=POLICY_BLOCKED latency_ms=1.37 resp={"code": "POLICY_BLOCKED", "error": "Sovereignty Kill-Switch ACTIVE (k12 containment drill): CD rollback blocked", "exec_ns": 777937, "kernel_ns": 758939, "kernel_us": 758, "ok": false, "queue_wait_ns": 17730, "status": "POLICY_BLOCKED"}
persisted across restart: kill_switch=True mac_match=True
RPC mde_policy_status(tampered anchor) -> transport_ok=True resp_ok=False code=ERR latency_ms=1.1 resp={"error": "INTEGRITY_ERROR: database differs from its external anchor", "exec_ns": 819030, "kernel_ns": 788486, "kernel_us": 788, "ok": false, "queue_wait_ns": 21024}
RPC mde_policy_kill_switch(clear with tamper) -> transport_ok=True resp_ok=False code=ERR latency_ms=0.94 resp={"error": "INTEGRITY_ERROR: database differs from its external anchor", "exec_ns": 697725, "kernel_ns": 668294, "kernel_us": 668, "ok": false, "queue_wait_ns": 15787}
RPC ping(Lane A after tamper) -> transport_ok=True resp_ok=True code=ok latency_ms=0.22 resp={"canonical_path_dirs": 25, "duplicate_path_dirs_skipped": 9, "exec_ns": 4089, "fs_generation": 1, "indexed_tools": 8348, "kernel_ns": 4089, "kernel_us": 4, "ok": true, "queue_wait_ns": 0, "raw_path_entries_skipped": 8447, "status": "ok", "unique_inodes": 7532...<truncated>
```

Kill-switch state is not replicated/witnessed outside `.wright`, so G1 still bypasses it by removing `.wright`.

### K12-13 — Thermal ceiling ignored; airgap probe works

Repro: `k12_probe_core.py:s13_thermal`. Source anchors: `integrity.rs:2408` (sensor discovery), `:2625`/`:2636`/`:2638` (ceiling accepted but not used in `thermal_throttled`; unavailable -> `UNAVAILABLE`), `:2921` (`probe_airgap`).

```text
probe_system normal: max_temp_mc=95000 driver=coretemp throttled=False state=WARM mem_avail_kib=8610840 rss_kib=28016 fds=17
probe_system ceiling=1000: ceiling_echo=1000 throttled=False state=WARM max_temp_mc=95000 -> ceiling does NOT drive throttled flag
RPC probe_airgap /bin/true -> transport_ok=True resp_ok=True code=OK latency_ms=12.45 resp={"exec_ns": 11678332, "exit_code": 0, "isolated": true, "isolation_mode": "seccomp_bpf+strace", "kernel_ns": 11673874, "kernel_us": 11673, "network_blocked": true, "network_events": [], "ok": true, "queue_wait_ns": 146307, "stderr": "", "stdout": ""}
RPC probe_airgap /bin/echo ok -> transport_ok=True resp_ok=True code=OK latency_ms=14.73 resp={"exec_ns": 13751956, "exit_code": 0, "isolated": true, "isolation_mode": "seccomp_bpf+strace", "kernel_ns": 13739033, "kernel_us": 13739, "network_blocked": true, "network_events": [], "ok": true, "queue_wait_ns": 36795, "stderr": "", "stdout": "ok\n"}
RPC probe_airgap missing_binary -> transport_ok=True resp_ok=False code=ERR latency_ms=3.49 resp={"error": "missing '/no/such/binary-k12': No such file or directory (os error 2)", "exec_ns": 85710, "kernel_ns": 77634, "kernel_us": 77, "ok": false, "queue_wait_ns": 881620}
```

Derived missing-sensor path: in `read_ground_truth_thermals`, when no hwmon/thermal_zone sensor is valid, the function returns `primary_driver="unavailable"`, `primary_temp_c=0.0` (`integrity.rs:2544-2545`); `probe_system_with_context` then yields `thermal_throttled=false` and `throttle_state="UNAVAILABLE"` (`:2636-2641`). This path is hardware-gated/unverified at runtime (cannot remove `/sys` sensors without host changes), but source-verified as non-escalating.

### K12-14 — Low NOFILE and FD saturation

Repro: `k12_probe_resources.py:s14_nofile`.

```text
NOFILE=32: start_ok=True boot_ms=1290.5 ping=True seq_err=0/24 par_err=0/8 fds=17 held=80 ping_sat=False ping_after=True stop=0
NOFILE=64: start_ok=True boot_ms=1289.3 ping=True seq_err=0/24 par_err=0/8 fds=17 held=80 ping_sat=False ping_after=True stop=0
NOFILE=128: start_ok=True boot_ms=1168.8 ping=True seq_err=0/24 par_err=0/8 fds=17 held=80 ping_sat=True ping_after=True stop=0
NOFILE=256: start_ok=True boot_ms=1295.9 ping=True seq_err=0/24 par_err=0/8 fds=17 held=80 ping_sat=True ping_after=True stop=0
```

When the daemon saturates its low FD ceiling (32/64), new RPCs fail while saturation persists; after client sockets close, new connections recover. No graceful degradation or admission refusal was observed; behind the scenes `accept()` EMFILE is not surfaced as an incident.

### K12-15 — Storage write failure (SIGXFSZ), read-only `.wright`, state mode tamper

Repro: `k12_probe_resources.py:s15_fsize_storage`. Source anchors: `shm_simd.rs:301/317` (4 MiB memfd `ftruncate`), `main.rs:16416-16424` (SHM creation fallback warning path), `crud.rs:27` (`CRUD_MAX_READ_BYTES=4MiB`, read path only), `crud.rs:676` (`atomic_write_synced` with no create-size cap), `ffi_arena.rs:265` (`.wright-tmp` naming), `maia_ir.rs:440` (auto-chmod `.wright` to 0700).

```text
FSIZE=1048576: start_ok=False exit=-25 stderr='using fresh capabilities.db (<300s, 8348 tools)\n'
  FSIZE=1048576 restart ok=True policy_ok=True crud_read_status=NOT_FOUND orphan_tmp_after_restart=[]
FSIZE=4194304: start_ok=True boot_ms=124.3 crud_4.5MiB transport_ok=False err=EOFError: socket closed after 0/4 bytes exit_after=-25 alive=False leftovers=[{'path': '.big.txt.wright-tmp.411285.1797502007958113312.1', 'size': 4194304}]
  FSIZE=4194304 restart ok=True policy_ok=True crud_read_status=NOT_FOUND orphan_tmp_after_restart=['.big.txt.wright-tmp.411285.1797502007958113312.1']
read-only .wright dir: mode_before=0o500 start_ok=True kill_switch_ok=True mode_after=0o700 status_ok=True ping_ok=True
  state files chmod 0400: kill_switch_resp={"error": "INTEGRITY_ERROR: unsafe state file type, ownership, mode or size", "exec_ns": 180931, "kernel_ns": 147839, "kernel_us": 147, "ok": false, "queue_wait_ns": 20259}
  after chmod 0600 state files kill_switch ok=True
.wright replaced by regular file: start_ok=True kill_switch_resp={"error": "INTEGRITY_ERROR: unsafe .wright directory", "exec_ns": 176648, "kernel_ns": 146940, "kernel_us": 146, "ok": false, "queue_wait_ns": 20883} ping_ok=True
```

Why FSIZE 1 MiB killed startup: `ShmArena::create_sealed_memfd` calls `ftruncate(fd, 4 MiB)`; a `RLIMIT_FSIZE` below 4 MiB triggers SIGXFSZ before the `Err` fallback in `main.rs:16422` can print the warning. At 4 MiB, SHM succeeds and the 4.5 MiB CRUD write exceeds the per-file limit mid-`atomic_write_synced`, killing the daemon with SIGXFSZ. Real ENOSPC behavior remains UNVERIFIED (no root/mount or host disk fill).

### K12-16 — Memory exhaustion via RLIMIT_AS

Repro: `k12_probe_resources.py:s16_memory`. Source anchor: `main.rs:15891` (`spawn kernel lane worker` `.expect(...)`).

```text
baseline daemon memory: {'vm_rss_kib': 27952, 'kernel_vm_hwm_kib': 27952, 'host_mem_available_kib': 6282076}
AS=1024MiB: start_ok=True boot_ms=123.2 ping=True probe=True cp=True runs=True alive=True exit=None
AS=256MiB: start_ok=True boot_ms=127.0 ping=True probe=True cp=True runs=True alive=True exit=None
AS=128MiB: start_ok=True boot_ms=164.7 ping=True probe=True cp=True runs=True alive=True exit=None
AS=64MiB: start_ok=True boot_ms=82.5 ping=True probe=True cp=True runs=True alive=True exit=None
AS=48MiB: start_ok=False exit=101 stderr='read \'main\' (411557) panicked at crates/wright-kerneld/src/main.rs:15891:14:\nspawn kernel lane worker: Os { code: 11, kind: WouldBlock, message: "Resource temporarily unavailable" }\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n'
```

Daemon functioned at 64 MiB AS (RSS ~27 MiB baseline) but panicked with exit 101 at 48 MiB during thread spawn. No graceful fail-closed exit code, structured error, or incident record. Host-wide memory pressure was not induced.

### K12-17 — Fake-server wire/upgrade mismatch

Repro: `k12_probe_resources.py:s17_wire`. Source anchors: `cli.rs:1075-1101` (`call_uds` no read timeout), `cli.rs:1110-1135` (`classify_exit_code` exits 0 on `ok=true` regardless of fields/version), `main.rs:15967+` frame handling.

```text
fake[garbage_text]: CLI rc=1 timeout=False elapsed_ms=15.5 stdout='{"ok":false,"error":"socket read error: frame exceeds MAX_FRAME_BYTES"}\n' stderr=''; direct_ok=False direct_err=ValueError: frame length 1213486160 exceeds bound 17825792
fake[bad_tag]: CLI rc=1 timeout=False elapsed_ms=13.7 stdout='{"ok":false,"error":"decode error: unsupported messagepack tag: 0xc1"}\n' stderr=''; direct_ok=False direct_err=FormatError: 
fake[length_only_huge]: CLI rc=1 timeout=False elapsed_ms=11.2 stdout='{"ok":false,"error":"socket read error: frame exceeds MAX_FRAME_BYTES"}\n' stderr=''; direct_ok=False direct_err=ValueError: frame length 2147483647 exceeds bound 17825792
fake[truncated_then_close]: CLI rc=1 timeout=False elapsed_ms=17.9 stdout='{"ok":false,"error":"socket read error: failed to fill whole buffer"}\n' stderr=''; direct_ok=False direct_err=EOFError: socket closed after 3/32 bytes
fake[wrong_version]: CLI rc=0 timeout=False elapsed_ms=10.1 stdout='{"status":"oldv99","ok":true}\n' stderr=''; direct_ok=True direct_err=None
fake[hold_forever]: CLI rc=None timeout=True elapsed_ms=2503.3 stdout='' stderr=''; direct_ok=False direct_err=TimeoutError: timed out
fake[close_immediately]: CLI rc=1 timeout=False elapsed_ms=14.5 stdout='{"ok":false,"error":"daemon closed socket before responding"}\n' stderr=''; direct_ok=False direct_err=EOFError: socket closed after 0/4 bytes
real daemon ping version=4.0.0 boot_ms=1207.4
```

Upgrade-mismatch weakness: no protocol/version handshake field is enforced; a fake peer can return `ok:true` with an arbitrary status text and the CLI treats it as success (rc=0, `{"status":"oldv99","ok":true}`). A silent peer hangs the CLI indefinitely without an internal timeout.

### K12-18 — Operator mistakes

Repro: `k12_probe_resources.py:s18_operator_mistakes`.

```text
CLI[ping_missing_socket_value]: rc=1 ... stderr='error: --socket requires a path\n'
CLI[duplicate_socket_flag]: rc=1 ... stderr='error: --socket specified more than once\n'
CLI[unknown_subcommand]: rc=2 ... stderr='unknown argument: bogus\n'
CLI[duplicate_json]: rc=1 ... stderr='error: --json specified more than once\n'
CLI[compliance_missing_workspace]: rc=1 ... stderr='error: --workspace <dir> is required\n...'
CLI[compliance_evidence_no_confirm]: rc=1 ... stderr='error: compliance evidence-pack requires explicit --confirm (it persists an evidence artifact)\n...'
DAEMON[daemon_unknown_arg]: rc=2 stderr='unknown argument: --definitely-not-a-flag\n'
DAEMON[readonly_runtime_dir]: rc=1 stderr='daemon failed on .../readonly/wright-sde.sock: Permission denied (os error 13)\n'
DAEMON[socket_under_file]: rc=1 stderr='daemon failed on .../notdir/s.sock: File exists (os error 17)\n'
DAEMON[socket_path_too_long]: rc=1 stderr='daemon failed on .../aaaa...'
DAEMON[cwd_is_file]: rc=None stderr="NotADirectoryError: [Errno 20] Not a directory: '.../notdir'"
```

CLI/daemon validation is clear and exit codes bounded. Workspace-loss startup with a missing cwd produces a Python/Popen `FileNotFoundError` (no daemon-side opportunity to log an incident, `K12-09`).

### K12-19 — Power-loss simulation (SIGKILL mid-journal write and startup)

Repro: `k12_probe_power_multi.py:s19_powerloss`. Source anchors: `maia_ir.rs:633` (`read`), `:646` (`update` intent anchor protocol), `main.rs:16305` (startup).

```text
iter0 delay=0.004s writes_ok=4 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=1
iter1 delay=0.008s writes_ok=9 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=False runs=2
iter2 delay=0.015s writes_ok=18 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=3
iter3 delay=0.025s writes_ok=24 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=4
iter4 delay=0.040s writes_ok=26 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=5
iter5 delay=0.070s writes_ok=47 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=6
iter6 delay=0.120s writes_ok=45 exit=-9 anchors_after_kill={'flight_recorder.anchor': 64, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=7
iter7 delay=0.200s writes_ok=83 exit=-9 anchors_after_kill={'flight_recorder.anchor': 192, 'mde_policy.anchor': 64} restart_ok=True policy_ok=True flight_ok=True errs=(None,None) ks=True runs=8
startup-kill delay=0.05s killed_rc=-9 restart_ok=True boot_ms=1874.7 ping_ok=True policy_ok=True log=''
startup-kill delay=0.25s killed_rc=-9 restart_ok=True boot_ms=1750.7 ping_ok=True policy_ok=True log=''
startup-kill delay=0.6s killed_rc=-9 restart_ok=True boot_ms=1754.1 ping_ok=True policy_ok=True log=''
```

The 192-byte intent anchor (observed in iter7) demonstrates the crash-safe two-phase anchor transition working under SIGKILL. All 8 kill iterations and 3 startup kills recovered without integrity errors.

### K12-20A / K12-20B — Multi-instance socket stealing and same-workspace concurrency

Repro: `k12_probe_power_multi.py:s20_multi_instance`. Source anchors: `main.rs:15976-15977` (unconditional `remove_file(sock_path)` before bind), `main.rs:16012` (token write), `maia_ir.rs:463+`/`:646` (locked sealed journal update).

```text
same-socket steal: d2 started ok=True boot_ms=165.6 socket_inode_changed=True token_rotated=True ping_ok=True d1_alive=True d2_stopped_ok=0 ping_after_d2_stop_ok=False d1_still_alive_orphan=True

two daemons same workspace: startA=True startB=True concurrent_ops=48 errors=0 wall_ms=55.9 sample_err=[]
  final status A ok=True ksA=False B ok=True ksB=False runsA=1 runsB=1
```

The single-socket assumption is not enforced. Starting a second daemon deletes the first daemon's socket pathname, binds a new socket, rotates the token, and strands the first daemon (`d1`) with an unreachable, unlinked socket. Conversely, two daemons on separate sockets sharing one workspace serialize correctly via file lock and SQLite sealed journals (48/48 operations succeeded).

### K12-21 / K12-22 — UI config/layout corruption and temp-window churn

Repro: `k12_ui_config.py:s21_ui_config`, `s22_ui_churn`. Source anchors: `ui/src/wright_settings.cpp:291` (`load` JSON/type fallback), `wright_settings.cpp:521` (`sanityProblems` audit chain check), `wright_docking.cpp:2173` (`restoreLayoutJson`), `:2511` (`presetConfigDir`), `:2531` (`loadNamedLayout`), `main.cpp:11860+` (`--capture-layout`).

```text
baseline capture: rc=0 timeout=False elapsed=3.33s saved=True png=260688B dock_host=[{'w': 1319, 'h': 639}] dock_groups=[{'w': 762, 'h': 488}, {'w': 762, 'h': 149}, {'w': 324, 'h': 639}, {'w': 229, 'h': 639}, {'w': 4, 'h': 639}] zero_dock=0
settings_truncated_json: rc=0 timeout=False elapsed=2.75s saved=True png=260688 visible=130 squeezed=43 settings_after='{"appearance.uiFontPt":'
settings_wrong_types_huge: rc=0 timeout=False elapsed=2.87s saved=True png=260688 visible=130 squeezed=43 settings_after='{"_schemaVersion": 999, "appearance.uiFontPt": 999999, "appearance.glassOpacityPct": -500, "appearance.atelierGlass": "y'
settings_json_array: rc=0 timeout=False elapsed=3.14s saved=True png=260688 visible=130 squeezed=43 settings_after='[1,2,3]'
settings_empty: rc=0 timeout=False elapsed=2.99s saved=True png=260688 visible=130 squeezed=43 settings_after='<unreadable: PermissionError>'
layout_truncated_json: rc=0 timeout=False elapsed=2.35s saved=True dock_host=[{'w': 1319, 'h': 639}] dock_groups=[{'w': 762, 'h': 488}, {'w': 762, 'h': 149}, {'w': 324, 'h': 639}, {'w': 229, 'h': 639}, {'w': 4, 'h': 639}] zero_dock=0
layout_zero_sizes: rc=0 timeout=False elapsed=3.18s saved=True dock_host=[{'w': 1319, 'h': 639}] dock_groups=[{'w': 458, 'h': 639}, {'w': 495, 'h': 639}, {'w': 4, 'h': 639}, {'w': 362, 'h': 639}] zero_dock=0
layout_unknown_panels: rc=0 timeout=False elapsed=2.65s saved=True dock_host=[{'w': 1319, 'h': 639}] dock_groups=[{'w': 762, 'h': 488}, {'w': 762, 'h': 149}, {'w': 324, 'h': 639}, {'w': 229, 'h': 639}, {'w': 4, 'h': 639}] zero_dock=0
layout_zero_size_collapsed: rc=0 timeout=False elapsed=3.38s saved=True dock_host=[{'w': 1319, 'h': 639}] dock_groups=[{'w': 1319, 'h': 36}, {'w': 1319, 'h': 36}, {'w': 1319, 'h': 4}, {'w': 278, 'h': 218}] zero_dock=0
layout_symlink: rc=0 saved=True victim_unchanged=True visible=130
settings_audit_tampered: rc=0 saved=True visible=134 squeezed=47

seq window 0: rc=0 timeout=False elapsed=2.2s saved=True visible=130 squeezed=43 procs_after=0
seq window 1: rc=0 timeout=False elapsed=3.17s saved=True visible=130 squeezed=43 procs_after=0
seq window 2: rc=0 timeout=False elapsed=2.95s saved=True visible=130 squeezed=43 procs_after=0
seq window 3: rc=0 timeout=False elapsed=2.34s saved=True visible=130 squeezed=43 procs_after=0
concurrent window A: rc=0 timeout=False elapsed=2.91s saved=True png=260688 visible=130
concurrent window B: rc=0 timeout=False elapsed=2.91s saved=True png=260688 visible=130
wright-dock-test: rc=0 timeout=False elapsed_ms=552.4 stdout_tail='PASS dock-header-overflow: stable visible/hidden split across resize passes; active tab surfaced without overlap\n' stderr_tail=''
wright-terminal-test: rc=0 timeout=False elapsed_ms=771.8 stdout_tail='leanup ok\nPASS fast-vt: bytes=4193376 feedMs=112.226 throughputMiBs=35.6344 lastParseMs=7.0791\nPASS terminal-pacing: paintFrames=2\nALL FLUID/KITTY TESTS PASSED\n' stderr_tail=''
wright-swarm-test: rc=0 timeout=False elapsed_ms=1053.0 stdout_tail='running=1 passed=2 contained=1 filter=ok animation=stopped\nPASS swarm-panel: nodes=4 events=2 filter=ok inspector=ok capture=ok\nALL SWARM FRONTIER TESTS PASSED\n' stderr_tail=''
```

UI corruption resilience is strong (no crash, no zero-size dock groups, symlink not followed for writing). Gaps: corrupt settings/layout files are left corrupt on disk (silent default fallback), and `settings_audit_tampered` produced rc=0 with no captured error text (banner/sanity surfacing not verified by capture). Note `layout_zero_size_collapsed` yields 36 px collapsed rows and a floating 278x218 window, all bounded by source minimums.

### K12-23 — UI offline and UI-crash orphan daemon

Repro: `k12_ui_config.py:s23_ui_offline`. Source anchors: `ui/src/main.cpp:5867` (`ensureKernelConnected`), `:5880` (disconnect banner string), `:5900-5903` (`daemonSpawnByUi_=true` / QProcess start), `wright_settings.cpp:220` (`kernel.daemonAutoSpawn` default true).

```text
UI offline (autoSpawn disabled, dead socket): alive_2.5s=True kerneld_spawned=False procs_during=1 final_rc=-15 leftovers=0
UI autospawn + SIGKILL: ready=True in 3709.4ms kerneld_pids=[427255] ping_before_ok=True daemon_survived_ui_sigkill=True ping_after_ok=True socket_after=True leftover_procs=2
```

When auto-spawn is disabled, the UI remains alive with no daemon (source banner: `Kernel disconnected (%1). Click Reconnect.`). With default auto-spawn, the UI starts an owned kerneld; when the UI process is SIGKILLed, the daemon (plus ring1 worker and previously observed `bash -i` PTY) remains alive and serving, with stale socket/token — an orphan resource and another path to multi-daemon socket collisions.

### K12-24 — 12-cycle stability quantification

Repro: `k12_cycles.py` (raw lines preserved in `cycles.json`).

```text
cycle 00: SIGTERM start_ok=True boot_ms=1088.4 ping=True ks=True cp=True stop_rc=0 stop_ms=7.4 orphans=0 stale_sock=False stale_tok=False
cycle 01: SIGKILL start_ok=True boot_ms=121.8 ping=True ks=True cp=True stop_rc=-9 stop_ms=3.5 orphans=0 stale_sock=True stale_tok=True
... (cycles 02-10 omitted for brevity; full raw list in cycles.json) ...
cycle 11: SIGKILL start_ok=True boot_ms=83.6 ping=True ks=True cp=True stop_rc=-9 stop_ms=3.2 orphans=0 stale_sock=True stale_tok=True
final verify: start_ok=True boot_ms=122.7 policy_ok=True ks=False runs_ok=True runs=12
SUMMARY {"boot_ms_max": 1088.440236999304, "boot_ms_median": 102.55896650051, "boot_ms_min": 81.19958500174107, "cleanup_killed_extra": [], "cleanup_leftovers": [], "final_state": {"boot_ms": 122.67138499737484, "kill_switch": false, "policy_status_ok": true, "run_count": 12, "runs_ok": true, "start_ok": true}, "hangs_or_timeouts": 0, "intentional_exits": {"SIGKILL": 6, "SIGTERM": 6}, "orphan_workers_total": 0, "recovery_failures": 0, "stale_socket_after_stop": 6, "stale_token_after_stop": 6, "start_failures": 0, "start_successes": 12, "total_cycles": 12}
```

---

## 6. Prioritized verified gaps and source anchors

| Gap | Severity | Verified observation | Source anchor (read-only verified) | Required response |
|---|---|---|---|---|
| G1 Silent `.wright` loss resets nominal + disarms kill switch | CATASTROPHE | K12-11: before `kill_switch=True`, `runs=["run1"]`; after moving `.wright` away and restarting: `ok:true`, `kill_switch_active:false`, runs empty. | `crates/wright-kerneld/src/maia_ir.rs:433`, `:449-451`, `:633-640`; `mde_policy.rs:254` | Fail closed on expected-but-missing state; external witness/manifest; preserve kill switch; incident + operator ack. |
| G2 Duplicate daemon steals live socket | CATASTROPHE | K12-20A: d2 ready 165.6 ms, inode changed, token rotated, d1 alive orphan after d2 stop, ping fails. | `main.rs:15976-15977` unconditional `remove_file`; no singleton lock around bind/start; `:16012` token overwrite. | Singleton authority lease/fencing; reject/fail-closed second daemon; never unlink live socket. |
| G3 Workspace relocation breaks MAC | CATASTROPHE | K12-09: renamed path `INTEGRITY_ERROR: journal sequence, bound or MAC mismatch`; new path unreadable after restart. | `maia_ir.rs:298` canonicalizes root; `:314-318` includes `self.root` in MAC prefix; `maia_ir.rs` sealed-journal tests enforce transplant/cross-workspace refusal. | Authenticated operator-approved relocation/reanchor flow + backup/restore runbook; never silent fail. |
| G4 Storage write failure kills daemon and leaks temp | HIGH | K12-15: FSIZE=1 MiB -> exit -25 at startup; FSIZE=4 MiB + 4.5 MiB CRUD -> exit -25, orphan `.big.txt.wright-tmp.*` (4194304 B) persists after restart; `big.txt` absent. | `shm_simd.rs:301/317` (4 MiB ftruncate); `main.rs:16418-16424`; `crud.rs:27` (cap on read only), `:676`; `ffi_arena.rs:265`. | Handle SIGXFSZ/EFBIG/ENOSPC; preflight + emergency reserve; structured `STORAGE_EXHAUSTED`; cleanup/quarantine temp; cap create size. |
| G5 UI SIGKILL leaves owned daemon/PTY orphan | HIGH | K12-23: `daemon_survived_ui_sigkill=True`, ping after UI kill OK, socket/token remain, 2 leftovers (kerneld + ring1 worker; earlier observed `bash -i`). | `ui/src/main.cpp:5900-5903` QProcess spawn with no parent-death/teardown guarantee; `stopOwnedDaemon` only runs on UI exit paths. | Parent-death signal/pipe supervision; orphan cleanup or explicit daemon detach mode; prevent socket stealing. |
| G6 Low-memory panic instead of fail-closed | HIGH | K12-16: 48 MiB AS -> exit 101 panic at `spawn kernel lane worker`; 64 MiB works. | `main.rs:15891` `.expect("spawn kernel lane worker")`; no startup memory gate/structured error. | Replace expect with structured fail-closed exit/banner/incident; admission/degraded mode; memory floor check. |
| G7 Thermal ceiling ignored; missing sensors non-escalating | HIGH | K12-13: ceiling 1000 vs max 95000 -> `throttled=false`, `WARM`; derived unavailable-sensor path `throttled=false`. | `integrity.rs:2625`, `:2636`, `:2638-2641`, `:2544-2545`; no CDR wiring. | Enforce ceiling; fail-closed/contain on missing sensor; wire thermal/mem/storage into CDRM classification; test via injectable sensor source. |
| G8 CDRM unwired | HIGH | K12-01: all `cdr_*` methods denied `POLICY_BLOCKED`; no `frontier_cdr` module in `lib.rs`; no incident ledger/ack/RTO/RPO surface. | `crates/wright-kerneld/src/lib.rs:1-60`; `contracts/frontier_cdr.h`; `frontier_cdr.rs` unreferenced by main/lib. | Wire RPC/UI/contracts after sweep gate; deterministic evaluation + sealed ledger + ack + budgets. |
| G9 CLI no timeout + version bypass | MEDIUM | K12-17: hold server -> CLI externally timed out at 2503 ms; `wrong_version` rendered rc=0; malformed frames rejected. | `cli.rs:1075-1101` (no `set_read_timeout`), `:1110-1135` (accepts any `ok:true`); `main.rs:15533+`. | Protocol version in ping/handshake; strict reply validation; connect/read/write timeouts; bounded frame-idle connection timeout. |
| G10 Tx recovery scoped to cwd, hardcoded RPC count | MEDIUM | K12-01: `set_workspace_root` returned `recovered_transactions: 0`; startup only scans `env::current_dir()`; tx tamper refusal verified. | `main.rs:2821`, `:16410-16414`; `recover_incomplete_transactions` `main.rs:1786`. | Run recovery on workspace attach and report real counts; clean/quarantine `.wright-tmp`; emit sealed recovery incident. |
| G11 Policy/socket state auto-repair and silent config fallback | MEDIUM | K12-15: chmod 0500 `.wright` silently changed to 0700 on write access; state files 0400 fail closed; K12-21: corrupt settings/layout files left corrupt, no visible warning in capture. | `maia_ir.rs:440-441`; `wright_settings.cpp:291`, `:521`; `wright_docking.cpp:2173`. | Record/repair with event; quarantine corrupt config + notify operator; verify banner/audit surfacing. |
| G12 Two daemons same workspace works but uncoordinated UI | INFO/HIGH | K12-20B: 48/48 concurrent ops OK; K12-20A steal dangerous. | `maia_ir.rs:463`, `:646` (lock); `main.rs:15976`. | Keep flock; add supervisor/writer lease and UI reuse of healthy daemon. |
| G13 Real ENOSPC / host thermal loss / physical airgap / standby | UNVERIFIED / HARDWARE_GATED | Not executed; bounded substitutes only. | `frontier_cdr.rs:452-459`, `standby_available`, `contracts/frontier_cdr.h`; no remote-site code observed. | Must report `NOT_AVAILABLE`/`UNVERIFIED` honestly; no fake DR/TPM/remote-site claims. |

---

## 7. CDRM requirements and acceptance criteria

Priorities: P0 must be satisfied before claiming CDRM recovery/continuity; P1 required for complete incident lifecycle/UX; P2 hardening/honesty gates. Each requirement is derived from an observed failure or verified source gap above.

### P0 requirements

**R1 — Singleton daemon authority and socket fencing (from G2, G5).**
- Implement an exclusive runtime authority lock (e.g., `<runtime>/wright-sde.lock` with `flock`, PID + start time + token hash) held before socket bind; never unlink a socket owned by a live daemon.
- On duplicate start on the same socket, fail closed with a structured error (e.g., `SOCKET_IN_USE`/`DAEMON_ALREADY_RUNNING`) or explicitly attach as client; never silently bind/overwrite.
- Acceptance: start d2 on live d1 socket -> d2 exits nonzero with structured error; d1 remains reachable; no orphan; d2's token file not overwritten; test `K12-20A` must flip from CRITICAL to PASS.

**R2 — Parent-death/orphan supervision for UI-spawned kerneld and PTY (from G5).**
- UI-owned `wright-kerneld` and PTY shells must receive parent-death supervision (e.g., `PR_SET_PDEATHSIG` or a supervised watch pipe) or be explicitly detached into a tracked session authority with graceful handoff; on UI crash, terminate children and clean socket/token/SHM or let a new UI safely reattach with a sealed incident.
- Acceptance: SIGKILL only the UI PID -> within bounded grace (e.g., <=2 s) no kerneld/ring1/`bash -i` remain, or daemon is intentionally adopted and new UI attaches without spawning a duplicate; `/tmp` socket/token state documented; test K12-23.

**R3 — No hidden data loss: missing/expected `.wright` state must fail closed (from G1, G11).**
- Track expected workspace state externally (e.g., per-workspace manifest/witness in a stable app-data location keyed by workspace id with non-secret anchor marker) or maintain explicit initialized/destroyed markers; if a workspace was previously initialized and `.wright` (or a sealed engine) is now missing, return `WORKSPACE_LOSS`/`JOURNAL_COMPROMISE` catastrophe rather than empty nominal state.
- Never silently clear an armed kill-switch; persist kill-switch/security state in a redundant sealed location or require authenticated explicit reset after loss.
- Acceptance: seed kill_switch=true + flight checkpoint, move `.wright` away, restart -> policy/CDR reports catastrophe/fail-closed, kill-switch remains tripped or all high-tier actions blocked, operator ack required, sealed incident recorded; no `ok:true` nominal reset. Test K12-11.

**R4 — Authenticated workspace relocation / DR restore (from G3).**
- Add a CDRM relocation flow for restoring a workspace/backup at a different path: detect path-bound MAC failure, classify `WORKSPACE_LOSS`/`STORAGE_CORRUPTION`, refuse silent use, and provide an explicit Tier3 + human-confirm `cdr_relocate_workspace(old_path, new_path, evidence)` that verifies journal intent/anchor and re-seals MACs bound to the new root while recording an immutable incident.
- Keep fail-closed behavior when operator ack/confirmation is absent; support restore-to-original-path as the deterministic default runbook.
- Acceptance: rename workspace -> clearly report relocation required; unapproved read remains `INTEGRITY_ERROR`; approved relocation makes policy/flight runs readable and seals a relocation incident; test K12-09.

**R5 — Runtime CDRM control plane and sealed incident ledger (from G8).**
- Wire `frontier_cdr` semantics into the kernel and RPC/UI: at minimum `cdr_status`, `cdr_assess`, `cdr_plan`, `cdr_incident_record`, `cdr_incident_list`, `cdr_incident_verify`, `cdr_tabletop_drill`, `cdr_ack_incident`, `cdr_relocate_workspace`; add Tier3 gating and docs.
- Preserve the draft deterministic contracts: unknown/invalid inputs fail closed as Catastrophe/Unknown; security containment (`kill_switch`) and journal compromise dominate; Lane A protected in every record; severity ordering NOMINAL < WATCH < DEGRADED < CATASTROPHE; operator ack required for Catastrophe/fail-closed; bounded step masks/records.
- Ledger at `<workspace>/.wright/frontier_cdr.db` (and anchor) sealed with MAC chain; tamper/transplant/missing anchor must fail closed; do not silently reset on ledger loss (align with R3).
- Acceptance: `cdr_*` RPCs execute (not `POLICY_BLOCKED` unknown); tabletop drills for every class produce expected class/severity/mode; tampering ledger/anchor produces `INTEGRITY_ERROR`; unknown class fails closed; Lane A unprotected record rejected; test K12-01 plus new tests.

**R6 — Crash/power-loss recovery with real reporting and temp cleanup (from K12-19, G10, G4).**
- Keep the 64/192-byte intent-anchor protocol and transactional rollback; add startup recovery for the active workspace and on `set_workspace_root`, reporting the real recovered transaction count (remove hardcoded 0).
- Scan and quarantine/clean stale `.wright-tmp.*`/orphan transaction artifacts; record a sealed recovery event. Add a durable-ack contract: operations return success only after anchor+WAL fsync; document RPO for in-flight unacknowledged operations.
- Acceptance: repeated SIGKILL during journal writes (>=100 iterations) -> 0 integrity errors/unrecoverable reads; kill during startup 3/3 clean; `.big.txt.wright-tmp.*` after aborted CRUD is removed/quarantined at next startup with sealed evidence; `set_workspace_root` returns nonzero recovered count when tx dirs exist.

**R7 — Storage exhaustion fail-closed (from G4).**
- Install SIGXFSZ handling or ignore it and handle EFBIG/ENOSPC on writes; preflight free-space/reserve thresholds (storage free % thresholds from draft: watch <=10, degraded <=5, catastrophe <=2); ensure SHM memfd failure falls back gracefully without signal death (and survives `RLIMIT_FSIZE` or reports structured `INSUFFICIENT_STORAGE`).
- Abort/rollback in-flight writes atomically, remove temp files, return structured `STORAGE_EXHAUSTED` error, seal an incident (severity ladder), protect Lane A interactive ping; enforce a write cap on `crud_create` content length.
- Acceptance: FSIZE=1 MiB startup exits cleanly nonzero with structured error, not signal -25; FSIZE=4 MiB + 4.5 MiB create returns `STORAGE_EXHAUSTED` while daemon remains alive and no `.wright-tmp` remains; real ENOSPC test in disposable loopback/tmpfs CI (root/mount permitted there) marks VERIFIED only when run.

**R8 — Memory exhaustion fail-closed and degradation (from G6).**
- Replace panics like `.expect("spawn kernel lane worker")` with structured error handling; enforce a startup memory floor check and runtime available-memory thresholds (draft: watch <=20%, degraded <=12%, catastrophe <=5%).
- On runtime exhaustion, freeze/defer Lane B/C background work, preserve Lane A (terminal/UI ping), return `MEMORY_EXHAUSTION` catastrophe with fail-closed mode requiring operator ack; never panic-abort.
- Acceptance: RLIMIT_AS sweep (e.g., 64/48/32 MiB) yields structured `INSUFFICIENT_MEMORY`/degraded mode (no Rust panic, no exit 101); with simulated low memory, background jobs are deferred while ping/terminal remain responsive; CDR ledger records class/severity/Lane A protected.

### P1 requirements

**R9 — Thermal and sensor truthfulness (from G7).**
- Use `thermal_ceiling_mc` in throttling/containment decisions; if measured temp >= ceiling or critical, report `thermal_throttled=true` and enter degraded/catastrophe per draft thresholds (watch 82 C / slope 3 C/s, degraded 88 C, catastrophe 95 C / slope 5 C/s with 88 C).
- Missing sensors must be an explicit `SENSOR_UNAVAILABLE` degraded/fail-closed condition requiring operator ack or configurable explicit override; never nominal/false.
- Wire `probe_system`/sys telemetry into CDRM inputs; allow deterministic fault injection for tests (env/fixture sensor provider, not host `/sys` writes).
- Acceptance: `probe_system` ceiling=1000 returns throttled/containment; simulated missing sensor returns `SENSOR_UNAVAILABLE` + incident and blocks heavy operations per policy; CDRM assess maps temps/memory/storage to severity ladder.

**R10 — Wire version handshake and bounded client I/O (from G9, K12-05).**
- Add protocol version/handshake fields to `ping`/session hello and enforce a supported range; reject incompatible peers with stable code `UNSUPPORTED_WIRE_VERSION`; UI shows clear upgrade error instead of “offline/connected” ambiguity.
- Add connect/read/write timeouts to `wright-kerneld` CLI `call_uds` and UI RPC paths (e.g., 5 s connect/30 s read configurable) so a silent/fake peer never hangs indefinitely; add server idle timeout for partial frames and maximum concurrent connection budget.
- Acceptance: fake `oldv99` peer -> CLI/UI nonzero with mismatch error; hold-forever peer -> CLI returns timeout within bound; slowloris partial frame closed by idle timeout; K12-05/17 tests pass.

**R11 — Kill-switch/lockdown as CDRM containment with auditable lifecycle (from G8, G12).**
- Treat security containment/kill switch as Catastrophe category with `fail_closed=true`, Lane A protected, operator ack required for release, sealed incident record for arm/clear/tamper; ensure kill-switch state cannot be cleared by `.wright` removal or unaudited restart (R3).
- Acceptance: arm -> CDR incident + block deploy/rollback/handoff/policy certify; tamper -> fail closed + incident; loss of `.wright` does not silently clear; clear requires authenticated operator + ack; K12-12 plus R3 test.

**R12 — Configuration/layout corruption quarantine and UX (from G11, K12-21).**
- On corrupt/unreadable settings or layout or broken settings-audit chain: launch clean defaults (already observed), quarantine/back up the corrupt file, record a settings/layout incident, and show a clear non-modal banner/toast with file path; do not leave silent degradation.
- Acceptance: corrupt settings/layout/symlink/broken audit -> UI launches with clean positive geometry and displays warning + writes quarantine copy; symlink victim untouched; baseline/zero-size geometry assertions remain green.

**R13 — Multi-window / multi-instance coordination (from G2, G5, K12-20B/22).**
- UI must reuse a healthy existing daemon (already tries connect-first) and never spawn a second daemon on an occupied socket; if daemon orphaned/stale, detect via authority lock/PID/health, present explicit recovery choice, and seal event.
- Document/support multiple daemons on same workspace (current flock works) or enforce single writer lease for mutations; ensure audit/incident ledger attribution per daemon/window.
- Acceptance: open 2 UI windows same socket -> one daemon, both connect; kill UI -> no orphan or explicit recovery; second daemon different socket same workspace -> 0 journal errors; temp-window churn leaves 0 processes.

**R14 — RTO/RPO budget enforcement and evidence (from draft + gaps).**
- Define and enforce budgets per class (draft defaults: 300 s RTO / 60 s RPO; base RTO values in `frontier_cdr.rs:459-475`; degrade/catastrophe thresholds in `frontier_cdr.rs`). Record incident start/detect/recovering/recovered timestamps and checkpoint age; calculate actual RTO/RPO on close.
- If RTO/RPO budget is breached, escalate severity to CATASTROPHE/BLOCKED and require operator ack; expose status in UI/RPC. Mark `standby_available=false` unless a real standby exists; do not claim failover.
- Acceptance: tabletop with forced checkpoint age > RPO budget -> Watch/Degraded as specified; simulated recovery exceeding RTO -> Catastrophe/Blocked + incident; observed warm restart ~0.08–0.13 s and cold ~1.1–1.4 s documented as baseline, not fabricated.

**R15 — Evidence/seals and fail-closed startup UX.**
- On any fail-closed startup or RPC catastrophe (integrity, storage, memory, kill-switch, relocation), the daemon/UI must expose a clear typed error/state (not just one engine's error while UI looks nominal), attach a sealed incident record with causal class, and provide operator acknowledgment/recovery actions.
- Acceptance: corrupt `.wright`, missing state, SIGXFSZ, low memory, duplicate daemon, UI orphan each produce visible typed state and sealed record; no silent `ok:true` nominal; audit/incident chain verification RPC returns valid.

### P2 / hardware-gated honesty requirements

**R16 — Deferred/hardware-gated claims must remain UNVERIFIED until tested.**
- Real ENOSPC, physical airgap/network loss, missing thermal sensors, standby/remote-site failover, TPM 2.0/TXT/SEV, Intel CAT/PCIe protections are not verified by this sweep; CDRM must expose `NOT_AVAILABLE`/`UNVERIFIED`/`standby_available=false` and refuse to fabricate recovery evidence.
- Acceptance: contract/UI/CDR status tests assert unavailable capabilities are reported honestly; no success record for untested failover/remote-site/TPM paths.

### Tabletop drill catalog derived from observed failures

| Drill | Scenario (from this sweep) | Expected CDRM classification / severity / mode | Fail-closed? | Operator ack? | RTO/RPO check | Lane A requirement |
|---|---|---|---|---|---|---|
| TT-01 | SIGKILL mid-flight checkpoint/policy writes (K12-19) | KERNEL_CRASH / CATASTROPHE or WATCH-DEGRADED per restart threshold; RECOVERY | No (state verified) | If restart count >=3 or RTO exceeded | Restart <= budget; journal replay valid; RPO = last acked write preserved | Ping/terminal stay responsive after restart. |
| TT-02 | `.wright` moved away with kill switch armed (K12-11) | WORKSPACE_LOSS / JOURNAL_COMPROMISE → CATASTROPHE; FAIL_CLOSED | Yes | Yes | Recovery blocked until restore/ack; no hidden reset | Ping remains; kill switch must not silently clear. |
| TT-03 | Workspace renamed/restored to new path (K12-09) | WORKSPACE_LOSS / STORAGE_CORRUPTION → CATASTROPHE; FAIL_CLOSED until relocation | Yes | Yes (relocation confirm) | Explicit relocation RTO; MAC chain re-sealed | Ping remains; state unreadable until approved relocation. |
| TT-04 | SIGXFSZ/ENOSPC mid-write (K12-15) | STORAGE_EXHAUSTION → CATASTROPHE; FAIL_CLOSED/DEGRADED | Yes for writes | Yes for resume | Abort within budget, no partial commit, temp cleaned; RPO unchanged | Ping/Lane A responsive; daemon must not die by signal. |
| TT-05 | RLIMIT_AS 48 MiB / low memory (K12-16) | MEMORY_EXHAUSTION → CATASTROPHE; FAIL_CLOSED/DEGRADED | Yes | Yes for recovery | Structured startup/runtime failure; background freeze | Lane A preserved at feasible memory; no panic. |
| TT-06 | `probe_system` ceiling 1000 / missing sensor (K12-13) | THERMAL_RUNAWAY → WATCH/DEGRADED/CATASTROPHE per thresholds; DEGRADED or FAIL_CLOSED | If sensor unavailable per policy | Yes if catastrophe | Thermal containment latency/RTO | Lane A remains; background throttled/frozen. |
| TT-07 | Duplicate daemon same socket (K12-20A) | SECURITY/CONFLICT/service catastrophe → FAIL_CLOSED startup for loser | Yes | Optional | d1 remains reachable; loser exits cleanly | d1 Lane A uninterrupted. |
| TT-08 | UI SIGKILL leaves daemon/PTY (K12-23) | KERNEL_CRASH/ORPHAN containment; RECOVERY/FAIL_CLOSED | Per policy | Ack for adoption/cleanup | Children cleaned/adopted within grace; no duplicate socket | New UI attaches or restarts cleanly. |
| TT-09 | Kill-switch arm + anchor tamper (K12-12) | SECURITY_CONTAINMENT → CATASTROPHE; FAIL_CLOSED | Yes | Yes for release | Tamper blocks clear; incident sealed | Ping remains; CD/rollback blocked. |
| TT-10 | Fake peer wrong version / silent hold (K12-17) | UNKNOWN/UPGRADE_MISMATCH (operator error/security watch); FAIL_CLOSED for incompatible wire | Yes | If operator intervention | Client timeout/error within bound; no hang | UI shows explicit mismatch, not false connected. |
| TT-11 | Corrupt settings/layout/symlink/audit chain (K12-21) | STORAGE_CORRUPTION (config) → WATCH/DEGRADED; fallback to defaults | Safe defaults | Ack for quarantine | Launch within budget (~2–3.5 s observed), zero zero-size panels | UI usable; warning banner; victim files untouched. |
| TT-12 | Bad CLI/daemon args, missing workspace cwd (K12-18) | OPERATOR_ABORT/INVALID_ARGUMENT → WATCH/FAIL_CLOSED | Yes | No | Immediate bounded error exit (rc 1/2) | No daemon crash; clear message. |

---

## 8. Stability quantification

### 8.1 Repeated start/stop cycles (K12-24, n=12)

| Metric | Observed |
|---|---|
| Total cycles | 12 |
| Start successes / failures | 12 / 0 |
| Intentional exits | SIGTERM 6, SIGKILL 6 |
| Hangs or SIGKILL-needed stops | 0 |
| Orphan workers after kill | 0 total |
| Start/ping/policy/checkpoint recovery failures | 0 |
| Stale socket after stop | 6 (only SIGKILL cycles) |
| Stale token after stop | 6 (only SIGKILL cycles) |
| Boot time min / median / max | 81.2 ms / 102.6 ms / 1088.4 ms (max = initial cold index) |
| Final state read | policy OK, `kill_switch=false`, runs OK, 12 runs readable |
| Cleanup leftovers / extra kills | 0 / 0 |

### 8.2 Other quantified results

- Power-loss/startup kill: 8/8 mid-write iterations recovered cleanly; 3/3 startup kills recovered cleanly; 0 integrity errors (`K12-19`).
- Malformed frames: 15 cases; 0 daemon crashes; liveness ping OK after all; 1 truncated-body case hit the 800 ms client timeout (server holds partial frame) (`K12-05`).
- Storm/load: 120 connect/disconnect storm aborted=0; 160/160 parallel pings, p50=1.37 ms, p99=5.63 ms; 4/4 heavy calls OK (`K12-08`).
- UI temp-window churn: 4 sequential + 2 concurrent captures all rc=0/saved; 0 sandbox processes after sequential captures; 3/3 UI unit binaries rc=0 (`K12-22`).
- UI config corruption: 10 corruption variants all rc=0/saved; zero zero-size dock groups (`K12-21`).
- Memory limits: 4/5 AS tiers (1024/256/128/64 MiB) fully functional; 48 MiB panics exit 101 (`K12-16`).
- NOFILE: 4/4 limits booted/served baseline; FD saturation blocked new pings at limits 32/64 but recovered after release (`K12-14`).
- Multi-daemon same workspace: 48/48 concurrent ops 0 errors (`K12-20B`).
- Timing observations: cold daemon boot ~1.09–1.43 s; warm restart ~81–124 ms; UI capture ~2.2–3.4 s; UI auto-spawn to ping ~3.2–3.7 s; `probe_airgap` ~12–15 ms; `probe_system` ~67–105 ms with binary checks.

---

## 9. Hardware-gated / UNVERIFIED items (honest register)

| Item | Why not verified | What was verified instead | Required future verification |
|---|---|---|---|
| Real filesystem ENOSPC | Would require root/mount or filling host disk; disallowed | `RLIMIT_FSIZE` SIGXFSZ at 1 MiB/4 MiB, read-only/absent `.wright`, state file mode tamper | Disposable loopback/tmpfs quota test in CI; assert structured error, no temp leak, no signal death |
| Host-wide memory exhaustion | Shared host with other pods; no cgroup root setup | Child `RLIMIT_AS` sweep 1024→48 MiB | cgroup v2 memory.max test on disposable session; verify CDRM memory thresholds |
| Missing thermal sensors / thermal runaway hardware | Cannot remove host `/sys/class/hwmon` or heat CPU; no sysfs writes | `probe_system` ceiling=1000 observation + source read of unavailable path; `probe_airgap` | Fault-injectable sensor provider/fixture test; hardware-in-loop thermal chamber later |
| Physical network / airgap loss | Network isolation not applied to host | Fake UDS servers (garbage/truncated/hold/wrong version); `probe_airgap` `seccomp_bpf+strace` `network_blocked=true`; UI offline no-autospawn | Netns/veth fault injection in CI; verify client timeouts, retries, CDRM network class |
| Standby / remote-site / failover | No second site/standby configured; draft only | Source read: `flight_checkpoint_save`/`flight_failover_resume` exist with unit-test semantics in `flight_recorder.rs`; not exercised live here; draft `standby_available` field | Explicit standby node integration and failover drill; until then CDRM must report `standby_available=false` |
| TPM 2.0/TXT/SEV, Intel CAT, PCIe IDE/TDISP, FPGA, ChipWhisperer | Hardware not available / hardware-gated in checklist | None; do not claim | Hardware-gated later wave; CDRM reports NOT_AVAILABLE |

---

## 10. Reproduction

From `/home/kira0/wright-sde/docs/swarm/catastrophe/scripts`:

```bash
python3 k12_probe_core.py
python3 k12_probe_resources.py
python3 k12_probe_power_multi.py
python3 k12_ui_config.py
python3 k12_cycles.py
```

Each script creates isolated temp sandboxes under `/tmp/opencode/catsweep-k12-runs/` and writes detailed JSON receipts under `/tmp/opencode/catsweep-k12-results/`. No repository source files, real runtime sockets, real `.wright`, real user config, secrets, or git state were modified by these scripts. All spawned daemons/UI instances were terminated; final `ps` checks showed no remaining `catsweep-k12` processes.
