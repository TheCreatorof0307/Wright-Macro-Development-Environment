# CDDRM Discovery Engine and Deterministic Simulation Design

Status: design contract for the Discovery pillar of CDDRM (Catastrophe &
Disaster Discovery, Recovery and Management System/s), dated 2026-12-17.
Scope: Wright MDE (`wright-sde`) only. This document specifies the
deterministic simulation/testing harness and the findings-to-Diagnostics flow.
The pure core types and 23 unit tests in
`crates/wright-kerneld/src/frontier_cddrm.rs` exist as an unintegrated draft;
the DST harness and `tests/catastrophe/` corpus described here are planned and
must be landed by the coordinator or follow-on pods. No runtime integration,
cargo build, or hardware verification is claimed by this document.

---

## 1. Purpose and non-goals

**Discovery** is the first CDDRM pillar alongside Recovery and Management. It
turns verified catastrophe findings and invariant clusters from the 12-pod
sweep (`docs/swarm/catastrophe/SYNTHESIS.md`) into deterministic, replayable
simulation and test seeds. Discovery is **not on the live hot path**: it is an
external/on-demand feeder (DST sweeps, integrity probes, startup checks,
fault-injection tests, permanent seed corpus). Its outputs feed:

1. the mainline Diagnostics/AST surfaces as `DiagnosticItem`-compatible
   findings, and
2. the live state machine only as `DETECTED` intake or assessment input, never
   as a synchronous dependency of `MONITORING`/`CONTAINMENT`/`RECOVERY`.

Non-goals for this document and draft:

* No fabricated DR/TPM/remote-site/hardware capability claims. Real ENOSPC,
  physical airgap, host sensor removal, standby failover, TPM 2.0/TXT/SEV,
  and remote-site recovery remain `UNVERIFIED` / `HARDWARE_GATED` until
  explicitly tested in a disposable environment.
* No wall-clock sleeps, idle timers, background polling loops, or
  non-deterministic randomness in the discovery harness or CDDRM core.
* No client white-glove forks or scope outside the in-repo MDE deliverables.

---

## 2. Determinism contract

Every discovery run and regression seed must be a pure function of its seed
configuration:

```
(scenario schedule, seed u64, initial synthetic workspace fixture,
 virtual clock start) -> (event trace, raw post-fault workspace state,
                          invariant verdicts, emitted findings)
```

The same inputs must produce byte-identical event traces, finding codes,
`seed_id` values, phase transitions, and invariant verdicts across runs and
machines. Prohibited inputs to the decision core: wall-clock time, PID/TID
values, hostname, locale, environment variables not explicitly part of the
schedule, filesystem readdir order, hash-map iteration order, OS RNG, network,
or real host sensors. Any nondeterministic source discovered during shrinking
is itself a bug and becomes a permanent regression seed.

### 2.1 Virtual time

* All timelines use a monotonic `u64` virtual millisecond counter
  (`VirtualClock`), supplied by the simulation harness. Time advances only
  when the driver pops the next scheduled event or explicitly advances to a
  bounded deadline.
* The draft state machine rejects non-monotonic virtual time
  (`record_live_fault`, `observe_budgets`); no method reads the system clock.
* Budget checks (`rto_budget_seconds`, `rpo_budget_seconds`, checkpoint age)
  are evaluated against virtual time or scripted observations. Observed
  wall-clock warm-restart numbers from the sweep (~0.08-0.13 s warm, ~1.1-1.4 s
  cold) are baseline documentation only, not fabricated into DST assertions.
* The driver processes events in deterministic order:
  `(virtual_ms, priority, event_seq, stable_id)`. There are no idle timers;
  when the event queue is empty and no work remains, the run terminates.
  Quiescence is checked by event-queue emptiness plus a bounded step cap
  (e.g. `MAX_EVENTS = 10_000`) with an explicit `LIMIT` failure if exceeded.

### 2.2 Seeded RNG

* Discovery uses a small, documented deterministic PRNG implemented in-repo
  (for example SplitMix64 seeded with an explicit 64-bit hex seed from the
  fixture; no OS entropy). The PRNG algorithm and all call ordering are part
  of the seed contract: changing either requires new seed IDs and must not
  rewrite old seeds.
* The seed ID appears in every `DiscoveryFinding.seed_id` and every
  `tests/catastrophe/` file name/manifest so a failing finding can be replayed
  directly.
* Randomization is allowed only for choosing scripted parameters (which
  event, which file offset, which malformed frame length) inside the fixture
  generator. The executed schedule is recorded verbatim in the trace and
  replayed deterministically; the core decision engine receives only concrete
  inputs.

### 2.3 Synthetic workspace fixtures

* Every seed creates a fresh temporary workspace under a test-owned temporary
  directory (via the test harness temp root). No seed may use a hardcoded
  user home directory or the live `~/.wright`/workspace.
* Fixtures are created with explicit modes (`0700` directories, `0600`
  sealed stores), synthetic anchor keys/principals/tokens, and deterministic
  file contents so hashes/MAC verification behavior is reproducible.
* Tests must be safe to run in parallel with `-j 2` / `GOMAXPROCS=2`, must not
  require root, network, sudo, or host `/sys` mutation, and must clean up
  their own temp artifacts after recording raw receipts.
* For C/C++/UI tests, any temp HOME/XDG_RUNTIME_DIR/config paths are also
  test-owned and synthetic; no real desktop session state is touched.

---

## 3. Fault schedules

### 3.1 Schedule model

A fault schedule is an ordered, bounded list of scripted events. The format
is a deterministic text fixture (JSON or TOML-style key/value; parser must
reject unknown keys and oversized files, fail closed) with an explicit header:

| Field | Type | Meaning |
|---|---|---|
| `seed_id` | string, `<= 96` bytes, non-empty | Permanent identifier referenced by findings and file name. |
| `investigation` | string | Sweep finding ID(s), e.g. `C1-K12-11`, `TT-04`. |
| `rng_seed` | 64-bit hex | Seed for parameter generation if the fixture is generated; omitted for fully scripted seeds. |
| `initial` | bounded fixture spec | Synthetic workspace/stores, mode bits, baseline timestamps, sensor values or explicit `SensorState`. |
| `events[]` | bounded list (`<= 10_000`) | Scripted events with `virtual_ms`, `seq`, `kind`, bounded parameters. |

Event kinds to support (initial set derived from the 12-pod sweep):

| Event kind | Parameters | What it exercises |
|---|---|---|
| `live_fault` | `class`, `severity`, `fail_closed`, `sensor_unavailable`, `shed_background`, `kill_switch_latched` | Live hot path `MONITORING -> DETECTED -> CONTAINMENT`, monotonic preemption, retry/latch behavior. |
| `recovery_fault` / `verification_failure` | optional `FaultSignal` | Explicit `RECOVERY`/`VERIFICATION` failure -> `CONTAINMENT` retry ceiling 2 -> `BREAK_GLASS`. |
| `sensor_state` | source (`thermal`/`memory`), state (`AVAILABLE`/`UNAVAILABLE`/`DROPPED`), optional strict mode | C8 no-fabricated-readings policy, Tier 2 shed, strict/drop kill-switch latch, diagnostic emission. |
| `budget_observation` | observed RTO/RPO seconds | R14 escalation to `CATASTROPHE`/ack on budget breach. |
| `operator_ack` | actor, flags (`acknowledged`, `break_glass_exit_requested`, `repair_requested`, `reinit_requested`) | Operator-ack gating and explicit break-glass exit. |
| `store_fault` | store class, kind (`missing`/`truncated`/`tampered`/`transplanted`/`symlink`/`fifo`/`oversized`/`readonly`/`enospc_simulated`), bounded offsets | C1/C2/C3/C8 store trust and fail-closed startup; real ENOSPC remains hardware-gated until a disposable loopback/tmpfs test is run. |
| `ipc_fault` | target RPC/client, kind (`partial_frame`, `unknown_method`, `zero_length`, `wrong_type`, `oversized_echo`, `late_response`, `drop_client`), bounded sizes | C5/C7 protocol abuse; must assert static errors, no echo, bounded RSS/queue. |
| `storage_crash_point` | store file, crash point (`before_write`, `after_write_before_fsync`, `after_fsync_before_anchor`, `after_anchor`, `during_temp_rename`) | Sealed journal crash consistency; external checker validates raw on-disk state after simulated crash. |
| `discovery_sweep` | probe list, max findings | On-demand external Discovery run; findings enter `DiscoveryFeed` and Diagnostics, never the live hot path. |
| `time_advance` | delta ms | Move virtual clock for deadline/heartbeat checks with no sleep. |
| `ui_check` | explicit user action (`run_workspace_check`, `open_file`, `activate_diagnostic`) | On-demand UI Diagnostics/AST update; zero idle timers. |

### 3.2 Fault schedule validation

* Schedules are parsed into fixed-size/bounded structures before execution;
  malformed, unknown, or oversized schedules fail closed with a stable error
  and no partial execution.
* Events must be sorted by `(virtual_ms, seq)` or the parser sorts them
  deterministically and records the normalized trace. Duplicate `seq` values
  are rejected.
* No event may inject an arbitrary filesystem path outside the synthetic
  temp workspace; path-confinement failures are themselves cababilities for
  seeds (C2) but are performed only against temp victims.
* No schedule may require root, network, or host `/sys` mutation. Sensor
  observations are dependency-injected values/`SensorState` values, never
  fabricated readings from missing devices.

### 3.3 Storage crash-point injection

The harness wraps the synthetic sealed-store filesystem with a deterministic
fault injector that can fail or stop at named write/fync/anchor/rename points.
The implementation must not alter production write code to add test-only
branches; instead, the store layer should accept an injected storage backend
or test seam when integrated. After a simulated crash, the external invariant
checker in section 4 inspects the raw files read-only:

* anchor/key length and mode (`0600`), no silent rotation;
* sequence monotonicity, MAC chain validity over every record;
* no missing/truncated record accepted as empty nominal state;
* no `.wright-tmp.*` leftover accepted without quarantine/cleanup evidence;
* every accepted commit returns a durable receipt (no `ok:true` +
  `ledger_error` response);
* every rejection/failure preserves evidence and does not silently reset to
  genesis or clear the kill switch.

Crash points must cover at least: missing store, zero-length store, truncated
tail, middle-byte corruption, record reorder, cross-workspace transplant,
missing/zero anchor, symlink path, FIFO/device path, and oversized config
input. Real power loss, real ENOSPC, and real host sensor removal remain
explicitly unverified until disposable-environment tests exist.

---

## 4. External invariant checkers

Discovery verification uses an independent checker module that consumes only
the raw post-run state, event trace, and schedule; it must not call the CDDRM
state machine or implementation's own validators to decide whether the test
passed. This preserves the separate implementer/verifier role and catches
shared-bug blind spots.

Minimum checker assertions:

1. **State machine invariants**: phase transitions are legal per
   `docs/swarm/cddrm/DIAGNOSTICS_AND_STATE_MACHINE.md`; `BREAK_GLASS` is
   absorbing except explicit operator ack exit; `DISCOVERY` is never entered
   by live faults; `VERIFIED_FAILBACK` and `CONTAINMENT` are distinct;
   severity never decreases; `retry_count <= max_retries` and
   `flap_count` matches failure events; `preemption_count` matches
   higher-severity fault events during recovery/verification.
2. **No silent genesis / durability**: sealed journal files after every crash
   point either verify fully or fail closed with a structured error; no new
   genesis/seq reset appears on missing/corrupt/tampered/transplanted stores;
   anchor/principal/capability/kill-switch loss never resets to allow.
3. **Fail-closed status semantics**: no response contains both success and an
   advisory error; persistence failures are hard errors with no receipt;
   receipts have `durable_ack=true` and valid anchor/entry MACs.
4. **Lane A protection**: interactive lane/ping latency and state remain
   protected in every record; simulation asserts no planned step or state
   transition ever sets `lane_a_protected=false`.
5. **Sensor truthfulness**: when sensor state is `UNAVAILABLE`/`DROPPED`,
   no nominal classification, no fabricated temperature/memory value, Tier 2
   background shed is asserted, and diagnostic codes/seed IDs are present.
6. **RTO/RPO contracts**: sealed classes have RPO=0 and never rebuild/reset;
   rebuildable classes have RPO>0 and are allowed to rebuild; observed
   breaches escalate severity/ack as specified. Draft budgets are contract
   values, not measured hardware claims.
7. **Bounded surfaces**: discovery feed <=128 findings, break-glass RAM <=32
   diagnostics with overflow counter, IPC partial-frame/queue bounds, no
   unbounded echo, no idle CPU timers in UI/daemon simulation.
8. **Diagnostics integration**: every emitted finding maps to the exact
   `DiagnosticItem` fields (severity/code/tool/file/line/col/message with
   visible seed_id suffix), dedupes without dropping compiler/Premise
   diagnostics, and updates the Diagnostics tree/badge via existing signals.
9. **Break-glass zero-persistence**: synthetic `.wright` stores are absent or
   untouched while break-glass is active; only bounded RAM diagnostics and
   explicit operator-ack repair/re-init commands are reachable; normal
   workspace mutations are blocked.

Verdicts are recorded as deterministic pass/fail with the minimal failing
invariant name; on failure the raw trace, schedule, and minimized seed are
emitted as receipts. Checker stdout/stderr and exit codes are preserved
verbatim; no tolerance or gate is weakened to manufacture a pass.

---

## 5. Seed shrinking

Any failing schedule is minimized deterministically before it becomes a
permanent regression seed:

1. **Failure predicate**: same external invariant failure code/hash on the
   raw state + trace (not merely same textual message).
2. **Delta debugging over events**: try removing each event (or contiguous
   chunks, then single events in stable order); keep the removal if the same
   predicate still fails. Re-sort/normalize after removals but never invent
   new events.
3. **Virtual-time minimization**: compress gaps while preserving ordering and
   monotonic time; reduce timestamps to smallest values that still fail.
4. **Parameter minimization**: shrink bounded sizes (payload lengths, offsets,
   counts, paths) toward the smallest value that reproduces the predicate;
   preserve `virtual_ms`/ordering constraints.
5. **Determinism check**: the minimized seed must fail identically on a fresh
   synthetic workspace and pass the invariant checker when the targeted fix
   patch is applied (fails before / passes after). The checker/implementer
   run separately.
6. **Persistence**: write the minimized seed under `tests/catastrophe/` with
   a manifest entry (original finding IDs, expected failure code, fixed
   commit reference when known, SHA-256 of seed file) and register it in the
   regression suite. Never delete old seeds; if a seed becomes obsolete mark
   it archived/skipped-with-reason in the manifest rather than removing it.

Seeds are ordered lexicographically by `seed_id`; shrinking tie-breaks choose
the lexicographically smallest normalized schedule so runs are reproducible.

---

## 6. Permanent `tests/catastrophe/` corpus

Planned layout (created by the integration/regression pod; this pod owns only
`docs/swarm/cddrm/**`, contracts, and the two Rust draft modules):

```
tests/catastrophe/
  README.md                 # how to run seeds, receipt format, caps (-j 2)
  manifest.json             # seed_id, finding cluster, tier, expected verdict
  seeds/
    C1-0001-silent-genesis.toml
    C1-0002-tampered-anchor.toml
    C2-0001-symlink-wright.toml
    C8-0001-sensor-unavailable.toml
    ...
    TT-01-crash-mid-write.toml
```

Corpus rules:

* Every fixed sweep finding gets at least one permanent deterministic
  seed/test under `tests/catastrophe/` or a Rust unit test; never delete
  tests or seeds after passing.
* Seed files contain only synthetic fixtures/temp paths and no machine-specific
  paths, secrets, or external network references.
* Each seed declares its sweep finding ID(s) (`C1`..`C10`, `K1-..`, `TT-..`,
  `CDRM-SEC-..`) and expected verdict; the manifest maps directly to
  `docs/swarm/catastrophe/SYNTHESIS.md` acceptance gates.
* The regression command runs all Rust unit tests plus the catastrophe corpus
  under the PolyARCH caps (`-j 2`, `GOMAXPROCS=2`), serially verified with
  verbatim stdout/stderr receipts.
* Existing passing controls remain protected by regression seeds: sealed
  journals tamper/truncation/reorder/transplant/anchor attacks, crash
  consistency, concurrency controls, and security boundaries.

---

## 7. Findings-to-Diagnostics flow

### 7.1 Discovery run output

A Discovery sweep (external/on-demand DST, integrity probe, startup check, or
explicit `runWorkspaceCheck` call) produces bounded `DiscoveryFinding`
records (`contracts/frontier_cddrm.h`, `frontier_cddrm.rs`):

* `severity`: `"info"` | `"warning"` | `"error"` (mainline DiagnosticItem
  severity); `cddrm_severity` carries the monotonic CDDRM ladder;
* `code`: finding/invariant ID (e.g. `CDDRM-SILENT-GENESIS`,
  `CDDRM-SENSOR-UNAVAILABLE`, `CDDRM-JOURNAL-COMPROMISE`);
* `tool`: exactly `"CDDRM Discovery"` or `"CDDRM Recovery"`;
* `file`, `line`, `col`: workspace source path or deterministic virtual URI
  `cddrm://sensor/<name>` / `cddrm://incident/<class>`;
* `message`: bounded human-readable detail;
* `seed_id`: deterministic seed/test identifier for replay;
* `catastrophe_class`, `tier`, `deterministic_seed`: grouping metadata.

The bounded `DiscoveryFeed` retains at most 128 findings in a deterministic
order and counts drops on overflow; pushing never performs I/O and never
blocks on the live hot path. The draft `assessment_diagnostics()` emits
findings for `SensorState` unavailable/dropped and for degraded/catastrophe
assessments, all with deterministic seed IDs.

### 7.2 Flow to mainline Diagnostics / AST

```mermaid
flowchart LR
    DST["Deterministic Discovery (virtual time, seeded RNG, fault schedule)"] --> FF["DiscoveryFeed (bounded 128)"]
    LIVE["Live recovery assessment / startup integrity probe"] --> FF
    FF --> RPC["kernel RPC frontier_cddrm_diagnostics (bounded 128)"]
    RPC --> RWC["WrightMainWindow::runWorkspaceCheck()"]
    RWC --> DIAG["panel.diagnostics tree (diagTree_ columns Severity/Tool/Location/Code/Message)"]
    RWC --> INLINE["inline editor diagnostics (file findings via setInlineDiagnostics)"]
    RWC --> AST["AstProximityPanel summary/findings"]
    DIAG --> BADGE["diagnosticCountChanged -> panel.diagnostics badge"]
    RDISC["DISCOVERY external feeder (not hot path)"] --> DETECTED["DETECTED intake"]
    LIVE --> SM["Incident state machine (MONITORING/DETECTED/CONTAINMENT/RECOVERY/VERIFICATION/...)"]
```

Exact UI mapping, dedupe, inline/AST rules, and RPC shape are specified in
`docs/swarm/cddrm/DIAGNOSTICS_AND_STATE_MACHINE.md`. Key contract points:

* Discovery is an external/on-demand feeder; it never runs synchronously in
  the live fault path. Its findings feed Diagnostics and, when an incident is
  opened from a finding, `DETECTED` through `from_discovery_finding()`.
* `runWorkspaceCheck()` merges CDDRM findings with compiler/Premise-AST
  diagnostics using existing `ipc::DiagnosticItem` and the existing dedupe
  key; no separate hidden log or parallel diagnostics store is introduced.
* File-backed findings also merge into active-file inline diagnostics;
  workspace-wide/virtual findings appear in the Diagnostics tree and AST panel
  summary.
* `diagnosticCountChanged` updates the dock badge through the existing
  connection at `main.cpp:3912`.
* Updates are on-demand or explicitly pushed; zero idle timers.

### 7.3 Deterministic seed identifiers

Finding `seed_id` values are constructed deterministically from either:

* the permanent seed manifest ID (`tests/catastrophe/seeds/<id>.toml`), or
* for assessment-derived findings, the deterministic incident ID plus a
  bounded suffix (e.g. `<incident_id>-sensor-thermal`, `<incident_id>-class`).

The `seed_id` is non-empty, bounded to 96 bytes, control-free, and always
visible in the Diagnostics message suffix `[seed_id=<id>]` when flattened into
the 7-field `DiagnosticItem`. This guarantees that any finding visible in the
MDE Diagnostics tree, inline editor diagnostic, or AST panel summary can be
traced back to a permanent deterministic reproducer without reading a hidden
daemon log.

---

## 8. Validation status (honest boundaries)

* **Draft implemented in this pod**: pure deterministic sensor-aware
  assessment/plan, incident state machine with retry/flap guard and monotonic
  preemption, bounded discovery feed + DiagnosticItem conversion, bounded
  break-glass RAM records, per-store RTO/RPO contract validation, sealed
  `frontier_cddrm` ledger event validation + MAC-input builder, and 23
  standalone Rust unit tests. Headers compile clean under C11 and C++20 with
  `-Wall -Wextra -Werror`; Rust draft compiles and tests pass under
  standalone `rustc --test`.
* **Not implemented / not verified here**: live kernel wiring (`lib.rs`,
  `main.rs`, RBAC/RPC), persistent `frontier_cddrm` journal adapter on the
  crate `flight_recorder::journal`, UI `runWorkspaceCheck`/inline/AST
  integration, DST harness implementation, `tests/catastrophe/` corpus,
  cargo build/test, and any hardware-gated DR capability. Those require
  coordinator integration and separate verification receipts.
