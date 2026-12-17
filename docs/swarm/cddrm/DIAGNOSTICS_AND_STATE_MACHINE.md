# CDDRM Diagnostics and State Machine Contract

Status: canonical CDDRM ABI/state-machine draft, **held unintegrated** pending
coordinator review. Date: 2026-12-17. Scope: Wright MDE (`wright-sde`) only.
Naming: **CDDRM** = Catastrophe & Disaster Discovery, Recovery and Management
System/s. Legacy `cdr`/`CDRM` identifiers in `frontier_cdr.h` and
`frontier_cdr.rs` are superseded aliases; see
`contracts/frontier_cddrm.h` and `crates/wright-kerneld/src/frontier_cddrm.rs`.

This document defines the exact integration contract for Discovery findings in
the existing mainline Diagnostics/AST surfaces, the incident state machine,
retry/preemption rules, zero-persistence break-glass behavior, per-store
RTO/RPO budgets, fail-closed paths, and regression test mapping. Nothing in
this document claims runtime integration or hardware verification: the C
header and standalone Rust draft are the only code artifacts in this pod.

---

## 1. Mainline Diagnostics / AST integration contract

### 1.1 Verified existing mainline surfaces

The following integration points were verified by reading the repository
source during this pod (read-only):

| Surface | Verified location | Existing behavior |
|---|---|---|
| `ipc::DiagnosticItem` | `ui/src/kernel_client.hpp:479` | Fields: `file`, `line`, `col`, `severity`, `code`, `tool`, `message`. |
| Workspace check merge | `ui/src/main.cpp:6825` `WrightMainWindow::runWorkspaceCheck()` | Focuses `panel.diagnostics`, collects open-editor `intel_diagnostics` plus Premise-AST scan plus toolchain check, dedupes via `file:line:col:code:message` key, calls `ptyCtrl_->setWorkspaceDiagnostics(found, summary, errCount > 0)`. |
| Diagnostics tree | `ui/src/sde_docks.cpp:3040` (`diagTree_`), `:3758` `TerminalDiagnosticsController::populateDiagnostics` | Columns `Severity`, `Tool`, `Location`, `Code`, `Message`; emits `diagnosticCountChanged(count)`; stores file/line/col in `Qt::UserRole` for activation/navigation. |
| Dock badge count | `ui/src/main.cpp:3912` connection | `ptyCtrl_->diagnosticCountChanged` updates dock badge for `panel.diagnostics`. |
| File diagnostics conversion | `ui/src/sde_docks.cpp:3715` `setFileDiagnostics` | Converts `ipc::InlineDiagnostic` into `ipc::DiagnosticItem` for the tree. |
| Inline editor diagnostics | `ui/src/main.cpp:6794` `refreshActiveDiagnostics()` and `:1110` `MmapCodeView::setInlineDiagnostics` | Calls `intel_diagnostics`, sets inline diagnostics and `ptyCtrl_->setFileDiagnostics` for the active file. |
| AST panel summary/spans | `ui/src/wright_window.hpp:592`, `ui/src/sde_docks.cpp:1575` `AstProximityPanel`, `ui/src/main.cpp:6994` `refreshProximity` | `setFileSummary(QString)` writes `metaLabel_`; `populateSpans(localBody, moduleSig)` populates `astTree_` columns `Depth`, `Symbol`, `Range`; `spanActivated(byteOff)` navigates. |

### 1.2 Canonical finding record and DiagnosticItem mapping

`WrightCddrmDiscoveryFinding` (`contracts/frontier_cddrm.h`) and
`DiscoveryFinding` (`crates/wright-kerneld/src/frontier_cddrm.rs`) carry the
mainline `DiagnosticItem` fields plus CDDRM classification and deterministic
reproducer identity:

| CDDRM finding field | `ipc::DiagnosticItem` field | Rule |
|---|---|---|
| `severity` (`INFO` / `WARNING` / `ERROR`) | `severity` string | Wire strings are exactly `"info"`, `"warning"`, `"error"`. Existing UI tree colors `"error"` red and all other values amber. |
| `code` | `code` | Finding/invariant ID, e.g. `CDDRM-SILENT-GENESIS`, `CDDRM-SENSOR-UNAVAILABLE`, `CDDRM-JOURNAL-COMPROMISE`. Bounded to 64 bytes. |
| `tool` | `tool` | Exactly `"CDDRM Discovery"` or `"CDDRM Recovery"` (`WRIGHT_CDDRM_TOOL_DISCOVERY` / `WRIGHT_CDDRM_TOOL_RECOVERY`). |
| `file`, `line`, `col` | `file`, `line`, `col` | Repository-relative or absolute workspace path for file findings; deterministic virtual URI `cddrm://sensor/<name>` or `cddrm://incident/<class>` for non-file findings (`line=0`, `col=0`). |
| `message` | `message` | Bounded single-line text up to 512 bytes. When flattened to the 7-field `DiagnosticItem`, append `" [seed_id=<seed_id>]"` so the deterministic reproducer remains visible in the existing tree/inline surface. |
| `seed_id` | carried in message suffix on flatten | Bounded to 96 bytes, non-empty, deterministic per finding/seed/test; also returned as a structured field by the kernel RPC so callers that can carry it preserve it natively. |
| `catastrophe_class`, `cddrm_severity`, `tier`, `deterministic_seed` | metadata for CDDRM panel/RPC/UI grouping | Not represented in the 7-field `DiagnosticItem`; retained in the `frontier_cddrm_diagnostics` response and CDDRM UI posture. |

Severity rule for CDDRM-emitted diagnostics: `CATASTROPHE` or `fail_closed`
findings emit `"error"`; `DEGRADED`/`WATCH` findings emit `"warning"`; purely
informational observations emit `"info"`.

### 1.3 Kernel RPC contract: `frontier_cddrm_diagnostics`

Add a bounded read-only kernel method `frontier_cddrm_diagnostics` (when the
coordinator wires the module into `lib.rs`, `main.rs`, and RBAC read-only
allowlists):

* Request (`WrightCddrmDiagnosticsRequest`): `abi_version`, `max_findings`,
  `include_discovery`, `include_recovery`, `include_resolved`.
* Response (`WrightCddrmDiagnosticList`): `abi_version`, `total_findings`,
  `returned_findings`, `truncated`, `break_glass_active`, `zero_persistence`,
  and up to `WRIGHT_CDDRM_MAX_FINDINGS` (128) `WrightCddrmDiscoveryFinding`
  records.
* Hard bound: at most 128 findings per response; deterministic ordering
  (severity descending, then `file`, `line`, `col`, `code`, `seed_id`);
  zero payload echo beyond validated bounded fields; no dynamic allocation
  from untrusted lengths.
* No idle timers and no polling: findings are produced on demand (explicit
  `runWorkspaceCheck`, integrity/startup probe, DST harness run, or an
  explicit push from recovery) and are served from the bounded feed or from
  break-glass bounded RAM.
* During break-glass the same method is one of only two allowed surfaces
  (diagnostics plus explicit operator-acknowledged repair/re-init); all
  normal workspace mutation RPCs fail closed with
  `WRIGHT_CDDRM_ERR_WORKSPACE_MUTATION_BLOCKED` / `BREAK_GLASS_ACTIVE`.

### 1.4 Merge into `panel.diagnostics` via `runWorkspaceCheck()`

Exact merge contract for the later coordinator UI/kernel patch (not performed
in this pod because `ui/src/**` and `main.rs`/`lib.rs` are out of ownership):

1. `WrightMainWindow::runWorkspaceCheck()` calls the bounded
   `frontier_cddrm_diagnostics` RPC once after the existing open-editor,
   Premise-AST, and toolchain checks, with a short bounded deadline and no
   retry loop.
2. For each returned finding, construct:
   `ipc::DiagnosticItem{file, line, col, severity, code, tool, message}` using
   the mapping in section 1.2. On a malformed finding (empty code/tool,
   control character, oversized field), skip the record and keep the existing
   diagnostic results; never panic or abort the workspace check. If the RPC is
   unavailable because the daemon is older, record a single bounded warning
   `CDDRM-RPC-UNAVAILABLE` rather than failing the whole check.
3. Merge CDDRM items with compiler/Premise-AST diagnostics through the
   existing `pushDiag` dedupe key (`file:line:col:code:message`). Conflict
   rule: if the same key already exists, keep the existing compiler/Premise
   item; if only `seed_id` differs, keep the existing item and retain the new
   finding only in the RPC/CDDRM posture view. CDDRM findings never suppress
   compiler errors.
4. Update the summary line to include `CDDRM: <errors> error(s), <warnings>
   warning(s)` alongside the existing checked-file/tool/time summary. Error
   count (`errCount`) includes CDDRM `"error"` findings, so the existing
   banner/error flag and `ptyCtrl_->setWorkspaceDiagnostics(found, summary,
   errCount > 0)` behavior apply unchanged.
5. `TerminalDiagnosticsController::populateDiagnostics` already clears and
   repopulates `diagTree_` and emits `diagnosticCountChanged(count)`; the dock
   badge connection at `main.cpp:3912` therefore updates with no new signal
   or timer. Finding activation continues through the existing item
   `Qt::UserRole` file/line/col fields.
6. Break-glass posture: when the response has `break_glass_active=true`, the
   summary prefixes `BREAK-GLASS (zero-persistence)` and normal compilation
   toolchain probes are skipped or fail closed because workspace mutations and
   non-allowlisted probes are blocked; only bounded RAM diagnostics are shown.

### 1.5 Inline editor diagnostics contract

Extend `refreshActiveDiagnostics()` (and any active-buffer inline path) to
merge CDDRM findings whose `file` equals the active file path:

* Convert to `ipc::InlineDiagnostic`:
  `line`, `col_start = col`, `col_end = max(col + 1, col)`, `severity` =
  `"error"` / `"warning"` / `"info"`, `code` = finding code, `message` =
  flattened message including `[seed_id=...]`, `source` = tool.
* Deduplicate against `intel_diagnostics` items by
  `(line, col_start, code, source, message)`. Do not drop existing LSP/Premise
  diagnostics.
* Virtual `cddrm://...` findings have no editor buffer; they appear in the
  Diagnostics tree and AST panel summary only.
* `cv->setInlineDiagnostics(merged)` and
  `ptyCtrl_->setFileDiagnostics(fpath, merged)` stay the only rendering paths;
  no separate hidden CDDRM log or editor overlay is introduced.

### 1.6 AstProximityPanel summary and findings contract

`AstProximityPanel` currently has `setFileSummary()` and `populateSpans()`.
The integration contract adds a bounded CDDRM presentation without changing
span navigation semantics:

* Keep the existing `metaLabel_` file summary and append a compact CDDRM
  suffix on the same label:
  `" | CDDRM: <errors>E/<warnings>W · <phase> · <class>/<severity> · incident <id>"`.
  When no findings exist for the file, append `" | CDDRM: clean"`.
* When workspace-wide CDDRM findings exist, append at most 8 top-level summary
  items to `astTree_` after the local/signature spans: column 0 = `"CDDRM"`,
  column 1 = `<code> <message>` (bounded/elided), column 2 =
  `<file>:<line>:<col>`. Store file/line/col in item data (`Qt::UserRole`
  etc.) and emit a navigation signal when activated; `spanActivated(byteOff)`
  remains exclusively for AST byte spans.
* `refreshProximity()` must re-append the cached bounded CDDRM summary after
  `populateSpans()` clears/repopulates `astTree_`, so moving the cursor does
  not erase CDDRM findings. No CDDRM computation runs synchronously inside
  proximity refresh; it reads the cached result from `runWorkspaceCheck` or
  the last bounded RPC response.
* No idle timers, animation loops, or periodic polling are permitted. Updates
  occur only on explicit `runWorkspaceCheck`, explicit finding push, or
  startup/integrity probe completion.

---

## 2. Incident state machine

### 2.1 State diagram

```mermaid
stateDiagram-v2
    [*] --> MONITORING
    state "DISCOVERY - external on-demand feeder, not hot path" as DISCOVERY
    MONITORING --> DETECTED: live fault or trigger
    DISCOVERY --> DETECTED: findings and seeds feed Diagnostics and DETECTED
    DETECTED --> TRIAGE: operator triage
    DETECTED --> CONTAINMENT: live catastrophe or fail-closed jump
    TRIAGE --> CONTAINMENT
    CONTAINMENT --> RECOVERY: runbook start
    RECOVERY --> VERIFICATION: recovery applied
    VERIFICATION --> VERIFIED_FAILBACK: verification pass
    VERIFIED_FAILBACK --> CLOSED: verified failback complete
    RECOVERY --> CONTAINMENT: RECOVERY fault retry at most 2
    VERIFICATION --> CONTAINMENT: VERIFICATION failure retry at most 2
    RECOVERY --> BREAK_GLASS: retry exhausted
    VERIFICATION --> BREAK_GLASS: retry exhausted
    CONTAINMENT --> CONTAINMENT: severity escalates monotonically
    RECOVERY --> CONTAINMENT: higher severity preemption
    VERIFICATION --> CONTAINMENT: higher severity preemption
    BREAK_GLASS --> CLOSED: operator ack and explicit exit or re-init
    CLOSED --> [*]
```

`DISCOVERY` is a source/feeder phase for on-demand DST sweeps, integrity
probes, startup checks, and the permanent seed corpus. It is never entered by
a live runtime fault. Live runtime faults (`SIGXFSZ`, tampered anchor, thermal
spike, kill-switch trip) jump `MONITORING -> DETECTED -> CONTAINMENT`.

### 2.2 Transition table

| From | Event | To | Side effects / invariants |
|---|---|---|---|
| `MONITORING` / `DETECTED` / `TRIAGE` | live fault with `CATASTROPHE` severity or `fail_closed=true` | `CONTAINMENT` | `detected_at_ms=containment_at_ms=at_ms`; `operator_ack_required=true`; Lane A protected. |
| `MONITORING` | live fault `WATCH`/`DEGRADED` | `DETECTED` | Severity/class recorded monotonically; `shed_background` when `>= DEGRADED`. |
| `DISCOVERY` finding ingested by external feeder | `from_discovery_finding()` | `DETECTED` | Never enters `RECOVERY`/`CONTAINMENT` directly; validates bounded fields. |
| `DETECTED` | explicit `triage()` | `TRIAGE` | No hot-path Discovery call. |
| `DETECTED`/`TRIAGE` | explicit `begin_containment()` | `CONTAINMENT` | Required for non-catastrophe paths. |
| `CONTAINMENT` | explicit `begin_recovery()` | `RECOVERY` | Starts an attempt; retry counter is not reset by preemption. |
| `RECOVERY` | explicit `begin_verification()` | `VERIFICATION` | Verification must be distinct from recovery. |
| `VERIFICATION` | `verification_passed()` | `VERIFIED_FAILBACK` | Distinct from `CLOSED`; containment/failback are not conflated. |
| `VERIFIED_FAILBACK` | `complete_failback()` | `CLOSED` | Terminal for normal path. |
| `RECOVERY` | recovery fault (same/lower severity) or `record_recovery_fault()` | `CONTAINMENT` or `BREAK_GLASS` | Increments `flap_count`; increments `retry_count` if `< max_retries`; otherwise latches absorbing `BREAK_GLASS`. |
| `VERIFICATION` | verification failure (same/lower severity) or `record_verification_failure()` | `CONTAINMENT` or `BREAK_GLASS` | Same shared retry/flap guard. |
| `RECOVERY` / `VERIFICATION` / `VERIFIED_FAILBACK` | higher-severity fault | `CONTAINMENT` | Monotonic preemption: severity/class updated, `preemption_count += 1`, `preemption.active=true`, retry counter not consumed. |
| `CONTAINMENT` | lower/equal severity fault | `CONTAINMENT` | Never downgraded; class/severity unchanged. |
| `BREAK_GLASS` | any normal transition or fault | `BREAK_GLASS` (error) | Absorbing; methods return `BREAK_GLASS_ACTIVE`; diagnostics continue only in bounded RAM. |
| `BREAK_GLASS` | `OperatorAck` with `acknowledged=true`, matching incident, `break_glass_exit_requested=true` | `CLOSED` | Operator-only exit; audit/seal via ledger adapter. |
| `CLOSED` | any further transition | error `INCIDENT_CLOSED` | No silent reopen; a new incident must be opened explicitly. |

### 2.3 Retry and flap guard semantics

Constants: `WRIGHT_CDDRM_MAX_RETRIES = 2` (`MAX_RETRIES` in Rust). The guard is
shared by `RECOVERY` faults and `VERIFICATION` failures:

1. Initial recovery attempt after `CONTAINMENT` has `retry_count = 0`.
2. First failure (`flap_count=1`): `retry_count` becomes `1`, phase returns to
   `CONTAINMENT`.
3. Second failure (`flap_count=2`): `retry_count` becomes `2`, phase returns to
   `CONTAINMENT`.
4. Third failure (`flap_count=3`, already at `retry_count == max_retries`):
   `retry_exhausted=true`, `break_glass_latched=true`, phase latches absorbing
   `BREAK_GLASS`.

Preemption does not consume a retry; active containment is never downgraded.
If a `RECOVERY`/`VERIFICATION` fault is accompanied by higher severity, the
monotonic severity preemption rule fires instead of a same-severity failure
transition, returning straight to `CONTAINMENT` and incrementing
`preemption_count`.

### 2.4 Sensor state and preemption inputs

`SensorState` is explicit: `Available`, `Unavailable`, or `Dropped` (was
available this session, then vanished). `SensorState::Unavailable`:

* never maps missing thermal/memory probes to `NOMINAL`, `0 C`, `55 C`, or
  `100%` available memory;
* sets `sensor_unavailable=true`, `shed_background=true` (Tier 2
  background/swarm concurrency to 0), and emits a CDDRM diagnostic
  (`CDDRM-SENSOR-UNAVAILABLE`, `tool="CDDRM Recovery"`, virtual file
  `cddrm://sensor/thermal` or `cddrm://sensor/memory`, deterministic
  `seed_id`);
* does **not** latch the full kill switch for a headless CI/VM with no hwmon
  (avoids bricking sensor-less hosts).

Full kill-switch latching is reserved for `SensorState::Dropped` (mid-session
dropout) or explicit `strict_hardware_mode=true`; in those cases the
assessment sets `CATASTROPHE`, `fail_closed=true`, `kill_switch_latched=true`,
and `operator_ack_required=true`.

---

## 3. Zero-persistence break-glass contract

### 3.1 Required behavior (locked amendment)

When a fail-closed startup/runtime corruption path cannot trust dedicated
stores, `wright-kerneld` enters break-glass:

* Binds the UDS with **zero dependency** on `frontier_cddrm.db`,
  `principals.db`, `capabilities.db`, `settings.json`, or
  `last_session.json`; it must not read, create, rotate, or overwrite those
  files to enter break-glass.
* Holds diagnostics strictly in bounded RAM (`BreakGlassState`: at most
  `WRIGHT_CDDRM_MAX_BREAK_GLASS_RECORDS = 32` records; overflow increments
  `dropped_records` and returns `WRIGHT_CDDRM_ERR_LIMIT` without allocating
  or persisting).
* Blocks all normal workspace mutations with
  `WRIGHT_CDDRM_ERR_WORKSPACE_MUTATION_BLOCKED`; Lane A transport ping remains
  responsive.
* Exposes only:
  1. `frontier_cddrm_diagnostics` (bounded RAM diagnostics, with
     `zero_persistence=true` and `break_glass_active=true`), and
  2. explicit operator-acknowledged repair/re-init commands
     (`WrightCddrmOperatorAck` with `acknowledged=true`,
     `break_glass_exit_requested=true`, valid `actor_id`, matching
     `incident_id`, optional `repair_requested`/`reinit_requested`).
* Break-glass is absorbing until that explicit operator acknowledgement;
  normal transitions return `BREAK_GLASS_ACTIVE`.

### 3.2 Current artifact status

* `contracts/frontier_cddrm.h` defines `WrightCddrmBreakGlassState`,
  `WrightCddrmRamDiagnostic`, and `WrightCddrmOperatorAck` as fixed-width ABI
  types.
* `crates/wright-kerneld/src/frontier_cddrm.rs` implements pure
  `BreakGlassState` bounded-RAM diagnostics, overflow accounting, and
  operator-ack exit; it has 23 standalone unit tests passing under
  `rustc --test` (see section 6).
* The daemon boot path, UDS bind, zero-dependency isolation, mutation
  blocking, repair/re-init RPCs, and UI break-glass banner are **not
  integrated** in this pod and must be wired by the coordinator. No claim of
  live break-glass runtime behavior is made here.

---

## 4. Per-store RTO/RPO contracts

Budgets are **contract values** in the draft (aligned to ISO/IEC 27031,
ISO 22301, and NIST SP 800-34 concepts); they are not measured production
SLAs. Sources: `DEFAULT_STORE_CONTRACTS` and `StoreContract::validate()` in
`crates/wright-kerneld/src/frontier_cddrm.rs`, plus
`WrightCddrmStoreContract` in `contracts/frontier_cddrm.h`.

| Store class | Store | Sealed | RPO | RTO budget | Fail closed on loss | Rebuild allowed | Operator ack |
|---|---|---|---|---|---|---|---|
| `SEALED_JOURNAL` | Sealed journals/ledgers | yes | `0 s` (hard invariant) | 30 s | yes; never reset genesis | no | yes |
| `TRUST_ROOT_POLICY` | Policy/principals/capabilities/kill-switch | yes | `0 s` (hard invariant) | 60 s | yes; never reset | no | yes |
| `SEALED_INCIDENT_LEDGER` | `frontier_cddrm.db/.anchor/.lock` | yes | `0 s` (hard invariant) | 30 s | yes; MAC chain verified | no | yes |
| `REBUILDABLE_INDEX` | Workspace search/graph index | no | 60 s (>0 permitted) | 120 s | no; rebuild | yes | no |
| `REBUILDABLE_CACHE` | Derived caches/search results | no | 60 s (>0 permitted) | 30 s | no; rebuild | yes | no |
| `EPHEMERAL_UI_STATE` | Layout/theme/session UI state | no | 30 s (>0 permitted) | 10 s | no; quarantine corrupt file and rebuild defaults | yes | no |

Validation rules enforced in the draft:

* Sealed classes must have `rpo_seconds == 0`, `sealed=true`,
  `fail_closed_on_loss=true`, `allow_rebuild=false`, and
  `operator_ack_required=true`; otherwise `POLICY_BLOCKED`.
* Rebuildable classes must have `rpo_seconds > 0`, `sealed=false`,
  `fail_closed_on_loss=false`, and `allow_rebuild=true`; otherwise
  `POLICY_BLOCKED`.
* RTO must be positive for every class; duplicate/missing store classes are
  rejected by `validate_store_contracts()`.
* Budget breaches (`observe_budgets`) escalate severity monotonically to
  `CATASTROPHE`, set `rto_breached`/`rpo_breached`, require operator
  acknowledgement, and return active phases to `CONTAINMENT`.
* `standby_available` defaults to `false` in the draft; no failover step is
  planned or claimed unless a real standby is explicitly supplied. Real
  failover/TPM/remote-site capability remains hardware-gated and unverified.

---

## 5. Fail-closed paths

| Condition | Draft behavior | Status/code |
|---|---|---|
| Invalid/missing/out-of-range inputs or `valid=false` | `INVALID_INPUT`, `CATASTROPHE`, `FAIL_CLOSED`, operator ack | `WRIGHT_CDDRM_ERR_FAIL_CLOSED`, `ERR_INVALID_ARGUMENT` |
| Kill switch / lockdown active | `SECURITY_CONTAINMENT`, `CATASTROPHE`, always fail closed; dominates tie ordering | `ERR_POLICY_BLOCKED` / `ERR_FAIL_CLOSED` |
| Journal integrity failure | `JOURNAL_COMPROMISE`, `CATASTROPHE`, fail closed, verify chain + quarantine | `ERR_INTEGRITY` |
| Storage integrity failure | `STORAGE_CORRUPTION`, `CATASTROPHE`, fail closed | `ERR_INTEGRITY` |
| Workspace root inaccessible | `WORKSPACE_LOSS`, `CATASTROPHE`, fail closed until operator relocation ack | `ERR_FAIL_CLOSED` |
| `SensorState::Unavailable` | `SENSOR_UNAVAILABLE`, `DEGRADED`, Tier 2 shed to 0, diagnostic emitted, no fabricated readings | `ERR_SENSOR_UNAVAILABLE` for strict capability checks |
| `SensorState::Dropped` or strict hardware mode | `SENSOR_UNAVAILABLE`, `CATASTROPHE`, fail closed, kill switch latched | `ERR_SENSOR_UNAVAILABLE` / `ERR_FAIL_CLOSED` |
| Unknown catastrophe class | Must be `CATASTROPHE` + `fail_closed=true`; record rejected otherwise | `ERR_UNKNOWN_CLASS` / `ERR_POLICY_BLOCKED` |
| `RECOVERY` / `VERIFICATION` failure beyond 2 retries | Absorbing `BREAK_GLASS`; normal transitions rejected | `ERR_RETRY_EXHAUSTED` / `ERR_BREAK_GLASS_ACTIVE` |
| Operator ack missing/incorrect/not requested for exit | Rejected, state unchanged | `ERR_OPERATOR_ACK_REQUIRED` / `ERR_POLICY_BLOCKED` |
| Persistence failure on ledger commit | Return `WrightCddrmHardError`; never `{ok:true, ledger_error}`; receipt requires `status=OK` + `durable_ack=true` | `ERR_PERSISTENCE_FAILED` / `ERR_INTEGRITY` |
| Ledger record Lane A unprotected / bad mask / unknown class fail-open / control chars / bad id | Rejected before sealing | `ERR_POLICY_BLOCKED` / `ERR_INVALID_ARGUMENT` |
| Discovery feed over 128 findings | Rejected, `dropped` increments, existing findings retained | `ERR_LIMIT` |
| Break-glass RAM over 32 diagnostics | Rejected, `dropped_records` increments, no persistence/allocation | `ERR_LIMIT` |
| Break-glass active + workspace mutation | Blocked; only diagnostics and operator-ack repair/re-init allowed | `ERR_WORKSPACE_MUTATION_BLOCKED` / `ERR_BREAK_GLASS_ACTIVE` |
| State machine invalid transition or non-monotonic virtual time | Rejected without state change | `ERR_INVALID_ARGUMENT` / `INVALID_TRANSITION` |
| Unsupported/hardware-gated capability (standby, TPM, remote site) | Report not available; no fabricated success record | `ERR_NOT_AVAILABLE` / `ERR_UNSUPPORTED` |

`WrightCddrmStatus` numeric codes are defined in `contracts/frontier_cddrm.h`;
the Rust draft uses stable uppercase error-code prefixes in `CddrmError`.
The wired kernel adapter must map them 1:1 rather than inventing response
shapes.

---

## 6. Regression test mapping

### 6.1 Implemented standalone draft tests (unintegrated)

Command used for the draft (run in this pod, not cargo; output reported in the
pod receipt): `rustc --edition 2021 --test -D warnings
crates/wright-kerneld/src/frontier_cddrm.rs -o <tmp>/frontier_cddrm_test`
followed by executing the test binary. Result: 23 passed, 0 failed. The module
is **not** in `lib.rs` and has not been cargo-built.

| Requirement | Draft test (`frontier_cddrm.rs::tests`) |
|---|---|
| Nominal assessment/plan, deterministic incident id | `nominal_inputs_produce_nominal_assessment_and_plan` |
| Invalid/out-of-range inputs fail closed | `invalid_inputs_fail_closed_unknown`, `out_of_range_fields_fail_closed` |
| Kill switch/lockdown containment dominance | `kill_switch_and_lockdown_dominate_with_security_containment` |
| Journal integrity fail closed + chain verification plan | `journal_integrity_failure_fails_closed_and_verifies_chain` |
| Storage corruption fail closed | `storage_corruption_fails_closed` |
| Thermal/memory/storage/restart severity ladders | `thermal_thresholds_map_to_watch_degraded_catastrophe`, `memory_storage_restart_thresholds_map_to_severities` |
| Workspace loss fail closed, Lane A protected | `workspace_loss_fails_closed_but_protects_lane_a` |
| RTO/RPO estimates and stale checkpoint watch | `rto_and_rpo_estimates_respect_budgets_and_resource_availability` |
| Deterministic bounded ordered plans | `plan_steps_are_bounded_ordered_and_deterministic` |
| SensorState unavailable/dropped/strict, no fabricated readings, diagnostic | `sensor_unavailable_sheds_background_without_fabricated_readings` |
| DiagnosticItem compatibility + seed id visible | `discovery_finding_is_diagnostic_item_compatible` |
| Discovery feed bounded and off hot path (DETECTED intake) | `discovery_feed_is_bounded_and_off_hot_path` |
| Happy-path state transitions | `state_machine_happy_path_transitions` |
| Recovery/verification failures -> containment -> absorbing break-glass, operator exit | `recovery_and_verification_failures_retry_then_latch_break_glass` |
| Monotonic preemption / no downgrade | `monotonic_severity_preemption_never_downgrades` |
| RTO/RPO breach escalation + operator ack | `budget_breach_escalates_to_catastrophe_and_requires_ack` |
| Break-glass bounded RAM diagnostics + overflow + operator ack exit | `break_glass_ram_diagnostics_are_bounded_and_operator_ack_exits` |
| Per-store RPO=0 sealed / RPO>0 rebuildable validation | `store_contracts_enforce_rpo_invariants` |
| Sealed `frontier_cddrm` names, MAC input chaining, validation | `sealed_ledger_names_and_chain_inputs_are_deterministic` |
| Unknown tabletop scenario fails closed | `tabletop_unknown_scenario_fails_closed` |
| Invalid identifiers/details rejected | `invalid_identifiers_and_details_reject` |

### 6.2 Required integration and permanent corpus mapping (planned, not yet created)

The coordinator must land these as permanent tests (the Rust unit tests above
plus `tests/catastrophe/` seeds and C/C++/UI checks) without deleting or
weakening any seed:

| Sweep finding / drill | Required permanent test | Acceptance |
|---|---|---|
| C1 silent genesis/attach failure (K1-02, K2, K3, K11) | Fault-injected missing/tampered anchor/journal/principals store; run assessment + ledger replay | Structured fail-closed error; no genesis/seq reset; DETECTED/CONTAINMENT diagnostic with seed id; ledger tamper/transplant rejects `INTEGRITY_ERROR`. |
| C2 path confinement (K8-01/06, K11) | Symlink/FIFO/outside-workspace `.wright` and audit-source probes | Fail closed before write/read; victim file hash/mode unchanged; permanent seed in `tests/catastrophe/`. |
| C3 poison-pill boot (K1-05/07, K9-F1, K10) | Corrupt/oversized settings/last-session, stale socket/token, bad CLI/override | Per-phase boot timeout/fail-closed diagnostic; no abort/timeout generic; break-glass entry when trust root unavailable. |
| C4 lifecycle/orphan (K1-01/08, K6, K10) | Daemon generation reconciliation and parent-death/orphan cleanup | Jobs/PTYs reconciled or respawned; zero orphans; stale jobs reported as CDDRM diagnostics. |
| C5/C7 IPC abuse & Lane A (K5-04, K7-F01..F08) | Partial frame/unknown/zero-length flood, wrong-type params, Lane A latency probe | Pre-auth caps, static errors, zero echo; Lane A p50 sub-ms under flood; no hidden log. |
| C8 sensor/kill-switch (K5-01/06/07, K12-13) | Injected missing hwmon/meminfo, mid-session dropout, strict mode, kill-switch arm | No fabricated readings; `SENSOR_UNAVAILABLE` diagnostic + Tier 2 shed; strict/drop latches kill switch; all mutating RPCs blocked. |
| C9 deterministic UI/config (K9-F1..F9) | Corrupt layout/settings/font/paste/Unicode probes | Quarantine + defaults; bounded geometry/paste; CDDRM warning visible in Diagnostics/AST summary. |
| C10 liveness/diagnostics (K1-03/04, K10, K12) | `SIGSTOP` heartbeat freeze and `runWorkspaceCheck` merge | `STALLED/FROZEN` state; CDDRM findings appear in `panel.diagnostics`, inline (file findings), and AST summary; badge updates; zero idle timers. |
| TT-01..TT-12 tabletop drills (`12_CHAOS_SWEEP_MATRIX.md`) | Deterministic tabletop + DST seeds for crash/write, workspace move/rename, SIGXFSZ/ENOSPC, low memory, missing sensor, duplicate daemon, UI kill, kill-switch tamper, bad peer, corrupt config, bad CLI | Expected class/severity/mode/ack/RTO-RPO and Lane A protection asserted on raw post-fault state; real ENOSPC/standby/TPM remain explicitly `UNVERIFIED`/`HARDWARE_GATED`. |
| CDRM-SEC-12 (security-state corruption) | Deterministic replay of F01-F12 with sealed recovery evidence | Fail closed, no silent reset-to-allow, sealed evidence record preserved, operator ack for recovery. |

### 6.3 Header and Rust validation receipts (this pod)

Header syntax checks (verbatim commands and exit status reported in the pod
handoff):

* C11: `gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only` including
  `contracts/frontier_cddrm.h` and compatibility shim
  `contracts/frontier_cdr.h` - exit 0, no diagnostics.
* C++20: `g++ -std=c++20 -Wall -Wextra -Werror -fsyntax-only` including both
  headers - exit 0, no diagnostics.
* Rust: standalone `rustc --edition 2021 --test -D warnings` on
  `crates/wright-kerneld/src/frontier_cddrm.rs` - compiled and 23/23 tests
  passed. **Not cargo-verified and not integrated**; old draft
  `frontier_cdr.rs` remains untouched as the archived unintegrated draft.
