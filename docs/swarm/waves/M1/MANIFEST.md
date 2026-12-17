# Wave M1 — Mega-Swarm Manifest (Integration & Verification Readiness)

Status: ACTIVE
Coordinator: lead session (owns serial builds/tests, integration decisions, git operations)
Repo root: `wright-sde` (MDE-only)

## Topology (22 agents)

- 4 flat implementation pods (own model `opencode-go/deepseek-v4.1-flash`)
- 3 verification commands (own-model commander + 3 free Savant workers each = 12 agents)
- 6 flat audit/design pods (free Savant `opencode-go/subq-savant-1.4-free#max`)

No pod may run cargo/cmake builds or test suites, run git add/commit/push, edit files outside its write scope, use `rm -rf`, or read/print secrets. All implementers are separated from verifiers. Reports live at `docs/swarm/waves/M1/reports/<ID>.md` (use repo-relative paths only).

## Flat implementation pods (write scope)

| ID | Model | Write scope | Mission | Report |
|---|---|---|---|---|
| K1 | deepseek-v4.1-flash | `crates/wright-kerneld/src/main.rs`, `crates/wright-kerneld/src/lib.rs` | Wire R12 transactional hooks + fail-closed ledger errors; R3 SensorState call sites/serialization; R2 audit reader; verify module declarations | `reports/K1.md` |
| K2 | deepseek-v4.1-flash | `crates/wright-kerneld/src/git_workbench.rs`, `vcs_bridge.rs`, `workspace_scan.rs` | R2 path-confinement follow-ups (search/quarantine, temp writes, confined tx creation) | `reports/K2.md` |
| K3 | deepseek-v4.1-flash | `crates/wright-kerneld/src/frontier_crypto_policy.rs`, `frontier_mils_policy.rs`, `frontier_ddil_maia.rs`, `frontier_audit_assurance.rs` | Static compile/API audit + fixes within frontier compliance modules; preserve honest hardware gating | `reports/K3.md` |
| K4 | deepseek-v4.1-flash | `ui/src/wright_dock_test.cpp` | Add R4 horizontal/vertical collapse + repeated restore/reentry regression tests using existing harness | `reports/K4.md` |

## Verification commands (hierarchical: commander + 3 workers)

| Command | Commander model | Workers (Savant #max) | Report |
|---|---|---|---|
| C1 Security & Fail-Closed Command | deepseek-v4.1-flash | 3 read-only auditors: (W1) R2 path confinement/VCS/CRUD/audit reader; (W2) R3 sensor/lease + R12 sealed stores/hooks; (W3) R1 kill-switch/audit attach/principals in stable files | `reports/C1.md` |
| C2 UI & Async Command | deepseek-v4.1-flash | 3 read-only auditors: (W1) R4 settings/docking; (W2) R5 terminal + R4 main.cpp integration; (W3) R6 async cancel/epoch/SHM + UI callers | `reports/C2.md` |
| C3 Compile & Verification Readiness Command | deepseek-v4.1-flash | 3 read-only Savant auditors: (W1) kernel API call-site scan excluding `main.rs`; (W2) tests/catastrophe harness + verification matrix gaps; (W3) CDDRM drafts/contracts/mainline Diagnostics contract | `reports/C3.md` |

Commanders must spawn exactly 3 workers in parallel with disjoint read-only missions using `opencode-go/subq-savant-1.4-free#max` (fallback `opencode-go/subq-savant-1.4-free`), wait for all three results, synthesize findings with file:line evidence and severity, and write their command report. Auditors must not edit code or read `crates/wright-kerneld/src/main.rs` while K1 edits it.

## Flat audit/design pods (free Savant #max)

| ID | Write scope | Mission | Report |
|---|---|---|---|
| D1 | `docs/swarm/OPENCODE_ACP_INTEGRATION.md` (new file only) | Draft native OpenCode ACP integration design grounded in MDE code + read-only CLI help (no config/token reads) | `reports/D1.md` |
| D2 | `contracts/data_management.h` (new file only) | Draft DMI contract header consistent with existing `contracts/*.h` and `docs/swarm/DATA_MANAGEMENT_INFRASTRUCTURE.md` | `reports/D2.md` |
| D3 | reports only (read-only repo) | Regression/DST coverage gap analysis for R4/R2/R3/R12 vs catastrophe harness | `reports/D3.md` |
| D4 | reports only (read-only repo) | Path-hygiene/stale-claim/gate-weakening scan across new docs/contracts/tests | `reports/D4.md` |
| D5 | reports only (read-only repo) | Audit temporary instrumentation hooks and harness dependencies to plan safe cleanup | `reports/D5.md` |
| D6 | reports only (read-only repo) | Cross-model red-team review of R1/R2/R3/R12 raw diffs (excluding kernel `main.rs`) for bypasses | `reports/D6.md` |

## Coordinator ledger

| Step | Status |
|---|---|
| R4 pod landed | DONE |
| M1 manifest written | DONE |
| Launch 22 pods | DONE (13 top-level spawed: 4 implementation + 3 commanders + 6 flat; commanders own 9 workers) |

## Active session map (top-level)

- K1 `ses_d7c28c9cdffeIGRcSjrJwdSCHf`
- K2 `ses_d7c28c927ffejGVnOHztmkQG9b`
- K3 `ses_d7c28c920ffeNfpaxXmH6cYKEO`
- K4 `ses_d7c28c913ffesRQygbbP3AYk23`
- C1 `ses_d7c28c900ffe8AyJp4nGyrdHzS`
- C2 `ses_d7c28c8b8ffe0Gs7SPQFSeyC16`
- C3 `ses_d7c28c8b2ffeLjARXO2RVU27t0`
- D1 `ses_d7c28c8a8ffeY1TFg68SwCDzn2`
- D2 `ses_d7c28c89fffezH3xv8E1BS965P`
- D3 `ses_d7c28c784ffeOjx6x5AZDhXY2F`
- D4 `ses_d7c28c77effedYreQ1vF5l3UdH`
- D5 `ses_d7c28c711ffeAZWYG280J8mxCL`
- D6 `ses_d7c28c70cffea3dmXQYlkCyoyq`
| Collect reports / resolve findings | PENDING |
| Serial cargo check/test (release, `-j 2`, single test thread) | PENDING |
| CMake clean rebuild UI/test targets | PENDING |
| Serial catastrophe harness + unit tests | PENDING |
| Remove temp instrumentation (after safe-plan) | PENDING |
| Full smoke gate (RSS <160 MiB, SHM p50 <10 µs, idle CPU delta 0) | PENDING |
| Final receipts + pause for M sign-off before push | PENDING |
