---
title: "DOC1 - M1 documentation remediation (path probes and verification matrix honesty)"
status: complete
date: "2026-12-17"
pod: DOC1
wave: M1
scope: "Owned docs and verification matrix only: 02_STATE_CORRUPTION.md, 03_LEDGER_INTEGRITY.md, cddrm/VERIFICATION_MATRIX.md, tests/catastrophe/verify_matrix.json; plus this report"
---

# DOC1 - M1 Documentation Remediation

## 1. Inputs and scope

Findings reviewed: `docs/swarm/waves/M1/reports/D4.md`, `D3.md`, `C3.md`, `D5.md`.
Edited only the four in-scope files plus this report. No builds, cargo/CMake/pytest tests, git writes, network, sudo, secrets, or other source edits were performed. `tests/catastrophe/verify_matrix.json` was validated with `python3` `json.load`; no runtime/UI/seed tests were run.

## 2. Fixes applied

### 2.1 Path hygiene in 02/03 catastrophe reports (D4-02, D4-03)

- `docs/swarm/catastrophe/02_STATE_CORRUPTION.md`: removed hardcoded operator HOME/XDG paths, live runtime socket paths, shared sweep-scratch literals, and absolute repo paths. Isolation text now says a legacy daemon read the pre-existing `anchor.key` from the operator's real data directory with the absolute path intentionally omitted; committed probes must create a synthetic trust root with a new/copied synthetic `anchor.key` under per-test temp `HOME`/`XDG_DATA_HOME`. Raw receipt path literals are normalized to `<temp-sandbox>` placeholders with a disclosure note; all other receipt bytes are unchanged.
- `docs/swarm/catastrophe/03_LEDGER_INTEGRITY.md`: frontmatter `repo` changed to `wright-sde`; removed shared scratch and operator HOME literals from method, receipts, replay section, measurement commands, and closing notes. Operator `HOME`/`workspace_root` probe descriptions were replaced with `<repo-root>` / operator-path-omitted wording plus synthetic-temp-root guidance. Measurement command uses `cd "${WRIGHT_REPO_ROOT:-.}"` with a repository-root comment. Receipt sandbox paths normalized to `<temp-sandbox>`.
- Verified zero occurrences of operator-home or shared-scratch path literals remain in both files.

### 2.2 Verification matrix JSON/Markdown honesty (D4-01, D4-11, D4-13, C3-04, C3-11)

`tests/catastrophe/verify_matrix.json`:
- All 69 seed `verification_class` values changed from `VERIFIED_REQUIRED` to `PLANNED` (tests are absent/unrun; no seed receipts exist).
- All 17 `end_to_end_gates` `status` values changed from `VERIFIED_REQUIRED` to `PLANNED`.
- `role` and `policy.epistemic_classes` now state current status is PLANNED, only pure-Python syntax/JSON checks were performed, and `VERIFIED` requires exact-command raw receipts.
- Hardware-gated register statuses retain `HARDWARE_GATED_UNVERIFIED` (7) and `UNVERIFIED` (5); none is VERIFIED.
- Fixed `unverified: false` contradictions: `CDDRM-C4-05`, `CDDRM-C6-06`, `CDDRM-C8-02` now `unverified: true`. `CDDRM-C8-02` note and HW-04 register reason/substitute checks now record that no runtime sensor injection seam exists in current source (absolute hwmon/meminfo paths) and both injected-provider and physical removal remain planned/unverified.
- Planned test paths aligned with the canonical names in `REMEDIATION_PLAN.md`/`REMEDIATION_STATUS.md` (`test_c1_trust_boundary.py`, `test_c2_path_confinement.py`, `test_c2_fifo_nonblock.py` for C2-04, `test_c3_boot_config.py`/`test_c3_socket_cli.py`, `test_c4_process_ownership.py`, `test_c5_ipc_bounds.py`, `test_c6_resource_lifecycle.py`, `test_c8_governance_authority.py`, `test_c10_launch_liveness.py`, `test_cddrm_breakglass.py` for C10-07), updating both `planned_path` and `command` fields. No seed/requirement was deleted.

`docs/swarm/cddrm/VERIFICATION_MATRIX.md`:
- Section 1 rule 6 and Section 3 status legend rewritten with PLANNED/UNVERIFIED/HARDWARE_GATED/VERIFIED definitions and explicit current state: all 69 seeds PLANNED; no runtime/UI/seed tests run.
- All 69 row Flags cells changed from `VERIFIED...` to `PLANNED...` (retaining gate mappings and explicit UNVERIFIED hardware notes for C4-05, C6-06, C8-02, C9-01, C4-01).
- Test paths aligned with the JSON companion and plan/status canonical filenames; G-01..G-07 rows now show the JSON `test_id` for each shell gate, resolving MD/JSON test-reference mismatch.
- Section 4 intro and Section 7 step 4 updated so E2E gates are PLANNED/unrun and no seed may be reported VERIFIED without receipts.
- Escaped unescaped pipe hazard in C2-03 row: `RESOLVE_BENEATH\|NO_SYMLINKS\|NO_MAGICLINKS`, restoring 10-column table integrity (all 69 seed rows verified at 10 split cells).
- HW-04 row updated to match the no-injection-seam finding.

No Mermaid blocks exist in owned docs; no quoting changes needed. All code fences remain balanced (28 markers in 02, 30 in 03).

## 3. Validation receipts

Command: `python3` script importing `json` and calling `json.load` on `tests/catastrophe/verify_matrix.json`, plus MD/JSON consistency and path scans.

Observed output:

```text
json.load OK
schema_version cddrm.verify_matrix.v1 seeds 69 e2e 17 hw 12
seed verification_class {'PLANNED': 69}
e2e status {'PLANNED': 17}
seed ids unique True
clusters ['C1', 'C10', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8', 'C9', 'G']
md/json mismatches 0 []
docs/swarm/catastrophe/02_STATE_CORRUPTION.md home= 0 scratch= 0 fences= 28
docs/swarm/catastrophe/03_LEDGER_INTEGRITY.md home= 0 scratch= 0 fences= 30
docs/swarm/cddrm/VERIFICATION_MATRIX.md home= 0 scratch= 0 fences= 0
tests/catastrophe/verify_matrix.json home= 0 scratch= 0 fences= 0
```

Table column counts after escaping (pipe-counts excluding `\|`):
- 02: 8 cols x 23 rows, 5 cols x 17 rows, 3 cols x 6 rows (consistent per table).
- 03: 4 cols x 30 rows, 7 cols x 15 rows, 8 cols x 10 rows (consistent per table).
- VERIFICATION_MATRIX: 9 cols x 91 rows, 4 cols x 19 rows, 7 cols x 14 rows, 6 cols x 13 rows (seed rows 10 pipe fields = 9 columns).

## 4. Diff summary

Compared against pre-edit copies using `git diff --no-index --stat`:

```text
docs/swarm/catastrophe/02_STATE_CORRUPTION.md  | 48 ++--  (24 insertions, 24 deletions)
docs/swarm/catastrophe/03_LEDGER_INTEGRITY.md  | 59 ++--  (36 insertions, 23 deletions)
docs/swarm/cddrm/VERIFICATION_MATRIX.md        | 148 ++-- (74 insertions, 74 deletions)
tests/catastrophe/verify_matrix.json           | 350 ++-- (175 insertions, 175 deletions)
```

## 5. Limits / unresolved items

- No test file, test function, runner, or binary was added or executed; every seed remains PLANNED. The 13 existing harness cases in `tests/catastrophe/catastrophe_cases.py` are unchanged and are not marked as satisfying matrix seeds.
- `REMEDIATION_PLAN.md` / `REMEDIATION_STATUS.md` were not edited (out of scope); this pod aligned the oracle/JSON planned paths to their canonical names, but those trackers remain owned by R9/Coordinator.
- Historical sweep findings in 02/03 are report evidence from the original sweep; their raw receipt paths are normalized placeholders and not re-executed here.
- No runtime/UI/seed-completion claim is made; only pure-Python syntax/JSON validation was performed for this revision.
