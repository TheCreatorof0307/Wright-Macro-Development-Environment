# DOC2 - M1 Docs: Status and Roadmap Accuracy

- Wave: M1
- Pod: DOC2
- Date: 2026-12-17
- Write scope: `docs/swarm/MEGA_SWARM_CHECKLIST.md`, `docs/swarm/catastrophe/REMEDIATION_STATUS.md`, this report only.
- Inputs read: D3, D4, C1, C2, C3 reports; M1 and M2 manifests; K4, D5, F1-F3, G1-G9 and T4-T6c report headers; `SYNTHESIS.md` sections 1-3; `DATA_MANAGEMENT_INFRASTRUCTURE.md` sections 1.1-2.2; `POD_LEASES.json`; read-only `git status`/`git log`.
- Not performed: builds, tests, git writes, network, secrets access, sudo, deletion.

## Epistemic summary

- **VERIFIED (static):** Both edited files contain no absolute `/home` or `/tmp` paths after the update; all Markdown tables in both files have consistent column counts; the M1 manifest records `R4 pod landed | DONE`; the M2 manifest is `PLANNED`; the M1 coordinator ledger records serial cargo/CMake/smoke steps as `PENDING`.
- **VERIFIED (static):** `wright_resource_governor_test.cpp` has 385 `CHECK(...)` invocations and `wright_test_time_scaling_test.cpp` has 201, against the 1598/693 runtime counts claimed in the checklist.
- **UNVERIFIED:** the serial cargo library pass (in progress per the wave record, no raw receipts), the CMake clean rebuild, the full smoke gate, and every remediated cluster's runtime behavior. No cluster was marked VERIFIED.

## Changes

### `docs/swarm/MEGA_SWARM_CHECKLIST.md`

1. Path hygiene: the checklist header now names the repo `wright-sde` instead of an absolute home path; the two ephemeral capture paths become `<tmp>/launch_new_346567/shot.png` and `<tmp>/ffprobe_356321/shot.png` with an "ephemeral, not reproducible" note.
2. Added a "Wave status (2026-12-17)" table: M1 ACTIVE; R1-R12 remediation pods complete with R4 landed; F/G/T reports and W1 contracts delivered; cargo library pass in progress with no receipts; CMake rebuild and smoke gate pending; M2 whole-repo baseline planned. States explicitly that no cluster is VERIFIED yet.
3. P0 terminal item split into a checked "prompt/cursor/echo VERIFIED by capture" line and an unchecked line for Ctrl+C/Restart/Kill/Clear and TIOCSWINSZ.
4. Instrumentation removal item notes the completed D5 audit and keeps the box unchecked until rebuilt-binary receipts exist.
5. K4 geometry work recorded as five added dock tests with CMake build/run still pending (box stays unchecked).
6. The mixed "kerneld rebuild in progress" checked item is split: UI/test rebuilds stay checked; kerneld rebuild plus serial kernel verification is unchecked with the cargo pass in progress and no receipts.
7. Kinematic Ledger final-verification item keeps its box unchecked and cites the sweep record (11/11 tests, `ok:true`, `total_executions=3`) as not re-executed.
8. Gate 0 sweep and consolidation boxes checked against the 12 complete pod reports and the delivered `SYNTHESIS.md`; open items point to `REMEDIATION_STATUS.md`.
9. RRG/TTS check counts restated as claimed runtime counts versus static `CHECK(...)` counts; runtime counts require raw output.
10. DuckDB tier wording corrected to the DMI document: DuckDB Python module only (analytics), LMDB for KV, ChromaDB Python-only for vectors.
11. "Active Pods (12 total - all pods finished)" retitled "Completed R-wave pods (12 pods + Coordinator...)" with a pointer to the active M1 wave and the planned M2 baseline. P2.1/P2.2/P2.3/P3/P4 tracks preserved.

### `docs/swarm/catastrophe/REMEDIATION_STATUS.md`

1. Frontmatter `repo` changed from an absolute path to `wright-sde`.
2. Status vocabulary extended with `remediated` = scoped edits landed, behavior unproven; `verified` still requires Coordinator receipts.
3. Added a Wave M1 status note: R1-R12 pods complete (R4 landed), reports under `docs/swarm/waves/M1/reports/`, cargo library pass in progress without receipts, CMake and smoke pending, M2 planned.
4. Cluster table: C1-C6 and C8-C10 moved from `pending`/`in-progress` to `remediated - verification pending` with the responsible M1 pod named; C7 notes cores exist while runtime wiring stays a planned P2 track; CDDRM stays `in-progress` with its integration blockers named from the C3 report. All receipt cells remain TBD.
5. C4/R4 no longer contradicts the M1 manifest (D4-09).
6. Status-basis paragraph rewritten to current Wave M1 facts, retaining the complete sweep and the paused-push sign-off gate; section title changed from "initial state" to "Wave M1 status".
7. Update protocol now says `remediated` never counts as `verified`.

## Remaining risks

- Remediation edits were reviewed only statically; compile and runtime status is UNVERIFIED until the Coordinator's serial cargo/CMake verification lands with raw receipts.
- Per-cluster fix attribution is drawn from pod report scopes; a cluster may still need follow-up fixes after the first build.
- Concurrent pods may shift line references; this report cites paths and sections, not line numbers.
