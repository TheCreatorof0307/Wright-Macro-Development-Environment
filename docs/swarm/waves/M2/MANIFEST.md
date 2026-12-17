# Wave M2 — Whole-Repo Frontier Baseline Audit & Retrofit (PLANNED)

Status: PLANNED (starts after Wave M1 findings are closed and fixes applied, so the audit baseline is the corrected tree)
Coordinator: lead session (serial builds/tests, integration, git)
Repo root: `wright-sde` (MDE-only)

## Principle

THE FRONTIER standard applies to literally every existing artifact, not only new/remediation work. No file, module, script, build config, test, contract, or doc is exempt. Every existing item must be audited against the frontier baseline and either verified compliant with receipts or remediated with permanent deterministic regression/DST tests.

## Baseline standard (uniform acceptance criteria)

- Fail-closed at every trust/boundary point (auth, paths, IPC, storage, config, policy); no silent genesis, no best-effort fallbacks.
- No placeholders/stubs/TODO/pass in production paths; explicit error propagation; Rust panics/unwrap/expect absent from production paths (or explicitly justified); C/C++ bounds/size checks and error handling.
- Resource discipline: bounded buffers/queues/reads, no unbounded allocations, no idle timers/polling, event-driven, respects 160 MiB UI RSS / SHM p50 <10 µs / idle CPU delta 0 gates.
- Security/isolation: no-follow dirfd path confinement, secret denylist and no secret values in logs/telemetry/errors, no network/telemetry beyond explicit policy, RBAC/tier/kill-switch enforcement where relevant.
- Data integrity: exact fixed-point `Decimal` where financial/compliance math applies, anchored/sealed state transitions, crash/tamper recovery fail-closed, deterministic DST seeds.
- Test rigor: permanent deterministic tests, no deleted/weakened tests, no skipped/xfail, no fake verification/attestation, honest VERIFIED/DERIVED/HYPOTHESIS/UNVERIFIED reporting and hardware-gated boundaries.
- Path/docs hygiene: repo-relative paths only in committed content, accurate verification matrices, valid Markdown/Mermaid/tables/contracts ABI.

## Sharded whole-repo audit (disjoint read-only audit pods first, then disjoint remediation pods)

| Wave shard | Scope (existing artifacts) | Approx inventory | Audit focus |
|---|---|---|---|
| M2-R1..R8 | All Rust sources under `crates/wright-kerneld/src/*.rs` (partitioned into disjoint file groups; `main.rs` in its own shard) | 79 `.rs` files | error handling, unwrap/panic, confinement, secrets, bounds, timers, sealing, tests, unsafe justification |
| M2-U1..U6 | All UI sources under `ui/src/*` (partitioned disjoint; headers + `.cpp` + tests) | 76 files | bounds/allocations, config/layout fail-closed, timer/polling, RSS/SHM, Unicode, clipboard/accessibility, errors, compile warnings |
| M2-B1 | Build/packaging/scripts/root: `CMakeLists.txt`, `Cargo.toml`, `scripts/*`, root files, assets/config data | ~15+ files | reproducibility, no hardcoded paths/secrets, gate integrity, packaging |
| M2-T1 | Tests/DST corpus: `tests/**`, Rust `#[test]` modules sampled per shard, UI test harnesses, `verify_matrix.json` | ~7+ files + inline tests | determinism, coverage honesty, no sleeps/skips, permanent seeds |
| M2-C1 | `contracts/*.h` + docs/swarm/cddrm/* + FRONTIER docs | ~10 files | C11/C++20 compatibility, ABI/state-machine consistency, no overclaims |
| M2-D1 | `docs/**`, root docs, README/CHANGELOG/VERSION | ~112 files | stale/overclaimed claims, path hygiene, Mermaid/Markdown/table validity |

## Verification pipeline

1. M2 read-only audit pods produce exact file:line frontier-gap findings per shard (no edits, no builds).
2. Coordinator consolidates gap register; groups into disjoint remediation pods; implementer ≠ verifier.
3. Remediation pods add permanent tests/DST seeds for every fix; coordinator runs serial `cargo test -j 2`, CMake rebuilds/tests, catastrophe harness, full smoke/RSS/SHM/idle gates with raw receipts.
4. Independent cross-model verification of each shard's fixes.
5. Update docs/matrices honestly; pause for M sign-off before git push.

## Coordinator ledger

| Step | Status |
|---|---|
| M2 manifest staged | DONE |
| Launch after M1 findings closed | PENDING |
