# AGENTS.md — Wright MDE Agent & Contributor Harness

This file is the operating manual for humans and AI agents working in this
repository. Read it fully before editing. The companion contract for
builder/auditor collaboration is `docs/harness/CLOSED_LOOP.md`; human
contribution steps are in `CONTRIBUTING.md`.

## Identity

Wright MDE is an ecosystem with a Superapp front-end, not a single editor:

| Layer | Path | Language | Role |
|---|---|---|---|
| Daemon core | `crates/wright-kerneld/` | Rust (+ C shim) | Long-running supervisor: RBAC, policy, VCS, CI/CD, PQ trust, audit |
| Operator UI | `ui/` | C++20 / Qt6 | Superapp front-end: live widgets, terminal, panels; view-plus-intent only |
| Session toolbox | `oss-session/` | Python 3 stdlib | Probes, preflight audits, benchmarks, doctor, launchers |
| Automation | `scripts/` | Python / shell | CI gate, release build and verification |
| Contracts | `contracts/`, `include/`, `data/` | headers/rules | Shared ABIs, premise rules, grammars |

Design centre: **offline-first, network-capable**. The daemon defaults to an
air-gapped posture (local work queues without network admission); peering is
an explicit, gated capability. Nothing load-bearing may require a cloud
account, subscription, or hosted service.

## Hard rules (all contributors and agents)

1. **No secrets in the repo, ever.** No API keys, tokens, passwords, or
   credential-bearing config in code, tests, fixtures, logs, or commits.
   Synthetic canary values only in tests.
2. **Loopback by default.** Services bind `127.0.0.1` unless external exposure
   is the explicit, reviewed purpose of the change.
3. **Fail closed.** Unknown suites, tiers, labels, identities, or malformed
   frames deny by default. Never loosen a check to make a test pass.
4. **No silent tolerance changes.** Numerical tolerances, thresholds, SLA
   budgets, convergence/bounds, or security checks change only with a written
   rationale in the diff plus before/after test receipts.
5. **Small, reviewable patches.** One logical change per patch. Pure moves
   and logic changes are separate commits. If a change outgrows a small
   patch, stop and split it before continuing.
6. **Evidence over narrative.** Every claim of correctness ships with the
   verbatim command, its exit code, and relevant stdout/stderr. Paraphrased
   test summaries are not receipts.
7. **No destructive shortcuts.** Prefer recoverable operations; archive or
   branch superseded work instead of irreversibly deleting it.

## Security invariants (do not regress)

- Persistence uses sealed stores with external keyed-BLAKE3 anchors,
  `O_NOFOLLOW`, private file modes, and fail-closed loading. Never write an
  anchor you do not verify on load.
- MAC inputs are length-prefixed/framed with explicit domain separation.
- RBAC is deny-by-default: every RPC has a registered required tier; unknown
  methods are policy-blocked. Identity comes from verified sessions, never
  client-claimed strings.
- Credentials live only in the encrypted vault (`0600` in a `0700` dir),
  released only to Tier-3-authorized callers over the peer-checked socket.
- Telemetry: none by default. Sockets opened are inventoried in
  `docs/EGRESS.md` (add your call site there when you add a dial-out).

## Build & test

System prerequisites (daemon): `liburing >= 2.0`, `tree-sitter >= 0.22`,
`libblake3 >= 1.5`, `libzstd >= 1.5`, `libgit2 >= 1.7`, `openssl >= 3.5`,
`lld`. UI additionally: CMake >= 3.24, Qt6 >= 6.12. Keep parallelism capped
(`-j 2`, `--test-threads 2`) — this project is developed on modest hardware.

```bash
cargo build --release -j 2
cargo test --workspace -j 2 -- --test-threads 2
cd oss-session && python3 -m pytest -q
./scripts/ci_gate.sh --fast     # version stage + Rust tests
./scripts/ci_gate.sh            # full gate: clippy, UI smoke, dogfood
```

Baseline receipt (clean-tree fast gate on the committed public tree):
542 passed, 0 failed. If your change moves that number, say so with receipts.

## Code style

- **Rust:** typed `Result` errors propagated with `?`; no `.unwrap()` /
  `.expect()` in production paths (tests exempt); any `unsafe` carries a
  justification comment; clippy clean.
- **C++20/Qt6 UI:** `-Wall -Wextra -Werror` clean; the UI is view-plus-intent
  — no policy, state ownership, or secrets in widgets; prefer event-driven
  wakeups and one-shot timers over periodic polling.
- **Python:** stdlib-first in `oss-session/`; deterministic outputs; pytest
  suites beside the tools they cover.
- Match the surrounding module’s conventions before inventing new ones.

## Working loop

Contributors and agents follow the closed-loop contract in
`docs/harness/CLOSED_LOOP.md`: one writer per slice, frozen snapshot,
raw diff + raw test output, adversarial audit, findings fixed only, repeat.
Nobody self-certifies security-sensitive changes (rbac, vault, PQ, SHM,
wire parser).

## Definition of done (per slice)

- Scope stated in one paragraph; diff stays inside it.
- Relevant test suites run; verbatim receipts attached to the PR/audit bundle.
- Docs updated in the same slice (`README.md` claims, `docs/EGRESS.md` if a
  dial-out was added, control matrices if a compliance surface moved).
- No secrets, no tolerance changes without rationale, no unrelated refactors.
