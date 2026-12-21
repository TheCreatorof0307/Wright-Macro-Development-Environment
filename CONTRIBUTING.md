# Contributing to Wright MDE

Welcome, builder. Wright is an ecosystem — a Rust daemon core, a Qt6
Superapp front-end, and a Python field toolbox — and it grows by small,
reviewable contributions from people who love building. This guide gets you
from clone to merged patch with the least friction.

## Ground rules (short version)

Full rules live in `AGENTS.md`. The essentials:

- Small patches, one logical change each. Pure moves separate from logic.
- Evidence over narrative: attach verbatim test output, not summaries.
- Fail closed; never loosen a check, tolerance, or budget to go green.
- No secrets in code or fixtures. Loopback-only defaults.
- Security-sensitive areas (rbac, vault, PQ, SHM, wire parser) get an
  adversarial audit pass before merge — see `docs/harness/CLOSED_LOOP.md`.

## Setup

Prerequisites and build/test commands are in `AGENTS.md` (§ Build & test).
The short version:

```bash
cargo build --release -j 2
cargo test --workspace -j 2 -- --test-threads 2
./scripts/ci_gate.sh --fast
```

Keep parallelism capped at `-j 2` — the project targets modest hardware.

## Workflow

1. **Pick a slice.** Open an issue first for anything larger than a typo fix,
   or claim a labelled good-first-slice issue. State scope in one paragraph.
2. **Branch.** `feat/<slug>`, `fix/<slug>`, or `docs/<slug>` from `main`.
3. **Build in the open.** Small commits; run the relevant suites as you go.
4. **Self-audit against the prompt.** Re-read your issue/scope, then check
   the diff line by line: scope creep, tolerance changes, new dial-outs
   (register in `docs/EGRESS.md`), new `unsafe` (justify in a comment).
5. **Open the PR** using the template. Paste verbatim receipts:
   `git diff --stat` plus the exact test commands and their output tails.
6. **Review loop.** Maintainers (and, for security slices, an independent
   auditor) return PASS or FINDINGS with file:line references. Fix only the
   findings, add regression tests for each, and push a new snapshot.

## What gets merged fast

- Bug fixes with a failing-test-first reproduction.
- Docs that make a fresh clone build/run/test successfully.
- Tests that pin existing invariants (especially fail-closed paths).
- Platform backends and portability work (see `AGENTS.md`).

## Conduct

Be excellent to each other. Critique code and evidence, never people.
Maintainers may close disrespectful threads without further discussion.

## License

Contributions are made under the project’s Human-Use Public License 1.1, Draft 1 (see `LICENSE`).
By submitting a patch you agree it may be distributed under those terms.
