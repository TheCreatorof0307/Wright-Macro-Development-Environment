# Closed-Loop Builder/Auditor Contract

Wright changes are produced and verified by two roles in a loop. The loop is
designed so a single maintainer, a contributor, or an AI agent can all drive
it without anyone babysitting relays.

## Roles

- **Builder (sole writer):** edits source in the working tree, runs builds,
  prepares snapshots.
- **Auditor (sole verifier):** read-only on source. Audits raw diffs against
  the original task prompt, reproduces tests, returns PASS or FINDINGS.
  The builder never self-certifies; the auditor never pushes code.

## Cycle

1. **Declare SNAPSHOT \<n\>.** Builder states scope (named files), base
   commit, and diff hash. Scoped files freeze from this moment.
2. **Bundle the evidence.** For local multi-agent work, write to
   `/tmp/opencode/wright-audit/snap-<n>/`:
   `prompt.txt` (original task verbatim), `diff.patch`
   (`git diff --no-color` vs base), `diffstat.txt`, `test-stdout.log`
   (verbatim), `ci-receipt.json` (copy if produced). Touch `READY` last.
   For GitHub PRs, the PR body carries the same five artifacts.
3. **Signal.** Builder prompts the auditor session:
   `SNAPSHOT <n> READY + bundle path`. Builder then pauses cargo builds
   (verification lock — one Cargo target dir, one user at a time).
4. **Verify.** Auditor checks, from the bundle only (no builder narrative):
   scope creep, tolerance/invariant changes, production `unwrap` or new
   unjustified `unsafe`, new dial-outs vs `docs/EGRESS.md`, then reproduces
   the relevant tests serially (`-j 2`).
5. **Verdict.** `PASS`, or `FINDINGS` with file:line references and verbatim
   failing command output. Recorded in the shared journal
   (`/tmp/opencode/wright-audit/loop-log.md` locally; the PR thread on GitHub).
6. **Fix only the findings.** Builder adds regression tests per finding,
   declares SNAPSHOT \<n+1\>, and repeats from step 2. No scope expansion
   mid-cycle without a new prompt and snapshot.

## PASS criteria

- Auditor reproduced the tests green on the frozen snapshot.
- Diff stays inside the declared scope; no silent tolerance changes.
- No unresolved critical/high findings.

Anything less is FINDINGS, however good the intentions.

## Escalation (either role may stop the loop and ask the maintainer)

- Safety gates: stopping live daemons, handling secrets, git commit/push
  on someone else’s behalf, tolerance/budget changes, diffs over ~4 files
  or ~150 net lines without prior checkpoint.
- Ambiguous requirements, or disagreement on finding severity.
- Three cycles failing on the same finding.

## Shared journal

Local agent pairs keep an append-only journal at
`/tmp/opencode/wright-audit/loop-log.md`: each side appends only its own
entries (snapshot declarations, verify start/end, verdicts). It lives
outside the repo so audit traffic never dirties the tree under audit.
Verdicts that must ship with the code are copied into `docs/audits/` by the
builder, verbatim, inside a later snapshot.

## Rhythm

Builders may run in parallel on disjoint scopes; verification is always
serial. Intentional rest is part of the protocol: no polling loops, no
babysitting — signals are explicit (`SNAPSHOT READY`, verdicts, receipts).
