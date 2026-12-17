## Scope

<!-- One paragraph: what changes, what is explicitly out of scope. -->

## Evidence (verbatim receipts, not summaries)

- [ ] `git diff --stat` pasted below
- [ ] Test commands run, verbatim output tails pasted below
- [ ] Relevant suites: daemon / UI smoke / oss-session pytest (name which)

```text
<paste diffstat + command output here>
```

## Checklist

- [ ] Small, single-logical-change patch; pure moves separated from logic
- [ ] No secrets, tokens, or credential-bearing fixtures added
- [ ] No loosened checks, tolerances, or budgets without written rationale
- [ ] New dial-outs registered in `docs/EGRESS.md` (or "none")
- [ ] New `unsafe` blocks carry justification comments (or "none")
- [ ] Docs updated in the same PR where behaviour/claims changed
- [ ] Security-sensitive area (rbac / vault / PQ / SHM / wire): audit-ready
      bundle provided per `docs/harness/CLOSED_LOOP.md`
