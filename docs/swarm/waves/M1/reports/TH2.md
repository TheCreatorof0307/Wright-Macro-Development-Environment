# TH2 — M1 RBAC fixture isolation

**VERIFIED (source review):** Reviewed all six tests in the three assigned modules. Each of the five `RbacBroker::new()` fixtures now calls `crate::vcs::ensure_test_machine_anchor_key()` immediately before construction and asserts that `init_error()` and `audit_persistence_error()` both return `None` before using the broker.

| Module | Tests reviewed |
| --- | --- |
| `ring1_core.rs` | Isolated the containment and worker isolation fixtures. The x86_64 seccomp allowlist test uses no broker. |
| `surfaces.rs` | Isolated both H10 fixtures. Retained foreign-access denials, victim session and slot checks, and the Tier 3 override. |
| `swarm_pipeline.rs` | Isolated the B4 fixture. Retained panic injection, failure reporting, containment and revocation checks. |

TH2 added 15 test-only lines. The diff totals below include pre-existing changes to `ring1_core.rs` and `swarm_pipeline.rs`. No production code or existing assertions changed in this pass.

## Static checks

Both the parse and whitespace checks exited 0 with no output.

```text
$ rustfmt --edition 2024 --emit stdout crates/wright-kerneld/src/{ring1_core.rs,surfaces.rs,swarm_pipeline.rs} >/dev/null
$ git --no-optional-locks diff --check -- crates/wright-kerneld/src/{ring1_core.rs,surfaces.rs,swarm_pipeline.rs}
$ git --no-optional-locks diff --stat -- crates/wright-kerneld/src/{ring1_core.rs,surfaces.rs,swarm_pipeline.rs}
 crates/wright-kerneld/src/ring1_core.rs     | 163 ++++++++++++++++++++++++++--
 crates/wright-kerneld/src/surfaces.rs       |   6 +
 crates/wright-kerneld/src/swarm_pipeline.rs |   5 +
 3 files changed, 166 insertions(+), 8 deletions(-)
```

**UNVERIFIED:** Compilation and runtime behavior remain for the coordinator's serial build and test run.
