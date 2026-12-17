---
title: "M1 TH4 - Test Hermeticity Remediation Group 4"
status: complete
pod: TH4
wave: M1
operator: "M (David Mallard)"
host: PolyARCH
repo_root: wright-sde
---

# TH4 - Test Hermeticity Remediation Group 4

## Scope

Write scope honored: `crates/wright-kerneld/src/{pq_trust.rs,artifacts.rs,super_system.rs,flight_recorder.rs,modalities.rs}` and this report only. No builds/tests, git writes, deletion, secrets, network, sudo, or delegation.

## Changes

- `pq_trust.rs`: `default_pq_state_dir()` now has a `#[cfg(test)]` branch returning `crate::vcs::ensure_test_machine_anchor_key().join("pq")`. Unit tests therefore resolve `PqTrustAuthority::global()` to an isolated per-thread temp state directory instead of real `$XDG_DATA_HOME`/`$HOME`; production behavior is unchanged (`#[cfg(not(test))]` preserves the original XDG/HOME/temp fallback and fail-closed key verification/pinning). `artifacts.rs` and `super_system.rs` need no test edits because their `sealed::scratch()` fixtures now reach the isolated test PQ state through `global()`.
- `flight_recorder.rs`: `failover_requires_owner_exit_and_exactly_one_standby_claim` captures `let state_dir = crate::vcs::ensure_test_machine_anchor_key();` on the parent before `thread::scope`; each spawned child binds `let _state_guard = crate::vcs::inherit_test_state_data_dir(state_dir_ref);` (a `&Path` borrowed from the parent-owned `state_dir`) on its own thread-local state-dir override before accessing the store. Both children use the parent's provisioned key; exactly-one-winner assertions and scratch provisioning are unchanged.
- `modalities.rs`: `simultaneous_switches_serialize` likewise captures `state_dir` on the parent and binds `_state_guard` in each child using `state_dir.as_path()` before `start.wait()` and `switch_modality`. The barrier and serialized-order assertions are preserved; store provisioning remains explicit.
- Follow-up compile fix: both call sites now pass an explicit `&Path` (`state_dir_ref: &Path` / `state_dir.as_path()`) instead of relying on coercion, with the parent's `PathBuf` kept alive across the scope.

## Dependency / validation receipts

`inherit_test_state_data_dir` is supplied by H1 in `vcs.rs`; it was not yet visible in `vcs.rs` when static validation ran. No builds/tests were run, so runtime behavior is **UNVERIFIED** here (Pass 4 previously confirmed the two original failures).

```text
pq_trust.rs RUSTFMT_OK
artifacts.rs RUSTFMT_OK
super_system.rs RUSTFMT_OK
flight_recorder.rs RUSTFMT_OK
modalities.rs RUSTFMT_OK
DIFF_CHECK_OK
```

```text
 crates/wright-kerneld/src/artifacts.rs       | 697 ++++++++++++++++++++++++++-
 crates/wright-kerneld/src/flight_recorder.rs |  21 +-
 crates/wright-kerneld/src/modalities.rs      |  27 +-
 crates/wright-kerneld/src/pq_trust.rs        |  39 +-
 crates/wright-kerneld/src/super_system.rs    |  11 +
 5 files changed, 771 insertions(+), 24 deletions(-)
```

Note: these diff totals include prior T4/T5/G3 working-tree changes in the owned files; TH4 edits are limited to `pq_trust.rs:330-357`, `flight_recorder.rs:511-517`, and `modalities.rs:764-776`.
