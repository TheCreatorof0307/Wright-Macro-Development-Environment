# AUD1 — Workspace/Global Provisioning Audit (static)

## Missing from provisioning/launch
- `provision_workspace_stores` (`main.rs:17090-17131`) still omits workspace VCS init: `VcsEngine::init_repo` (`vcs.rs:2061`). Runtime `vcs_snapshot/commit/log/diff/restore` fail `NotInitialized` (`vcs.rs:2339`); legacy non-empty `.wright/oplog.db` without external HEAD anchor fails `VCS_INTEGRITY_ERROR` (`vcs.rs:1218-1220`). Remediate with `init_repo` for fresh stores, `reanchor_repo` (`vcs.rs:2215`) for verified legacy chains; never overwrite.
- `frontier_cdr::initialize_frontier_cdr_store` (`frontier_cdr.rs:998`; module absent from `lib.rs`) is unprovisioned; its `.wright/frontier_cdr.{initialized,db,anchor,lock}` runtime reads fail `INTEGRITY_ERROR` (`maia_ir.rs:468,484,493,510`).
- Global audit journal: only manual `--provision-audit-log` (`main.rs:17207,17262`); startup `attach_audit_log_path` fails closed (`main.rs:16749`), and UI auto-spawn passes no provisioning flag (`ui/src/main.cpp:5847`). Provision via `RbacBroker::provision_audit_log_path` (`rbac.rs:2914`) before serving.

## POLICY_BLOCKED / INTEGRITY_ERROR file triggers
- Workspace open/session (`set_workspace_root`, `rde_session_open` are guarded: `main.rs:2115-2138`) checks policy and sensor (`main.rs:2311-2341`):
  - Missing/invalid `.wright-mde-policy.initialized` or `.wright/mde_policy.{db,anchor,lock,initialized}` => `INTEGRITY_ERROR` (`mde_policy.rs:313,565`) => `POLICY_BLOCKED`. Legacy unmarked `.wright/mde_policy.*` is refused (`mde_policy.rs:336`); legacy/conflicting `.wright-sovereignty.latch` yields `INTEGRITY_ERROR` (`mde_policy.rs:576-598`).
  - Missing/invalid `.wright-sensor-killswitch.initialized` or `.latch` => `POLICY_BLOCKED` (`oss_sentinel.rs:682-689`; `main.rs:2334-2341`); legacy unmarked `.latch` is refused (`oss_sentinel.rs:638`).
- Legacy/unpaired sealed-store files `.wright/<name>.{db,anchor}` or orphan sidecars without valid `.initialized` fail `INTEGRITY_ERROR` (`maia_ir.rs:468-515,829,852`); isolated initialization adopts only verified legacy pairs. Legacy `.wright/cicd.db` needs `.wright/cicd.anchor` and `cicd.provisioned` (`cicd.rs:1840-1857`); explicit adoption is at `cicd.rs:1952`.
