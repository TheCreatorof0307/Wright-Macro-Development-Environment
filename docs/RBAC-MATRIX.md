# Access Control and RBAC Matrix (Wright MDE v4.1.0)

Status: **Verified local model (2026-12-18)** plus explicit product-roadmap
gaps. This file documents the access-control contracts enforced by
`crates/wright-kerneld/src/rbac.rs`, `scripts/wright_mcp_server.py`, and
`scripts/wright_backup.py`. Hosted account/org roles listed at the end are
**not implemented** in this repository; they are the planned control set for a
future optional cloud account service.

## 1. Local actor roles and capability tiers

Source: `crates/wright-kerneld/src/rbac.rs` (`RdeTier`, `ActorRole`).

| Actor role | Capability tier | Meaning | Session-minting rights |
|---|---|---|---|
| `ReadOnlyObserver` | `Tier0Observe` | Inspection, listings, telemetry snapshots | Cannot mint sessions |
| `NmiWorker` | `Tier1Propose` | Propose into quarantine, snapshots, overlays, premise checks, quorum proposals/attestations | Cannot mint sessions |
| `VerifierNode` | `Tier2Execute` | Bounded execution (jobs/shells), debug, CI runs, swarm/pipeline orchestration, vault unlock/lock | May delegate subordinate `Tier0`/`Tier1` sessions only |
| `HumanOperator` | `Tier3Commit` | Commits, workspace provisioning/switching, CRUD mutations, vault credential writes/reads, principal management, policy kill switch, session revocation | May mint any role/tier |

Fail-closed rules verified in `rbac.rs`:

- Missing, empty, unknown, or revoked `session_token` is denied with
  `POLICY_BLOCKED`; unauthenticated calls never escalate to `HumanOperator`.
- Unknown/unregistered RPC methods are denied; lookup fallback is fail-closed.
- `rde_session_open` requires a valid authenticated caller session, and the
  caller's authority must be at least the requested tier. Only an authenticated
  `HumanOperator` may mint `HumanOperator`, `VerifierNode`, or any `Tier2+`
  session.
- `rde_session_revoke` is `Tier3Commit`. Revocation of non-human sessions
  preserves active `HumanOperator` sessions.
- Bootstrap operator token and token files are restricted to owner UID and
  `0600`; local control uses a Unix-domain socket with peer-credential checks.
- Every allow and deny decision is appended to the keyed BLAKE3-MAC
  hash-chained audit ledger, with external anchor/witness and persistent JSONL
  journal under `~/.local/state/wright-sde/audit-journal.jsonl`.

## 2. Capability-to-tier examples

This table is a verified sample of `required_tier_strict()` in `rbac.rs`; it is
not a substitute for the source mapping.

| Capability family | Example RPC methods | Minimum tier |
|---|---|---|
| Read-only workspace and audit inspection | `crud_read`, `workspace_search`, `vcs_diff`, `git_status`, `rde_audit_log`, `compliance_status`, `ping` | `Tier0Observe` |
| Proposals and provenance | `agent_propose`, `validate_premise`, `vcs_snapshot`, `quorum_propose`, `pq_sign_audit_checkpoint`, `artifact_upsert` | `Tier1Propose` |
| Bounded execution and orchestration | `job_spawn`, `shell_spawn`, `debug_command`, `cicd_run_start`, `swarm_pipeline_run`, `mega_swarm_create`, `agent_vault_unlock` | `Tier2Execute` |
| Durable state and security administration | `crud_create`, `crud_update`, `crud_delete`, `crud_restore`, `set_workspace_root`, `workspace_provision`, `vcs_commit`, `git_commit_verified`, `agent_provider_set_credential`, `agent_provider_get_credential`, `rde_principal_enroll`, `rde_principal_revoke`, `mde_policy_kill_switch`, `rde_session_revoke` | `Tier3Commit` |
| Effort Profile preference | `effort_status` (read-only) / `effort_set_profile` (operator preference update, audited, excluded from the MCP bridge allowlist) | `Tier0Observe` / `Tier3Commit` |
| Workload ledger | `workload_status`, `workload_ledger` (read-only; replica health, chain validity, domain budgets, graph-cache stats) / `workload_allocate`, `workload_release` (audited, kill-switch blocked) | `Tier0Observe` / `Tier2Execute` |
| Signed extensions | `extension_list` (discover/verify manifests without executing) / `extension_run` (verified trusted entry only; audited, kill-switch blocked, excluded from the MCP bridge allowlist) | `Tier0Observe` / `Tier2Execute` |

Effort Profiles (`Micro`, `Meso`, `Macro`, `Hyper`, `Frontier`, `Extreme`,
`Titan`) are a free operator preference for cache retention and proactive
indexing/watcher/LSP/grammar precomputation. They grant no permissions and
relax no safety check: RBAC, premise gates, workspace confinement, audit
integrity, the kill switch and sandbox checks are enforced identically at
every profile.

### 2.1 Workspace object model (`workspace_objects.rs`)

The unified local notes/tasks/projects object model registers exactly these
13 RPCs in `required_tier_strict()`. All require an explicit or active
bounded `workspace_root`, and the store must have been provisioned by
`workspace_provision`.

| Minimum tier | RPC methods | Notes |
|---|---|---|
| `Tier0Observe` | `workspace_objects_status`, `workspace_object_get`, `workspace_object_list`, `workspace_objects_search`, `workspace_object_backlinks`, `workspace_object_comment_list` | Read-only inspection; results are workspace content and are marked untrusted by the MCP bridge |
| `Tier2Execute` | `workspace_object_create`, `workspace_object_update`, `workspace_object_archive`, `workspace_object_link`, `workspace_object_comment_add`, `workspace_objects_export` | Mutations and export; export writes Markdown, `data/objects.json`, linked attachments and a BLAKE3 manifest under a workspace-confined destination |
| `Tier3Commit` | `workspace_objects_import` | Verifies the export manifest, then applies a transactional merge; with `overwrite=true` it replaces object fields and re-inserts links/comments for existing ids |

All seven mutating methods are recorded in `MUTATING_RPC_AUDIT_ALLOWLIST` and
halted by the workspace sovereignty kill switch.

## 3. MCP embedded-agent profiles

Source: `scripts/wright_mcp_server.py`. These are bridge-level least-privilege
profiles on top of kernel RBAC (kernel RBAC remains the final authority).

| Profile (`WRIGHT_MCP_PROFILE`) | Minted role / tier | Default? | Capability scope |
|---|---|---|---|
| `readonly` | `ReadOnlyObserver` / Tier 0 | **Yes** | All 297 bridge tools except generic `wright_rpc` is limited to the 121 read-only RPC allowlist; mutating aliases and command execution blocked; denials logged |
| `worker` | `VerifierNode` / Tier 2 | No (explicit opt-in) | Allows Tier 0–2 RPCs compatible with verifier role; session-minting/mutation of secrets/principals remains kernel-denied |
| `elevated` | `HumanOperator` / Tier 3 | No (explicit opt-in) | Full allowlisted RPC surface (283 kernel RPCs, excluding `rde_session_open`, vault/principal bootstrap, kill-switch and test RPCs) under kernel RBAC |

Bridge invariants verified by `tests/safety/test_mcp_bridge_security.py`:

- Invalid `WRIGHT_MCP_PROFILE` exits with code `2` at startup; unknown profiles
  never fall back to a more privileged role.
- The bridge never places the bootstrap token on RPC payloads; it reads the
  local `0600` token file in memory, exchanges it for a scoped revocable
  session via `rde_session_open`, then discards the bootstrap value. A
  pre-minted session token file can be supplied via `WRIGHT_MCP_TOKEN_FILE`.
- `rde_session_open`, `rde_principal_*`, `agent_provider_get_credential`,
  `agent_vault_unlock` and `mde_policy_kill_switch` are not in the allowed RPC
  set available to agents (vault unlock is kernel Tier 2 only for approved
  non-bridge flows; the bridge excludes it).
- Workspace roots are confined to the startup workspace plus explicit
  `WRIGHT_MCP_WORKSPACE_ALLOWLIST` entries. Unbounded/system/sensitive roots
  (`/`, `/proc`, `/sys`, `/dev`, `/run`, top-level system dirs, `$HOME` itself,
  `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.config`, `~/.docker`, and
  similar) are refused by both the bridge and kernel `workspace_scan`.
- If started in `$HOME`, only bounded descendant workspaces are accepted; a
  pre-selection workspace-requiring tool fails closed. If started in an
  unbounded root, active workspace is empty until `wright_set_workspace`
  selects an allowlisted root.
- Command policy rejects destructive (`rm`, `dd`, `mkfs*`), privileged
  (`sudo`, `su`), network (`curl`, `wget`, `nc`, SSH tools), shell-wrapper
  (`sh -c`, `bash -c`, `xargs`) and force-push invocations. Shell execution is
  disabled unless `WRIGHT_MCP_ALLOW_SHELL=1`; when enabled, dangerous shell
  patterns are still rejected.
- File/search/graph/event results carry
  `content_trust: "untrusted-workspace-data"`; secret-like values and known
  tokens are redacted from responses and denial logs.
- Policy denials append redacted JSONL receipts to
  `~/.local/state/wright-sde/mcp-policy-denials.jsonl` (`0600`, `O_NOFOLLOW`
  where supported). Denial-log write failure does not fail open a permitted
  action, but denials are still returned to the caller.

## 4. Human surfaces and data-safety operations

| Surface | Access boundary | Evidence |
|---|---|---|
| Qt operator UI (`wright-ui`) | Local daemon socket + `0600` token; HTML preview sanitizer strips active markup, event handlers, dangerous URIs and remote/CSS loads | `ui/src/wright_surfaces.cpp`, smoke fixture in `ui/src/main.cpp` |
| Python session toolbox (`oss-session/`) | Operator-invoked local scripts; loopback probes only target operator-supplied validated host/port | `docs/EGRESS.md` |
| Backup / verify / restore (`scripts/wright_backup.py`) | Operator-invoked local CLI; archives are written `0600`, secret-bearing names excluded, optional passphrase via env var only, restore refuses non-empty targets and publishes after full hash verification | `tests/safety/test_backup.py` |
| Autoconfig (`scripts/wright_mcp_autoconfig.py`) | Plan-only by default; requires interactive `y` or `--yes`; pins server SHA-256 in `0600` manifest; `--check` detects drift | `tests/safety/test_autoconfig_consent.py` |

## 5. Hosted account / organization model (planned, not yet implemented)

The repository currently has no hosted account service or tenant database. A
public account offering must add the following controls **before launch** (see
`docs/research/production-workspace-2026-12-18/02-accounts-rbac-security-privacy.md`
and the synthesis monograph):

| Planned control | Required behavior | Current status |
|---|---|---|
| Org roles and workspace sharing | `owner`, `admin`, `member`, `guest` with documented capability matrix; last-owner protection; no self-elevation; expiring single-use invitations | Not implemented |
| Tenant isolation | Tenant/workspace identity on every query and mutation; cross-tenant access returns not-found; deny-by-default object policy | Not implemented |
| Authentication and sessions | Argon2id password hashing, breached-password screening, email verification, rate limits, TOTP + WebAuthn passkeys, recovery codes, server-side session inventory, rotation and global revocation | Not implemented |
| SSO and provisioning (P1) | SAML 2.0 / OIDC PKCE, domain verification, SCIM 2.0 users/groups, deprovisioning revokes sessions and tokens | Not implemented |
| API tokens and service accounts | Hashed at rest, explicit scopes, expiry, last-used metadata, immediate revocation, org ownership | Not implemented |
| Central audit export | Append-only hash-chained org audit log for auth/membership/token/SSO/settings/export/delete events; JSON/CSV export verifies chain head; no secrets | Local audit chain exists; hosted central export not implemented |
| Privacy data-subject controls | Self-service export, deletion with grace period and cascade to indexes/AI derivatives, retention jobs, privacy notice, DPA/subprocessor list | Not implemented |
| Security monitoring and break-glass | Alerts on new device, MFA/token changes, break-glass use, mass export, cross-tenant denials; two-person approval for high-risk admin actions | Not implemented |
| Authorization test discipline | Automated per-route authorization matrix and BOLA/BFLA negative tests in CI; new routes without policy coverage fail CI | Local RBAC unit tests exist; hosted per-route matrix not implemented |

Do not claim hosted enterprise readiness (SSO, SCIM, SOC 2, tenant isolation,
or SLA) until the corresponding control and its test evidence exist.
