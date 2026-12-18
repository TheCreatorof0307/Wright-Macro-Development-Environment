# Production Accounts, RBAC, Security, and Privacy Research Brief

- Date: 2026-12-18
- Author: research delegate (Frontier Agent)
- Repository inspected: local `wright-sde` checkout (read-only)
- Scope: grounded requirements and design inputs for a public, all-in-one workspace suite with a local-first core and optional cloud/account service.
- Out of scope: legal advice, certification claims, and any proprietary third-party subsystem material.

## 0. Method and Epistemic Labels

Findings are split into two clearly separated categories:

- **VERIFIED (code/docs):** directly observed in this repository during this session, with file paths cited. No runtime tests were executed by this delegate; this is a static inspection.
- **RECOMMENDATION / EXTERNAL REQUIREMENT:** derived from authoritative standards, regulator publications, and established SaaS product documentation. External references were checked for reachability on 2026-12-18; document content was relied on at the level of well-established guidance (no fabricated section numbers or quotes).

Legal obligations depend on role (controller vs processor), jurisdiction, data categories, and customer contracts. Statements below describe baseline expectations, not a legal opinion.

---

## 1. Account Lifecycle and Identity

### 1.1 Baseline expectations from standards

NIST SP 800-63B-4 (Revision 4) is the reference for authenticator and password guidance: favor password length and blocklist screening over composition rules, screen new/changed passwords against breached-password corpora, avoid forced periodic rotation, allow paste/password managers, rate-limit authentication attempts, and support phishing-resistant authenticators (WebAuthn/passkeys) for higher assurance levels [1][2]. OWASP ASVS 5.0 provides the verifiable control catalog, and the OWASP Authentication and Session Management Cheat Sheets give implementable patterns [3][4][5]. CISA recommends MFA as a baseline control and Secure by Design defaults for public products [6][7].

### 1.2 Lifecycle capabilities and design requirements

| Capability | Product expectation (RECOMMENDATION) | Grounding |
|---|---|---|
| Signup and login | Email + password or passwordless; uniform responses that do not reveal whether an email exists; verified email required before privileged actions; bot/abuse protection at the edge. | OWASP Authentication Cheat Sheet [4]; NIST 800-63B-4 [1] |
| Email verification | Signed, single-use, short-lived token; resend throttled; verification state changes audited; ownership is re-verified before changing the login email. | OWASP Authentication Cheat Sheet [4] |
| Password policy | Minimum 8 characters (prefer 12+ for single-factor), allow 64+ characters and all printable characters, no composition rules, no forced rotation; reject breached and context-specific passwords; hash with Argon2id (or scrypt/bcrypt per OWASP Password Storage guidance) and rehash on login. | NIST 800-63B-4 [1]; OWASP Password Storage [8] |
| Breach checks | Keyed-hash prefix query to a breach corpus (k-anonymity) during signup/password change; fail closed or degrade to local deny-list per policy. | NIST 800-63B-4 [1] |
| MFA and passkeys | TOTP plus WebAuthn/passkeys; multiple authenticators per account; WebAuthn for step-up on sensitive actions (token creation, email change, org deletion, SSO changes); recovery codes stored hashed; administrator-enforced MFA for organizations. Product precedent: GitHub 2FA and Google passkeys [9][10]. | NIST 800-63B-4 [1]; W3C WebAuthn [11] |
| SSO (SAML/OIDC) | Per-organization SSO with SAML 2.0 and OpenID Connect; OIDC authorization code + PKCE; domain verification and just-in-time or SCIM provisioning; enforce SSO for members when configured; break-glass local admin documented. | SAML 2.0 [12]; OIDC Core [13]; RFC 7636 PKCE [14]; product precedent: Figma/Notion SCIM [15][16] |
| SCIM provisioning | SCIM 2.0 Users/Groups endpoints with per-tenant bearer tokens, filtering/pagination, soft deactivate vs hard delete, and deprovisioning that revokes sessions and API tokens. | RFC 7644 [17]; Notion and Figma SCIM docs [15][16] |
| Sessions | Short-lived browser sessions with rotation on privilege change; server-side session records with device, IP, last-seen; per-session and "sign out everywhere" revocation; idle and absolute timeouts; secure/httpOnly/sameSite cookies or token storage rules. | OWASP Session Management [5] |
| Device trust | List devices per account/session with manual revoke; optional step-up verification for new devices; do not treat device identity as a substitute for authentication. | OWASP Session Management [5]; NIST 800-207 zero trust [18] |
| Recovery | Multiple recovery paths (recovery codes, second factor, verified email with delay); notify all active sessions/channels on recovery; no security-question recovery; support lockout procedure for lost-all-factors. | NIST 800-63B-4 [1] |
| Account deletion and export | Self-service export in machine-readable format; deletion with grace period, clear cascade for owned workspaces, and retention of legally required records; deletion receipt/audit. | GDPR Arts. 15-20, 17 [19]; CCPA/CPRA [20][21]; product precedent: Notion export/delete [22][23] |
| Tenant/org model | User account separate from organization membership; organizations own workspaces/billing; personal workspace on signup; explicit ownership transfer; no cross-tenant data access by design (tenant key in every authorization check and index). | OWASP Authorization Cheat Sheet [24]; OWASP API Security Top 10:2023 API1 (BOLA) [25] |
| Invitations | Expiring, single-use, role-scoped invites; verify inviter authority; show inviter identity; revoke pending invites on role change or removal; audit accept/revoke. | OWASP Authorization [24]; GitHub organization roles precedent [26] |
| Roles | Baseline `owner`, `admin`, `member`, `guest` with documented capability matrix; owner seat cannot be removed without transfer; least-privilege defaults for guests. Product precedent: GitHub organization roles [26]. | NIST RBAC [27]; OWASP Authorization [24] |
| API tokens and service accounts | Scoped tokens with least-privilege scopes, optional expiry, per-token metadata (name, last used, creator), hashed at rest, immediately revocable; service accounts owned by the org, not an individual, with rotation support. Product precedent: GitHub fine-grained PATs [28]. | OWASP Authorization [24]; GitHub PAT docs [28] |
| Audit logs | Append-only, tamper-evident events for auth, membership, role, token, SSO, settings, and data export/deletion; org-visible audit log with retention and export; security events never contain secrets. | OWASP Logging Cheat Sheet [29]; Notion audit log precedent [30] |

### 1.3 Recovery and support threat notes

RECOMMENDATION: support-driven account recovery is the weakest link in hosted products. Require two-person review of support overrides, time-boxed elevated support grants, immutable audit entries, customer notification on override, and never let support impersonate silently.

---

## 2. Authorization

### 2.1 Model choice

- NIST's RBAC standard defines role hierarchy and constraints [27]; NIST SP 800-162 frames ABAC as policy evaluated over attributes [31]; Google's Zanzibar paper and OpenFGA document relationship-based authorization (ReBAC) for shared object graphs with centralized relationship tuples and consistency considerations [32][33].
- RECOMMENDATION: use a layered model:
  1. **RBAC** for coarse organization roles and service permissions.
  2. **ReBAC/resource-scoped checks** for workspace and document sharing (owner/editor/commenter/viewer), folders, and inheritance boundaries.
  3. **Attribute conditions** for tenant isolation, plan/region, SSO/MFA state, and classification labels.
- Authorization must be checked server-side at the resource boundary on every request (object-level and property-level), never in the client. This maps to OWASP API Security Top 10:2023 API1 (Broken Object Level Authorization) and API5 (Broken Function Level Authorization), and OWASP Top 10:2021 A01 (Broken Access Control) [25][34].
- Default deny is the verified design of the local kernel's RPC tier broker (see Section 6); carry that property into hosted policy. Unknown routes, methods, roles, or relationship tuples must deny.

### 2.2 Separation of duties, approvals, and privilege escalation

- **Separation of duties:** billing owner, security admin, organization owner, and data administrator are distinct capabilities where practical; a single owner may hold all initially but the system must allow delegation without shared credentials.
- **Tiered approvals:** destructive or high-impact operations (org deletion, SSO enforcement change, break-glass activation, bulk export, role escalation to owner, secret rotation bypass) require re-authentication/step-up and, for mature tiers, two-person approval (maker-checker). The local kernel already models quorum with role diversity and human approver for protected changes (Section 6).
- **Privilege escalation prevention:** role changes require authority strictly above or equal to the target role (*no "grant role higher than self"*); service accounts cannot be granted owner; guests cannot invite external members; SSO claim mappings cannot auto-grant owner; last-owner protection; validate every scope against the actor's current membership at token use time.
- **Admin break-glass:** dedicated emergency accounts excluded from normal SSO/MFA flows only when explicitly configured, with hardware-backed secrets, monitored alerts on use, short expiry, and post-use review. Precedent: Microsoft Entra emergency access accounts [35] and AWS root user guidance [36].
- **Policy-as-code:** encode authorization policies in a testable engine (for example, Open Policy Agent/Rego or a typed in-house policy module) with versioned policy bundles, signed or integrity-checked deployment, unit tests, and decision logs [37]. Avoid ad-hoc permission checks scattered in handlers.
- **Permission testing:** automated authorization matrix tests per role/relationship/endpoint, negative tests (cross-tenant, cross-workspace, guest, removed member), property-based tests for role transitions, and fuzzing of IDOR/BOLA paths. CI must fail on missing policy coverage for new routes.

---

## 3. Application and API Security

Map controls to OWASP Top 10:2021 [34], OWASP API Security Top 10:2023 [25], and OWASP ASVS 5.0 [3].

### 3.1 Injection, request integrity, and browser controls

- XSS: contextual output encoding, sanitized rich text with an allowlist, Trusted Types where supported, strict CSP with nonces/hashes and no unsafe-inline for scripts; see OWASP XSS and CSP cheat sheets [38][39] and W3C CSP3 [40].
- SQLi/NoSQLi: parameterized queries, least-privilege database roles, no string-concatenated filters, ORM query-builder allowlists; OWASP SQL Injection Prevention [41].
- CSRF: SameSite=Lax/Strict cookies, anti-CSRF tokens on state-changing browser requests, origin checking; for token APIs require non-cookie bearer headers and reject simple-credential flows. OWASP CSRF [42].
- SSRF: never let users supply arbitrary URLs to server-side fetchers; use allowlists, DNS resolution pinning to block rebinding, block link-local/loopback/metadata ranges, egress proxy with audit; OWASP SSRF [43], API7:2023 [25].
- Path traversal and file handling: canonicalize and confine to workspace root, reject symlink escapes, enforce size/type limits, store uploads outside web roots with random names, scan or sandbox parsers; OWASP File Upload [44]. The local kernel's `workspace_scan.rs` implements canonical confinement and symlink rejection (Section 6).
- Command, template, and plugin/MCP injection: treat workspace content, repository files, web content, and MCP tool outputs as untrusted data; never interpolate them into shell/command lines; invoke subprocesses with argument arrays and allowlists; isolate plugins/MCP servers with least-privilege permissions, explicit consent per tool/capability, resource limits, and signed manifests; require approval for destructive tools.
- Secure headers: HSTS with preload where appropriate, `X-Content-Type-Options: nosniff`, frame-ancestors, Referrer-Policy, Permissions-Policy, COOP/CORP; security.txt via RFC 9116 [45].
- Input and resource caps: request body size, JSON depth, string lengths, pagination caps, upload quotas, decompression/zip-bomb limits, per-tenant concurrency and CPU/memory budgets for plugin workers (API4:2023 Unrestricted Resource Consumption [25]).
- Rate limiting and abuse: per-IP, per-account, and per-tenant limits on login, signup, password reset, token creation, invitations, share links, exports, and AI/agent calls; progressive backoff, CAPTCHA/bot checks at abuse points, anomaly alerts.

### 3.2 Application/API security program

- Authentication endpoints: centralized and rate-limited; tokens are opaque or short-lived with rotation; PKCE mandatory for OIDC public clients [14]; never accept unsigned tokens; validate issuer/audience/expiry.
- Secrets management: no secrets in source or logs; centralized secret store, envelope encryption, per-environment isolation, short-lived credentials where possible, automated rotation, secret scanning in CI; OWASP Secrets Management [46].
- Encryption: TLS 1.3 (RFC 8446 [47]) in transit with HSTS; AES-256-GCM or equivalent envelope encryption at rest for databases, object storage, and backups; key management with rotation, separation of duties, and audit; encrypt local caches where they hold tokens or sensitive data.
- Supply chain: SLSA build levels with provenance [48], Sigstore/cosign signing and verification [49], SBOM generation (CISA/ NTIA minimum elements) [50], dependency advisory monitoring and automated updates (Dependabot/Renovate equivalents), OpenSSF Scorecard tracking [51], NIST SSDF practices [52]. The local repo already produces deterministic tarballs, `SHA256SUMS`, a Cargo.lock SBOM, provenance, and ML-DSA-65 detached signatures verified by `scripts/verify_release.py --require-signature` (Section 6).
- Vulnerability disclosure: published `SECURITY.md` with private reporting channel, response targets, safe-harbor statement, and credit policy; coordinated disclosure aligned with CISA guidance [53]; track CISA KEV [54] and CVSS/EPSS for prioritization [55][56].
- Penetration testing: pre-launch third-party test including tenant isolation, auth, sharing links, SSO/SCIM edge cases, API BOLA/BFLA; retest after major changes; publish summary/trust page.
- Update signing: signed release artifacts and signed update metadata; client verifies signature and anti-rollback before install. Local repo signs releases with ML-DSA-65; an auto-update channel is not verified in this repository.

---

## 4. Privacy and Compliance Expectations

### 4.1 Legally required vs aspirational

- **GDPR (required when EU/EEA personal data is processed in scope):** lawful basis (Art. 6), transparency (Arts. 12-14), data subject rights (access, rectification, erasure, restriction, portability, objection; Arts. 15-21; EDPB guidelines on rights [57]), controller/processor obligations (Arts. 24, 28), records of processing (Art. 30), security of processing (Art. 32), personal data breach notification (Arts. 33-34), DPIAs where applicable (Art. 35), and international transfer safeguards (Chapter V, SCCs [58]). Official texts: GDPR [19], European Commission data protection portal [59].
- **CCPA/CPRA (required for covered California businesses):** notice at collection, right to know/delete/correct/opt-out of sale or sharing, limit use of sensitive personal information, contract terms with service providers, and verification workflows; California AG and CPPA materials [20][21], statutory text [60].
- **DPA and subprocessors (required in B2B processing contracts):** Art. 28 GDPR requires a written processor contract, documented subprocessor authorization/notice, assistance with data subject rights and breach notifications, deletion/return at end of service, and audit cooperation [19]. Publish a subprocessor list with change notifications and security terms.
- **Data residency:** not a single universal GDPR mandate; transfers outside the EEA require a Chapter V mechanism (adequacy decision or SCCs plus transfer assessment) [19][58]. Enterprise customers often contract for region pinning. RECOMMENDATION: design tenant metadata with a region field and keep storage/processing region-explicit, even if only one region launches.
- **SOC 2 (aspirational/contractual, not a law):** AICPA Trust Services Criteria attestation; useful for enterprise sales but requires an independent auditor and operating evidence over a period [61]. The local repo's `compliance.rs` explicitly labels its output "technical readiness" and disclaims certification (Section 6).
- **ISO/IEC 27001 (aspirational/contractual):** certifiable information security management system standard [62]; ISO/IEC 27701 extends to privacy information management [63]. Treat as a roadmap after SOC 2 readiness.
- **AI data usage:** default to not training on customer content, no human review without consent, explicit opt-in for model improvement, data retention limits with model providers, tenant-level and user-level AI feature controls, and disclosure of subprocessors. Regulatory context includes EU AI Act transparency obligations [64], NIST AI RMF [65], and OWASP Top 10 for LLM Applications [66]. Application-layer logging of prompts/outputs should be minimized and access-controlled.
- **Telemetry consent:** analytics and crash reporting opt-in (or clearly disclosed with opt-out) for a public product, no telemetry in local-first mode by default (the local repo currently declares zero telemetry by default). Never send file content, paths, or secrets in telemetry. Honor Global Privacy Control where applicable for web properties.
- **Retention and deletion:** documented retention schedule per data class; soft delete with grace period plus hard-delete jobs; backups expire on a stated schedule; deletion covers derived indexes, caches, search, AI embeddings, and logs; certificate of deletion for enterprise; legal hold exceptions.
- **Backup encryption:** encrypt backups with separate keys from production; test restore and key rotation; restrict operator access with break-glass and audit; consider customer-managed keys for enterprise tiers later.

---

## 5. Threat Model: Local-First Core plus Optional Cloud Account

Assumptions: the desktop/local daemon holds workspace files and secrets on a user device; the optional cloud service provides identity, sync, sharing, and collaboration; plugins and MCP servers run with user privileges unless sandboxed.

| Threat | Vector | Impact | Mitigations (RECOMMENDATION unless verified in Section 6) |
|---|---|---|---|
| Local attacker / malware | Same-user process or filesystem access reads workspace, tokens, or IPC | Workspace and credential theft | OS keychain/encrypted vault, 0600 files in 0700 dirs, peer-credential checks on local sockets, short-lived sessions, memory zeroization, OS sandboxing, optional encrypted workspace storage |
| Compromised sync server | Server reads or alters synced content or metadata | Data disclosure, integrity loss | End-to-end encryption for synced workspace content with client-held keys (aspirational premium tier), signed change batches, Merkle/integrity verification, transparent server access limits, per-device keys, audit logs |
| Malicious shared workspace content | Prompt injection in documents/issues, malicious macros/links, HTML/JS in previews | Agent hijack, data exfiltration, XSS | Treat content as untrusted data, sandboxed previews with CSP, no automatic tool execution from content, explicit user approval for external actions, content provenance |
| Plugin/MCP supply chain | Malicious or compromised extension/tool server | Arbitrary code execution, secret theft | Signed manifests, permission declarations, per-tool consent, capability-scoped tokens, sandboxed processes with resource limits, allowlisted registry, review process |
| Insider admin | Hosted service administrator abuses access | Tenant data breach | Least-privilege internal roles, just-in-time approvals, two-person review for data access, audit logs, encryption with customer keys for high tiers, no plaintext content access by default |
| Rogue or lost device | Stolen laptop with active session | Session hijack, local file access | Device/session listing and revocation, short session TTL, refresh token rotation, full-disk encryption guidance, remote session revoke, MFA on new devices |
| Account takeover | Credential stuffing, phishing, session theft | Full account and org access | Breached-password checks, rate limiting, phishing-resistant MFA/passkeys, passkey step-up for sensitive actions, notification of new logins, fast revoke, anomaly detection |
| Data exfiltration | Over-broad API tokens, exports, sharing links, AI tools | Confidential data leak | Scoped tokens, export audit/approval, link expiry and access controls, DLP controls for enterprise, egress inventory, tenant-level export limits |
| Ransomware | Local file encryption by malware; destructive sync | Data loss, service outage | Versioned history/trash, offline or immutable backups, restore drills, integrity-checked revisions (the local repo has transactional CRUD/trash restore and Merkle state anchors; backup encryption still needed) |
| Privilege escalation (app-level) | Missing BOLA/BFLA check, role self-elevation | Cross-tenant or owner access | Central policy engine, deny-by-default, negative authorization tests, server-side object checks, last-owner protection, re-auth for role changes |

---

## 6. Current Wright MDE Local Posture (VERIFIED) and Gaps

### 6.1 Verified local security model

All statements below come from repository files read during this session.

- **Local-only daemon architecture.** `wright-kerneld` exposes a Unix-domain socket plus sealed shared memory; no account HTTP API or hosted identity service exists in the repository. README describes the daemon as offline-first/air-gapped by default with explicit gated peering (`README.md`, `docs/EGRESS.md`).
- **Deny-by-default tiered RBAC.** `crates/wright-kerneld/src/rbac.rs` defines `RdeTier` (`Tier0Observe` .. `Tier3Commit`) and `ActorRole` (`HumanOperator` -> Tier3, `VerifierNode` -> Tier2, `NmiWorker` -> Tier1, `ReadOnlyObserver` -> Tier0). `required_tier_strict` maps registered RPC methods to tiers; unknown methods are denied, and `required_tier` falls back to Tier3 fail-closed. Missing/invalid/revoked session tokens are denied.
- **Principal enrollment and session revocation.** `rbac.rs` persists enrolled principals with keyed BLAKE3 anchors and an external witness; only hashed principal secrets are stored; sessions can be revoked (`rde_session_revoke`, `revoke_principal`), and the bootstrap root session is deliberately non-revocable. `workspace_provision` is documented and registered as Tier3.
- **Local IPC authentication.** Socket/token files are checked for owner UID and `0600` mode (`main.rs` around token creation; `scripts/wright_mcp_server.py` reads `<socket>.token` in memory only and sends `session_token` per RPC). Sealed SHM hand-off checks `SO_PEERCRED` UID match and binds peer PID/UID (`main.rs` lines ~3824-3854). The Super-Agent MCP bridge is stdio, allowlists RPCs, and relies on kernel RBAC, workspace confinement, and audit.
- **Keyed audit chain.** `rbac.rs` implements a keyed BLAKE3-MAC hash-chained audit ledger with a 4096-event in-memory ring (FIFO retention), external anchor/witness files, and a persistent per-user journal at `~/.local/state/wright-sde/audit-journal.jsonl` (README; `compliance.rs` verifies head/anchor and appended-byte checks). `compliance.rs` explicitly notes limits: no protection against rollback of the whole journal, no protection of copied backups, no external time witness, and not an fsync/off-host retention guarantee.
- **Workspace confinement.** `workspace_scan.rs` implements canonical confinement rejecting `..`, symlinks, and canonical escapes; shared scanner/ignore engine is secret-safe. Compliance evidence generation also rejects unbounded workspace roots (home/system directories).
- **Credential vault.** `agent_providers.rs` stores operator provider credentials in an AES-256-GCM sealed blob with scrypt-derived key, `0600` file in `0700` directory, bounded payload size (1 MiB plaintext cap), in-memory zeroization on lock; credential retrieval RPC is Tier3.
- **Quorum and evidence.** `quorum.rs` provides M-of-N quorum with role diversity and human approver checks; `compliance.rs` reports observation-based technical controls (SOC 2 readiness, SOX-inspired maker-checker, local retention) with explicit disclaimers that this is not certification.
- **Release provenance.** `scripts/build_release.py` / `verify_release.py` produce and verify deterministic tarballs, `SHA256SUMS`, Cargo.lock SBOM, commit/toolchain provenance, and detached ML-DSA-65 signatures; `--require-signature` verifies them.
- **Egress posture.** `docs/EGRESS.md` declares zero telemetry/analytics/update checks/crash reporting by default and inventories three call-site families (operator-configured agent provider chat, opt-in mesh TLS peering, local UDS/SHM control). The file is explicitly a stub pending a machine-generated inventory.

### 6.2 Gaps for a public account product

| Capability | Current state (VERIFIED) | Target state (RECOMMENDATION) | Verification / test |
|---|---|---|---|
| Hosted identity and signup/login | None in repo; local daemon uses bootstrap/principal tokens only | Email/password + passkey signup/login, verification, breach checks, rate limits | Auth integration tests; breach-list unit tests; rate-limit load tests |
| MFA / passkeys / step-up | No account MFA or WebAuthn | TOTP + multiple WebAuthn credentials, recovery codes, step-up re-auth | Enroll/verify/remove/recovery tests; replay and origin checks; phishing-resistant flow E2E |
| SSO (SAML/OIDC) and SCIM | None | Per-org SSO with domain verification, OIDC PKCE, SCIM 2.0 Users/Groups, deprovision revokes sessions/tokens | SAML/OIDC conformance tests with mock IdPs; SCIM CRUD/filter/deprovision tests; SSO enforcement matrix |
| Multi-tenant org/workspace model | Single-user local workspaces; path confinement only; no tenant IDs or resource ACLs | Tenant/org/workspace/project hierarchy with server-side object and property authorization | Cross-tenant negative tests on every endpoint; authorization matrix suite |
| Roles beyond four actor tiers | Four local actor roles mapped to tiers; no owner/admin/member/guest org roles | Org roles plus workspace-level sharing roles with documented capability matrix | Role transition tests; last-owner tests; escalation denial tests |
| Invitations | None | Expiring single-use role-scoped invites, revocation, audit | Invite lifecycle tests including revoked/reused/expired invites |
| API tokens / service accounts | Session tokens from bootstrap/enrolled principals; MCP uses socket token | Scoped, expiring, hashed API tokens; org-owned service accounts; rotation and revocation | Scope enforcement tests; token hash-at-rest check; revocation timing test |
| Session management UI/revocation | Server-side revocation RPC exists; no browser/device session inventory | Device/session list, "sign out everywhere", idle/absolute timeouts, rotation | Revocation propagates within target window; timeout tests |
| Recovery flows | None (local bootstrap/principal enrollment) | Recovery codes, second factor, delayed email recovery, audit and notifications | Recovery E2E; negative tests for hijack paths |
| Account deletion / data export | None | Self-service export and deletion with cascade, grace period, audit receipt | Export completeness and deletion cascade tests; backup expiry test |
| Audit logs | Keyed local hash chain + jsonl journal; 4096-event ring; local-only | Central append-only org audit log, tamper-evident, exportable, retention tiers, alerting | Log integrity verification; coverage test per security event; no-secret scan |
| External anchors / rollback resistance | Local anchors/witness; documented rollback limitation | Periodic external/off-host signed anchor and time witness | Rollback simulation must be detected |
| Break-glass admin | No hosted admin; local root bootstrap session non-revocable | Separate audited emergency accounts, alerts, two-person review | Break-glass drill; alert and audit assertions |
| Tiered approvals / policy-as-code | Quorum with role diversity and human approver for some operations; checks hardcoded in Rust | Central policy engine (or typed policy module) with versioned rules, signed bundles, decision logs | Policy unit tests + route coverage gate in CI |
| Authorization test discipline | Unit/integration tests exist for RBAC (e.g., root session revocation tests) | Automated per-route authorization matrix and BOLA/BFLA negative suite | CI coverage check fails if new route lacks policy test |
| Web/API hardening (CSRF, CSP, SSRF, caps) | No web account API; native Qt UI; local confinement and vault exist | Full suite per Section 3 with security headers, CSP, body/size caps, URL fetch allowlists | ZAP/baseline scan; SSRF and CSP tests; fuzz targets |
| Secrets and encryption | Vault for provider credentials; sealed stores with MACs; no documented workspace-file at-rest encryption | Envelope encryption for hosted data and backups; key rotation; optional local workspace encryption | Key-rotation test; backup restore test; at-rest verification |
| Supply chain | Deterministic release bundle, SBOM, provenance, ML-DSA-65 signatures | SLSA-aligned CI provenance, Sigstore/transparency log, dependency update automation, advisory monitoring | `verify_release.py --require-signature`; SBOM diff; dependency scan in CI |
| Vulnerability disclosure / pentest | `SECURITY.md` exists; no safe-harbor text explicitly; no pentest evidence in repo | Public disclosure policy with safe harbor, response SLAs, annual third-party pentest | Policy review; pentest report and retest |
| Update signing | Release artifacts signed; no auto-update channel verified | Signed update metadata, client verification, anti-rollback | End-to-end update verification and tamper tests |
| Privacy program (GDPR/CCPA) | No account data, no privacy policy/DPA in repo | Privacy notice, DSR workflows, retention jobs, DPA and subprocessor list | DSR runbooks tested; deletion/export E2E |
| Telemetry consent | None by default; egress inventory is a stub | Explicit opt-in telemetry with redaction, documented schema, egress inventory generated in CI | Offline acceptance test asserts zero default egress; telemetry schema review |
| Data residency | None | Region-tagged tenant storage; documented transfer mechanism | Region routing test; data-location assertion test |
| SOC 2 / ISO 27001 | Technical readiness controls reported with explicit disclaimers | Formal control operation over time, evidence collection, independent audit | Readiness assessment then audit report |
| AI data usage controls | Operator-configured provider chat using local vaulted credentials | No-training defaults, tenant/user AI opt-out, provider DPA review, prompt log minimization | Config tests; contract review; log inspection test |
| Backup encryption | No hosted backups exist | Encrypted, tested backups with separate keys and restore drills | Restore drill and key-rotation test |
| Plugin/MCP supply chain | MCP stdio bridge allowlists RPCs and inherits kernel RBAC; mesh and release crypto exist | Signed plugin manifests, permission consent, sandboxed workers, per-tool scopes | Malicious-plugin test; sandbox escape regression; signature verification |

---

## 7. Prioritized Hardening Checklist

### P0 — Required before any public account launch

1. **Tenant isolation and object-level authorization.** Every query and mutation carries tenant/workspace identity; deny-by-default policy engine; cross-tenant access returns not-found. *Acceptance:* automated authorization matrix and BOLA/BFLA negative tests run in CI for every route and fail on missing coverage.
2. **Authentication baseline.** Argon2id password hashing, breached-password screening, email verification, rate-limited login/reset, uniform error responses. *Acceptance:* unit tests for hashing policy and breach check; abuse/rate tests; no account enumeration in responses.
3. **MFA and passkeys.** TOTP + multiple WebAuthn/passkeys, hashed recovery codes, step-up for sensitive actions. *Acceptance:* E2E tests for enrollment, login, recovery, authenticator removal, and origin/replay rejection.
4. **Session lifecycle.** Server-side sessions, rotation on login/privilege change, idle/absolute expiry, per-session and global revocation, secure cookies. *Acceptance:* revocation test within documented TTL; cookie flag assertions; session fixation test.
5. **RBAC with documented capability matrix.** `owner/admin/member/guest` plus workspace sharing roles; last-owner protection; no self-elevation; invitations scoped and expiring. *Acceptance:* role-transition and escalation tests; last-owner test; invite lifecycle tests.
6. **Scoped API tokens and service accounts.** Hashed at rest, scopes, expiry, last-used metadata, immediate revocation, org ownership. *Acceptance:* scope denial tests; revocation test; secret-leak scan.
7. **Audit log.** Append-only, integrity-checked (hash chain), exportable org audit log for auth/membership/token/SSO/settings/export/delete events; no secret values. *Acceptance:* coverage test per event class; tamper detection test; no-secret assertion.
8. **Application security controls.** CSRF defenses, CSP and security headers, parameterized queries, SSRF allowlist for fetches, input/size caps, rate limits, canonical path confinement, sandboxed previews/parsers. *Acceptance:* security header test, ZAP baseline, SSRF test, fuzz targets for parsers, path traversal regression tests.
9. **Secrets, encryption, and key management.** TLS 1.3, AES-256-GCM envelope encryption for databases/object storage/backups, rotation procedure, encrypted backups with restore drill. *Acceptance:* restore and rotation drills pass; no plaintext secrets in logs/repo.
10. **Privacy data subject controls.** Export, deletion with grace period and cascade to search/index/AI derivatives, retention jobs, privacy notice, DPA/subprocessor list. *Acceptance:* DSR end-to-end tests for export and deletion; deletion reaches all stores and backups per policy.
11. **Vulnerability disclosure and release integrity.** Private reporting channel, safe harbor, signed releases verified at install, SBOM and dependency scanning in CI. *Acceptance:* release verification passes; CI gate runs SBOM/advisory/secret scans.

### P1 — Strongly recommended for enterprise readiness

1. **SSO (SAML 2.0 + OIDC PKCE)** with domain verification, SSO enforcement, and break-glass accounts. *Acceptance:* mock-IdP conformance, enforcement matrix, break-glass alert test.
2. **SCIM 2.0 provisioning/deprovisioning** revoking sessions and tokens. *Acceptance:* SCIM CRUD/filter/deprovision tests.
3. **Policy-as-code with signed/versioned bundles and decision logging.** *Acceptance:* coverage gate and policy unit tests; replay of historical decisions.
4. **Tiered approvals and separation of duties** for org deletion, role escalation, SSO/security changes, and support overrides. *Acceptance:* two-person approval tests; audit records of approvals and overrides.
5. **Central security monitoring and alerts** (new device, MFA change, token creation, break-glass, mass export, cross-tenant denies). *Acceptance:* alert simulation tests.
6. **Third-party penetration test and remediation** before GA; retest after major changes. *Acceptance:* report, remediation tickets closed, retest letter.
7. **SLSA provenance and Sigstore/transparency log** in CI; dependency update automation; OpenSSF Scorecard tracking. *Acceptance:* verifier validates provenance and signatures in CI.
8. **Telemetry consent and egress inventory:** opt-in only, redacted schema, machine-generated egress inventory with offline acceptance test. *Acceptance:* offline test asserts zero default egress.
9. **AI data controls:** no-training default, tenant/user opt-out, provider DPA review, prompt log minimization. *Acceptance:* config tests and log audit.
10. **External audit anchor and rollback detection** for audit logs. *Acceptance:* rollback simulation detected and alerted.

### P2 — Maturation and premium assurance

1. **SOC 2 Type I/II readiness and audit**, then ISO/IEC 27001/27701 as warranted. *Acceptance:* control owners, evidence collection, auditor engagement.
2. **End-to-end encrypted optional sync tier** with client-held keys and integrity verification. *Acceptance:* cryptographically verify server cannot read content; key-loss recovery design tested.
3. **Data residency options** and customer-managed keys for enterprise. *Acceptance:* region routing tests, key control demo.
4. **Plugin/MCP signing and sandboxing program** with registry review and per-tool permissions. *Acceptance:* malicious-plugin test suite and sandbox escape regression.
5. **Automated signed updater** with anti-rollback and staged rollout. *Acceptance:* tamper and rollback tests.
6. **Continuous authorization testing** (property-based role transition tests, automated BOLA scanning) and game days for account takeover/insider response. *Acceptance:* scheduled CI suites and tabletop reports.
7. **Privacy maturity:** DPIA template, transfer impact assessments, regional retention variants, GPC support. *Acceptance:* documented assessments and product controls.

---

## 8. References (all accessed 2026-12-18)

1. NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management. https://pages.nist.gov/800-63-4/sp800-63b.html
2. NIST SP 800-63-4, Digital Identity Guidelines (overview). https://pages.nist.gov/800-63-4/
3. OWASP Application Security Verification Standard. https://owasp.org/www-project-application-security-verification-standard/
4. OWASP Authentication Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
5. OWASP Session Management Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
6. CISA, More Than a Password / MFA. https://www.cisa.gov/MFA
7. CISA, Secure by Design. https://www.cisa.gov/securebydesign
8. OWASP Password Storage Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
9. GitHub Docs, About two-factor authentication. https://docs.github.com/en/authentication/securing-your-account-with-two-factor-authentication-2fa/about-two-factor-authentication
10. Google Account Help, Passkeys. https://support.google.com/accounts/answer/13548313
11. W3C Web Authentication (WebAuthn) Level 3. https://www.w3.org/TR/webauthn-3/
12. OASIS SAML 2.0 Core specification. https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
13. OpenID Connect Core 1.0. https://openid.net/specs/openid-connect-core-1_0.html
14. RFC 7636, PKCE. https://www.rfc-editor.org/rfc/rfc7636.html
15. Notion Help, Provision users and groups with SCIM. https://www.notion.com/help/provision-users-and-groups-with-scim
16. Figma Help, Use SCIM to manage user provisioning. https://help.figma.com/hc/en-us/articles/360040528173-Use-SCIM-to-manage-user-provisioning
17. RFC 7644, SCIM Protocol. https://www.rfc-editor.org/rfc/rfc7644.html
18. NIST SP 800-207, Zero Trust Architecture. https://csrc.nist.gov/pubs/sp/800/207/final
19. Regulation (EU) 2016/679 (GDPR), EUR-Lex. https://eur-lex.europa.eu/eli/reg/2016/679/oj
20. California Attorney General, CCPA. https://oag.ca.gov/privacy/ccpa
21. California Privacy Protection Agency, Regulations. https://cppa.ca.gov/regulations/
22. Notion Help, Export your content. https://www.notion.com/help/export-your-content
23. Notion Help, Delete a workspace. https://www.notion.com/help/delete-a-workspace
24. OWASP Authorization Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
25. OWASP API Security Top 10:2023. https://owasp.org/API-Security/editions/2023/en/0x11-t10/
26. GitHub Docs, Roles in an organization. https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles/roles-in-an-organization
27. NIST Role-Based Access Control project (RBAC / INCITS 359). https://csrc.nist.gov/projects/role-based-access-control
28. GitHub Docs, Managing personal access tokens. https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
29. OWASP Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
30. Notion Help, Audit log. https://www.notion.com/help/audit-log
31. NIST SP 800-162, Guide to Attribute Based Access Control. https://csrc.nist.gov/pubs/sp/800/162/upd2/final
32. Google Research, Zanzibar: Google's Consistent, Global Authorization System. https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/
33. OpenFGA Documentation. https://openfga.dev/docs
34. OWASP Top 10:2021. https://owasp.org/Top10/
35. Microsoft Learn, Manage emergency access accounts in Microsoft Entra ID. https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
36. AWS IAM User Guide, Root user best practices. https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html
37. Open Policy Agent Documentation. https://www.openpolicyagent.org/docs/latest/
38. OWASP Cross Site Scripting Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
39. OWASP Content Security Policy Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
40. W3C Content Security Policy Level 3. https://www.w3.org/TR/CSP3/
41. OWASP SQL Injection Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
42. OWASP Cross-Site Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
43. OWASP Server Side Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
44. OWASP File Upload Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
45. RFC 9116, A File Format to Aid in Security Vulnerability Disclosure. https://www.rfc-editor.org/rfc/rfc9116.html
46. OWASP Secrets Management Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
47. RFC 8446, TLS 1.3. https://www.rfc-editor.org/rfc/rfc8446.html
48. SLSA Specification, Build Levels. https://slsa.dev/spec/v1.0/levels
49. Sigstore Documentation. https://docs.sigstore.dev/
50. CISA, Software Bill of Materials (SBOM). https://www.cisa.gov/sbom
51. OpenSSF Scorecard. https://github.com/ossf/scorecard
52. NIST SP 800-218, Secure Software Development Framework. https://csrc.nist.gov/pubs/sp/800/218/final
53. CISA, Coordinated Vulnerability Disclosure Process. https://www.cisa.gov/coordinated-vulnerability-disclosure-process
54. CISA, Known Exploited Vulnerabilities Catalog. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
55. FIRST, Common Vulnerability Scoring System (CVSS). https://www.first.org/cvss/
56. FIRST, Exploit Prediction Scoring System (EPSS). https://www.first.org/epss/
57. EDPB, Guidelines 01/2022 on data subject rights - Right of access. https://www.edpb.europa.eu/our-work-tools/our-documents/guidelines/guidelines-012022-data-subject-rights-right-access_en
58. Commission Implementing Decision (EU) 2021/914 (Standard Contractual Clauses). https://eur-lex.europa.eu/eli/dec_impl/2021/914/oj
59. European Commission, Data protection. https://commission.europa.eu/law/law-topic/data-protection_en
60. California Civil Code Title 1.81.5 (CCPA/CPRA), California Legislative Information. https://leginfo.legislature.ca.gov/faces/codes_displayText.xhtml?division=3.&part=4.&lawCode=CIV&title=1.81.5
61. AICPA, SOC 2 and Trust Services Criteria. https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2
62. ISO/IEC 27001:2022, Information security management systems. https://www.iso.org/standard/27001
63. ISO/IEC 27701:2019, Privacy information management. https://www.iso.org/standard/72432.html
64. Regulation (EU) 2024/1689 (AI Act), EUR-Lex. https://eur-lex.europa.eu/eli/reg/2024/1689/oj
65. NIST AI Risk Management Framework. https://www.nist.gov/itl/ai-risk-management-framework
66. OWASP Top 10 for LLM Applications. https://genai.owasp.org/llm-top-10/
67. Google Cloud IAM Overview. https://cloud.google.com/iam/docs/overview
68. NIST Cybersecurity Framework. https://www.nist.gov/cyberframework
69. NIST Privacy Framework. https://www.nist.gov/privacy-framework

Repository files inspected: `README.md`, `SECURITY.md`, `AGENTS.md`, `docs/EGRESS.md`, `crates/wright-kerneld/src/rbac.rs`, `workspace_scan.rs`, `agent_providers.rs`, `compliance.rs`, `main.rs`, `scripts/wright_mcp_server.py`, `build_release.py`, `verify_release.py`.
