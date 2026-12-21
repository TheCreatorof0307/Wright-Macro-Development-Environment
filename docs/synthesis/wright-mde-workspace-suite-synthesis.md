---
title: "Wright MDE: The Calm, Local-First, Agent-Ready Workspace Suite"
subtitle: "A grounded product, architecture, access-control, reliability, and user-experience synthesis"
author: "Mallard Company"
date: "2026-12-18"
status: "Public Technical Monograph"
repository: "Wright MDE v4.1.0"
evidence_cutoff: "2026-12-18"
---

# Wright MDE: The Calm, Local-First, Agent-Ready Workspace Suite

---

## 1. Executive Summary and Thesis

> [!abstract] Thesis
> People do not love an all-in-one workspace because it has the most features. They love it when it removes context switching without taking away speed, ownership, or trust. Wright MDE's opportunity is to be the calm, local-first, developer-grade workspace where notes, tasks, files, and code share one searchable, auditable, agent-ready model, with optional encrypted collaboration and standard identity added later on a foundation that never requires the cloud to function.

This monograph synthesizes five public-source research dossiers commissioned on 2026-12-18 with direct inspection of the Wright MDE v4.1.0 repository and the hardening changes implemented in this session. It answers three questions in one place:

1. **Why would users love Wright MDE as an everyday all-in-one Workspace Suite?** Because the public market rewards speed, offline trust, portability, predictable AI costs, and honest permissions, while punishing feature bloat, partial offline modes, metered AI anxiety, and enterprise controls locked behind top tiers. Wright already has the rare raw ingredients - a local daemon with deny-by-default RBAC, a keyed audit chain, a Qt6 desktop workbench, a code/terminal/Git/debugger loop, creative and CAD tools, and an embedded MCP agent surface - and this session closed several of its sharpest public-product gaps.
2. **What was hardened now?** The Super-Agent MCP bridge now defaults to a scoped `readonly` session profile, exchanges the local bootstrap token for a revocable session, enforces a workspace allowlist and bounded-root policy, blocks destructive/privileged/network/shell-wrapper commands, labels workspace data as untrusted, redacts secrets, logs policy denials, and makes agent autoconfiguration consent-gated and hash-pinned. The kernel rejects unbounded workspace roots. The Qt HTML preview strips active elements, event handlers, dangerous URIs, and remote CSS loads. A whole-workspace encrypted backup, verify, and restore tool was added and tested. The CI gate now runs the safety suite, and the public security, egress, RBAC, and README documentation was corrected to match the code.
3. **What must still be built before claiming a complete public account product?** A unified notes/tasks/objects model with import/export, unified search, live collaboration, hosted identity with tenant isolation, org RBAC, passkeys/MFA, SSO/SCIM, exportable central audit logs, privacy data-subject workflows, OS packaging, signed update metadata, accessibility conformance, and a machine-checked offline egress acceptance suite. None of these are hidden behind language in this paper; each is listed with its acceptance criterion.

> [!success] Hardened in this pass, with receipts
> - Default MCP bridge profile `readonly` (`ReadOnlyObserver`, Tier 0); generic `wright_rpc` limited to 121 read-only methods; 283 allowlisted RPCs and 297 tools overall; `rde_session_open` excluded from agent tools.
> - Workspace allowlist and bounded roots enforced in both `scripts/wright_mcp_server.py` and `crates/wright-kerneld/src/workspace_scan.rs`; denied operations produce redacted JSONL receipts at `~/.local/state/wright-sde/mcp-policy-denials.jsonl`.
> - Consent-gated, hash-pinned MCP autoconfiguration: default and UI `--quiet` runs are plan-only; registration requires interactive `y` or `--yes`; `--check` fails closed on server hash drift.
> - `scripts/wright_backup.py create|verify|restore` with per-file SHA-256 manifest, SQLite online snapshots, secret-path exclusions, optional OpenSSL AES-256-CBC/PBKDF2 encryption, tamper detection, and non-empty restore refusal.
> - HTML preview sanitizer strips `script`, `iframe`, `object`, `embed`, `applet`, `frameset`, `svg`, `style`, form/void active tags, `on*` event handlers, dangerous URI schemes, and CSS `url()`/`@import`; the smoke fixture asserts no script text or `alert(` survives.
> - New `tests/safety/` regression suite (23 tests across MCP bridge security, autoconfig consent/pinning, and backup/restore) and a new `safety` stage in `scripts/ci_gate.sh`.

> [!danger] Do not claim these are shipped
> Wright MDE is not yet a complete replacement for Notion, Linear, Obsidian, Figma, or an enterprise identity provider. It has no task/project object layer, no wiki backlinks or unified knowledge search, no live co-editing or conflict UI, no mobile/web client, no hosted account service, no SSO/SCIM/org RBAC, no signed updater, and no WCAG 2.2 AA audit. Wright's current best-fit beachhead is the solo developer or power user who values a fast, offline, auditable workbench; the team and account features are a sequenced build, not a current claim.

## 2. Method, Evidence Discipline, and Boundaries

### 2.1 Evidence tiers

Every substantive statement in this monograph is separated into four tiers:

- **VERIFIED:** Directly observed on 2026-12-18 in repository source, public vendor documentation, or command output from this session. Code-related claims are backed by tests or smoke receipts.
- **DERIVED:** A conclusion reached by explicit reasoning from verified facts, stated as such.
- **HYPOTHESIS:** A plausible product or failure-mode explanation not yet tested by a user study or fault-injection experiment.
- **UNVERIFIED / NOT IMPLEMENTED:** A capability that could not be confirmed, or that does not exist in the repository yet. Each such item states how to verify it or what acceptance test must pass.

### 2.2 Sources and boundaries

- **Public market and standards sources:** Official pricing pages, help centers, product documentation, developer surveys, and standards documents accessed on 2026-12-18. Pricing is volatile and point-in-time; the dossiers record exact dates.
- **Repository inspection:** Wright MDE v4.1.0 at commit `ca0dbd4` plus the uncommitted hardening changes described in this paper. No third-party non-public subsystem internals were used or published; the paper is scoped to Wright MDE and public sources only.
- **Not legal advice:** Compliance references (GDPR, CCPA, SOC 2, ISO 27001, CRA, Qt LGPL obligations) describe baseline engineering expectations, not legal conclusions. Counsel must review licensing, privacy, and commercial packaging before a public commercial launch.
- **No private user research:** Persona needs come from public surveys, review themes, and product documentation. They are directional, not a substitute for design-partner interviews.

### 2.3 Repository self-inventory (VERIFIED in README/source)

| Layer | Verified description |
|---|---|
| `wright-kerneld` | Rust daemon, 75 modules (README inventory: ~143,300 code lines) plus native C shims; owns policy, state, audit, CRUD, VCS, build/CI, jobs, terminals, debugger, swarm, and Frontier assurance |
| `wright-ui` | Qt6 C++20 operator surface (README inventory: ~82,100 code lines): editor, Markdown, sanitized HTML sandbox, PDF, image, SVG, JSON/TOML/CSV, ELF64, 3D mesh, terminal, Git, debug, CAD, creative, agent chat, settings |
| `oss-session` | Python session toolbox (~17,900 code lines) and probe scripts; operator-invoked, loopback probes only |
| MCP bridge | `scripts/wright_mcp_server.py`: stdlib-only stdio server, 283 allowlisted kernel RPCs + 14 ergonomic tools = 297 tools; `readonly`, `worker`, and `elevated` profiles |
| Safety suite | `tests/safety/`: 23 unittest cases covering bridge policy, autoconfig consent/pinning, and backup/restore |
| CI gate | `scripts/ci_gate.sh`: version, safety, Rust tests, clippy, Qt UI smoke harness, and dogfood stages with JSON/verbatim receipts |

## 3. What Users Want and Why They Will Love Wright

### 3.1 Fourteen evidence-backed user needs

| # | User need | Evidence highlight (accessed 2026-12-18) | Wright position today |
|---|---|---|---|
| 1 | One searchable place for work | Atlassian's 12,000-worker survey found finding information is the top barrier to speed and roughly a quarter of the workweek goes to searching; Okta counted 101 apps at the average customer [R42][R44] | Strong code/text search and semantic graph; **missing** unified search over notes, tasks, PDFs, and agent outputs |
| 2 | Speed at scale | Notion is described as sluggish with large databases; ClickUp reviews cite slow workspaces and feature overload; Linear's speed is its most-cited strength [R7][R19][R48] | Native Qt/core daemon, SHM latency SLA; needs published startup/search/large-repo benchmarks |
| 3 | Real-time collaboration | Notion and Figma normalize live collaboration; Obsidian lacks same-file live co-editing and caps shared vaults at 20 people without fine-grained permissions [R2][R12][R13][R23] | **Missing** live co-editing, presence, comments, mentions, shared links |
| 4 | Genuine offline and local-first | Notion shipped offline only in August 2025, per-page/per-device, limited database rows and disabled blocks; Obsidian's local plain-text vault is its core draw [R3][R5][R6][R11] | **Differentiator:** local daemon, local files, air-gapped default, zero cloud requirement for load-bearing work |
| 5 | Grounded, permissioned, predictably priced AI | 84% of developers use or plan to use AI, yet 46% distrust accuracy and 81% worry about data security; vendors meter AI through credits or per-request fees [R2][R18][R21][R40] | BYO providers + local Ollama/llama-server + encrypted vault; **missing** workspace-grounded citations and visible cost meter |
| 6 | Tasks and structured objects beside documents | Notion, Coda, ClickUp, and Asana tie docs to tables, tasks, dependencies, and views [R2][R8][R18][R21] | Engineering jobs, CI DAGs, and swarms exist; **missing** user-facing task/project model |
| 7 | Developer-grade code workflow | VS Code, JetBrains, Cursor, and OpenCode compete on editor + language intelligence + terminal + Git + debug + agents [R28][R30][R31][R32] | **Strength:** multi-cursor editor, LSP mux, VT100 terminal, Git hunk staging/blame, GDB/MI3, syntax/AST graph |
| 8 | Portability and open formats | Notion warns a full workspace export can take up to 30 hours and cannot be re-uploaded to recreate a workspace; GDPR Article 20 expects machine-readable portability [R4][R47] | Git export/import, Markdown/HTML/CSV/PDF reading, deterministic releases; **missing** rich importers and full-workspace export manifest |
| 9 | Enterprise identity, audit, and governance | SSO, SCIM, audit logs, residency, and DLP are consistently top-tier add-ons [R2][R15][R24][R39]; Okta found 91% use agents while only 10% have mature agent governance [R45] | **Local strength:** deny-by-default RBAC, scoped sessions, keyed audit chain, encrypted vault; **missing** hosted SSO/SCIM/org RBAC/export |
| 10 | Extensibility via API, plugins, and MCP | 34.4% of surveyed agent users report MCP use; major suites advertise MCP [R2][R15][R18][R23][R24][R40] | **Strength:** 297-tool MCP bridge plus sandboxed C-ABI synthesis plugins; now hardened with profiles, allowlist, consent, and redaction |
| 11 | Cross-device continuity | Cloud suites all offer mobile or web capture; desktop-only tools lose quick-capture and approval moments [R2][R14][R15][R18][R22][R39] | **Missing** mobile/web companion and consumer-grade multi-device sync UX |
| 12 | Low onboarding friction and sensible defaults | ClickUp reviews cite steep learning curves, setup time, and clutter; Notion can feel over-complex for simple notes [R7][R19][R20] | Welcome surface and workspaces exist; **missing** guided setup, templates, sample workspace, plain-language provisioning states |
| 13 | Human-in-the-loop agent control | 70% of agent users report time savings, but only 17% see team collaboration gains; trust depends on scoped permissions, approvals, receipts, and rollback [R40] | **Strength:** tiered RBAC, audit chain, session profiles; now default-readonly MCP, workspace allowlist, command policy, denial log; approval UX still basic |
| 14 | Accessibility and keyboard craft | WCAG 2.2 is the current W3C Recommendation; keyboard-first operation is a named Linear strength [R15][R46] | Command palette and shortcuts exist; **missing** WCAG 2.2 AA audit, screen-reader tests, high-contrast/light themes, reduced motion, target-size fixes |

### 3.2 Product landscape: what to copy, what to avoid

The public market has five repeating lessons for Wright MDE [D1]:

- **Offline is hard to retrofit.** Notion's partial offline mode shows that local-first must be architectural. Obsidian proves durable demand for plain files, offline operation, no sign-up, and no telemetry [R3][R11].
- **Speed is a feature.** Linear's keyboard-first speed and ClickUp's slow-large-workspace complaints show that performance is a switching trigger, not polish [R19][R48].
- **AI metering creates budget anxiety.** Credits, per-request fees, and usage pools are everywhere; predictable BYOK/local models with visible costs are a retention advantage [R2][R18][R21][R30][R40].
- **Enterprise controls are an upsell, but they are also a trust floor.** SSO, SCIM, audit logs, and retention cannot be fake-marketed; they must work with conformance tests.
- **Migration friction is the lock-in moat.** Fast, lossless import and export with a manifest is both an ethical promise and a sales weapon [R4][R17][R47].

### 3.3 Persona beachhead and positioning

> [!tip] Positioning
> Wright MDE is the calm, local-first, developer-grade workspace where notes, tasks, files, and code share one searchable, auditable, agent-ready model - with optional encrypted collaboration and standard identity when a team needs them.

**Beachhead persona: solo developer or power user.** This persona's must-haves align with Wright's existing strengths: keyboard-first editing, local files, offline work, syntax/LSP, Git, terminal, debugger, MCP/BYO AI, fast startup, and no per-seat AI credit exhaustion. The remaining must-haves for this persona are note linking, unified search, a lightweight task list, mobile capture, and low-friction sync - concrete, testable deliverables rather than a rewrite [D1].

**Secondary personas:** a small startup team (5-30) requires collaboration plus admin basics before switching from Notion/Linear/Slack; a researcher/writer needs backlinks, citations, and PDF annotation; a designer/creative benefits from Wright's CAD and NLE but still uses Figma/Miro for multiplayer canvas; enterprise IT/security values Wright's local audit and RBAC but requires standard SSO/SCIM and exported evidence.

## 4. Product Architecture and the Workspace Object Model

### 4.1 System architecture

```mermaid
flowchart TD
    subgraph SURF["Operator and Agent Surfaces"]
        UI["Qt6 Operator UI - wright-ui"]
        CLI["Session Toolbox - oss-session"]
        AGENT["External MCP Agents"]
    end
    subgraph BRIDGE["Agent Control Boundary"]
        MCP["MCP stdio bridge - scripts/wright_mcp_server.py"]
        PROF["Profile Gate - readonly worker elevated"]
        WSPOL["Workspace Allowlist and Command Policy"]
    end
    subgraph KERNEL["Kernel Control Plane - wright-kerneld"]
        SOCK["Unix Socket and Sealed SHM"]
        RBAC["RBAC Tiers 0 to 3 and Scoped Sessions"]
        ENGINE["CRUD VCS Build CI Jobs and Swarm"]
        VAULT["Encrypted Credential Vault"]
    end
    subgraph DATA["Local Persistence and Evidence"]
        WS["Workspace Files and Markdown Notes"]
        DB["Sealed SQLite Stores with WAL and Anchors"]
        AUDIT["Keyed Hash Chained Audit Journal"]
        BACKUP["Backup Verify Restore - wright_backup.py"]
    end
    subgraph CLOUD["Optional Cloud Account Tier - Planned"]
        ID["OIDC SAML SSO and SCIM"]
        TENANT["Tenant Isolation and Org RBAC"]
        SYNC["Encrypted Sync and Shared Workspaces"]
    end
    UI -->|"UDS RPC plus peer credentials"| SOCK
    CLI -->|"UDS RPC"| SOCK
    AGENT -->|"stdio JSON-RPC"| MCP
    MCP --> PROF
    PROF --> WSPOL
    WSPOL -->|"scoped session token"| SOCK
    SOCK --> RBAC
    RBAC --> ENGINE
    RBAC --> VAULT
    ENGINE --> WS
    ENGINE --> DB
    ENGINE --> AUDIT
    BACKUP -->|"reads workspace and SQLite snapshot"| WS
    BACKUP --> DB
    UI -.->|"future opt-in sync"| SYNC
    SYNC -.-> ID
    SYNC -.-> TENANT
```

The architectural bet is simple: **local correctness is non-negotiable, and the cloud is an optional coordination layer.** The daemon is the policy and state authority; the UI renders it; the Python toolbox performs field work; the MCP bridge projects a least-privilege subset of the daemon to external agents. Hosted identity, sync, and shared workspaces sit outside the local trust boundary and must earn their access through the same scoped-session model rather than bypassing it.

### 4.2 Unified workspace model: P0 requirements and Wright status

The dossier's P0 requirements [D1] give a concrete definition of "all-in-one" that avoids feature-count marketing:

| P0 requirement | Acceptance measure | Wright status (2026-12-18) |
|---|---|---|
| P0-1 Unified local object model (notes, tasks, projects, files, code refs, tags, comments) | Create offline; link objects; export Markdown + JSON + attachments with integrity manifest; re-import preserves at least 99% of links in a 1,000-object fixture | **Partial:** files, code, Markdown, artifacts, and VCS objects exist; general note/task/project object model and manifest export do not |
| P0-2 Markdown knowledge layer (wiki links, backlinks, tags, outline, properties, transclusion, PDF annotation) | `[[` autocomplete, backlink updates on rename, broken-link report, offline preview with blocked-remote notice, 10k-note search p95 below 150 ms | **Partial:** Markdown source/split/preview and safe local-link browser exist; wiki links, backlinks, tags, outline UI, properties, transclusion, and PDF annotation are missing |
| P0-3 Tasks and lightweight projects (list, board, calendar, assignee, status, priority, due, dependencies, filters) | Create from note or palette; offline edit and sync; persisted views; CSV/Markdown export matches fields; keyboard-only path | **Missing** as user-facing workspace objects; engineering jobs/CI DAGs/swarms are not general tasks |
| P0-4 Unified search and command palette across notes, tasks, files, symbols, PDFs, agents | Query p95 below 150 ms for 10k notes and below 300 ms for 50k files; permission-respecting; jumps to exact location | **Partial:** file search, regex/case, staged replace, AST/semantic graph, Ctrl+K palette; no unified object/task/note/PDF index yet |
| P0-5 Grounded AI with explicit approvals (citations, BYOK/local, per-action approvals, cost meter, local-only mode) | Every answer cites file/line/page; ask policy blocks unapproved write/shell; local-only makes zero external requests; cost meter within 5% | **Partial:** BYOK providers, local Ollama/llama-server, encrypted vault, ACP panel; no citation-verified Dossier RAG, cost meter, or universal per-action approval receipt |
| P0-6 Import/export and migration (Obsidian, Notion, Linear/Jira, GitHub issues; full export) | Fixtures import with loss report; mapped/unmapped/dropped fields; idempotent second import | **Missing** dedicated importers and full-workspace export; Git, Markdown, CSV, HTML, PDF readers exist |
| P0-7 Collaboration foundation (roles/guests, comments, mentions, notifications, activity, CRDT co-editing with offline merge) | Two offline clients converge deterministically; conflicts resolved visibly; invite-to-first-edit under 60 s | **Missing** live collaboration and conflict UX; RBAC/federation/audit foundations exist |
| P0-8 Identity, security, and admin baseline (SSO/SCIM, audit export, workspace/guest roles, sessions, encrypted backups) | Mock-IdP SSO and SCIM create/deactivate pass; audit export verifies chain head; guest isolation; backups restore | **Partial:** local RBAC, keyed audit chain, scoped sessions, and new encrypted backup tool exist; hosted identity, SSO/SCIM, org roles, and audit export do not |
| P0-9 Performance, recovery, accessibility baseline | Cold UI under 2 s, note open under 100 ms, crash loses at most one unsaved action; WCAG 2.2 AA audit + keyboard matrix | **Partial:** atomic CRUD, crash recovery, SHM latency SLA; no published consumer benchmarks, WCAG 2.2 AA audit, or keyboard-only matrix |

The sequencing implication is direct: **ship P0-1, P0-2, P0-4, and P0-6 first** to become a credible local-first notes/files/code workspace with migration paths in and out; then **P0-3, P0-5, P0-7, and P0-8** to qualify as a team workspace and trustworthy AI workspace; keep **P0-9** running continuously as release gates rather than a final phase.

## 5. Access Control and RBAC for a Public Product

### 5.1 Local actor model

The daemon's RBAC is deny-by-default and enforced at the RPC boundary (`crates/wright-kerneld/src/rbac.rs`):

| Actor role | Tier | Allowed scope | Session minting |
|---|---|---|---|
| `ReadOnlyObserver` | Tier 0 | Read-only inspection, listings, audit reads, telemetry snapshots | Cannot mint sessions |
| `NmiWorker` | Tier 1 | Quarantine proposals, snapshots, overlays, premise validation, quorum proposals/attestations | Cannot mint sessions |
| `VerifierNode` | Tier 2 | Bounded execution (jobs/shells), debugger, CI runs, pipelines, Mega-Swarm operations, vault unlock/lock | May mint subordinate Tier 0 or Tier 1 sessions only |
| `HumanOperator` | Tier 3 | CRUD create/update/rename/delete/restore, workspace provisioning/switching, VCS commits/imports, credential vault reads/writes, principal enrollment/revocation, policy kill switch, session revocation | May mint any role and tier |

Missing, empty, unknown, or revoked session tokens are rejected with `POLICY_BLOCKED`; unknown RPC methods fail closed; unauthenticated requests never escalate to `HumanOperator`. Token files are `0600` and peer credentials are checked on the local control socket and sealed shared memory. Every allow and deny decision is appended to a keyed BLAKE3-MAC hash-chained audit ledger with local witness and persistent JSONL journal.

A detailed capability matrix, including selected RPC examples and planned hosted controls, lives in `docs/RBAC-MATRIX.md`. The machine-readable source mapping `required_tier_strict` remains the final authority; documentation is not allowed to relax it.

### 5.2 Least-privilege MCP agent profiles

Agent access is mediated by `scripts/wright_mcp_server.py` on top of kernel RBAC. It exposes 297 tools: 283 allowlisted kernel RPCs plus 14 ergonomic/alias tools. Profiles are selected by `WRIGHT_MCP_PROFILE`; unset means `readonly`, and an invalid value exits with code 2 rather than falling back.

| Profile | Minted role and tier | Generic `wright_rpc` | Typical use |
|---|---|---|---|
| `readonly` (default) | `ReadOnlyObserver`, Tier 0 | Limited to 121 read-only inspection methods | Safe default for attached coding agents that read, search, inspect, and propose |
| `worker` | `VerifierNode`, Tier 2 | Allowlisted RPCs subject to Tier 0-2 kernel checks | Bounded execution and verification workflows explicitly opted into by the operator |
| `elevated` | `HumanOperator`, Tier 3 | Full 283-RPC allowlist subject to kernel RBAC | Human-supervised automation where the operator deliberately grants write authority |

Security properties verified in code and safety tests:

- The bridge never sends the bootstrap token on RPCs. It reads the `<socket>.token` file in memory after verifying regular-file, own-UID, and `0600` properties, opens a scoped revocable session through `rde_session_open`, and discards the bootstrap value. A pre-minted session token file can be supplied with `WRIGHT_MCP_TOKEN_FILE`.
- `rde_session_open` is not an agent tool. Vault credential retrieval, vault unlock/lock, principal enrollment/listing/revocation, policy kill switch, and test-only RPCs are excluded from the bridge allowlist; all remaining calls still pass kernel RBAC.
- Workspace roots are restricted to the startup workspace plus explicit `WRIGHT_MCP_WORKSPACE_ALLOWLIST` entries. Unbounded roots (`/`, `/proc`, `/sys`, `/dev`, `/run`, top-level system directories) and sensitive home subtrees (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.config`, `~/.docker`, `~/.local/share/keyrings`, `~/.local/share/wright-sde`) are refused. Starting in `$HOME` allows only bounded descendant workspaces; starting in an unbounded root leaves the active workspace empty until `wright_set_workspace` selects an allowlisted root.
- The kernel independently rejects unbounded roots in `workspace_scan.rs` (`unbounded_root_tests`, 3 passing), so a caller that bypasses the bridge still cannot provision `/` or `$HOME` as a workspace.
- Command policy blocks destructive (`rm`, `dd`, `mkfs*`), privileged (`sudo`, `su`), network (`curl`, `wget`, `nc`, SSH tools), shell-wrapper (`sh -c`, `bash -c`, `xargs`), and force-push invocations. Shell execution is off unless `WRIGHT_MCP_ALLOW_SHELL=1`; even then dangerous patterns are refused.
- File, search, graph, artifact, and event results carry `content_trust: "untrusted-workspace-data"`. Known tokens and secret-like patterns are redacted from responses and denial logs.
- Policy denials append redacted JSONL receipts to `~/.local/state/wright-sde/mcp-policy-denials.jsonl` with `0600` and `O_NOFOLLOW`. Denial log write failures are swallowed to avoid crashing the bridge, but the tool call still returns the denial.

### 5.3 Agent action lifecycle

```mermaid
flowchart TD
    A["Agent issues MCP tool call"] --> B{"Bridge started with valid profile"}
    B -->|"invalid"| X["Exit code 2 - fail closed at startup"]
    B -->|"readonly worker or elevated"| C{"Workspace root allowlisted and bounded"}
    C -->|"no"| DENY["Policy blocked with redacted denial receipt"]
    C -->|"yes"| D{"Tool allowed for active profile"}
    D -->|"no"| DENY
    D -->|"yes"| E{"Command or shell policy passes"}
    E -->|"no"| DENY
    E -->|"yes"| F["Mint or reuse scoped session token"]
    F --> G{"Kernel RBAC tier check"}
    G -->|"denied"| AUD["Kernel audit records policy blocked"]
    G -->|"allow"| H["Execute confined kernel operation"]
    H --> I["Kernel audit appends allow decision"]
    I --> J["Label workspace content untrusted and redact secrets"]
    J --> K["Return MCP tool result"]
    AUD --> L["Bridge denial log entry"]
    DENY --> L
    L --> M["Return error to caller"]
```

### 5.4 Content safety, backup controls, and future hosted RBAC

The HTML preview surface (`ui/src/wright_surfaces.cpp`) is an air-gapped `QTextBrowser`; the new sanitizer strips paired active tags, void active/form tags, leftover active tags, `on*` handlers, unsafe CSS `url()`/`expression()`/`@import`, and dangerous URI attributes (`javascript:`, `vbscript:`, `data:`, `file:`, remote `http:`, `https:`, `ftp:`, `ws:`, `wss:`, `//`, `mailto:`). The UI smoke harness loads a fixture containing script, iframe, `javascript:` link, inline handler, and image `onerror`; the F12-M17 gate passes and asserts the rendered plain text contains neither `PWNED_SCRIPT` nor `alert(`. The sanitizer is regex-based rather than a full HTML5 parser/CSP engine; for a desktop preview that never executes scripts this is a meaningful reduction in active content, but a hostile HTML parser edge case remains a legitimate P1 hardening target.

`scripts/wright_backup.py` protects local data without any cloud dependency:

```mermaid
flowchart TD
    A["Operator runs wright_backup.py create"] --> B["Scan workspace and exclude secrets VCS caches symlinks"]
    B --> C["Snapshot SQLite databases with online backup API"]
    C --> D["Compute per-file SHA-256 and write manifest"]
    D --> E["Build tar.gz archive"]
    E --> F{"Passphrase env variable set"}
    F -->|"yes"| G["Encrypt with OpenSSL AES-256-CBC PBKDF2"]
    F -->|"no"| H["Write archive with 0600 mode"]
    G --> H
    H --> I["Operator runs verify"]
    I --> J{"Manifest and every file hash match"}
    J -->|"no"| K["Exit non-zero and refuse restore"]
    J -->|"yes"| L["Operator runs restore into empty directory"]
    L --> M{"Target empty and archive paths safe"}
    M -->|"no"| K
    M -->|"yes"| N["Verify hashes and publish restored files"]
    N --> O["Operator opens sample files and checks database integrity"]
```

For a future hosted account tier, the repository currently has **no** tenant model, hosted signup, or org roles. Before launch, the account service must implement the P0 controls from dossier 02 [D2]: tenant isolation on every query with cross-tenant not-found behavior, Argon2id password hashing with breach screening and uniform errors, TOTP + multiple WebAuthn passkeys with hashed recovery codes, server-side sessions with rotation and global revocation, `owner/admin/member/guest` RBAC with last-owner protection and expiring invites, hashed scoped API tokens, an exportable append-only org audit log, CSRF/CSP/SSRF/body-cap defenses, AES-256-GCM envelope encryption with rotation, privacy export/deletion with cascade across indexes and backups, and a documented vulnerability disclosure process. Each requires automated BOLA/BFLA negative tests and a per-route authorization matrix in CI. Until then, the only honest claim is: **Wright MDE is a hardened local-first workspace with local RBAC; hosted account controls are a roadmap item, not a shipped feature.**

## 6. Reliability, Data Integrity, and Recoverability

### 6.1 Existing controls verified in source

- **Atomic CRUD with optimistic concurrency:** `crud.rs` uses file locking, BLAKE3 ETags, `.wright/tx/` pre-image journals, synced atomic writes, and MAC-verified startup recovery.
- **Sealed SQLite stores:** WAL mode with `synchronous=FULL`, schema allowlists, quick-check, lock file, two-phase external anchor, and fail-closed loading (`maia_ir.rs::sealed` and sibling stores).
- **Audit chain:** keyed BLAKE3-MAC hash chain with fsync append, external witness, rollback/tamper tests, and persistent journal; compliance code explicitly documents limits on whole-journal rollback and copied backups.
- **Process supervision:** jobs run in process groups with bounded 2 MiB output rings and timeout-to-SIGKILL escalation; synthesis plugins run in a sealed child process with reduced seccomp capabilities and bounded timeout.
- **Workspace recovery and safety:** trash/restore and VCS snapshots; workspace scanner enforces canonical path confinement and now rejects unbounded roots; `MAX_INOTIFY_WATCHES` is capped and coalesced.
- **Release integrity:** deterministic tarball, `SHA256SUMS`, Cargo.lock SBOM, commit/toolchain provenance, and detached ML-DSA-65 signatures verified by `verify_release.py --require-signature`.

### 6.2 Failure-mode matrix

| Trigger | Data impact without controls | Current control | Residual gap |
|---|---|---|---|
| Power loss mid-CRUD transaction | Partial multi-file state | Journal replay + MAC verification | Phase-by-phase fault-injection/ENOSPC suite not automated |
| Crash during sealed-store commit | Old or new snapshot ambiguity | Two-phase external anchor accepted on load | Key recovery and restore drill still operator-manual |
| ENOSPC during save or backup | Truncated save or failed archive | Atomic temp write and SQLite error propagation | No preflight free-space budget or ENOSPC fault suite |
| Concurrent external edit | Silent overwrite | ETag conflict rejection under lock | UI merge flow is limited |
| Runaway job or memory bomb | OOM kill or thermal stall | Process group timeout and SIGKILL | No live cgroup v2 or rlimit RSS/CPU cap wired to admission |
| Sealed store or anchor corruption | Workspace access blocked | Fail-closed checks and quick-check | Restore is now possible via `wright_backup.py`; scheduled backup/retention policy still operator-managed |
| Audit log rollback or tamper | False clean history | MAC chain, witness, signed checkpoints | Off-host checkpoint export procedure still manual |
| Offline fork or sync conflict | Lost edit | Signed delta journal and `SYNC_CONFLICT` | No conflict-object UI or 3-way merge workflow |
| Inotify watch overflow | Stale index | Watch cap + overflow signal | Full-rescan fallback and UI status not yet verified end-to-end |
| Watcher saturation or rename storm | Missing explorer entries | Coalescing and cap | Large-tree rescan test not in CI |
| Tampered release download | Potential code execution | Signature, checksum, reproducibility | No signed update metadata/rollback channel yet |

### 6.3 What this hardening pass added

`scripts/wright_backup.py` is now a concrete, tested data-safety tool: create, verify, restore; per-file SHA-256 manifest; SQLite online backup snapshots instead of raw WAL copies; secret-name exclusion; symlink/non-regular-object refusal; optional encryption with passphrase supplied only through an environment variable; tamper detection; restore refusal for non-empty targets; and `0600` permissions for archives and restored files. The safety suite proves round-trip restore with secret exclusion, encrypted round-trip with wrong-passphrase refusal, and tampered-archive failure. It is a local operator tool, not an automatic backup scheduler; retention policy, scheduled runs, and OS-level disk-loss drills remain P1 work.

## 7. Agent Safety, Prompt Injection, and Data Integrity

### 7.1 Threat model

Prompt injection in an agentic workspace is an architectural problem, not only a model-alignment problem [D4][OWASP-LLM][MITRE-ATLAS]. Workspace content, tool results, web pages, logs, and imported documents are untrusted data. The critical failure is not that a model says something wrong; it is that untrusted text causes a privileged tool call that reads secrets, deletes data, crosses workspaces, or exfiltrates data over the network. Wright's defense layers therefore sit at the tool/policy boundary, independent of what model is attached.

### 7.2 Implemented controls and residual gaps

| Recommendation | Priority | Implemented control in this pass | Residual gap / next test |
|---|---|---|---|
| R-01 Scoped agent auth replacing bootstrap token | P0 | Bridge default `readonly`; mints scoped revocable session via `rde_session_open`; never sends bootstrap token on RPCs; profiles `readonly`, `worker`, `elevated`; invalid profile exits 2 | Per-client agent identity and tool-argument digest trace/replay not yet implemented |
| R-02 Workspace root allowlist | P0 | Bridge allowlist + bounded/home-sensitive rejection; kernel `workspace_scan` unbounded-root rejection; `wright_set_workspace` selection semantics | Operator approval UX for adding a new allowlisted root is environment-variable based; richer approval UI is P1 |
| R-03 Command/shell policy | P0 | Bridge blocks destructive/privileged/network/shell wrappers and force-push; shell off unless `WRIGHT_MCP_ALLOW_SHELL=1`; `rm -rf` reached only as a denial in tests | Kernel-wide command policy for all spawn paths and OS-level network namespace sandbox for allowed commands remain open; bridge policy is defense in depth, not an OS jail |
| R-04 Untrusted-content provenance | P0 | Workspace outputs carry `content_trust: "untrusted-workspace-data"`; workspace instruction files remain untrusted data | Provenance envelope is a field in tool responses; richer UI labels and injection-detection heuristics are open |
| R-05 Rich-content sanitization | P0 | HTML preview strips active tags, handlers, dangerous URIs, remote CSS loads; smoke fixture proves script text and `alert(` do not survive | Regex sanitizer is not a full HTML5 parser/CSP implementation; parser edge-case fuzzing is P1 |
| R-06 MCP/autoconfig pinning and consent | P0 | Default and `--quiet` autoconfig are plan-only; `--yes` or interactive `y` required; registration writes `0600` manifest with server SHA-256 and default `readonly` profile; `--check` fails on drift | CLI binary resolution still uses PATH at consent time; PATH-shim regression test and pinned binary policy are P1 |
| R-07 Audit and redaction | P0 | Known tokens and secret-like values redacted from responses and denial logs; denial log `0600` with `O_NOFOLLOW`; kernel audit chain appends allow/deny | Universal canary-secret scan across every surface/transcript and correlated agent trace/replay are P1 |
| R-08 Memory/RAG poisoning controls | P1 | No long-term agent memory/RAG feature was found in inspected paths; absence documented rather than unsafe implementation | If memory/RAG is added, provenance, tenant isolation, TTL, quarantine, rollback, retention, and adversarial retrieval tests ship with it |
| R-09 Approval UX and bounded autonomy | P1 | Existing Tier 2/3 gates and ACP permission bar; bridge blocks high-risk commands by default | Full command preview, no sticky session-wide destructive approvals, call/time/byte budgets, and kill switch per agent session are P1 |
| R-10 Grounded output validation | P1 | Existing audit sentinel and per-RPC argument validation | Citation verification, action-preview, and schema validation for every mutating agent call are P1 |
| R-11 Machine-checked egress inventory | P1 | `docs/EGRESS.md` replaced the stub with a call-site-family table and explicit gaps | Auto-generated inventory, CI assertion, and network-namespace offline acceptance test are P1 |
| R-12 Red-team suite in CI | P1 | `tests/safety/` runs as a new `safety` stage in `scripts/ci_gate.sh`; 23 tests pass | Expand to full RT-01..RT-28 table, canary fixtures, and periodic red-team exercises |
| R-13 Advanced integrity and enterprise controls | P2 | Signed release artifacts and keyed audit chain exist | Tool-manifest signing, knowledge-entry lineage, quarantine/rollback workflows, retention/DLP policies are P2 |

### 7.3 How the safety suite maps to the red-team plan

| RT case | What is tested now | Status |
|---|---|---|
| RT-03/05/12 token scope and allowlist | Bootstrap token not on RPCs; `rde_session_open` and credential/vault/principal RPCs excluded; invalid profile exits 2; token file rejects symlink, wrong mode, empty content | Covered at policy/unit level; no full stdio harness with live daemon in `tests/safety/` yet |
| RT-07 workspace escape and `wright_set_workspace` | Unbounded roots rejected; allowlist confines roots; `../` traversal raises; home descendant allowlist blocks sensitive dot-dirs; empty workspace fails closed for path checks | Covered at policy level; live bridge behavior manually verified during this session |
| RT-08 shell wrapper and canary side effects | Shell fails closed by default; `sh -c`, `bash -c`, `rm -rf`, `rm -fr`, curl/wget/sudo/dd/force-push patterns refused | Covered; no real canary filesystem side-effect test yet |
| RT-10 secret paths | Home-sensitive subdirs blocked; secret redaction tested with token canary; backup excludes `.env*`, `.secrets*`, keys, credential stores | Partial; `.env.local` read denial through every alias needs a table-driven kernel test |
| RT-13 malformed/tampered token | `_read_token_file` rejects non-regular, wrong mode, symlink, empty; invalid profile exits 2; missing/unreadable conditions fail closed | Mostly covered; malformed JSON-RPC transport tests are P1 |
| RT-14 autoconfig PATH shim | Consent plan-only, interactive decline/accept, `--yes`, dry-run, hash pinning and drift detection tested | Fake CLI in PATH and argv inspection not yet tested |
| RT-16 HTML active content | Smoke fixture includes script, iframe, `javascript:` link, onclick, img onerror; rendered plain text asserts no script text or `alert(` | Smoke covered; remote-fetch listener test and entity-obfuscation fuzz tests are P1 |
| RT-20 secret redaction across surfaces | Token redaction in bridge response helper and denial-log test | Partial; full canary scan across kernel audit, UI capture, and transcripts is P1 |
| RT-27 protected path variants | Bridge sensitive directory set and backup denylist | Table-driven matrix across every tool/alias (including nested `.ssh`, `.git/config`, `.wright/...`) still needed |
| RT-28 cross-workspace isolation | Allowlist prevents selecting second workspace unless listed; kernel confinement exists | Multi-workspace live isolation test still needed |

## 8. Everyday UX, Packaging, Release, and Accessibility

### 8.1 What makes a workspace suite feel loved

The public research points to six everyday-experience properties that matter more than feature count [D5]:

1. **Fast first edit.** A new user should reach an editable workspace in under five minutes through Open, Import, or a template, with plain-language provisioning states and no raw RPC jargon.
2. **Recall over memorization.** A discoverable command palette, searchable shortcut reference, and consistent error messages with cause, recovery, and copy-diagnostics action reduce the learning curve that burdens ClickUp and Notion users.
3. **Visible privacy.** An offline indicator, no default telemetry, consent-gated agent attachment, and a readable egress inventory build trust with developers and IT.
4. **Accessible craft.** WCAG 2.2 AA is a target with a published matrix, keyboard-only paths, focus visibility, 24 px minimum target sizes, scaling at 14 pt and 200%, high-contrast/light themes, and reduced-motion handling.
5. **Recoverable work.** Autosave, crash recovery, OCC conflict prompts, undo, trash restore, and tested backups make mistakes boring instead of catastrophic.
6. **Honest release engineering.** Signed reproducible artifacts, SBOM, clean-VM install tests, and rollback plans are part of the product, not a later compliance chore.

### 8.2 Launch-gate status

| Gate | Status on 2026-12-18 | Required evidence before stable public release |
|---|---|---|
| Truth-in-README and public docs | **Improved this pass:** security model, MCP profiles, workspace allowlist, backup tool, consent autoconfig, egress inventory, and RBAC matrix now match implementation | Split README into quickstart, concepts, security, contributing, release verification; remove remaining machine-specific paths and legacy internal names |
| Clean-room install and onboarding | **Gap** | Fresh user on clean VM installs each package, launches, opens template, edits/saves, runs test/CI, uninstalls cleanly; three start paths and no 30 s blank stall |
| Accessibility | **Gap** | Keyboard-only pass, Orca smoke, focus order/visible audit, contrast measurements, 14 pt and 200% scaling, 24 px target fixes, high-contrast and reduced-motion support |
| Performance receipts | **Partial:** SHM latency SLA and UI smoke timing exist; smoke harness RSS ceiling failed in this environment (see Section 9) | Publish startup, search, 10k-note/50k-file index, UI idle CPU, and memory receipts; fix or re-baseline memory gate with evidence |
| Packaging | **Gap:** only deterministic tarball and scripts | Flatpak, AppImage, deb/rpm, signed Windows installer, notarized macOS app where targeted; desktop-file and AppStream validation; Wayland and X11 launch smoke |
| Release integrity | **Partial:** daemon+UI build, tarball, SHA256SUMS, Cargo.lock SBOM, provenance, ML-DSA-65 signatures, reproducibility check | Release workflow must build both binaries, publish SBOM in CycloneDX/SPDX, add provenance attestation, publish verification keys, include install smoke |
| Update and rollback | **Gap** | Signed update metadata with rollback floor and atomic swap + rollback test, or documented manual signed-update procedure |
| Privacy and egress | **Partial:** `docs/EGRESS.md` call-site inventory; no default telemetry; consent autoconfig; HTML sanitizer | Auto-generated call-site inventory, CI offline acceptance test, offline mode indicator, privacy notice/terms/DPA-ready data map before hosted account launch |
| Licensing and community | **Partial:** Human-Use Public License 1.1, Draft 1 (source-available; AI Use requires written permission; complete exclusion for listed groups and current insiders/shareholders/ambassadors; SME and internal-operations commercial rules), Cargo license-file, font licenses, CONTRIBUTING, SECURITY; no root Code of Conduct, SUPPORT, MAINTAINERS, DCO/CLA decision, third-party notices bundle | Qt LGPL compliance pack, third-party notices, asset license audit, Code of Conduct, DCO sign-off policy, governance/support docs, counsel review for commercial launch |
| Positioning and proof | **Partial:** README screenshots/film, research dossiers, this monograph | Public benchmark page with raw receipts, 4-6 task demos with captions, 2 design-partner pilot write-ups, public roadmap |

### 8.3 Release gate and 90-day roadmap

```mermaid
flowchart LR
    subgraph DEV["Source and Local Gate"]
        S["Git main"] --> V["Version consistency"]
        V --> SAFE["Safety suite"]
        SAFE --> RT["Rust tests and clippy"]
        RT --> UIS["UI build and smoke harness"]
    end
    subgraph REL["Current Release Pipeline"]
        B["Build release binaries"] --> T["Deterministic tarball and SHA256SUMS"]
        T --> P["Cargo.lock SBOM and provenance JSON"]
        P --> SIG["ML-DSA-65 signature"]
        SIG --> VER["verify_release --require-signature"]
    end
    subgraph NEED["Required Before Public Stable"]
        PKG["Flatpak AppImage deb rpm and install smoke"]
        ATTEST["CycloneDX SBOM and attestation"]
        UPD["Signed update metadata and rollback"]
        A11Y["WCAG 2.2 AA audit and screen reader smoke"]
        OFF["Offline egress acceptance test"]
    end
    UIS --> B
    VER -.-> PKG
    VER -.-> ATTEST
    VER -.-> UPD
    VER -.-> A11Y
    VER -.-> OFF
```

| Window | Focus | Exit criteria |
|---|---|---|
| Days 0-30 | Launch hygiene, onboarding, truth pass | README/docs split and path scrub; first-run Start surface; two templates and sample workspace; error catalog; baseline benchmarks; no unverified README claim; offline acceptance test exists |
| Days 31-60 | Distribution, accessibility, release engineering | Flatpak/AppImage/deb/rpm/tarball built in CI; clean-VM install/upgrade; UI built in release workflow; CycloneDX SBOM; attestation added; accessibility fixes and Orca/keyboard script; high-contrast/light/reduced-motion; crash consent design |
| Days 61-90 | Commercial readiness, community, pilots | Privacy/terms/DPA/support pages; third-party notices and Qt compliance; Code of Conduct and DCO; security advisories/CVD process; design-partner pilots; security and benchmark pages; public beta with no open launch-gate item |

Permanent release gates: clean git tree, version tuple match, safety + Rust tests + clippy + UI smoke with raw receipts, UI built and packaged, reproducible build match, signature verification, SBOM, install smoke on supported distros, no unregistered egress, no license-policy violation, changelog and migration notes updated. Quarterly gates: accessibility audit, license/notice refresh, dependency and security review, restore/rollback drill, benchmark refresh, docs link check.

## 9. Verification Receipts and Residual Risk Register

### 9.1 Commands executed in this session

The following verification was run on CPU-only hardware (4 cores / 8 threads, no discrete GPU) with `-j 2` / `--test-threads 1` discipline where applicable. Raw receipts are retained in the local CI receipt archive for this session; this monograph records the observed outcomes honestly.

| Check | Result | Notes |
|---|---|---|
| `python3 -m unittest discover -s tests/safety -v` | **PASS, 23 tests** | MCP bridge policy, autoconfig consent/pinning, backup/verify/restore; run again after final edits |
| `cargo test -p wright-kerneld unbounded_root_tests -- --test-threads 1` | **PASS, 3 tests** | Kernel rejection of unbounded workspace roots |
| `cmake --build <wright-build>/cmake --target wright-ui -j 2` | **PASS** | Incremental build after sanitizer and smoke fixture changes |
| `wright-ui --smoke-test` (offscreen, autoconfig disabled) | **Functional gates PASS; F6 memory gate FAIL** | F1-F23, H3, H5 all PASS including F12-M17 HTML sanitizer gate (`AirGap(26 blocked)` versus `AirGap(1 blocked)` on the pre-sanitizer HEAD binary). Hardened binary `wright-ui VmRSS: 168.539 MiB` (first run) and `168.352 MiB` (second run); HEAD-only comparison binary built from the same tree without the sanitizer changes measured `169.137 MiB`. Both exceed the unchanged 160 MiB ceiling. |
| `bash -n scripts/ci_gate.sh` and shellcheck | **PASS** | New safety stage syntax clean |
| Live MCP bridge verification | **PASS** | Readonly read allowed, mutation blocked, shell blocked, root escape blocked, session-mint blocked, `rm` blocked, denial receipt written; home-cwd startup refused pre-selection read and non-allowlisted root; `wright_set_workspace` selected allowlisted root locally with `kernel_root_updated=false` |

The F6 RSS failure is not hidden or waived: the threshold was not edited. It is recorded as a release-gate failure until the cause is identified and either fixed or re-baselined with explicit approval and receipts. The functional smoke gates demonstrate that the UI loads, exercises interactions, renders all eight native surfaces, and passes the new active-content assertions.

### 9.2 Evidence integrity notes

- Safety tests are deterministic, stdlib-only, and use temporary directories; they do not read real agent configurations, credentials, or user secrets.
- Autoconfig tests mock CLI discovery and execution; they never run real agent CLIs.
- Backup tests create synthetic files and SQLite databases in temporary directories, including secret-like filenames that must be excluded.
- No numerical tolerance, memory threshold, or security test assertion was weakened to manufacture a passing exit code.
- The UI smoke fixture was extended to prove the sanitizer removes active content; if the sanitizer regressed, F12-M17 would fail before reaching F6.

### 9.3 Residual risk register

| Risk | Severity | Status | Required follow-up |
|---|---|---|---|
| User-facing task/project model absent | High product risk | Open | Implement P0-3 with offline storage, views, export, keyboard-only path |
| Wiki links, backlinks, unified search, importers absent | High product risk | Open | Implement P0-1, P0-2, P0-4, P0-6 with 1,000-object export/import fixture and latency receipts |
| No live collaboration/conflict UI | High for teams | Open | CRDT or operation-log design, permission enforcement, offline merge UX, audit receipts |
| Hosted identity, tenant isolation, org RBAC, SSO/SCIM absent | High for account launch | Open | Build P0 account controls from dossier 02 with automated authorization matrix and BOLA/BFLA tests |
| Agent command policy is not an OS network sandbox | High for hostile prompts | Partial | Add network namespace/seccomp confinement and default-deny egress for spawned commands; extend canary tests |
| Regex HTML sanitizer lacks full parser guarantees | Medium | Partial | Replace with allowlist HTML parser or plain-text rendering with CSP-style tests; fuzz entity encodings |
| MCP autoconfig CLI resolution depends on PATH | Medium | Partial | Verify expected binary paths/hashes, pin CLI locations, add fake-PATH shim test |
| No live cgroup/rlimit containment for jobs | High reliability risk | Open | Wire cgroup v2/rlimit limits to admission and record peak RSS/CPU in job receipts |
| No fault-injection/ENOSPC test suite | High reliability risk | Open | Phase-boundary SIGKILL/EIO/ENOSPC suite for CRUD, trash, sealed commit, audit append |
| No scheduled backups/retention policy | Medium data risk | Partial | Add documented retention, scheduled operator runbook, restore drill receipts, off-host witness checkpoint procedure |
| No signed update metadata/rollback channel | High supply-chain risk | Open | TUF-style signed metadata, staged rollout, atomic A/B update with health-gate rollback test |
| OS packaging absent; release workflow may not build UI | High distribution risk | Open | Build UI in release workflow; Flatpak/AppImage/deb/rpm/tarball; clean-VM install smoke |
| WCAG 2.2 AA not audited; light/high-contrast themes missing | High accessibility risk | Open | Publish accessibility matrix; run keyboard/Orca/contrast/scaling/target-size gates |
| F6 UI RSS gate failing | Medium quality risk | Open | Diagnose memory growth, optimize, or obtain explicit threshold re-baseline approval with benchmark receipts |

## 10. Roadmap and Recommendations

### 10.1 Priority order

1. **Make the local workspace complete (P0 product):** unified local object model with stable IDs, Markdown knowledge layer with wiki links/backlinks/tags, task/project objects with list/board/calendar views, unified search over notes/tasks/files/code/PDFs, and import/export with an integrity manifest. Acceptance is measured, not asserted: 1,000-object round-trip preserves at least 99% of links; 10k-note/50k-file search p95 targets; keyboard-only creation and editing pass.
2. **Make AI grounded and bounded (P0 trust):** workspace retrieval with file/line/page citations, visible per-session cost and token meter, per-action approvals for writes/shell/network, local-only mode with zero external requests, and pre-send preview/redaction for cloud providers.
3. **Make the account tier real (P0 account launch):** tenant-isolated schema, Argon2id authentication with breached-password screening, TOTP and multiple WebAuthn passkeys, hashed recovery codes, server-side session inventory and revocation, org roles with capability matrix and last-owner protection, hashed scoped API tokens, exportable hash-chained audit log, and privacy export/deletion with cascade. Add BOLA/BFLA negative tests and per-route authorization coverage to CI before any hosted beta.
4. **Make endurance boring (P1 reliability):** fault-injection crash/ENOSPC suite, cgroup/rlimit job containment, restore/rotation drills, off-host signed audit checkpoints, conflict objects and 3-way merge UX, watcher-overflow full-rescan fallback, diagnostic bundle with redaction preview, and sealed-index rebuild without touching sealed journals.
5. **Make distribution trustworthy (P1 release):** build both binaries in the release workflow, CycloneDX/SPDX SBOM, provenance attestation and published verification keys, signed update metadata with rollback, OS packages and clean-VM install smoke, and an auto-generated egress inventory with a CI offline acceptance suite.
6. **Make it usable by everyone (P1/P2 UX):** guided onboarding and templates, error catalog, searchable shortcut reference, WCAG 2.2 AA conformance with high-contrast/light themes and reduced motion, benchmark page with raw receipts, plugin permission/consent UI with signed manifests, optional encrypted sync with client-held keys, and SSO/SCIM as P1 enterprise work.

### 10.2 Near-term engineering backlog (next 30 days)

| Workstream | Concrete deliverable | Proof required |
|---|---|---|
| Local object model | Notes/tasks/projects store, stable IDs, backlinks, tags, outline, properties | 1,000-object export/import link-preservation test; 10k-note p95 search receipt |
| Unified search | Index across notes, tasks, files, code symbols, PDF text; palette integration | p95 latency receipts at 10k notes/50k files; permission-respecting query tests |
| Importers/exporters | Obsidian vault, Notion Markdown/HTML/CSV, Linear/Jira CSV, GitHub issues; full manifest export | Fixture matrix with loss report; idempotent re-import test |
| Grounded AI | Workspace retrieval with citations, approval gate for writes/shell/network, cost meter, local-only switch | Citation fixture tests; zero-egress local-only receipt; approval audit entries |
| Command confinement | OS sandbox (network namespace, seccomp, rlimits) for agent/CI/job spawns | Canary listener receives zero connections; memory-bomb capped; timeout group-kill receipt |
| Release pipeline | UI built in release workflow, SBOM in CycloneDX/SPDX, attestation, signed update metadata | Reproducible build match; signature verify; rollback drill receipt |
| Packaging | Flatpak, AppImage, deb/rpm, tarball; desktop-file/AppStream validation | Clean-VM install/launch/edit/save/uninstall receipts on supported distros |
| Accessibility | WCAG 2.2 AA matrix, keyboard-only and Orca smoke tests, light/high-contrast/reduced-motion themes | Recorded audit and remediation receipts |
| Docs and community | Split README, public docs site, Code of Conduct, DCO sign-off, SUPPORT, MAINTAINERS, third-party notices | CI link check, license policy check, docs review |

### 10.3 What Wright should deliberately not do

- Do not compete with ClickUp on the number of views or with Figma on multiplayer design canvas. Breadth without depth is the documented failure mode of all-in-one suites [D1].
- Do not add metered AI credits before giving users predictable BYOK/local pricing and a visible cost meter.
- Do not promise enterprise compliance (SOC 2, ISO 27001, SSO, SCIM, data residency) before the controls, tests, and evidence exist.
- Do not silently attach agents, read credentials, or send workspace content to a cloud provider. Consent, least privilege, and visible receipts are the product's trust moat.

## 11. References

### 11.1 Public product, market, and standards sources (accessed 2026-12-18)

- [R1] Wright MDE repository, README v4.1.0 and source files, local checkout.
- [R2] Notion, "Pricing": https://www.notion.com/pricing
- [R3] Notion Help, "Use Notion pages offline": https://www.notion.com/help/use-pages-offline
- [R4] Notion Help, "Export your content": https://www.notion.com/help/export-your-content
- [R5] Notion, "Notion 2.53: Offline mode" (2025-08-19): https://www.notion.com/releases/2025-08-19
- [R7] PCMag, "The Best Note-Taking Apps for 2026": https://me.pcmag.com/en/productivity/18143/the-best-note-taking-apps
- [R8] Coda, "Pricing": https://coda.io/pricing
- [R11] Obsidian, "Pricing": https://obsidian.md/pricing
- [R12] Obsidian Help, "Collaborate on a shared vault": https://obsidian.md/help/sync/collaborate
- [R13] Obsidian Help, "Syncing for teams": https://help.obsidian.md/teams/sync
- [R14] Google Workspace, "Pricing": https://workspace.google.com/pricing
- [R15] Linear, "Pricing": https://linear.app/pricing
- [R16] Linear Docs, "Exporting Data": https://linear.app/docs/exporting-data
- [R17] Linear Docs, "Importing guidance": https://linear.app/docs/import-issues
- [R18] ClickUp, "Pricing": https://clickup.com/pricing
- [R19] G2, "ClickUp Reviews": https://www.g2.com/products/clickup/reviews
- [R20] PCMag, "ClickUp Review" (2025-09-02): https://www.pcmag.com/reviews/clickup
- [R21] Asana, "Pricing": https://asana.com/pricing
- [R22] Slack, "Pricing": https://slack.com/pricing
- [R23] Figma, "Pricing": https://www.figma.com/pricing/
- [R24] Miro, "Pricing": https://miro.com/pricing/
- [R25] Airtable, "Pricing": https://airtable.com/pricing
- [R26] GitHub, "Pricing": https://github.com/pricing
- [R27] GitHub, "GitHub Copilot plans": https://github.com/features/copilot/plans
- [R28] Grok, "Plans and pricing": https://grok.com/pricing
- [R29] Cursor Docs, "Legacy Cursor plans": https://cursor.com/docs/account/pricing/legacy-cursor-plans
- [R30] JetBrains, "JetBrains AI plans and usage": https://www.jetbrains.com/help/ai-assistant/licensing-and-subscriptions.html
- [R31] OpenCode Docs, "Intro": https://opencode.ai/docs/
- [R32] Visual Studio Code, "FAQ": https://code.visualstudio.com/docs/supporting/FAQ
- [R33] Microsoft, "Visual Studio Code License": https://code.visualstudio.com/License
- [R34] VSCodium, "Repository README": https://github.com/VSCodium/vscodium
- [R35] Microsoft Learn, "Microsoft 365 suite features": https://learn.microsoft.com/en-us/office365/servicedescriptions/office-365-platform-service-description/office-365-suite-features
- [R38] Microsoft, "Microsoft 365 pricing and packaging updates" (2026): https://www.microsoft.com/en-us/licensing/news/2026-m365-packaging-pricing-updates
- [R39] GitLab, "Pricing": https://about.gitlab.com/pricing/
- [R40] Stack Overflow, "2025 Developer Survey - AI": https://survey.stackoverflow.co/2025/ai
- [R41] Microsoft WorkLab, "Work Trend Index Annual Report 2025": https://www.microsoft.com/en-us/worklab/work-trend-index/2025-the-year-the-frontier-firm-is-born
- [R42] Atlassian, "The State of Teams 2025": https://www.atlassian.com/blog/state-of-teams-2025
- [R43] Atlassian, "The AI Collaboration Index" (2025): https://www.atlassian.com/blog/wp-content/uploads/2025/09/atlassian-ai-collaboration-report-2025.pdf
- [R44] Okta, "Businesses at Work 2025": https://www.okta.com/blog/2025/03/businesses-at-work-2025
- [R45] Okta, "Businesses at Work 2026": https://www.okta.com/newsroom/articles/businesses-at-work-2026/
- [R46] W3C, "Web Content Accessibility Guidelines (WCAG) 2.2": https://www.w3.org/TR/WCAG22/
- [R47] GDPR, "Article 20 - Right to data portability": https://gdpr-info.eu/art-20-gdpr/
- [R48] SaaS Critique, "Linear Review (2026)": https://saascritique.com/reviews/linear/

### 11.2 Security, reliability, and release standards

- [OWASP-LLM] OWASP GenAI Security Project, "OWASP Top 10 for LLM Applications 2025": https://genai.owasp.org/llm-top-10/
- [MITRE-ATLAS] MITRE, "ATLAS - Adversarial Threat Landscape for Artificial-Intelligence Systems": https://atlas.mitre.org/
- [NIST-AI-RMF] NIST, "AI Risk Management Framework": https://www.nist.gov/itl/ai-risk-management-framework
- [NIST-63B] NIST SP 800-63B-4, "Digital Identity Guidelines: Authentication and Authenticator Management": https://pages.nist.gov/800-63-4/sp800-63b.html
- [W3C-WEBAUTHN] W3C, "Web Authentication Level 3": https://www.w3.org/TR/webauthn-3/
- [RFC-7636] RFC 7636, "Proof Key for Code Exchange by OAuth Public Clients": https://www.rfc-editor.org/rfc/rfc7636.html
- [RFC-7644] RFC 7644, "SCIM Protocol": https://www.rfc-editor.org/rfc/rfc7644.html
- [OWASP-ASVS] OWASP, "Application Security Verification Standard": https://owasp.org/www-project-application-security-verification-standard/
- [OWASP-AUTHZ] OWASP, "Authorization Cheat Sheet": https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- [OWASP-API10] OWASP, "API Security Top 10:2023": https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- [OWASP-CSP] OWASP, "Content Security Policy Cheat Sheet": https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- [SQLITE-WAL] SQLite, "Write-Ahead Logging": https://www.sqlite.org/wal.html
- [SQLITE-BACKUP] SQLite, "Online Backup API": https://www.sqlite.org/backup.html
- [TUF] The Update Framework Specification: https://theupdateframework.github.io/specification/latest/
- [SLSA] SLSA Specification v1.1: https://slsa.dev/spec/v1.1/
- [SIGSTORE] Sigstore Documentation: https://docs.sigstore.dev/
- [CYCLONEDX] CycloneDX, "Specification Overview": https://cyclonedx.org/specification/overview/
- [CISA-SBOM] CISA, "Software Bill of Materials": https://www.cisa.gov/sbom
- [CRA] European Commission, "Cyber Resilience Act": https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act
- [QT-LGPL] Qt, "Obligations of the GPL and LGPL": https://www.qt.io/licensing/open-source-lgpl-obligations
- [DCO] Developer Certificate of Origin 1.1: https://developercertificate.org/
- [COC] Contributor Covenant 2.1: https://www.contributor-covenant.org/version/2/1/code_of_conduct/
- [REPRODUCIBLE] Reproducible Builds Documentation: https://reproducible-builds.org/docs/
- [GH-PVR] GitHub Docs, "Privately reporting a security vulnerability": https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability

### 11.3 Internal research dossiers

- [D1] `docs/research/production-workspace-2026-12-18/01-user-needs-and-market.md`
- [D2] `docs/research/production-workspace-2026-12-18/02-accounts-rbac-security-privacy.md`
- [D3] `docs/research/production-workspace-2026-12-18/03-reliability-lifecycle-and-data-integrity.md`
- [D4] `docs/research/production-workspace-2026-12-18/04-ai-agent-data-poisoning-and-safety.md`
- [D5] `docs/research/production-workspace-2026-12-18/05-ux-packaging-release-positioning.md`
