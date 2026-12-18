---
title: "User Needs and Market Research: All-in-One Workspace Suites"
status: research-dossier
date: 2026-12-18
scope: "Evidence base for Wright MDE as an everyday all-in-one workspace suite"
---

# User Needs and Market Research: All-in-One Workspace Suites

Prepared for Wright MDE product definition. All public sources were accessed on **2026-12-18**; citations in brackets map to the References section. Prices are USD list prices observed on vendor pages that day and are volatile. Wright capability statements come from the local Wright MDE repository (README v4.1.0 and source inspection), not from a functional test.

## 0. Method and evidence limits

- **Sources used:** official pricing pages, help centers, and product documentation; large workplace and developer surveys (Stack Overflow 2025, Microsoft Work Trend Index 2025, Atlassian 2025, Okta 2025/2026); public review pages (PCMag, G2). Vendor-published surveys carry selection and framing bias and are treated as directional, not neutral.
- **Pricing volatility is real:** On 2026-12-18, `cursor.com/pricing` redirected to `grok.com/pricing` (Cursor as "Grok Build" inside The X Subscription, legacy plans documented) [R28][R29], and Coda's help center states Coda became Superhuman Docs on 2026-07-08 [R9]. Point-in-time pricing is recorded; buying decisions must re-check the live page.
- **Not verified:** Private user interviews, churn databases, internal product analytics, and non-public enterprise contracts. Statements about customer pain rely on public reviews and survey aggregates; anecdotal review themes are labeled as such.
- **Wright MDE evidence tier:** Capabilities below are **observed in repository source/README** (e.g., `ui/src/wright_surfaces.hpp`, `ui/src/kernel_client.hpp`, `README.md`); absence of a capability means it was not found in README or UI source inspection, not a proof that no hidden RPC exists.

## 1. Executive summary: 14 evidence-backed user needs

1. **One searchable place for work.** Teams face fragmented information across many tools; Atlassian's survey of 12,000 knowledge workers and 200 executives found difficulty finding information is the top barrier to speed and roughly a quarter of the workweek goes to searching, while 43% say easier information access would let them work faster [R42]. Okta's identity data put the average customer at 101 apps in 2025 [R44]. Microsoft telemetry reported workers interrupted about every two minutes (275 times a day) and 48% saying work feels chaotic and fragmented [R41].
2. **Fast, responsive workspaces at scale.** Performance is a primary switching trigger: Notion is repeatedly described as sluggish and weak with large databases [R7], and ClickUp's most common G2 complaints include slow workspace performance (811 mentions) and too many features (646) alongside a steep learning curve (833) [R19]. Linear's speed and keyboard-first design are its most-cited strengths [R15][R48].
3. **Real-time collaboration that is actually real-time.** Collaborative blocks, live cursors, comments, and shared databases are baseline expectations in Notion [R2], Google Workspace [R14], and Figma [R23]. Obsidian explicitly does not support live co-editing on the same file and requires all collaborators to hold Sync subscriptions, capped at 20 people with no fine-grained permissions [R12][R13].
4. **Offline and local-first that works beyond a demo.** Notion shipped offline mode only in August 2025; it is unavailable in browsers, downloads pages per device, captures only the first 50 rows of a database's first view, and disables embeds, AI blocks, forms, and buttons offline [R3][R5][R6]. Obsidian's local plain-text vault and offline design remain a core reason users choose it [R11].
5. **AI that is grounded, permissioned, and predictably priced.** Developers use AI heavily (84% using or planning to use it; 51% of professional developers daily) but 46% distrust output accuracy versus 33% who trust it, and 87% are concerned about agent accuracy and 81% about data security/privacy [R40]. Atlassian reports 74% of workers are held back because AI is not connected to the right data, and 96% of leaders say AI has not yet delivered meaningful ROI [R43]. Nearly every vendor now meters AI through credits, requests, or usage pools (Notion credits, Coda/Superhuman credits, ClickUp credits, Asana per-request fees, Linear usage-based agents, GitLab credits, GitHub Copilot credits, JetBrains AI credits, Figma/Miro credits) [R2][R10][R15][R18][R21][R23][R24][R27][R30][R39].
6. **Tasks and structured work objects inside the same workspace as documents.** Notion ties pages to databases with subtasks, dependencies, views, and charts [R2]; Coda ties docs to tables, formulas, and automations [R8]; ClickUp and Asana sell docs plus tasks plus views [R18][R21]. Standalone docs or standalone code editors force context switching between the note, the task, and the change.
7. **Developer-grade code workflow without leaving the suite.** Developers expect editor, language intelligence, terminal, Git, debugger, and AI agents in one loop; VS Code, JetBrains, Cursor/Grok Build, and OpenCode each compete on that loop [R28][R30][R31][R32]. OpenCode is open source and supports terminal, desktop, and web entry points with BYO providers, plugins, and MCP [R31].
8. **Portability and open formats as a condition of trust.** Notion exports HTML/Markdown/CSV but says a full workspace export can take up to 30 hours and cannot be re-uploaded to instantly recreate the workspace [R4]. Linear exports issue CSVs but with fixed fields and expiring links [R16]. Obsidian's plain `.md` files can be synced by Git or any folder-sync service [R13]. GDPR Article 20 establishes a right to receive data in a structured, commonly used, machine-readable format [R47].
9. **Enterprise identity, audit, and governance without a separate universe.** Buyers expect SAML/SSO, SCIM, audit logs, data residency, retention, and DLP controls. These sit on top tiers: Notion Enterprise adds ZDR, SCIM, audit logs, and SIEM/DLP connections [R2]; GitLab offers self-managed and Dedicated deployments with isolation and BYOK [R39]; Asana explicitly says it does not plan to offer an internally hosted version [R21]. Okta's 2026 report found 91% of organizations already use AI agents but only 10% have a well-developed strategy to manage them, and 58% cite AI governance as their top agent security concern [R45].
10. **Extensibility through APIs, webhooks, automation, plugins, and MCP.** MCP has moved from novelty to table stakes: 34.4% of surveyed agent users report using MCP servers [R40], and Notion, ClickUp, Linear, Miro, Figma, and GitLab all advertise MCP integrations [R2][R15][R18][R23][R24][R39]. Closed extension ecosystems also create lock-in: VS Code's Marketplace terms limit extensions to Microsoft products, which is why VSCodium uses Open VSX [R34].
11. **Cross-device continuity, including mobile and web.** Notion, Slack, Google Workspace, Linear, ClickUp, and GitLab all provide mobile or web access [R2][R14][R15][R18][R22][R39]. Teams that work away from a desk expect capture, comments, and approvals on a phone even if heavy editing stays on desktop.
12. **Low onboarding friction and sensible defaults.** The failure mode of all-in-one tools is feature density: ClickUp reviews consistently cite a steep learning curve, time-consuming setup, and cluttered screens [R19][R20]; Notion is described as overly complex for simple note-taking [R7]. A blank canvas plus infinite options is a churn risk for small teams.
13. **Human-in-the-loop agent control.** Among agent users, 70% say agents reduced time on specific tasks and 69% say they increased productivity, but only 17% say agents improved team collaboration, and 52% either do not use agents or stick to autocomplete [R40]. Trust grows through scoped permissions, explicit approval, receipts, and rollback — not through autonomous writes by default.
14. **Accessibility and keyboard craft.** WCAG 2.2 is the current W3C Recommendation for accessible software [R46]; keyboard-first operation is a named strength of Linear and a core expectation of power users and developers [R15]. Accessibility is both a compliance requirement for public-sector/enterprise buyers and a usability quality signal.

## 2. Market and product landscape

### 2.1 Knowledge, documents, and task suites

| Product | Wins on | Common complaints / switching triggers | Pricing and AI gating (observed 2026-12-18) | Offline limits | Portability / lock-in |
|---|---|---|---|---|---|
| **Notion** | Flexible docs/wiki, linked databases, templates, large community, Notion Agent and Enterprise Search [R2] | Sluggish with large databases, complexity for simple notes, offline is partial [R3][R7]; blank-canvas setup effort | Free; Plus $10; Business $20 per seat/mo displayed; AI is trial on Free/Plus, credits (1,500 standard + 500 select/seat/mo) on Business, ZDR only on Enterprise [R2] | Desktop/mobile apps only; per-page downloads; paid auto-download of recents/favorites; first 50 rows of a database; some blocks fail offline [R3] | HTML/Markdown/CSV exports; full export slow and not re-importable; comments included in HTML export [R4] |
| **Coda (now Superhuman Docs)** | Maker billing (editors/viewers free), relational docs, formulas, packs, automations [R8] | Rebrand and bundle transition; AI credits paused during Docs AI beta; automatic promotion of editors to billable Doc Makers [R9][R10] | `coda.io/pricing` displayed $10 Pro and $30 Team per Doc Maker; help center states Coda became Superhuman Docs 2026-07-08 and prior plans/pricing remain unless joining the bundle [R8][R9] | Web-first; no full offline mode verified in reviewed sources | Plan migration and pricing tied to Superhuman bundle; verify export fidelity before migrating [R9] |
| **Obsidian** | Local plain-text Markdown vault, speed, plugin ecosystem, Canvas, no sign-up and no telemetry [R11] | Collaboration is limited: shared vault requires Sync for every collaborator, max 20 users, no live co-editing, no fine-grained permissions [R12][R13] | Free; Sync $4–$5/user/mo; Publish $8–$10/site/mo; Commercial $50/user/yr optional; no AI offering listed on pricing page [R11] | Designed to work offline; sync merges after reconnect [R11] | Best-in-class: raw `.md` files plus attachments in a local folder; can use Git or third-party folder sync [R13] |
| **Microsoft Loop + OneNote** | Loop components sync live across Teams, Outlook, Word, OneNote; OneNote adds ink, notebooks, and search [R35][R36][R37] | Two overlapping apps (Loop for shared components, OneNote for notebooks/ink); Loop components in OneNote require a commercial Microsoft 365 subscription; value is concentrated inside Microsoft 365 tenants [R35][R37] | No standalone Loop price; bundled in Microsoft 365. Teams-inclusive Business Basic $7 and Standard $14 per user/mo after 2026-07-01 update [R38] | Microsoft 365 apps have offline modes; Loop pages/components are cloud-first [R35] | Export via Microsoft 365/OneDrive; Loop component ownership lives in OneDrive/SharePoint; switching cost rises with tenant integrations [R35] |
| **Google Workspace** | Docs/Sheets/Slides/Drive/Meet/Chat/Calendar bundle; real-time collaboration; Gemini across apps from Standard tier [R14] | Cloud-only dependence; AI capabilities uneven across tiers (Starter gets Gemini in Gmail but not Docs/Sheets/Drive/Meet); per-user subscription compounds | Starter $7, Standard $14, Plus $22 per user/mo; Enterprise custom; Gemini AI Expanded Access is a separate add-on [R14] | Cloud-first SaaS; pricing page makes no local-first claim [R14] | Takeout/Drive export by product; Google-native formats need conversion for Office interoperability |

### 2.2 Project, task, and work-management suites

| Product | Wins on | Common complaints / switching triggers | Pricing and AI gating (observed) | Offline / mobile | Portability |
|---|---|---|---|---|---|
| **ClickUp** | Breadth at price: tasks, docs, whiteboards, chat, dashboards, goals, automations, AI [R18] | Steep learning curve, slow large workspaces, too many features, cluttered screens, notification overload [R19][R20] | Free (60 MB storage); Core $9 (annual; $12 monthly); Business $17 (annual; $25 monthly); Max $100; AI credits pooled on paid tiers [R18] | Cloud-first SaaS with mobile apps | View exports gated to paid tiers; public API and MCP rate-limited by plan [R18] |
| **Asana** | Cross-team goals, portfolios, timelines, reporting, resource management, 100k+ orgs [R21] | Heavy for small teams; security/compliance and reporting add-ons; no self-hosted option [R21] | Pricing cards did not render USD seat prices on 2026-12-18; AI is metered: $0.50/request prepaid or $0.60 pay-as-you-go on top of seat plans [R21] | Mobile apps; cloud-only, no on-prem planned [R21] | CSV/PDF export; organization exports and compliance tooling gated [R21] |
| **Linear** | Speed, keyboard-first UX, clean opinionated issue model tied to GitHub/GitLab/Slack, agents and MCP [R15][R48] | Free capped at 250 issues/2 teams; limited customization vs Jira; thin reporting; private teams/guests/Insights require Business; Enterprise-only SAML/SCIM/audit log [R15][R48] | Free; Basic $10; Business $16 per user/mo annual; Enterprise custom; cloud coding agent and AI usage-based; MCP access on all plans [R15] | No offline mode documented in Linear pricing or export docs reviewed [R15][R16] | Workspace CSV export with fixed fields and 12-hour link; importers from Jira, GitHub, Asana, Shortcut, Trello, CSV [R16][R17] |

### 2.3 Coding environments and code hosts

| Product | Wins on | Common complaints / switching triggers | Pricing and AI gating (observed) | Offline / lock-in notes |
|---|---|---|---|---|
| **VS Code** | Huge extension universe, language support, remote dev, Copilot integration [R27][R32] | Telemetry defaults and separate proprietary product license; Marketplace-only extensions fragment forks [R32][R33][R34] | Free editor; Copilot Free, Pro $10, Pro+ $39, Max $100 per user/mo with credit pools [R26][R27] | Desktop runs offline; telemetry can be set `off`, but extensions have their own telemetry; VSCodium strips telemetry but loses Marketplace-only extensions [R32][R34] |
| **JetBrains IDEs** | Deep language refactoring, database/debug tooling, AI embedded in IDE | Subscription cost; AI gated by credits and cloud models; heavier resource footprint | AI Free (3 credits/30 days), AI Pro $10/10 credits, AI Ultimate $30/35 credits per 30 days for individuals; organizations pay double; 1 credit = $1 of AI use [R30] | Local IDE works offline; AI cloud features require connectivity [R30] |
| **Cursor (now sold as Grok Build)** | Agent-first fork, tab completion, multi-model choice, cloud agents | Pricing/packaging churn: legacy Pro $20 only for existing subscribers; new plans Free/Plus $8/Premium $30/Super $100/Ultra $200; third-party models billed separately [R28][R29] | Metred usage pools shared with Grok/X; legacy plans retained [R28][R29] | Proprietary cloud agent; lock-in risk shown by rename/redirect and subscription unification [R28] |
| **OpenCode** | Open-source coding agent; terminal, desktop, and web entry; BYO LLM providers; plugins, commands, MCP; optional $10/mo model plan [R31] | Requires own provider setup or paid model pass; younger ecosystem than VS Code [R31] | Software is open source; OpenCode Go $10/mo model subscription optional; provider costs vary [R31] | Runs locally; naturally compatible with air-gapped/posture choice [R31] |
| **GitHub** | Code hosting network, Actions, Issues/Projects, Copilot, Marketplace, Mobile [R26][R27] | Copilot and Advanced Security cost stack up; cloud-hosted by default; enterprise controls and data residency on higher tiers [R26] | Free; Team $4; Enterprise $21/user/mo including Copilot; Copilot Pro $10 / Pro+ $39 / Max $100 [R26][R27] | Cloud service; desktop/Git clients can work offline but Issues/PRs require network |
| **GitLab** | Single DevSecOps platform with issues, wikis, CI/CD, security scanning; self-managed and Dedicated isolation options [R39] | Free private groups capped at 5 users on GitLab.com; Premium $29/user/mo; Ultimate custom; AI is credit-based at $1/credit [R39] | Self-managed free/paid; Dedicated single-tenant with BYOK; included AI credits promotional [R39] | Self-managed supports air-gapped/private deployment; SaaS requires connectivity [R39] |

### 2.4 Communication, design, and data platforms

| Product | Wins on | Common complaints / switching triggers | Pricing and AI gating (observed) | Offline / portability |
|---|---|---|---|---|
| **Slack** | Channels, Huddles, Slack Connect, Canvas, Lists, 2,600+ apps, AI summaries [R22] | Free plan capped at 90-day history; AI assistant limits by tier; per-active-user billing; cost scales steeply at Business+/Enterprise+ [R22] | Free; Pro $7.25/user/mo annual ($8.75 monthly); Business+ $15 annual ($18 monthly); Enterprise+ custom; Slackbot 15 messages/user/week on Business+ [R22] | Cloud-first; mobile and web; admin exports on paid tiers [R22] |
| **Microsoft Teams** | Bundled with Microsoft 365, meetings/chat/Office/OneDrive, Loop components [R35][R38] | Price increases took effect 2026-07-01; value concentrated inside Microsoft 365 tenants [R35][R38] | Included in Microsoft 365 Business Basic $7 / Standard $14 / Premium $22 per user/mo (after July 2026 update) [R38] | Offline Office apps exist for documents; Teams collaboration is cloud-first |
| **Figma** | Real-time multiplayer design, FigJam, Slides, Dev Mode handoff, libraries, plugins, MCP [R23] | Per-seat costs; AI credits per seat; full seat required for editing; browser/cloud-first; viewers free but editing is paid [R23] | Professional Full $16, Dev $12, Collab $3 per seat/mo; Organization $55/$25/$5; Enterprise $90/$35/$5; AI credits 3,000/mo for Full on Pro; MCP tool-call caps [R23] | No general offline editing; Figma Slides advertises offline presentations only [R23] |
| **Miro** | Visual collaboration canvas, templates, two-way integrations, AI workflows, MCP [R24] | Member seats; AI credits can run out and do not roll over; free limited to 3 editable boards; SSO and audit logs only from Business/Enterprise [R24] | Free; Starter $8/member/mo annual; Business $20; Enterprise custom from 30 members; 25/50 AI credits per member/mo; MCP calls/day capped [R24] | Cloud canvas; mobile apps; board backup on paid plans [R24] |
| **Airtable** | Relational no-code database, interfaces, automations, portals, AI agents [R25] | Per-editor pricing; record/attachment limits; Business at $45/user/mo annual; heavy usage hits caps [R25] | Free; Team $20/user/mo annual; Business $45/user/mo annual; Enterprise Scale custom; charges only edit-permission users, viewers free [R25] | Cloud-first; mobile apps; API and CSV export; hitting limits stops new records but does not delete data [R25] |

### 2.5 Cross-cutting market observations

- **AI is universally included but rarely unlimited.** Across docs, tasks, code, design, and whiteboards, vendors monetize AI through credits, requests, or higher tiers. The user-visible consequence is budget anxiety and unpredictable marginal cost. Notion gates full agents to Business [R2]; ClickUp pools credits per seat [R18]; Asana charges $0.50–$0.60 per AI request [R21]; GitHub Copilot has four credit tiers [R27]; GitLab prices credits at $1 each [R39]; Figma and Miro cap monthly credits [R23][R24].
- **Enterprise controls remain a top-tier upsell.** SSO/SAML, SCIM, audit logs, private teams, data residency, and zero data retention consistently appear on Business/Enterprise/Ultimate tiers [R2][R15][R24][R39]. Small teams are often forced to pay enterprise prices to get basic security.
- **Offline is partial everywhere except Obsidian and local tools.** Notion's 2025 offline release was widely covered as long-awaited "finally" news [R5][R6]; its feature is per-page and per-device [R3]. Obsidian remains the reference for local-first note ownership [R11][R13].
- **MCP is now baseline.** Notion, ClickUp, Linear, Miro, Figma, GitHub, and GitLab each document MCP or agent integrations [R2][R15][R18][R23][R24][R26][R39]. A workspace without MCP looks closed to agent-native users.
- **Consolidation is a promise, not a guarantee.** ClickUp markets "one platform to replace them all" but G2 themes show the complexity cost of breadth [R18][R19]. Buyers want fewer tools without losing depth in their primary workflow.
- **Open source is a trust differentiator.** Obsidian emphasizes no sign-up, no telemetry, local files [R11]; OpenCode is open source with local-first coding agents [R31]; VSCodium exists specifically for telemetry-free MIT binaries [R34]; GitLab self-managed provides data control [R39].

## 3. Personas and jobs-to-be-done

| Persona | Top jobs | Must-have workflow | Deal-breakers | Willingness-to-pay indicators (sourced anchors) |
|---|---|---|---|---|
| **Solo developer / power user** | Capture notes, write code, run terminal and agents, track tasks, keep devices synced, search everything; avoid context switching | Keyboard-first editing and command palette; local files; offline; syntax/LSP; Git; MCP/BYO model; fast startup | Cloud-only; per-seat pricing for one person; AI credit exhaustion; telemetry; no mobile capture; slow large-repo performance | Pays for utility but expects generous free tier: Copilot Pro $10 [R27], JetBrains AI Pro $10 [R30], Linear Basic $10 [R15], Obsidian Sync $4 [R11], OpenCode Go $10 [R31]; 84% use/plan AI tools [R40] |
| **Small startup team (5–30)** | Shared docs and wiki, issue tracking, lightweight chat, code reviews, onboarding, single login and search | Real-time co-editing, comments, guests, templates, search, task views, audit-free simplicity, predictable per-seat cost | Paying for viewers/editors who only read; admin setup burden; tool sprawl; painful migration; per-feature add-ons; AI cost surprises | Notion Plus $10 / Business $20 [R2]; Linear Basic $10 / Business $16 [R15]; Slack Pro $7.25 [R22]; Google Workspace Starter $7 [R14]; ClickUp Core $9 / Business $17 [R18] |
| **Product / ops manager** | Roadmaps, specs, intake forms, dashboards, resource tracking, queries over work data, automations | Structured views (list/board/timeline/calendar), custom properties, dependencies, dashboards, permissions, integrations | Rigid data model; slow large tables; shallow reporting; AI not connected to workspace data; inability to export analysis | ClickUp Business $17 [R18]; Linear Business $16 [R15]; Airtable Team $20 / Business $45 [R25]; Asana AI requests $0.50–$0.60 each [R21]; 74% say disconnected data blocks AI [R43] |
| **Designer / creative** | Design files, whiteboards, critique comments, presentations, feedback, asset handoff, video/audio editing | Real-time multiplayer canvas, presence/comments, version history, libraries, dev handoff, export formats | Lag or offline failure during review; per-seat cost for stakeholders; weak file/asset support; no comments/versioning | Figma Professional Full $16, Dev $12, Collab $3 [R23]; Miro Starter $8 / Business $20 [R24]; Obsidian Publish $8 [R11]; AI credits capped [R23][R24] |
| **Researcher / writer** | Long-form writing, note linking, source/PDF annotation, citations, offline drafting, publishing, privacy | Local-first Markdown, backlinks/graph or tags, full-text search, PDF annotations, version history, export/publish | Lock-in; offline gaps; AI output without citations; subscription-only storage; weak PDF/annotation workflow | Obsidian free + Sync $4 / Publish $8 [R11]; Notion Plus $10 [R2]; Google Workspace Standard $14 with Gemini Notebook [R14]; 25% of workweek lost searching [R42] |
| **Enterprise IT / security admin** | Identity lifecycle, access control, audit, DLP, data residency, procurement, agent governance, incident response | SAML/SSO, SCIM, audit export, RBAC/least privilege, retention/legal hold, private/self-hosted option, AI governance and spend caps | No SSO/audit on reachable tiers; unclear AI data retention; unmanageable agents; no eDiscovery/DLP; cloud-only when data residency requires otherwise | Google Workspace Plus $22 [R14]; Slack Business+ $15 / Enterprise+ custom [R22]; GitHub Enterprise $21 [R26]; GitLab Premium $29 [R39]; Linear Enterprise (custom); Okta: 91% use agents, only 10% mature governance [R45] |

### 3.1 Persona synthesis for Wright MDE

- **Solo developer/power user** is Wright's most natural beachhead: something is already closer to the workflow than Notion or Asana, and local-first trust aligns with this persona's deal-breakers. The missing must-haves are note linking, mobile capture, and low-friction sync.
- **Small startup team** requires collaboration and admin basics before it will move a shared workspace from Notion/Linear/Slack. This is a P0/P1 adoption gate, not a later refinement.
- **Product/ops manager** needs structured objects, views, and dashboards; Wright currently lacks a general task/project layer. Without it, Wright cannot replace Notion+Linear for this persona.
- **Designer/creative** is underserved by document suites and already has Figma/Miro; Wright's Creative Studio and CAD are a differentiator for video/3D-adjacent workflows, not a replacement for multiplayer UI design.
- **Researcher/writer** values the same local-first property as engineers but needs backlinks, citations, PDF annotation, and publishing. Markdown preview exists; knowledge linking and citation tooling do not.
- **Enterprise IT/security admin** is where Wright's audit chain, RBAC, and post-quantum posture can be a genuine differentiator, but enterprise buyers still require standard SSO/SCIM, audit export, retention, and accessible compliance evidence.

## 4. Feature expectation matrix: needs vs Wright MDE

Legend: **M** = must-have for an everyday all-in-one workspace; **D** = differentiator; **N** = nice-to-have. Wright capability column is grounded in repository README/source inspection [R1]; gaps are relative to the public market baseline above.

| # | Need | Class | Current Wright MDE capability (observed) | Gap / expectation |
|---|---|---|---|---|
| 1 | Code editor with syntax, multi-cursor, search/replace | M | Qt6 editor surfaces, multi-cursor editing, workspace search/replace, keymaps [R1] | No extension marketplace; language coverage depends on LSP servers; verify parity with VS Code on large files |
| 2 | Language intelligence (LSP, diagnostics) | M | `lsp_mux` stdio LSP multiplexer and code intelligence; tree-sitter arena [R1] | Server discovery/install UX and per-language onboarding not documented |
| 3 | Terminal, PTY jobs, debugger | M | VT100 terminal grid, PTY supervisor, GDB/MI3 debugger, Git workbench [R1] | Mobile/web terminal access absent; remote-dev parity unverified |
| 4 | Git/VCS and review | M | WrightVCS, Git import/export bridge, blame, snapshots, merges, signed artifact heads [R1] | No verified native GitHub/GitLab PR review, code owners, or branch protection integration |
| 5 | Markdown notes editor with preview | M | Markdown surface with source/split/preview, GitHub Markdown dialect, local-link safe browser that blocks external refs [R1] | No wiki links `[[...]]`, backlinks, transclusion, note properties/frontmatter UI, or per-block embeds; blocked remote images may surprise writers |
| 6 | File and format coverage | M | Code, Markdown, HTML sandbox, PDF, image, SVG, JSON/TOML/CSV, ELF64, 3D mesh [R1] | Office formats (docx/xlsx/pptx) and editable spreadsheet grid are not listed; verify CSV edit vs view |
| 7 | Unified search across all work | M | Workspace file search panel with regex/case sensitivity and staged replace; AST/semantic graph for code [R1] | No unified search over notes, tasks, documents, conversations, and agents; no documented persistent index across workspaces |
| 8 | Task/project tracking (lists, boards, calendar, assignments) | M | Not found in README or UI source scan; CI/CD DAG, swarm tasks, and scheduled tasks exist for engineering jobs [R1] | Largest all-in-one gap: no general task objects, Kanban/list/calendar views, comments, or notifications |
| 9 | Structured databases/tables and views | N | CSV surface; SQLite capability database internally [R1] | No user-facing relational tables, views, relations, rollups, forms, or dashboards |
| 10 | Real-time collaboration: presence, cursors, comments, mentions | M | RBAC principals, audit chain, federation/PQ mesh, offline `sync_mesh` delta journal [R1] | No live co-editing, presence, comments, mentions, shared-link/guest access, or conflict-resolution UI verified |
| 11 | AI chat, BYO provider, local models | M | Agents panel with OpenAI/Anthropic/Gemini/OpenRouter/Groq/DeepSeek/xAI/Mistral/Ollama/llama-server/custom; scrypt+AES-256-GCM vault; OpenCode ACP panel [R1] | No documented workspace-grounded retrieval with citations across notes/PDFs/tasks; no user-facing token/cost budget visible in README |
| 12 | Agent permissions, approval, audit | D | Tiered RBAC, deny-by-default, keyed BLAKE3 audit chain, OpenCode permission request queue, fail-closed gates [R1] | No documented user-facing policy editor for file-write budgets, network egress per task, or agent spending caps |
| 13 | MCP / extensibility | D | 284-tool stdio MCP bridge (271 kernel RPC allowlist + aliases); Mega-Swarm; plugin workers in synthesis [R1] | MCP exposes Wright to agents; no third-party UI extension SDK or plugin marketplace for users |
| 14 | Offline / local-first | D | Air-gapped default posture; local confining daemon; no cloud dependency for load-bearing features [R1] | Consumer-grade multi-device sync UX unverified; no mobile/web offline client; sync mesh requires peered nodes |
| 15 | Performance and resource discipline | D | Sealed memfd SHM arena, eventfd control bus, UDS RPC, IPC latency telemetry, capped parallelism [R1] | No published comparative benchmarks (startup, search latency, 50k-file indexing) against market leaders |
| 16 | Security and privacy | D | ML-DSA-65 + X25519MLKEM768 PQ trust, local sockets with peer credentials, encrypted vault, zero telemetry by default [R1] | No documented SAML/OIDC/SCIM, device management, DLP/eDiscovery, or SOC 2/ISO 27001 attestations |
| 17 | Import/export and data ownership | M | Git import/export, Markdown/HTML/CSV reading, VCS snapshots, deterministic signed releases [R1] | No Notion/Obsidian/Linear/ClickUp/Confluence importers; no documented round-trip export manifest for all workspace state |
| 18 | Mobile and web access | M | Qt6 desktop application only (README) [R1] | No mobile app, responsive web client, or read/comment/approve companion |
| 19 | Accessibility | M | Some accessible names in widgets and font-scaling code [R1] | No WCAG 2.2 AA audit, conformance statement, or documented screen-reader testing |
| 20 | Templates and onboarding | M | Workspace provisioning via `workspace_provision`; no template gallery documented [R1] | First-run wizard, import path, sample workspace, and role presets missing from README |
| 21 | Creative studio and CAD | D | Local NLE (timeline, captions, grades, renders), CAD 3D modeling with mesh exchange, and CPU rasterizer preview [R1] | Niche strength; no multiplayer design canvas, whiteboard, or Figma-style component/hand-off workflow |
| 22 | Calendar, meetings, and notifications | N | Not found in README/UI scan | No calendar view, meeting notes capture, notification center, or reminders |

## 5. Why users adopt or reject all-in-one suites

**Adoption drivers**

- **Consolidation economics:** Reducing tool count and context switching is the core promise of Notion, ClickUp, Coda, and Google Workspace [R2][R8][R14][R18]. With 101 apps in Okta's average customer stack and 48% of workers reporting fragmented work [R41][R44], the pitch is strong — provided depth is not sacrificed.
- **One search and one AI context:** Teams want AI to answer from all company knowledge. Atlassian found 74% are held back because AI is not connected to the right data [R43]; Notion, Slack, ClickUp, and Linear respond with connected search/AI features and MCP [R2][R15][R18][R22].
- **Local-first trust:** Obsidian's growth rests on plain files, offline use, and no telemetry [R11]. OpenCode and VSCodium show durable demand for open, auditable tooling [R31][R34].
- **Developer-grade speed and keyboard UX:** Linear's rise is built on being fast and opinionated [R48]; ClickUp's weakness is the opposite [R19].

**Rejection and switching triggers**

- **Switching costs and migration friction.** Importers usually lose fields or structure: Linear's dedicated importers retain more than CSV, and CSV imports omit comments/projects [R17]; Notion exports cannot instantly recreate a workspace [R4]; VS Code Marketplace terms block its extensions from forks [R34]. GDPR Article 20 makes machine-readable portability a legal expectation for personal data in the EU [R47], and buyers generalize that expectation to workspace content.
- **Performance at scale.** Slow large databases (Notion) and slow large workspaces (ClickUp) are the most consistent complaint themes [R7][R19]. Performance is an adoption feature, not polish.
- **Offline and local-first gaps.** Notion's per-page, per-device offline mode shows how hard retrofitting offline is [R3][R5]. Users who require field work, travel, or air-gapped operation reject cloud-only suites or choose Obsidian.
- **Privacy and AI trust.** 81% of developers are concerned about security/privacy of data with agents, 87% about accuracy, and 28% say company IT/InfoSec rules strictly disallow AI agent tools (13.8% strongly + 14.4% somewhat agree) [R40]. Notion reserves zero data retention for Enterprise [R2], signaling how enterprise buyers treat it.
- **Metered AI cost and packaging churn.** Pooled AI credits and per-request AI pricing create cost anxiety [R18][R21]; Cursor's plan consolidation and Coda's rebrand show how quickly pricing and identity can change [R9][R28]. Predictable pricing and BYOK are retention advantages.
- **Collaboration limits.** Obsidian's lack of live editing and fine-grained permissions makes it a personal brain rather than a team workspace [R12][R13]; conversely, cloud suites win teams precisely on multiplayer editing [R2][R23].
- **Mobile/web parity.** Desktop-only tools lose capture, commenting, and approval moments; mobile is where quick notes, review, and notifications happen [R2][R22].
- **Onboarding and feature overload.** Blank-canvas setup and dense navigation cause abandonment in small teams; ClickUp and Notion both show this tradeoff [R7][R19][R20].
- **Extensibility and community.** A workspace must extend to the user's real stack via APIs, webhooks, integrations, and MCP; closed ecosystems increase lock-in anxiety [R2][R34][R39].
- **Vendor concentration and governance.** Okta's 2026 data shows agent adoption outpacing governance (91% use agents; 10% mature strategy; only 32% apply the same rigor to agents as humans) [R45]. Buyers facing audits will prefer platforms with explicit agent inventories, permissions, and receipt trails.

## 6. Product requirements and recommendations for Wright MDE

Positioning recommendation: **a calm, local-first, developer-grade workspace where notes, tasks, files, and code share one searchable, auditable, agent-ready model — with optional encrypted collaboration and standard identity.** Do not compete with ClickUp on breadth of views or Figma on multiplayer design; win on speed, trust, portability, and AI grounding.

### P0 — Must ship for an everyday all-in-one workspace

| ID | Requirement | Acceptance criteria |
|---|---|---|
| P0-1 | **Unified local workspace object model**: notes, tasks, projects, files, code references, tags, and comments stored in a local index with stable IDs and open-format export | Creating a note, task, and project works offline; objects can link to each other and to files/lines; full workspace exports to Markdown + JSON + attachments with an integrity manifest; re-import test preserves ≥99% of links in a 1,000-object fixture |
| P0-2 | **Markdown knowledge layer**: wiki links, backlinks, tags, outline, properties/frontmatter, transclusion, PDF annotation, and source/split/preview | Typing `[[` resolves notes with autocomplete; backlinks update after rename; broken links are reported; preview works offline and clearly indicates blocked remote embeds; 10k-note vault search returns p95 <150 ms on reference hardware |
| P0-3 | **Tasks and lightweight projects**: list, board, calendar views; assignee, status, priority, due date, dependencies, filters, mentions; tasks linked to notes/files/commits | Task can be created from a note or command palette; moves offline and syncs; views persist; CSV/Markdown export matches on-screen fields; keyboard-only create/edit passes |
| P0-4 | **Unified search and command palette**: search across notes, tasks, files, code symbols, PDFs, and agent outputs with filters and quick actions | p95 query <150 ms for 10k notes and <300 ms for a 50k-file code workspace (target, measured and receipted); searches respect workspace permissions; results jump to exact file/line/page/object |
| P0-5 | **Grounded AI with explicit approvals**: workspace retrieval with citations; BYOK and local models; per-action approval for writes/terminal/network; visible cost/token meter; local-only mode | Every generated answer cites source file/line/page; with policy "ask", no file write or shell command executes without an operator approval receipt; switching to local-only sends zero external requests (verifiable via egress log); cost meter matches provider usage within 5% in test harness |
| P0-6 | **Import/export and migration**: importers for Obsidian vault, Notion HTML/Markdown/CSV export, Linear/Jira CSV, GitHub issues; export all workspace data | Sample fixtures from each source import with a loss report (mapped, unmapped, dropped fields); Notion pages + CSVs and Obsidian links/attachments survive; migration can be run twice idempotently |
| P0-7 | **Collaboration foundation (async first, then real-time)**: shared workspace, roles/guest scopes, comments, @mentions, notifications, activity feed; real-time co-editing via CRDT with offline merge UI | Two clients edit same note and task offline, reconnect, and converge deterministically; conflicting edits displayed for resolution when automatic merge is unsafe; permissions enforced server-side/daemon-side and recorded in audit chain; invite-to-first-edit <60 seconds |
| P0-8 | **Identity, security, and admin baseline**: OIDC/SAML SSO, SCIM provisioning, audit log export, role-based workspace/guest permissions, session management, encrypted backups | SSO login and SCIM create/deactivate pass conformance fixtures; admin can export audit events in CSV/JSON; guest cannot read unshared workspace objects; audit export verifies chain head |
| P0-9 | **Performance, recovery, and accessibility baseline**: startup, open, index, crash recovery, autosave; WCAG 2.2 AA audit with documented keyboard paths | Cold UI launch <2 s and note open <100 ms on reference hardware (receipted); simulated crash loses ≤1 unsaved action; automated + manual accessibility checklists cover keyboard nav, focus visibility, contrast, and screen-reader labels |

### P1 — Differentiators and team expansion

| ID | Requirement | Acceptance criteria |
|---|---|---|
| P1-1 | **Web and mobile companion**: responsive web app plus iOS/Android with read, capture, comment, task update, approval, and offline cache | Note captured offline on mobile syncs after reconnect; pending AI approvals can be reviewed on phone; web client works in current Firefox/Chromium/Safari |
| P1-2 | **Structured databases and dashboards**: relational tables, views (table/board/timeline), rollups, forms, charts, and dashboards over local objects | A project tracker with 5,000 rows scrolls at 60 fps; rollup and relation fields recalculate correctly; dashboard exports CSV |
| P1-3 | **Extension SDK and sandboxed plugins**: versioned API for UI panels, commands, automations, and importer/exporter plugins, with signing and permissions | Sample plugin adds a viewer and command without kernel changes; plugin declares capabilities; unsigned plugin is refused by default; disable/uninstall leaves workspace intact |
| P1-4 | **Automation and agent workflows**: user-facing rules ("when task moves to Review, run tests and post receipt"), scheduled AI summaries, budget caps, and human approval gates | Rule editor creates trigger/condition/action without code; agent run produces an auditable receipt; budget cap stops execution before overspend |
| P1-5 | **Publishing and sharing**: read-only public links to notes/docs, password/expiry options, export to static site, comment-only guest links | Published page renders offline-safe HTML without leaking private workspace refs; revoking link kills access; access logged |
| P1-6 | **Templates and onboarding**: role-based workspace templates (solo dev, startup, research, product), guided import, sample data, and 5-minute tour | New user reaches first note + first task + first search in <5 minutes in usability test; template can be deleted cleanly |
| P1-7 | **Calendar and meetings**: calendar view of tasks, ICS sync, meeting note template, local transcription optional plugin | Task due dates appear in calendar; ICS round-trips; transcription is opt-in and never uploads audio in local-only mode |
| P1-8 | **Creative review loop**: comments, version compare, and approval workflow on image/audio/video/CAD artifacts | Reviewer can pin comment to timestamp/frame/body; approval sealed in audit chain; render/export reproducible |
| P1-9 | **Self-hosted team relay options**: encrypted sync relay for teams (self-hosted or optional managed), conflict-safe offline sync with 30-day peer-less operation | Relay cannot read content in E2EE mode; sync converges after 30 days offline; admin can disable cloud relay entirely |

### P2 — Longer-term moat and enterprise readiness

| ID | Requirement | Acceptance criteria |
|---|---|---|
| P2-1 | **Compliance attestations and data controls**: SOC 2 Type II, ISO 27001, configurable data residency, DLP/eDiscovery hooks, retention/legal hold | Independent audit reports published; residency enforced in deployment config; DLP policy blocks sharing of tagged confidential notes |
| P2-2 | **Knowledge graph and semantic retrieval**: local embeddings/entity graph across notes, PDFs, tasks, and code with explainable links | Suggested related notes accept/reject tracked; graph query returns provenance; no external embedding calls in local-only mode |
| P2-3 | **Public API, webhooks, and sync connectors**: documented REST/GraphQL surface, webhooks, two-way sync for GitHub/GitLab/Google Calendar | API contract tests pass; webhook retries with idempotency keys; connector conflict rules documented |
| P2-4 | **Community marketplace and certifications**: curated templates, plugins, and integrations with review and security scanning | Marketplace submission pipeline runs automated permission and malware scan; listed items carry compatibility versions |
| P2-5 | **Accessibility and internationalization maturity**: WCAG 2.2 AA verified across core surfaces; RTL, localized dates, Unicode/CJK search | External accessibility audit passes with published conformance report; 5 locales tested |

### 6.1 Sequencing recommendation

1. **Ship P0-1, P0-2, P0-4, P0-6 first** to become a credible local-first notes/files/code workspace with migration paths in and out.
2. **Ship P0-3, P0-5, P0-7, P0-8 next** to qualify as a team workspace and a trustworthy AI workspace.
3. **Use P1-1 and P1-3 to widen the moat** (mobile capture + open extensibility) rather than cloning every vertical feature.
4. **Defer P2-1 only if enterprise is not the near-term buyer**; otherwise begin audit evidence collection in parallel with P0-8 because it has a long lead time.

## 7. References

All URLs accessed 2026-12-18.

- [R1] Wright MDE repository README (v4.1.0) and UI source inspection (`README.md`, `ui/src/wright_surfaces.hpp`, `ui/src/kernel_client.hpp`), local checkout.
- [R2] Notion, "Pricing." https://www.notion.com/pricing
- [R3] Notion Help, "Use Notion pages offline." https://www.notion.com/help/use-pages-offline
- [R4] Notion Help, "Export your content." https://www.notion.com/help/export-your-content
- [R5] Notion, "August 19, 2025 - Notion 2.53: Offline mode." https://www.notion.com/releases/2025-08-19
- [R6] TechCrunch, "Finally, Notion now works without an internet connection" (2025-08-20). https://techcrunch.com/2025/08/20/finally-notion-now-works-without-an-internet-connection/
- [R7] PCMag, "The Best Note-Taking Apps for 2026 in the UAE and Saudi Arabia" (2026-12-01). https://me.pcmag.com/en/productivity/18143/the-best-note-taking-apps
- [R8] Coda, "Pricing." https://coda.io/pricing
- [R9] Superhuman Help Center (Coda), "Superhuman Docs billing and pricing basics" (updated 2026-07-08). https://help.coda.io/hc/en-us/articles/39555725230989
- [R10] Coda Help Center, "Coda AI credits." https://help.coda.io/hc/en-us/articles/39555859321357
- [R11] Obsidian, "Pricing." https://obsidian.md/pricing
- [R12] Obsidian Help, "Collaborate on a shared vault." https://obsidian.md/help/sync/collaborate
- [R13] Obsidian Help, "Syncing for teams." https://help.obsidian.md/teams/sync
- [R14] Google Workspace, "Pricing." https://workspace.google.com/pricing
- [R15] Linear, "Pricing." https://linear.app/pricing
- [R16] Linear Docs, "Exporting Data." https://linear.app/docs/exporting-data
- [R17] Linear Docs, "Importing guidance." https://linear.app/docs/import-issues
- [R18] ClickUp, "Pricing." https://clickup.com/pricing
- [R19] G2, "ClickUp Reviews" (pros/cons theme counts as displayed 2026-12-18). https://www.g2.com/products/clickup/reviews
- [R20] PCMag, "ClickUp Review" (2025-09-02). https://www.pcmag.com/reviews/clickup
- [R21] Asana, "Pricing." https://asana.com/pricing
- [R22] Slack, "Pricing." https://slack.com/pricing
- [R23] Figma, "Pricing." https://www.figma.com/pricing/
- [R24] Miro, "Pricing." https://miro.com/pricing/
- [R25] Airtable, "Pricing." https://airtable.com/pricing
- [R26] GitHub, "Pricing." https://github.com/pricing
- [R27] GitHub, "GitHub Copilot plans." https://github.com/features/copilot/plans
- [R28] Grok (redirect target of cursor.com/pricing), "Plans and pricing." https://grok.com/pricing
- [R29] Cursor Docs, "Legacy Cursor plans." https://cursor.com/docs/account/pricing/legacy-cursor-plans
- [R30] JetBrains, "JetBrains AI plans and usage." https://www.jetbrains.com/help/ai-assistant/licensing-and-subscriptions.html
- [R31] OpenCode Docs, "Intro." https://opencode.ai/docs/
- [R32] Visual Studio Code, "Visual Studio Code FAQ." https://code.visualstudio.com/docs/supporting/FAQ
- [R33] Microsoft, "Visual Studio Code License." https://code.visualstudio.com/License
- [R34] VSCodium, "VSCodium repository README." https://github.com/VSCodium/vscodium
- [R35] Microsoft Learn, "Microsoft 365 suite features" (updated 2026-08-24). https://learn.microsoft.com/en-us/office365/servicedescriptions/office-365-platform-service-description/office-365-suite-features
- [R36] Microsoft, "OneNote - Digital Note-Taking App." https://www.microsoft.com/en-us/microsoft-365/onenote/digital-note-taking-app
- [R37] Microsoft Support, "Use Loop components in OneNote." https://support.microsoft.com/en-us/onenote/loop/use-loop-components-in-onenote
- [R38] Microsoft, "Microsoft 365 pricing and packaging updates (effective July 2026)." https://www.microsoft.com/en-us/licensing/news/2026-m365-packaging-pricing-updates
- [R39] GitLab, "Pricing." https://about.gitlab.com/pricing/
- [R40] Stack Overflow, "2025 Developer Survey - AI." https://survey.stackoverflow.co/2025/ai
- [R41] Microsoft WorkLab, "Work Trend Index Annual Report 2025: The year the Frontier Firm is born." https://www.microsoft.com/en-us/worklab/work-trend-index/2025-the-year-the-frontier-firm-is-born
- [R42] Atlassian, "The State of Teams 2025" (survey of 12,000 knowledge workers and 200 executives). https://www.atlassian.com/blog/state-of-teams-2025
- [R43] Atlassian, "The AI Collaboration Index / How leading companies unlock AI ROI" (2025). https://www.atlassian.com/blog/wp-content/uploads/2025/09/atlassian-ai-collaboration-report-2025.pdf
- [R44] Okta, "Businesses at Work 2025: 10 years of data show how critical security has become." https://www.okta.com/blog/2025/03/businesses-at-work-2025
- [R45] Okta, "Businesses at Work 2026: Closing the identity gap in the age of AI." https://www.okta.com/newsroom/articles/businesses-at-work-2026/
- [R46] W3C, "Web Content Accessibility Guidelines (WCAG) 2.2." https://www.w3.org/TR/WCAG22/
- [R47] GDPR, "Article 20 - Right to data portability." https://gdpr-info.eu/art-20-gdpr/
- [R48] SaaS Critique, "Linear Review (2026)" (G2/TrustRadius complaint themes summarized; accessed 2026-12-18). https://saascritique.com/reviews/linear/
