# NBS + Computer-Use Tools + Rapid Delegation & Agent Ecosystem Management (RDAEM) — Design Notes

Status: design/roadmap queued behind P2.1 (native OpenCode integration) and the current CDDRM/R1–R12 remediation. Strictly MDE (`/home/kira0/wright-sde`). No source edits made while remediation pods run.

**Architecture update (M, 2026-12-17): BOUND MetaMCP already provides the tool substrate.** Verified from `/home/kira0/konektika-unified/bound/README.md` + source `/home/kira0/bound-mcp` + live health on `:8792`: `bound serve` owns SQLite registry/supervisor/remote pool/audit/environment/health/privacy tiers/skills indexing, `bound mcp` exposes five meta-tools (`bound`, `bound_find`, `bound_describe`, `bound_list`, `bound_health`), local stdio MCP/remote HTTP/skill backends, native registration API, token-authenticated loopback API. Live backends include healthy `desktop-commander`, `puppeteer-local`, `filesystem-local`, `duckdb-local`, `konektika-py`, skills (`skill-opencode`, `skill-agents`, ...), while `git-local`, `fetch-local`, `manta-control`, `redis-local`, `sequential-local` were down and `konektika-native` degraded. Therefore NBS/RDAEM/computer-use should **reuse BOUND** and add only a thin MDE layer + an MDE-native tools backend registered as a BOUND local backend (no duplicate registry, no BOUND repo edits/push, never read/print BOUND token).

## 1. Existing verified foundations to build on

- Swarm surfaces: `ui/src/wright_swarm_panel.cpp/.hpp`, `ui/src/wright_swarm_graph.cpp/.hpp`, `crates/wright-kerneld/src/swarm_pipeline.rs` (DAG `depends_on`), `docs/swarm/POD_LEASES.json` (disjoint lease ownership), `docs/swarm/catastrophe/SYNTHESIS.md` / `REMEDIATION_PLAN.md`.
- Agent surfaces: `ui/src/wright_agent_chat_panel.cpp/.hpp` (provider chat + credential vault), `crates/wright-kerneld/src/agent_providers.rs`, kernel `attach_agent`/`submit_agent_proposal` gate.
- Governance cores: `crates/wright-kerneld/src/resource_lease.rs`, `rapid_governance.rs`, `frontier_crypto_policy.rs`, `frontier_mils_policy.rs`, `frontier_ddil_maia.rs`, `frontier_audit_assurance.rs`; UI `wright_test_time_scaling.*`, `wright_resource_governor.*`, `wright_fluid.hpp/.cpp` FramePacer observer seam; mainline Diagnostics `panel.diagnostics` + `AstProximityPanel`.
- OpenCode CLI available modes verified: `opencode acp` (Agent Client Protocol server), `opencode serve --stdio` (v2 API), `opencode run`, `session`, `models`, `mcp`.

## 2. Native Bootstrapping System (NBS)

Goal: any agent runtime (OpenCode, future local/remote agents) can bootstrap into MDE with one signed handshake and bounded capability grants.

Layers:
1. **Manifest/contract (planned `contracts/agent_bootstrap_abi.h`)**: agent identity/kind, transport (`acp`, `mcp_stdio`, `mcp_http`, `subprocess`), protocol version, declared capabilities, requested tool scopes, resource limits, workspace binding, attestation/signature fields, expiry/revocation.
2. **Transport adapters**: ACP client (OpenCode first), MCP stdio/HTTP client/server adapter, bounded subprocess; common normalized event stream (message delta, tool call, permission request, artifact, heartbeat, completion).
3. **Context bootstrap**: workspace root, AST/diagnostics snapshot, checklist/SYNTHESIS/CDDRM findings, available MDE tool schema, policy profile; no secret values ever injected (secretless credential broker supplies only brokered capabilities).
4. **Capability & policy grants**: deny-by-default tool grants; per-agent RBAC role/Tier attenuation; kill-switch/policy check; workspace confinement; air-gap/egress policy; operator approval prompts for risky actions; sealed audit session identity; zero-persistence break-glass diagnostics.
5. **Lifecycle**: register → handshake/version negotiate → least-privilege lease grant → session → work/tool calls → heartbeat/watchdog → verification gate → teardown/archive; replayable audit and regression seeds.

## 3. Computer-Use Tools for MDE agents (bounded, audited)

Two tiers:
- **Tier 1 (preferred): MDE-native UI/control tools** via Qt object names/accessibility/panel APIs — focus panel, open file/surface, inspect diagnostics, drive palette/actions, read visible UI state. Deterministic, no brittle screen coordinates, no secret exposure.
- **Tier 2 (external desktop): verified Wayland/PipeWire/KDE tools only** after probing availability (`spectacle`, `wl-copy`/`wl-paste`, KDE window DBus/portal; never `xdotool`/X11; no `sudo`/network/package installs).
  - Tools: screenshot (bounded size, rate-limited, redact/refuse credential windows), click/type/key, window list/focus/geometry, app launch by desktop entry, accessibility tree query, clipboard read/write with explicit consent, wait-for-idle.
  - All on-demand (no background capture loops/timers), Lane A priority for operator interaction only, audited, fail-closed on unknown display/portal state; intrusive actions require operator approval.

## 4. Rapid Delegation & Agent Ecosystem Management (RDAEM)

Extends existing SWARM UI/kernel primitives into a managed ecosystem:
- **Agent Registry**: known agent backends (OpenCode ACP, future providers), capabilities/tool manifests, health, quotas, leases, audit IDs.
- **Delegation Planner**: task DAG splitting, dependency edges (`depends_on`), disjoint file/directory leases (reuse `POD_LEASES.json` schema), delegation policy (minimum 3-worker swarm for multi-agent fan-out; implementer ≠ verifier; coordinator single-writer).
- **Worker Runtime Adapters**: spawn via NBS/ACP/MCP/subprocess, stream progress/artifacts/permission requests, cancel/resume/retry with flap guard + retry ceiling, parent-death cleanup, generation-bound IDs.
- **Budgets & Admission**: integrate `rapid_governance`, `wright_resource_governor`, `wright_test_time_scaling`, `ResourceLeaseManager`; Lane A protected; Lane B cap; queue/backpressure; no idle polling.
- **Verification Gates**: independent verifier/oracle, permanent regression tests, raw receipts, cross-model adversarial checks, sealed evidence chain; failure returns to containment/retry policy.
- **UI**: Agent Ecosystem / Fleet view in the Swarm Deck (`WrightSwarmPanel` + graph), showing agent nodes, tasks, leases, budgets, diagnostics, permission prompts, and artifacts; wire findings into mainline Diagnostics/AST tree via CDDRM Discovery.
- **External surface**: bounded MDE MCP tools + ACP client capabilities so embedded agents can drive MDE workspace/AST/diagnostics/editor/PTY/VCS/compliance surfaces.

## 5. Hard constraints

- All new tools/servers respect existing gates: UI RSS <160 MiB, SHM p50 <10 µs, zero idle CPU ticks, no gate weakening.
- No secret reads/printing; no hardcoded `/home/kira0`/`/tmp/opencode` in committed tests/fixtures.
- Every implementation phase delegated to a disjoint-ownership swarm (≥3 workers, implementer/verifier separation), with permanent tests/DST seeds; coordinator runs serial builds/gates; pause before `git push` for final M sign-off.
