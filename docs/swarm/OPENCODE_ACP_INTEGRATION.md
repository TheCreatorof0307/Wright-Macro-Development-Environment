---
title: "Native OpenCode Integration into Wright MDE (P2.1) - ACP Design"
status: draft
pod: D1
wave: M1
date: "2026-12-17"
scope: "Design only. No source edits. Repo-relative references."
---

# Native OpenCode Integration into Wright MDE (P2.1)

Design for making OpenCode a first-class agent backend inside Wright MDE through
the Agent Client Protocol (ACP), the kernel agent gate, and a bounded MDE tool
surface. This document is a design artifact: it asserts no source change and no
unverified API.

Evidence classes used throughout:

| Class | Meaning |
|---|---|
| VERIFIED | Directly observed in repository code, contracts, docs, or local CLI `--help` output on 2026-12-17. |
| ASSUMED | Expected from the ACP specification or OpenCode behavior but not verified in this session. Every assumption has an ID in Section 12 and a verification step. |
| DECISION | A design choice made here, with rationale. |
| OPEN | Cannot be decided without a protocol probe or M sign-off. |

No configuration, credential, or token file was read for this document.

---

## 1. Goal and non-goals

Goal: the operator can chat with OpenCode from `WrightAgentChatPanel`, stream its
transcript and tool activity, stop and resume work, and let the agent operate the
MDE workspace through MDE-native surfaces - all under kernel RBAC, Tier,
kill-switch, air-gap, audit, and explicit operator approval.

Non-goals:

- Reimplementing OpenCode, its model routing, or its provider authentication.
- Reading, printing, copying, or storing OpenCode configuration, auth, or session
  secrets.
- Launching a detached terminal as the integration (the existing terminal stays a
  separate operator surface).
- Giving the agent an unrestricted shell or unrestricted filesystem.
- Claiming OS-level network isolation that MDE does not own.

---

## 2. Verified foundations

| Reference | VERIFIED fact |
|---|---|
| `opencode --help` (local CLI, 2026-12-17) | Subcommands include `acp`, `serve`, `run`, `models`, `mcp`, `session`, `api`, `service`. |
| `opencode acp --help` | "Start an Agent Client Protocol server"; flags `--login`, `--help`, `--version`, `--log-level`, `--print-logs`. |
| `opencode serve --help` | Flags include `--stdio`, `--hostname`, `--port`, `--cors`, `--service`. |
| `opencode run --help` | Flags include `--session`, `--continue`, `--fork`, `--worktree`, `--model`, `--agent`, `--format` (`default`, `json`), `--file`, `--auto`, `--thinking`. |
| `opencode models --help` | "List all available models". |
| `ui/src/wright_agent_chat_panel.hpp:43-53` | The panel is deliberately agent-agnostic and never stores a credential itself; the kernel vault releases one per request. |
| `ui/src/wright_agent_chat_panel.cpp:46-47` | Existing bounds: `kMaxTranscriptTurns = 24`, `kMaxTurnBytes = 256 * 1024`. |
| `ui/src/wright_agent_chat_panel.cpp` (`sendCurrentMessage`, `abortActiveRequest`, `onStreamFinished`, `fetchModels`) | Existing SSE streaming, size-cap abort, operator abort, partial-answer retention policy, and provider model-list fetching. |
| `ui/src/main.cpp:72-99`, `ui/src/main.cpp:3215-3217` | `LazyPanelHost` builds the Compliance, Swarm, and Agent Chat panels only on first show. |
| `ui/src/kernel_client.hpp:1207` | Async RPC queue bound `kMaxPendingAsyncRpc = 64`. |
| `ui/src/kernel_client.hpp:1130-1147` | RDE session open/close/revoke/list APIs over the kernel socket. |
| `crates/wright-kerneld/src/pipeline.rs:360-404` | `attach_agent(name, capabilities, allow_agents)` creates a generation-sequenced NMI session `nmi-<seq>-<sha8>`; default capabilities are `propose_patch`, `analyze_ast`, `quarantined_synth`; at most one active session. |
| `crates/wright-kerneld/src/pipeline.rs:406-419` | `detach_agent` clears attachment and force-disables `allow_agents`. |
| `crates/wright-kerneld/src/pipeline.rs:421-477` | `submit_agent_proposal` requires an attached session, effective `allow_agents`, a canonicalized workspace root, non-empty patches, and stages a verified bundle (`STAGED_AWAITING_APPROVAL` or `REJECTED`). |
| `crates/wright-kerneld/src/rbac.rs:37-41`, `:67-81` | `RdeTier` Tier0Observe..Tier3Commit; `HumanOperator` ceiling Tier3, `VerifierNode` Tier2, `NmiWorker` Tier1, `ReadOnlyObserver` Tier0. |
| `crates/wright-kerneld/src/rbac.rs:446`, `:524` | `attach_agent` requires Tier3; `submit_agent_proposal` requires Tier1. |
| `crates/wright-kerneld/src/main.rs:5636-5677`, `:5679-5745` | Kernel handlers for `attach_agent` and `submit_agent_proposal`; the daemon `agents_enabled` flag is consulted and can force `allow_agents=false`. |
| `crates/wright-kerneld/src/main.rs:2042-2043` | `attach_agent` and `submit_agent_proposal` are in the kill-switch-blocked method list. |
| `crates/wright-kerneld/src/main.rs:2060` | `agent_provider_get_credential` is also kill-switch-blocked. |
| `crates/wright-kerneld/src/mde_policy.rs` | Sovereign kill-switch latch, status, and Tier3-only set/clear semantics. |
| `crates/wright-kerneld/src/policy_matrix.rs:320-370` | RPC-tier resolution, `agents.airgap` deny when agents are disabled, and `sovereignty.halt` deny under kill switch. |
| `crates/wright-kerneld/src/agent_providers.rs` | Provider registry plus encrypted operator vault (scrypt + AES-256-GCM, `0600` file in a `0700` directory, zeroized memory); secrets leave only over the peer-credential-checked socket after a Tier3 grant. |
| `crates/wright-kerneld/src/main.rs:3885` (`apply_verified_transaction`), `:4177` (`index_workspace_graph`), `:4684-4919` (`job_*`), `:6275-6490` (`git_*`), `:3504-3847` (`vcs_*`), `:7654` (`bus_publish_editor_focus`) | Verified RPC dispatch sites for editor, workspace, PTY/job, VCS, and panel-focus tools. |
| `crates/wright-kerneld/src/main.rs` | `open_buffer`, `query_proximity`, `workspace_search`, `edit_buffer_delta`, `validate_premise_ast`, `intel_diagnostics`, and `shell_spawn` also have dispatch arms. |
| `docs/swarm/cddrm/DIAGNOSTICS_AND_STATE_MACHINE.md:29` | `runWorkspaceCheck()` in `ui/src/main.cpp:6825` merges open-editor diagnostics, Premise-AST scan, and toolchain check into `panel.diagnostics` (`diagTree_`). |
| `docs/swarm/cddrm/DIAGNOSTICS_AND_STATE_MACHINE.md:34` | `AstProximityPanel` lives in `ui/src/wright_window.hpp` / `ui/src/sde_docks.cpp`; `refreshProximity` in `ui/src/main.cpp`. |
| `contracts/frontier_cddrm.h:289` | `frontier_cddrm_diagnostics` is a declared CDDRM contract RPC. |
| `docs/swarm/SWARM_AUDIT_MATRIX.json:787` | CDDRM is a held, unintegrated scaffold: no `frontier_cddrm_diagnostics` dispatch in `main.rs` as of 2026-12-17. Therefore CDDRM tools below are CONTRACT-pending, not VERIFIED-implemented. |
| `ui/src/wright_resource_governor.hpp` | RRG: four lanes (Interactive, Foreground, Background, Maintenance), fail-closed admission, circuit breaker, no timers or threads. |
| `ui/src/wright_test_time_scaling.hpp` | TTS: deterministic per-subsystem budgets with protected Interactive/Critical floors, no timers, no allocation after init. |
| `docs/swarm/MEGA_SWARM_CHECKLIST.md` (P0-P2 gates) | UI RSS < 160 MiB, SHM p50 < 10 us, idle CPU delta 0 are existing gates that must not be weakened. |

---

## 3. Process and session model

### 3.1 Decision: one ACP child per workspace, sessions multiplexed inside it

| Identity | Owner | Lifetime | Notes |
|---|---|---|---|
| Operator RDE session (`rde_session_open`) | `wright-ui` | Operator login | Tier3 HumanOperator; never handed to the child. |
| NMI attachment (`nmi-<seq>-<sha8>`) | `wright-kerneld` pipeline | One chat session | Created by `attach_agent`; detached on chat close, workspace switch, or backend loss. |
| ACP process generation (`acp-<workspace-hash>-<gen>`) | `wright-ui` ACP client | One workspace binding | At most one active child per workspace; a draining child is joined before a new spawn. |
| ACP session ID | OpenCode (opaque) | One chat thread | Returned by the agent at session creation; stored only as an opaque non-secret ID. |
| MDE chat transcript | `WrightAgentChatPanel` | One chat thread | Existing 24-turn / 256 KiB caps plus new per-session byte caps. |

Rationale: one process per workspace bounds RSS, preserves workspace confinement
(a process never serves two roots), and keeps resume semantics per workspace.
Alternative "one process per chat" was rejected for memory; a single global
process was rejected for confinement and multi-workspace leakage.

Workspace switch is explicit: cancel the active prompt, detach the NMI session,
join the child, then lazily spawn a new generation for the new root. ACP session
IDs are never reused across workspace roots. Non-secret mapping state (workspace
ID hash, ACP session ID, generation, timestamp) may live under the workspace
runtime directory `.wright/`; it contains no credentials and is never synced
with OpenCode's own stores.

### 3.2 Kernel gate flow per prompt

1. Confirm the operator RDE session is attached, the daemon has agents enabled
   (`agents_enabled`), policy matrix resolves `agents.airgap = Allow`, and the
   sovereign kill switch is clear.
2. `attach_agent` with `agent_name = "OpenCode-ACP"` and an explicit, minimal
   capability list (start with the verified defaults `propose_patch`,
   `analyze_ast`, `quarantined_synth`; expand only per approved tool).
   `allow_agents` is true only when the operator has enabled agent execution for
   this session; otherwise the attachment is inert and proposals are blocked.
3. Tool calls from the child are executed by the MDE broker under the operator
   RDE session, but the broker refuses any tool outside the NMI session's
   capability list and outside the per-tool policy in Section 6. The child never
   receives an RDE token.
4. All writes are proposals: `submit_agent_proposal` produces a quarantined
   bundle; the operator reviews it in Patch Staging and applies it through the
   existing Tier3 pipeline apply path. Direct editor writes are denied by
   default (Section 6.2).
5. Every spawn, prompt, tool call, permission decision, cancel, bundle, and exit
   is audited in bounded MDE audit records (method, session IDs, decision,
   byte counts, content hashes; never secret values and never full file bodies).

### 3.3 RBAC attenuation

| Operation | Minimum tier | Ceiling that matters | Enforcement |
|---|---|---|---|
| `attach_agent` / `detach_agent` | Tier3Commit | HumanOperator only | Kernel RBAC + agents-enabled + kill switch |
| `submit_agent_proposal` | Tier1Propose | NmiWorker | Attached session + `allow_agents` + workspace confinement |
| `apply_verified_transaction` / `pipeline_apply_bundle` | Tier3Commit | HumanOperator only | Operator approval; agent may prepare, never apply |
| `job_spawn` / `job_write` / `job_read` / `job_resize` | Tier2Execute | NmiWorker is Tier1 | Agent-initiated PTY work requires explicit operator approval per session; default deny |
| `git_commit_verified` / `git_stage_file` | Tier3Commit | HumanOperator only | Operator approval; agent may read status/diff |
| `bus_publish_editor_focus` | Tier0Observe | ReadOnlyObserver | Allowed even under halt (verified allowlist) |

The child is treated as an untrusted proposer, not as an operator principal.

---

## 4. Transport strategy

| Priority | Transport | Selection | Bound |
|---|---|---|---|
| Primary | `opencode acp` | Default for interactive sessions | JSON-RPC stdio, one child per workspace |
| Fallback A | `opencode serve --stdio` (v2 API) | Only if the ACP handshake is unavailable or incompatible; same policy gate | Stdio only; no TCP listener; operator-visible downgrade |
| Fallback B | `opencode run --format json` | One-shot bounded tasks when no persistent session is possible; operator-visible | Single prompt per process, no PTY, no unattended auto-approve (`--auto` is forbidden) |

Rules:

- The binary is resolved from `PATH` (never a hardcoded machine path), and the
  resolved path/version is shown in the panel.
- No `--login`, `auth`, `mcp add`, `models` at startup. Model listing runs only
  on explicit refresh (Section 5.3).
- Fallback is never silent: the panel shows which transport is active and why.
- `--auto` and any auto-approve equivalent are rejected by the ACP client
  configuration; permission prompts always reach the operator.
- Downgrade between transports preserves the same kernel gate; a fallback can
  never gain tools or tiers the ACP path would not have.

---

## 5. ACP JSON-RPC stdio lifecycle

### 5.1 Framing and parser bounds

ASSUMED (A1): ACP is JSON-RPC 2.0 over stdio, one JSON object per line. The
implementation must verify this with a protocol probe before coding the adapter.

Hard parser rules (DECISION):

- Exactly one JSON object per line; no batches, no arrays at top level, no NaN or
  Infinity, maximum nesting depth 64, maximum frame 4 MiB, maximum string 1 MiB.
- Unknown requests are answered with JSON-RPC method-not-found; unknown
  notifications are ignored and counted, never interpreted.
- Request IDs are matched exactly; duplicate, stale, or unknown IDs are dropped
  with a bounded counter. Generation-stamped callbacks reject events from a dead
  process generation.
- Outbound requests use monotonically increasing IDs; at most 64 in flight
  (aligned with `kMaxPendingAsyncRpc = 64`), at most 8 pending permission
  prompts, and one active prompt per ACP session.
- Child stderr is captured into a redacted 64 KiB ring; it is never surfaced
  automatically and never includes environment values.

### 5.2 State machine

| State | Trigger to enter | Behavior | Failure exit |
|---|---|---|---|
| Idle | Panel built, feature disabled | No process, no timers, no network objects | - |
| Spawning | Operator clicks Connect or sends the first prompt | `QProcess` start, no shell, cwd = workspace root, sanitized environment | Start error -> Failed (structured message) |
| Initializing | Process started | Send `initialize` (ASSUMED A2), advertise only implemented client capabilities | Handshake watchdog -> terminate -> Failed |
| Negotiating | Initialize result | Record protocol version, agent capabilities, model/mode info if any; reject unknown required capabilities | Version mismatch -> refuse |
| SessionReady | `session/new` (ASSUMED A3) or `session/load` | Bind ACP session to MDE chat session; persist opaque mapping | Invalid session -> structured error, no silent new session |
| Prompting | Operator sends | Send prompt content blocks; stream updates; broker tool calls | Agent error -> keep transcript, show error |
| Cancelling | Operator Stop | Send cancel notification (ASSUMED A4); keep partial text only for operator stop | Force Stop -> terminate -> kill after grace |
| Draining | Prompt settled or child exited | Flush final updates, detach NMI session if closing, reap child | - |
| Failed | Protocol/transport/policy error | No auto-respawn; show Reconnect | Reconnect is operator-initiated |

Timers policy (DECISION): zero periodic or idle timers. Only operation-scoped
one-shot watchdogs are permitted while an operation is in flight (handshake,
cancel grace, and any agent-supplied permission expiry); they are destroyed when
the operation settles. The idle smoke test must observe zero active timers and
zero CPU delta.

### 5.3 Streaming transcript, model list, abort, resume, reconnect

Streaming transcript:

- ACP update notifications map to the existing `appendAssistantDelta` /
  `flushAssistantUi` path, coalesced by the existing `FramePacer`; no polling.
- Tool-call entries render as bounded blocks (32 KiB arguments, 32 KiB result,
  maximum 128 blocks per session). Truncation is explicit ("truncated, N bytes
  omitted"), never silent.
- Existing turn caps stay; add a per-session total cap of 2 MiB and a global cap
  of 4 MiB across ACP sessions, evicting oldest tool blocks first.

Model list (DECISION):

1. If the negotiated ACP protocol exposes a model/mode list, use it (authoritative
   for that session).
2. Otherwise, on explicit "Refresh models" only, run `opencode models` once as a
   bounded subprocess: no shell, 256 KiB stdout cap, 5 s operation watchdog,
   parse each line as an opaque ID. Output format is ASSUMED (A5); never read
   OpenCode config files to enrich it.
3. On failure, show "model list unavailable" and allow manual model ID entry.
   There is no default model and no implicit credential use.

Abort:

- Stop sends the ACP cancel notification, disables the composer, and waits for
  the prompt response with a cancelled stop reason. The existing partial-answer
  policy is preserved: operator stop keeps visible text in context; transport
  failure or size-cap abort discards it.
- Force Stop terminates the child (`terminate`, then `kill` after a 2 s
  one-shot grace), detaches the NMI session, and marks the session detached.

Resume and reconnect:

- Session mapping stores workspace hash, ACP session ID, OpenCode session ID if
  provided, generation, and last activity. IDs are opaque and non-secret.
- Reconnect spawns a new generation and tries `session/load` if advertised
  (ASSUMED A3). If unavailable, the operator chooses either a new session or an
  explicit transcript replay as context; the UI never claims a resume that did
  not happen.
- Child exit fails all in-flight requests with a structured "backend exited"
  error. There is no automatic restart loop; a flap guard requires operator
  action after repeated failures.

---

## 6. MDE-native tool exposure

Two channels, both deny-by-default:

- Channel A: ACP client capabilities (standard callbacks the agent makes on
  MDE), implemented by the MDE broker.
- Channel B: a bounded MDE MCP server for tools ACP does not standardize.

### 6.1 Channel A - ACP client capabilities

| Capability | MDE behavior | Tier / default |
|---|---|---|
| `fs/read_text_file` (ASSUMED A6) | Canonicalize under the active workspace root; regular files only; 512 KiB cap; refuse secret stores and denylisted paths; return content plus explicit truncation flag | Tier0-equivalent; allowed read-only |
| `fs/write_text_file` (ASSUMED A6) | Denied by default. If the operator enables it for a session, the MDE broker converts the write into a quarantined proposal or an operator-approved `apply_verified_transaction` with diff preview and kernel backup | Tier3Commit; operator approval per write |
| Terminal create/output/wait/kill/release (ASSUMED A7) | Map to `job_spawn` / `job_read` / `job_write` / `job_resize` / `job_cancel` / `job_list`; bounded output; background lane; job generation bound to the ACP generation; all jobs killed at session end | Tier2Execute; default deny, operator opt-in per session |
| Any other client method | Reject with method-not-found; count and report | Deny |

The broker enforces workspace confinement itself (canonical path, no symlink
escape, no unbounded root) instead of trusting the child.

### 6.2 Channel B - bounded MDE MCP server

Tool catalog (each tool is typed, workspace-bound, size-capped, audited, and has
no free-form shell or arbitrary path parameter):

| Tool | MDE surface | Backing RPC / path | Tier | Default |
|---|---|---|---|---|
| `mde_workspace_search` | Workspace search | `workspace_search` | Per `crates/wright-kerneld/src/rbac.rs` | Allow, read-only, confined |
| `mde_editor_open` | Editor buffer | `open_buffer` | Per RBAC | Allow, read-only |
| `mde_ast_proximity` | AST panel | `query_proximity` | Per RBAC | Allow, read-only |
| `mde_diagnostics_inline` | Inline diagnostics | `intel_diagnostics` | Per RBAC | Allow, read-only |
| `mde_diagnostics_panel` | `panel.diagnostics` tree | `runWorkspaceCheck()` merge in `ui/src/main.cpp`; CDDRM records from `frontier_cddrm_diagnostics` once integrated | Per RBAC | Allow, read-only |
| `mde_editor_propose_patch` | Patch Staging | `submit_agent_proposal` | Tier1Propose | Allow when attached and `allow_agents` |
| `mde_editor_apply_transaction` | Verified editor transaction | `apply_verified_transaction` | Tier3Commit | Operator approval only |
| `mde_pty_spawn` / `_write` / `_read` / `_cancel` | Terminal and jobs | `job_spawn` / `job_write` / `job_read` / `job_cancel` | Tier2Execute | Deny; operator opt-in per session |
| `mde_vcs_status` / `_diff` / `_log` | VCS panel | `git_status`, `git_diff_hunks`, `git_log_graph`, `vcs_log` | Per RBAC | Allow, read-only |
| `mde_vcs_stage` / `_commit` | Git workbench | `git_stage_file`, `git_commit_verified` | Tier3Commit | Operator approval only |
| `mde_panel_focus` / `_refresh` | Dock and UI bus | `bus_publish_editor_focus` plus a bounded UI action list | Tier0Observe | Allow |
| `mde_cddrm_status` / `_diagnostics` | CDDRM panel and diagnostics | `frontier_cddrm_*` (CONTRACT; dispatch pending per `docs/swarm/SWARM_AUDIT_MATRIX.json:787`) | Per RBAC when integrated | Report "unavailable" until integrated; never fabricate |
| `mde_rrg_telemetry` | RRG snapshot | `wright::governance::RapidResourceGovernor::snapshot()` (read-only) | In-process | Allow, read-only |
| `mde_tts_telemetry` | TTS snapshot | `wright::governance::TestTimeScaling::Snapshot` (read-only) | In-process | Allow, read-only |

MCP server bounds (DECISION):

- Loopback or stdio only; one workspace per server instance; maximum 64 concurrent
  requests; maximum 1 MiB request and 4 MiB response; strict JSON schema
  validation; unknown or extra fields rejected.
- No tool proxies arbitrary kernel RPC: each tool is an explicit allowlist entry
  with a fixed parameter schema.
- Every call is audited with tool name, session, decision, duration, and byte
  count. Permission denials are returned as structured errors, never as empty
  success.
- Registration is operator-initiated and must not require editing OpenCode
  config automatically. Preferred path (ASSUMED A8): pass the MDE MCP server
  definition in `session/new` `mcpServers` if ACP supports it, so no OpenCode
  config file is touched. If that is unsupported, the operator may register it
  manually through OpenCode's own `opencode mcp` CLI after reading its help; MDE
  never writes OpenCode config and never embeds a token in it. If neither path
  can avoid a persisted secret, Channel B is deferred and only Channel A ships.

End-to-end acceptance (the P2.1 bar): with operator approvals enabled, an
embedded agent can inspect a workspace, read a file, query diagnostics/AST, stage
a patch proposal, run a bounded test job, read its output, and stage a VCS file -
using MDE surfaces rather than only raw shell. Each step is visible in the
transcript and audit.

---

## 7. Lazy initialization, memory, and zero idle cost

- The ACP child is spawned only on explicit Connect or first Send. The panel
  remains inside `LazyPanelHost`; no process, socket, model list, or JSON buffers
  exist at startup.
- No periodic timers, no heartbeat loop, no auto-reconnect loop, no idle polling.
  All I/O is `QProcess` signal-driven (`readyReadStandardOutput`,
  `errorOccurred`, `finished`), with the existing `FramePacer` coalescing UI
  flushes.
- Bounded state: 4 MiB maximum frame, 2 MiB per-session transcript, 4 MiB total
  transcript across ACP sessions, 128 tool blocks per session, 256 KiB model
  cache, 64 KiB stderr ring, 128-entry pending request map.
- UI incremental RSS target: 8 MiB steady state for the ACP client and MCP
  bridge (design budget to be measured, not a gate change). The existing
  160 MiB smoke gate stays unchanged and must pass with the backend disabled.
  With the backend enabled, the measured delta is reported raw for M sign-off
  before any gate is discussed; no gate is relaxed silently.
- The `opencode acp` child is a separate process: its RSS is not part of the
  `wright-ui` smoke measurement, but it is admitted through RRG as Background
  work with a measured baseline and a configured cap; it is never described as
  free. If the child exceeds the cap, RRG defers new prompts (Interactive
  operator prompts stay admitted) and the UI shows the pressure reason.
- Terminal jobs requested by the agent run in the Background lane, never the
  operator's Lane A fast path.

---

## 8. Secrets handling

- MDE never reads, prints, logs, or copies OpenCode configuration, auth, session,
  or token stores. Operators authenticate OpenCode themselves, out-of-band.
- The ACP child environment is a minimal allowlist (for example `PATH`, `HOME`,
  required `XDG_*`, `LANG`, `TERM`, and a per-session private `TMPDIR`). It never
  receives the MDE `WRIGHT_SESSION_TOKEN`, MDE vault secrets, provider API keys,
  or `OPENCODE_*` configuration content.
- The ACP path never calls `agent_provider_get_credential`; the MDE vault remains
  for MDE's own provider presets and is out of scope here.
- Child argv contains only the binary and the `acp` subcommand (plus an explicit
  log-level if set). No secret is ever an argument.
- Transcript and logs redact anything matching common secret-bearing keys
  (`authorization`, `api_key`, `token`, `secret`, `password`, `cookie`) and
  never render environment dumps. Tool results are capped and path-normalized.
- Kill switch armed: credential-related and agent RPCs are already blocked at the
  kernel (`crates/wright-kerneld/src/main.rs:2042-2060`), and the ACP broker
  additionally refuses to spawn, prompt, or execute tools until disarmed by a
  Tier3 operator.

---

## 9. Policy: kill switch, air gap, approval prompts

Kill switch:

- Checked before spawn, before each prompt, and before each tool execution.
- When armed mid-stream: send cancel, refuse all further tool calls, keep the
  transcript read-only, disable the composer, and show a persistent banner. Only
  Tier0 reads and the Tier3 disarm path remain, matching verified kernel policy.
- No auto-clear, no retry, no cached "was clear" decision.

Air gap and egress:

- `agents_enabled = false` or policy `agents.airgap` deny means the ACP child is
  never spawned; the panel shows "agents disabled by policy".
- In an air-gap posture, only loopback model endpoints are acceptable; non-loopback
  plain HTTP is already blocked by the existing chat egress check, and remote
  providers are refused by policy.
- Honest limitation: MDE can validate endpoints and gate tools, but it cannot by
  itself guarantee a child process's network isolation without an OS-level
  sandbox. Hard air gap is a deployment property (host firewall/namespace) and
  is marked UNVERIFIED here rather than claimed.

Operator approval:

- ACP permission requests map to an MDE modal showing tool, arguments, session,
  and risk class. Recognized option kinds map to allow-once, allow-for-session,
  reject-once, reject-for-session; unknown options are shown disabled.
- Default and fallback are always reject: closing the dialog, agent-side expiry,
  malformed options, or backend loss all deny.
- "Allow for session" is scoped to the ACP session and tool; it is discarded on
  reconnect and never becomes global.
- Approval of a write returns to the proposal/verified-transaction path; approval
  never grants a tier the operator does not hold.

---

## 10. Failure modes

| Failure | Behavior |
|---|---|
| `opencode` binary missing or unreadable | Structured "OpenCode CLI not found" notice; no spawn; no retry loop |
| ACP protocol version unsupported | Refuse with version detail; offer `opencode serve --stdio` or `run` fallback explicitly |
| Malformed or oversized frame | Terminate the child, mark Failed, preserve bounded transcript; no partial tool execution |
| Duplicate / out-of-order response IDs | Drop stale, count, keep the session only if the protocol remains consistent |
| Child crash or hang during prompt | Fail in-flight requests, detach NMI, show Reconnect; no auto-respawn |
| Permission dialog abandoned | Deny the request |
| Kill switch armed mid-stream | Cancel, block tools, read-only banner |
| Workspace switched during a prompt | Cancel, join child, detach; never cross-bind sessions |
| Session resume rejected | Structured error; operator chooses new session or explicit replay |
| Credential missing in OpenCode | OpenCode's own error is surfaced (redacted); MDE never reads auth stores or substitutes a credential |
| Stderr flood | Bounded ring; drop oldest; never grow RSS |

---

## 11. Permanent test plan

Every test below is permanent: no test, tolerance, latency gate, or memory
ceiling may be deleted or weakened to pass. Repo paths are proposals pending
integration ownership.

| ID | Kind | Scenario | Required assertions |
|---|---|---|---|
| ACP-U01 | UI unit (`ui/src/wright_acp_client_test.cpp`) | Mock ACP agent handshake | Capabilities negotiated, unknown required capability refused, no timers left |
| ACP-U02 | UI unit | Malformed/oversized/depth-bomb frames | Terminate + structured error; no tool executed |
| ACP-U03 | UI unit | Streaming deltas under FramePacer | Coalesced flush, 24-turn/256 KiB and session caps honored, truncation explicit |
| ACP-U04 | UI unit | Abort vs force stop vs transport failure | Partial retention matches existing policy; NMI detached; no stale callbacks |
| ACP-U05 | UI unit | Permission options unknown/expired/dialog-closed | Always deny; audit record present |
| ACP-U06 | UI unit | Model list via ACP, via `opencode models` mock, and failure | Bounded parse; no config read; manual entry fallback |
| ACP-U07 | UI unit | Workspace/session mapping and switch | No cross-workspace reuse; generation-stamped rejection |
| ACP-K01 | Kernel test (`crates/wright-kerneld`) | `attach_agent` under agents disabled, kill switch, and wrong tier | POLICY_BLOCKED; no session created |
| ACP-K02 | Kernel test | `submit_agent_proposal` confinement and bundle status | Staged awaiting approval; rejected bundle excluded; outside path refused |
| ACP-K03 | Kernel test | Kill switch armed mid-session | Tool side effects zero; blocked methods return POLICY_BLOCKED |
| ACP-K04 | Kernel test | Audit of ACP-driven actions | Bounded records, hashes not contents, no secrets |
| ACP-M01 | UI unit | MCP tool allowlist, unknown tool, bad schema, path escape, oversize | Structured denial; zero side effects |
| ACP-M02 | UI unit | Panel focus, diagnostics read-only tools | Correct panel/action; no mutation |
| ACP-M03 | UI unit | Agent PTY tools | Background lane, bounded output, generation-bound job, killed on session end |
| ACP-D01 | DST seed (`tests/catastrophe/`) | Child killed mid-frame | Reconnect path, no stale tool execution, no orphan |
| ACP-D02 | DST seed | Pipe backpressure / slow reader | Bounded memory, no UI stall, no frame loss beyond explicit cap |
| ACP-D03 | DST seed | Duplicate/out-of-order IDs and interleaved sessions | Deterministic response to each, no cross-session leak |
| ACP-D04 | DST seed | FD exhaustion at spawn | Structured failure, no partial child, daemon responsive |
| ACP-D05 | DST seed | Abort racing permission prompt | Deny wins; no side effect; session consistent |
| ACP-D06 | DST seed | Workspace switch during prompt | Cancel + detach + join; no cross-root tool |
| ACP-D07 | DST seed | Parent death / UI SIGKILL | Child reaped, jobs killed, no orphan process |
| ACP-D08 | DST seed | Resume with invalid session ID | Structured error; no silent new session |
| ACP-E01 | End-to-end (operator-run, credentialed) | Inspect, diagnose, propose fix, run bounded test, stage VCS | All steps via MDE surfaces, approvals shown, audit complete |

Gates that must remain green for integration: `wright-ui --smoke-test` RSS
< 160 MiB, SHM p50 < 10 us, idle CPU delta 0, zero active timers at idle,
`wright-dock-test`, `wright-terminal-test`, `wright-swarm-test`,
`wright-ipc-test`, and the catastrophe harness seeds. ACP-D01..D08 become new
permanent seeds registered in `tests/catastrophe/verify_matrix.json` with raw
receipts under the existing receipt policy.

---

## 12. Assumption register

| ID | ASSUMED | Why unverified | Verification step |
|---|---|---|---|
| A1 | ACP framing is line-delimited JSON-RPC 2.0 | Not observed locally; only `--help` was run | Protocol probe with a stub client against `opencode acp` in a temp HOME/XDG; capture raw frames |
| A2 | Method names `initialize`, `session/new`, `session/prompt` | ACP specification knowledge, not local evidence | Same probe; record the exact advertised method set and capabilities |
| A3 | `session/load` supports resume | Not observed | Probe with a recorded session; if absent, rely on explicit replay |
| A4 | Cancel is a `session/cancel` notification | Not observed | Probe by cancelling a long prompt |
| A5 | `opencode models` output format | Not run (would touch operator config) | Run only with operator permission in a temp environment; otherwise parse opaque lines |
| A6 | Client methods `fs/read_text_file` and `fs/write_text_file` | ACP specification knowledge | Probe: agent requests them; verify exact names and parameters |
| A7 | Terminal client methods exist and are namespaced `terminal/*` | ACP specification knowledge | Probe with a shell-requiring prompt |
| A8 | `session/new` accepts `mcpServers` | ACP specification knowledge | Probe; if unsupported, defer Channel B or use operator-manual registration |
| A9 | One `opencode acp` process can host multiple sessions | Not observed | Probe two concurrent sessions; if not, cap to one session per process and document the RSS consequence |

No ACP method name, config key, or output field is treated as real until the probe
records it.

---

## 13. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| ACP/OpenCode protocol churn | Adapter breaks on upgrade | Capability negotiation, version pin display, protocol probe tests, no reliance on undocumented fields |
| OpenCode child RSS | Memory pressure on a 23 GiB CPU-only host | Lazy spawn, one child per workspace, RRG admission, measured cap, no idle process |
| Credential boundary confusion | Secret exposure | Never read OpenCode stores; sanitized env; MDE vault out of scope; redaction tests |
| Permission fatigue / accidental allow-all | Unsafe writes | Deny by default, session-scoped always, explicit diff for writes, no auto-approve flags |
| Air-gap overclaim | False security | Declarative egress policy only; deployment firewall required for hard isolation; marked unverified |
| MCP tool over-grant | Agent reaches privileged surfaces | Fixed allowlist, no RPC passthrough, per-tool Tier, audit, operator approval for mutations |
| Session/workspace leakage | Cross-project contamination | One process per workspace, generation IDs, no ID reuse, DST seeds |
| PTY abuse | Resource exhaustion, Lane A starvation | Default deny, operator opt-in, Background lane, job caps, killed on session end |
| CDDRM RPC not integrated | Tool would fabricate results | Mark unavailable until `frontier_cddrm_diagnostics` is dispatched and verified |

---

## 14. Suggested delivery phases (disjoint ownership)

1. Phase 0 - protocol probe (read-only, temp environment, no config access):
   record raw ACP frames, method set, capabilities, session semantics; resolve
   A1-A4, A6-A9.
2. Phase 1 - UI ACP transport and session mapping (`ui/src/wright_acp_client.*`,
   `ui/src/wright_agent_chat_panel.*`), mock-agent tests ACP-U01..U07.
3. Phase 2 - kernel gate wiring and tests ACP-K01..K04 (no new kernel tier
   bypass; only existing RPCs).
4. Phase 3 - Channel A broker and Channel B MCP catalog, ACP-M01..M03.
5. Phase 4 - DST seeds ACP-D01..D08, smoke gates, end-to-end ACP-E01, raw
   receipts, then M sign-off before any commit or push.

Minimum three workers for any fan-out, implementer separate from verifier, no
pod touching another pod's files, serial builds/tests under `-j 2`.
