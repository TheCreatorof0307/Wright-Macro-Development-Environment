# Egress Inventory (docs/EGRESS.md)

Status: **P0 hardening update (2026-12-18)**. This file records the outbound
call-site families verified by repository source inspection. A fully
machine-generated inventory and the offline acceptance suite
(`scripts/offline_acceptance.sh`) remain a P2 deliverable and are not claimed
complete here.

## Rules

- Telemetry, analytics, update checks, and crash reporting: **none by default**.
- Local control plane: Unix-domain socket plus sealed anonymous memfd SHM
  under the operator's runtime directory, with peer-credential checks; no
  external network.
- Every outbound dial-out must be explicit and operator-configured, and must be
  classified here as **default-off**, **on-demand**, or **loopback-only** with
  its required RBAC tier and audit event before merge.
- Adding or changing a `connect`/provider call site requires updating this
  file. Do not add silent background egress.
- The MCP bridge and autoconfig scripts do not open network sockets
  themselves and never read, print, or log credentials or tokens.

## Verified call-site families

| Surface | Classification | Required authority / consent | Audit event | Notes |
|---|---|---|---|---|
| Local daemon control (`crates/wright-kerneld/src/main.rs`, `ui/src/kernel_client.cpp`, `scripts/wright_mcp_server.py`) | loopback-only | per-RPC `required_tier_strict`; bridge mints scoped session from `0600` token file | kernel RBAC audit chain; MCP denials in `~/.local/state/wright-sde/mcp-policy-denials.jsonl` | UDS socket + sealed SHM; peer UID checked; no network |
| Operator-configured agent provider chat (`ui/src/wright_agent_chat_panel.cpp`, `crates/wright-kerneld/src/agent_providers.rs`) | on-demand / default-off | Tier 2 chat unlock; Tier 3 credential changes; credentials stay in the encrypted vault | kernel vault/RBAC audit | Outbound HTTPS only after the operator sends a chat request; plain HTTP requires loopback; default base URLs are the selected provider's API endpoint or local Konektika SEI (`127.0.0.1:8767/api`), Ollama, or llama-server |
| Mesh TLS 1.3 peering (`crates/wright-kerneld/src/pq_trust.rs`, `crates/wright-kerneld/src/mesh_tls.rs`) | on-demand / explicit opt-in | Tier 3 commit; peer-configured keys | mesh/audit journal | X25519MLKEM768 + ML-DSA-65 pinning; disabled in air-gapped state |
| Kernel loopback service probes (`oss_live_fabric.rs`, `oss_telemetry_bridge.rs`, `oss_compute_mesh.rs`, `oss_tensa_immune.rs`, `oss_konektika_native.rs`, `registry.rs`) | loopback-only | per-RPC RBAC tier | kernel audit chain | Connect only to operator/runtime-configured loopback endpoints (telemetry bridge, NII services, BOUND registry); bounded connect timeouts |
| Python session probes (`oss-session/wright_oss_*_probe.py`, `wright_oss_paradigm_bench.py`, `wright_oss_paradigm_demo.py`) | on-demand / loopback-only | operator invokes the script with an explicit host/port | script output / operator session | `urllib.request` calls target the validated loopback base URL supplied by the operator; no background calls |
| Personal Konektika SEI & Lakehouse harness (`oss-session/wright_konektika_harness.py`, allowlisted in `wright_oss_cli.py`) | on-demand / loopback-only (air-gap default) | explicit `--enable-loopback` or `WRIGHT_PERSONAL_KONEKTIKA=1` | canonical RFC-8259 JSON + `receipt_sha256` | Strictly `127.0.0.1` (`:8767`, `:8766`, `:8700`, `:9111`, `:8771`, `:8772`, `:8792`); blocks NIM `:8030` and TENSA honeypot ports (`2222`, `3307`, `5433`, `6380`); attaches shared DuckDB reference lakehouse `read_only=True`; never opens `~/.qwen/konektika.db` |
| MCP stdio bridge (`scripts/wright_mcp_server.py`) | loopback-only | scoped session (`readonly` default; `worker`/`elevated` opt-in); workspace allowlist; command policy | kernel audit chain + policy denial JSONL | Stdio JSON-RPC only; no direct network. `worker`/`elevated` can spawn local commands only via explicit tools; shell requires `WRIGHT_MCP_ALLOW_SHELL=1` and network/privileged/destructive commands are blocked. OS-level egress sandboxing for arbitrary allowed commands is not claimed |
| MCP autoconfig (`scripts/wright_mcp_autoconfig.py`) | on-demand / explicit consent | interactive `y` or `--yes`; `--quiet`/default is plan-only | `~/.local/share/wright-sde/mcp-autoconfig.log` | Invokes installed agent CLIs (`opencode`, `claude`, `codex`, `gemini mcp ...`) locally; performs no direct network I/O |
| Release build/sign/verify (`scripts/build_release.py`, `scripts/verify_release.py`, `scripts/reproducibility_check.py`) | offline | operator invocation | release artifacts / provenance | Local files and `wright-kerneld pq-sign`/`pq-verify`; no update check |
| UI HTML preview (`ui/src/wright_surfaces.cpp`) | offline | none (air-gapped renderer) | blocked-reference count in surface | Strips active markup, event handlers, dangerous URIs and remote loads; QTextBrowser does not execute scripts |
| Workspace backup/restore (`scripts/wright_backup.py`) | offline | operator invocation | archive manifest + per-file SHA-256 | Reads local files; optional OpenSSL encryption via local subprocess; no network |

## Known gaps (not claimed solved)

- `scripts/offline_acceptance.sh` does not exist yet; no automated network
  namespace test currently asserts zero default egress across the whole UI.
- A machine-generated call-site inventory is still pending. The table above is
  maintained by inspection and should be regenerated/verified in CI.
- Allowed shell/worker commands are governed by command policy, not an OS
  network namespace or seccomp filter; defense in depth for spawned processes
  is still future work.
- Agent CLIs invoked by autoconfig may have their own update/network behavior
  when run; Wright only invokes their local `mcp` subcommands after consent.
