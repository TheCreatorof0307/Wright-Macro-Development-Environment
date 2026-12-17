# Egress Inventory (docs/EGRESS.md)

Status: **STUB — P0 identity slice (2026-12-18)**. The machine-generated
inventory of every connect/provider call site is a P2 deliverable and is not
claimed complete here.

## Rules

- Telemetry, analytics, update checks, and crash reporting: **none by default**.
- Local control plane: Unix-domain socket (and sealed anonymous memfd SHM)
  on loopback, RBAC-tier checked at dispatch; no external network.
- Every outbound dial-out must be explicit and operator-configured, and must
  be classified here as **default-off**, **on-demand**, or **loopback-only**
  with its required RBAC tier and audit event before merge.
- Adding or changing a `connect`/provider call site requires updating this
  file and the P2 offline acceptance suite (`scripts/offline_acceptance.sh`,
  planned) that asserts zero non-loopback egress by default.

## Known call-site families (to be machine-inventoried in P2)

| Surface | Classification | Required tier | Audit event | Notes |
|---|---|---|---|---|
| Operator-configured agent provider chat (`ui/src/wright_agent_chat_panel.cpp`, kernel provider/vault RPCs) | on-demand / default-off | Tier 2 unlock, Tier 3 credential changes | kernel RBAC/vault audit | HTTPS only after operator sends a chat request; credentials stay in the encrypted vault |
| Mesh TLS 1.3 peering (`crates/wright-kerneld/src/pq_trust.rs`, `mesh_tls.rs`) | on-demand / explicit opt-in | Tier 3 commit | mesh/audit journal | Peer-configured; ML-DSA-65 + BLAKE3 pinning |
| Local daemon control (UDS + sealed SHM, `ui/src/kernel_client.cpp`, `crates/wright-kerneld/src/main.rs`) | loopback-only | per RPC `required_tier_strict` | RBAC audit chain | No network; peer credentials checked |

P0 adds no new dial-outs (release signing/verification CLI is offline and
uses local files only).
