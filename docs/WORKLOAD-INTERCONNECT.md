# Workload Interconnect and Replicated General Ledger of Load

Wright MDE allocates optional memory/workload in the kernel and UI through a
dedicated **Workload Interconnect** (`crates/wright-kerneld/src/workload_interconnect.rs`)
with a replicated append-only ledger. The system is modelled on the NII
(Neural Interconnection and Infrastructure System) pattern — dedicated actors
connected by typed events plus a tamper-evident receipt ledger — and follows
the same principle as the Konektika interconnect: no monolithic path and no
single point of failure.

The inline `ping` / `validate_premise` fast path never touches this subsystem
and stays at microsecond scale.

## Topology (no single point of failure)

`wright-kerneld` starts **three independent child replica processes**
(`wright-kerneld --internal-workload-replica --ipc-fd <fd> --replica-id <n> --journal <path>`),
each with its own journal directory:

```
<ledger-root>/replica-1/ledger.jsonl
<ledger-root>/replica-2/ledger.jsonl
<ledger-root>/replica-3/ledger.jsonl
```

- Each replica is a separate OS process with its own memory, process group,
  IPC `socketpair`, and journal file; no replica shares state with another.
- A commit is acknowledged only after the record is appended to the journal
  (`O_APPEND`, `O_NOFOLLOW`, mode `0600`) and `fsync`ed on at least
  **2 of 3 replicas (quorum)** with identical `seq`, `prev_hash`, and
  `entry_hash`.
- A replica that errors, diverges, or is killed is marked unhealthy; with two
  healthy replicas commits continue. With fewer than two healthy replicas the
  interconnect **fails closed** (`WORKLOAD_LEDGER_UNAVAILABLE` /
  `WORKLOAD_LEDGER_NO_QUORUM`) rather than admitting unledgered work.
- On startup the parent reconciles replicas by `(seq, head_hash)` consensus
  (2-of-3), verifies the full hash chain of each quorum member, replays the
  journal, quarantines divergent replicas, and explicitly closes pre-restart
  leases by appending `release` records — a new daemon generation never
  leaks orphaned leases into its budgets.
- Replica journals are created in `0700` directories; symlinked or
  non-directory replica paths are refused.
- Ledger root resolution: `$WRIGHT_SDE_WORKLOAD_LEDGER_DIR`, otherwise
  `$XDG_DATA_HOME/wright-sde/workload-ledger` / `~/.local/share/wright-sde/workload-ledger`
  for the default socket, or `<socket>.workload-ledger` for isolated sockets.

`wright-kerneld` never blocks startup on a missing child: child spawn failures
produce unhealthy replica slots and status reports `quorum_available=false`;
allocations fail closed.

## Ledger schema and hash chain

Schema identifier: `wright-workload-ledger-v1`. Each line is one canonical
JSON record:

```json
{"schema":"wright-workload-ledger-v1","seq":1,"lease_id":"wl-...","action":"grant","owner":"kernel","class":"semantic-graph","bytes":134217728,"profile":"macro","priority":10,"timestamp_ms":1797840000000,"prev_hash":"<64 hex>","entry_hash":"<64 hex>"}
```

- Genesis hash: BLAKE3 of `wright-workload-ledger-genesis-v1`.
- `entry_hash`: BLAKE3 over the domain-separated concatenation of schema,
  `seq`, `lease_id`, `action`, `owner`, `class`, `bytes`, `profile`,
  `priority`, `timestamp_ms`, and `prev_hash`.
- Actions: `grant`, `queue`, `release`, `timeout`. A queued request records a
  `queue` entry; capacity exhaustion records `timeout` and leaves active
  leases intact.
- `workload_status` and `workload_ledger` verify every healthy replica's
  persisted chain before reporting `chain_valid=true`.

## Domain budgets and profile semantics

Budgets are enforced **per owner domain** (`owner` prefix before `:`, e.g.
`kernel:*`, `ui:*`), so UI workload cannot starve kernel caches or vice
versa. Lower Effort Profiles use smaller budgets and queue requests rather
than disabling features:

| Profile | Kernel workload budget | UI workload budget | Max leases/domain |
|---|---:|---:|---:|
| Micro | 128 MiB | 32 MiB | 32 |
| Meso | 192 MiB | 48 MiB | 64 |
| Macro (default) | 256 MiB | 96 MiB | 128 |
| Hyper | 384 MiB | 128 MiB | 192 |
| Frontier | 512 MiB | 160 MiB | 256 |
| Extreme | 768 MiB | 224 MiB | 384 |
| Titan | 1024 MiB | 288 MiB | 512 |

## RPC, CLI and RBAC

| Surface | Method / command | Tier |
|---|---|---|
| RPC | `workload_status` (read-only snapshot, ledger root, domain budgets, replica health, graph-cache stats) | Tier 0 |
| RPC | `workload_ledger` (tail records + per-replica chain verification) | Tier 0 |
| RPC | `workload_allocate` (queues until capacity/timeout; audited; kill-switch blocked) | Tier 2 |
| RPC | `workload_release` (audited; kill-switch blocked) | Tier 2 |
| CLI | `wright-kerneld workload status\|ledger\|allocate\|release` | per-session RBAC |

`workload_allocate` / `workload_release` are registered in
`MUTATING_RPC_AUDIT_ALLOWLIST` and `KILL_SWITCH_BLOCKED_METHODS`.
`workload_status`, `workload_ledger` and `workload_release` run on the
FastControl lane; `workload_allocate` (which may queue) runs on HeavyIo so
queueing never stalls control RPCs.

## Consumers

- **Kernel shared semantic-graph cache** (`graph_cache.rs`): one shared
  `Arc<SemanticGraph>` per workspace generation, admitted under a
  `semantic-graph` lease (128 MiB accounting unit per resident graph).
  Admission uses LRU eviction of unpinned entries and releases their leases;
  in-flight queries pin entries so eviction cannot free a graph in use.
  If another heavy worker built the same root while this worker was indexing,
  the duplicate is discarded and the cached handle returned. Inotify deltas
  refresh unpinned entries in place; overflow or unexplained generation bumps
  evict conservatively. This removes per-worker graph-cache duplication and
  cold-load repetition across heavy workers.
- **UI lazy panels** (`ui/src/main.cpp`, `ui/src/wright_workload.hpp`): every
  lazy dock panel acquires a `ui:panel` lease (owner `ui:panel`) before its
  widget tree is materialised. Hidden idle panels are evictable (LRU) and
  unloaded under UI budget pressure; visible panels are never evicted.
  Backdrops acquire a `ui:backdrop` lease proportional to window pixels.
  Before the kernel connection exists items are tracked pending and committed
  on connect (`reconcile`); after a daemon restart leases are invalidated and
  re-acquired. Removing or unloading a panel releases its lease.
