---
title: "Reliability, Lifecycle Interruptions, and Data Integrity for a Production Workspace Suite"
date: 2026-12-18
status: research
scope: "Local-first desktop workspace suite with optional sync/cloud accounts; Wright MDE reliability posture"
evidence_cutoff: "2026-12-18"
---

# Reliability, Lifecycle Interruptions, and Data Integrity

## 1. Scope, Method, and Evidence Labels

This research note grounds reliability requirements for a production all-in-one
workspace suite (editor, terminal, VCS, build/CI, creative and CAD tools, agent
tooling) that is local-first and may optionally sync or back to an account.
It covers data safety, interruption handling, sync/offline design, observability,
release/update integrity, a verified posture review of Wright MDE in this
repository, a failure-mode matrix, and a prioritized hardening plan.

Evidence labels used throughout:

- **[VERIFIED]** Directly observed in repository source/docs read on 2026-12-18,
  or in an official reference fetched on 2026-12-18. This report did not execute
  Wright test suites; code-inspection claims are marked accordingly.
- **[STANDARD]** Published guidance from an official specification or vendor.
- **[RECOMMENDED]** Proposed engineering control or target for the product; not
  yet implemented or measured.

No performance numbers, durability percentages, or incident statistics are
invented here. Numeric targets are explicitly labeled as recommendations.

## 2. Data Safety and Consistency

### 2.1 Atomic file replacement and durability

[STANDARD] A portable crash-safe file replacement is: write a temporary file in
the same directory, flush application buffers, `fsync` the file, rename over
the destination, then `fsync` the parent directory. POSIX `rename(2)` is atomic
within one filesystem; durability of the rename itself requires the directory
sync. SQLite documents the same ordering discipline and the many ways it is
broken by applications (unflushed writes, unsafe rollback journals, copying
live databases, network filesystems).

[RECOMMENDED] Product rules:

- All user-visible document writes use temp-file + fsync + rename + dir fsync;
  never truncate-in-place.
- Writes larger than a bounded memory budget stream to the temp file and check
  free space before starting; a failed write never overwrites the original.
- Multi-file operations (rename + cross-reference updates, project manifests,
  plugin installs) use a single transaction journal with a terminal commit
  marker and an authenticated/checksummed pre-image record.
- Optimistic concurrency uses content hashes/ETags checked under an exclusive
  cross-process lock; external tools modifying the same workspace must cause a
  detectable conflict, not a silent overwrite.
- Durability is configurable per data class: user documents and journals use
  full fsync on commit; rebuildable indexes may relax fsync and be rebuilt.

[VERIFIED, Wright] `crates/wright-kerneld/src/crud.rs` implements transactional
workspace CRUD with BLAKE3 ETag optimistic concurrency, a cross-process
`flock` (`.crud.lock`), pre-image rollback journals under `.wright/tx/`, synced
atomic writes and parent-directory fsyncs (`ffi_arena::atomic_write_synced_at`),
a 4 MiB transactional file cap, and path/secret/symlink/FIFO rejection. Startup
recovery in `main.rs:recover_incomplete_transactions` rolls back `IN_PROGRESS`
journals only when the journal MAC verifies, and retains malformed or
unauthenticated journals for manual recovery. Trash deletion moves entries into
`.wright/trash/<tombstone_id>/` with a manifest; restore refuses to overwrite an
existing target and verifies BLAKE3 content parity.

### 2.2 Storage engines, WAL, checkpoints, and integrity checks

[STANDARD] SQLite WAL mode lets readers proceed during a write and recovers from
crash by replaying the WAL; checkpointing moves WAL pages back into the database.
`PRAGMA synchronous` governs how aggressively SQLite syncs; `FULL` is the durable
choice in WAL mode. Integrity checks (`PRAGMA integrity_check`/`quick_check`) and
the online backup API are the supported ways to validate and snapshot live
databases. Copying only the main database file while a WAL exists, or deleting
sidecar files mid-flight, is a documented corruption vector. PostgreSQL's WAL
and continuous archiving/PITR documentation define the same separation between
write-ahead durability, base backups, and replay to a recovery target.

[VERIFIED, Wright] `crates/wright-kerneld/src/maia_ir.rs` (`mod sealed`) opens
every sealed workspace store with SQLite WAL, `synchronous=FULL`,
`wal_autocheckpoint=256`, defensive mode, triggers disabled, trusted schema off,
bounded value/page/database caps (32 MiB), `O_NOFOLLOW`, an exclusive `flock`,
owner/mode/inode verification, schema allowlisting, and `PRAGMA quick_check(1)`.
Each store has an external keyed-BLAKE3 anchor. Writes publish a signed
two-phase old-to-new transition anchor before `COMMIT`; a crash on either side
of commit admits only one of the two authenticated snapshots. Startup fails
closed if database, anchor, marker, or sidecar state is inconsistent.

[RECOMMENDED] Add to this engine: periodic `integrity_check` scheduling on idle,
automatic rebuild of derived indexes on corruption, key-rotation/re-wrap
support, and a tested restore-from-backup path that does not depend on the
original anchor chain surviving. Note that a database and its anchor stored on
the same disk are not a backup; disk loss or ransomware destroys both.
[VERIFIED, Wright] `frontier_cddrm.rs` declares sealed journals RPO=0 and
rebuildable caches RPO>0, and the README states full CDDRM sealed
journal/break-glass persistence remains gated/pending.

### 2.3 Content addressing, versioning, and immutable snapshots

[STANDARD] Git's object model shows a durable pattern: content-addressed blobs
(identity = hash of content), trees/manifests referencing blobs, commits
forming a chain, `git fsck` for reachability/integrity checking, and reflog/
unreachable-object retention for undo. Content addressing gives free
deduplication, corruption detection, and verify-before-use, but an attacker who
can rewrite both content and references can rewrite history; tamper evidence
needs an independent anchor (signed head, witness, or off-host record).

[RECOMMENDED] Keep three distinct layers:

1. **Working transaction layer:** rollback journal for a single operation.
2. **Version/snapshot layer:** user-checkpointed snapshots and automatic
   pre-destructive snapshots, content-addressed, deduplicated, with metadata
   manifests and restore dry-run.
3. **Backup layer:** asynchronous, encrypted, point-in-time copies outside the
   primary failure domain with retention and restore drills.

[VERIFIED, Wright] The repository includes WrightVCS snapshots/commits/restore/
merge/attest and Git import/export (`vcs.rs`, `vcs_bridge.rs`), VCS head anchors
and a machine anchor key (`vcs.rs`), and flight-recorder journals with chained
event MACs, checkpoints, and single-owner standby claim (`flight_recorder.rs`).
Creative Studio has undo/redo snapshots and sealed render receipts; CAD has
authenticated documents and 32-step authenticated undo/redo. No general
workspace-wide backup archive with retention/PITR was found in the inspected
source or scripts.

### 2.4 Tamper-evident audit logs

[STANDARD] OWASP logging guidance calls for protecting log integrity and
preventing log injection/forging; append-only or hash-chained logs with
independent anchors are appropriate for security-relevant events. A chain alone
detects interior edits and truncation only when the expected head is known
externally; otherwise an attacker can truncate the tail or replace the whole
file. Off-host checkpoints or signed receipts close that gap.

[VERIFIED, Wright] `rbac.rs` maintains a keyed-BLAKE3 hash-chained JSONL audit
journal pinned to a per-user state path (`~/.local/state/wright-sde/audit-journal.jsonl`
by default), with exclusive flock, bounded line reads, fsync on append and
witness update, head anchor and external monotonic witness, rollback detection,
poisoning on failed durable append, explicit legacy-log migration, and
PQ-signed audit checkpoint support (`pq_sign_audit_checkpoint`). Tests in
`rbac.rs` cover rollback, tamper, wrong key, locked-writer migration, and
append-failure rollback.

### 2.5 Backup encryption, retention, point-in-time recovery, and restore tests

[STANDARD] NIST SP 800-34 Rev. 1 defines contingency planning around business
impact analysis, recovery objectives (RTO/RPO), alternate processing/storage,
and testing; NIST SP 800-209 covers storage security (encryption at rest, key
management, replication, integrity, media sanitization). Practical retention
engines (restic `forget`, Borg `prune`) make policy explicit: keep a bounded
number of hourly/daily/weekly/monthly snapshots, verify restores, and never
delete the only copy before verifying a new one.

[RECOMMENDED] Minimum production backup contract:

- **What:** user documents, workspace metadata, sealed stores (with a consistent
  snapshot method), credentials vault metadata (not plaintext keys), audit
  journal tail, project databases, and plugin/settings manifests.
- **How:** encrypted client-side (AEAD with key derived from operator secret or
  OS keystore), content-addressed chunks, manifest snapshot; backups never include
  live WAL/SHM copies taken without SQLite backup API or a stopped/checkpointed
  quiesce protocol.
- **Retention:** documented generations (for example, keep 7 daily, 4 weekly,
  12 monthly as a configurable default), legal-hold/immutable option, and
  explicit "delete backup" flow that is audited.
- **PITR:** for cloud/account sync, server-side versioning plus client snapshots;
  for local stores, per-commit snapshot or WAL archive; define RPO/RTO in the
  product contract.
- **Restore drills:** automated scheduled test that restores into a temp
  directory, verifies hashes and DB quick_check, compares file manifest, and
  emits a receipt. A backup that has never been restored is unverified.

## 3. Lifecycle Interruptions

[VERIFIED, Wright] Existing controls: CRUD rollback journal replay on startup;
sealed SQLite WAL + `synchronous=FULL` + signed transition anchor; audit journal
fsync/witness; job process groups with bounded 2 MiB output rings and
SIGTERM-to-SIGKILL escalation (`supervisor.rs`); plugin execution in a child
with seccomp network restrictions and bounded timeout 50-30,000 ms, default 5,000
ms (`synthesis.rs`); CI stage timeout clamped 1-300 seconds; `MAX_INOTIFY_WATCHES = 8192`
with coalesced watcher events (`main.rs`); rapid resource-governance and CDDRM
tabletop state machines exist as deterministic planning/assessment engines.

[STANDARD] systemd defines restart policies (`Restart=`, backoff), watchdog
liveness via `sd_notify`, stop timeouts, and resource controls (cgroups v2 CPU,
memory, tasks, I/O). These are the reference semantics for supervising a
long-running daemon and containing runaway child work on Linux. Note that
process groups alone do not cap RSS or CPU; cgroup/rlimit enforcement is needed
for memory bombs and spin loops. Laptop thermal throttling and memory pressure
are normal operating conditions, not exceptional faults; scheduling policy must
degrade gracefully rather than corrupt state.

Key interruption expectations to specify and test:

| Interruption | Required behavior and testable invariant |
|---|---|
| OS crash / power loss | Committed data survives; uncommitted transaction leaves old or new state, never mixed; startup recovery is idempotent. |
| App crash / update restart | In-flight editor buffers have crash-recovery snapshots or autosave journal; daemon restarts without orphaning jobs; stale locks are advisory flock (released by kernel) not lockfiles requiring manual deletion. |
| Kernel/daemon restart | Clients reconnect with bounded backoff; job ownership is explicit; orphan PTY children are reaped or killed via process-group/session rules; no duplicate job claims. |
| Network drop / sync interruption | Local work always succeeds; outbox persists; retries are idempotent and ordered; partial upload never commits a corrupt remote object. |
| Storage full (`ENOSPC`) | Save fails with a clear error and preserves the previous file; temp files cleaned; SQLite returns disk-full cleanly; index/backup pauses; reserved-space or quota check warns before full. |
| Permission errors (`EACCES`, `EROFS`) | Fail closed with actionable error; never fall back to weaker permissions; sealed stores verify owner/mode and refuse foreign dirs. |
| File lock / rename / delete races | Lock ordering avoids deadlock; OCC detects external modification; delete-to-trash is atomic; watcher tolerates moves/deletes without losing index consistency. |
| Concurrent writers | One kernel lock per store/workspace mutation; unique temp names; no lost update; conflict surfaced to caller. |
| Upgrade/migration rollback | Schema version checked before write; backup/snapshot taken before migration; failed migration rolls back or restores snapshot; binary downgrade refuses newer schema with clear message. |
| Plugin crash / runaway | Plugin isolated in subprocess with timeout, seccomp, output cap, memory/CPU cap; crash never takes down daemon; quarantined output never auto-applied. |
| Runaway jobs | Per-job timeout, output ring cap, process-group kill, concurrency caps, cgroup memory/CPU limits, admission shed under pressure. |
| Memory pressure / thermal | Pressure-aware scheduling sheds background work first; foreground input/autosave keeps latency; no OOM-kill of stateful daemon without checkpoint. |

[RECOMMENDED] Add fault-injection tests rather than relying on code review:
simulated SIGKILL at each write/rename/commit boundary, temp-full/ENOSPC
injection on the state and workspace filesystems, read-only remount, abrupt
network cut mid-upload, duplicate client retry, and a memory/CPU hog child to
prove containment.

## 4. Sync/Offline Architecture

### 4.1 Model choice: CRDT/OT vs last-write-wins vs conflict copies

[STANDARD] File-sync products that treat files as opaque byte streams cannot
merge concurrent edits. Dropbox creates a "conflicted copy" file when two
devices edit the same file, preserving both versions and requiring manual
reconciliation; version history keeps prior file versions for a plan-dependent
window. Syncthing similarly preserves conflicting versions and relies on
filesystem change detection and explicit conflict resolution. Google Drive
documents separate version history and offline access behavior. These designs
prioritize "do not silently lose data" over automatic merge.

[STANDARD] Local-first software research (Ink & Switch) argues for user
ownership, offline usability, multi-device collaboration, and conflict handling
through CRDTs rather than server-centric last-write-wins. CRDTs (Automerge, Yjs)
converge without a central sequencer; operational transform (OT) used in
collaborative editors such as Figma's multiplayer engine requires a central
ordering service for document operations. Both are appropriate for structured
documents; neither makes an arbitrary binary file mergeable.

[RECOMMENDED] Use a tiered model, stated in the product contract:

- **Structured collaborative documents (notes, timelines, CAD parameters):**
  CRDT/OT with per-object schema, version vectors, tombstones, and deterministic
  merge; expose "review changes" rather than silent merging for destructive
  operations.
- **Single-writer source/text files:** operation log + ETag/base-revision; on
  concurrent divergence, keep both versions with a visible merge UI (3-way diff
  with base), never silently overwrite. Editor cursor/selection sync is an
  ephemeral presence channel, not persisted state; scope it per document/session
  with revocation and do not ship keystroke content to sync storage unless
  document collaboration is enabled.
- **Opaque binaries/media:** last-write-wins only when explicitly chosen; default
  to conflict copies with preserved metadata and quarantine, as Dropbox and
  Syncthing do.
- **Offline-first expectation:** all local reads/writes complete without
  network; sync is background, cancellable, resumable, and never blocks saves.
  Show per-item sync state (pending, synced, conflict, error) and a persistent
  outbox count.

### 4.2 Operation logs and conflict UX

[RECOMMENDED] Persist a signed/authenticated operation log (actor, base
revision/root, target revision, delta, timestamp logical clock, idempotency key)
with deduplication on replay. Provide explicit resolution actions: keep local,
keep remote, open 3-way merge, save both, and restore previous version. Record
the resolution in the audit log. Test crash between receiving a remote delta and
committing local state: the delta must be applied exactly once.

### 4.3 File watching limits

[STANDARD] Linux inotify requires one watch per directory and is subject to
per-user `max_user_watches` and `max_queued_events`; event queue overflow
produces `IN_Q_OVERFLOW` and lost events. Recursive trees can exhaust watches;
network filesystems and some bind mounts vary in support.

[VERIFIED, Wright] `main.rs` caps watched paths at 8,192, runs a coalescing
watcher, and exposes a `watch_limit_reached` flag; `workspace_scan.rs` provides
canonical confinement and ignore/secret handling. [RECOMMENDED] Define behavior
when the cap or queue overflow is hit: mark index stale, schedule full rescan,
and surface a workspace health warning; test with rapid bulk renames and a tree
exceeding the watch cap.

### 4.4 Capability-earned trust and sync transport

[VERIFIED, Wright] `sync_mesh.rs` implements an offline-first, transport-
independent signed delta journal. State A (air-gapped) queues local work but
cannot ingest network traffic; State B is an explicit admission gate. Peers are
enrolled by ID, org, key fingerprint, and allowed delta kinds, with limits
(256 peers), no resurrection/rebinding, revocation, digest-only deltas, a strict
allowlisted counter-summary schema, raw-source rejection counter, replay
rejection, and fail-closed `SYNC_CONFLICT` when a fork is queued from a stale
base. It deliberately exchanges only digests and aggregate counters, not raw
source.

[RECOMMENDED] Extend this to a user-facing sync design: per-device pairing with
explicit capability grants (which folders/kinds sync, read vs write),
revocation and key rotation, encrypted transport plus at-rest encryption,
per-peer audit, and no implicit trust from network reachability. A conflict
should produce an explicit conflict object plus operator resolution flow, not
only a rejected call.

## 5. Observability and SLOs for a Desktop Workspace Product

[RECOMMENDED] Observability must be local-first and privacy-preserving:

- **Structured logs:** local JSONL with timestamp, component, severity, event
  ID, correlation/request ID, bounded fields; redact secrets and file content by
  default. [STANDARD] OWASP logging guidance: no credentials, session tokens, or
  sensitive content in logs; protect integrity and access.
- **Diagnostic bundle:** one-click, operator-reviewed archive containing version,
  recent redacted logs, health snapshot, store integrity status, config summary,
  active process/job list, and platform info. Explicit preview and redaction
  before export; never auto-upload. [STANDARD] NIST Privacy Framework and
  Mozilla's crash-report help page show informed, user-controlled reporting
  models.
- **Crash reporting consent:** off by default; explicit opt-in with data
  inventory; local crash dumps retained for inspection; optional upload uses
  content-minimized stack traces; separate consent per data type; audit the
  upload. Never silently send workspace paths, source text, or environment
  variables.
- **Health checks:** daemon liveness/version, UDS peer identity, sealed store
  integrity/quick_check summary, anchor/witness status, watcher saturation,
  job count and queue age, disk free threshold, thermal/pressure state.
- **Performance budgets:** ratify concrete targets and enforce in CI on a quiet
  reference host with recorded receipts, like ADR-0001 does for SHM RTT.

Verified baseline: [VERIFIED, Wright] `docs/adr/2026-12-18-f6-shm-latency-sla.md`
records N=10,000 idle pings with load checks, measured p50 5,909 ns in the
protocol run (exploratory runs measured 4,676-5,432 ns) and rebaselines the
SHM ping p50 SLA to 10,000 ns; `scripts/f6_idle_bench.py`,
`oss-session/wright_oss_bench.py`, and `oss_metrics_export.rs` (OpenMetrics 1.0
local metrics, telemetry="local-only") exist. `docs/EGRESS.md` states telemetry,
analytics, update checks, and crash reporting are none by default, and marks the
egress inventory as a P2 stub.

Recommended SLO/budget table (targets to be calibrated, not measured claims):

| Area | Proposed budget | Measurement |
|---|---|---|
| Cold UI start to interactive | < 2 s on reference laptop, empty workspace | timed smoke test, median of N runs |
| Warm open of 10k-file workspace | < 1 s explorer/first editor | timed harness |
| Incremental edit-to-diagnostics | p95 < 300 ms | instrumented editor test |
| Full index 10k files | < 30 s background, cancellable | bench script |
| Idle daemon RSS | documented baseline + cap | `/proc` sampling |
| Background job admission under memory pressure | foreground save < 100 ms p99 | pressure simulation |
| Crash/restart recovery | < 5 s to restore session/unsaved recovery | kill/restart test |
| Local durability | 0 acknowledged writes lost (RPO=0 for committed) | fault-injection suite |
| Backup restore drill | verifies within documented RTO, e.g. 5 min for 1 GiB | scheduled receipt |

## 6. Update and Release Packaging

[STANDARD] Signed update systems should follow TUF's roles and metadata
(freshness, rollback/freeze protection, threshold signatures, key rotation), or
Sigstore/in-toto/SLSA for build provenance and signing. Platform trust adds OS
code signing and notarization (Apple notarization for macOS; Authenticode tools
on Windows), while Linux distribution channels have their own signing models
(Flatpak sandbox permissions and OSTree-style updates, AppImage self-contained
bundles, freedesktop desktop entries and xdg-desktop-portal for Wayland-safe
file access).

[VERIFIED, Wright] `scripts/build_release.py` builds a deterministic tarball
excluding runtime/VCS state, emits `SHA256SUMS`, `provenance.json`, Cargo.lock
SBOM, and detached ML-DSA-65 signatures via `wright-kerneld pq-sign`.
`scripts/verify_release.py` verifies hashes, manifest confinement, provenance,
and signatures (fail-closed on claimed-but-invalid signatures).
`scripts/reproducibility_check.py` compares independent builds; CI release
workflow is tag-driven and requires tag = `VERSION`. `oss_fleet.rs` includes
QEMU A/B OTA deployment with authenticated rollback state for fleet images.

[RECOMMENDED] Gaps to close for desktop updates:

- **Signed update metadata and anti-rollback:** version, channel, minimum
  schema, artifact hashes, expiry, and rollback floor (TUF-style or equivalent);
  refuse older metadata and unexpected downgrades.
- **Staged rollout:** percentage cohorts, health gates (startup success,
  crash-free session threshold), halt and rollback controls, and an offline
  manual rollback path.
- **Sandboxed install layout:** versioned app directories plus atomic pointer
  swap, keeping previous version until next launch succeeds; migrations gated by
  schema version and reversible/backed-up.
- **OS packaging:** Linux desktop entry plus Flatpak (portal-based file access),
  AppImage as fallback; macOS signed + notarized bundle; Windows signed
  installer (Authenticode). Test Wayland-only desktop sessions (no X11 tools),
  file dialogs via portals, and update failure at download/verify/swap/start.
- **Plugin compatibility:** manifest with host API version range, capability
  declarations, per-plugin signed index, quarantine on repeated crashes, and a
  compatibility test matrix run against release candidates.
- **Rollback of data:** binary downgrade must refuse incompatible newer store
  schemas safely or open a read-only export path; never blindly write older
  format over newer state.

## 7. Wright MDE Current Local Reliability Posture

Verified by source/docs inspection on 2026-12-18 (no tests executed in this
review). Strengths: fail-closed sealed stores with WAL + external anchors,
authenticated rollback journals, trash restore, hash-chained anchored audit log,
checkpointed execution journals, signed provenance release artifacts, explicit
workspace provisioning, process-group job control, seccomp-restricted plugins,
and strong path/symlink confinement.

| Area | Current evidence (verified in repo) | Failure scenario | Target control | Test / receipt criterion |
|---|---|---|---|---|
| Atomic writes / OCC / crash rollback | `crud.rs` flock + BLAKE3 ETag + `.wright/tx/` pre-image journal + synced atomic write/dir fsync; `main.rs` MAC-verified startup recovery | Crash between multiple writes or ENOSPC mid-save | Keep design; add phase-by-phase fault injection and ENOSPC tests | Kill/restart at each phase yields old or new complete state, no orphan tx; hashes match; test receipt |
| Trash / undo / history | CRUD trash + BLAKE3 restore; VCS snapshot/restore; Creative undo/redo; CAD 32-step authenticated undo | Deleted file restored after long delay or disk pressure; trash grows unbounded | Retention/quota policy, purge audit, restore dry-run | Restore after daemon restart parity check; quota accounting test; purge receipt |
| Sealed stores | `maia_ir.rs::sealed`: WAL, `synchronous=FULL`, autocheckpoint 256, schema allowlist, quick_check, 32 MiB cap, flock, two-phase external anchor; fail-closed | Lost/corrupt DB+anchor, lost anchor key, disk loss, schema drift | Backup/PITR, key recovery/re-wrap, integrity scrub scheduling | Restore-from-backup drill; tamper/corrupt/lost-key matrix all fail closed with explicit error; receipts |
| Audit log | `rbac.rs` keyed chain, fsync append + witness, flock, external monotonic witness, rollback/tamper tests, PQ checkpoint support | Whole-disk rewrite/rollback; log growth; same-host witness destroyed with disk | Off-host/witness escrow, retention/rotation, checkpoint verification command | Offline rollback with and without witness detected; checkpoint verify receipt; rotation preserves chain |
| Journals / checkpoints | `flight_recorder.rs` chained event MACs, checkpoints, single-owner standby claim, tamper/tail-loss tests; `sync_mesh.rs` journal | Daemon dies mid-stage; stale owner PID; duplicate standby | Generalize durable job/operation checkpointing to supervisor jobs and migrations | Kill mid-stage, standby claim exactly once, replay bundle matches; no duplicate side effect |
| Provisioning | `provision_workspace_stores` initializes 17 sealed stores + machine anchor; explicit markers; `workspace_provision` RPC | Crash midway leaves partially provisioned workspace; user opens wrong directory | Idempotent resumed provisioning + atomic "workspace ready" marker/rollback report | Interrupt provisioning at each store; re-run completes deterministically; partial state never treated as ready |
| Backup / export / restore | VCS + trash + Git export/import exist; no full-workspace encrypted backup/retention/PITR tool found in inspected paths | Disk loss, ransomware, bad migration, accidental mass delete | Encrypted snapshot backup with retention, verify, restore drill, PITR | Scheduled backup receipt + restore into clean dir passes hash manifest and quick_check; documented RPO/RTO |
| Sync / offline / conflicts | `sync_mesh.rs` signed digest-only delta journal, State A/B gate, peer allowlist/revocation, replay reject, `SYNC_CONFLICT`; no raw file sync | Concurrent edits across devices; stale base; partial sync | Explicit conflict objects, 3-way merge UI, file-content sync protocol with encryption | Fork test creates conflict record, both versions recoverable, resolution audited; idempotent replay test |
| Jobs / plugins / resource bounds | `supervisor.rs` process groups, 2 MiB output rings, timeout/SIGKILL escalation; `synthesis.rs` subprocess + seccomp + 50-30,000 ms timeout; `rapid_governance.rs` / CDDRM plan engines | Memory-bomb job, CPU spin, thermal throttle, fork storm | cgroup v2/rlimit enforcement wired to live admission; job checkpointing | Hog child stays within RSS/CPU cap; daemon responsive; pressure event sheds background work with receipt |
| File watching / races | `main.rs` 8,192-watch cap + coalescing; `workspace_scan.rs` confinement; CRUD lock | Watch exhaustion/queue overflow; bulk rename loses index events | Stale-index flag + full rescan; watch overflow telemetry and repair | Exceed watch cap and churn 10k renames; index matches filesystem after repair; warning shown |
| Migration / downgrade | Exact schema allowlists; `rbac.rs` schema version rejection; explicit legacy audit migration; no versioned migration/downgrade suite found | Upgrade crash mid-migration; older binary opens newer store | Versioned migration registry, pre-migration snapshot, rollback and downgrade refusal tests | Fixture store N→N+1→N; failed migration restores snapshot; downgrade fails safely or exports read-only |
| Update / packaging | Deterministic tarball, SHA256SUMS, provenance, ML-DSA-65 signatures, reproducibility check; no desktop OS packages, update channel, staged rollout, or app-level rollback found | Partial update, tampered metadata, bad release, Wayland packaging issues | Signed update metadata, staged rollout, A/B app dirs, Flatpak/AppImage/Windows/macOS packaging | Tampered bundle rejected; forced update failure rolls back to previous version; package smoke tests on target Oses |
| Observability / SLOs | Local OpenMetrics exporter, UDS benchmark, ADR-0001 10 us SHM p50 SLA; `docs/EGRESS.md` says no default telemetry; no crash consent flow, diagnostic bundle, startup/index/memory budgets found | Silent performance regression; unsupported crash diagnosis; privacy leak if reports added | Diagnostic bundle with redaction preview; CI perf budgets; opt-in crash reporting; SLO dashboard | Budget gate fails on regression with raw receipt; bundle redaction test; crash upload impossible without consent |

## 8. Failure-Mode Matrix

| Trigger | Symptom | Data impact | Detection | Recovery | Prevention |
|---|---|---|---|---|---|
| Power loss during CRUD transaction | Daemon restarts; leftover `.wright/tx` | None if journal intact; old state restored | Startup recovery count/log; tx journal retained on MAC failure | Automatic rollback or manual recovery | fsync ordering, MAC'd journal, fault injection |
| Power loss around sealed store commit | Anchor may hold old+new transition | Old or new snapshot only | Anchor length 192 transition accepted on load | Startup publishes winning anchor | Two-phase intent anchor; tests |
| Crash/restart during app update | App fails to start or old/new mixed files | Update incomplete, user data intact | Version/health check at launch | Atomic directory swap back to previous; verify signature | Versioned app dirs, signed manifest, post-update health gate |
| ENOSPC during save/backup/index | Save error; SQLite disk-full | Original file preserved; backup incomplete | Temp write/`SQLITE_FULL` error, free-space monitor | Clean temp, free space, retry; pause indexing/backup | Preflight space check, quota warning, reserved headroom |
| Permission/read-only filesystem | Refused store open or write | None; fail closed | Owner/mode checks, errno surfaced | Correct permissions or choose writable workspace | Explicit 0700/0600 checks, clear UI remediation |
| Concurrent external file edit | ETag conflict error; editor dirty buffer | No silent overwrite | OCC hash mismatch under lock | Reload/merge UI; save-as copy | OCC + lock + visible conflict UX |
| Rename/delete race with watcher | Missing/duplicate explorer entry | Index stale only | Inotify overflow/rename events; stale check | Full rescan; reconcile index | Coalescing, overflow flag, periodic verify |
| Runaway job / memory bomb | Fan noise, UI lag, OOM kill risk | Unsaved editor work at risk | Pressure sensors, cgroup events, watchdog | Kill process group; shed background; autosave recovery | cgroup/rlimit caps, timeouts, pressure-aware admission |
| Plugin crash / seccomp denial | Plugin exits, daemon alive | None; candidate patch quarantined | Nonzero exit/signal, timeout | Disable plugin for session; report; no auto-apply | Timeout, seccomp, quarantine, crash loop quarantine |
| DB/anchor/WAL corruption or tamper | Store refuses open | Store unavailable until recovery | quick_check, schema allowlist, anchor MAC mismatch | Restore from encrypted backup + re-anchor explicit recovery | Backups, restore drills, scrub, redundancy |
| Audit log rollback/tamper | Chain mismatch or witness regression | Audit history suspect | MAC chain, witness comparison, signed checkpoints | Restore from off-host witness; incident review | Off-host checkpoints, protected permissions, monitoring |
| Offline fork / partial sync | `SYNC_CONFLICT` or pending outbox | Both edits preserved if conflict UX exists | Base-root mismatch, pending count, retry errors | Keep/merge/resolve; resume outbox idempotently | Operation log, conflict objects, idempotency keys |
| Watch limit / queue overflow | Filesystem changes missed | Index stale, not user files | `watch_limit_reached`, overflow event | Full rescan marker | Raise limits advisory, overflow fallback, tests |
| Anchor key loss or foreign `.wright` | All sealed stores refuse load | Blocked workspace access | Missing key / integrity error | Restore key from operator backup or explicit re-provision from backup | Documented key escrow/recovery, backup of config |
| Malicious/tampered release download | Verification failure or unexpected downgrade | Potential code execution if unchecked | Signature/hash/provenance failure; version check | Reject, keep current version, alert | Signed metadata, TUF-style freshness/rollback, staged rollout |

## 9. Prioritized Hardening Checklist

### P0 — Protect user data and recoverability

1. **Whole-workspace backup and restore command.** Acceptance: encrypted backup of files, sealed stores (consistent SQLite snapshot/quiesce), trash/VCS metadata; restore into clean dir verifies hash manifest, DB quick_check, audit chain, and sample file opens; emits RPO/RTO receipt; tested after primary deletion/corruption.
2. **Fault-injection crash/ENOSPC suite.** Acceptance: automated SIGKILL/EIO/ENOSPC injection at every phase boundary of CRUD write, trash restore, sealed commit, and audit append; each asserts old-or-new state and zero orphan temp/journal artifacts after recovery.
3. **Live resource containment for jobs and plugins.** Acceptance: memory-bomb and CPU-spin children capped via cgroup v2 or rlimit; daemon stays responsive; timeout kills whole process group; failure recorded; receipt includes peak RSS/CPU.
4. **Signed update metadata and rollback-capable install.** Acceptance: ML-DSA-65 (or TUF-style) signed manifest with version/rollback floor; corrupt download rejected before swap; startup health-gate failure auto-restores previous version with receipt.
5. **Migration and downgrade safety.** Acceptance: versioned migration per schema; pre-migration snapshot; crash mid-migration restores snapshot; older binary refuses newer schema without modifying it; fixture matrix passes.
6. **Off-host audit witness/checkpoint procedure.** Acceptance: signed audit checkpoint exportable to operator-chosen secondary location; whole-log rollback detected against it; verification tool and receipt.

### P1 — Production robustness and UX

7. **Sync conflict objects and resolution flow.** Acceptance: two offline edits of one base retain both versions with visible conflict; keep-local/keep-remote/3-way-merge actions resolve and audit; idempotent replay applies once.
8. **Watcher-overflow and large-tree rescan fallback.** Acceptance: tree exceeding watch cap plus 10k rapid renames sets stale flag, triggers full rescan, and final index equals filesystem snapshot.
9. **Performance budgets in CI.** Acceptance: startup, 10k-file index, search latency, idle RSS, and edit-to-diagnostics scripts run on a quiet host, fail on regression, and attach raw JSON receipts; thresholds recorded in ADR.
10. **Diagnostic bundle with redaction preview.** Acceptance: excludes credentials/source text by default, previews before export, includes health/integrity/job summary; secret-canary test proves no leakage.
11. **Sealed store scrub and derived-index rebuild.** Acceptance: idle quick_check recorded; corrupt derived index rebuilt without touching sealed journal; corrupt sealed store fails closed and points to restore path.
12. **Plugin compatibility and crash-loop quarantine.** Acceptance: manifest API range enforced; repeated crash/timeout disables plugin with audit/UI notice; host survives.
13. **OS packaging and Wayland/portal smoke tests.** Acceptance: Linux desktop entry/Flatpak/AppImage, Windows signed installer, macOS signed/notarized app built from release pipeline; Wayland-only smoke test saves via portal.

### P2 — Operational maturity and privacy

14. **Opt-in crash reporting with data inventory.** Acceptance: default off; per-data-type consent; preview/redaction; upload audited and listed in `docs/EGRESS.md`; test proves no network without consent.
15. **SLO dashboard and alerting from local metrics.** Acceptance: OpenMetrics export covers latency, recovery, integrity, watcher saturation, job failures, disk headroom; documented alert thresholds.
16. **Point-in-time recovery for cloud/account tier.** Acceptance: remote versions plus client snapshots restore to a timestamp; restore drill verifies content/conflicts; deletion/retention policy documented.
17. **Periodic tabletop-to-live wiring for CDDRM/rapid governance.** Acceptance: live storage/thermal/memory/journal faults drive deterministic recovery plans; break-glass flow tested with operator acknowledgement.

## 10. References

All URLs checked reachable on 2026-12-18; accessed 2026-12-18.

1. SQLite: Write-Ahead Logging. https://www.sqlite.org/wal.html
2. SQLite: How To Corrupt An SQLite Database File. https://www.sqlite.org/howtocorrupt.html
3. SQLite: Atomic Commit In SQLite. https://www.sqlite.org/atomiccommit.html
4. SQLite: PRAGMA Statements. https://www.sqlite.org/pragma.html
5. SQLite: Online Backup API. https://www.sqlite.org/backup.html
6. PostgreSQL: Write-Ahead Logging. https://www.postgresql.org/docs/current/wal.html
7. PostgreSQL: Continuous Archiving and Point-in-Time Recovery. https://www.postgresql.org/docs/current/continuous-archiving.html
8. Linux kernel: ext4 Journal (jbd2). https://www.kernel.org/doc/html/latest/filesystems/ext4/journal.html
9. Linux man-pages: rename(2). https://man7.org/linux/man-pages/man2/rename.2.html
10. Linux man-pages: inotify(7). https://man7.org/linux/man-pages/man7/inotify.7.html
11. systemd.service(5). https://man7.org/linux/man-pages/man5/systemd.service.5.html
12. systemd.resource-control(5). https://man7.org/linux/man-pages/man5/systemd.resource-control.5.html
13. sd_notify(3). https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html
14. Git: git-fsck. https://git-scm.com/docs/git-fsck
15. Syncthing: Syncing. https://docs.syncthing.net/users/syncing.html
16. Syncthing: FAQ (conflicts and limits). https://docs.syncthing.net/users/faq.html
17. Dropbox Help: What's a conflicted copy? https://help.dropbox.com/organize/conflicted-copy
18. Dropbox Help: Version history overview. https://help.dropbox.com/delete-restore/version-history-overview
19. Google Drive Help: View activity and versions. https://support.google.com/drive/answer/2409045
20. Ink & Switch: Local-first software. https://www.inkandswitch.com/local-first/
21. Automerge Documentation. https://automerge.org/docs/
22. Figma: How Figma's multiplayer technology works. https://www.figma.com/blog/how-figmas-multiplayer-technology-works/
23. NIST SP 800-34 Rev. 1: Contingency Planning Guide for Federal Information Systems. https://csrc.nist.gov/pubs/sp/800/34/r1/final
24. NIST SP 800-209: Security Guidelines for Storage Infrastructure. https://csrc.nist.gov/pubs/sp/800/209/final
25. NIST SP 800-218: Secure Software Development Framework (SSDF). https://csrc.nist.gov/pubs/sp/800/218/final
26. OWASP Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
27. The Update Framework Specification. https://theupdateframework.github.io/specification/latest/
28. Sigstore Documentation. https://docs.sigstore.dev/
29. Apple Developer: Notarizing macOS software before distribution. https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution
30. Microsoft Learn: Cryptography Tools (Authenticode/signtool). https://learn.microsoft.com/en-us/windows/win32/seccrypto/cryptography-tools
31. Flatpak Documentation: Sandbox permissions. https://docs.flatpak.org/en/latest/sandbox-permissions.html
32. xdg-desktop-portal Documentation. https://flatpak.github.io/xdg-desktop-portal/docs/
