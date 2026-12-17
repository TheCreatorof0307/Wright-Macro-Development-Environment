# Bespoke Data Management Infrastructure (DMI) for Wright MDE — Design Notes

Status: planned (M, 2026-12-17), strictly `/home/kira0/wright-sde`. Derived from read-only study of M's own projects; no non-MDE files edited or pushed. Implementation delegated to swarms after current CDDRM remediation and P2.1/P2.2 integration gates close.

## 1. Reference sources studied (read-only)

- SaaS.Dex `docs/DATALAKE_AND_TRILLION_SCALE_ARCHITECTURE.md`:
  - threshold-driven SQLite → PostgreSQL escalation (`MaxSQLiteSizeMB=100`, row thresholds), `InspectDatabase`, `STAY_SQLITE` vs migrate;
  - schema reflection/type safety (`PRAGMA table_info`, numeric-vs-text detection, `NUMERIC(28,4)`, BIGSERIAL sequence reset);
  - chunked streaming (`pq.CopyIn`), no all-in-RAM load;
  - post-migration equilibrium invariant (`SUM(debit) == SUM(credit)` on unvoided ledger rows);
  - switchable backend driver with hot-swap and bounded connection pools.
- Konektika `docs/NEXTGEN_DATABASES_COMPLETE.md` + `konektika_data_flow_chart.md`:
  - multi-engine router (LMDB/mmap KV, SQLite, DuckDB/columnar, ChromaDB/vector, graph/other) with workload-based routing and compaction (Fortran anchor selection pattern);
  - tiered durability: RAM/mmap hot, NVMe primary DB, cold/archive storage;
  - governance hooks (TTS/ResourceGovernor admission around database/query pressure) and explicit data-flow lineage.
- MDE existing sealed data layer: `crates/wright-kerneld/src/flight_recorder.rs` journal/anchor, `oss_kinematics.rs`, `oss_fleet.rs`, `oss_adaptive_env.rs`, `artifacts.rs`, `cicd.rs`, `mde_policy.rs`, `rbac.rs`, `frontier_cddrm.rs` drafts, CDDRM RTO/RPO + zero-persistence break-glass.


## 1.1 Engine availability probe (2026-12-17) and engine-role recommendation

Verified installed: SQLite 3.54.1 (headers/lib/CLI), LMDB 0.9.35 (`lmdb.h`, `liblmdb.so`, Python `lmdb`), DuckDB 1.5.0 (Python module only; no pkg-config/header/libtbb CLI found), ChromaDB Python module. NOT installed/available: RocksDB (no pkg-config, headers, lib, python module or Rust crate cached), LevelDB, plyvel; environment has LMDB headers ready for C/Rust FFI.

RocksDB is a strong fit for a **high-ingest KV/LSM tier** (event/telemetry/log/stream buffer, time-ordered ingest, large KV cache, column families, prefix scans, compression, checkpoints), but it is not present on PolyARCH and building it would add a heavy C++ dependency, background compaction threads, memory/block-cache tuning pressure (must respect 160 MiB UI RSS + daemon budgets), write amplification and CPU/thermal cost on the 4-core laptop. Per PolyARCH dependency rules we will not install it globally; any adoption must be a per-project, feature-gated build approved by M (bounded memtable/block-cache/background threads; benchmarked with raw receipts).

Recommended hybrid DMI tiers:
- **Sealed relational/ledger journals**: SQLite WAL + existing MDE MAC/anchor journals (RPO=0).
- **Embedded KV/cache/catalog-index tier**: start with **LMDB** (already installed, mmap/zero-copy reads, ACID copy-on-write, low memory/CPU, ideal for low-latency local index/cache); add a thin KV adapter trait so **RocksDB** can be an optional high-write ingest backend later when explicitly built/approved.
- **Analytics/OLAP**: DuckDB (Python now; C/C++ link only after verifying libduckdb headers availability).
- **Vector/graph**: optional adapters after availability verification (ChromaDB Python exists; no new quick dependency).
- **Blob/object/proxy/archive**: content-addressed files/mmap with manifests on `/mnt/kira1`.


## 1.2 Server database availability probe + role guidance (2026-12-17)

Verified installed:
- **PostgreSQL 18.7**: `psql/postgres/initdb/pg_ctl`, pkg-config `libpq 18.7`, `/usr/lib/libpq.so`, Python `psycopg` + `psycopg2`; live server is 127.0.0.1:5432 (SaaS.Dex production — MUST NOT be touched by MDE).
- **MariaDB 13.0.2 / MySQL-compatible**: `mysqld/mariadbd/mysql/mariadb`, pkg-config `mariadb 13.0.2`/`libmariadb 3.4.10`, `libmysqlclient`, Python `pymysql` + `mysql.connector`; no service listening (NOTE 127.0.0.1:3307 is tensa-decoy honeypot — never connect).
- **MongoDB**: `mongod`/`mongosh`, `libmongoc2.so`; no Python `pymongo`/`motor` installed; no service listening on 27017.

Recommended roles in the MDE DMI engine router:
- **PostgreSQL (preferred optional external relational/server tier)**: exact `NUMERIC(28,4)`, transactions, COPY streaming, JSONB, RLS, PITR/HA; aligns with SaaS.Dex datalake migration patterns. MDE must use a dedicated operator-provisioned database/role on loopback with explicit approval; never connect to or migrate SaaS.Dex tenants/production databases or honeypot ports 5433/3307/6380/2222.
- **MariaDB/MySQL (optional compatibility adapter)**: suitable for an existing relational estate if operator supplies a dedicated DSN; DECIMAL/InnoDB ACID fine, JSON support acceptable, but no default service and no auto-connect; treated as secondary external adapter.
- **MongoDB (optional document/archive adapter only)**: good for semi-structured document/asset metadata/event archives, but no default service/Python driver, schema-less risk conflicts with fail-closed typed catalog/compliance invariants, and multi-document ACID transactions require replica-set setup. Never use as system of record for sealed journals/ledgers/compliance evidence; if adopted later, require strict JSON-schema validation, classification/MAC envelopes, replica-set transactions, and per-project driver installation.
- Embedded defaults remain SQLite (sealed relational journals), LMDB (KV/catalog/cache), DuckDB (analytics), optional RocksDB (high-ingest KV/stream tier), content-addressed blobs/mmap on `/mnt/kira1`.

## 2. Core architecture

### 2.1 Dataset catalog & schema registry
- Every dataset declares: stable `dataset_id`, schema version + migration chain, owner/subsystem, workspace binding, classification label (public/internal/confidential/restricted + MILS lattice compatibility), privacy tier, retention, RPO/RTO class, backend binding, integrity mode (sealed journal / anchored relational / rebuildable cache), provenance lineage.
- Catalog itself is sealed/local (no external requirement); writes/deletes/changes audited; secret denylist prevents credential ingestion; no secret values exposed to telemetry.
- Registry contract (planned `contracts/data_management.h` + pure Rust policy core) with deterministic validation/fail-closed unknown schema/version mismatch.

### 2.2 Backend tiers (verified environment note)
- **Embedded default**: sealed SQLite opens with existing no-follow/owner/nlink/mode/anchor patterns (WAL + synchronous=FULL); LMDB 0.9.35 headers/lib available for embedded KV/catalog-index/cache tier via an engine-neutral KV adapter; DuckDB 1.5.0 Python module available (C/C++ headers not verified); RocksDB/LevelDB not installed (optional feature-gated future build only with approval); ChromaDB Python present (optional vector adapter later).
- **PostgreSQL optional tier**: operator-configured DSN only; bounded pools; never connect to or migrate SaaS.Dex production databases/tenants automatically; migrations require explicit operator approval + dry-run receipt.
- **Object/blob/cache tier**: content-addressed blobs, mmap out-of-core, proxies/archives on `/mnt/kira1`; caches rebuildable with RPO>0 while sealed journals/ledgers remain RPO=0.
- No new heavy deps (>8 GiB RAM/toolchain) and no global pip installs; embedded-only must be fully functional.

### 2.3 Escalation, migration & invariants
- Deterministic threshold policy per dataset (size bytes, row counts, age/fragmentation) with `InspectDataset` output (dry-run).
- Schema reflection + safe type mapping; exact fixed-point decimal/cents validation for financial/compliance columns; reject lossy casts; empty-string→NULL rules explicit; sequence/rowid reconciliation.
- Chunked streaming export/import with bounded memory, checkpoint/restart, and rollback; crash seeds in `tests/catastrophe/`.
- Mandatory pre/post invariant checks per dataset (e.g., row counts/checksums, exact balance/equilibrium sum, sealed-chain MAC/anchor equality); migration fails closed on any mismatch and leaves source intact.
- Atomic backend switch (catalog epoch + driver hashmap swap) with reversible rollback and audit receipt; no silent fallback to empty DB/“no silent genesis”.

### 2.4 Compaction, retention, cold offload
- Event-driven / explicitly triggered compaction (no idle timers); deterministic anchor/priority selection for compaction samples; budgeted under RRG/TTS (Lane A protected, background lanes throttled).
- Retention/archival policies move cold segments to `/mnt/kira1` content-addressed store with manifests/checksums; restore verifies hash before rehydrate; never delete without archive (no `rm -rf`).
- Cache budgets enforce UI RSS gate (<160 MiB) and daemon memory bounds; bounded query results and streaming (`LIMIT`/cursor) like SaaS.Dex patterns.

### 2.5 Security, compliance, governance
- RBAC/tier + classification enforcement at catalog and query API; row/column-level secret denylist; symlink/FIFO/no-follow/dirfd confinement consistent with CDDRM C1/C2.
- Append-only audit + sealed evidence chain for DDL, migrations, retention actions, query errors; per-dataset RPO/RTO tied to CDDRM; break-glass diagnostics operate without catalog DB (bounded RAM).
- Compliance alignment: exact fixed-point arithmetic for monetary/compliance data; evidence exports for audits; provenance lineage; no unapproved network/telemetry.

## 3. MDE integration surface

- Register existing MDE stores as cataloged datasets; expose kernel RPC/CLI + Diagnostics entries (schema drift, migration health, anchor status, tier pressure).
- MDE-native BOUND backend tools (catalog browse, dataset stats, dry-run migration, safe query, export/verify receipt) available to OpenCode via NBS/RDAEM with scoped permissions.
- RRG/TTS budgets for batch queries/compaction/migration; RDAEM can delegate parallel ETL/verification pods with leases and independent verifier.
- Creative-suite media/proxy/asset catalog (P4) can reuse the same DMI blob/cache/retention tiers.

## 4. Phased delivery

1. **DMI.0** — verify DuckDB/LMDB/ChromaDB C/C++ or Python APIs safely; define catalog/schema/classification/RPO-RTO contracts + standalone pure-core tests.
2. **DMI.1** — sealed catalog + dataset registration for existing MDE stores; read-only inventory/health/Diagnostics; regression seeds (missing/corrupt catalog fail-closed).
3. **DMI.2** — embedded migration engine (SQLite→DuckDB/other) with dry-run, reflection/type safety, chunked streaming, invariant checks, rollback/crash tests.
4. **DMI.3** — compaction/retention/cold offload + cache budgets + RRG/TTS integration.
5. **DMI.4** — optional operator-approved PostgreSQL tier + BOUND/NBS/RDAEM tools + agent workflows + compliance evidence/receipts.
6. **DMI.5** — verification: synthetic datasets, DST fault seeds, 160 MiB RSS / 10 µs SHM / 0 idle gates, serial builds/tests, final sign-off before push.

## 5. Non-goals / guardrails

- No automatic changes or connections to SaaS.Dex/Konektika production databases; only learn architecture patterns and keep changes strictly in `/home/kira0/wright-sde`.
- No `rm -rf`/irreversible deletions; archive/quarantine instead.
- No fake migration/consistency claims; all tests synthetic/temp; hardware/large-scale claims remain unverified until measured.
