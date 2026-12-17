---
title: "Pod MEM — RSS Memory Analysis (wright-ui VmRSS Regression)"
status: analysis-complete
pod: "Pod MEM (RSS Memory Analysis)"
date: 2026-12-17
repo: /home/kira0/wright-sde
scope: "Read-only analysis; owns only docs/swarm/RSS_MEMORY_ANALYSIS.md"
---

# Pod MEM — RSS Memory Analysis

## 1. Executive Summary

**VERIFIED:** The current full `wright-ui --smoke-test` run passes all 26 functional/security gates (F1-F23, H3, H5) and fails only **`FAIL F6: wright-ui VmRSS >= 160 MiB`**. The final measured UI RSS across the available runs is **168.23–171.15 MiB** (168.95 MiB immediately before the optional SMAPS dump, 171.15 MiB after it), i.e. **~9–11 MiB over the existing 160 MiB ceiling**.

**VERIFIED:** The 14:02 baseline `/tmp/opencode/smoke_final.log` measured **156.703 MiB** with the **same 26 passing gates** (identical `PASS` key set; current log adds only `FAIL F6`). The regression is real and is **~12.2–14.4 MiB** against that baseline. There is no evidence the gate itself or the test list changed.

**VERIFIED:** The dominant structural cost is not one leak. It is **repeated allocation/free churn from 12 temporary full `WrightMainWindow` instances created inside the gate helpers**, laid on top of an eager main-window constructor that already keeps **43.75 MiB live in malloc** and then leaves **~21.6 MiB of resident free heap** (`[heap]` RSS 79.0 MiB vs `uord` 57.4 MiB) at the end. Every window repeats the full widget tree and QSS polish. Recent additions (codicon font/icons, expanded QSS theme, terminal rewrite, docking) increased both live allocations and fragmentation.

**VERIFIED:** `LazyPanelHost` is already effective for the 3 panels it wraps (`compliance`, `swarm`, `agents`), but the other **12 inactive docked panels are still constructed eagerly in every window**. Extending the same lazy pattern is the highest-leverage product-level fix and will also shrink the 12 temporary gate windows instead of requiring any test-only change.

**VERIFIED:** The temporary `smokeMemDumpAnon()` instrumentation itself adds **+2.19 to +3.10 MiB** to the final measured VmRSS in traced runs (because its `QFile::readAll()` + `QList<QByteArray>` + `MapInfo` vectors touch heap pages that stay resident). The checklist already requires removing this instrumentation before final build. Removing it helps, but **untraced `smoke_latest.log` already measured 171.117 MiB**, so instrumentation removal alone does **not** clear the 160 MiB gate.

Recommended target: reduce retained heap by **at least 12 MiB** to land at **<= 157 MiB** with margin for the observed ~2–3 MiB run-to-run variance. Do **not** relax the 160 MiB ceiling or add measurement bypasses.

---

## 2. Measurement Provenance and Tiers

### 2.1 Evidence Tiers (per `RULES.md` Mandate #4)

- **VERIFIED** — directly read from source files, parsed from existing `/tmp/opencode/smoke_*.log` receipts, or measured in this session with read-only runs of the existing binary under a temporary `HOME`.
- **DERIVED** — logical consequence of verified numbers/code, with reasoning shown.
- **HYPOTHESIS** — plausible optimization whose exact savings require a rebuild/measurement by the file owner.
- **UNVERIFIED** — not checked in this session; reason and how to verify stated.

### 2.2 Snapshot Boundary

- Pod MEM created/edited **only** this document. No source files were edited and no CMake/Cargo build was run.
- All profiling probes used the existing binary `/mnt/kira1/build/wright-sde/cmake/wright-ui` under `/tmp/opencode/podmem/` with a throwaway `HOME`; no shared build directory was written.
- The binary was rebuilt by Pod T during this session (`wright-ui` mtime changed 16:50 -> 17:23; `ui/src/main.cpp` mtime 17:08). **All log traces quoted below are from the 16:00–16:45 smoke runs and all Pod MEM capture-layout probes were taken against the 16:50 binary.** Re-measure after Pod T freezes `ui/src/main.cpp`; treat line numbers as function anchors rather than stable line IDs.

### 2.3 Baseline vs Current Gate Set

```text
/tmp/opencode/smoke_final.log   (14:02:26)  VmRSS 156.703 MiB  PASS keys: 26  FAIL: none
/tmp/opencode/smoke_latest.log  (16:00:10)  VmRSS 171.117 MiB  FAIL F6  (no MEMTRACE instrumentation)
/tmp/opencode/smoke_mem5.log    (16:45:02)  VmRSS 171.152 MiB  FAIL F6  (MEMTRACE instrumentation on)
```

Python comparison of the 26 `PASS <gate>` keys in `smoke_final.log` against `smoke_mem5.log`: `old only = {}`, `new only = {}` (new log also has `FAIL F6`). The smoke gates themselves are unchanged.

---

## 3. Raw Trace Decomposition (smoke_mem5.log)

### 3.1 Stage Table

| Stage | VmRSS (MiB) | mallinfo `arena` (MiB) | `uord` (MiB) | `ford` (MiB) | `hblkhd` (MiB) | Key observation |
|---|---:|---:|---:|---:|---:|---|
| after-ctor | 106.285 | 43.930 | 43.746 | 0.183 | 2.121 | One `WrightMainWindow` constructor already retains 43.75 MiB malloc live |
| after-connect | 119.895 | 46.391 | 46.203 | 0.188 | 11.836 | +9.72 MiB `hblkhd`: 1440x900x4 backdrop (5.18 MiB) + offscreen backing store (5.18 MiB), merged as the 9.71 MiB anon VMA |
| after-F10 | 144.008 | 68.000 | 67.818 | 0.182 | 12.875 | +24.1 MiB live after F1-F10 editor/tabs/dock churn |
| reclaim-0 (after F11 temp window) | 143.184 | 127.512 | 52.438 | 75.074 | 11.086 | Surface close drops `uord` by 15.4 MiB; heap virtual grows to 127.5 MiB |
| reclaim-1 (after M17 temp window) | 160.320 | 127.512 | 54.393 | 73.119 | 11.086 | **+17.14 MiB RSS while `uord` rises only +1.96 MiB** — transient window churn |
| reclaim-2 | 159.672 | 127.512 | 53.775 | 73.737 | 11.086 | F13 |
| reclaim-3 | 160.672 | 127.512 | 54.408 | 73.104 | 11.086 | F13.5 |
| reclaim-4 | 161.457 | 127.512 | 55.049 | 72.463 | 11.086 | F14 |
| reclaim-5 | 163.734 | 195.766 | 54.922 | 140.843 | 11.086 | **arena virtual jumps +68.25 MiB, `ford` +68 MiB; RSS +2.28 MiB** |
| reclaim-6..9 | 164.65–165.72 | 195.5–195.7 | 55.25–55.72 | ~139.8–140.1 | 11.086 | F17-F21 |
| reclaim-10..12 | 167.90–168.96 | 195.508 | 57.05–57.41 | 138.1–138.5 | 11.086 | F23/F22 + final reclaims |
| final MEMSNAP total | 168.957 | — | — | — | — | `heap=78.996`, `anon=14.098`, `file=75.863` |
| final VmRSS after `smokeMemDumpAnon()` | 171.152 | — | — | — | — | **+2.195 MiB added by the SMAPS dump parser itself** |

Raw excerpts (verbatim from `/tmp/opencode/smoke_mem5.log`):

```text
MEMTRACE after-ctor 106.285 MiB | arena=43.9297 uord=43.7462 ford=0.183472 hblkhd=2.12112 mmap=9
MEMTRACE after-connect 119.895 MiB | arena=46.3906 uord=46.2031 ford=0.1875 hblkhd=11.836 mmap=11
MEMTRACE after-F10 144.008 MiB | arena=68 uord=67.8175 ford=0.18248 hblkhd=12.875 mmap=13
MEMTRACE reclaim-0 143.184 MiB | arena=127.512 uord=52.4376 ford=75.0741 hblkhd=11.0863 mmap=11
MEMTRACE reclaim-1 160.32 MiB | arena=127.512 uord=54.3931 ford=73.1186 hblkhd=11.0863 mmap=11
MEMTRACE reclaim-5 163.734 MiB | arena=195.766 uord=54.9222 ford=140.843 hblkhd=11.0863 mmap=11
MEMTRACE reclaim-12 168.953 MiB | arena=195.508 uord=57.4052 ford=138.103 hblkhd=11.0863 mmap=11
MEMSNAP total=168.957 MiB | anon=14.0977 heap=78.9961 file=75.8633
wright-ui VmRSS: 171.152 MiB
FAIL F6: wright-ui VmRSS >= 160 MiB
```

### 3.2 Where the 168.96 MiB Sits (VERIFIED from MEMSNAP)

- **`[heap]` RSS 78.996 MiB** vs `uord` live allocations **57.405 MiB** and `hblkhd` mmap allocations **11.086 MiB**.
  - `mallinfo2` relationship verified from the trace: `uord + ford = arena` (`57.405 + 138.103 = 195.508`); `hblkhd` is separate.
  - Therefore **~21.6 MiB of `[heap]` RSS is resident free heap** (fragmented free chunks/headers that `malloc_trim(0)` did not return), and `[heap]` virtual size (`56281415c000-562820487000`, ~195.2 MiB) matches `arena`.
- **Anonymous 14.098 MiB**: dominated by the **9.715 MiB unnamed rw-p VMA** (`7fb5a4e7a000-7fb5a5831000`). **DERIVED:** at 1440x900, a 4-byte-per-pixel surface is `1440*900*4 = 5,184,000 B = 4.94 MiB`; two such allocations (backdrop `QPixmap` + offscreen backing store `QImage`) total ~9.9 MiB and glibc merges adjacent anonymous mmaps. A second 2.0 MiB anonymous VMA is also present. Under the smoke's offscreen QPA no `/memfd:wayland-shm` mappings appear in the top 18.
- **File-backed 75.863 MiB** (45% of the gate): mostly shared libraries and font files. Top entries: `[heap]` excluded; Qt6Gui 7.16 MiB (PSS 0.43), Qt6Widgets 5.08 (PSS 0.78), binary 4.11 (PSS 2.62), Qt6Core 4.03 (PSS 0.15), libcrypto 3.25, locale-archive 2.11, libicudata 2.02, Qt6Pdf 1.55 (PSS 1.50), libc 1.34, harfbuzz 1.12, fontconfig cache 1.10, libstdc++ 1.09. Shared pages count at full RSS even when PSS is small; this is mostly not reducible live heap, but it is inside the VmRSS gate.
- **Instrumentation side effect (VERIFIED):**
  - mem5: `reclaim-12 = 168.953`, `MEMSNAP total = 168.957`, final read after dump = `171.152` -> **+2.195 MiB**.
  - mem4: `reclaim-12 = 167.156`, `MEMSNAP total = 167.164`, final = `170.266` -> **+3.102 MiB**.
  - mem3: `MEMSNAP total = 170.09`, final = `172.277` -> **+2.187 MiB**.
  - `smokeMemDumpAnon()` reads all of `/proc/self/smaps` (~800 map entries, tens of thousands of lines) into `QList<QByteArray>` and builds `std::vector<MapInfo>`; those allocations touch heap pages that remain resident after the function returns. Removing the tracing (already required by the checklist) recovers ~2–3 MiB in traced runs, but **not** the untraced 171.117 MiB failure seen in `smoke_latest.log`.

---

## 4. Baseline Profiling of the Current Binary (Pod MEM Read-Only Runs)

### 4.1 `--capture-layout` Probe (offscreen QPA, fresh temp `HOME`)

Commands used (read-only; temp `HOME` under `/tmp/opencode/podmem/`):

```bash
HOME=/tmp/opencode/podmem/<temp> XDG_CONFIG_HOME=$HOME/.config XDG_CACHE_HOME=$HOME/.cache \
  QT_QPA_PLATFORM=offscreen /mnt/kira1/build/wright-sde/cmake/wright-ui \
  --capture-layout /tmp/opencode/podmem/layout.png
```

Measured (16:50 binary):

| Configuration | Peak VmRSS | End VmRSS |
|---|---:|---:|
| Default settings (`appearance.atelierGlass=true`, 60%) | **116.18–116.37 MiB** | **105.05 MiB** |
| `appearance.atelierGlass=false` | **111.10 MiB** | **100.06 MiB** |
| `atelierGlass=true`, opacity 0% | 116.24 MiB | 101.13 MiB |

**VERIFIED:** Liquid-glass backdrop/QSS path costs **~5.0–5.1 MiB** in a 1366x704 capture window (the full-window backdrop `QPixmap` cache plus its theme path). At the smoke's 1440x900 geometry the backdrop alone is ~4.94 MiB.

**VERIFIED (platform note):** Running the same capture-layout under live Wayland (`QT_QPA_PLATFORM=wayland`) measured **140.7–148.5 MiB peak** (file RSS 82–90 MiB), because the KDE platform theme path pulls in `KDEPlasmaPlatformTheme6.so`, Qt6Qml/Qt6Quick/QuickTemplates, KF6 libraries, `oxygen6.so`, and 1–3 `memfd:wayland-shm` buffers (~3.78 MiB each at 1366x704). The smoke's final smaps does **not** show memfd buffers and its 9.71 MiB anon VMA matches backdrop + offscreen backing store, so **DERIVED:** the smoke logs came from an offscreen-QPA run; do not compare Wayland capture-layout numbers directly to the smoke gate.

### 4.2 Massif Heap Attribution (Current Binary, Offscreen)

`valgrind --tool=massif --depth=16 --time-unit=B ... --capture-layout ...` on the 16:50 binary:

```text
Number of snapshots: 96
Peak snapshot 84: total(B)=58,300,576  useful-heap(B)=54,628,016  extra-heap(B)=3,672,560
```

Peak useful-heap breakdown (snapshot 84, immediately after `win.grab()`):

| Attribution | Bytes | Share | Notes |
|---|---:|---:|---|
| Qt6Widgets internal widget/style/child-tree allocations | ~15.70 MB | 26.9% | Recursive `QWidget::setParent` / `QLayout::addChildWidget` / `QStackedLayout::insertWidget` -> `DockTabGroup::addPanel`; includes QSS polish for all eager panels |
| `QImageData::create` | ~12.0 MB | 20.6% | 8.06 MB via `QRasterPlatformPixmap::resize`: backdrop cache 3.68 MB (1366x704) + `win.grab()` 3.85 MB + offscreen backing store 3.85 MB |
| Fontconfig/FcPattern caused by `renderCodiconPixmap` | ~3.19 MB | 5.5% | `FcValueListDuplicate` 2.05 MB + `FcPatternObjectInsertElt` 1.14 MB under `QFontEngineMultiFontConfig::getMatchPatternForFallback` <- `QFontMetricsF::tightBoundingRect` / `QPainter::drawText` in `wright::icons::renderCodiconPixmap`; plus harfbuzz table allocations 0.76 MB |
| QSS scanner/parser/rules | ~1.9 MB | 3.4% | `QCss::Scanner::scan` / `QCss::Parser::init` / `QArrayData::reallocateUnaligned` for `buildArchitecturalQss()` + `buildAtelierGlassQss()` |
| `QPalette::resolve` | ~1.05 MB | 1.8% | Per-widget palette attach/resolve |
| `QFont::detach` | ~0.79 MB | 1.4% | |
| Remaining small allocations | ~15.0 MB | 25.7% | 2,333 places below 1% threshold |

End-of-run retained heap after window destruction was only **~7.5 MB live** (snapshot 94), while the native process still measured ~105 MiB RSS at exit — i.e. the freed heap pages were still resident. **DERIVED:** this confirms that destroying a full window does not return a large fraction of its heap pages to the OS during the process lifetime.

### 4.3 Temporary Full Windows in the Smoke Suite (VERIFIED source structure)

`ui/src/main.cpp` constructs local full `WrightMainWindow` objects inside the gate helpers (current line anchors):

- 7653 `runRealRepoFalsification` (F11)
- 8045 `runUniversalSurfacesGate` (F12-M17)
- 8318 `runPipelineStudioM18Gate` (F13)
- 8573 `runDailyDriverM185Gate` (F13.5)
- 8828 `runCodeIntelligenceM19Gate` (F14)
- 9122 `runFlagshipV200Gate` (F15)
- 9651 `runM22AtomicCrudCiCdGate` (F17)
- 10022 `runM23SuperKernelSwarmGate` (F18)
- 10287 `runM24SwarmQuorumOptimizerGate` (F19)
- 10615 `runM25ToM28FrontierMdePqGate` (F20)
- 10938 `runM29DailyDriverFrontierGate` (F21)
- 11064 `runM30OssClosedLoopGate` (F22)
- plus the persistent main `win` at 11966.

That is **12 temporary full main windows + 1 persistent main window**. Each local window runs the eager constructor (`uord` ~43.75 MiB base at after-ctor on the persistent window before show) and builds all eager panels even when the gate touches only one or two panels. The heap high-water and `arena=195.5 MiB` are the aggregate of these transient peaks; the freed interior pages remain resident.

**VERIFIED:** `LazyPanelHost` exists (`ui/src/main.cpp:72-99`) and wraps `complianceHost_`, `swarmHost_`, `agentChatHost_` (`main.cpp:3163-3165`, accessors around 4041-4092). Those 3 panels are lazy; **all other panel widget trees are constructed eagerly in the constructor** (`main.cpp:3089-3143`): Workspace, AstProximity, SemanticGraph, Vcs, SynthesisTelemetry, PipelineStudio, PatchStaging, Debugger, GitWorkbench, WorkspaceSearch, RdeSessions, WrightMde, CiCd, WrightArtifacts, WrightPolicy, WrightTools, WrightOss, and TerminalDiagnosticsController (the latter owns the terminal/diagnostics/kernel-log widgets). All of these are created and polished in each of the 13 windows even when inactive.

---

## 5. Change Window Since the 14:02 Baseline

Files modified after the 14:02 baseline (source timestamps):

| Timestamp | File(s) | Relevance |
|---|---|---|
| 14:26 | `ui/src/wright_agent_chat_panel.cpp/.hpp`, `ui/src/wright_fluid.cpp/.hpp` | Chat panel UI rewrite; frame pacer. Agent chat panel is behind `LazyPanelHost` in current code |
| 14:58 | `assets/fonts/codicon.ttf`, `assets/fonts/fonts.qrc` | New bundled icon font (89,944 bytes) |
| 15:04 | `ui/src/wright_theme.hpp` | +474 lines of QSS (full atelier glass overlay, menus, controls, typography) |
| 15:13 | `ui/src/wright_terminal.cpp/.hpp` | Terminal rewrite (kitty image/APC support, FramePacer, GridCell compaction, extra paths) |
| 15:26 | `ui/src/wright_icons.hpp` | Vector icon paths replaced by codicon glyph rendering via QFont/QPainter |
| 15:31-15:43 | `ui/src/wright_docking.cpp/.hpp`, `ui/src/wright_swarm_graph.*`, `ui/src/wright_swarm_panel.*`, `ui/src/wright_mde_panel.cpp`, `CMakeLists.txt` | Collapsible chrome/header buttons/tab scroll; swarm panel/graph; ZLIB link |
| 16:27 | `ui/src/kernel_client.cpp/.hpp`, `ui/src/sde_docks.cpp` | Dual async RPC workers, compliance async, explorer scan; **after** `smoke_mem.log` at 16:04 already measured 168.227 MiB, so not the original regression trigger |
| 16:42-17:08 | `ui/src/wright_window.hpp`, `ui/src/main.cpp` | Pod T terminal/launch work and memory instrumentation; rebuilt at 17:23 |

**Key attribution points:**

1. **Eager windows × 12 temporary gates (HIGHEST).** The `uord` baseline grew from a smaller footprint to **43.75 MiB per window**; the `DockTabGroup`/panel widget tree is the largest Massif bucket (15.7 MB Qt6Widgets internal at capture peak). Every new theme/icon/terminal change increases per-window cost multiplicatively across 12+1 windows. Extending lazy loading removes most of this repetition.
2. **Codicon render path (HIGH, measured).** `wright_icons.hpp:142-171` creates a fresh `QPixmap`, `QFont`, `QFontMetricsF`, calls `tightBoundingRect` + `drawText` on every call; `makeIcon`/`iconForFilePath` (`wright_icons.hpp:210-265`) return a fresh `QIcon` with no cache. Massif measured ~3.2 MB of fontconfig fallback patterns plus ~0.76 MB harfbuzz attributable to codicon rendering in a minimal window; ~0.75 MB fontconfig retention survived after window destruction. In a full smoke run with explorer rows and 13 windows this path is executed hundreds/thousands of times. `sde_docks.cpp:1100-1160` (`applyScannedEntries`) creates a fresh `iconForFilePath`/`makeIcon` `QStandardItem` per row, and the scanner walks recursively up to `kMaxListedFiles = 3000` (`sde_docks.cpp:1057`).
3. **Atelier backdrop cache (HIGH, measured).** `AtelierBackdropWidget` (`main.cpp:402-440`) caches a full-window `QPixmap`: ~4.94 MiB at 1440x900 (measured ~5.1 MiB total glass on/off difference at 1366x704). It is duplicated per shown window and sits in `hblkhd`/anon alongside the offscreen backing store (together the 9.71 MiB anon VMA).
4. **Theme/QSS expansion (MEDIUM).** QSS parse peak ~1.9 MB + palette resolve ~1.05 MB measured; also many per-widget `setStyleSheet()` calls (e.g. `wright_docking.cpp:260-270`, repeated status-label calls in `sde_docks.cpp`, `wright_theme.hpp:136/574`). Per-widget style wrappers/polish contribute to the 15.7 MB Qt6Widgets bucket and are recreated in every window.
5. **Terminal rewrite and dual async workers (LOW for this gate; do not revert).** `GridCell` is 16 bytes (`wright_terminal.hpp:44-51`) versus the old `TermCell` with two 16-byte `QColor`s (~40+ bytes), which is a memory improvement. Kitty image/APC caps are large (`kMaxApcBytes=24 MiB`, `kMaxKittyImageBytes=16 MiB`, `kMaxKittyTotalBytes=48 MiB`, `kMaxKittyImages=64`; `wright_terminal.cpp:27-34`) but are **not reached by the smoke** (no kitty images in the test PTY output). Dual async workers: `AsyncWorkerState` creates two `QThread`s lazily on first async RPC (`kernel_client.cpp:1157-1250`) and each worker client calls `connectToKernel(curSock, ..., false)` (`negotiateShm=false`, `kernel_client.cpp:1219` / `1320`), so workers do **not** map an extra 4 MiB SHM arena; default QThread stack is 8 MiB virtual with negligible resident pages. **HYPOTHESIS (not gate cause):** optional `QThread::setStackSize(512*1024)` reduces virtual address space only; measure `Threads:`/smaps to confirm.
6. **QtPdf / file-backed pages (MEDIUM, mostly shared pages).** `Qt6Pdf` RSS rises from 0.27 MiB in fresh capture-layout to 1.55 MiB after M17 PDF rendering (~+1.28 MiB). `PdfSurface` clears `cachedPages_` on load (`wright_surfaces.cpp:1239`) and caches rendered page `QImage`s in `std::vector<QImage> cachedPages_` (`wright_surfaces.hpp:356`, 2-page test PDF). File-backed pages total 75.86 MiB at final vs 56.69 MiB in fresh offscreen capture-layout (+19.2 MiB across the suite: dynamically loaded Qt plugins/libs, more font faces, QtPdf/QtSvg/image paths, and code pages). PSS of the top shared libraries is tiny (Qt6Gui 0.43 vs RSS 7.16); this is not leaked heap and cannot be reduced by `malloc_trim`. Do not chase unloading shared libs; only avoid loading optional plugins where the product does not need them.
7. **glibc allocator behavior (VERIFIED via isolated test).** `M_ARENA_MAX=2`, `M_MMAP_THRESHOLD=32 KiB`, `M_TRIM_THRESHOLD=32 KiB` are set in `main` (`main.cpp:11852-11854`). An isolated Python ctypes test of glibc with the same tuning (5,000 × 12 KiB allocations = ~60 MiB arena, touch all, free alternating half, `malloc_trim(0)`) showed RSS 74.27 MiB before free, 74.27 MiB after freeing half, and **54.71 MiB after `malloc_trim(0)`**, then 15.53 MiB after freeing the rest and trimming. So `malloc_trim(0)` does release whole freed chunks/pages; the residual ~21.6 MiB resident free heap in the smoke is **fragmentation from small freed chunks interleaved with still-live objects across many transient windows**, not a missing `malloc_trim` call. Lowering `M_MMAP_THRESHOLD` further would round many small allocations to 4 KiB pages and is not recommended.

---

## 6. Prioritized Recommendations (Gate-Preserving, No Test-Only Cheats)

Ordered by expected impact / risk. Every recommendation is a real product improvement; none relaxes the 160 MiB ceiling, skips a gate, or hides measurement.

### P1 — Extend `LazyPanelHost` to all non-default-active panels (owner: Pod T `ui/src/main.cpp`; report only) — EXPECTED 8–15 MiB

- **What:** Wrap the remaining eager docked panels in `LazyPanelHost` and build the panel on first visibility/access (`ensureXPanel()`), matching the existing `complianceHost_`/`swarmHost_`/`agentChatHost_` pattern (`main.cpp:72-99`, `3163-3165`, `4041-4092`). Defer signal wiring for those panels to the ensure function. Keep default active panels eager: Welcome, Explorer, Graph, Terminal (and the core status/header/rail).
- **Candidates to lazy-build first (inactive by default):**
  - `RdeSessionsPanel` (16×6 slots table + 7 session/audit/quorum tables)
  - `WrightMdePanel` (5 QTableWidgets, multi-tab deck)
  - `WrightOssPanel` (5 QTableWidgets, NLS/evolve/sentinel pages)
  - `CiCdPanel`, `WrightArtifactsPanel`, `WrightPolicyPanel`, `WrightToolsPanel`
  - `GitWorkbenchPanel`, `DebuggerPanel`, `WorkspaceSearchPanel`
  - `PipelineStudioPanel`, `PatchStagingPanel`, `SynthesisTelemetryPanel`, `VcsPanel`, `AstProximityPanel`, `SemanticGraphPanel` (if not needed at startup; note `Graph` is active by default, keep it eager or lazy-build on first show)
  - Check `WrightAgentChatPanel` / `WrightSwarmPanel` / `WrightCompliancePanel` remain lazy.
- **Why this specifically fixes the smoke:** temp windows in section 4.3 will pay only for the 4 active panels instead of all 15+. That removes most of the +17.14 MiB `reclaim-1` retention and prevents `arena` from reaching 195 MiB. Secondary windows (`createDetachedWindow` under F17) also become much lighter, which is a real user-facing multi-window improvement.
- **Verification:** compare `MEMTRACE after-ctor` `uord` (currently 43.75 MiB) and `reclaim-1` delta; re-run all gates (do not change tests).
- **Risk:** accessors must guarantee construction before dereference; audit all `connect(panel_, ...)` in the constructor and smoke accessors (`win.xxxPanel()`) to call `ensureXPanel()`. Smoke gates that access a panel directly will still build it on demand (expected); temp gates that never touch it will not.

### P2 — Cache codicon icons/pixmaps and reuse them in Explorer/dock (owners: `ui/src/wright_icons.hpp` — unassigned/owner coordinate; `ui/src/sde_docks.cpp` — Pod T, report only) — EXPECTED 2–4 MiB

- **What:** In `wright_icons.hpp` add a bounded static cache keyed by `(codiconGlyph, logicalPx, strokeColor.rgba(), dpr)` returning a shared `QPixmap`/`QIcon`; cache `QFont` per pixel size and precompute the ink rect per `(glyph, size)` instead of calling `QFontMetricsF::tightBoundingRect` and constructing `QFont`/`QPixmap` on every `renderCodiconPixmap` call (`wright_icons.hpp:142-171`). `makeIcon`/`iconForFilePath` (`210-265`) should return cached `QIcon`.
- **Explorer reuse:** `WorkspacePanel::applyScannedEntries` (`sde_docks.cpp:1100-1160`) currently calls `icons::makeIcon(Folder, 14, color)` for every directory row and `iconForFilePath` for every file row, creating ~3.1 KiB pixmaps per row. With a shared cache, all `.rs` rows share one pixmap, all folders one pixmap, etc. This also cuts fontconfig fallback pattern allocations measured at ~3.2 MB peak in capture-layout.
- **Important:** this is not a substitute for local lazy panels; it is additive and especially helps the M17/F11 explorer scans and repeated dock/header icon creation.

### P3 — Stop duplicating the full-window Atelier backdrop pixmap (owner: Pod T `ui/src/main.cpp`; report only) — EXPECTED 3–4 MiB

- **What:** `AtelierBackdropWidget::ensureCache()` (`main.cpp:402-440`) stores a full-resolution 1440x900 `QPixmap` (~4.94 MiB). Options in order of visual fidelity:
  1. Generate the cache at half resolution (e.g., `logicalSize / 2`, ~1.24 MiB at 1440x900) and let `QPainter::drawPixmap` smooth-scale it during paint. Verify with existing visual captures that glass gradients/ribbons remain acceptable.
  2. Or drop/recreate the cache on `hideEvent`/`showEvent` when not visible; note the smoke's main window stays visible, so this alone may not recover the gate unless paired with resolution scaling.
  3. Keep the procedural painter path for the (rare) no-cache case; no idle timers added.
- **Measured basis:** toggling `appearance.atelierGlass=false` reduced capture-layout peak by 5.1 MiB at 1366x704. This is a real memory/quality tradeoff; owner should inspect rendered captures before accepting. Do not silently disable glass by default.

### P4 — Consolidate stylesheet application / avoid per-widget `setStyleSheet` churn (owners: Pod U `ui/src/wright_theme.hpp`, `ui/src/wright_docking.cpp`; Pod T `ui/src/sde_docks.cpp`; report only) — EXPECTED 1–2 MiB plus reduced fragmentation

- **What:** Replace repeated `setStyleSheet()` on labels/buttons with objectName/dynamic-property rules in the global QSS or `QPalette` changes. Examples: `DockTabButton` sets stylesheets for `iconLabel_`/`titleLabel_` for every tab (`wright_docking.cpp` ~260-270), `DockTabGroup` sets stylesheet on scroll area/container each instance (~540-560), and `sde_docks.cpp` repeatedly calls `setStyleSheet` on status/badge labels (hundreds of calls; e.g., 1750-1930, 2470-2700). Each call re-polishes the widget and can allocate a new QStyleSheetStyle wrapper. QSS scanning measured ~1.9 MB peak + palette resolve ~1.05 MB in capture-layout; more importantly this reduces per-widget Qt6Widgets allocations that multiply across 13 windows.
- **Also:** avoid rebuilding the entire `qApp->setStyleSheet()` string on settings changes unless a theme/font setting actually changed (already keyed); keep `scaleQss` output cached for the current `Metrics`.

### P5 — Remove temporary memory instrumentation per checklist; do not rely on it as the fix (owner: Pod T `ui/src/main.cpp`; report only)

- Remove `smokeMemTrace` (`main.cpp:7521`), `smokeMemDumpAnon` (`7533`), all `smokeMemTrace(...)` calls (`11252`, `11660`, `11744`, `11967`), and the `WRIGHT_SMOKE_MEM_TRACE` environment gate before the final build (checklist P1: "Remove temporary smoke memory instrumentation and ctor tracing before final build").
- **Measured effect:** in traced runs the dump adds +2.19 to +3.10 MiB to the final reading (`mem5` 168.953 -> 171.152). **However**, untraced `smoke_latest.log` was already **171.117 MiB**, so removing it alone does not pass. Keep the 160 MiB gate intact and measure the final binary with tracing removed.
- Do **not** change `reclaimWindowBuffers()` timing/semantics to defer measurement; that would be a gate bypass. If Wayland buffer release is a concern, fix actual surface destruction/release ordering in product code, not the measurement point.

### P6 — Terminal and worker-thread memory hygiene (owner: Pod T `wright_terminal.*`, `kernel_client.*`; report only) — LOW for current gate, worth hardening

- Keep the `GridCell` compaction (16 B vs old ~40 B) and the existing 2,000-line scrollback cap.
- **Risk noted (not current failure):** `kMaxApcBytes=24 MiB`, `kMaxKittyImageBytes=16 MiB`, `kMaxKittyTotalBytes=48 MiB`, `kMaxKittyImages=64` (`wright_terminal.cpp:27-34`) allow a PTY program to raise a single UI process by tens of MiB. Consider lowering caps or evicting images when a terminal panel is hidden/detached; also bound the total across terminals. Verify with a synthetic kitty image test if added.
- Dual async workers: code review shows `negotiateShm=false` for worker clients (`kernel_client.cpp:1219`), so no extra 4 MiB SHM mapping per worker. Two QThreads default 8 MiB virtual stacks; resident RSS should be small. Optionally call `thread->setStackSize(512 * 1024)` before `start()` (`kernel_client.cpp:1248-1249`). Verify with `/proc/<pid>/status` `Threads:` and stack smaps during a smoke run; this is not the 12 MiB regression.

### P7 — QtPdf / file-backed pages (no large quick win; do not regress gate features)

- `Qt6Pdf` is linked and used by F12-M17; after PDF rendering its RSS is 1.55 MiB vs 0.27 MiB baseline. `PdfSurface` clears `cachedPages_` on each `loadFile` and owns its `QPdfDocument`; when the temporary M17 window is destroyed the surface is destroyed. There is no evidence of a PDF-surface leak; the +17 MiB at `reclaim-1` is explained by transient window/heap retention, not a persistent PDF cache.
- File-backed RSS (75.86 MiB final vs 56.69 MiB fresh offscreen capture-layout) is mostly shared library code/data pages plus extra font/plugin pages; PSS is much lower (Qt6Gui PSS 0.43 vs RSS 7.16 MiB). Only trim genuinely unused linked modules/plugins if a safe product change is available; do not unload libraries used by passing gates or manipulate RSS accounting.
- **DERIVED:** `libQt6Svg`/`libQt6Pdf` are linked into `wright-ui` (`ldd` verified) and `Qt6Sql` is also a direct link dependency; verify whether `Qt6Sql` is actually used by the UI before touching CMake (owner/build change, not Pod MEM).

---

## 7. Expected Budget After Recommendations

| Item | Status | Estimated saving |
|---|---|---:|
| Remove debug SMAPS dump (traced runs) | VERIFIED 2.19–3.10 MiB; untraced still fails | +2–3 MiB in traced diagnostics only |
| Extend LazyPanelHost to inactive panels | HYPOTHESIS, high leverage; measured 43.75 MiB ctor live and 12 temp windows | 8–15 MiB retained/fragmentation |
| Codicon/icon cache + Explorer shared icons | Measured 3.2 MB fontconfig peak, ~0.75 MB retained in minimal window; shared pixmap math | 2–4 MiB |
| Reduced/released backdrop cache | Measured 5.1 MiB glass toggle at 1366x704; ~4.94 MiB at 1440x900 | 3–4 MiB |
| QSS/per-widget style consolidation | Measured ~3 MB parse/palette; HYPOTHESIS on fragmentation | 1–2 MiB |
| Target final RSS | Need < 160 MiB; target <= 157 MiB | Save >= 12 MiB |

Even without the instrumentation saving, P1+P2+P3 should exceed the ~9–11 MiB deficit with margin; P4 adds safety margin. Re-run the full suite after each step and record verbatim receipts.

---

## 8. Verification Commands for the Owner / Coordinator

Pod MEM did not build or run the full smoke (strict ownership / no shared build-dir writes). After owners freeze changes:

```bash
# 1. Rebuild by owner (not Pod MEM)
#    cmake --build /mnt/kira1/build/wright-sde/cmake --target wright-ui -j 2

# 2. Untraced smoke (final gate, no memory instrumentation env)
QT_QPA_PLATFORM=offscreen /mnt/kira1/build/wright-sde/cmake/wright-ui --smoke-test

# 3. Optional diagnostic run only (traced; do not use as final proof)
WRIGHT_SMOKE_MEM_TRACE=1 QT_QPA_PLATFORM=offscreen \
  /mnt/kira1/build/wright-sde/cmake/wright-ui --smoke-test
```

Success criteria: all F1-F23/H3/H5 pass, `wright-ui VmRSS < 160 MiB` (target <= 157), `IDLE_CPU_TICKS_DELTA=0`, SHM p50 latency gate passes, and raw stdout/stderr receipts plus `git diff --stat` are attached. Also confirm the temporary memory instrumentation is removed (`grep -n 'WRIGHT_SMOKE_MEM_TRACE\|smokeMemTrace\|smokeMemDumpAnon' ui/src/main.cpp` returns nothing).

---

## 9. Open / Unverified Items

- **UNVERIFIED:** Exact platform env used by the 16:00–16:45 smoke runs (logs do not print `QGuiApplication::platformName()`). The final smaps fingerprint matches offscreen QPA; if the coordinator ran under Wayland, re-run the same instrumentation under offscreen and check `/memfd:wayland-shm` mappings and KDE/QtQuick library file RSS before finalizing. How to verify: add/execute a one-line platform print in the harness or inspect `QT_QPA_PLATFORM` in the launch command/log.
- **UNVERIFIED:** Exact per-panel allocation cost of each eager panel (requires either a rebuild with lazy wrappers or per-panel measurement). The 43.75 MiB ctor live heap and 12 temporary windows are verified; panel-by-panel split is a hypothesis to be confirmed after P1.
- **UNVERIFIED:** Worker thread RSS contribution during smoke (`Threads:` count / smaps not present in logs). Code review shows 2 QThreads and no SHM negotiation for workers; measure with `/proc/<pid>/status` if needed.
- **VERIFIED:** No evidence of a leak in `PdfSurface::cachedPages_` surviving window destruction; the transient window churn and interactive-font/icon/QSS/backdrop growth account for the gate failure. Final confirmation must come from a post-fix full smoke run by the coordinator.
