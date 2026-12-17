---
title: "Pod K9 — UI / Visual Catastrophe Sweep (MDE)"
status: complete
date: "2026-12-17"
pod: "K9"
scope: "Wright MDE UI (wright-ui), dock layout, settings store, terminal widget"
repo: "/home/kira0/wright-sde"
scripts:
  - "docs/swarm/catastrophe/scripts/k9_ui_sweep.py"
  - "docs/swarm/catastrophe/scripts/k9_dock_harness.cpp"
  - "docs/swarm/catastrophe/scripts/k9_terminal_harness.cpp"
---

# Pod K9 — UI / Visual Catastrophe Sweep

## Verdict

The MDE survives almost every corrupt settings/layout file with exit code 0 and a usable default layout, but the sweep found **two genuine BROKEN failures** and several visual/validation gaps:

1. **BROKEN — unbounded config/layout/audit reads**: `settings.json` and `layouts/last_session.json` are read with `QFile::readAll()` and no size cap. A symlink to `/dev/zero` under a 1.5 GiB address-space limit aborts the UI with `std::bad_alloc` (exit `-6`, SIGABRT). A 64 MiB regular file is read in full before JSON parsing.
2. **BROKEN — horizontal dock collapse**: `DockTabGroup::applyCollapsed` always pins `minimumHeight`/`maximumHeight` to the header height, even when the parent splitter is horizontal. Restoring or collapsing a side-by-side group turns it into a `658x36` horizontal strip, drops the layout content height from 639 px to 255 px (real UI) or 408 px (harness), and leaves the rest of the dock area blank.
3. **DEGRADED — 14pt/22pt/24pt UI fonts overflow the 1366x704 reference geometry**: `--capture-layout` calls `win.resize(1366, 704)`, but Qt grid/layout minima force the actual window to `1366x970` at 14pt, `1793x1418` at 22pt and `1977x1550` at 24pt. On a 1366x704 laptop the bottom chrome/status bar is off-screen at the documented 14pt accessibility target.
4. **DEGRADED — terminal Unicode width/combining**: every code point occupies exactly one cell. CJK `U+754C` and emoji consume one cell and overlap neighbours; combining `U+0301` is placed in its own cell instead of composing; ZWJ emoji sequences are split into separate cells.
5. **GAP — settings type confusion**: `QVariant::canConvert` accepts strings for int/bool settings; validation then coerces through `toInt()/toBool()` without normalizing the stored value. `"14"` is accepted as 14pt, `"no"` evaluates to `true`, `"abc"` becomes opacity `0`, and `"99999999999999999999"` for `tools.defaultMaxTier` becomes `0` and is persisted as a string.
6. **GAP — silent save failure**: in a read-only config directory, startup schema migration fails `QSaveFile::open` silently; the UI exits 0 with the old schema file untouched and no stderr/banner warning.
7. **GAP — unbounded kitty placements**: 20,000 placement frames on one image are accepted (`placementCount=20001`); images are capped at 64 with LRU eviction, but the placement map has no cap or eviction.

All other aggressive probes (empty/truncated/garbage JSON, wrong types, nonexistent panel IDs, duplicate IDs, zero/negative/extreme split sizes, deep nesting, 50k panel lists, symlink to `/dev/null`, directory/unreadable settings, read-only layout dir, missing workspace, empty fontconfig, invalid UTF-8, huge ANSI/OSC/DCS/APC payloads, malformed kitty zlib/PNG, 100k PNG header dims, 20k scrollback lines, 5 MiB single line, 1x1/0x0 resize thrash) either failed closed to defaults or completed with bounded memory and exit 0. Existing `wright-terminal-test` and `wright-dock-test` still pass.

---

## Method and boundaries

- **No source edits, no builds in the repo, no git writes, no secrets read, no sudo/network, no `rm -rf`.**
- Every `wright-ui` invocation used:
  - `env -i` with temp `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR` (and temp `XDG_CACHE_HOME` where noted) under `/tmp/opencode/catsweep-k9-*`;
  - `cwd` set to the temp `HOME`;
  - `--socket "$R/no-such.sock"` (never the real runtime socket);
  - `QT_QPA_PLATFORM=offscreen`;
  - `timeout 25` (10 s for `/dev/zero` capped runs).
- **Main sweep runner**: `docs/swarm/catastrophe/scripts/k9_ui_sweep.py` — 61 cases, run as:
  ```bash
  python3 /home/kira0/wright-sde/docs/swarm/catastrophe/scripts/k9_ui_sweep.py
  ```
  Run directory: `/tmp/opencode/catsweep-k9-sweep-20261217-175505/` (per-case `home/`, `out/stderr.txt`, `out/layout.png` or `out/settings.png`, plus `summary.json`).
- **Standalone harnesses** compiled in `/tmp/opencode/catsweep-k9-build/` only, using existing source and Qt 6.12 (`/usr/lib/qt6/moc`, `pkg-config Qt6Widgets`); no shared build directory was written:
  - `docs/swarm/catastrophe/scripts/k9_dock_harness.cpp` linked with `wright_docking.cpp` + generated moc.
  - `docs/swarm/catastrophe/scripts/k9_terminal_harness.cpp` linked with `wright_terminal.cpp`, `wright_fluid.cpp` + generated mocs and `-lz`.
- **Existing binaries** run offscreen with temp HOME/XDG under `timeout 60`: `wright-terminal-test`, `wright-dock-test`.
- **Extra manual cases** under `/tmp/opencode/catsweep-k9-extra/`: case39 (horizontal collapsed layout), case40 (read-only schema migration), case41 (schema1 wrong types), case17g (`FONTCONFIG_FILE` override), plus a `QVariant` coercion probe.
- All K9 test processes exited before this report; `pgrep -af 'k9_'` returned no matches and the existing-binary test runs exited 0. (A `wright-ui --capture-layout` process under `/tmp/opencode/catsweep-k12-runs/` belongs to another pod and was not touched.)

### Geometry-dump caveat (tooling observation)

`--capture-layout` only prints nodes whose class contains `Dock`, whose `name` is non-empty, or that are visibly squeezed below 24 px (`ui/src/main.cpp:12010-12029`). Unnamed `QSplitter` and layout containers are omitted, so indentation gaps do **not** form a complete widget tree and global child coordinates cannot be reconstructed by summing indentation. This sweep therefore used raw per-widget geometry sizes and header-block ordering for tab-strip checks; tab overlap/clip counts were 0 in all 61 UI captures. The dump would be more useful for CDRM forensics if it printed parent paths and every container, and if it asserted the actual window size against the requested 1366x704.

---

## Findings table

| ID | Severity | Status | Finding | Repro | Verified source |
|---|---|---|---|---|---|
| F1 | High | **BROKEN** | Unbounded `readAll()` of settings/layout/audit config; symlink to `/dev/zero` aborts with `std::bad_alloc` (SIGABRT); 64 MiB file read in full | `k9_ui_sweep.py` cases `15b`, `37`, `10`, `36`; `ulimit -v 1500000` + timeout | `ui/src/wright_settings.cpp:296-303,499-519,521-563`; `ui/src/wright_docking.cpp:2531-2535` |
| F2 | High | **BROKEN** | Horizontal dock group collapse pins height to header (`461x36`/`658x36`) instead of narrowing width; layout extent shrinks (639→408/255 px); blank space below | `k9_dock_harness` `H-right-collapsed`; extra case39 `--capture-layout` | `ui/src/wright_docking.cpp:1177-1226,1228-1262`; `ui/src/main.cpp:3195-3200` |
| F3 | High | **DEGRADED** | `--capture-layout` `win.resize(1366,704)` is overridden by layout minima at large fonts: 14pt→1366x970 PNG, 22pt→1793x1418, 24pt→1977x1550 | Cases `16_uiFontPt_14`, `16_uiFontPt_22`, `16_uiFontPt_24`, `05`, `41` | `ui/src/main.cpp:11999-12004,3063-3067`; `ui/src/wright_metrics.hpp:56-74`; `ui/src/wright_theme.hpp:38-64` |
| F4 | Medium | **GAP** | Wrong-typed settings accepted and persisted: string ints/bools coerced by `toInt()/toBool()`; `"14"`→14pt, `"no"`→true, `"abc"`→0 opacity, huge string→tier 0; schema1 rewrite keeps strings | Cases `05`, `05b`, `41`, `08`, `08b`; QVariant probe | `ui/src/wright_settings.cpp:309-335,352-366,411-470` |
| F5 | Medium | **GAP** | Save failures (read-only config dir, ENOSPC/permission) are swallowed; schema migration does not persist and UI emits no warning | Extra case40 (`chmod 555` dir + `chmod 444` settings) | `ui/src/wright_settings.cpp:329-350` |
| F6 | Medium | **DEGRADED** | Terminal has no wide/combining/ZWJ handling: one code point per cell; CJK/emoji overflow neighbours, combining mark gets its own cell, ZWJ split | `k9_terminal_harness` `A界B`, `e+U+0301+x`, emoji ZWJ | `ui/src/wright_terminal.cpp:374-405,565-584,1815-1916` |
| F7 | Medium | **GAP** | Kitty placement table unbounded: 20,000 placement frames accepted (`placementCount=20001`); images capped at 64, placements not capped | `k9_terminal_harness` `KITTY_PLACEMENTS 20000` | `ui/src/wright_terminal.cpp:32,1109-1122,1150-1170,1460-1490` |
| F8 | Medium | **GAP** | `pasteClipboard()` emits the full multi-MB payload as one `bytesInput` signal (`4,194,304` bytes; bracketed `4,194,316`). App consumer `PtyWritePump` bounds/refuses >256 KiB, so app path fails closed | `k9_terminal_harness` `PASTE_CLIPBOARD 4MB`, `PASTE_BRACKETED 4MB` | `ui/src/wright_terminal.cpp:1749-1759`; `ui/src/sde_docks.cpp:232-246,272,3140-3153` |
| F9 | Low | **DEGRADED** | With system fonts removed (`FONTCONFIG_FILE` empty), app starts/renders via bundled fonts but metrics drift: header minHint 767→918 px, interactive <24 px controls 6→9, host 1319→1327 px | Extra case17g | `ui/src/main.cpp:11898-11904`; `ui/src/wright_theme.hpp:38-64`; `ui/src/wright_metrics.hpp:56-74` |
| F10 | Low | **GAP** | Baseline 1366x704 UI has 6 visible interactive controls below the 24 px target (min heights 21–23 px); 8pt has 6, 10pt 1, 17g 9 | Baseline geometry dump; cases `01`, `16_uiFontPt_8`, `16_uiFontPt_10`, `17g` | `ui/src/wright_metrics.hpp:65-66`; dump lines quoted below |
| F11 | Info | **FAIL_CLOSED_OK** | Corrupt/truncated/empty/garbage/wrong-root settings and layouts, nonexistent/duplicate panel IDs, zero/negative split sizes, empty splits, deep nesting, missing workspace, `/dev/null` symlinks, directory/unreadable settings all exit 0 with default/usable layout | 61-case matrix below | `ui/src/wright_settings.cpp:296-335`; `ui/src/wright_docking.cpp:115-169,2173-2232,2335` |
| F12 | Info | **FAIL_CLOSED_OK** | Terminal clamps grid to 20x8 at 1x1/0x0 resize, replaces invalid UTF-8 with U+FFFD, bounds CSI/OSC/DCS/APC/kitty images/scrollback, rejects bad zlib/PNG/dims, survives 400 rapid resizes | `k9_terminal_harness`; existing `wright-terminal-test` | `ui/src/wright_terminal.cpp:27-33,161-195,2332-2338,503-510,540-544,611-623,1109-1119,1195-1265` |
| F13 | Info | **UNVERIFIED** | Removing/renaming the embedded qrc font/icon assets cannot be tested without a rebuild or source edit; fontconfig-empty covers only system font loss | Not executed | `ui/src/main.cpp:11898-11904`; `assets/fonts/fonts.qrc` (compiled into binary) |

---

## Detailed receipts

### F1 — Unbounded reads abort on `/dev/zero` (BROKEN)

Both files are opened and read in full before any JSON parse or size check:

```cpp
// ui/src/wright_settings.cpp:296-300
QFile f(path_);
if (!f.open(QIODevice::ReadOnly)) return;
const auto doc = QJsonDocument::fromJson(f.readAll());
```

Same pattern for the audit log (`wright_settings.cpp:506`, `:535`) and layout file (`wright_docking.cpp:2532-2534`).

Repro (from `k9_ui_sweep.py`, sandboxed temp home, `ulimit -v 1500000`, `timeout 10`, settings/layout symlinked to `/dev/zero`):

```text
15b_settings_symlink_devzero_capped  rc=-6  t=0.85s  png=0B  notable=2
  37_layout_symlink_devzero_capped   rc=-6  t=2.41s  png=0B  notable=2
```

Verbatim stderr for both `15b` and `37`:

```text
terminate called after throwing an instance of 'std::bad_alloc'
  what():  std::bad_alloc
```

A 64 MiB regular file symlink (`10_settings_symlink_huge64m`, `36_layout_symlink_huge64m`) exits 0 with baseline layout (`260149` B, sha256 prefix `4d31e716a8439a25`) after reading/parsing the full 64 MiB (`t=2.71s` settings, `2.33s` layout vs baseline `2.30s`); `/dev/null` symlinks (`09`, `35`) fall back to defaults cleanly.

### F2 — Horizontal collapse breaks layout geometry (BROKEN)

`applyCollapsed` pins only vertical constraints regardless of splitter orientation:

```cpp
// ui/src/wright_docking.cpp:1208-1216
const int extent = collapsedExtent();
setMinimumHeight(extent);
setMaximumHeight(extent);
```

`rebalanceParentSplitter` only special-cases vertical collapsed children (`wright_docking.cpp:1228-1262`), so a horizontal splitter leaves width unchanged and shrinks the group to header height.

Standalone harness output (verbatim excerpt, host `1319x639`, right inspector split horizontally from root):

```text
GEOM[H-before] host=1319x639 emptyGroups=0 brokenSplitters=0 splitters=2
  group[2] isCollapsed=0 geom=858,0 461x639 ... panels=1
  rootSplitter orient=V geom=0,0 854x639 sizes=[420,215]
GEOM[H-right-collapsed] host=1319x639 emptyGroups=0 brokenSplitters=0 splitters=2
  group[0] isCollapsed=0 geom=0,0 854x255 ...
  group[1] isCollapsed=0 geom=0,259 854x149 ...
  group[2] isCollapsed=1 geom=858,0 461x36 minH=36 maxH=36 ... panels=1
  rootSplitter orient=V geom=0,0 854x408 sizes=[255,149]
FINDING: horizontal collapse pinned height=36 while width=461 (expected narrow width)
```

Real `wright-ui` capture with a valid layout (`sizes:[600,600]`, right group `collapsed:true, expandedSize:400`; extra case39):

```text
CASE39_EXIT=0 img=(1366, 704)
    wright::dock::DockWorkspaceHost name='' geom=47,35 1319x639 visible=1 minHint=480x255
        wright::dock::DockTabGroup name='DockTabGroup' geom=661,0 658x36 visible=1 minHint=134x36
        wright::dock::DockTabGroup name='DockTabGroup' geom=0,0 659x255 visible=1 minHint=134x126
        QSplitterHandle name='qt_splithandle_DockTabGroup' geom=658,0 4x255 visible=1 minHint=-1x-1
```

The content occupies only 255 px of the 639 px host; the remaining 384 px is empty chrome. The same geometry appears through normal layout restore (`main.cpp:3195-3200`). Note vertical collapse works as intended (`V-bottom-collapsed`: bottom group `854x36`, root splitter `854x639`).

### F3 — Large supported fonts overflow 1366x704 (DEGRADED)

`--capture-layout` fixes the window to 1366x704 (`ui/src/main.cpp:12000`), but Qt enforces layout size hints; the saved PNG is the actual (larger) window:

```text
16_uiFontPt_8    rc=0  img=[1366, 704]   groups=['0,0 766x497', '0,499 766x142', '768,0 325x641', '0,0 230x641']
16_uiFontPt_10   rc=0  img=[1366, 704]   groups=['0,0 761x475', '0,477 761x158', '763,0 323x635', '0,0 228x635']
16_uiFontPt_14   rc=0  img=[1366, 970]   groups=['0,0 591x618', '0,620 591x251', '593,0 390x871', '0,0 309x871']
16_uiFontPt_22   rc=0  img=[1793, 1418]  groups=['0,0 634x804', '0,806 634x468', '636,0 585x1274', '0,0 463x1274']
16_uiFontPt_24   rc=0  img=[1977, 1550]  groups=['0,0 699x877', '0,879 699x512', '701,0 645x1391', '0,0 511x1391']
```

Verbatim stderr excerpt for `16_uiFontPt_14`:

```text
capture-layout: saved=1 path=/tmp/opencode/catsweep-k9-sweep-20261217-175505/16_uiFontPt_14/out/layout.png
    wright::dock::DockWorkspaceHost name='' geom=72,53 1294x871 visible=1 minHint=1126x620
            wright::dock::DockTabGroup name='DockTabGroup' geom=0,0 591x618 visible=1 minHint=200x144
            wright::dock::DockTabGroup name='DockTabGroup' geom=0,620 591x251 visible=1 minHint=200x144
          wright::dock::DockTabGroup name='DockTabGroup' geom=593,0 390x871 visible=1 minHint=200x144
        wright::dock::DockTabGroup name='DockTabGroup' geom=0,0 309x871 visible=1 minHint=200x144
```

At 14pt the window minimum height is 970 px, so on a 1366x704 display the bottom 266 px cannot fit (window is frameless; no screen-fit clamp exists in `main.cpp:3063-3067` or metrics in `wright_metrics.hpp:56-74`). Settings dialog capture also grows at 24pt (`780x587` vs `780x560`; case `16b_uiFontPt_24_settings`). `QT_SCALE_FACTOR=2` produced a 2732x1408 image (logical 1366x704 at DPR 2) with no crash.

### F4 — Settings type confusion (GAP)

`Store::load` accepts any JSON value that `canConvert` to the default type (`wright_settings.cpp:315-318`), then validation coerces via `toInt()`/`toBool()` (`wright_settings.cpp:411-470`, int at `423-428`) and keeps the original wrong-typed variant. A `_schemaVersion: 1` document also triggers `save()` (`:329-334`) which writes those wrong types back.

Verified QVariant behavior (compiled probe `/tmp/opencode/catsweep-k9-extra/qv`):

```text
strHuge.toInt=0 strNo.toBool=1 strAbc.toInt=0 str14.toInt=14
json1e300.toInt=-1 json2147483648.toInt=-2147483648
```

Case `05_settings_wrong_types` (`"_schemaVersion":2`, `"appearance.uiFontPt":"14"`, `"appearance.atelierGlass":"yes"`, `"appearance.glassOpacityPct":"abc"`, plus arrays/objects/null) rendered `1366x970` (14pt) with `rc=0`.

Case `41` (`"_schemaVersion":1`, `"appearance.uiFontPt":"14"`, `"appearance.atelierGlass":"no"`, `"appearance.glassOpacityPct":"abc"`, `"tools.defaultMaxTier":"99999999999999999999"`, `"editor.tabWidthSpaces":"3"`) exited 0, rendered `1366x970`, and rewrote:

```text
{"_schemaVersion":2,...,"appearance.atelierGlass":"no","appearance.glassOpacityPct":"abc","appearance.uiFontPt":"14",...,"editor.tabWidthSpaces":"3",...,"tools.defaultMaxTier":"99999999999999999999"}
```

Proof that `"no"` binds as true: case `05b` (`atelierGlass:"no"`, `glassOpacityPct:"abc"`) produced PNG sha256 prefix `7d37701e07ffd583` (195023 bytes), identical to `16e_glassOpacity_0` (atelierGlass default true, opacity 0), and different from `16g_atelier_off` (`2222eb792fdd8ca5`, 112182 bytes).

Other settings behaviours:
- Out-of-range numeric values / JSON numbers beyond int range (`06`, `06b`), negative sizes (`07`) fall back to defaults, `rc=0`.
- `08` 20,000 reserved chords (`~140 KiB` string) accepted, `t=3.34s`; invalid chords `08b` fall back to default, `t=4.26s`; no length cap on `shortcuts.reservedChords` (`wright_settings.cpp:434-445`).
- Unknown keys including injected CSS-like text `"appearance.fontFamily":"NoSuchFont-Bold; color: red; } ..."` are ignored (`14`, rc=0, no QSS/Qt warnings). The settings schema contains no custom color/QSS fields (`wright_settings.cpp:79-283`); QSS is generated from hard-coded palette tokens (`main.cpp:124-134`, `wright_theme.hpp:137+`).

### F5 — Silent persistence failure in read-only config dir (GAP)

```cpp
// ui/src/wright_settings.cpp:343-349
QDir().mkpath(QFileInfo(path_).absolutePath());
QSaveFile f(path_);
if (!f.open(QIODevice::WriteOnly)) {
    return;
}
```

Extra case40 (`settings.json` mode 444 with `_schemaVersion:1`, parent dir mode 555; `--capture-settings`):

```text
CASE40_EXIT=0 settings_after={"_schemaVersion":1,"appearance.uiFontPt":14}
capture-settings: saved=1
```

The migration save failed silently; file remained schema 1 and no error reached stderr or the settings panel. (Read-only layout dir case `38` loaded and rendered the valid layout, exit 0.)

### F6 — Terminal Unicode cell model (DEGRADED)

`putChar` always writes one cell and advances `curCol_` by one (`wright_terminal.cpp:565-584`), with no width or combining table. Harness output:

```text
UTF8_INVALID bytes=22 ms=42 replacements=9 cursorGrid=103x25
  cells[row=0]: FFFD FFFD FFFD FFFD FFFD FFFD FFFD FFFD FFFD 1F600 754C 0020 0020 0020
  cells[row=0]: 0041 754C 0042 0020 0020
FINDING: wide CJK U+754C occupies one cell (no wcwidth); B at col2 overlaps wide glyph
  cells[row=0]: 0065 0301 0078 0020 0020
FINDING: combining U+0301 placed in its own cell instead of composing with 'e'
  cells[row=0]: 1F600 1F468 200D 1F469 0020 0020 0020 0020
```

Invalid UTF-8 is safely replaced (`9` U+FFFD for the crafted 22-byte sequence); valid U+1F600 and U+754C are stored as single cells; ZWJ family sequence is four separate cells. This causes visible glyph overlap/misalignment for common CLI output (CJK status text, emoji, combining accents).

### F7 — Unbounded kitty placements (GAP)

Images are capped at 64 (`kMaxKittyImages`, `wright_terminal.cpp:32`) and evicted LRU (`1109-1119`), but `upsertPlacement` has no count/byte budget (`1150-1175`). Harness output:

```text
KITTY_MANY_IMAGES 100 ms=21 images=64 rssKb=71184
KITTY_PLACEMENTS 20000 ms=418 placements=20000 rssDeltaKb=124
FINDING: placement table grows unbounded: placements=20000 after 20000 frames (no cap/eviction)
KITTY_PLACEMENT_HUGE grab=820x500 placements=20001
```

All other kitty malformations failed closed: giant declared dims `images=0`; broken zlib `images=0`; broken PNG `images=0` (Qt emitted `libpng error: IHDR: CRC error`); PNG declaring 100000x100000 rejected in 10 ms; huge placement span clamped by paint (`kMaxPlacementCells=4096`).

### F8 — Paste payload unbounded at widget API (GAP; app layer bounded)

```text
PASTE_CLIPBOARD 4MB ms=12 emittedBytes=4194304
PASTE_BRACKETED 4MB ms=13 emittedBytes=4194316
FINDING: pasteClipboard emits entire multi-MB payload in one bytesInput signal (4194316 bytes), no chunk/limit
```

`pasteClipboard()` builds `cb->text().toUtf8()` and emits it directly (`wright_terminal.cpp:1749-1759`). The production consumer `PtyWritePump::enqueue` refuses the whole payload when `pending_.size() + bytes.size() > 256 KiB` (`sde_docks.cpp:232-246`, `kMaxPendingBytes=256*1024` at `:272`) and notifies the operator. So the wired app path fails closed, but the widget signal/API itself imposes no bound and any other consumer inherits the spike.

### F9 — Font fallback with empty fontconfig (DEGRADED)

Extra case17g ran with `FONTCONFIG_FILE` pointing to a config containing only a nonexistent directory and temp cache. Bundled qrc fonts still loaded; startup/render succeeded:

```text
CASE17G_EXIT=0 img=(1366, 704) 15465
capture-layout: saved=1 path=/tmp/opencode/catsweep-k9-extra/case17g/out/layout.png
```

Parse of its geometry vs baseline:
- header `minHint`: baseline `767x35` → `918x34`;
- dock host: baseline `1319x639 minHint=737x406` → `1327x641 minHint=608x335`;
- interactive controls under 24 px: baseline 6 → 9;
- distinct PNG colors: baseline 22194 → 15465.
No `QFont`/`Qt` warnings appeared on stderr. App works, but typography/geometry drift noticeably when system fonts are unavailable.

Also verified: missing `WRIGHT_SDE_DATA_DIR` / path-is-file (`17c`, `17d`) yields byte-identical baseline PNG (`4d31e716a8439a25`); missing workspace (`17e`) and nonexistent `--workspace` path (`17f`) exit 0 with usable layout (`17f` PNG differs only slightly; 40 squeezed widgets, 0 offscreen/tab issues).

### F10 — Interactive controls under 24 px in baseline (GAP)

Baseline 1366x704 geometry dump shows 43 visible widgets under 24 px in one dimension, of which 6 are interactive controls:

```text
QPushButton:HeaderActionBtn 79x23
QPushButton:DockHeaderIconBtn 23x23   (x4)
QComboBox:ShellProfileCombo 85x21
```

At 8pt: 6 interactive under-24 (DockHeaderIconBtn 21x21, ShellProfileCombo 81x20, HeaderActionBtn 79x23); at 10pt: 1 (`ShellProfileCombo 88x23`); at 14pt/22pt/24pt: 0. This is a minor touch/accessibility target gap versus a 24 px target; no interactive control is clipped or overlapping in any captured layout (tab overlap/clip counts 0 across all 61 captures, and `wright-dock-test` passes).

### F11 — Config/layout parsing resilience (FAIL_CLOSED_OK)

Key raw results from the 61-case matrix (all `rc=0`, baseline-equal PNG `4d31e716a8439a25`, 4 dock groups unless noted):

- Empty/truncated/garbage/binary-invalid-UTF8 settings (`02`, `03`, `04`) and layouts (`20`, `21`, `22`) → defaults, no warnings.
- Wrong root type (`23`), wrong field types (`33`), nonexistent panel IDs (`25`), mixed known/unknown (`26`) → defaults or single preserved group (`26`: `0,0 1319x639`).
- Duplicate panel IDs (`24`) → deduped, 3 valid groups (`971,0 348x639`, `505,0 464x639`, `0,0 503x639`), no crash.
- Zero/negative sizes (`27`) → normalized to positive widths `392/287/363/271` (sum + handles ≈ host 1319); collapsed-zero and extreme INT_MAX sizes (`28`, `29`) do not crash; F2 applies when a group in a horizontal splitter is collapsed.
- Large arrays: `30` 5000 children + 200 floats, `31` 50,000 panel IDs → `rc=0` in `3.43s` / `5.71s`, single surviving group; harness `panels_250k` accepted in 151 ms.
- Deep nesting 5000 (`32`) and harness depth 1000 rejected by Qt JSON parser → baseline layout, `rc=0`.
- Empty splits/unknown node types/non-object children (`34`) → sanitized to one group.
- Settings path as directory (`11`), chmod 000 file (`12`), read-only dir (`13`), symlink `/dev/null` (`09`, `35`), invalid UTF-8 string (`15`) → defaults or original value preserved, no crash.
- Repeated `--capture-layout` 5x with the same corrupt settings/layout HOME produced byte-identical PNG each run (`259828` B, sha256 `5dc6dd5e6220aa2b`), `rc=0`, 3 groups, settings file unchanged (`99c4521a69d29dc5`).

### F12 — Terminal parser resilience (FAIL_CLOSED_OK)

Existing `wright-terminal-test` (temp sandbox, offscreen):

```text
TERM_TEST_EXIT=0
PASS frame-pacer: targetHz=60 intervalNs=16666667 callbackMs=0.00111
PASS kitty-raw-rgb: image=str(1) placement=1 redPixels=110
PASS kitty-png: images=2 placements=2 greenPixels=1216
PASS kitty-zlib: images=3
PASS kitty-delete-reset: cleanup ok
PASS fast-vt: bytes=4193376 feedMs=105.479 throughputMiBs=37.9139 lastParseMs=6.90242
PASS terminal-pacing: paintFrames=2
ALL FLUID/KITTY TESTS PASSED
```

Existing `wright-dock-test`:

```text
DOCK_TEST_EXIT=0
PASS dock-header-overflow: stable visible/hidden split across resize passes; active tab surfaced without overlap
```

Standalone terminal harness excerpts:

```text
RESIZE req=1x1 actual=1x1 grid=20x8
RESIZE req=0x0 actual=0x0 grid=20x8
RESIZE req=5x0 actual=5x0 grid=20x8
RESIZE req=19x7 actual=19x7 grid=20x8
RESIZE req=20x4 actual=20x4 grid=20x8
RESIZE_THRASH done ms=110 grid=103x25 rssKb=46616
RESIZE_LARGE 20000x1000 grid=2563x52 rssKb=128912
COMBINING_SPAM 10000 ms=15 rssDeltaKb=0 bytes=20165 grid=103x25
LONG_CSI bytes=200004 ms=17 rssKb=50908
HUGE_CSI_NUM done rssKb=50908
OSC_2MB ms=84 titleLen=510 rssKb=55008
DCS_1MB ms=27 rssKb=55012
APC_25MB ms=658 rssDeltaKb=18224 images=0 placements=0
SCROLLBACK 20000lines bytes=360000 ms=70 rssDeltaKb=364 ...
SINGLE_LINE_5MB ms=172 rssDeltaKb=24 grid=103x25 ...
HISTORY_AFTER_SHRINK grab=60x200 scrollOffset=11 grid=20x10
```

Notes: resize minimum is enforced both in `resizeEvent` and `resizeGrid` (`20x8`, `wright_terminal.cpp:161-195,2332-2338`); APC/DCS/OSC/CSI caps (`:27-33,465-545`) bound memory; `25 MiB` APC is discarded after overflow and parser recovers (`AFTER_APC` rendered). Scrollback is capped at 2000 lines (`wright_terminal.hpp:242`, `wright_terminal.cpp:611-623`).

### F13 — Embedded asset removal not tested (UNVERIFIED)

Fonts and codicon are registered from Qt resources (`:/fonts/...`, `main.cpp:11898-11904`) compiled via `assets/fonts/fonts.qrc`. Removing/renaming them requires a rebuild/source change, which this pod was forbidden to do. Verification path: build a temp variant with the qrc font entries removed (or run with `QFontDatabase` registration suppressed in a standalone harness) and confirm fallback layout/capture without crash. System-font absence was tested (F9); compiled-in qrc absence was not.

---

## Scenario matrix (61 main sweep cases)

All runs offscreen, temp HOME/XDG, nonexistent temp `--socket`, `timeout 25` (10 s for `devzero` cases). `Img` is actual captured PNG dimensions. Baseline layout sha256 prefix `4d31e716a8439a25` (260149 B); baseline settings `7884bd5eba54a37d` (115469 B). Tab overlaps and clipped tab buttons were `0` in every capture. `squeeze/inter` = visible widgets <24 px / interactive controls among them.

| Case | Mode | rc | Img | squeeze/inter | Key result |
|---|---|---|---|---|---|
| 01_missing_config_layout | layout | 0 | 1366x704 | 43/6 | baseline, 4 groups |
| 01_missing_config_settings | settings | 0 | 780x560 | 0/0 | baseline settings |
| 02_settings_empty | layout | 0 | 1366x704 | 43/6 | defaults |
| 03_settings_truncated | layout | 0 | 1366x704 | 43/6 | defaults |
| 04_settings_garbage_utf8 | layout | 0 | 1366x704 | 43/6 | defaults |
| 05_settings_wrong_types | layout | 0 | 1366x970 | 13/0 | `"14"` accepted as 14pt (F4, F3) |
| 05b_settings_wrong_types_schema1 | layout | 0 | 1366x704 | 43/6 | rewrote schema2 with wrong types; `"no"`→true, `"abc"`→0 (F4) |
| 06_settings_huge_numbers | layout | 0 | 1366x704 | 43/6 | rejected, defaults |
| 06b_settings_huge_numbers_schema1 | layout | 0 | 1366x704 | 43/6 | rejected, defaults written |
| 07_settings_out_of_range | layout | 0 | 1366x704 | 43/6 | rejected, defaults |
| 08_settings_reserved_chords_huge | layout | 0 | 1366x704 | 43/6 | 20k chords accepted (3.34s) |
| 08b_settings_reserved_chords_invalid | layout | 0 | 1366x704 | 43/6 | invalid chords rejected (4.26s) |
| 09_settings_symlink_devnull | layout | 0 | 1366x704 | 43/6 | defaults |
| 10_settings_symlink_huge64m | layout | 0 | 1366x704 | 43/6 | 64 MiB read in full, defaults (F1) |
| 11_settings_is_directory | layout | 0 | 1366x704 | 43/6 | defaults |
| 12_settings_unreadable_000 | layout | 0 | 1366x704 | 43/6 | defaults |
| 13_settings_readonly_dir | settings | 0 | 780x560 | 0/0 | renders; writes not exercised here (see case40 F5) |
| 14_settings_unknown_keys | settings | 0 | 780x560 | 0/0 | unknown/CSS-like keys ignored |
| 15_settings_invalid_utf8_in_string | layout | 0 | 1366x704 | 43/6 | defaults |
| 15b_settings_symlink_devzero_capped | layout | **-6** | none | - | `std::bad_alloc` SIGABRT (F1) |
| 15c_settings_symlink_huge64m_settingsmode | settings | 0 | 780x560 | 0/0 | 64 MiB read, defaults |
| 16_uiFontPt_8 | layout | 0 | 1366x704 | 43/6 | fits |
| 16_uiFontPt_10 | layout | 0 | 1366x704 | 33/1 | fits |
| 16_uiFontPt_14 | layout | 0 | **1366x970** | 13/0 | overflow (F3) |
| 16_uiFontPt_22 | layout | 0 | **1793x1418** | 15/0 | overflow (F3) |
| 16_uiFontPt_24 | layout | 0 | **1977x1550** | 15/0 | overflow (F3) |
| 16b_uiFontPt_8_settings | settings | 0 | 780x560 | 0/0 | fits |
| 16b_uiFontPt_14_settings | settings | 0 | 780x560 | 0/0 | fits |
| 16b_uiFontPt_24_settings | settings | 0 | 780x587 | 0/0 | height grows 27 px |
| 16c_editorFontPt_7 | layout | 0 | 1366x704 | 43/6 | no layout change |
| 16d_editorFontPt_22 | layout | 0 | 1366x704 | 43/6 | no layout change |
| 16e_glassOpacity_0 | layout | 0 | 1366x704 | 43/6 | sha `7d37701e07ffd583` |
| 16f_glassOpacity_100 | layout | 0 | 1366x704 | 43/6 | ok |
| 16g_atelier_off | layout | 0 | 1366x704 | 42/5 | sha `2222eb792fdd8ca5` |
| 16h_scale_factor_2 | layout | 0 | 2732x1408 | 43/6 | DPR2 logical 1366x704 |
| 16i_all_chrome_hidden | layout | 0 | 1366x704 | 34/5 | all groups visible, ok |
| 17_fontconfig_empty | layout | 0 | 1366x704 | 43/6 | user fontconfig overlay only; baseline sha |
| 17b_fontconfig_empty_settings | settings | 0 | 780x560 | 0/0 | baseline |
| 17c_data_dir_missing | layout | 0 | 1366x704 | 43/6 | baseline sha |
| 17d_data_dir_file | layout | 0 | 1366x704 | 43/6 | baseline sha |
| 17e_missing_workspace | layout | 0 | 1366x704 | 43/6 | baseline sha |
| 17f_workspace_nonexistent | layout | 0 | 1366x704 | 40/6 | usable layout |
| 20_layout_empty_file | layout | 0 | 1366x704 | 43/6 | defaults |
| 21_layout_truncated | layout | 0 | 1366x704 | 43/6 | defaults |
| 22_layout_garbage_utf8 | layout | 0 | 1366x704 | 43/6 | defaults |
| 23_layout_root_array | layout | 0 | 1366x704 | 43/6 | defaults |
| 24_layout_duplicate_ids | layout | 0 | 1366x704 | 36/5 | 3 deduped groups |
| 25_layout_nonexistent_panel_ids | layout | 0 | 1366x704 | 43/6 | defaults |
| 26_layout_mixed_known_unknown | layout | 0 | 1366x704 | 28/2 | 1 group 1319x639 |
| 27_layout_zero_negative_sizes | layout | 0 | 1366x704 | 45/6 | normalized positive sizes |
| 28_layout_collapsed_zero | layout | 0 | 1366x704 | 15/3 | 2 vertical groups 1319x36 |
| 29_layout_extreme_sizes | layout | 0 | 1366x704 | 38/3 | horizontal collapse bug (F2) |
| 30_layout_huge_arrays | layout | 0 | 1366x704 | 28/2 | 1 group, 3.43s |
| 31_layout_huge_panel_list | layout | 0 | 1366x704 | 28/2 | 1 group, 5.71s |
| 32_layout_deep_nesting_5000 | layout | 0 | 1366x704 | 43/6 | rejected by JSON parser |
| 33_layout_wrong_types | layout | 0 | 1366x704 | 43/6 | defaults |
| 34_layout_empty_split_and_unknown_nodes | layout | 0 | 1366x704 | 28/2 | 1 group |
| 35_layout_symlink_devnull | layout | 0 | 1366x704 | 43/6 | defaults |
| 36_layout_symlink_huge64m | layout | 0 | 1366x704 | 43/6 | 64 MiB read, defaults (F1) |
| 37_layout_symlink_devzero_capped | layout | **-6** | none | - | `std::bad_alloc` SIGABRT (F1) |
| 38_layout_readonly_dir | layout | 0 | 1366x704 | 37/5 | custom 3-group layout restored |

Extra cases not in the 61-run JSON summary: `39` horizontal collapsed real UI (F2), `40` read-only migration (F5), `41` schema1 wrong-type rewrite (F4), `17g` empty `FONTCONFIG_FILE` (F9), repeat-loop 5x (F11), QVariant probe (F4).

---

## CDRM requirements and deterministic tests

Hard requirements derived from reproducible failures above. Each maps to a finding and a concrete test to add to the MDE test suite (temp dirs only, no real HOME/socket, `QT_QPA_PLATFORM=offscreen`).

| Req | Requirement | Derived from | Deterministic test |
|---|---|---|---|
| CDRM-UI-1 | Config/layout/audit reads must be bounded and fail closed: `lstat`/`stat` regular-file check (reject or explicitly cap non-regular files), hard byte cap before `readAll()` (e.g. 256 KiB settings/layout, capped audit tail), atomic fallback to defaults, quarantine marker on rejection | F1 | Temp HOME scenarios: symlink `settings.json`/`last_session.json` to `/dev/zero`, `/dev/null`, FIFO with no writer (open/read must time out via non-blocking/stat check), 64 MiB file, 0-byte file. Assert exit 0, default layout PNG, no OOM; assert rejection logged with path+size; run under `RLIMIT_AS=1.5 GiB` |
| CDRM-UI-2 | Strict JSON typing/normalization: Int requires JSON number with exact integral conversion in range (reject strings/floats/overflow); Bool requires JSON boolean; String length caps (e.g. `shortcuts.reservedChords` ≤ 8 KiB); no silent `toInt()/toBool()` coercion; schema migration writes canonical types | F4 | Load fixtures: `"uiFontPt":"14"`, `:"abc"`, `:"99999999999999999999"`, `atelierGlass:"no"`, `glassOpacityPct:"abc"`, `tabWidthSpaces:"3"`, `reservedChords` 20k chords. Assert each rejected/fallback with reason, saved schema2 contains canonical number/bool only |
| CDRM-UI-3 | Surface persistence failures: `Store::save()` / `saveNamedLayout()` return status and emit an operator-visible banner/status (and log) on ENOSPC/EACCES/EROFS; never report migration success when commit failed; keep in-memory state consistent with disk state or mark degraded mode | F5 | `chmod 555` config dir / `chmod 444` file with `_schemaVersion:1`, run `--capture-settings` or startup; assert stderr/banner carries save-failure code, settings applier reports non-persisted state, exit remains 0 without crash |
| CDRM-UI-4 | Orientation-aware collapse: collapse along parent splitter axis only. Horizontal collapsed group pins width to `collapsedExtent()` and retains full height; vertical pins height and retains width. Restore/save must preserve parent extent and reject/repair degenerate collapsed geometry | F2 | Extend `wright_dock_test.cpp`: horizontal split, collapse right group → assert `width<=collapsedExtent()+4`, `height==parent.height()`, outer splitter height unchanged; collapse bottom → assert height header and width full; round-trip `saveLayoutJson`/`restoreLayoutJson`; assert all groups stay inside host rect and no 36-px full-width strip in H split |
| CDRM-UI-5 | Screen/font fit contract: for every supported `appearance.uiFontPt` 8..24, window minimum size must fit the available screen; when insufficient, clamp/scale or provide scrollable chrome. `--capture-layout` must assert actual `win.size()==QSize(1366,704)` (fail nonzero with explicit "window constrained to WxH by minHint" diagnostic rather than silently saving a different size) | F3 | Run `--capture-layout` at 8/10/14/22/24pt; assert PNG dimensions equal requested or test fails with logged minHint; assert no top-level chrome exceeds screen; add geometry test for `QApplication::font` sizes 14/22/24 and DockHost minHint fit |
| CDRM-UI-6 | Font-loss fallback bound: bundled fonts must render with empty fontconfig; if fallback changes metrics beyond threshold (e.g. header minHint +25%), emit a visible degraded-font warning; keep interactive controls ≥24 px | F9, F10 | Run with `FONTCONFIG_FILE` empty config; assert exit 0, capture renders, warning emitted if minHint drift > threshold; add baseline control-size assertion: every visible `QPushButton/QComboBox/QLineEdit` ≥24 px in both dimensions (or recorded waiver list) |
| CDRM-UI-7 | Terminal Unicode width/grapheme support: treat wide (CJK/emoji) as 2 cells, combining/ZWJ/variation selectors as zero-width attached to previous cell/grapheme, bound grapheme cluster length, keep invalid UTF-8 replacement | F6 | Extend `wright_terminal_test.cpp`: feed `A界B` → assert col0=A, col1=界 (wide), col2=space continuation, col3=B; feed `e\u0301x` → combining stored with/rendered over `e`, next cursor col only 2; ZWJ family one cluster; combining spam 10k bounded; grab screenshot assert no glyph overlap or at least cell layout contract |
| CDRM-UI-8 | Kitty resource budgets: cap total placements (e.g. 1024) and placements per image, evict LRU with images or reject overflow; bound paint cost; keep image caps 64/16 MiB/48 MiB and placement cell clamp | F7 | Harness: send 100 images → `imageCount()==64`; send 20k placements → `placementCount()<=cap`; assert RSS stays flat and repaint time bounded; corrupt zlib/PNG/100k dims still `imageCount()==0` |
| CDRM-UI-9 | Paste/burst input bound at widget boundary: chunk or refuse clipboard payload above 256 KiB (matching `PtyWritePump::kMaxPendingBytes`) and expose a single refusal signal; never materialize unbounded `bytesInput` for >cap | F8 | Set clipboard to 4 MiB ASCII/BMP; call `pasteClipboard()` with/without bracketed paste; assert emitted bytes ≤ cap or clean refusal with operator message; app-level `PtyWritePump` test that 4 MiB paste refuses without dropping data |
| CDRM-UI-10 | Config/layout fuzz corpus in CI: run the 61-case matrix (corrupt settings/layout, symlinks, read-only dirs, huge arrays, deep nesting, zero/negative sizes, duplicate IDs) under temp HOME with per-case timeout; assert exit 0 (except explicit non-regular rejection test), no Qt critical/QPainter/QSS warnings, valid default/custom PNG, tab overlap/clip 0 | F11, F4 | Port `docs/swarm/catastrophe/scripts/k9_ui_sweep.py` assertions into test target; assert `summary.json` all rc in {0} for non-OOM cases, PNG non-blank, baseline geometry invariants; add repeated-capture determinism (5x same HOME byte-identical) |
| CDRM-UI-11 | Safe debug capture: `--capture-layout` must not write operator state (keeps `qApp->ephemeral_session` or disables layout save timer) and must dump full parent-path geometry for forensics | Tooling caveat, F11 | Test run with existing layout/settings; assert mtimes/hashes unchanged; parse dump to assert requested window size, full tree/parent paths, and zero clipped/overlapping visible tabs |
| CDRM-UI-12 | Documented residual test: missing compiled-in qrc fonts/icons must fail gracefully or be explicitly out of scope until a build-variant test exists | F13 | Build test-only variant without `assets/fonts/fonts.qrc` (or parameterized resource registration), assert startup renders fallback and logs missing resource; otherwise record as accepted residual risk |

---

## Artifacts

- Sweep script: `docs/swarm/catastrophe/scripts/k9_ui_sweep.py`
- Dock harness source: `docs/swarm/catastrophe/scripts/k9_dock_harness.cpp`
- Terminal harness source: `docs/swarm/catastrophe/scripts/k9_terminal_harness.cpp`
- Temp receipts (ephemeral): `/tmp/opencode/catsweep-k9-sweep-20261217-175505/` (61 cases + `summary.json`), `/tmp/opencode/catsweep-k9-extra/` (cases 17g/39/40/41, qv), `/tmp/opencode/catsweep-k9-build/` (harness binaries/outputs), `/tmp/opencode/catsweep-k9-repeat/` (5x determinism).
- No source files were modified by this pod; no real runtime socket, config, or `.wright` data was touched.
