# WRIGHT_UI_UX_RESEARCH_BRIEF

Engineering brief for the Wright MDE operator surface (`wright-ui`, C++20 / Qt6
Widgets). Scope: visual system, shell topology, component architecture, input
ergonomics and rejected patterns.

## 0. Method and evidence

**VERIFIED this session** (direct observation, reproducible):

- Source inspection of `ui/src` (48 files, 49,136 lines of C++, 26 widgets,
  Qt6.12 on the target workstation).
- Font and geometry audit of the UI tree (the "scaling audit" below). Every
  file:line cited was confirmed by ripgrep; scaling symptoms are DERIVED from
  Qt layout semantics and marked as such.
- WCAG contrast ratios computed from the actual palette in
  `ui/src/wright_theme.hpp` (formula: relative luminance, sRGB transfer).
- KDE HIG pages (`layout_and_nav`, `accessibility`), Primer color primitives,
  Qt-Advanced-Docking-System README, Tracy and ImHex READMEs fetched live.

**Interactivity audit (completed)**: of 193 control constructions, none is
unwired, but the audit found dead-or-inert UI in the Sovereign Workflow catalog
(template table permanently empty, Dry-run/Execute/Tier-3 controls permanently
disabled, DAG canvas paint-only), a shortcut chord conflict (`Ctrl+K` exact
match vs the `Ctrl+K, Ctrl+S` chord), keyboard-inaccessible dock tabs (NoFocus,
no tab order anywhere in `ui/src`), unpersisted dock layouts (`layoutChanged()`
has zero consumers; `saveNamedLayout`/`loadNamedLayout` are never called),
Command Palette results that ignore Enter, and intel popups that accept only on
double-click. Section 5 records the rules these violations motivate.

**Scrolling/overflow audit (completed)**: of 51 UI sources, only four
`QScrollArea` instances exist and **no dock panel root scrolls**. `DockTabGroup`
deliberately lets its stack shrink to 120x90 px, so any composite panel taller
than its dock is clipped with no path to the hidden controls. The worst case is
the OSS panel in the default 260 px bottom dock: its minimum is about 320 px
(about 620 px once a frontier tab page loads), so essentially only its tab bar
is visible. The central fix - wrapping every dock panel in a scroll area inside
`DockTabGroup` - has been implemented in `wright_docking.cpp`.

Sources that could not be retrieved (recorded honestly): `astrouxds.com` returns
a JS-rendered shell to static fetchers; QtNodes README 404s on both `master` and
`main` (repository moved). Neither was retried, per the research directive to
pivot immediately.

---

## 1. Color, Contrast & QSS Token Specification

### 1.1 Surface tiers

The current palette already has a clean five-tier surface ramp. Keep the
values, name them by elevation role, and never introduce a raw hex in widget
code:

| Role | Token | Value | Use |
|---|---|---|---|
| Canvas / rail | `kBgRail` | `#080B10` | Activity rail, status bar, menubar |
| Editor base | `kBgEditor` | `#0A0E14` | Editors, terminals, inputs |
| Chrome / dock | `kBgChrome` | `#0F141E` | Panel headers, dock backgrounds |
| Elevated panel | `kBgElevated` | `#161E2C` | Buttons, cards, popovers |
| Hover / selected | `kBgHover` | `#1E293B` | Hover, active rows |
| Active row | `kBgActiveRow` | `#111722` | Current row in dense tables |
| Gutter | `kBgGutter` | `#0C1018` | Line numbers, disabled fills |

Borders: `kBorderSubtle #1B2434` (default), `kBorderStrong #283548`
(emphasis), `kBorderFocus #38BDF8` (focus ring - matches `--focus-outlineColor`
in Primer's model).

### 1.2 Verified contrast (WCAG 2.1, measured from the real palette)

AA needs **4.5:1** for normal text, **3:1** for large text and non-text UI
(borders, icons, focus rings).

| Pair | Ratio | Verdict |
|---|---|---|
| TextPrimary `#E2E8F0` on Chrome `#0F141E` | 14.95:1 | AA |
| TextMuted `#94A3B8` on Chrome | 7.19:1 | AA |
| Accent `#38BDF8` on Chrome | 8.61:1 | AA |
| Ok `#22C55E` on Chrome | 8.09:1 | AA |
| Warn `#F59E0B` on Chrome | 8.58:1 | AA |
| Err `#EF4444` on Chrome | 4.90:1 | AA |
| Err on Editor `#0A0E14` | 5.14:1 | AA |
| Purple `#A78BFA` on Chrome | 6.77:1 | AA |
| Transport green `#4ADE80` on pill `#0A1B16` | 10.20:1 | AA |
| **TextDim `#64748B` on Chrome** | **3.87:1** | **large text/UI only** |
| **TextDim on Elevated `#161E2C`** | **3.51:1** | **large text/UI only** |
| Disabled `#475569` on `#0C1018` | 2.51:1 | exempt (disabled), do not use for content |

**Finding**: `kTextDim` fails AA for normal text and is currently used for
10-11 px labels and placeholders. Either raise it to about `#7C8BA1`
(≈4.6:1 on chrome) for any *informational* text, or reserve it strictly for
decorative/secondary metadata that is duplicated elsewhere. Disabled text is
fine as is (WCAG exempts disabled controls), but never use it for content.

### 1.2b Semantic governance colors

High-stakes consoles communicate state through color *plus* shape and text -
color alone is an accessibility failure and an operator hazard. Proposed
semantic set, built on the existing palette:

| Meaning | Color | Shape / text accompaniment |
|---|---|---|
| RBAC Tier 0 (Observe) | `#64748B` slate | outlined pill, "T0" prefix |
| RBAC Tier 1 (Propose) | `#38BDF8` accent | pill, "T1" |
| RBAC Tier 2 (Execute) | `#F59E0B` warn | pill, "T2" |
| RBAC Tier 3 (Commit) | `#EF4444` err | filled pill, "T3" + lock glyph |
| Fail-closed / Quarantine | `#EF4444` err | banner with `!` glyph and the blocked reason |
| PQ-verified / Attested | `#22C55E` ok | check glyph + algorithm name (e.g. "ML-DSA-65") |
| Swarm actor overlay | `#A78BFA` purple | per-actor dash pattern on graph edges |
| Warning / degraded | `#F59E0B` warn | triangle glyph |

### 1.3 QSS token map (ready to use)

Qt QSS has no CSS variables, so tokens are C++ constants interpolated into the
stylesheet, exactly like `scaleQss()` already does with font metrics:

```cpp
// wright_theme.hpp - semantic layer (extends the existing tokens namespace)
namespace semantic {
inline constexpr const char* kSurfaceCanvas   = tokens::kBgRail;
inline constexpr const char* kSurfaceEditor   = tokens::kBgEditor;
inline constexpr const char* kSurfaceChrome   = tokens::kBgChrome;
inline constexpr const char* kSurfaceElevated = tokens::kBgElevated;
inline constexpr const char* kTextDefault     = tokens::kTextPrimary;
inline constexpr const char* kTextSecondary   = tokens::kTextMuted;
inline constexpr const char* kTextMetadata    = "#7C8BA1";  // raised from kTextDim for AA
inline constexpr const char* kFocusRing       = tokens::kBorderFocus;
inline constexpr const char* kDanger          = tokens::kErr;
inline constexpr const char* kSuccess         = tokens::kOk;
inline constexpr const char* kWarning         = tokens::kWarn;
}  // namespace semantic
```

```qss
/* Compact operator console rules (excerpt) - sizes come from Metrics. */
QToolTip            { background: #161E2C; color: #E2E8F0; border: 1px solid #283548; padding: 4px 6px; }
QPushButton:focus, QLineEdit:focus, QComboBox:focus, QTreeView:focus {
                      border: 1px solid #38BDF8; }
QPushButton[kind="primary"] { background: #0284C7; border-color: #38BDF8; color: #F8FAFC; font-weight: 600; }
QPushButton[kind="danger"]  { background: #7F1D1D; border-color: #EF4444; color: #FEE2E2; }
QLabel[severity="error"]    { color: #EF4444; font-weight: 600; }
QLabel[severity="warn"]     { color: #F59E0B; font-weight: 600; }
QLabel[severity="ok"]       { color: #22C55E; }
QTableView             { gridline-color: #1B2434; alternate-background-color: #111722;
                         selection-background-color: #1E293B; selection-color: #F8FAFC; }
QHeaderView::section   { background: #0F141E; color: #94A3B8; border: none;
                         border-bottom: 1px solid #1B2434; padding: 3px 6px; }
```

### 1.4 Density constants for 1080p / 1440p

Derived from `Metrics` (base = application-font line height, `gridUnit` in KDE
terms):

| Token | Value (at 10 pt) | Notes |
|---|---|---|
| `base` | ≈16 px | line height of the app font |
| `spaceXs / Sm / Md / Lg / Xl` | 2 / 4 / 8 / 16 / 24 | 4-px grid, KDE `smallSpacing`/`largeSpacing` equivalents |
| `controlHeight` | 24 px | buttons, line edits, combos |
| `tabBarHeight` | 28 px | dock/panel tab strip |
| `iconSm / Md / Lg` | 16 / 20 / 24 px | use `QStyle::PM_SmallIconSize` for menu icons |
| `scrollBar` | 6 px | slim, hover to 8 |
| Table row | `fontMetrics().lineSpacing() + 6` | replaces the fixed 22 px |
| Editor line | `fontMetrics().lineSpacing()` | never a literal |

Every number above is a function of the font - the KDE HIG explicitly asks for
verification at a 14 pt font, which is exactly the test this token set makes
possible.

---

## 2. Workbench Shell & Docking Topology

### 2.1 Current state (verified)

- Custom BSP docking (`wright_docking.cpp`) with JSON layout presets and
  panels registered through `dockHost_->addPanelToGroup(...)`.
- Docking chrome is locked to literal pixels: header bar 32 px, tab scroll
  area 31 px (a 1-px inconsistency), close button 10 px icon in a 16 px box,
  tab icons 14 px.
- Qt 6.12 on KDE Wayland; Qt ADS supports native Wayland from 6.6.3.

### 2.2 Target shell

```
+--------------------------------------------------------------------------------+
| Command header: brand . workspace pill . command palette . transport pill      |
+---+----------------------------------------------------------------------------+
| A | Primary split (QSplitter, BSP)                                              |
| c |  +------------------------------------+  +------------------------------+    |
| t |  | Editor stack (tabs, multi-cursor)  |  | Right dock group             |    |
| i |  |                                    |  |  Frontier widgets, Agents,   |    |
| v |  +------------------------------------+  |  Audit sentinel, Swarm view  |    |
| i |  | Bottom dock group                  |  |                              |    |
| t |  |  Terminal . Kernel log . Tools .   |  +------------------------------+    |
| y |  |  OSS . CI/CD . Agents (chat)        |                                      |
|   |  +------------------------------------+                                      |
| R |                                                                            |
| a |                                                                            |
| i |                                                                            |
| l |                                                                            |
+---+----------------------------------------------------------------------------+
| Status bar: identity . transport RTT . op duration . premise pill . tier pill   |
+--------------------------------------------------------------------------------+
```

Pane allocation for the core IDE primitives:

| Primitive | Home | Rationale |
|---|---|---|
| Editor | leading, largest | primary work surface |
| VT100 terminal grid | bottom dock | pairs with kernel log |
| Git / WrightVCS | right dock or bottom tab | diff needs width - tab next to editor |
| GDB/MI debugger | bottom dock, next to terminal | console-like output |
| Event-bus inspector | right dock (auto-hide eligible) | glanceable, not permanent |
| Swarm Merkle-AST overlay | right dock, next to VCS | paired mental model |
| CI/CD DAG | full centre view (perspective) | needs canvas space |
| Audit ledger | right dock / bottom tab | read-mostly |

### 2.3 Perspectives

Perspectives are named layout states - the ADS feature worth adopting even if we
keep our own docking:

1. **Code / Debug** - editor + terminal + debugger + git; everything else
   auto-hidden.
2. **Swarm Synthesis** - editor + swarm overlay + pipeline DAG + event bus.
3. **Governance & Audit** - audit sentinel + policy matrix + RBAC ledger +
   federation view, editor collapsed.

Perspective switching must be a single keyboard action (`Ctrl+Shift+1..3`) and
must save/restore the BSP tree, dock visibility and splitter sizes - our JSON
presets already carry this data; they need named perspectives on top.

### 2.4 Docking engine decision (for M)

| Criterion | Custom BSP (today) | Qt ADS 5.x |
|---|---|---|
| License | ours (MIT) | **LGPL v2.1** (dynamic linking, mixed into the MIT release) |
| Docking UX | basic drag zones | drag previews, cancelable, grouped drag, dock-into-floating |
| Auto-hide | none | full sidebars, drag-to-hide, per-widget pinning |
| Perspectives | JSON presets | built-in named perspectives |
| Wayland | ours (Qt handles it) | native since Qt 6.6.3 (we have 6.12) |
| Integration cost | 0 | re-implement the `DockPanel` registration API over `ads::CDockManager`, re-run F1-F23 |
| Dark mode / QSS | fully ours | supported, styleable |

Recommendation: whichever engine, first fix the pixel-locked chrome (section 1).
If M accepts LGPL as a dynamic dependency, ADS removes a large maintenance
surface; if not, the custom BSP stays and gets the metrics fixes.

---

## 3. Component Architecture Blueprints (Qt6 C++ Mapping)

Top five highest-complexity surfaces, with the Qt6 base classes, model/view
split and zero-poll update strategy. Rule for all five: the UI thread never
blocks on the kernel; every update is pushed (eventfd / `QSocketNotifier` /
queued signal), never polled by a timer.

### 3.1 Code editor (`CodeEditor : QPlainTextEdit`)

- **Base**: `QPlainTextEdit` + `LineNumberArea` side widget (already present),
  `QSyntaxHighlighter` for syntax, `QAbstractTextDocumentLayout` overlays for
  AST spans.
- **Model**: the document is the model; AST spans come from `ffi_arena`
  through the daemon and are stored in a `QVector<CachedAstSpan>` keyed by
  byte range.
- **Zero-poll**: diagnostics/quick-fixes arrive on the event bus; the editor
  exposes an intent signal (`premiseCheckRequested`) and never calls the
  kernel itself from `paintEvent`.
- **Scaling**: line-number area width from `fontMetrics()` (already done,
  keep it); minimap/overlay gutters from `Metrics::iconSm`.

### 3.2 VT100 terminal grid (`TerminalWidget : QWidget`, custom paint)

- **Base**: `QWidget` with `paintEvent` drawing a cell grid from a
  `QVector<Cell>` screen buffer; keyboard via `keyPressEvent`, paste via
  `QClipboard`.
- **Model**: the PTY reader (`ptyCtrl_`) fills the buffer; the widget repaints
  coalesced (single `update()` per event batch, never per byte).
- **Zero-poll**: `QSocketNotifier` on the PTY master fd and on the eventfd bus;
  no `QTimer` for content.
- **Scaling**: cell width/height from `QFontMetrics(monoFont())`, never the
  literal `720x220` `sizeHint`; resize recomputes cols/rows from the widget
  size.

### 3.3 Dense ledger tables (`QAbstractTableModel` + `QStyledItemDelegate`)

- **Base**: `QTableView` with a `QAbstractTableModel` per domain (RBAC audit,
  artifacts, swarm actors, CI runs), a shared `QSortFilterProxyModel` for the
  filter edits.
- **Model/view**: rows are immutable records; updates use
  `beginInsertRows`/`dataChanged` on the exact range only.
- **Zero-poll**: the bus delivers `BusEnvelope`s; the model appends them and
  emits `dataChanged`. No refresh timers.
- **Delegates**: one `SeverityDelegate` paints tier/severity pills using the
  semantic colors above (never per-cell stylesheets).
- **Scaling**: `verticalHeader()->setDefaultSectionSize(fm.lineSpacing() + 6)`.

### 3.4 CI/CD DAG and synthesis graph (`QGraphicsScene`)

- **Base**: `QGraphicsView` + custom `QGraphicsItem` nodes/edges; layout is
  computed by the kernel (topological order) and only rendered here.
- **Model**: `QAbstractItemModel`-like snapshot of stages
  (`CiRunSnapshot`) mapped into items keyed by stage id; state changes mutate
  item brushes, not the scene structure.
- **Zero-poll**: `cicd_run_status` is pushed on stage transitions.
- **Scaling**: node size from `Metrics::controlHeight * 4`; edge pen width
  from `Metrics::scale`.

### 3.5 Telemetry strip / sparklines (custom paint)

- **Base**: `QWidget` with `paintEvent`, fed by fixed ring buffers
  (`QVector<qreal>` of N samples) - the pattern already used in
  `wright_oss_telemetry_charts`.
- **Zero-poll**: push from the bus; repaint coalesced at most once per frame.
- **Scaling**: `sizeHint` from `Metrics` (not the literal 164x96), margins
  from `spaceSm`, label font from `smallFontPt()`.

---

## 4. Keyboard-First & Command Palette Ergonomics

The console must be fully operable without a mouse (KDE HIG accessibility:
"unplug your mouse and interact with every UI element").

### 4.1 Shortcut grammar

| Chord | Intent |
|---|---|
| `Ctrl+K` | Command palette (exists) |
| `Ctrl+Shift+P` | Action palette (all registered intents) |
| `Ctrl+Shift+1..3` | Perspectives (Code/Debug, Swarm Synthesis, Governance/Audit) |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Cycle editor tabs |
| `Ctrl+`` ` | Focus terminal |
| `F11`/`Shift+F11` | Debugger output / actions (existing) |
| `Ctrl+Enter` | Send / execute the focused input (agent chat, premise checks) |
| `Esc` | Cancel a drag, close a popover, never close the main window |

Never bind a bare function key - laptops make them hard to reach.

### 4.2 Non-modal intent dispatch

Every `wright-kerneld` RPC the operator can trigger from the UI is registered
as an **intent**: `(id, label, required_tier, params)`. The palette lists
intents filtered by the current RBAC tier; selecting one opens an inline
parameter popover - never a modal dialog unless the action is destructive.
Destructive intents (commit, restore, kill) require the existing confirmation
token flow (`compute_confirm_token`), displayed inline with the consequence
text, not a generic "Are you sure?".

Quorum approvals: the approval card shows the attestations received vs
required, signers by role, and `[A]pprove / [R]eject` keyboard actions; no
mouse required.

Premise checks: `Ctrl+Enter` on a dirty buffer runs `validate_premise` as an
async intent with a status pill (`PENDING -> PASS / VIOLATION n`), and the
violations list is focusable and navigable with `n`/`p`.

### 4.3 Focus discipline

- Visible focus ring using `kBorderFocus` on every focusable widget
  (QSS above).
- Explicit `setTabOrder` for each panel's primary controls.
- The palette traps focus while open and restores it on close.
- No important text only in a tooltip.

---

## 5. Anti-Patterns to Reject

Drawn from the references and our own audit - each is a rule with a why:

1. **Polling timers for telemetry.** Tracy exists because polling starves the
   UI thread. Rule: no `QTimer` may drive live data; use the eventfd push bus
   (`QSocketNotifier`) or queued signals. (Applies to every Frontier widget.)
2. **Pixel-pinned typography.** `font-size: 11px` ignores DPI and the
   operator's font preference, and our QSS had 182 occurrences of it. Rule:
   stylesheet sizes are `pt` from `Metrics`; widget sizes are metric-derived.
3. **Fixed heights around variable text.** A 22-px line edit or a
   17-px-per-line diff pane clips as soon as the font grows. Rule: heights
   come from `fontMetrics()`.
4. **Layout shift on streaming data.** Appending rows must not resize the
   surrounding panels; reserve space or use scrollable models. (The scrolling
   audit will enumerate current offenders.)
5. **Dead controls.** A button that looks live but has no connection is worse
   than a disabled one. Rule: every constructed control is connected or
   explicitly disabled with a reason tooltip. (Interactivity audit pending.)
6. **Modal fatigue.** Never interrupt streaming telemetry with a dialog; use
   banners/status pills, and keep dialogs for destructive or explicit
   requests only.
7. **Hidden implicit state.** Active workspace, RBAC tier, air-gap mode and
   swarm actor must always be visible somewhere in the chrome - never only
   inferable from behavior.
8. **Excessive whitespace / nesting.** High-density work deserves tight, but
   consistent, spacing - one 4-px grid, not 24 distinct margin combinations.
9. **Color-only signalling.** Always pair color with a glyph and text
   (section 1.2b).
10. **Untinted focus / invisible keyboard path.** If tabbing is invisible, the
    UI is mouse-only in practice.

---

*Brief written against wright-sde @ `main`; sources and measurements as cited
in section 0. Scrolling and interactivity audits to be appended when
complete.*
