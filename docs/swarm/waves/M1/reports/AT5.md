# AT5 Report — WrightOssPanel Atelier Styling and Responsive Toolbars

## Scope
- Owned files only: `ui/src/wright_oss_panel.cpp`, `docs/swarm/waves/M1/reports/AT5.md`.
- No public APIs, member names, signals, slots, tests, or accessors changed.
- All existing visible actions retained; no widgets removed.

## Changes
1. **Replaced opaque legacy QSS with translucent Atelier tokens**
   - Removed opaque `#0A0E14`, `#05070B`, `#141923`, legacy blue `#0284C7`/`#38BDF8` control styling, and fixed `11px` monospace fonts from panel-local QSS.
   - Added local style builders using `wright::theme::metrics()` point sizes (`smallFontPt`, `tinyFontPt`) and translucent dark panes with hairline borders, periwinkle (`#B9BCFF` / `rgba(185,188,255,...)`) interaction accents, and IBM Plex Sans/Mono.
   - Applied to tables, telemetry console, banners, tabs, filter inputs, target dialog, labels, operator chip, and action buttons.
   - Preserved semantic status colors for telemetry/sentinel states: green `#34D399`, amber `#FBBF24`, red `#F87171` (sentinel OK/guard/error banners remain distinct and readable).
   - Tabs now explicitly enable scroll buttons without eliding, so the 13-tab bar remains reachable in narrow docks.

2. **Responsive wrapping toolbars**
   - Added a local `FlowLayout` (`QLayout` subclass) that wraps child buttons by available width and reports `heightForWidth`.
   - Converted the fixed 5-button Fleet toolbar and 6-button Drill/Deploy toolbar from `QHBoxLayout` to `FlowLayout` hosts using `metrics().spaceSm` spacing.
   - Removed trailing stretches; every button stays visible and clickable at 1366x704 and narrow inspector widths, wrapping to additional rows instead of clipping.

## Verification (static only; builds/tests prohibited by POD instructions)
- `git diff --check -- ui/src/wright_oss_panel.cpp` -> exit 0.
- `git diff --stat -- ui/src/wright_oss_panel.cpp` -> 1 file changed, 338 insertions(+), 97 deletions(-).
- `grep` for legacy tokens (`#0A0E14`, `#05070B`, `#141923`, `11px`, `#0284C7`, `#38BDF8`, `#10253E`, `#133128`, `#3B1116`, `#0E1726`, `font-family: monospace`) -> no matches.
- Confirmed no changes to `wright_oss_panel.hpp`; public API and object pointers untouched.
- Searched `tests/` and `ui/src/main.cpp` for widget-dependent test accessors; F22 exercises `WrightOssPanel` only through public methods/accessors (`targetRowCount`, `deployCleanToSelected`, etc.), not removed widgets.
- No build or test execution performed per instructions.

## Risks / Follow-up
- `FlowLayout` height behavior should be visually checked in the 1366x704 layout once builds are permitted.
- Tables still use compact 22px row headers from existing `setDefaultSectionSize(22)` calls on NLS table; left unchanged to avoid behavior drift.
