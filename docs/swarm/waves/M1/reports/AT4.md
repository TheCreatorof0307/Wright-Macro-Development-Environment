# AT4 Surface Glass Remediation

**Scope:** `ui/src/wright_surfaces.cpp` only.

**P0 addressed**
- Removed legacy opaque overrides (`#0B0F17`, `#101622`, `#141C2B`, `#161F30`, `#13314B`) from doc/HTML/Markdown previews, PDF scroll canvas, image/SVG canvases, data tree/table, ELF section tree, header bar, mode pills, and inputs.
- Replaced them with cohesive Atelier Glass tokens: translucent header gradient, translucent reading panes (`rgba(9,13,23,0.34)`), transparent model-view tables, and periwinkle/brass-compatible accents. Image/SVG canvas scrims and checkerboard tiles now use alpha so Cobalt Drift / Midnight Marble show through.
- Preserved opaque writing surfaces using the Atelier editor base `#0A0E16` in `styleSheetForEditor()` (source, hex, and editable surfaces stay legible).
- Replaced all hardcoded `font-size: 10px`/`13px` literals with `metrics().smallFontPt()` / `metrics().fontPt()` / scaled padding; `monoFont()` defaults to `metrics().smallFontPt()`; header height, margins, spacing, and min-widths scale from `metrics()`/`scaled()`. Mesh axis gizmo text/geometry now scales with metrics.

**P1/P2 consistency**
- Unified header bar, badges, mode pills, filter/offset inputs, model-view headers, HTML air-gap/blocked pills, and empty/status labels on shared helpers (`labelStyle`, `badgeStyle`, `modePillStyle`, `glassInputStyle`, `glassModelViewStyle`, `glassPillStyle`).
- Refined empty states: PDF initial canvas text, hex viewer placeholder, Atelier-consistent muted/error text in image/SVG/mesh empty states.

**Preserved**
- All surface classes, public APIs, security checks (`isSafeWorkspacePath`, external-reference recording/blocking, `32 MiB` caps, ELF/hex guards), and widget functionality unchanged.
- `makeModePill` and `styleSheetForEditor` signatures/behavior preserved.

**Static diff check**
- `git diff --check -- ui/src/wright_surfaces.cpp`: clean (no output, exit 0).
- `grep` for `#0B0F17|#101622|#141C2B|font-size: [0-9]+px` in the file: no matches.
- `git diff --stat -- ui/src/wright_surfaces.cpp`: `1 file changed, 227 insertions(+), 114 deletions(-)`.
- No build, tests, git writes, network, secrets, or delegation attempted, per directive.
