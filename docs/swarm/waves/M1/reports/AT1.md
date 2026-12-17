# AT1 — Atelier Visual System Elevation

- Raised `DockTabGroup` alpha to 0.80–0.90 and strengthened header, rail, status-bar, and breadcrumb tints for contrast over bright Cobalt Drift and dark Midnight Marble.
- Added restrained glass hierarchy: subtle gradients, 1px hairlines/top highlights, cohesive radii; polished CommandHeader, ActivityRail, dock tabs/badges, DockHeaderIconBtn hover/pressed/checked (collapse/overflow), FloatingDockWindow, buttons, inputs, checkboxes, tables/headers, tabs, scrollbars, menus, tooltips, status segments, and Welcome/Telemetry cards.
- Preserved classic QSS, tokens, signatures, `@GROUP_ALPHA@`, object-name selectors, and font scaling. Split `QPlainTextEdit`/`QTextEdit` into opaque `#0A0E16` writing surfaces, including viewports.
- Static checks: balanced braces/parens, no duplicate selector blocks, no unresolved placeholders, only `wright_theme.hpp` edited.
- Risks: no build/runtime render per constraints; Qt ignores `letter-spacing` and clips some subcontrol radii; backdrop contrast is untested visually.
