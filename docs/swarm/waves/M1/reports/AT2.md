# AT2 — Settings Atelier surface refinement

Scope: `ui/src/wright_settings_panel.cpp` only. Preserved all object names, control construction, storable setting IDs, search/reset/validation behavior, Definition-driven rows, accessibility, and generated settings surfaces. No API or behavior edits.

## Visual changes

- Strengthened translucent Atelier canvas/nav contrast within the glass-strength band while keeping Cobalt Drift and Midnight Marble visible. Classic palette remains solid.
- Refined editorial hierarchy with a serif section heading, mono metadata, letter-spaced eyebrow, and subtle brass tier badges.
- Improved spacing across nav, section header, rows, search results, empty state, and footer status.
- Added distinct nav hover, active wash, active accent rail, keyboard selection contrast, and result hover/selection states.
- Unified field and button hover/focus borders, disabled treatment, checkbox affordances, and dropdown popup styling.
- Added quiet 6px-scale scrollbars with rounded translucent handles and hidden arrow buttons.
- Tuned responsive bounds: nav width is clamped from `base * 11` between 184 and 288px; all new geometry uses `Metrics`.

## Static verification

- `git diff --check -- ui/src/wright_settings_panel.cpp`: clean.
- 53 QSS tokens matched 53 substitutions; braces balanced (61/61).
- No builds, tests, or Git writes were performed.
