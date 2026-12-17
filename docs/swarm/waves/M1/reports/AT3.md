# AT3 UI Audit

**P0**
- `ui/src/wright_surfaces.cpp:303-305,824-835,1204-1209,1641-1659,2426-2427`: opaque QSS and 10px fonts override Atelier Glass; Cobalt Drift vanishes, 14pt clips. Use transparent tokens/`metrics()`.
- `ui/src/wright_oss_panel.cpp:91-125,235-269`: legacy 11px monospace/blue styles; two fixed 11-button toolbars overflow at 1366x704. Tokenize; add overflow/wrap.

**P1**
- `ui/src/wright_swarm_graph.cpp:153-195`: fixed 6.9-7.4pt labels unreadable; scale from `metrics()`.
- `ui/src/wright_rde_panel.cpp:149-172,179-187,240-250`: 4-metric header/Refresh and 6-7-column tables crowd narrow inspector; add wrap/elide/column modes.
- `ui/src/wright_mde_panel.cpp:227-230,256-264,298-306`: nested tab bars crowd the narrow inspector; tables keep default 100px columns. Add overflow/resize modes.
- `ui/src/wright_artifacts_panel.cpp:334-371`: 8-button toolbar overflows bottom docks; move T3 actions to overflow.
- `ui/src/main.cpp:7422-7426`: SettingsPanel double-scrolls (outer QScrollArea + page scroll), scrolling nav away; remove outer.
- `ui/src/wright_docking.cpp:1622-1624`: floating windows hardcode "Wright RDE — Floating Panel", 540x440; inherit title, clamp geometry.

**P2**
- `ui/src/wright_agent_chat_panel.cpp:70-77`: opaque credential dialog gradient; use translucent tokens.
- `ui/src/wright_intel.cpp:344-356`: fixed 540px popup, 21px buttons, 9-10px text; make responsive.
- `ui/src/wright_tools_panel.cpp:219-234`, `wright_policy_panel.cpp:257-286`, `wright_oss_fabric_widget.cpp:207-393`, `wright_konektika_telemetry_widget.cpp:391-422`: opaque cards/tables, 10-11px monospace; tokenize.
- `ui/src/wright_mde_panel.cpp:256-264`: blank empty tables (also RDE/OSS); add empty/error states.

**Strong:** Dock overflow menu, scroll-wrapped panels, keyboard focus, Welcome responsive grid, chat wrapping, Swarm empty states, OpenCode permission bar.
