# AT6 Report — RDE Panel & Swarm Graph Readability

## Scope
Only `ui/src/wright_swarm_graph.cpp`, `ui/src/wright_rde_panel.cpp`, and this report.

## Changes
- `wright_swarm_graph.cpp`: replaced fixed 6.9–7.4pt fonts with cached `QFont`s derived from `wright::theme::metrics()` (9pt accessibility floor, live font refresh). Card/layout geometry algorithms and node rects unchanged; state pill width clamp widened for 9pt labels.
- `wright_rde_panel.cpp`:
  - Reworked header into title + Refresh row plus a wrapping metric row using custom `ElidedLabel` and `FlowLayout` so narrow docks elide/wrap metrics without clipping Refresh.
  - Added wrapping button rows for session, principal, quorum, and mission-control actions.
  - Applied responsive `QHeaderView` resize modes (Interactive text columns, ResizeToContents compact columns, Stretch last) with bounded initial widths and elided cells across all RDE tables.
  - Applied translucent Atelier glass table/header/scrollbar styling and metrics-derived fonts, padding, radii, and section headers. Row counts, columns, APIs, object names, and behaviors unchanged.

## Verification
Static diff check only per instruction; no builds, tests, git writes, network, or secrets accessed.
