# BG5 — Coordinator activity rail restructure and pop-out windows

Scope: direct coordinator UI integration.

## Activity rail

- Replaced the icon-only 44px stack with a labeled 148px rail.
- Grouped actions into four clear sections:
  - **Workspace**: Explorer, AST Symbols, Search, Git, Debug
  - **Delivery**: CI/CD, Artifacts, Policy, Tools, OSS
  - **Windows**: Agents, Swarm, Compliance, Settings
  - **View**: Terminal, Inspector, System Probe
- Added concise tooltips, accessible names/descriptions, active-state colors, and compact row/section spacing so all controls fit at the reference height without scrolling.
- Preserved existing rail indices/accessors used by tests.

## Pop-out windows

- Settings opens the existing non-modal settings dialog via a reusable `showSettingsDialog()` slot (one live dialog is raised if already open).
- Agents, Swarm, and Compliance launch as separate floating windows by moving their existing docked panel host through `DockWorkspaceHost::floatPanel`; closing the window keeps the existing redock behavior and state is preserved.
- `AtelierDialogBackdropFilter` now hosts the selected backdrop on `FloatingDockWindow` as well as `QDialog`, so pop-out panels share the active theme and transparency.

## Verification

- `wright-ui` rebuilt cleanly.
- `--capture-layout` at 1366×704 with the active theme confirmed all sections visible, readable, and within bounds (`/tmp/opencode/ws-ui-test/rail-layout2.png`).
- `git diff --check` passed.
