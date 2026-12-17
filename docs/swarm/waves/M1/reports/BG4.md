# BG4 — Coordinator backdrop/workspace integration follow-up

Scope: direct coordinator integration after the BG1–BG3 theme implementation.

## Changes

- Native-resolution backdrop cache at window pixel density; removed the half-resolution downscale.
- Added `AtelierDialogBackdropFilter` in `ui/src/main.cpp`: every `QDialog` gets the same lowered image host as the main window, with resize handling and live theme updates.
- Increased `buildAtelierGlassQss` pane transparency (`groupAlpha = 0.42 + pct * 0.16`) so dark themes do not visually disappear behind panels.
- Replaced Settings' opaque gradient canvas with a glass-strength-scaled translucent canvas.
- Made root canvases transparent on the Fabric, Konektika telemetry/immune, audit sentinel, SaaS.Dex workspace, MAIA, compute mesh, sovereign workflow, and OSS command HUD widgets. Editor/terminal/diff writing surfaces remain opaque.
- Preserved live external daemon sockets/tokens during cleanup.

## Workspace recovery

- Explicit legacy audit migration succeeded; `--provision-workspace /home/kira0/wright-sde` returned 0 and initialized/adopted all workspace stores including policy, CI/CD anchor, and sensor kill-switch store.
- Original Downloads background files preserved byte-for-byte.

## Verification

- `wright-ui` and `wright-kerneld` release builds completed successfully.
- Settings capture `/tmp/opencode/ws-ui-test/settings-transparent.png` confirmed the backdrop through the dialog and pages.
- Workspace capture `/tmp/opencode/ws-ui-test/workspace-transparent.png` showed active indexing with no `POLICY_BLOCKED`/`INTEGRITY_ERROR` banner.
- Native-resolution backdrop captures: `/tmp/opencode/bg-verify.ddKCAd4X/*-native.png`.

No Git staging, commit, or push was performed.
