# BG1 Report

Scope: `ui/src/main.cpp` only.

- Replaced the procedural ribbon backdrop in `makeAtelierBackdrop` with selectable bundled image resources: `Prism Drop` (default/fallback) -> `:/backdrops/prism-drop.png`, `Cobalt Drift` -> `:/backdrops/cobalt-drift.jpg`, `Midnight Marble` -> `:/backdrops/midnight-marble.jpg`.
- Uses `QImageReader` with `setAutoTransform(true)`, decodes directly at the minimum cover size for the native-resolution output cache (`pw x ph`, device-pixel scaled via `renderScale`), then center-crops and draws with `QPainter::SmoothPixmapTransform` without stretching. No gradient or scrim overlays the image. Dark fill only on decode failure. (Coordinator follow-up changed the cache from half-res to native window resolution after visual review.)
- Marked `intensityPct` with `Q_UNUSED`.
- `AtelierBackdropWidget::ensureCache` now caches `appearance.backdropTheme` and regenerates the pixmap when it changes.
- Added `appearance.backdropTheme` branch in the main window `Store::changed` handler that updates the recursive child object `AtelierBackdrop` and the window, preserving existing branches.
- Validation: source reasoning only plus `git diff --check` exited 0. No builds or tests run.
