# BG3 — Backdrop Resource Wiring Report

- Wave: M1
- Owner: Pod BG3 (wrote only `CMakeLists.txt` and this report)
- Scope: embed the three existing backdrop textures into `wright-ui`; no assets or UI sources modified.
- Method: source inspection of `CMakeLists.txt` and the installed `/usr/lib/cmake/Qt6Core/Qt6CoreMacros.cmake` (Qt6 target-form `qt_add_resources(target resourceName ...)`), then `git diff --check`. No builds, tests, or git writes were run.

## Verified macro contract

- `qt_add_resources(<target> <resourceName> PREFIX <p> BASE <b> FILES <files...>)` parses `PREFIX`/`LANG`/`BASE`/`OUTPUT_TARGETS`/`DESTINATION` as single-value args and `FILES`/`OPTIONS` as multi-value args.
- With `BASE` set, each source file without an existing `QT_RESOURCE_ALIAS` receives a relative alias from `BASE` (e.g. `backdrops/prism-drop.png`), which is emitted as `<file alias="...">` under `prefix="/"`. Runtime resource paths are therefore `:/backdrops/<name>`.
- The target form generates `<build>/.qt/rcc/wright_backdrops.qrc` and compiles it with `--name wright_backdrops`; it does not touch global `AUTORCC` behavior or the existing `assets/fonts/fonts.qrc` entry.

## Change

Added immediately after `add_executable(wright-ui ...)`:

```cmake
qt_add_resources(wright-ui wright_backdrops
    PREFIX "/"
    BASE "${CMAKE_CURRENT_SOURCE_DIR}/assets"
    FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/backdrops/prism-drop.png"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/backdrops/cobalt-drift.jpg"
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/backdrops/midnight-marble.jpg"
)
```

Original files are embedded verbatim; no conversion or downscale was performed.

## Inputs (verified on disk, unmodified)

- `assets/backdrops/prism-drop.png` — 220822 bytes, PNG 524x294 RGBA.
- `assets/backdrops/cobalt-drift.jpg` — 2118120 bytes, JPEG 2200x3300 progressive.
- `assets/backdrops/midnight-marble.jpg` — 1593739 bytes, JPEG 3000x4500 progressive.

## Resulting runtime paths

- `:/backdrops/prism-drop.png`
- `:/backdrops/cobalt-drift.jpg`
- `:/backdrops/midnight-marble.jpg`

## Validation

- `git diff --check -- CMakeLists.txt` exited 0 (no whitespace errors).
- `file assets/backdrops/*` confirmed the byte-for-byte originals remain in place.
- Builds and runtime resource loading were not executed (out of scope for this pod).
