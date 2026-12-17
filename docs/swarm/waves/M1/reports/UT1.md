# MDE Wave M1 — Pod UT1 Report (M1 UI regression tests: terminal/fluid)

Date: 2026-12-17
Repo root: `/home/kira0/wright-sde`
Owned files written: `ui/src/wright_terminal_test.cpp`, `docs/swarm/waves/M1/reports/UT1.md` (only).
Validation mode: static source review only per instruction. No compiler, cmake/cargo build, linker, or test binary execution was performed. APIs were checked directly against `ui/src/wright_terminal.hpp`, `ui/src/wright_terminal.cpp`, `ui/src/wright_fluid.hpp`, and `ui/src/wright_fluid.cpp`.

## Added Test Functions

1. `testTerminalWidePairCleanup()` — F8 C2-16/C2-17/C2-26:
   - ASCII fast-path overwrite of a wide continuation clears the old lead (`cellAt(0,0)` ch space, width 1, `continuation == false`) and writes clean ASCII at `(0,1)`.
   - ASCII fast-path overwrite of a wide lead clears the orphan continuation (`cellAt(0,1)` space, width 1, no continuation).
   - Multi-char ASCII chunk `XY` across a wide pair leaves both clean ASCII cells with no stale flags.
   - Wide write over wide pair at same origin keeps lead width 2, continuation at `col+1`, and `col+2` unpainted (`continuation == false`, space).
   - Wide write starting at `col+1` clears overlapping old lead at `col` (space, width 1) and produces new lead at `col+1` + continuation at `col+2`.
   - VS16 widening of base `A` clears pre-existing wide pair at `col+1..col+2` (old continuation cleared to space) and preserves `A + U+FE0F` grapheme.
   - Detached cursor (after CSI CUP invalidates grapheme state) discards VS16 without mutating base `A` or creating continuation flags.
   - Right-edge expansion at min grid (20 cols, row 0 col 19): `A` + VS16 clears old tail, wraps cluster to next line `col=0` as clean `WideLead` + `Continuation`, preserves VS16 grapheme, and next `Z` lands at `(1,2)`.
   - Asserts minimum grid clamp 20x8 in the narrow fixture.

2. `testTerminalResizeAndSizeHint()` — F8 C2-18:
   - `resize(10,10)` and `resize(1,1)` settle at `cols() == 20`, `rows() == 8` (`kTerminalMinCols`, `kTerminalMinRows`).
   - Bounded binary search over width/height (12 iterations, no sleeps) finds minimal integer width for 21 cols and height for 9 rows; compares `sizeHint().width()/height()` within ±1 px to prove the 12 px horizontal (`2 * kTerminalMarginX`) and 8 px vertical (`2 * kTerminalMarginY`) margins and ceil sizing.
   - `resize(sizeHint())` round-trip preserves `cols()` and `rows()`.

3. `testTerminalKittyAndPasteCaps()` — F8 C2-19/C2-21 cap regression:
   - Transmits one 1x1 raw-RGB Kitty image and floods 260 unique placements; asserts `imageCount() == 1` and `placementCount() == 256` (oldest eviction preserved).
   - Sets a 300000-char clipboard text and calls `pasteClipboard()`; asserts `bytesInput` payload is exactly 256 KiB (`262144`), `pasteTruncated` emits once with `originalChars == 300000`, `emittedBytes == 262144`.

4. `testFramePacerLifetimeAndBudget()` — F9 C2-09/C2-21:
   - With `WRIGHT_TARGET_FPS=60` (RAII `EnvVarGuard` restores original), asserts `frameBudgetMs(1e308)`, `-1.0`, `inf`, `NaN` are finite and equal `0.8 * (1000/60)` (~13.333 ms); `frameIntervalNs(1e308)` matches 60 Hz fallback.
   - Raw observer: `hasWorkObserver()` false initially, true after registration, observer receives non-null context, `callbackMs >= 0`, `budgetMs == frameBudgetMs()`; cleared registration reports false.
   - Lifetime owner overload: `setWorkObserver(observer, &state, owner)`, `delete owner` clears `hasWorkObserver()`; next frame does not invoke observer.
   - QObject receiver overload: live receiver invoked with matching receiver pointer and budget; after `delete receiver`, `hasWorkObserver()` false and next frame does not invoke callback.
   - Re-registration: registering receiver B over receiver A then deleting A does not clear B; replacing QObject observer with raw observer then deleting B keeps raw observer live and does not deliver stale QObject observer.
   - Dynamic target: env changed 60 -> 24 -> 240 between frames; asserts `frameBudgetMs()`, `lastBudgetMs()`, and observer `budgetMs` update immediately/per-frame. At 240 Hz, a bounded ~4 ms callback spin (no long sleep) exceeds the recomputed ~3.333 ms budget and increments `overBudgetFrameCount()`.
   - `EnvVarGuard` destructor restores or unsets `WRIGHT_TARGET_FPS` on every return path.

Existing `testFramePacer()`, `testKittyProtocol()`, and `testFastVtAndPacing()` remain unchanged and still run from `main()` alongside the four new tests.

## Compile / Runtime Risk Notes

- Static only: no syntax/type-check or link was executed for `wright_terminal_test.cpp`; Qt6 headers for `QClipboard` and `std::numeric_limits` were added explicitly.
- `QClipboard` in offscreen platform: if the offscreen QPA plugin returns null or ignores clipboard text on the coordinator host, `testTerminalKittyAndPasteCaps()` will fail at the clipboard assertion. This is an environment dependency, not a production API change.
- `sizeHint()` minimal-width/height test allows ±1 px tolerance because of `double` cell metrics plus `std::ceil` boundary rounding; values are printed on failure.
- Over-budget probe uses a 4 ms bounded busy-wait clocked by `QElapsedTimer` against a 3.333 ms 240 Hz budget; no sleeps longer than existing 1 ms pump ticks (only `pump(5..10)` setup).
- `widenLastGraphemeCell` rollback is only reachable through private state (`widenLastGraphemeCell` returning false with a valid base). Public API cannot force that exact branch; the detached-cursor VS16 test instead verifies the observable no-mutation/no-orphan invariant.
- No production headers or `.cpp` files were edited, so `setWorkObserver` / `setQObjectWorkObserver` / `hasWorkObserver` signatures are used exactly as declared in `wright_fluid.hpp`.

## Required Coordinator Build / Test Commands

```bash
cmake --build /mnt/kira1/build/wright-sde --target wright-terminal-test -j 2
QT_QPA_PLATFORM=offscreen /mnt/kira1/build/wright-sde/wright-terminal-test
```

If the build tree path differs, reconfigure first, then run the target:

```bash
cmake -S /home/kira0/wright-sde -B /mnt/kira1/build/wright-sde
cmake --build /mnt/kira1/build/wright-sde --target wright-terminal-test -j 2
```

Expected stdout markers: `PASS frame-pacer`, `PASS frame-pacer-lifetime-budget`, `PASS terminal-wide-pairs`, `PASS terminal-resize-sizehint`, `PASS terminal-kitty-paste-caps`, existing `PASS kitty-*`, `PASS fast-vt`, and `ALL FLUID/KITTY TESTS PASSED`.
