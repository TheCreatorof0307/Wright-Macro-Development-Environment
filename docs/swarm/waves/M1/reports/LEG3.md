# LEG3 — UI stale daemon artifact sweep

**Scope:** `ui/src/main.cpp` only. Static diff check only; no build or runtime test.

## Change

- `sweepStaleDaemonArtifacts()` no longer unlinks `socketPath_` or `socketPath_ + ".token"`. Those paths can belong to an external daemon or an older live generation; kerneld removes a verified stale socket before bind and atomically rewrites the token. Owned `/dev/shm/<ownedShmName_>` cleanup is retained and only runs when this UI generated a non-empty `ownedShmName_` during spawn.
- Auto-recovery banner stderr tails in `scheduleDaemonAutoRecovery()` widened from `.right(160)` to `.right(400)` to match the existing timeout banner and avoid truncating useful daemon diagnostics.

## Test impact

Searched `tests/` and `ui/` for expectations of UI-side socket/token deletion; none found. Catastrophe tests expect daemon-side stale socket/token handling and are unaffected.
