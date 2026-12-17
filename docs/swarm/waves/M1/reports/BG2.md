# BG2 — Backdrop Theme Setting Report

- Wave: M1
- Repo root (relative paths only): `wright-sde`
- Scope: only `ui/src/wright_settings.cpp` and this report. No builds, tests, git writes, secrets, network, or other repos.
- Date: 2026-12-17

## Changes

- Added `choiceDef(...)` beside `boolDef`/`intDef`/`stringDef`, setting `Kind::Choice`, `defaultValue`, `choices`, and `tier` on existing `Definition` fields.
- Registered `appearance.backdropTheme` in the Appearance section:
  - Title: `Backdrop theme`
  - Choices (exactly): `Prism Drop`, `Cobalt Drift`, `Midnight Marble`
  - Default: `Prism Drop`
  - Description: full-resolution painted background behind translucent atelier chrome; only used when liquid glass chrome is enabled; options listed.
- Updated `appearance.atelierGlass` description from "quiet mineral backdrop" to "the selectable atelier backdrop".

## Verification

Existing `Kind::Choice` handling was inspected in source:

- `Store::validate` rejects non-string values and strings not present in `Definition::choices` (`value is not one of the allowed choices`).
- `Store::load` seeds defaults for every definition, then validates persisted values and falls back to `defaultValue` on rejection.
- `git diff --check -- ui/src/wright_settings.cpp` produced no output (exit 0).

No compilation or tests were run per assignment. Verbatim command receipt: `git diff --check -- ui/src/wright_settings.cpp` (no output).
