---
title: "Wright MDE: Product Experience, Packaging, Release Engineering and Positioning Research"
subtitle: "Grounded research for a public all-in-one workspace suite"
date: "2026-12-18"
status: "research-draft"
scope: "wright-sde repository inspection, public web sources, UX/packaging/licensing/positioning recommendations"
operator: "M"
evidence_key: "Observed = directly inspected in the repository; Recommended = proposal; Public source = external URL accessed 2026-12-18"
---

# Wright MDE: Product Experience, Packaging, Release Engineering and Positioning Research

## 0. Scope, method and evidence tiers

This document grounds the public-launch readiness of **Wright MDE** (the Wright Macro Development Environment, repository version line `4.1.0`) in observed repository state and public reference sources. It is research and planning, not legal advice, and it deliberately excludes all non-public third-party material.

- **[Observed]** Repository inspection on 2026-12-18: `README.md`, `VERSION`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CHANGELOG.md`, `CMakeLists.txt`, `Cargo.toml`, `.github/workflows/*`, `scripts/*`, `ui/src/*`, `oss-session/*`, `assets/*`, and the engineering reports under `docs/` (including the 2026-12-17 catastrophe sweep and remediation tracker).
- **[Public source]** Official documentation, standards bodies, vendor security pages, and UX research accessed 2026-12-18. URLs and access date are listed in Section 9.
- **[Recommended]** Proposed product targets, packaging choices, roadmap items and acceptance criteria. None of these are claims about current behavior.
- **Epistemic caution:** Repository reports show active remediation; `docs/swarm/catastrophe/REMEDIATION_STATUS.md` marks clusters remediated but verification receipts `TBD`. Do not treat those items as verified green until raw receipts are attached and rerun. Also note `README.md` is currently modified in the working tree and `docs/research/` is untracked; this document references observed content as of access without modifying other files.

## 1. Executive summary

1. **Strong kernel and local-governance story, immature public product surface.** The codebase has a serious local daemon, Qt6 operator UI, audit ledger, RBAC tiers, agent orchestration, CAD and creative studios, MCP bridge and deterministic release tooling. The public onboarding, documentation, accessibility, packaging and commercial policies are not yet at the level implied by the README's scope and version number.
2. **First-run experience is a welcome dashboard, not a guided path to value.** The welcome surface offers four actions plus live telemetry cards, but there are no project templates, sample workspaces, import wizards, in-app documentation search, or user-facing explanation of workspace provisioning. The kernel/tooling vocabulary leaks into the UI.
3. **Distribution is effectively source/tarball plus a developer-machine desktop script.** No Linux package formats (Flatpak, AppImage, deb, rpm) or installers exist. The desktop-entry installer defaults to hard-coded developer build paths and the repository checkout as workspace. The tag release workflow does not build the Qt UI in CI.
4. **Release provenance is thoughtful but non-standard and incomplete.** Deterministic tarball, SHA-256 sums, Cargo.lock SBOM, provenance JSON and ML-DSA-65 detached signatures are real strengths. Missing: standard SBOM format (CycloneDX/SPDX), SLSA/GitHub attestations or Sigstore verification path, published verification keys and commands, UI binary in the release job, updater metadata, rollback policy, and reproducible package builds.
5. **Commercial housekeeping is largely absent.** MIT license, SECURITY.md and CONTRIBUTING.md exist. Missing at repository root: code of conduct, DCO/CLA policy, third-party notices/license bundle, privacy policy, terms, DPA, support/SLA policy and commercial boundary statement.
6. **Position honestly.** Wright's credible wedge is a local-first, governed, offline-capable workspace that unifies code, CAD, creative and agent workflows behind one audited kernel with deterministic release artifacts. It is not credible to claim it replaces VS Code, Notion, Figma, Linear, Cursor or GitHub today, nor to claim certifications or blanket security properties not evidenced.

## 2. Onboarding and first-run experience expectations

### 2.1 What the research says

- **Perceived performance shapes first impressions.** Nielsen's three response-time limits remain the baseline: about 0.1 s for instantaneous-feeling feedback, 1.0 s to preserve flow of thought, and 10 s before attention drifts; delays beyond 10 s need progress feedback and a way to interrupt. See [NN/g response times](https://www.nngroup.com/articles/response-times-3-important-limits/).
- **Users want to start immediately.** NN/g's research finds intrusive tutorials are often skipped, quickly forgotten, and can hurt task performance; contextual "pull" help triggered by user action works better, as does recallable help. Progressive disclosure keeps advanced features (CAD, creative, agents, policy) out of the first-run path until requested. See [onboarding tutorials vs contextual help](https://www.nngroup.com/articles/onboarding-tutorials/) and [progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/).
- **Error messages are onboarding.** Good errors are visible near the source, use plain language, state what happened and how to recover, preserve user input, and avoid blame or raw codes. See [NN/g error-message guidelines](https://www.nngroup.com/articles/error-message-guidelines/) and heuristic 9 in [10 usability heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/).
- **Recognition over recall.** Users should be able to discover commands, shortcuts, files and settings without memorizing hidden chords; accelerators help experts but must not be the only route.

### 2.2 Recommended onboarding targets

| Stage | Target (Recommended) | Acceptance signal |
|---|---|---|
| Install to first useful edit | Under 5 minutes on a clean Linux user account | Timed usability script from package install through open/edit/save |
| First-run choice | Clear choice of Open folder, Import/clone Git repository, or Start from template | All three paths reach an editable workspace without CLI flags |
| Workspace provisioning | Visible state machine and actionable failure recovery | No raw RPC/kernel jargon in primary surface; details available via disclosure |
| Advanced feature discovery | CAD, Creative, Agents, Policy, CI/CD, Audit each have one contextual entry point and a short task recipe | Users can find each surface from command palette and docs in one search |
| Help retrieval | Searchable in-app help plus offline docs; command palette searches commands, files, settings, docs and tools | Search query returns local docs and keyboard shortcuts with focusable results |
| Error recovery | Every failure states problem, cause where known, recovery action, and offers copyable diagnostics | No silent failures; no 30-second blank stall; input not lost |

### 2.3 Observed current state

- `ui/src/main.cpp` implements `WelcomeSurface`: Open project, Open file, Search commands, Run integrity check; four live telemetry cards (Connection, Tool index, Code intelligence, Integrity and access); shortcut hint `Ctrl+K`, `Ctrl+,`, drag tab to split/float. It is explicitly tested for non-clipping in the UI smoke suite.
- There is no first-run wizard, project template gallery, built-in sample workspace, tutorial overlay, or in-app documentation viewer. `oss-session/maia_examples/` contains eight Maia payload examples and a README, useful for language demos but not presented in the UI as an onboarding project.
- `workspace_provision` is a Tier-3 kernel RPC invoked by the UI when a policy marker is missing, while the CLI exposes provisioning flags. This is solid plumbing but invisible to a new user as a concept; failure text is kernel-oriented.
- The command palette supports actions, workspace files, kernel capabilities and natural-language synthesis (`nls:`), with Enter activation and PTY run option. It is a genuine strength and should become the primary discoverability surface.
- Error banners and notifications exist broadly across panels, but many messages are internal or directive ("Connect to kernel and open a project workspace first", "Tier", "RBAC", "preflight", "RPC"). The K10 launch sweep documented confusing launch errors, generic timeouts, silent fallbacks and stalled 30-second startup states (`docs/swarm/catastrophe/10_LAUNCH_PACKAGING.md`, findings F-01 to F-25).
- Documentation is a long README plus engineering-heavy `docs/` (machine-specific paths and internal pod reports appear in the tree). There is no public docs site, no versioned user guide, no troubleshooting index and no documentation search inside the app.

### 2.4 Recommended onboarding design

1. **Default first screen as a "Start" surface.** Keep the calm Atelier tone, but replace the four-button dashboard with three primary paths: Open project, Import repository (Git URL or local), Create from template. Keep "Run integrity check" as a secondary utility, not a primary onboarding action. Move live telemetry cards into a collapsible "System status" section or status-bar detail so new users are not confronted with kernel internals first.
2. **Ship 3-4 curated templates and one sample workspace.** Examples: (a) minimal code project with tests and CI spec; (b) 3D CAD bracket assembly with export to STL/glTF; (c) Creative timeline with bundled sample media and caption; (d) Agent workflow demo with permission prompts and audit ledger visible. Templates must be local-only, small, licensed for redistribution, and accompanied by a task checklist.
3. **Explain workspace provisioning in user terms.** "Preparing workspace" with progress steps (index files, start local kernel, initialize audit log, restore layout). On failure show plain-language cause and recovery buttons (Retry, Choose another folder, Copy diagnostics, Open log).
4. **Use pull-based contextual help.** First time a user opens CAD, Creative, Agents, Policy or CI/CD, show a dismissible, recallable "Learn this surface" card or short task recipe; never modal-block first run. Provide a Help menu entry to replay tours and open keyboard shortcut reference.
5. **Build docs as a first-class local artifact.** Add `docs/user/` or a docs site generated from Markdown with search; bundle offline docs in the app or ship a local docs search index. Command palette should search docs and shortcut help alongside files.
6. **Guided agent setup with consent.** The UI currently starts `scripts/wright_mcp_autoconfig.py` on normal launch (unless `WRIGHT_DISABLE_MCP_AUTOCONFIG` is set) to register the MCP bridge into installed agent CLIs using `WRIGHT_SOURCE_DIR` (a compile-time source path). For a public product: ask before modifying any external tool's config, show exactly what will be written, allow skip and later enablement, and resolve scripts from the installed prefix rather than the build-time source tree.
7. **Error copy system.** Maintain a single error catalog mapping internal codes to user-facing sentences and help anchors. Separate diagnostics (copyable, redactable) from message. Ensure every background operation longer than 1 s shows state and every operation longer than 10 s shows progress plus cancel.

## 3. Everyday UX

### 3.1 Performance budgets

| Metric | Recommended budget | Basis / current evidence |
|---|---|---|
| Input feedback (keystroke, click, selection) | p95 under 50 ms; no visible lag over 100 ms | NN/g 0.1 s direct-manipulation limit |
| Command palette open | Under 100 ms perceived; results update under 50 ms per keystroke | Keyboard-first core flow; current palette clears/refills a tree widget per keystroke |
| Workspace search first results | Under 200 ms for a 10k-file repo; full search under 1 s shown asynchronously | NN/g 1 s flow limit; current search panel behavior must be benchmarked |
| Cold launch to interactive | Under 3 s p95 on reference 4-core laptop | K10 baseline launcher offscreen run measured about 5 s; 30 s blocking cold-start state was a documented risk |
| Warm launch to interactive | Under 1.5 s | Recommended; requires measured baseline |
| Local RPC fast path | Keep existing SHM `ping` p50 under 10 µs smoke gate | `docs/adr/2026-12-18-f6-shm-latency-sla.md`: protocol run p50 5.9 µs, prior runs 4.68-5.43 µs; 5 µs is aspirational |
| UI memory | Keep existing `<160 MiB` VmRSS smoke gate; add public real-world idle total budget | Gate exists in `ui/src/main.cpp` (`kUiRssCeilingMiB = 160.0`); currently measured only in smoke path and pending reverification |
| Idle CPU | Kernel idle ticks delta 0 over 1.5 s gate; add UI idle CPU budget (proposed under 1% and no active timers at rest) | Existing smoke gate measures `wright-kerneld`, not UI pid (per `docs/swarm/OSS_GOVERNANCE_AUDIT.md`) |
| Large outlines/3D | Bound preview and import costs; report progress; cap memory/CPU | CAD limits already documented (512 bodies, 200k triangles, 2 MB manifests); keep them visible in UI |
| Background work | Event-driven; no polling timers; throttle indexing and rendering on battery/low CPU | UI audit forbids polling timers in decoupled widgets; maintain thermal/pressure governance |

**[Recommended]** Publish a reproducible benchmark page with exact hardware, commands, sample repositories and raw receipts for startup, palette latency, search, SHM RPC, RSS and idle CPU. Extend the smoke suite to measure UI idle CPU and timers without weakening existing gates. Avoid quoting desktop latency numbers without receipts.

### 3.2 Accessibility (WCAG 2.2 AA target)

WCAG 2.2 is written for web content but provides a testable, widely understood desktop benchmark; pair it with Qt's accessibility guidance and platform HIG. Key AA-relevant criteria: text contrast 4.5:1 (3:1 for large text/non-text), keyboard operation and no traps, visible focus, focus not obscured, focus order, target size 24x24 CSS pixels minimum, status messages exposed programmatically, error identification/suggestion, redundant entry avoidance, accessible authentication, respect for reduced motion (WCAG 2.3.3 is AAA but platform expectation), and name/role/value exposure. See [WCAG 2.2](https://www.w3.org/TR/WCAG22/), [Qt Accessibility](https://doc.qt.io/qt-6/accessible.html), and [KDE HIG Accessibility](https://develop.kde.org/hig/accessibility/).

- **[Observed]** `ui/src` contains 63 `setAccessibleName`/`setAccessibleDescription` call lines and zero `QAccessible` references; only about 14 focus-policy/tab-order call sites were found. Some dock/toolbar buttons explicitly use `Qt::NoFocus`. There is no high-contrast theme, no light theme, no reduced-motion branch, and no automation evidence for Orca/VoiceOver/NVDA. The 2026-12-17 K9 sweep recorded controls below the 24 px target (21-23 px) and layout overflow at 14pt/22pt/24pt fonts. The earlier UI research brief found `kTextDim` contrast below AA for normal text; `wright_theme.hpp` has since changed `kTextDim` to `#8E99B0`, so contrast must be re-measured rather than assumed.
- **[Observed]** KDE HIG recommends testing keyboard-only, at 14 pt system font, with Orca screen reader and with system animations disabled. VS Code's accessibility documentation sets a strong public benchmark: high contrast theme, keyboard-only command palette and tab trapping, screen reader mode detection, accessible view, announcement signals, minimum terminal contrast setting.
- **[Recommended]** Declare "WCAG 2.2 AA target for primary workflows" (not a certification until audited). Add an accessibility conformance matrix and fixes: accessible names/roles/descriptions on all interactive controls; logical tab order and visible focus ring; avoid `NoFocus` on essential controls; min 24x24 px targets (or spacing equivalent); high-contrast and light themes; honor OS reduced-motion and reduced-transparency settings (KDE/GTK); expose status changes via live regions/QAccessible events; keyboard-only end-to-end test on Welcome, palette, settings, editor, terminal, CAD/creative basics, agent permission dialogs; automated Axe-style/Qt accessibility tree checks plus manual Orca session per release. Ensure focus is restored to a sensible control after dialogs close.

### 3.3 Theming, typography and density

- **[Observed]** The UI forces Qt Fusion style, uses a custom dark QSS palette, bundled IBM Plex Sans/Mono, Newsreader and Victor Mono fonts with OFL license files, optional Atelier Glass translucency and two Unsplash-sourced backdrops. UI font size is configurable (default about 10 pt). There is no automatic light/system theme, high-contrast theme, or documented minimum supported resolution/scale.
- **[Recommended]** Ship at least Dark, Light, High Contrast and "Follow system" themes; honor system accent color and text scaling; keep translucency off when reduced transparency is requested; never depend on backdrop images for legibility; document 1366x704 as minimum and verify at 100%, 125%, 150%, 200% scaling; ensure monospace fallbacks are deterministic offline. Include third-party font licenses and backdrop license/attribution in an About/Licenses dialog.

### 3.4 Offline, airgap, privacy and egress

- **[Observed]** `docs/EGRESS.md` declares "Telemetry, analytics, update checks, and crash reporting: none by default" and lists three call-site families: operator-configured agent provider chat (on-demand/default-off), mesh TLS peering (explicit opt-in), and loopback-only daemon control. It is explicitly a **stub**; the machine-generated inventory and `scripts/offline_acceptance.sh` described in the document are not present. The UI has a local credential vault (`scrypt` + AES-256-GCM, `0600` in `0700`), loopback endpoint validation and an `integrations.allowLanEndpoints` gate. HTML preview strips active script/iframe content.
- **Gaps:** no visible "Offline/Airgap" status control or global network kill switch; no runtime egress log shown to the operator; agent-provider chat can call external APIs when operator configures credentials (expected, but must be clearly surfaced); MCP autoconfig mutates external CLI configurations on normal launch without a consent prompt; there is no crash reporter (fine as default) and no privacy dashboard.
- **[Recommended]** Make egress schema-driven and auditable: every outbound endpoint appears in a generated `EGRESS.md`, Settings → Network, and a CI test that runs offline (network namespace or seccomp) asserting zero non-loopback sockets. Provide an "Offline mode" toggle that disables update checks, agent providers, mesh and telemetry in one action. Add consent prompts and previews for any external configuration change. Bundle docs and templates so first run works with no network.

### 3.5 Everyday UX capability posture

| Area | Observed | Recommended |
|---|---|---|
| Cross-platform | Linux Wayland/X11 Qt6 UI; nested KWin and rootless Podman scripts; no Windows/macOS evidence | State "Linux first (Wayland and X11)" honestly; add explicit platform support matrix and CI smoke on both display servers; defer Windows/macOS until Linux packaging and accessibility are credible |
| File formats/export | Editor surfaces for code, Markdown, HTML sandbox, PDF, image, SVG, JSON/TOML/CSV, ELF64, 3D mesh; CAD import/export (OBJ/STL/PLY/OFF/glTF plus Assimp formats) and Creative NLE render outputs; Git import/export via VCS bridge | Document open-format guarantees and export fidelity; add whole-workspace backup/restore and settings/layout export-import; never copy SQLite files without WAL/SHM (see [SQLite WAL docs](https://www.sqlite.org/wal.html)); make clear which features require external tools (FFmpeg, ImageMagick, Assimp) and fail with install guidance |
| Extensibility/plugin UX | 284-tool MCP bridge + autoconfig, OpenCode ACP panel, sandboxed C-ABI plugin loader disabled by default (`WRIGHT_ENABLE_AGENTS`/`allow_agents`), command palette capability search | Publish extension contract, typed manifest, permissions/capability prompts, signing/trust levels, safe mode, offline plugin registry and compatibility policy; show tool tier and permission reason before execution; make plugin management discoverable in Settings |
| Notifications/focus | In-app status banner/toast mechanism; no OS notification integration, Do Not Disturb, Zen/focus mode or notification center found | Add in-app notification center with severity, source and "do not disturb"; optional OS notifications via `xdg-desktop-portal`/Flatpak portals; reserve modals for blocking decisions; avoid modal feature announcements |
| Keyboard-first | Command palette `Ctrl+K`, center shortcuts (`Ctrl+Shift+O`, `Ctrl+O`, `Ctrl+,`, `Ctrl+Shift+F`, `Ctrl+1/2`, dock/terminal/debug shortcuts), customizable keymaps JSON and terminal chord pass-through | Publish searchable shortcut reference, conflict detector, per-platform presets and printable cheat sheet; ensure palette/dialogs fully keyboard operable; avoid chord conflicts (e.g., `Ctrl+K` exact vs chord sequences) |
| Settings sync | No user-facing settings sync found; kernel has offline-first `sync_mesh` delta journal; settings store has schema validation and audit log | Offer opt-in encrypted settings sync or simple settings/layout export-import; never sync credentials/vault; define schema migration and conflict resolution; include "reset section" behavior (already present) in docs |

## 4. Packaging and release engineering

### 4.1 Observed release pipeline

- **Versioning:** `VERSION` = `4.1.0`; `Cargo.toml`, crate manifest and `CMakeLists.txt` agree; `scripts/version_stage.py` enforces agreement. The `v*` git tag must match `VERSION` in `release.yml`. The historical lineage (SDE v1.x, RDE v2.x, MDE v4.x) is a product-lineage version, not evidence of public API stability.
- **Build:** Rust daemon (edition 2024) with pkg-config dependencies `liburing`, `tree-sitter`, `libblake3`, `libzstd`, `libgit2`, `openssl` plus `lld`; Qt6 `>= 6.12` C++20 UI built via CMake with hardening flags (`RELRO`, `NOW`, `noexecstack`, stack protector, `_FORTIFY_SOURCE=3`). Heavy parallel builds are capped to `-j 2` per repo policy.
- **Release artifacts:** `scripts/build_release.py` produces a deterministic tarball (clean-tree enforced), `SHA256SUMS`, `provenance.json` with git/toolchain data, a custom `wright-sde-sbom/v1` generated from `Cargo.lock`, binary hashes, and detached ML-DSA-65 signatures generated by `wright-kerneld pq-sign` with embedded public key/fingerprint. `scripts/verify_release.py --require-signature` checks checksums, manifest confinement, signature and provenance; `scripts/reproducibility_check.py` compares two builds. `release.yml` runs on self-hosted runner, invokes `frontier-ci.yml`, builds Rust workspace, packages, checks reproducibility, verifies and publishes a GitHub Release (prerelease if tag contains `-rc` or `-beta`).
- **Desktop integration:** `oss-session/install_desktop_entry.sh` renders XDG desktop entries from templates with quoting and validation (dry-run default, atomic apply), plus a nested Wayland session launcher and rootless Podman `Containerfile`. However, its default `WRIGHT_UI`/`WRIGHT_KERNELD` paths point to offloaded developer build trees and its default workspace is the repository checkout (K10 F-10). The K10 sweep also found stale/baked checkout paths, daemon/UI version drift and no binary hash/protocol gate (`ring1_core.rs` hard-coded build path, default data path preferring repo `data/`).

### 4.2 Gaps in the current release pipeline

1. **No desktop package format.** Only the source/binary tarball and repository script exist; there is no Flatpak, AppImage, `.deb`, `.rpm`, `.pkg.tar.zst`, Windows installer or macOS bundle/app.
2. **UI not built in release workflow.** `release.yml` runs `cargo build --release --workspace` but no CMake/Qt build. `build_release.py` picks `build/wright-ui` only if it already exists on the runner; on a clean runner the release tarball can omit the UI binary entirely.
3. **Desktop entry path drift.** Installer points to build-tree paths and `Path=<repo>`, which makes the source repo the active workspace; `--dry-run` and installed entries can disagree; no installed prefix manifest.
4. **Custom SBOM only.** Cargo.lock inventory excludes Qt, C/C++ system libraries, optional external tools (FFmpeg, ImageMagick, Assimp, PIL/other Python) and asset/font provenance; format is not CycloneDX or SPDX and may not carry license fields.
5. **No standard provenance or transparency.** No SLSA provenance, no GitHub artifact attestations, no Sigstore/cosign signature or transparency log, no in-toto attestation; self-hosted runner provenance and key custody are not documented.
6. **No updater, rollback or channel model.** No update check, signed update metadata, atomic update, downgrade protection, schema rollback or release channel beyond tag prerelease labels. EGRESS says no update checks by default (good for privacy), but updates must be an explicit operator action.
7. **No published verification keys or user instructions.** ML-DSA-65 signing is cryptographically serious, but users cannot verify bundles without documented public key fingerprint, detached envelope layout and offline verification steps; key rotation/compromise policy is absent.
8. **No hardened CI matrix.** Single self-hosted runner, no distro/display-server matrix, no package install/uninstall tests, no clean-VM upgrade tests, no secret scanning/dependency update automation evidence beyond CodeQL.

### 4.3 Recommended Linux distribution plan

| Channel | Role | Rationale and notes |
|---|---|---|
| Flatpak (Flathub first; own OSTree remote later) | Primary desktop install | Sandboxed, atomic updates, portals, distro-independent Qt runtime; publish manifest and permissions; note sandbox constraints for terminal/PTY, filesystem access and external tools (FFmpeg/ImageMagick/Assimp may need bundled extensions or documented host tool policy). See [Flatpak desktop integration](https://docs.flatpak.org/en/latest/desktop-integration.html) and [publishing](https://docs.flatpak.org/en/latest/publishing.html) |
| AppImage | Portable download / airgap evaluation | Single-file run without installation; document how update/verification works and that it is not a sandbox; use for demos and offline field use. See [AppImage docs](https://docs.appimage.org/) |
| `.deb` and `.rpm` (signed repositories) | Managed fleets and Linux-native users | Install under `/opt/wright-mde` or `/usr/lib` with standard data/config paths; use distro policy guidance ([Debian Policy](https://www.debian.org/doc/debian-policy/), [RPM guide](https://rpm-packaging-guide.github.io/)) and test with `lintian`/`rpmlint`; sign repo metadata |
| Tarball with `SHA256SUMS` + signatures | Developer/airgap fallback | Keep current deterministic tarball; include both `wright-kerneld` and `wright-ui`, install script with prefix, and version/hash manifest |
| Container | Server/headless CI and isolated session | Keep rootless Podman image; do not present as the primary desktop install; expose headless CI/daemon mode |

- **Desktop entries:** ship under the installed prefix; `Exec` points to installed `wright-ui`; `TryExec` matches; `Path` should be neutral (`$HOME` or omitted), never the source repository; set `Icon`, `Categories=Development;Graphics;`, `StartupWMClass=wright-ui`, `StartupNotify=true`, and MIME associations for supported file types. Validate with `desktop-file-validate` and `appstreamcli` metadata; test both Wayland and X11. Follow the [XDG Desktop Entry Specification 1.5](https://specifications.freedesktop.org/desktop-entry-spec/latest/).
- **Relocatability:** remove compile-time absolute paths (`WRIGHT_SOURCE_DIR`, repo `data/` preference, hard-coded Ring-1 worker paths). Resolve resources from installed prefix and XDG dirs; honor `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR` with one resolver shared by UI and daemon.
- **External tools:** define optional tool detection for FFmpeg, ffprobe, ImageMagick, Assimp, optional Manta rasterizer and QEMU. Declare them in Settings → Dependencies with version, install hint, and safe fallback; never fail silently or crash when missing.

### 4.4 Windows and macOS (defer until Linux is credible)

**[Observed]** No Windows or macOS build, signing, installer or CI evidence exists. **[Recommended]** Do not claim cross-platform support at launch. If pursued later:

- **Windows:** Authenticode signing via a certificate or Microsoft Artifact Signing (managed service with HSM-backed certificate lifecycle, Public Trust support, timestamping; see [Microsoft Artifact Signing overview](https://learn.microsoft.com/en-us/azure/artifact-signing/overview)); MSIX or MSI installer; SmartScreen reputation; test Defender false positives; document WebView/Qt dependencies.
- **macOS:** Apple Developer ID signing, hardened runtime, notarization and stapling, Universal binary or separate arm64/x86_64 builds; use Apple's [notarization documentation](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) as the starting point; consider Sparkle-style signed updates only with proper key and rollback design.
- **Cross-platform UX:** keyboard conventions (Cmd vs Ctrl), menu placement, system fonts/contrast, file dialogs and path separators, shell/terminal discovery, accessibility APIs, packaging update channels. Treat each platform as a supported product with CI, not a build flag.

### 4.5 Supply-chain and release-integrity recommendations

- **Reproducible builds:** keep two-build check, and extend it to the actual compiled binaries and package artifacts. Remove embedded absolute build paths and timestamps (`--remap-path-prefix`, `SOURCE_DATE_EPOCH`, deterministic archives, stripped debug paths, stable locale/timezone). Publish rebuild steps. See [Reproducible Builds docs](https://reproducible-builds.org/docs/).
- **SBOM:** emit CycloneDX 1.7 (ECMA-424) or SPDX for the complete product (Rust crates, Qt/C/C++ libraries, system dependencies, bundled tools, fonts/assets), with licenses and hashes. CycloneDX is designed for components, services, dependencies, vulnerabilities and provenance; see [CycloneDX overview](https://cyclonedx.org/specification/overview/). Attach SBOM and signed SBOM attestation to releases.
- **Provenance and signing:** add SLSA provenance (current SLSA v1.2; v1.1 fetched) via hosted/isolated builders and `actions/attest` or equivalent ([SLSA spec](https://slsa.dev/spec/v1.1/), [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds)). Keep ML-DSA-65 signatures as a differentiating option, and add Sigstore/cosign keyless signatures with transparency-log verification for ecosystem tooling ([Sigstore overview](https://docs.sigstore.dev/)). Publish public keys, fingerprints, `cosign` and `wright-kerneld pq-verify` instructions, and support offline verification.
- **Update security:** adopt TUF-style signed metadata for any update channel to survive key or repository compromise ([The Update Framework](https://theupdateframework.io/)); separate release signing keys from runtime peer keys; use KMS/HSM or offline key ceremony; document rotation/revocation.
- **Versioning and channels:** follow SemVer 2.0.0 semantics for public APIs/ABI ([SemVer](https://semver.org/)), and separate product version from kernel wire protocol and data schema versions. Define channels: `nightly` (unsigned/dev, opt-in), `beta`/`rc` (signed prerelease), `stable` (signed, reproducible). Publish support window and migration notes; never silently mutate a released version.
- **Rollback and update safety:** atomic package swaps (Flatpak/OSTree or staged AppImage); keep previous version and layout/settings backups; database schema migrations with pre-migration backup, version check, and downgrade/restore procedure; crash-loop guard and "safe mode" start; signed metadata expiry handling for offline machines (no bricking when offline).
- **CI matrix and release gates:** clean ephemeral runners for provenance; build/test on current Ubuntu LTS, Fedora, Arch; Qt 6.12 baseline plus available distro Qt; Wayland, X11, offscreen; install/uninstall/upgrade tests in fresh VMs; package lint; desktop-entry validation; smoke tests; reproducibility; signature verification; SBOM validation; license scan; OpenSSF Scorecard. Avoid relying on one developer workstation as the only release builder.
- **Crash reporting consent:** default off, explicit opt-in, show payload preview and allow redaction, never include workspace file content, credentials or audit ledger entries, document retention/subprocessor, and route through the egress registry. Separate "crash reports" from "usage analytics"; allow revoking consent and deleting prior reports.

## 5. Licensing and commercial readiness

### 5.1 Observed repository posture

- `LICENSE`: MIT License, Copyright (c) 2026 Marius Chua; `Cargo.toml` declares MIT. README states MIT. CONTRIBUTING states contributions are made under MIT and that submitting a patch agrees to distribution under those terms; no Developer Certificate of Origin sign-off requirement and no CLA.
- `SECURITY.md`: supported versions (latest tag, main, older tags best effort), private vulnerability reporting via GitHub advisories, scope notes (daemon UDS, RBAC, vault, SHM, mesh; loopback-only; provider endpoints outbound by design; credential leakage in scope), response targets (3 business days acknowledgement; fix/mitigation in next tagged release), explicitly "small volunteer team, not a commercial SLA".
- Community files present: issue templates (bug, feature) and PR template with evidence checklist. Not found at repository root: `CODE_OF_CONDUCT*`, `NOTICE*`, `PRIVACY*`, `TERMS*`, DCO/CLA files, `SUPPORT.md`, `TRADEMARK*`.
- Assets: fonts have OFL license texts (`assets/fonts/OFL-*.txt` and `LICENSE-codicon.txt`); backdrop README credits two Unsplash photographers and photo IDs, but no license file/terms snapshot is present. Native and optional tool dependencies carry mixed licenses (Qt LGPLv3/GPL/commercial; third-party library and media tool licenses vary) and are not summarized in a root third-party notices file.
- Internal docs and code contain machine-specific paths and internal program names; public release preparation must scrub personal/machine paths and avoid exposing non-public integration internals.

### 5.2 Open-source vs proprietary boundaries (Recommended)

- Keep the core Wright MDE repository under MIT to preserve trust, community contribution and the ability to inspect/rebuild. MIT permits commercial use, modification, redistribution and sublicensing; it requires copyright/license notice retention and provides no warranty ([OSI MIT](https://opensource.org/license/mit)).
- If a commercial business is planned, define a clean boundary between:
  - **Open core (MIT):** local kernel, UI, studios, CLI, MCP bridge, release tooling, deterministic tests, offline operation.
  - **Optional commercial services or enterprise modules (separate license/terms):** hosted sync relay, fleet management, policy distribution, centralized audit export, SSO/SCIM connectors, support/SLA, compliance evidence portal, binary enterprise add-ons. Keep them optional and never break local-only use.
- Do not relicense existing MIT contributions without contributor permission. If dual licensing or proprietary relicensing is ever desired, a CLA is the mechanism; if only MIT contributions are accepted, DCO sign-off is lighter weight. AGPL-3.0 is an alternative for server-side copyleft if the strategy is to keep network-service modifications open ([OSI AGPL-3.0](https://opensource.org/license/agpl-v3)); choosing it later after MIT contributions is difficult without contributor consent.
- Publish a short `LICENSING.md` or `COMMERCIAL.md` explaining what is MIT, what (if anything) is separately licensed, trademark/logo usage, and how to obtain commercial terms. Not legal advice; have counsel review before launch.

### 5.3 Third-party license compliance checklist

- **Qt:** Qt 6 is dual-licensed; LGPLv3 obligations include delivering complete corresponding library source (or written offer), dynamic linking (static linking can make the application subject to LGPL), allowing users to replace/relink the library (including installation information to run modified versions, anti-tivoization), providing LGPL text and prominent notice, and not restricting those rights. Some Qt modules are GPL-only for open-source users; verify every used Qt module (Core, Gui, Widgets, Network, Sql, optional Svg, Pdf, Multimedia). See [Qt LGPL/GPL obligations](https://www.qt.io/licensing/open-source-lgpl-obligations). If any GPL-only module or static linking is required for a proprietary edition, a commercial Qt license may be needed. Escalate to counsel; do not assume.
- **Bundled fonts:** SIL Open Font License 1.1 permits bundling in apps under conditions; keep copyright/license notices and respect Reserved Font Names if modified ([OFL](https://openfontlicense.org/)). Notices already present; surface them in an About → Licenses dialog.
- **Backdrops/photos and icons:** verify Unsplash license terms for redistribution in a product, add attribution/license file, or replace with owned/generated artwork. Codicon license file exists; confirm its terms for redistribution.
- **System and optional tools:** audit `libgit2`, `liburing`, `libblake3`, `tree-sitter`, `openssl`, `libzstd`, FFmpeg, ImageMagick, Assimp, QEMU and any Python packages invoked. Some have copyleft or linking-exception terms that affect binary distribution. Generate an SBOM with license fields and a root `THIRD_PARTY_NOTICES.md`; add a CI license-policy check. Apache-2.0 requires license/notice retention and includes patent terms ([OSI Apache-2.0](https://opensource.org/license/apache-2-0)); do not rely on a single blanket statement that all dependencies are "MIT-compatible".
- **Release artifacts:** include `LICENSE`, third-party notices, Qt LGPL source offer/instructions, SBOM and source archive link in every installer/package and About dialog.

### 5.4 Contributor, conduct, security and support policies

- **Contributor terms:** add DCO 1.1 sign-off (`Signed-off-by`) to CONTRIBUTING and PR template, or adopt a CLA if dual licensing/relicensing is needed. DCO text is at [developercertificate.org](https://developercertificate.org/). Update PR template and CI to enforce sign-off if chosen; keep the existing evidence-based review culture.
- **Code of Conduct:** adopt Contributor Covenant 2.1 or equivalent with a real reporting contact and enforcement process ([Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/)); add to repo root and link from CONTRIBUTING/issue templates.
- **Security policy:** enable and test GitHub private vulnerability reporting ([GitHub PVR docs](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)), add coordinated disclosure timeline (for example 90 days), supported-version table tied to release channels, severity definitions, security advisories/CVE process, safe-harbor statement, and credits. Consider an `OpenSSF Scorecard` badge and baseline review ([Scorecard](https://github.com/ossf/scorecard), [OpenSSF](https://openssf.org/)).
- **Support/SLA:** publish `SUPPORT.md` with community channels (issues/discussions), best-effort response expectations, paid support tiers if offered, severity definitions, maintenance/EOL policy and how security fixes ship. Keep SECURITY.md's "not a commercial SLA" statement honest until paid support exists.
- **Governance:** add `MAINTAINERS.md`/`GOVERNANCE.md` naming decision makers, release managers and security contacts; document how feature proposals and roadmap decisions are made.

### 5.5 Pricing and packaging patterns (Recommended, with public benchmarks)

Observed public pattern examples accessed 2026-12-18:

- **Obsidian:** free local apps with no sign-up; optional Sync ($4/user/month billed annually, $5 monthly), Publish ($8/site/month annual, $10 monthly), Catalyst one-time ($25), Commercial license ($50/user/year); app stores data locally, FAQ states no telemetry and no sale of user data; Sync uses end-to-end encryption. This demonstrates "free local core + paid optional services" can align with privacy positioning ([Obsidian pricing](https://obsidian.md/pricing), [Obsidian about](https://obsidian.md/about)).
- **Linear:** enterprise security add-ons include SSO, SAML, SCIM, audit logs (3 months), IP restrictions, admin controls, SOC 2 Type II, ISO 27001:2022, GDPR commitments ([Linear security](https://linear.app/security)).
- **Figma:** trust center with SOC 2 Type 2/3, ISO 27001/27017/27018/27701/42001, FedRAMP, bug bounty; Governance+ add-on includes IP allowlisting, network restrictions, enforced 2FA, extended idle timeouts ([Figma security](https://www.figma.com/security/)).
- **Cursor:** security page lists SOC 2 Type II, ISO 27001:2022, ISO 42001:2023, AIUC-1, Privacy Mode, SSO, SCIM, compliance logging and enterprise admin controls ([Cursor security](https://cursor.com/security)).

**[Recommended]** Wright pricing architecture:

| Tier | Value to customer | Guardrails |
|---|---|---|
| Free / Local | Full local workspace, code/CAD/creative/agent tools, audit journal, CLI, MCP bridge, export | No mandatory account, no telemetry, no feature crippling of local files; community support |
| Pro / Team (paid) | Optional encrypted sync/relay or self-hosted team server, shared policy/templates, team audit export, priority support, staged update channel | Never hold user files hostage; sync optional and E2E encrypted; offline license or self-hosted mode for airgapped teams |
| Enterprise | SSO/SAML/SCIM, centralized policy and fleet management, long-retention audit export/WORM, compliance evidence packs, SBOM/security review, DPA, named support/SLA, offline activation | Offer airgapped/on-prem deployment; transparent data map and subprocessors; avoid per-seat pricing that punishes local/offline users |

Differentiation: monetize collaboration, fleet governance, support and compliance operations, not basic local editing or access to the user's own files. Validate willingness-to-pay with design partners before publishing price cards.

### 5.6 Privacy, terms, DPA and regulatory readiness

- Publish a **Privacy Policy** and **Terms of Service** covering desktop app, website, optional sync/support services, telemetry/crash reporting (default off), data retention, security contact, acceptable use, export controls/trademarks and warranty/liability limits consistent with MIT for the open-source core. Use plain language and version history.
- Provide a **Data Processing Addendum (DPA)** for any service that processes customer data on behalf of a controller. GDPR Article 28 requires a written contract setting out subject matter, duration, nature/purpose, data types, controller obligations, confidentiality, security, sub-processor authorization, assistance with data subject rights and breach/audit cooperation ([GDPR Art. 28](https://gdpr-info.eu/art-28-gdpr/)). Maintain a subprocessor list and breach notification process if operating cloud services.
- If serving California residents/employees and meeting CCPA thresholds, provide required notices and rights handling (know, delete, correct, opt-out of sale/sharing, limit sensitive PI) ([California AG CCPA](https://oag.ca.gov/privacy/ccpa)); for a local-first product, most data never leaves the customer device, which greatly simplifies scope, but optional services must be mapped.
- **EU Cyber Resilience Act (CRA):** the regulation entered into force 10 December 2024; reporting obligations apply from 11 September 2026 and main obligations from 11 December 2027, with a specific approach to open-source software ([European Commission CRA page](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)). If Wright MDE or a commercial edition is placed on the EU market, assess CRA manufacturer duties (secure design, vulnerability handling, updates, technical documentation, CE marking where applicable), including whether open-source stewardship exemptions apply. This is a planning flag, not a compliance claim; obtain qualified counsel.

## 6. Competitive positioning and messaging

### 6.1 Honest competitive map

| Product | Strength to respect (public evidence) | What Wright should not claim | Honest wedge for Wright |
|---|---|---|---|
| **Notion** | Connected docs/wiki/workspace; offline mode added in 2025 is page-by-page download, browser has no offline mode, inline database offline limited (first 50 rows), paid plans auto-download recents/favorites ([Notion offline help](https://www.notion.com/help/use-pages-offline)) | "Better Notion" or fully offline cloud workspace parity | Whole local workspace and tools work offline by default; no account required; exportable local files |
| **Obsidian** | Local-first Markdown vaults, plugin ecosystem, free core, optional E2E-encrypted Sync/Publish, no telemetry per FAQ ([Obsidian about](https://obsidian.md/about), [pricing](https://obsidian.md/pricing)) | "Only local-first option" or dismissing notes/plugins | Governed engineering + CAD + creative + agent workspace on a local daemon, not a Markdown note app; complements personal knowledge vaults |
| **VS Code** | Huge extension ecosystem, cross-platform, deep accessibility features, Workspace Trust, configurable telemetry, settings sync, remote/dev containers ([VS Code accessibility](https://code.visualstudio.com/docs/editor/accessibility), [telemetry](https://code.visualstudio.com/docs/configure/telemetry), [Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)) | "VS Code replacement" or extension-marketplace parity | Local policy/RBAC broker, auditable tool execution, integrated CAD/creative/agent orchestration and offline CI/audit in one governed environment |
| **Cursor** | AI-native editor with enterprise controls: SOC 2 Type II, ISO 27001/42001, Privacy Mode, SSO/SCIM, audit logs, certifications reported on its security page ([Cursor security](https://cursor.com/security)) | Better AI model or stronger compliance certifications | Provider-agnostic bring-your-own-model/local-model routing with permissioned local tool execution and audit journal; local-only operation possible |
| **Linear** | Fast issue tracking/project operations; SSO/SAML/SCIM, audit logs, IP restrictions, SOC 2/ISO 27001, HIPAA options ([Linear security](https://linear.app/security)) | Full issue-tracker/SaaS replacement | Integrate/import tasks and link commits, artifacts, CI receipts and audit evidence locally; do not compete on polished SaaS issue UI at launch |
| **Figma** | Cloud collaborative design platform; extensive compliance attestations, FedRAMP, bug bounty, enterprise governance add-on ([Figma security](https://www.figma.com/security/)) | Multiplayer cloud design replacement or "Figma killer" | Offline CAD/creative studio with deterministic local artifacts and sealed receipts for engineering/creative workflows; collaborate via file exchange or optional sync, not real-time multiplayer claim |
| **GitHub** | Source collaboration, Actions, artifact attestations/provenance, enterprise trust center, ecosystem | Replace GitHub hosting/Actions or "more trusted than GitHub" | Complement GitHub: local repo work, signed/attested artifacts, offline CI DAG, import/export to Git; publish verifiable SBOM/signatures that GitHub and Sigstore tools can check |

### 6.2 Credible claims vs overhype

| Credible now (with evidence links) | Risky or overhyped (avoid until proven) |
|---|---|
| "Local-first workspace: code, CAD, creative and agent tools run against a local daemon and user-owned files; no telemetry or analytics by default" | "Sovereign", "unhackable", "100% private", "zero network" without defining scope (agent providers, mesh, updates are explicit outbound paths) |
| "Every action is policy-checked and written to a local hash-chained audit journal" (RBAC tiers, peer-credential UDS, confined workspace; per README/tests) | "Post-quantum secure everything": state precisely "ML-DSA-65 signatures for release artifacts and PQ receipts; X25519MLKEM768/ML-DSA-65 mesh transport" only where implemented and tested; do not imply all endpoints/algorithms are PQ |
| "Deterministic, air-gapped CI/CD execution and reproducible release tarballs with SHA-256 sums and ML-DSA-65 provenance signatures" (scripts and workflows exist; publish receipts) | "SLSA Level 3", "FIPS certified", "CNSA 2.0 compliant", "DO-178C certified", "GDPR/ISO/SOC 2 compliant": none observed; hardware-gated frontiers are explicitly reported as pending in README |
| "Integrated 3D CAD and Creative NLE backed by an authenticated local store with export to open formats" (CAD body/format limits and creative render receipts documented) | "Replaces Figma/AutoCAD/Notion/VS Code/Cursor"; "unlimited scale"; "fully collaborative multiplayer" |
| "Agent-agnostic orchestration via local MCP bridge, OpenCode ACP, and per-action permission prompts" | "Autonomous safe AI"; agents can execute workspace commands and call configured providers; emphasize approvals, sandboxing, opt-in and audit |
| "Linux Wayland/X11 desktop application" (observed build/launch stack) | "Cross-platform desktop suite" until Windows/macOS packages, signing, QA and accessibility exist |
| "Release verifier checks checksums, manifest integrity and signatures" (`verify_release.py`) | "Publicly verifiable supply chain" until verification keys, commands, fixtures and independent rebuild instructions are published |

### 6.3 Messaging dos and don'ts

- **Do** lead with the user's job: "Ship code, designs and agent-assisted changes in offline or high-assurance environments with a local audit trail." Name the target users: solo developers/consultants, security-conscious engineering teams, airgapped/field engineering and creative-technical studios.
- **Do** make one primary claim per page and link to proof: benchmark receipt, signature verification command, SBOM, security page, changelog, docs quickstart, demo video.
- **Do** acknowledge tradeoffs: Linux first; extension ecosystem smaller than VS Code; CAD/creative scope focused (documented limits); cloud collaboration optional/not parity.
- **Do** use plain language first and reserve terms like "RBAC", "SHM", "ML-DSA-65", "post-quantum" for technical sections with a one-line explanation.
- **Don't** lead with internal mythology ("Macro Development Environment", "sovereign operational super system", "Mega-Swarm") before users understand what the product does. Keep the name, but pair it with a concrete descriptor: "Wright MDE — local-first engineering workspace with built-in CAD, creative tools and governed agents."
- **Don't** use fear-based security marketing, fake urgency, invented customer logos, or unverifiable performance/compliance claims. Do not cite competitor weaknesses that are outdated or false.
- **Don't** make a 40 MiB brand film the only demo. Provide short task videos (under 2 minutes) with captions and transcripts: first run and template; edit-test-audit loop; CAD to STL/glTF; creative timeline to render receipt; agent permission prompt to audit ledger; offline workspace export.

### 6.4 Proof artifacts users trust

1. **Docs:** searchable quickstart, install per platform, concepts glossary, keyboard shortcut reference, troubleshooting/error index, security/verify page, privacy/telemetry explanation, changelog and migration guides.
2. **Verifiable releases:** two-build reproducibility receipts, checksums, detached signatures (ML-DSA-65 and Sigstore/OpenPGP), SBOM (CycloneDX/SPDX), signed tag, release notes, published verification commands that work offline.
3. **Benchmarks:** hardware specs, commands, raw JSON/stdout receipts, sample repositories and repeatable scripts for startup, input latency, search, SHM RPC, RSS and idle CPU; include regressions and retest policy.
4. **Security page:** threat model, trust boundaries, audit journal guarantees and limits, cryptographic inventory (CBOM-like), egress inventory, vulnerability disclosure policy, advisories, hardening guide and supported versions.
5. **Demos and screenshots:** real task captures with captions; current repository has two 1440x900 screenshots and a 32-second 1080p60 film plus an Atelier Motion Film HTML; add task-based clips and keep the motion film independent of CDN for offline viewing.
6. **Field evidence:** design-partner pilot write-ups with measurable before/after outcomes and permission to use names; anonymized case studies until customers consent.
7. **Community responsiveness:** public roadmap, issue triage labels, release cadence, contributor recognition, transparent incident/postmortem notes when relevant.

## 7. Current Wright MDE posture and gap table

| Area | Observed evidence | Gap | Target acceptance criterion |
|---|---|---|---|
| First-run onboarding | `WelcomeSurface` with 4 actions and telemetry cards; UI smoke test checks clipping | No guided setup, templates, sample project or first-run checklist; onboarding copy still internal | Fresh install reaches editable workspace in under 5 min via Open, Import or Template; usability test passes |
| Workspace provisioning UX | UI invokes `workspace_provision` RPC when marker missing; CLI flags exist | Provisioning is invisible/technical; partial failure recovery unclear | Progress state machine, plain-language errors, Retry/Choose folder/Copy diagnostics, no raw RPC jargon |
| Docs and search | README (~38 KB) plus internal `docs/`; command palette searches files/actions/tools | No public user docs site, no in-app docs browser/search, internal docs include machine paths and pod reports | Versioned docs site + offline bundle; search covers docs, shortcuts, settings; README split into user/contributor/security pages |
| Keyboard and command palette | `Ctrl+K` palette with actions/files/capabilities/NLS; many shortcuts; customizable keymaps | Discoverability of shortcuts inconsistent; chord conflict history (`Ctrl+K` vs chord); accessibility of result list unverified | Searchable shortcut reference, conflict checker, full keyboard operation of palette/dialogs; automated tests |
| Error messaging | Banners/toasts across panels; launch error paths documented in K10 | Mixed jargon; generic timeouts; silent fallbacks; no standard error catalog/help links | Every user error has plain message, cause, recovery action, copy diagnostics and help anchor; launch failures fail fast |
| Accessibility | 63 accessible name/desc call lines, 0 QAccessible refs, ~14 focus/tab-order sites; single dark theme; K9 found 21-23 px controls and 14pt overflow | No AA conformance program, screen reader tests, high contrast/light theme, reduced motion, target size fixes | Published WCAG 2.2 AA matrix; keyboard-only + Orca smoke per release; focus rings, accessible names, 24 px targets, scaling at 14pt/200% |
| Theming and motion | Dark Atelier palette, Fusion style, OFL fonts, glass option, backdrops | No light/system/high-contrast themes; no reduced-motion/transparency handling; backdrop license file absent | Themes (Dark/Light/HC/System), reduced motion/transparency honored, legible at 1366x704, About → Licenses |
| Performance budgets | SHM 10 µs p50 gate ADR (measured ~4.7-5.9 µs), 160 MiB UI RSS gate, kernel idle gate; K10 launcher ~5 s; 30 s blocking start bug | No public startup/search/input/UI-idle benchmarks; UI idle CPU not in gate; smoke/remediation verification pending | Published benchmark page + reproducible receipts; cold TTI < 3 s target; UI idle gate; gates green with receipts |
| Offline/egress/privacy | `EGRESS.md` stub declares no telemetry default; vault, loopback policy, HTML sandbox; autoconfig runs on UI launch | No egress inventory tool/CI test; no offline mode indicator/kill switch; autoconfig mutates agent CLIs without consent; compile-time source path used | Generated egress inventory; offline acceptance test green; opt-in consent for agent config; visible Offline mode; privacy note |
| Settings sync | Schema-driven `settings.json` with validation, audit and reset section; layout persistence; kernel `sync_mesh` | No user settings sync or export/import | Optional encrypted sync or documented settings/layout export-import; no secrets synced; conflict resolution documented |
| File formats and backup | Multiple editor surfaces, CAD import/export, creative renders, Git bridge, trash restore | No documented workspace backup/restore or whole-workspace export; optional external tools not discoverable | Backup/restore feature or documented SQLite-safe backup; format support table; external dependency check panel |
| Extensibility/plugin UX | MCP bridge (284 tools), ACP panel, sandboxed C-ABI plugins default-off; autoconfig into agent CLIs | No plugin manifest/permission UI/catalog/signing; MCP allowlist docs only in code/README | Manifested tool/plugin permissions, prompt before privileged tools, signed plugin guide, safe mode and offline registry docs |
| Notifications/focus | In-app status banners/toasts; no OS notification/DND/focus mode | No notification center or quiet/focus mode | Unified notification center, optional portal notifications, DND/focus mode, no modal feature pushes |
| Linux packaging | Only deterministic tarball + scripts; CMake build; rootless Podman image; nested Wayland launcher | No Flatpak/AppImage/deb/rpm; no signed repos; external tools not declared | Packages built in CI, installed/uninstalled/upgraded in clean VMs on Ubuntu/Fedora/Arch; metadata and desktop validation clean |
| Desktop entry/installer | `install_desktop_entry.sh` validates templates but defaults to build-tree binaries and repo workspace (K10 F-10); Containerfile staging uses build paths | Non-relocatable paths; stale binary risk; no AppStream/metainfo; no uninstall path | Installed under clean prefix with relative resolution; desktop `Path` neutral; version/hash manifest; Wayland+X11 launch smoke |
| Release CI/artifacts | `release.yml` tag-gated, self-hosted, runs Rust build/tarball/repro/verify; `build_release.py` includes UI only if prebuilt | UI not built in release workflow; single runner; no package artifacts; no install smoke; no hosted provenance | Release workflow builds daemon+UI, packages, reproduces independently, signs, verifies, attaches SBOM/attestations, tests install |
| Signing/SBOM/provenance | ML-DSA-65 tarball/checksum signatures via `pq-sign`; custom Cargo.lock SBOM; provenance JSON; `verify_release.py` | No CycloneDX/SPDX, SLSA/attestations, Sigstore, published keys/verification docs, key rotation/HSM plan | CycloneDX/SPDX SBOM, SLSA or in-toto attestation, ML-DSA + Sigstore/OpenPGP verification instructions, key ceremony/rotation |
| Updater/channels/rollback | Update checks disabled by default; no updater; only tag prerelease flag | No channel metadata, signed updates, rollback or schema downgrade plan | TUF-style metadata, stable/beta/nightly channels, atomic update + rollback test, offline update path |
| Crash reporting consent | No telemetry/crash reporter; EGRESS says none by default | No optional crash-report design or consent UX | Default off; preview/redact/opt-in flow; documented retention and endpoint; egress entry |
| Licensing/notices | MIT license; Cargo MIT; OFL font texts; Unsplash credits; Qt/system/optional dependencies mixed | No third-party notices, Qt LGPL compliance pack, asset license audit, SBOM license fields | `THIRD_PARTY_NOTICES`, license CI, About → Licenses, counsel-reviewed Qt plan, asset license files |
| Community/governance | CONTRIBUTING, SECURITY, issue/PR templates; no root CoC/DCO/CLA/MAINTAINERS/SUPPORT | Missing conduct reporting, sign-off policy, governance, support policy | CODE_OF_CONDUCT, DCO or CLA enforcement, MAINTAINERS/GOVERNANCE, SUPPORT.md, CVD timeline and advisory process |
| Privacy/terms/DPA/support | No privacy policy, terms, DPA or SLA found; SECURITY says not commercial SLA | No legal pages for public/commercial launch; no CRA/EU readiness assessment | Published privacy/terms/DPA (with Art. 28 terms if services), subprocessor list, support tiers/SLA, CRA applicability note |
| Positioning/proof assets | README rich with architecture claims, 2 screenshots, 32 s 40 MiB film, motion film HTML; internal docs | Over-scoped claims; missing task demos, benchmark receipts, security page, case studies, public roadmap | Message house with evidence links; 4-6 task demos; public benchmarks/SBOM/verification page; 2-3 pilot case studies |

## 8. Launch checklist and 90-day roadmap

### 8.1 Launch gate checklist (before any public stable release)

- [ ] **Truth-in-README pass:** replace unverified claims ("sovereign", "all actions recorded", "any scale") with scoped statements; link evidence; remove internal machine paths and proprietary integration names from public docs; split README into user quickstart, concepts, security, contributing, release verification.
- [ ] **Clean-room install test:** fresh Linux user + clean VM, install from each published package, launch, open template, edit/save, run test/CI, close, uninstall without leftovers.
- [ ] **Onboarding acceptance:** three start paths, sample workspace/templates, plain-language provisioning states, recallable help, error recovery copy review, timeout handling (no 30-second blank stall).
- [ ] **Accessibility baseline:** keyboard-only pass, Orca smoke test, focus visible/order audit, accessible names on all controls, contrast measurement with updated theme tokens, 14pt and 200% scaling check, 24 px target fixes, high-contrast theme and reduced-motion handling; publish WCAG 2.2 AA target status honestly.
- [ ] **Performance receipts:** rerun and publish startup, palette, search, SHM p50 (<10 µs), UI RSS (<160 MiB), kernel idle CPU (0 ticks), UI idle CPU/timers; complete remediation verification receipts (no `TBD` launch blockers).
- [ ] **Packaging:** Flatpak (primary) + AppImage + deb/rpm + tarball built in CI; desktop entries installed under prefix, `desktop-file-validate`/AppStream clean; Wayland and X11 launch tests; optional external tool detection.
- [ ] **Release integrity:** release builds both `wright-kerneld` and `wright-ui`; two independent builds match; CycloneDX/SPDX SBOM attached; SHA-256 sums; ML-DSA-65 signatures verified by `verify_release.py --require-signature`; add Sigstore/attestation if feasible; publish keys/fingerprints and offline verification steps; clean release checklist.
- [ ] **Update/rollback policy:** either ship signed update metadata + rollback in first release or clearly state manual signed update process; protect against offline expiry bricking; database migration backup/restore tested.
- [ ] **Privacy and egress:** complete `docs/EGRESS.md`; CI offline acceptance test green; agent autoconfig consent prompt and installed-prefix script resolution; Offline mode indicator; no telemetry by default; crash reporting opt-in design; privacy policy, terms, DPA-ready data map and subprocessor list published.
- [ ] **Licensing and community:** Qt LGPL compliance review and notices; complete third-party license bundle; asset/backdrop licenses; CODE_OF_CONDUCT with contact; DCO or CLA decision and enforcement; MAINTAINERS/GOVERNANCE; SUPPORT.md; security policy with disclosure timeline and PVR enabled; CRA applicability note if EU commercial launch.
- [ ] **Positioning and proof:** approved message house; security/verification page; benchmark page with raw receipts; changelog/release notes; 4-6 short task demo videos with captions; 2 design-partner pilot write-ups; public roadmap and issue triage labels.
- [ ] **Operational readiness:** release manager and on-call security contact named; rollback/kill-switch runbook; compromised-key plan; support request process; incident disclosure template.

### 8.2 90-day roadmap

| Window | Workstream | Deliverables | Exit criteria |
|---|---|---|---|
| **Days 0-30** | Launch hygiene, onboarding, truth pass | README/docs split and public docs site scaffold; first-run Start surface; 2 templates + sample workspace; error catalog for first-run/launch paths; path scrub; fix K10 launch blockers (single instance, strict CLI, binary/version checks, config resolver); publish baseline benchmarks; remediation receipts verified | New user completes first edit in under 5 min with no CLI; zero P0 launch defects; README has no unverified claim; offline acceptance test exists |
| **Days 31-60** | Distribution, accessibility, release engineering | Flatpak/AppImage/deb/rpm/tarball CI builds; installed-prefix desktop entry; clean-VM install/upgrade tests; UI built in release workflow; CycloneDX SBOM; Sigstore/attestation added; verification docs and key publication; accessibility fixes and Orca/keyboard test script; high-contrast/light/reduced-motion support; crash reporting consent design | Signed reproducible release verifies offline; packages install/uninstall cleanly on 3 distros and Wayland/X11; accessibility smoke passes; egress inventory complete |
| **Days 61-90** | Commercial readiness, community, pilots | Privacy policy/terms/DPA/support pages; third-party notices + Qt compliance; CoC/DCO; security advisories/CVD process; optional encrypted sync/export-import design or beta; design-partner pilots; task demo videos; security and benchmark pages; pricing validation interviews; CRA/OEM compliance review with counsel | Public beta launch with docs, packages, verified releases, support/SLA policy, security page and 2 pilot write-ups; no open launch-gate checklist item |

### 8.3 Release gates to keep permanently

- Every release: clean git tree, version tuple match, tests/clippy/smoke green with raw receipts, UI built and packaged, reproducible build match, signature verify pass, SBOM generated, install smoke on supported distros, no new unregistered egress, no new license-policy violation, changelog and migration notes updated.
- Every quarter: accessibility audit, license/notice refresh, dependency/security review, restore/rollback drill, benchmark refresh on reference hardware, docs link check and screenshot/demo refresh.

## 9. References (all URLs accessed 2026-12-18)

**UX, usability and desktop guidance**

1. Nielsen Norman Group, "Response Times: The 3 Important Limits" — https://www.nngroup.com/articles/response-times-3-important-limits/
2. Nielsen Norman Group, "10 Usability Heuristics for User Interface Design" — https://www.nngroup.com/articles/ten-usability-heuristics/
3. Nielsen Norman Group, "Progressive Disclosure" — https://www.nngroup.com/articles/progressive-disclosure/
4. Nielsen Norman Group, "Error-Message Guidelines" — https://www.nngroup.com/articles/error-message-guidelines/
5. Nielsen Norman Group, "Onboarding Tutorials vs. Contextual Help" — https://www.nngroup.com/articles/onboarding-tutorials/

**Accessibility and standards**

6. W3C, "Web Content Accessibility Guidelines (WCAG) 2.2" — https://www.w3.org/TR/WCAG22/
7. Qt, "Accessibility" — https://doc.qt.io/qt-6/accessible.html
8. KDE Human Interface Guidelines, "Accessibility and inclusiveness" — https://develop.kde.org/hig/accessibility/
9. Visual Studio Code, "Accessibility" — https://code.visualstudio.com/docs/editor/accessibility
10. MDN, "`prefers-reduced-motion`" — https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion

**Desktop, packaging and platform integration**

11. Freedesktop.org, "Desktop Entry Specification 1.5" — https://specifications.freedesktop.org/desktop-entry-spec/latest/
12. Flatpak documentation, "Desktop Integration" — https://docs.flatpak.org/en/latest/desktop-integration.html
13. Flatpak documentation, "Publishing" — https://docs.flatpak.org/en/latest/publishing.html
14. AppImage documentation — https://docs.appimage.org/
15. Debian, "Debian Policy Manual 4.7.4.1" — https://www.debian.org/doc/debian-policy/
16. RPM Packaging Guide — https://rpm-packaging-guide.github.io/
17. Apple Developer Documentation, "Notarizing macOS software before distribution" — https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution
18. Microsoft Learn, "What is Artifact Signing?" — https://learn.microsoft.com/en-us/azure/artifact-signing/overview
19. SQLite, "Write-Ahead Logging" — https://www.sqlite.org/wal.html

**Release engineering, supply chain and versioning**

20. Reproducible Builds, "Documentation" — https://reproducible-builds.org/docs/
21. SLSA, "SLSA specification v1.1" — https://slsa.dev/spec/v1.1/
22. OpenSSF — https://openssf.org/
23. OpenSSF Scorecard — https://github.com/ossf/scorecard
24. CycloneDX, "Specification Overview" — https://cyclonedx.org/specification/overview/
25. Sigstore, "Overview" — https://docs.sigstore.dev/
26. The Update Framework — https://theupdateframework.io/
27. Semantic Versioning 2.0.0 — https://semver.org/
28. GitHub Docs, "Using artifact attestations to establish provenance for builds" — https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds

**Licensing, community and legal/privacy**

29. Qt, "Obligations of the GPL and LGPL" — https://www.qt.io/licensing/open-source-lgpl-obligations
30. Open Source Initiative, "The MIT License" — https://opensource.org/license/mit
31. Open Source Initiative, "GNU Affero General Public License version 3" — https://opensource.org/license/agpl-v3
32. Open Source Initiative, "Apache License, Version 2.0" — https://opensource.org/license/apache-2-0
33. SIL Open Font License — https://openfontlicense.org/
34. Developer Certificate of Origin 1.1 — https://developercertificate.org/
35. Contributor Covenant Code of Conduct 2.1 — https://www.contributor-covenant.org/version/2/1/code_of_conduct/
36. GitHub Docs, "Privately reporting a security vulnerability" — https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability
37. GDPR, Article 28 (Processor) — https://gdpr-info.eu/art-28-gdpr/
38. California Attorney General, "California Consumer Privacy Act (CCPA)" — https://oag.ca.gov/privacy/ccpa
39. European Commission, "Cyber Resilience Act" — https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act

**Competitive and product references**

40. Obsidian, "About" — https://obsidian.md/about
41. Obsidian, "Pricing" — https://obsidian.md/pricing
42. Notion Help, "Use Notion pages offline" — https://www.notion.com/help/use-pages-offline
43. Cursor, "Security" — https://cursor.com/security
44. Linear, "Security" — https://linear.app/security
45. Figma, "Security and Compliance" — https://www.figma.com/security/
46. Visual Studio Code, "Telemetry" — https://code.visualstudio.com/docs/configure/telemetry
47. Visual Studio Code, "Settings Sync" — https://code.visualstudio.com/docs/configure/settings-sync
48. Visual Studio Code, "Workspace Trust" — https://code.visualstudio.com/docs/editing/workspaces/workspace-trust

**Repository evidence (read-only, inspected 2026-12-18)**

- `README.md`, `VERSION`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CHANGELOG.md`, `CMakeLists.txt`, `Cargo.toml`, `.github/workflows/{frontier-ci.yml,release.yml,codeql.yml}`, `.github/ISSUE_TEMPLATE/*`, `scripts/{build_release.py,verify_release.py,reproducibility_check.py,version_stage.py,ci_gate.sh,f6_idle_bench.py,wright_mcp_*.py}`, `ui/src/{main.cpp,wright_settings.cpp,wright_settings.hpp,wright_settings_panel.cpp,wright_theme.hpp,wright_docking.cpp,wright_surfaces.cpp}`, `oss-session/{README.md,install_desktop_entry.sh,wright-oss-v5.desktop.in,Containerfile,maia_examples/README.md}`, `assets/{fonts,backdrops,screenshots,video}`, `docs/EGRESS.md`, `docs/adr/2026-12-18-f6-shm-latency-sla.md`, `docs/swarm/OSS_GOVERNANCE_AUDIT.md`, `docs/swarm/catastrophe/{09_UI_CATASTROPHE.md,10_LAUNCH_PACKAGING.md,SYNTHESIS.md,REMEDIATION_STATUS.md}`, `WIP-20261218-MANIFEST.md`, `WRIGHT_UI_UX_RESEARCH_BRIEF.md`.
