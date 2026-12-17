# P4 — Next Major Update: Video Editing + Full Creativity Suite(s) Roadmap

Status: planned (M, 2026-12-17). Strictly MDE (`/home/kira0/wright-sde`). No implementation started; current R1–R12 remediation + P2.1/P2.2 gates take precedence.

## 1. Verified environment capabilities (probed 2026-12-17)

Present (command/pkg-config verified):
- `ffmpeg`, `ffprobe`, `ffplay` (`/usr/bin/*`); pkg-config `libavcodec`, `libavformat`
- `melt` (`/usr/bin/melt`, MLT command-line; link-time headers not yet verified)
- GStreamer 1.0: `gst-launch-1.0`, `gst-inspect-1.0`; pkg-config `gstreamer-1.0`, `gstreamer-play-1.0`, `gstreamer-transcoder-1.0`, `gstreamer-video-1.0`, `gstreamer-audio-1.0`, `gstreamer-gl-wayland-1.0`, `gstreamer-va-1.0`, `gstreamer-bad-audio-1.0`
- ImageMagick: `convert`, `magick`; pkg-config `soxr-lsr`; `libavif`
- Qt6: `Qt6Multimedia`, `Qt6MultimediaQuick`, `Qt6MultimediaWidgets`, `Qt6OpenGL`, `Qt6OpenGLWidgets`; SDL2 (sdl2-compat)

Not installed / verified absent: `inkscape`, `blender`, `krita`, `audacity`, `sox` CLIs.
Hardware: Intel Core i5-10210U + Intel UHD integrated graphics (CPU-first; no discrete GPU assumption). VAAPI/QSV paths must be capability-probed before enabling; always retain CPU fallback. Dedicated media/cache disk: `/mnt/kira1`.

## 2. Architecture

### 2.1 Core project & media model
- Versioned deterministic project manifest (JSON/MLT-XML compatible) with tracks, clips, filters, keyframes, markers, render settings, provenance.
- Media bin/asset service (kernel or companion): content hash, ffprobe metadata, thumbnails, waveform peaks, proxies; root-bound paths, secret denylist/no symlink escapes; large media out-of-core (mmap/bounded caches), proxies/mesh caches on `/mnt/kira1`.
- Autosave/checkpoint/recovery via CDDRM sealed journal (`RPO` bounded, crash-recovery tests); never silently create new project if store corrupt.

### 2.2 Video editor (NLE)
- Backend: FFmpeg/FFprobe + MLT (`melt`) and/or GStreamer pipeline service; bounded worker lanes isolated from Lane A; render/export queue with progress events via eventfd/bus, zero idle timers.
- Timeline: multi-track video/audio/subtitle, trim/split/ripple, transitions, filters/effects, keyframes, speed, color grading basics, audio gain/pan/fades; frame-accurate timeline model with deterministic serialization.
- Preview: proxy-first playback, frame cache bounded (TTS/RRG frame budget), audio sync; play/pause/scrub event-driven; seek/render lane protected against UI stalls.
- Export: background queue with explicit codec/container presets (H.264/HEVC/VP9/AV1 availability probed via `ffmpeg -encoders` later), thread caps (`-threads 2`/equivalent), sealed render receipt (project hash, inputs, tool versions, output hash).

### 2.3 Creativity suite surfaces
- Lazy-loaded dock/activity rail categories (respecting `LazyPanelHost` so hidden panels do not inflate baseline UI RSS):
  - Video: Media Bin, Player/Monitor, Timeline, Inspector, Effects/Transitions, Render Queue.
  - Image: raster/vector canvas, layers, filters/adjustments (ImageMagick/Qt/Painter; export AVIF/PNG/SVG).
  - Audio: waveform editor, trim/fade/gain, spectral view, basic multitrack mixer; FFmpeg/GStreamer + soxr resampling.
  - 3D/Motion: mesh/animation view reusing existing 3D Mesh surface (SDL2/OpenGL widget), keyframe/motion path editor.
  - Creative assets: storyboard, script, notes, templates, asset library with search/tags.
- Make new panels lazy/on-demand; no new startup timers; preserve theme/typography/accessibility command palette/keymaps; all heavy rendering off main thread.

### 2.4 Integration with governance/agents/compliance
- Register creative tools as an MDE-native local backend in BOUND (reuse MetaMCP catalog/audit/health); expose to OpenCode via NBS/ACP and RDAEM delegation with permissions.
- RRG/TTS: preview/render admission, Lane A protected, background render thread/queue caps, thermal/memory circuit breakers; RDAEM renders/proxy generation can be delegated to workers with leases but must remain cancellable and budget-bounded.
- CDDRM: project/checkpoint sealed evidence, crash recovery seeds, diagnostics surfaced in mainline Diagnostics/AST tree (media integrity warnings, proxy failures, missing codecs).
- Security: media file parsing out-of-process/bounded where practical; never run shell pipelines from untrusted project fields; no telemetry/network by default; provenance manifest optional.

## 3. Delivery phases (after current gates)

1. **P4.0 — Contracts/probes**: verify MLT/GStreamer/FFmpeg dev headers/API versions, codecs/muxers, VAAPI capability probe; define project/media/model contracts + synthetic fixtures; add standalone tests.
2. **P4.1 — Media core**: media bin ingest, hashing, ffprobe metadata, proxy/thumbnail/waveform generation, bounded caches/disk offload; crash/recovery test seeds.
3. **P4.2 — NLE MVP**: timeline model + UI, monitor preview/proxy playback, trim/split/transitions/keyframes basics, export/render queue with sealed receipts; headless ffmpeg lavfi fixture tests.
4. **P4.3 — Full creativity modules**: image editor, audio editor/mixer, 3D/motion surface, storyboard/asset library, procedural/effects; lazy panels + RSS/smoke gates verified.
5. **P4.4 — Agent/integration**: BOUND creative backend, OpenCode/NBS/RDAEM driven timeline/render workflows, governance budgets, diagnostics/CDDRM integration.
6. **P4.5 — Hardening**: crash/thermal/RSS/latency gates, cross-model/all-pod verification, raw receipts, final M sign-off before push.

## 4. Non-negotiable constraints

- CPU-first (`-j 2`/bounded threads), no GPU assumption; disks/proxies on `/mnt/kira1` where appropriate.
- Existing smoke gates unchanged: UI VmRSS <160 MiB, SHM p50 <10 µs, idle CPU delta 0; lazy panels and bounded caches mandatory.
- No secrets/credential reads; no global package installs; no unapproved telemetry/network.
- Every implementation phase via disjoint-ownership swarm (≥3 pods, implementer ≠ verifier), permanent deterministic regression tests, coordinator serial builds/tests, pause before `git push` for final sign-off.
