# P4 Creative Suite Core — Video/Audio/Image Kernel + RPC

## Scope

- New Rust kernel module `crates/wright-kerneld/src/creative_suite.rs` (compiled via `lib.rs`): strict JSON parser, deterministic creative project manifest v1, sealed ledger `creative_ledger` with content-addressed authenticated snapshots, media catalog with BLAKE3 content addressing + FFprobe metadata, derived thumbnail/waveform/proxy caching, ImageMagick image transforms, FFmpeg audio processing, and multi-track FFmpeg timeline render with sealed render receipts.
- RPC dispatch + helpers in `crates/wright-kerneld/src/main.rs`: `creative_status`, `creative_media_list`, `creative_media_ingest`, `creative_media_derive`, `creative_project_create/list/load/save/apply/render`, `creative_render_list/verify`, `creative_image_effect`, `creative_audio_process`.
- RBAC registration in `crates/wright-kerneld/src/rbac.rs` (Tier0 reads, Tier2 execution/mutations) and mutating audit / kill-switch allowlists in `main.rs`.
- Workspace provisioning (`provision_workspace_stores`) now initializes the sealed creative store and private `.wright/creative/{projects,media,derived,renders,images,audio}` directories.

## Invariants

- Runtime reads/writes fail closed until explicit provisioning (`INTEGRITY_ERROR`).
- Secret/credential-like source paths and symlink sources are rejected; all outputs confined under `<workspace>/.wright/creative/`.
- Subprocesses run without a shell, with bounded captured output, explicit timeouts, and `-threads 2` / `-filter_threads 2` caps.
- No `rm -rf`, no network, no telemetry. Project snapshots and render outputs are content-addressed and hash-verified; render receipts are sealed in the ledger.

## Verified receipts

```text
$ cargo check --release -j 2 -p wright-kerneld --lib   # exit 0
$ cargo check --release -j 2 -p wright-kerneld --bins  # exit 0
$ cargo check --release -j 2 -p wright-kerneld --tests # exit 0
$ wright_kerneld-6d86d4010007acab 'creative_suite::' --test-threads=1
running 4 tests
test creative_suite::tests::json_strict_manifest_roundtrip_and_validation ... ok
test creative_suite::tests::media_project_render_image_audio_end_to_end ... ok
test creative_suite::tests::timeline_guardrails_reject_overlap_locks_and_invalid_ops ... ok
test creative_suite::tests::unprovisioned_store_fails_closed_and_explicit_recovery_works ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 818 filtered out; finished in 17.30s
$ cargo test --release -j 2 -p wright-kerneld --bin wright-kerneld 'test_p4_creative_and_cad_rpc_roundtrip' -- --test-threads=1
running 1 test
test tests::test_p4_creative_and_cad_rpc_roundtrip ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 84 filtered out; finished in 1.79s
```

End-to-end test generated a synthetic `testsrc2`/`sine` MP4, ingested it, verified thumbnail/waveform/proxy, built a multi-track project with split/move/delete/set-clip ops, rendered a 320x180 preview MP4, verified the sealed receipt/hash/duration/size, applied grayscale resize via ImageMagick, and processed trimmed/faded/normalized audio via FFmpeg.

## Unverified / next

- Live RPC dispatch round-trip (`test_p4_creative_and_cad_rpc_roundtrip`) passed over real UDS kernel dispatch, RBAC tier checks, media ingest, project edit/render/verify, CAD boolean/measure/export.
- Creative Studio UI (video/audio/image panels) is implemented in a separate pod `P4-CU1` and awaits CMake build/runtime verification.
- Hardware-accelerated encoders were not assumed; CPU FFmpeg path only.
