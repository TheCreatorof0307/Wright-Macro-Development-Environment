# P4 3D CAD Core — Geometry Kernel + Authenticated Documents + RPC

## Scope

- New Rust kernel module `crates/wright-kerneld/src/cad_core.rs` (compiled via `lib.rs`): deterministic mesh geometry kernel with box/cylinder/cone/sphere/torus primitives, simple-polygon extrusion (ear-clipping caps), profile revolution, affine transforms with winding correction, BSP CSG union/difference/intersection, mesh encode/decode (`WCADM001`), measurements (bounds, signed volume, surface area, centroid, watertight edge check), content-addressed mesh blobs, sealed ledger `cad_ledger` + authenticated document snapshots, OBJ/STL/PLY imports, Assimp CLI fallback for additional formats, STL/OBJ/PLY exports.
- RPC dispatch + helpers in `crates/wright-kerneld/src/main.rs`: `cad_status`, `cad_doc_list`, `cad_doc_create`, `cad_doc_load`, `cad_doc_save`, `cad_doc_apply`, `cad_doc_measure`, `cad_doc_export`.
- RBAC registration in `crates/wright-kerneld/src/rbac.rs` (Tier0 reads, Tier2 execution/mutations) and mutating audit / kill-switch allowlists in `main.rs`.
- Workspace provisioning initializes the sealed CAD ledger and private `.wright/cad/{docs,meshes,exports}` directories.

## Invariants

- Units are millimetres (`f64`); dimensions/seeds/files/vertices are bounded; malformed manifests, non-finite coordinates, invalid colors, self-intersecting polygons, overlapping CSG constraints (op count bounds), traversal export names, and symlink/denylisted imports fail closed.
- Boolean CSG limits operands to 4096 triangles and caps recursion; meshes are validated finite/index/bounds before persistence.
- No network, no global installs, CPU-only, deterministic geometry, no deletion primitives.

## Verified receipts

```text
$ cargo check --release -j 2 -p wright-kerneld --lib   # exit 0
$ cargo check --release -j 2 -p wright-kerneld --bins  # exit 0
$ cargo check --release -j 2 -p wright-kerneld --tests # exit 0
$ wright_kerneld-6d86d4010007acab 'cad_core::' --test-threads=1
running 4 tests
test cad_core::tests::cad_document_ops_persistence_measure_and_exports ... ok
test cad_core::tests::cad_operations_reject_invalid_inputs_fail_closed ... ok
test cad_core::tests::primitives_and_sketches_measure_within_geometric_tolerance ... ok
test cad_core::tests::transforms_and_csg_boolean_operations_hold_expected_volumes ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 818 filtered out; finished in 8.36s
$ cargo test --release -j 2 -p wright-kerneld --bin wright-kerneld 'test_p4_creative_and_cad_rpc_roundtrip' -- --test-threads=1
running 1 test
test tests::test_p4_creative_and_cad_rpc_roundtrip ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 84 filtered out; finished in 1.79s
```

The end-to-end test created a CAD document, added a 20x20x10 plate and through-cylinder, subtracted the bore, verified measured volume/bounds, extruded an L-bracket, transformed it, exported OBJ/STL/PLY, re-imported OBJ, and verified snapshot tampering fails closed.

## Unverified / next

- Live RPC dispatch round-trip (`test_p4_creative_and_cad_rpc_roundtrip`) passed over real UDS kernel dispatch, RBAC tier checks, primitive/boolean/measure/export.
- CAD workspace UI + viewport (`P4-CU2`) and upgraded `Mesh3DSurface` (`P4-CU3`) are separate pods and await CMake build/runtime verification.
- True NURBS/B-Rep kernel and STEP/IGES import are not implemented; current geometry is triangle-mesh solid modeling with Assimp-imported formats.
