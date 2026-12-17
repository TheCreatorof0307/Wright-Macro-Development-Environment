# T6c — M1 Integration Report (mesh_tls, pq_trust, quorum provisioning)

**Scope:** `crates/wright-kerneld/src/mesh_tls.rs`, `pq_trust.rs`, `quorum.rs` only.

**Changes (VERIFIED):**
1. `mesh_tls::tests::pq_tls_carries_signed_delta_into_mesh_inbox` now calls `crate::sync_mesh::initialize_sync_mesh_store` on `root_a`, `root_b`, `root_c` before constructing the two `SyncMeshManager` journals, keeping all tamper/unprovisioned-key/ML-DSA assertions unchanged.
2. `pq_trust::tests::live_pq_tls_mesh_exchange_blocks_state_a_and_transfers_verified_deltas_in_state_b` calls `initialize_sync_mesh_store` on both `ws_a` and `ws_b`, preserving State A fail-closed and State B transfer assertions.
3. `quorum::wave_b_tests::make_quorum_stack` now uses `RbacBroker::try_new()` and `attach_principals_db_for_provisioning`; the H2 test calls `crate::vcs::ensure_test_machine_anchor_key()` first. All negative anchor tamper, missing anchor, deleted DB, attestation-deletion, anti-laundering, and active-commit guard assertions are unchanged.

**Validation (VERIFIED):** `rustfmt --edition 2024 --emit stdout` parse on all three files, and `git diff --check` on all three files: exit 0. `git diff --stat`: 3 files, +13/-5. No cargo build/test run per constraints.

**Remaining risks (UNVERIFIED):** Depends on T6b adding public `sync_mesh::initialize_sync_mesh_store` and `vcs::ensure_test_machine_anchor_key`; compile/test not run here. `RbacBroker::try_new` depends on the test machine anchor key being provisioned before broker construction.
