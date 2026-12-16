//! End-to-End Integration & Security Suite for Wright OSS v5.0.
//!
//! Exercises the complete cross-module OSS v5.0 operational closed loop using isolated
//! RAII temporary workspaces (`/tmp/wright-oss-v5-e2e-*`):
//! 1. Natural Language Synthesis (NLS) -> Sovereign Operator Model / Adaptive Desktop ->
//!    MAC-chained Adaptive Kinematic ledger (`oss_nls`, `oss_adaptive_env`, `oss_kinematics`).
//! 2. Adaptive Firmware Synthesis -> WROS v1 184-byte sealing -> Tier-3 RBAC Fleet Control &
//!    Sovereignty Kill-Switch isolation (`oss_kinematics`, `oss_fleet`, `rbac`).
//! 3. Never-Sleeping Immune & Resource Sentinel -> Air-Gap 4-Substrate Ecosystem Telemetry Bridge
//!    (`oss_sentinel`, `oss_telemetry_bridge`, `oss_kinematics`).

use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use wright_kerneld::oss_adaptive_env::{
    apply_evolution, observe_signal, revert_last_evolution, snapshot_model,
};
use wright_kerneld::oss_fleet::{
    OssFleetManager, OssTargetKind, WROS_CAP_PRIV_FORBIDDEN, WROS_CAP_UNPRIV_DEFAULT,
    WROS_FLAG_PQ_PREVERIFIED, WROS_HDR_LEN, WROS_MAGIC, WROS_VERSION, pack_wros_v1_bundle,
};
use wright_kerneld::oss_kinematics::{
    compute_resource_rebalance, list_kinematic_executions, record_kinematic_execution,
    synthesize_adaptive_firmware_profile,
};
use wright_kerneld::oss_nls::{KinematicDomain, compile_nls_sequence, enforce_plan_gate};
use wright_kerneld::oss_sentinel::{SentinelInputs, evaluate_sentinel};
use wright_kerneld::oss_telemetry_bridge::{
    OSS_CANONICAL_SUBSTRATES, OSS_HONEYPOT_PORTS, OSS_STATUS_AIRGAP_BLOCKED,
    capture_oss_telemetry_snapshot, is_honeypot_port, probe_loopback_http_readonly,
};
use wright_kerneld::rbac::RbacBroker;
use wright_kerneld::vcs::{blake3_hash, blake3_hex};

/// RAII temporary workspace rooted strictly under `/tmp/wright-oss-v5-e2e-*`.
/// Automatically cleaned up on drop, even if an assertion panics.
struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = PathBuf::from("/tmp").join(format!(
            "wright-oss-v5-e2e-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .expect("create isolated OSS v5.0 E2E temp workspace");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn test_oss_v5_nls_to_adaptive_desktop_to_kinematic_ledger_e2e() {
    let ws = TempWorkspace::new("nls-desktop-kinematics");

    // 1. Compile multi-clause NLS plan spanning Workspace (BusinessWorkspace / SaaS.Dex),
    //    Compute, Firmware, Security, and Intelligence domains.
    let seq_then = "evolve workspace for SaaS.Dex business then rebalance resources then adapt and deploy firmware to qemu-x86-primary then run security sentinel sweep then inspect SaaS.Dex substrates";
    let seq_alt = "evolve workspace for SaaS.Dex business -> rebalance resources; adapt and deploy firmware to qemu-x86-primary -> run security sentinel sweep; inspect SaaS.Dex substrates";

    let plan = compile_nls_sequence(seq_then).expect("compile multi-domain NLS sequence");
    let plan_alt =
        compile_nls_sequence(seq_alt).expect("compile separator-equivalent NLS sequence");

    assert!(
        plan.rejected_clauses.is_empty(),
        "unexpected rejected clauses: {:?}",
        plan.rejected_clauses
    );
    assert_eq!(plan.compiler_mode, "AIRGAP_DETERMINISTIC_NLS_SYNTHESIS");
    assert_eq!(plan.steps.len(), 5);

    assert_eq!(plan.steps[0].primitive_id, "workspace.evolve_layout");
    assert_eq!(plan.steps[0].domain, KinematicDomain::Workspace);
    assert_eq!(plan.steps[0].target_arg, "BusinessWorkspace");
    assert_eq!(plan.steps[0].required_tier, 1);

    assert_eq!(plan.steps[1].primitive_id, "compute.rebalance_resources");
    assert_eq!(plan.steps[1].domain, KinematicDomain::Compute);
    assert_eq!(plan.steps[1].required_tier, 1);

    assert_eq!(plan.steps[2].primitive_id, "firmware.adapt_and_deploy");
    assert_eq!(plan.steps[2].domain, KinematicDomain::Firmware);
    assert_eq!(plan.steps[2].target_arg, "qemu-x86-primary");
    assert_eq!(plan.steps[2].required_tier, 2);

    assert_eq!(plan.steps[3].primitive_id, "security.sentinel_sweep");
    assert_eq!(plan.steps[3].domain, KinematicDomain::Security);
    assert_eq!(plan.steps[3].required_tier, 0);

    assert_eq!(plan.steps[4].primitive_id, "intelligence.probe_substrates");
    assert_eq!(plan.steps[4].domain, KinematicDomain::Intelligence);
    assert_eq!(plan.steps[4].param_arg, "airgap");
    assert_eq!(plan.steps[4].required_tier, 0);

    // Deterministic BLAKE3 plan digest invariant across equivalent clause separators.
    assert!(
        is_lower_hex_64(&plan.plan_blake3),
        "plan_blake3 must be 64-char lowercase hex"
    );
    assert_eq!(plan.plan_blake3, plan_alt.plan_blake3);
    assert_eq!(plan.plan_id, plan_alt.plan_id);
    assert_eq!(plan.max_required_tier, 2);
    assert!(!plan.requires_tier3_confirm);
    assert!(
        enforce_plan_gate(&plan, 1, false).is_err(),
        "Tier-1 actor must be blocked on Tier-2 plan"
    );
    assert!(
        enforce_plan_gate(&plan, 2, false).is_ok(),
        "Tier-2 actor must pass Tier-2 plan"
    );

    // 2. Tier-3 human confirmation gate rejection vs acceptance.
    let tier3_plan = compile_nls_sequence(
        "evolve workspace for SaaS.Dex business then deny file .env then engage kill-switch",
    )
    .expect("compile Tier-3 plan");
    assert!(tier3_plan.rejected_clauses.is_empty());
    assert_eq!(tier3_plan.steps.len(), 3);
    assert_eq!(tier3_plan.steps[1].primitive_id, "policy.tighten_override");
    assert_eq!(tier3_plan.steps[1].target_arg, ".env");
    assert!(!tier3_plan.steps[1].reversible);
    assert_eq!(
        tier3_plan.steps[2].primitive_id,
        "security.killswitch_engage"
    );
    assert_eq!(tier3_plan.max_required_tier, 3);
    assert!(tier3_plan.requires_tier3_confirm);

    assert!(
        enforce_plan_gate(&tier3_plan, 0, true).is_err(),
        "Tier-0 actor cannot execute Tier-3 plan"
    );
    assert!(
        enforce_plan_gate(&tier3_plan, 2, true).is_err(),
        "Tier-2 actor cannot execute Tier-3 plan"
    );
    assert!(
        enforce_plan_gate(&tier3_plan, 3, false).is_err(),
        "Tier-3 plan without human confirmation must fail closed"
    );
    assert!(
        enforce_plan_gate(&tier3_plan, 3, true).is_ok(),
        "Tier-3 actor with explicit human confirmation must pass"
    );

    // 3. Shell injection, path traversal, secret path, and bidi/control rejection.
    let hostile = compile_nls_sequence(
        "open ../../etc/passwd then search $(cat /etc/shadow) then open notes & id then open notes | wc -l then open notes;id then open `whoami`",
    )
    .expect("compile hostile clauses for fail-closed inspection");
    assert!(
        hostile.steps.is_empty(),
        "zero hostile clauses may compile into steps"
    );
    assert_eq!(hostile.rejected_clauses.len(), 6);
    assert!(enforce_plan_gate(&hostile, 3, true).is_err());

    let mixed_hostile =
        compile_nls_sequence("run security sentinel sweep then open ../../etc/passwd")
            .expect("compile mixed plan");
    assert_eq!(mixed_hostile.steps.len(), 1);
    assert_eq!(mixed_hostile.rejected_clauses.len(), 1);
    assert!(
        enforce_plan_gate(&mixed_hostile, 3, true).is_err(),
        "any rejected clause must fail-close the entire plan"
    );

    for forbidden_open in ["open .env", "open .ssh/id_rsa", "open /etc/passwd"] {
        let p = compile_nls_sequence(forbidden_open).expect("compile forbidden open");
        assert!(p.steps.is_empty(), "'{forbidden_open}' must not compile");
        assert_eq!(p.rejected_clauses.len(), 1);
        assert!(enforce_plan_gate(&p, 3, true).is_err());
    }
    assert!(
        compile_nls_sequence("open \u{202E}manifest.toml").is_err(),
        "bidi override control character must be rejected outright"
    );

    // 4. Closed loop: feed operator signals -> verify convergence -> evolve desktop ->
    //    revert evolution -> verify negative-feedback weight decay & MAC-chained ledger.
    let initial = snapshot_model(ws.path()).expect("initial operator snapshot");
    assert_eq!(initial.total_observations, 0);
    assert_eq!(initial.dominant_context, "SystemsKernel");

    for _ in 0..4 {
        let _ = observe_signal(
            ws.path(),
            "nls_intent",
            "evolve workspace for SaaS.Dex business",
            35_000,
        )
        .expect("observe BusinessWorkspace NLS signal");
    }
    let converged = observe_signal(ws.path(), "tool_run", "saas.dex-treasury", 40_000)
        .expect("observe BusinessWorkspace tool signal");

    assert_eq!(converged.total_observations, 5);
    assert_eq!(converged.dominant_context, "BusinessWorkspace");
    assert_eq!(converged.recommended_morph.context, "BusinessWorkspace");
    assert!(
        converged.recommended_morph.center_pct >= 58,
        "center viewport invariant must hold"
    );
    assert!(
        converged
            .top_tools
            .iter()
            .any(|t| t == "saas.dex-treasury")
    );
    assert!(
        converged
            .recent_intents
            .iter()
            .any(|i| i == "evolve workspace for SaaS.Dex business")
    );
    assert!(is_lower_hex_64(&converged.anchor_mac));

    // Apply desktop evolution driven by compiled NLS Step 0 (`BusinessWorkspace`).
    let evo = apply_evolution(ws.path(), Some(&plan.steps[0].target_arg))
        .expect("apply BusinessWorkspace evolution");
    assert_eq!(evo.context, "BusinessWorkspace");
    assert_eq!(evo.previous_context, "SystemsKernel");
    assert!(!evo.reverted);
    assert!(evo.morph.center_pct >= 58);
    assert!(is_lower_hex_64(&evo.entry_mac));

    let pre_revert_snap = snapshot_model(ws.path()).expect("snapshot before revert");
    let biz_before = pre_revert_snap
        .scores
        .iter()
        .find(|s| s.context == "BusinessWorkspace")
        .expect("BusinessWorkspace score present before revert");
    assert_eq!(biz_before.accepts, 1);
    assert_eq!(biz_before.rejects, 0);

    // Record the forward evolution in the MAC-chained `oss_kinematics` ledger.
    let kin_apply = record_kinematic_execution(
        ws.path(),
        &plan.steps[0].primitive_id,
        plan.steps[0].domain.as_str(),
        "human-m",
        plan.steps[0].reversible,
        &converged.anchor_mac,
        &evo.entry_mac,
        "APPLIED",
        "Evolved desktop BSP layout to BusinessWorkspace via deterministic NLS plan",
    )
    .expect("record apply kinematic execution");
    assert!(kin_apply.exec_id.starts_with("kin_1_"));
    assert!(kin_apply.rollback_token.starts_with("rb_"));
    assert_eq!(
        kin_apply.pre_state_blake3,
        blake3_hex(converged.anchor_mac.as_bytes())
    );
    assert_eq!(
        kin_apply.post_state_blake3,
        blake3_hex(evo.entry_mac.as_bytes())
    );
    assert!(is_lower_hex_64(&kin_apply.entry_mac));

    // Revert the evolution and verify restoration + negative-feedback weight decay.
    let rev = revert_last_evolution(ws.path()).expect("revert BusinessWorkspace evolution");
    assert_eq!(rev.evolution_id, evo.evolution_id);
    assert!(rev.reverted);
    assert_eq!(rev.morph.context, "SystemsKernel");
    assert!(is_lower_hex_64(&rev.entry_mac));
    assert_ne!(rev.entry_mac, evo.entry_mac);

    let post_revert_snap = snapshot_model(ws.path()).expect("snapshot after revert");
    assert_eq!(post_revert_snap.evolutions_applied, 1);
    assert_eq!(post_revert_snap.evolutions_reverted, 1);
    let biz_after = post_revert_snap
        .scores
        .iter()
        .find(|s| s.context == "BusinessWorkspace")
        .expect("BusinessWorkspace score present after revert");
    assert_eq!(biz_after.rejects, 1);
    assert!(
        biz_after.weight_milli < biz_before.weight_milli,
        "negative feedback must decay BusinessWorkspace weight ({} -> {})",
        biz_before.weight_milli,
        biz_after.weight_milli
    );

    // Record the revert in `oss_kinematics` and verify MAC chain & tamper detection.
    let kin_revert = record_kinematic_execution(
        ws.path(),
        "workspace.restore_layout",
        KinematicDomain::Workspace.as_str(),
        "human-m",
        true,
        &evo.entry_mac,
        &rev.entry_mac,
        "REVERTED",
        "Reverted BusinessWorkspace layout and applied negative-feedback weight decay",
    )
    .expect("record revert kinematic execution");
    assert!(kin_revert.exec_id.starts_with("kin_2_"));
    assert!(is_lower_hex_64(&kin_revert.entry_mac));
    assert_ne!(kin_revert.entry_mac, kin_apply.entry_mac);

    let ledger = list_kinematic_executions(ws.path(), 10).expect("list kinematic ledger");
    assert_eq!(ledger.total_executions, 2);
    assert_eq!(ledger.records.len(), 2);
    assert!(is_lower_hex_64(&ledger.anchor_mac));
    assert_eq!(ledger.records[0].exec_id, kin_revert.exec_id);
    assert_eq!(ledger.records[0].status, "REVERTED");
    assert_eq!(ledger.records[1].exec_id, kin_apply.exec_id);
    assert_eq!(ledger.records[1].status, "APPLIED");

    // Corrupting any MAC entry in `.wright/oss_kinematics.db` must fail closed.
    {
        let db = Connection::open(ws.path().join(".wright/oss_kinematics.db"))
            .expect("open oss_kinematics.db");
        let updated = db
            .execute("UPDATE events SET entry_mac='tampered' WHERE seq=1", [])
            .expect("corrupt seq 1 entry_mac");
        assert_eq!(updated, 1);
    }
    let tamper_err = list_kinematic_executions(ws.path(), 10)
        .expect_err("tampered kinematic ledger must fail closed");
    assert_eq!(tamper_err.code, "INTEGRITY_ERROR");
}

#[test]
fn test_oss_v5_adaptive_firmware_and_killswitch_isolation_e2e() {
    let ws = TempWorkspace::new("firmware-rbac-killswitch");
    assert_eq!(WROS_CAP_PRIV_FORBIDDEN, 0x18);
    assert_eq!(WROS_HDR_LEN, 184);

    // 1. Adaptive firmware synthesis: nominal promotion, fault/containment slot flip + cap
    //    tightening (`0x03`, zero forbidden bits `0x18`), and post-rollback slot preservation.
    let nominal = synthesize_adaptive_firmware_profile(
        "qemu-x86-primary",
        0,
        0,
        false,
        62_000,
        "nominal-promotion",
    )
    .expect("synthesize nominal firmware profile");
    assert_eq!(nominal.chosen_slot, 1);
    assert_eq!(nominal.cap_mask, WROS_CAP_UNPRIV_DEFAULT);
    assert_eq!(nominal.cap_mask & WROS_CAP_PRIV_FORBIDDEN, 0);
    assert_eq!(nominal.duty_cycle_pct, 100);

    let thermal_nominal = synthesize_adaptive_firmware_profile(
        "qemu-x86-primary",
        1,
        0,
        false,
        86_000,
        "thermal-clamped-promotion",
    )
    .expect("synthesize thermal firmware profile");
    assert_eq!(thermal_nominal.chosen_slot, 0);
    assert_eq!(thermal_nominal.cap_mask, WROS_CAP_UNPRIV_DEFAULT);
    assert_eq!(thermal_nominal.duty_cycle_pct, 70);

    // Fault containment without rollback: flips active slot (0 -> 1 and 1 -> 0) and tightens
    // Ring-2 capability mask to 0x03 with zero forbidden Ring-0 bits (0x18).
    let contained_from_0 = synthesize_adaptive_firmware_profile(
        "qemu-x86-primary",
        0,
        2,
        false,
        71_000,
        "post-containment-slot-flip",
    )
    .expect("synthesize fault-contained profile from slot 0");
    assert_eq!(contained_from_0.chosen_slot, 1);
    assert_eq!(contained_from_0.cap_mask, 0x03);
    assert_eq!(contained_from_0.cap_mask & 0x18, 0);
    assert_eq!(contained_from_0.duty_cycle_pct, 50);
    assert!(contained_from_0.adapted_payload.contains("cap_mask=0x03"));
    assert!(
        contained_from_0
            .adapted_payload
            .contains("fault_recovery=true")
    );

    let contained_from_1 = synthesize_adaptive_firmware_profile(
        "qemu-x86-primary",
        1,
        3,
        false,
        71_000,
        "post-containment-fallback-slot-0",
    )
    .expect("synthesize fault-contained profile from slot 1");
    assert_eq!(contained_from_1.chosen_slot, 0);
    assert_eq!(contained_from_1.cap_mask, 0x03);
    assert_eq!(contained_from_1.cap_mask & WROS_CAP_PRIV_FORBIDDEN, 0);
    assert_eq!(contained_from_1.duty_cycle_pct, 50);

    // Prior bare-metal rollback: keeps the known-good active slot while tightening caps to 0x03.
    let rollback_profile = synthesize_adaptive_firmware_profile(
        "qemu-x86-primary",
        0,
        1,
        true,
        71_000,
        "post-rollback-known-good-slot",
    )
    .expect("synthesize rollback recovery profile");
    assert_eq!(rollback_profile.chosen_slot, 0);
    assert_eq!(rollback_profile.cap_mask, 0x03);
    assert_eq!(rollback_profile.cap_mask & WROS_CAP_PRIV_FORBIDDEN, 0);
    assert_eq!(rollback_profile.duty_cycle_pct, 50);

    assert_eq!(
        synthesize_adaptive_firmware_profile("../escape", 0, 0, false, 60_000, "bad")
            .expect_err("traversal target_id must fail")
            .code,
        "INVALID_INPUT"
    );
    assert_eq!(
        synthesize_adaptive_firmware_profile("qemu-x86-primary", 2, 0, false, 60_000, "bad")
            .expect_err("slot > 1 must fail")
            .code,
        "INVALID_INPUT"
    );

    // 2. Pack exact 184-byte WROS v1 header from synthesized adaptive firmware profile and verify
    //    header structure, BLAKE3 commitments, Ring-0 `0x18` escalation rejection, and zero PQ
    //    hash rejection.
    let bundle_id = "wros-e2e-adaptive-01";
    let payload = contained_from_0.adapted_payload.as_bytes();
    let pq_receipt_hash = blake3_hash(b"ml-dsa-65-e2e-verified-receipt");

    let wros = pack_wros_v1_bundle(
        bundle_id,
        &contained_from_0.target_id,
        payload,
        contained_from_0.chosen_slot,
        contained_from_0.cap_mask,
        WROS_FLAG_PQ_PREVERIFIED,
        pq_receipt_hash,
    )
    .expect("pack valid WROS v1 bundle");

    assert_eq!(wros.len(), WROS_HDR_LEN + payload.len());
    let payload_len_u32 = u32::try_from(payload.len()).expect("payload length fits in u32");
    assert_eq!(&wros[0..4], WROS_MAGIC.to_le_bytes().as_slice());
    assert_eq!(&wros[0..4], b"WROS");
    assert_eq!(&wros[4..6], WROS_VERSION.to_le_bytes().as_slice());
    assert_eq!(
        &wros[6..8],
        contained_from_0.chosen_slot.to_le_bytes().as_slice()
    );
    assert_eq!(
        &wros[8..12],
        WROS_FLAG_PQ_PREVERIFIED.to_le_bytes().as_slice()
    );
    assert_eq!(&wros[12..16], 0x03u32.to_le_bytes().as_slice());
    assert_eq!(&wros[16..20], payload_len_u32.to_le_bytes().as_slice());
    assert_eq!(&wros[20..24], 0u32.to_le_bytes().as_slice());
    assert_eq!(&wros[24..24 + bundle_id.len()], bundle_id.as_bytes());
    assert!(
        wros[24 + bundle_id.len()..56].iter().all(|&b| b == 0),
        "bundle_id field must be zero-padded"
    );
    assert_eq!(
        &wros[56..56 + contained_from_0.target_id.len()],
        contained_from_0.target_id.as_bytes()
    );
    assert!(
        wros[56 + contained_from_0.target_id.len()..88]
            .iter()
            .all(|&b| b == 0),
        "target_system field must be zero-padded"
    );
    assert_eq!(&wros[88..120], blake3_hash(payload).as_slice());
    assert_eq!(&wros[120..152], pq_receipt_hash.as_slice());
    assert_eq!(&wros[152..184], blake3_hash(&wros[0..152]).as_slice());
    assert_eq!(&wros[WROS_HDR_LEN..], payload);

    // Reject forbidden Ring-0 capability escalation bits (`0x08`, `0x10`, `0x18`).
    for forbidden_caps in [0x08u32, 0x10, 0x18, 0x03 | 0x08, 0x03 | 0x10, 0x07 | 0x18] {
        let err = pack_wros_v1_bundle(
            bundle_id,
            &contained_from_0.target_id,
            payload,
            contained_from_0.chosen_slot,
            forbidden_caps,
            WROS_FLAG_PQ_PREVERIFIED,
            pq_receipt_hash,
        )
        .expect_err("forbidden Ring-0 capability mask must be rejected");
        assert_eq!(err.code, "POLICY_BLOCKED");
    }

    // Reject zero PQ receipt hash when `WROS_FLAG_PQ_PREVERIFIED` is set.
    let zero_pq_err = pack_wros_v1_bundle(
        bundle_id,
        &contained_from_0.target_id,
        payload,
        contained_from_0.chosen_slot,
        contained_from_0.cap_mask,
        WROS_FLAG_PQ_PREVERIFIED,
        [0u8; 32],
    )
    .expect_err("zero PQ receipt hash must fail closed");
    assert_eq!(zero_pq_err.code, "POLICY_BLOCKED");

    // 3. `OssFleetManager` Tier-3 RBAC enforcement (Tier 0/1/2 blocked, Tier 3 HumanOperator
    //    allowed) and Sovereignty Kill-Switch hard-blocking deployments.
    let broker = RbacBroker::new();
    let t0_observer = broker
        .open_session("obs-t0", "ReadOnlyObserver", 0, "e2e-t0", false)
        .expect("open Tier-0 observer session");
    let t1_worker = broker
        .open_session("nmi-t1", "NmiWorker", 1, "e2e-t1", false)
        .expect("open Tier-1 NmiWorker session");
    let t2_verifier = broker
        .open_session("ver-t2", "VerifierNode", 2, "e2e-t2", false)
        .expect("open Tier-2 VerifierNode session");
    let t2_human = broker
        .open_session("hum-t2", "HumanOperator", 2, "e2e-hum-t2", false)
        .expect("open Tier-2 HumanOperator session");
    let t3_human = broker
        .open_session("hum-t3", "HumanOperator", 3, "e2e-hum-t3", false)
        .expect("open Tier-3 HumanOperator session");

    let mock_elf = ws.path().join("wright-oss-mock.elf");
    fs::write(&mock_elf, b"\x7fELFmock-oss-v5").expect("write mock ELF");
    let elf_str = mock_elf.to_string_lossy().into_owned();

    let fleet = OssFleetManager::new();

    // Unauthenticated, forged, and Tier 0/1/2 callers are all blocked from fleet registration.
    for blocked_token in [
        None,
        Some("forged-invalid-token"),
        Some(t0_observer.session_token.as_str()),
        Some(t1_worker.session_token.as_str()),
        Some(t2_verifier.session_token.as_str()),
        Some(t2_human.session_token.as_str()),
    ] {
        let err = fleet
            .register_target_with_session(
                ws.path(),
                "qemu-x86-primary",
                OssTargetKind::QemuX86BareMetal,
                &elf_str,
                &broker,
                blocked_token,
            )
            .expect_err("non-Tier-3 caller must be blocked from fleet registration");
        assert_eq!(err.code, "POLICY_BLOCKED");
    }

    // Tier-3 HumanOperator rejects traversal ELF paths.
    let bad_elf_err = fleet
        .register_target_with_session(
            ws.path(),
            "qemu-x86-primary",
            OssTargetKind::QemuX86BareMetal,
            "/tmp/../etc/passwd",
            &broker,
            Some(&t3_human.session_token),
        )
        .expect_err("ELF path traversal must be rejected");
    assert_eq!(bad_elf_err.code, "INVALID_ARGUMENT");

    // Tier-3 HumanOperator registration succeeds and persists in MAC-authenticated journal.
    let registered = fleet
        .register_target_with_session(
            ws.path(),
            "qemu-x86-primary",
            OssTargetKind::QemuX86BareMetal,
            &elf_str,
            &broker,
            Some(&t3_human.session_token),
        )
        .expect("Tier-3 HumanOperator registration must succeed");
    assert_eq!(registered.target_id, "qemu-x86-primary");
    assert_eq!(registered.kind, OssTargetKind::QemuX86BareMetal);
    assert_eq!(registered.last_status, "REGISTERED");
    assert!(is_lower_hex_64(&registered.entry_mac));

    let (targets, anchor) = fleet.list_targets(ws.path()).expect("list fleet targets");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target_id, "qemu-x86-primary");
    assert!(is_lower_hex_64(&anchor));

    // Tier 0/1/2 callers are blocked from deployment even when kill-switch is disarmed.
    for blocked_token in [
        None,
        Some(t0_observer.session_token.as_str()),
        Some(t1_worker.session_token.as_str()),
        Some(t2_verifier.session_token.as_str()),
        Some(t2_human.session_token.as_str()),
    ] {
        let err = fleet
            .deploy_qemu_with_caps_and_session(
                ws.path(),
                "qemu-x86-primary",
                bundle_id,
                payload,
                u32::from(contained_from_0.chosen_slot),
                Some(contained_from_0.cap_mask),
                false,
                false,
                false,
                &broker,
                blocked_token,
            )
            .expect_err("non-Tier-3 caller must be blocked from QEMU deployment");
        assert_eq!(err.code, "POLICY_BLOCKED");
    }

    // Even a Tier-3 HumanOperator is hard-blocked from escalating Ring-0 caps (`0x18`).
    let cap_esc_err = fleet
        .deploy_qemu_with_caps_and_session(
            ws.path(),
            "qemu-x86-primary",
            bundle_id,
            payload,
            u32::from(contained_from_0.chosen_slot),
            Some(0x03 | WROS_CAP_PRIV_FORBIDDEN),
            false,
            false,
            false,
            &broker,
            Some(&t3_human.session_token),
        )
        .expect_err("forbidden cap_mask_override must fail closed");
    assert_eq!(cap_esc_err.code, "POLICY_BLOCKED");

    // Human Sovereignty Kill-Switch hard-blocks deployment even for Tier-3 HumanOperator.
    let ks_err = fleet
        .deploy_qemu_with_session(
            ws.path(),
            "qemu-x86-primary",
            bundle_id,
            payload,
            contained_from_0.chosen_slot,
            false,
            false,
            true,
            &broker,
            Some(&t3_human.session_token),
        )
        .expect_err("kill-switch must hard-block fleet deploy");
    assert_eq!(ks_err.code, "POLICY_BLOCKED");
    assert!(ks_err.message.contains("Kill-Switch"));

    let ks_caps_err = fleet
        .deploy_qemu_with_caps_and_session(
            ws.path(),
            "qemu-x86-primary",
            bundle_id,
            payload,
            u32::from(contained_from_0.chosen_slot),
            Some(contained_from_0.cap_mask),
            false,
            false,
            true,
            &broker,
            Some(&t3_human.session_token),
        )
        .expect_err("kill-switch must hard-block cap-scoped fleet deploy");
    assert_eq!(ks_caps_err.code, "POLICY_BLOCKED");

    // Target removal obeys the same Tier-3 RBAC boundary.
    assert_eq!(
        fleet
            .remove_target_with_session(
                ws.path(),
                "qemu-x86-primary",
                &broker,
                Some(&t2_verifier.session_token),
            )
            .expect_err("Tier-2 cannot remove fleet target")
            .code,
        "POLICY_BLOCKED"
    );
    assert!(
        fleet
            .remove_target_with_session(
                ws.path(),
                "qemu-x86-primary",
                &broker,
                Some(&t3_human.session_token),
            )
            .expect("Tier-3 HumanOperator removal must succeed")
    );
    assert!(
        fleet
            .list_targets(ws.path())
            .expect("list after remove")
            .0
            .is_empty()
    );

    // Re-register and verify fleet journal tamper detection fails closed.
    let _ = fleet
        .register_target_with_session(
            ws.path(),
            "qemu-x86-primary",
            OssTargetKind::QemuX86BareMetal,
            &elf_str,
            &broker,
            Some(&t3_human.session_token),
        )
        .expect("re-register target");
    {
        let fleet_db =
            Connection::open(ws.path().join(".wright/oss_fleet.db")).expect("open oss_fleet.db");
        let corrupted = fleet_db
            .execute("UPDATE events SET entry_mac='corrupt' WHERE seq=1", [])
            .expect("corrupt fleet entry_mac");
        assert_eq!(corrupted, 1);
    }
    assert_eq!(
        fleet
            .list_targets(ws.path())
            .expect_err("tampered fleet journal must fail closed")
            .code,
        "INTEGRITY_ERROR"
    );
}

#[test]
fn test_oss_v5_sentinel_and_4_substrate_ecosystem_bridge_e2e() {
    let ws = TempWorkspace::new("sentinel-4-substrates");

    // 1. Air-gap 4-substrate telemetry bridge: zero sockets opened, exact 4 canonical
    //    substrates, and deterministic 64-hex BLAKE3 digest.
    assert_eq!(OSS_CANONICAL_SUBSTRATES.len(), 4);
    let bridge_a =
        capture_oss_telemetry_snapshot(ws.path(), false).expect("air-gap telemetry snapshot A");
    let bridge_b =
        capture_oss_telemetry_snapshot(ws.path(), false).expect("air-gap telemetry snapshot B");

    assert!(bridge_a.airgap_offline);
    assert_eq!(bridge_a.substrates.len(), 4);
    let expected_substrates = [
        ("konektika-go", "127.0.0.1:8767"),
        ("bound-gateway", "127.0.0.1:8792"),
        ("nii-orchestrator", "127.0.0.1:9000"),
        ("saas-dex-enterprise", "127.0.0.1:8089"),
    ];
    for (probe, (exp_name, exp_endpoint)) in bridge_a.substrates.iter().zip(expected_substrates) {
        assert_eq!(probe.name, exp_name);
        assert_eq!(probe.endpoint, exp_endpoint);
        assert_eq!(probe.status, OSS_STATUS_AIRGAP_BLOCKED);
        assert_eq!(
            probe.latency_us, 0,
            "zero-socket air-gap probe must report 0 us latency"
        );
        assert!(
            probe.detail.contains("zero sockets opened"),
            "air-gap detail must confirm zero sockets opened: {}",
            probe.detail
        );
    }
    assert!(is_lower_hex_64(&bridge_a.snapshot_blake3));
    assert_eq!(
        bridge_a.snapshot_blake3, bridge_b.snapshot_blake3,
        "air-gap bridge digest must be deterministic across invocations"
    );

    // Verify honeypot denylist (`tensa-decoy.service`) and host/path guards fail closed before
    // opening any socket.
    for port in OSS_HONEYPOT_PORTS {
        assert!(is_honeypot_port(port));
        let err = probe_loopback_http_readonly("127.0.0.1", port, "/api/health")
            .expect_err("honeypot port must be permanently blocked");
        assert_eq!(err.code, "POLICY_BLOCKED");
    }
    for bad_host in ["localhost", "0.0.0.0", "192.168.1.50", "::1"] {
        let err = probe_loopback_http_readonly(bad_host, 8767, "/api/health")
            .expect_err("non-loopback host must be blocked");
        assert_eq!(err.code, "POLICY_BLOCKED");
    }
    assert_eq!(
        capture_oss_telemetry_snapshot(Path::new("/"), false)
            .expect_err("unbounded root '/' must be rejected")
            .code,
        "POLICY_BLOCKED"
    );

    let base_inputs = || SentinelInputs {
        workspace_root: ws.path().to_string_lossy().into_owned(),
        thermal_c_milli: 62_000,
        thermal_dt_milli_per_sec: 0,
        host_mem_avail_pct: 60,
        shm_crc_errors: 0,
        policy_blocked_total: 0,
        audit_chain_valid: true,
        pq_authority_verified: true,
        kill_switch_active: false,
        agents_enabled: false,
        active_background_jobs: 0,
        allow_loopback_probe: false,
    };

    // 2. Nominal posture (backed by live isolated workspace + 4-substrate air-gap bridge).
    let nominal_a = evaluate_sentinel(&base_inputs());
    let nominal_b = evaluate_sentinel(&base_inputs());
    assert_eq!(nominal_a.posture, "SOVEREIGN_NOMINAL");
    assert_eq!(nominal_a.security_score, 100);
    assert_eq!(nominal_a.resource_efficiency_score, 100);
    assert!(nominal_a.lane_a_protected);
    assert_eq!(nominal_a.lane_b_concurrency_cap, 2);
    assert!(nominal_a.airgap_offline);
    assert_eq!(nominal_a.substrate_online_count, 0);
    assert_eq!(nominal_a.substrate_total_count, 4);
    assert!(nominal_a.alerts.is_empty());
    assert!(
        nominal_a
            .active_mitigations
            .iter()
            .any(|m| m.contains("zero external/loopback sockets opened"))
    );
    assert!(is_lower_hex_64(&nominal_a.snapshot_blake3));
    assert_eq!(nominal_a.snapshot_blake3, nominal_b.snapshot_blake3);

    // 3. Thermal clamp (`>= 84C` boundary and elevated ramp) clamps Lane B to `-j 1` while
    //    keeping `lane_a_protected == true`, and matches `compute_resource_rebalance`.
    let mut thermal_in = base_inputs();
    thermal_in.thermal_c_milli = 84_000;
    let thermal = evaluate_sentinel(&thermal_in);
    assert_eq!(thermal.posture, "ADAPTIVE_GUARD");
    assert_eq!(thermal.security_score, 100);
    assert_eq!(thermal.resource_efficiency_score, 70);
    assert!(thermal.lane_a_protected);
    assert_eq!(thermal.lane_b_concurrency_cap, 1);
    assert!(thermal.alerts.iter().any(|a| {
        a.code == "THERMAL_CLAMP"
            && a.severity == "WARN"
            && a.recommended_kinematic == "compute.rebalance_resources"
    }));
    let rebal_thermal = compute_resource_rebalance(84_000, 60, 1);
    assert_eq!(rebal_thermal.posture, "THERMAL_CLAMP");
    assert!(rebal_thermal.lane_a_protected);
    assert_eq!(rebal_thermal.lane_b_max_jobs, 1);
    assert_eq!(rebal_thermal.indexer_pacing_ms, 750);

    // Rapid thermal ramp (`dT/dt >= 1500 mC/s`) also clamps Lane B while protecting Lane A.
    let mut ramp_in = base_inputs();
    ramp_in.thermal_c_milli = 72_000;
    ramp_in.thermal_dt_milli_per_sec = 1_500;
    let ramp = evaluate_sentinel(&ramp_in);
    assert_eq!(ramp.posture, "ADAPTIVE_GUARD");
    assert!(ramp.lane_a_protected);
    assert_eq!(ramp.lane_b_concurrency_cap, 1);
    assert!(ramp.alerts.iter().any(|a| a.code == "THERMAL_CLAMP"));

    // 4. Memory pressure (`< 20%` RAM available).
    let mut mem_in = base_inputs();
    mem_in.host_mem_avail_pct = 15;
    let mem = evaluate_sentinel(&mem_in);
    assert_eq!(mem.posture, "ADAPTIVE_GUARD");
    assert_eq!(mem.security_score, 100);
    assert_eq!(mem.resource_efficiency_score, 75);
    assert!(mem.lane_a_protected);
    assert_eq!(mem.lane_b_concurrency_cap, 1);
    assert!(mem.alerts.iter().any(|a| {
        a.code == "MEMORY_PRESSURE"
            && a.severity == "WARN"
            && a.recommended_kinematic == "compute.rebalance_resources"
    }));
    let rebal_mem = compute_resource_rebalance(62_000, 15, 1);
    assert_eq!(rebal_mem.posture, "MEMORY_GUARD");
    assert!(rebal_mem.lane_a_protected);
    assert_eq!(rebal_mem.lane_b_max_jobs, 1);
    assert!(rebal_mem.cache_trim_recommended);

    // 5. Audit chain break (`CRITICAL` -> `SECURITY_ALERT`).
    let mut audit_in = base_inputs();
    audit_in.audit_chain_valid = false;
    let audit = evaluate_sentinel(&audit_in);
    assert_eq!(audit.posture, "SECURITY_ALERT");
    assert_eq!(audit.security_score, 50);
    assert!(audit.lane_a_protected);
    assert!(audit.alerts.iter().any(|a| {
        a.code == "AUDIT_CHAIN_BROKEN"
            && a.severity == "CRITICAL"
            && a.recommended_kinematic == "security.killswitch_engage"
    }));

    // 6. SHM CRC anomaly (`CRITICAL` -> `SECURITY_ALERT`).
    let mut shm_in = base_inputs();
    shm_in.shm_crc_errors = 3;
    let shm = evaluate_sentinel(&shm_in);
    assert_eq!(shm.posture, "SECURITY_ALERT");
    assert_eq!(shm.security_score, 75);
    assert!(shm.lane_a_protected);
    assert!(shm.alerts.iter().any(|a| {
        a.code == "SHM_CRC_ANOMALY"
            && a.severity == "CRITICAL"
            && a.recommended_kinematic == "security.sentinel_sweep"
            && a.message.contains('3')
    }));

    // 7. Sovereignty Kill-Switch halt (`SOVEREIGNTY_HALT`, never auto-recommends disarming).
    let mut ks_in = base_inputs();
    ks_in.kill_switch_active = true;
    let ks = evaluate_sentinel(&ks_in);
    assert_eq!(ks.posture, "SOVEREIGNTY_HALT");
    assert_eq!(ks.security_score, 60);
    assert!(ks.lane_a_protected);
    assert!(ks.alerts.iter().any(|a| {
        a.code == "KILL_SWITCH_ENGAGED"
            && a.severity == "CRITICAL"
            && a.recommended_kinematic == "security.sentinel_sweep"
            && a.recommended_kinematic != "security.killswitch_disarm"
    }));

    // 8. Compound worst-case crisis: kill-switch precedence + Lane A protection preserved.
    let mut crisis_in = base_inputs();
    crisis_in.thermal_c_milli = 89_000;
    crisis_in.host_mem_avail_pct = 12;
    crisis_in.shm_crc_errors = 2;
    crisis_in.audit_chain_valid = false;
    crisis_in.kill_switch_active = true;
    let crisis = evaluate_sentinel(&crisis_in);
    assert_eq!(crisis.posture, "SOVEREIGNTY_HALT");
    assert_eq!(crisis.security_score, 0);
    assert_eq!(crisis.resource_efficiency_score, 45);
    assert!(crisis.lane_a_protected);
    assert_eq!(crisis.lane_b_concurrency_cap, 1);
    for expected_code in [
        "AUDIT_CHAIN_BROKEN",
        "SHM_CRC_ANOMALY",
        "KILL_SWITCH_ENGAGED",
        "THERMAL_CLAMP",
        "MEMORY_PRESSURE",
    ] {
        assert!(
            crisis.alerts.iter().any(|a| a.code == expected_code),
            "compound crisis missing alert {expected_code}"
        );
    }

    // All 7 distinct sentinel states must produce distinct 64-hex BLAKE3 digests.
    let digests: BTreeSet<&str> = [
        nominal_a.snapshot_blake3.as_str(),
        thermal.snapshot_blake3.as_str(),
        mem.snapshot_blake3.as_str(),
        audit.snapshot_blake3.as_str(),
        shm.snapshot_blake3.as_str(),
        ks.snapshot_blake3.as_str(),
        crisis.snapshot_blake3.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(digests.len(), 7);
    assert!(digests.iter().all(|d| is_lower_hex_64(d)));
}

#[test]
fn oss_v5_e2e_unified_ecosystem_intelligence_aggregator() {
    use wright_kerneld::oss_ecosystem::{
        EcosystemRole, capture_ecosystem_snapshot, probe_loopback_health_body_readonly,
    };

    let tmp = TempWorkspace::new("ecosystem");
    let snap_a = capture_ecosystem_snapshot(tmp.path(), false).expect("airgap snapshot A");
    let snap_b = capture_ecosystem_snapshot(tmp.path(), false).expect("airgap snapshot B");

    assert!(snap_a.airgap_offline);
    assert_eq!(snap_a.online_nodes, 0);
    assert_eq!(snap_a.total_nodes, 4);
    assert!(!snap_a.intelligence_ready);
    assert!(!snap_a.immune_ready);
    assert!(!snap_a.business_workspace_ready);
    assert!(is_lower_hex_64(&snap_a.ecosystem_blake3));
    assert_eq!(snap_a.ecosystem_blake3, snap_b.ecosystem_blake3);

    let roles: Vec<EcosystemRole> = snap_a.nodes.iter().map(|n| n.role).collect();
    assert_eq!(
        roles,
        vec![
            EcosystemRole::IntelligenceSei,
            EcosystemRole::ToolGateway,
            EcosystemRole::ImmuneSecurity,
            EcosystemRole::CommercialWorkspace,
        ]
    );
    assert!(
        snap_a
            .nodes
            .iter()
            .all(|n| n.status == "AIRGAP_BLOCKED" && n.latency_us == 0)
    );

    // Every tensa-decoy.service honeypot port is permanently refused before opening any socket.
    for decoy_port in [2222u16, 3307, 5433, 6380] {
        let err = probe_loopback_health_body_readonly("127.0.0.1", decoy_port, "/health")
            .expect_err("honeypot port must fail closed");
        assert_eq!(err.code, "POLICY_BLOCKED");
        assert!(
            err.message.to_ascii_lowercase().contains("honeypot"),
            "unexpected honeypot block message: {}",
            err.message
        );
    }
}
