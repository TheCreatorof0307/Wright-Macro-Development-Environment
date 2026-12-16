//! P07 cross-engine sovereign determinism and air-gap contract integration suite.
//!
//! Eight end-to-end tests exercise the nine OSS engines wired into `wright_kerneld`:
//! `oss_konektika_native`, `oss_konektika_feeder`, `oss_tensa_immune`, `oss_compute_mesh`,
//! `oss_sovereign_workflow`, `oss_nls_v2_router`, `oss_saasdex_bridge`,
//! `oss_konektika_stream_telemetry` and `oss_audit_sentinel`.
//!
//! Invariants proved here:
//!
//! 1. Every air-gap-safe entry point is bit-for-bit deterministic: each 64-hex BLAKE3
//!    digest is identical across two independent runs, with zero sockets opened.
//! 2. A multi-clause sovereign utterance routes through NLS v2, synthesizes into a
//!    verified workflow DAG and seals into a four-link tamper-evident receipt chain.
//! 3. NIM `:8030`, cloud LLMs and the `tensa-decoy` honeypots `[2222, 3307, 5433, 6380]`
//!    are denied by every engine that owns a policy surface for them.
//! 4. Feeder telemetry and Lane-B compute-mesh plans stay inside the PolyARCH bounds
//!    (`CPUQuota <= 150%`, `MemoryHigh <= 4096 MiB`, thread caps = 2, no SQLite on
//!    Manta-Ray).
//! 5. SaaS.Dex enforces exact fixed-point centavo arithmetic with a zero-centavo
//!    tolerance and the standardized multi-tenant white-glove prohibition.
//! 6. The audit sentinel passes its own strict production scan over real OSS sources.
//! 7. The immunity pre-check and the sovereignty kill-switch coordinate correctly.
//! 8. Konektika developmental telemetry is read strictly read-only, bottleneck and
//!    basis-point math are exact, and the database is byte-identical after inspection.
//!
//! Every fixture lives in a private temporary directory; the live Konektika SEI
//! database is never opened by this suite.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

use wright_kerneld::oss_audit_sentinel::{
    AuditSeverity, RULE_HONEYPOT_ENDPOINT, RULE_NIM_SMUGGLING, append_receipt_link,
    audit_sovereign_source, genesis_link_blake3, verify_receipt_chain,
};
use wright_kerneld::oss_compute_mesh::{
    LANE_B_MAX_CPU_QUOTA_PCT, LANE_B_MAX_MEMORY_HIGH_MIB, LANE_B_THREAD_CAP, ScopedComputeJobSpec,
    WHEATML_CLI_SCRIPT, WHEATML_PYTHON_BIN, plan_mantaray_scoped_job, plan_wheatml_scoped_job,
    probe_compute_mesh,
};
use wright_kerneld::oss_konektika_feeder::{
    build_sanctioned_feed_batch, build_workspace_telemetry_feed, sanctioned_feed_routes,
    stage_or_dispatch_feed_batch, stage_or_dispatch_feed_batch_on_ports,
};
use wright_kerneld::oss_konektika_native::{
    DEFAULT_SEI_CAPACITY_FLOOR_PCT, probe_konektika_governance, probe_konektika_nlg_health,
    sample_konektika_sse_stream, synthesize_with_konektika_native,
};
use wright_kerneld::oss_konektika_stream_telemetry::{
    CONNECTION_STAGE_GATE_TARGET, DevelopmentalTelemetry, capture_konektika_sei_telemetry_custom,
    evaluate_cognitive_bottlenecks, read_developmental_telemetry_ro,
};
use wright_kerneld::oss_nls_v2_router::{
    SovereignEngineTarget, enforce_route_execution_gate, route_sovereign_nls,
};
use wright_kerneld::oss_saasdex_bridge::{
    FORBIDDEN_PORTS, capture_saasdex_snapshot, capture_saasdex_snapshot_on_port,
    enforce_standardization_policy, format_centavos_exact, parse_exact_decimal_to_centavos,
    verify_zero_drift_trial_balance,
};
use wright_kerneld::oss_sovereign_workflow::{
    IMMUNE_PRECHECK_NODE_ID, SovereignDomain, synthesize_sovereign_workflow, verify_workflow_dag,
};
use wright_kerneld::oss_tensa_immune::{
    capture_unified_immune_snapshot_from_paths, read_countersign_chain, read_decoy_alerts,
    read_tensa_shm_status, sample_nii_sse,
};

/// NIM thinking proxy: the only external intelligence surface on PolyARCH, permanently denied.
const P07_NIM_PORT: u16 = 8030;
/// `tensa-decoy.service` honeypot ports; every one of them is a trap, never a real service.
const P07_HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];
/// Multi-clause utterance spanning three sovereign domains (Konektika, TENSA, SaaS.Dex).
const P07_SOVEREIGN_PROMPT: &str = "probe konektika then check tensa immune then audit saas.dex";

/// One labelled determinism witness: (engine surface, run A digest, run B digest).
type DigestPair = (&'static str, String, String);

/// True only for the canonical 64-character lowercase hexadecimal BLAKE3 form.
fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Records a labelled digest pair for the aggregate determinism proof.
fn digest_pair(label: &'static str, first: &str, second: &str) -> DigestPair {
    (label, first.to_string(), second.to_string())
}

/// Flips one hexadecimal character so a sealed digest is guaranteed to change.
fn flip_hex_digest(digest: &str) -> String {
    let mut chars: Vec<char> = digest.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

/// Looks up one environment cap inside a Lane-B scoped job descriptor.
fn env_cap<'a>(spec: &'a ScopedComputeJobSpec, key: &str) -> Option<&'a str> {
    spec.env_caps
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// RAII temporary workspace under the system temp directory, removed on drop.
struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "wright-p07-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create isolated P07 temp workspace");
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

/// Writes a fixed text fixture and returns its path.
fn write_text_fixture(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write deterministic text fixture");
}

/// Deterministic TENSA shared-memory status fixture (real live schema shape).
const TENSA_STATUS_FIXTURE: &str = r#"{
    "seq_no": 424242,
    "collated_at_ns": 1797348799921362437,
    "monitors": {
        "connections": {"status": "Ok", "last_observation": "275 conns, 274 est."},
        "immune": {
            "status": "Degraded",
            "payload": {
                "findings": [
                    {"adaptive": true, "failed_logins": 156, "severity": 10, "type": "auth_attack"}
                ],
                "threats_found": 1
            }
        },
        "kernel": {"status": "Ok", "last_observation": "9 params at expected values"}
    },
    "overall_health": "Warning",
    "daemon_rss_mb": 298.296875
}"#;

/// Deterministic decoy honeypot alert stream fixture (one HIGH, one LOW).
const DECOY_ALERTS_FIXTURE: &str = concat!(
    "{\"timestamp\":\"2026-12-16T00:00:01Z\",\"service\":\"ssh\",\"event_type\":\"login_attempt\",",
    "\"severity\":\"HIGH\",\"source_ip\":\"203.0.113.7\"}\n",
    "{\"timestamp\":\"2026-12-16T00:00:02Z\",\"service\":\"redis\",\"event_type\":\"command\",",
    "\"severity\":\"LOW\",\"source_ip\":\"198.51.100.9\"}\n",
);

/// Creates the three read-only TENSA/Countersign/Decoy fixtures inside `dir`.
fn write_immune_fixtures(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let tensa_shm = dir.join("tensa-status.json");
    let countersign_db = dir.join("countersign.db");
    let decoy_jsonl = dir.join("decoy_alerts.jsonl");
    write_text_fixture(&tensa_shm, TENSA_STATUS_FIXTURE);
    write_text_fixture(&decoy_jsonl, DECOY_ALERTS_FIXTURE);

    let conn = Connection::open(&countersign_db).expect("create countersign fixture database");
    conn.execute_batch(
        "CREATE TABLE entries (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             kind TEXT NOT NULL,
             entry_hash TEXT NOT NULL
         );",
    )
    .expect("create countersign entries table");
    for (kind, entry_hash) in [
        (
            "claim",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "claim",
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
        (
            "verdict",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        ),
    ] {
        conn.execute(
            "INSERT INTO entries (kind, entry_hash) VALUES (?1, ?2)",
            params![kind, entry_hash],
        )
        .expect("insert countersign entry");
    }
    drop(conn);
    (tensa_shm, countersign_db, decoy_jsonl)
}

/// Creates a private Konektika-schema SQLite fixture (never the live SEI database).
fn create_developmental_fixture_db(
    path: &Path,
    stage: i64,
    stage_name: &str,
    operations: i64,
    memories: i64,
    connections: i64,
) {
    let conn = Connection::open(path).expect("create developmental fixture database");
    conn.execute_batch(
        "CREATE TABLE developmental_stage (
             id INTEGER PRIMARY KEY,
             current_stage INTEGER,
             stage_name TEXT,
             last_updated TEXT,
             operations INTEGER DEFAULT 0,
             evidence INTEGER DEFAULT 0,
             metadata TEXT
         );",
    )
    .expect("create developmental_stage table");
    conn.execute(
        "INSERT INTO developmental_stage
             (current_stage, stage_name, last_updated, operations, metadata)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            stage,
            stage_name,
            "2026-12-16T00:00:00Z",
            operations,
            format!("{{\"memories\": {memories}, \"connections\": {connections}}}")
        ],
    )
    .expect("insert developmental row");
}

// ---------------------------------------------------------------------------
// 1. Air-gap determinism across all nine engines
// ---------------------------------------------------------------------------

#[test]
fn test_p07_all_nine_engines_airgap_zero_socket_determinism() {
    let workspace = TempWorkspace::new("airgap-determinism");
    let (tensa_shm, countersign_db, decoy_jsonl) = write_immune_fixtures(workspace.path());
    let developmental_db = workspace.path().join("konektika_fixture.db");
    create_developmental_fixture_db(&developmental_db, 4, "Infant", 12_345, 111, 74_694);

    let mut digests: Vec<DigestPair> = Vec::new();
    let prompt = "prove the sovereign air-gap surface deterministically";

    // --- Engine 1: oss_konektika_native (allow_loopback = false everywhere) ---
    let nlg_a = probe_konektika_nlg_health(false).expect("air-gap NLG probe");
    let nlg_b = probe_konektika_nlg_health(false).expect("air-gap NLG probe");
    assert_eq!(nlg_a, nlg_b);
    assert!(!nlg_a.online);
    assert_eq!(nlg_a.backends_excerpt, "AIRGAP_BLOCKED");
    assert_eq!(nlg_a.latency_us, 0);
    assert!(nlg_a.priority_chain.is_empty());

    let gov_a = probe_konektika_governance(false).expect("air-gap governance probe");
    let gov_b = probe_konektika_governance(false).expect("air-gap governance probe");
    assert_eq!(gov_a, gov_b);
    assert!(!gov_a.online);
    assert!(!gov_a.enabled);
    assert_eq!(gov_a.raw_excerpt, "AIRGAP_BLOCKED");
    assert_eq!(gov_a.sei_capacity_floor_pct, DEFAULT_SEI_CAPACITY_FLOOR_PCT);

    let synth_a =
        synthesize_with_konektika_native(prompt, false).expect("air-gap native synthesis");
    let synth_b =
        synthesize_with_konektika_native(prompt, false).expect("air-gap native synthesis");
    assert_eq!(synth_a, synth_b);
    assert!(synth_a.airgap_offline);
    assert_eq!(synth_a.prompt, prompt);
    assert_eq!(synth_a.synthesis_source, "airgap");
    assert!(synth_a.epistemic_honest);
    assert!(synth_a.memory_hits.is_empty());
    assert!(synth_a.concept_links.is_empty());
    assert_eq!(synth_a.latency_us, 0);
    digests.push(digest_pair(
        "oss_konektika_native.synthesis.reply_blake3",
        &synth_a.reply_blake3,
        &synth_b.reply_blake3,
    ));

    let sse_a = sample_konektika_sse_stream(false, 16, 800).expect("air-gap SSE sample");
    let sse_b = sample_konektika_sse_stream(false, 16, 800).expect("air-gap SSE sample");
    assert_eq!(sse_a, sse_b);
    assert!(sse_a.airgap_offline);
    assert!(!sse_a.connected);
    assert!(sse_a.events.is_empty());
    digests.push(digest_pair(
        "oss_konektika_native.sse.sample_blake3",
        &sse_a.sample_blake3,
        &sse_b.sample_blake3,
    ));

    // --- Engine 2: oss_konektika_feeder (dry-run staging only) ---
    let feed_a = build_workspace_telemetry_feed("wright-sde-p07", 321, 17, 2400, 65_000, 2)
        .expect("telemetry feed");
    let feed_b = build_workspace_telemetry_feed("wright-sde-p07", 321, 17, 2400, 65_000, 2)
        .expect("telemetry feed");
    assert_eq!(feed_a, feed_b);
    let receipt_a = stage_or_dispatch_feed_batch(&feed_a, false).expect("dry-run staging");
    let receipt_b = stage_or_dispatch_feed_batch(&feed_b, false).expect("dry-run staging");
    assert_eq!(receipt_a, receipt_b);
    assert!(receipt_a.dry_run);
    assert!(receipt_a.governance_ok);
    assert_eq!(receipt_a.memories_sent, 0);
    assert_eq!(receipt_a.connections_sent, 0);
    digests.push(digest_pair(
        "oss_konektika_feeder.batch_blake3",
        &feed_a.batch_blake3,
        &feed_b.batch_blake3,
    ));
    digests.push(digest_pair(
        "oss_konektika_feeder.receipt_blake3",
        &receipt_a.receipt_blake3,
        &receipt_b.receipt_blake3,
    ));

    // --- Engine 3: oss_tensa_immune (path-injected fixtures, NII air-gapped) ---
    let shm_a = read_tensa_shm_status(&tensa_shm);
    let shm_b = read_tensa_shm_status(&tensa_shm);
    assert_eq!(shm_a, shm_b);
    assert!(shm_a.available);
    assert_eq!(shm_a.status, "Warning");
    assert_eq!(shm_a.peak_severity, 10);

    let chain_a = read_countersign_chain(&countersign_db);
    let chain_b = read_countersign_chain(&countersign_db);
    assert_eq!(chain_a, chain_b);
    assert!(chain_a.available);
    assert_eq!(chain_a.total_entries, 3);
    assert_eq!(chain_a.claims_count, 2);
    assert_eq!(chain_a.verdicts_count, 1);
    assert_eq!(chain_a.latest_hash_prefix, "abcdef0123456789");

    let decoy_a = read_decoy_alerts(&decoy_jsonl);
    let decoy_b = read_decoy_alerts(&decoy_jsonl);
    assert_eq!(decoy_a, decoy_b);
    assert!(decoy_a.available);
    assert_eq!(decoy_a.alert_count, 2);
    assert_eq!(decoy_a.high_or_critical, 1);

    let immune_a = capture_unified_immune_snapshot_from_paths(
        &tensa_shm,
        &countersign_db,
        &decoy_jsonl,
        false,
        9000,
    );
    let immune_b = capture_unified_immune_snapshot_from_paths(
        &tensa_shm,
        &countersign_db,
        &decoy_jsonl,
        false,
        9000,
    );
    assert_eq!(immune_a.tensa_shm, immune_b.tensa_shm);
    assert_eq!(immune_a.countersign, immune_b.countersign);
    assert_eq!(immune_a.decoy, immune_b.decoy);
    assert_eq!(immune_a.nii, immune_b.nii);
    assert_eq!(immune_a.posture_level, immune_b.posture_level);
    assert_eq!(immune_a.posture_level, "CRITICAL");
    assert_eq!(immune_a.immune_blake3, immune_b.immune_blake3);
    digests.push(digest_pair(
        "oss_tensa_immune.immune_blake3",
        &immune_a.immune_blake3,
        &immune_b.immune_blake3,
    ));

    let nii_a = sample_nii_sse(false, 9000);
    let nii_b = sample_nii_sse(false, 9000);
    assert_eq!(nii_a, nii_b);
    assert!(nii_a.airgap_offline);
    assert!(!nii_a.online);
    assert_eq!(nii_a.active_high_critical, 0);

    // --- Engine 4: oss_compute_mesh (air-gap probe + Lane-B planning) ---
    let mesh_a = probe_compute_mesh(false);
    let mesh_b = probe_compute_mesh(false);
    assert_eq!(mesh_a.wheatml, mesh_b.wheatml);
    assert_eq!(mesh_a.manta_ray, mesh_b.manta_ray);
    assert_eq!(mesh_a.mesh_blake3, mesh_b.mesh_blake3);
    assert!(!mesh_a.manta_ray.gateway_online);
    digests.push(digest_pair(
        "oss_compute_mesh.mesh_blake3",
        &mesh_a.mesh_blake3,
        &mesh_b.mesh_blake3,
    ));

    let wheat_a = plan_wheatml_scoped_job("status", 150, 4096).expect("WheatML job plan");
    let wheat_b = plan_wheatml_scoped_job("status", 150, 4096).expect("WheatML job plan");
    assert_eq!(wheat_a, wheat_b);
    digests.push(digest_pair(
        "oss_compute_mesh.wheatml.spec_blake3",
        &wheat_a.spec_blake3,
        &wheat_b.spec_blake3,
    ));

    let manta_a = plan_mantaray_scoped_job("gateway", 150, 4096).expect("Manta-Ray job plan");
    let manta_b = plan_mantaray_scoped_job("gateway", 150, 4096).expect("Manta-Ray job plan");
    assert_eq!(manta_a, manta_b);
    digests.push(digest_pair(
        "oss_compute_mesh.mantaray.spec_blake3",
        &manta_a.spec_blake3,
        &manta_b.spec_blake3,
    ));

    // --- Engine 5: oss_sovereign_workflow ---
    let workflow_a = synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "GREEN", false)
        .expect("sovereign workflow synthesis");
    let workflow_b = synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "GREEN", false)
        .expect("sovereign workflow synthesis");
    assert_eq!(workflow_a, workflow_b);
    digests.push(digest_pair(
        "oss_sovereign_workflow.plan_blake3",
        &workflow_a.plan_blake3,
        &workflow_b.plan_blake3,
    ));

    // --- Engine 6: oss_nls_v2_router ---
    let route_a = route_sovereign_nls(P07_SOVEREIGN_PROMPT).expect("NLS v2 route");
    let route_b = route_sovereign_nls(P07_SOVEREIGN_PROMPT).expect("NLS v2 route");
    assert_eq!(route_a, route_b);
    digests.push(digest_pair(
        "oss_nls_v2_router.plan_blake3",
        &route_a.plan_blake3,
        &route_b.plan_blake3,
    ));

    // --- Engine 7: oss_saasdex_bridge (air-gap snapshot + exact trial balance) ---
    let saasdex_a = capture_saasdex_snapshot(false).expect("air-gap SaaS.Dex snapshot");
    let saasdex_b = capture_saasdex_snapshot(false).expect("air-gap SaaS.Dex snapshot");
    assert_eq!(saasdex_a, saasdex_b);
    assert!(saasdex_a.airgap_offline);
    assert_eq!(saasdex_a.status, "AIRGAP_BLOCKED");
    digests.push(digest_pair(
        "oss_saasdex_bridge.snapshot_blake3",
        &saasdex_a.snapshot_blake3,
        &saasdex_b.snapshot_blake3,
    ));

    let trial_a =
        verify_zero_drift_trial_balance(&["1250.25", "0.75"], &["1251.00"]).expect("trial balance");
    let trial_b =
        verify_zero_drift_trial_balance(&["1250.25", "0.75"], &["1251.00"]).expect("trial balance");
    assert_eq!(trial_a, trial_b);
    assert!(trial_a.balanced_zero_drift);
    digests.push(digest_pair(
        "oss_saasdex_bridge.trial_balance.receipt_blake3",
        &trial_a.receipt_blake3,
        &trial_b.receipt_blake3,
    ));

    // --- Engine 8: oss_konektika_stream_telemetry (air-gap, fixture DB) ---
    let telemetry_a = capture_konektika_sei_telemetry_custom(&developmental_db, false, 8767, 8766);
    let telemetry_b = capture_konektika_sei_telemetry_custom(&developmental_db, false, 8767, 8766);
    assert_eq!(telemetry_a, telemetry_b);
    assert!(telemetry_a.airgap_offline);
    assert!(telemetry_a.developmental.db_available);
    assert!(telemetry_a.developmental.read_only_verified);
    assert_eq!(telemetry_a.developmental.connections, 74_694);
    assert_eq!(telemetry_a.developmental.connection_progress_bps, 497);
    digests.push(digest_pair(
        "oss_konektika_stream_telemetry.telemetry_blake3",
        &telemetry_a.telemetry_blake3,
        &telemetry_b.telemetry_blake3,
    ));

    // --- Engine 9: oss_audit_sentinel (report digest + sealed receipt link) ---
    let audit_source = "fn seal(value: u64) -> u64 {\n    assert!(value > 0);\n    value\n}\n";
    let report_a = audit_sovereign_source("p07_airgap_sample.rs", audit_source, true);
    let report_b = audit_sovereign_source("p07_airgap_sample.rs", audit_source, true);
    assert_eq!(report_a, report_b);
    assert!(report_a.passed);
    digests.push(digest_pair(
        "oss_audit_sentinel.report_blake3",
        &report_a.report_blake3,
        &report_b.report_blake3,
    ));

    let link_a = append_receipt_link(
        &genesis_link_blake3(),
        1,
        "oss_audit_sentinel",
        "airgap_determinism",
        &report_a.report_blake3,
    );
    let link_b = append_receipt_link(
        &genesis_link_blake3(),
        1,
        "oss_audit_sentinel",
        "airgap_determinism",
        &report_b.report_blake3,
    );
    assert_eq!(link_a, link_b);
    digests.push(digest_pair(
        "oss_audit_sentinel.link_blake3",
        &link_a.link_blake3,
        &link_b.link_blake3,
    ));

    // --- Aggregate proof: every single digest is 64-hex and bit-for-bit identical ---
    assert_eq!(
        digests.len(),
        15,
        "the aggregate proof must cover every digest-bearing air-gap entry point"
    );
    for (label, first, second) in &digests {
        assert!(
            is_lower_hex_64(first),
            "{label}: run A digest must be 64 lowercase hex, got {first:?}"
        );
        assert!(
            is_lower_hex_64(second),
            "{label}: run B digest must be 64 lowercase hex, got {second:?}"
        );
        assert_eq!(
            first, second,
            "{label} drifted between two identical air-gap runs"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. NLS v2 -> workflow -> audit receipt chain
// ---------------------------------------------------------------------------

#[test]
fn test_p07_cross_engine_nls_v2_to_workflow_to_audit_chain() {
    // Stage 1: the router classifies every clause onto a sovereign engine.
    let route = route_sovereign_nls(P07_SOVEREIGN_PROMPT).expect("multi-clause route");
    assert!(route.rejected_clauses.is_empty());
    assert_eq!(route.clauses.len(), 3);
    assert_eq!(
        route.clauses[0].engine,
        SovereignEngineTarget::KonektikaNative
    );
    assert_eq!(route.clauses[1].engine, SovereignEngineTarget::TensaImmune);
    assert_eq!(
        route.clauses[2].engine,
        SovereignEngineTarget::SaasDexLedger
    );
    assert_eq!(route.clauses[0].rpc_method, "oss_konektika_health");
    assert_eq!(route.clauses[1].rpc_method, "oss_tensa_immune_snapshot");
    assert_eq!(route.clauses[2].rpc_method, "oss_saasdex_snapshot");
    assert_eq!(route.max_tier, 0);
    assert!(route.requires_loopback);
    assert!(!route.requires_tier3_confirm);
    assert!(route.external_llm_blocked);
    assert!(is_lower_hex_64(&route.plan_blake3));

    // The execution gate still demands an explicit loopback opt-in at Tier 0.
    assert_eq!(enforce_route_execution_gate(&route, 0, true, false), Ok(()));
    let gate_error = enforce_route_execution_gate(&route, 0, false, false)
        .expect_err("loopback must be opted in explicitly");
    assert_eq!(gate_error.code, "LOOPBACK_NOT_OPTED_IN");

    // Stage 2: the same utterance synthesizes into a verified workflow DAG.
    let workflow =
        synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "GREEN", false).expect("workflow");
    assert_eq!(workflow.nodes.len(), 3);
    assert_eq!(workflow.max_required_tier, 1);
    assert!(!workflow.requires_tier3_confirm);
    assert!(!workflow.immune_gate_required);
    assert!(is_lower_hex_64(&workflow.plan_blake3));
    assert_eq!(
        verify_workflow_dag(&workflow.nodes).expect("valid DAG"),
        workflow.execution_order
    );

    // Stage 3: a feeder telemetry batch (dry-run) supplies the next stage digest.
    let feed = build_workspace_telemetry_feed("wright-sde-p07-chain", 200, 9, 2400, 62_000, 1)
        .expect("chain telemetry feed");
    assert!(is_lower_hex_64(&feed.batch_blake3));

    // Stage 4: the audit sentinel seals the source-level report digest.
    let audit_source = "fn chain(value: i128) -> i128 {\n    assert!(value >= 0);\n    value\n}\n";
    let audit = audit_sovereign_source("p07_chain_sample.rs", audit_source, true);
    assert!(audit.passed);
    assert!(is_lower_hex_64(&audit.report_blake3));

    // Seal every stage digest into one four-link BLAKE3 receipt chain.
    let stages: [(&str, &str, &str); 4] = [
        (
            "oss_nls_v2_router",
            "route_sovereign_nls",
            &route.plan_blake3,
        ),
        (
            "oss_sovereign_workflow",
            "synthesize_sovereign_workflow",
            &workflow.plan_blake3,
        ),
        (
            "oss_konektika_feeder",
            "build_workspace_telemetry_feed",
            &feed.batch_blake3,
        ),
        (
            "oss_audit_sentinel",
            "audit_sovereign_source",
            &audit.report_blake3,
        ),
    ];
    let genesis = genesis_link_blake3();
    assert_eq!(genesis, "0".repeat(64));
    let mut links = Vec::with_capacity(stages.len());
    let mut previous = genesis.clone();
    for (index, (engine, action, payload)) in stages.iter().enumerate() {
        let link = append_receipt_link(
            &previous,
            u64::try_from(index).expect("small index") + 1,
            engine,
            action,
            payload,
        );
        previous = link.link_blake3.clone();
        links.push(link);
    }
    assert_eq!(links.len(), 4);
    assert_eq!(links[0].prev_link_blake3, genesis);
    for (index, link) in links.iter().enumerate() {
        assert_eq!(link.seq, u64::try_from(index).expect("small index") + 1);
        assert_eq!(link.payload_blake3, stages[index].2);
        assert!(is_lower_hex_64(&link.payload_blake3));
        assert!(is_lower_hex_64(&link.link_blake3));
        if index > 0 {
            assert_eq!(link.prev_link_blake3, links[index - 1].link_blake3);
        }
    }

    let verified = verify_receipt_chain(&links);
    assert!(
        verified.valid,
        "four-link chain must verify: {}",
        verified.reason
    );
    assert_eq!(verified.links_checked, 4);
    assert_eq!(verified.first_broken_seq, None);

    // Tampering with link #2 must break verification exactly at seq 2.
    let mut tampered = links.clone();
    assert_eq!(tampered[1].seq, 2);
    tampered[1].payload_blake3 = flip_hex_digest(&tampered[1].payload_blake3);
    assert_ne!(tampered[1].payload_blake3, links[1].payload_blake3);
    let broken = verify_receipt_chain(&tampered);
    assert!(!broken.valid);
    assert_eq!(broken.first_broken_seq, Some(2));
    assert_eq!(broken.links_checked, 2);
    // The untouched original chain remains intact after the tamper drill.
    assert!(verify_receipt_chain(&links).valid);
}

// ---------------------------------------------------------------------------
// 3. NIM :8030, cloud LLM and honeypot denial across engines
// ---------------------------------------------------------------------------

#[test]
fn test_p07_universal_nim_8030_and_honeypot_denial_across_engines() {
    // --- oss_nls_v2_router: policy screen rejects NIM, cloud LLMs and honeypots ---
    for utterance in [
        "route inference to nim :8030",
        "forward the prompt to 127.0.0.1:8030",
        "use openai to summarize this",
        "ask anthropic claude for the answer",
        "run it through a cloud llm",
        "wrap the local model in ollama",
    ] {
        let error = route_sovereign_nls(utterance)
            .expect_err("external intelligence must never be routable");
        assert_eq!(error.code, "POLICY_BLOCKED_EXTERNAL_OR_UNSAFE");
        assert!(
            error.message.contains("NIM") || error.message.contains("cloud"),
            "unexpected denial detail for {utterance:?}: {}",
            error.message
        );
    }
    for port in P07_HONEYPOT_PORTS {
        let utterance = format!("connect to the service on :{port}");
        let error = route_sovereign_nls(&utterance).expect_err("honeypot must never be routable");
        assert_eq!(error.code, "POLICY_BLOCKED_EXTERNAL_OR_UNSAFE");
        assert!(error.message.contains("honeypot"), "{}", error.message);
    }

    // --- oss_sovereign_workflow: forbidden backends are rejected at intent validation ---
    for intent in [
        "route the plan to nim :8030",
        "call openai with this workflow",
        "delegate to anthropic claude",
        "run inside the cloud",
        "use the ollama wrapper",
    ] {
        let error = synthesize_sovereign_workflow(intent, "GREEN", false)
            .expect_err("forbidden backend must never become a workflow");
        assert_eq!(error.code, "ERR_INTENT_FORBIDDEN_BACKEND");
    }
    for port in P07_HONEYPOT_PORTS {
        // A bare honeypot endpoint names no sovereign domain, so synthesis fails closed.
        let intent = format!("dial 127.0.0.1:{port}");
        let error = synthesize_sovereign_workflow(&intent, "GREEN", false)
            .expect_err("a honeypot endpoint must never name a domain");
        assert_eq!(error.code, "ERR_UNKNOWN_INTENT_DOMAIN");
        assert!(error.message.contains("names no sovereign domain"));
    }
    // Even a honeypot-flavoured intent that maps to TENSA can only emit static actions.
    let posture_plan =
        synthesize_sovereign_workflow("sweep tensa immune honeypot posture", "GREEN", false)
            .expect("honeypot posture sweep");
    assert_eq!(posture_plan.nodes.len(), 1);
    assert_eq!(posture_plan.nodes[0].action, "tensa.immune_sweep");
    for node in &posture_plan.nodes {
        assert!(!node.action.contains("127.0.0.1"));
        for port in P07_HONEYPOT_PORTS {
            assert!(!node.action.contains(&port.to_string()));
            assert!(!node.summary.contains(&port.to_string()));
        }
    }

    // --- oss_saasdex_bridge: NIM and every honeypot port are rejected before a socket ---
    assert_eq!(FORBIDDEN_PORTS, [2222, 3307, 5433, 6380, 8030]);
    for port in std::iter::once(P07_NIM_PORT).chain(P07_HONEYPOT_PORTS) {
        let error = capture_saasdex_snapshot_on_port(false, port)
            .expect_err("denylisted port must be blocked even when air-gapped");
        assert_eq!(error.code, "POLICY_BLOCKED");
        assert!(
            error.message.contains(&port.to_string()),
            "{}",
            error.message
        );
        assert!(error.message.contains("denylist"), "{}", error.message);
    }
    // Cloud LLM surface is structurally absent: the only host is loopback and no entry
    // point accepts a host, URL or backend parameter.
    let airgap_snapshot = capture_saasdex_snapshot(false).expect("air-gap snapshot");
    assert!(airgap_snapshot.airgap_offline);
    assert_eq!(airgap_snapshot.status, "AIRGAP_BLOCKED");
    assert_eq!(airgap_snapshot.snapshot_blake3.len(), 64);

    // --- oss_konektika_feeder: honeypots blocked first, NIM never a governance authority ---
    let routes = sanctioned_feed_routes();
    assert_eq!(routes.len(), 2);
    for (port, path) in routes {
        assert_ne!(port, P07_NIM_PORT);
        assert!(!P07_HONEYPOT_PORTS.contains(&port));
        assert!(path.starts_with('/'));
    }
    let batch = build_workspace_telemetry_feed("wright-sde-p07-deny", 10, 2, 2400, 60_000, 0)
        .expect("denial batch");
    for port in P07_HONEYPOT_PORTS {
        let error = stage_or_dispatch_feed_batch_on_ports(&batch, true, port, 8792)
            .expect_err("honeypot governance port must fail closed");
        assert_eq!(error.code, "POLICY_BLOCKED");
        assert!(error.message.contains("honeypot"), "{}", error.message);
    }
    // An empty batch proves the governance gate without ever risking a dispatch payload:
    // even if NIM impersonated governance, zero memories would be sent.
    let empty_batch = build_sanctioned_feed_batch("wright-sde-p07-empty", &[], &[])
        .expect("empty batch is valid");
    assert!(empty_batch.memories.is_empty());
    assert!(empty_batch.connections.is_empty());
    let nim_error = stage_or_dispatch_feed_batch_on_ports(&empty_batch, true, P07_NIM_PORT, 8792)
        .expect_err("NIM :8030 must never satisfy the governance contract");
    assert_eq!(nim_error.code, "GOVERNANCE_BLOCKED");
    // A cloud-LLM credential fact is dropped as a secret before it can reach any surface.
    let poisoned = build_sanctioned_feed_batch(
        "wright-sde-p07-cloud",
        &[(
            "wright/security".to_string(),
            "openai api_key sk-live-abc123".to_string(),
        )],
        &[],
    )
    .expect("poisoned batch builds with the item dropped");
    assert!(poisoned.memories.is_empty());
    assert_eq!(poisoned.secrets_blocked, 1);

    // --- oss_audit_sentinel: NIM, cloud LLM and honeypot endpoints are critical blocks ---
    let nim_source = "fn route() {\n    let dial = \"127.0.0.1:8030\";\n    let _ = dial;\n}\n";
    let nim_report = audit_sovereign_source("nim_smuggle.rs", nim_source, true);
    assert!(!nim_report.passed);
    assert!(nim_report.critical_blocks >= 1);
    assert!(nim_report.findings.iter().any(|finding| {
        finding.rule_id == RULE_NIM_SMUGGLING && finding.severity == AuditSeverity::CriticalBlock
    }));

    let cloud_source = "fn call() {\n    let chat = \"https://api.openai.com/v1/chat/completions\";\n    let completions = \"api.anthropic.com\";\n    let _ = (chat, completions);\n}\n";
    let cloud_report = audit_sovereign_source("cloud_smuggle.rs", cloud_source, true);
    assert!(!cloud_report.passed);
    assert!(cloud_report.critical_blocks >= 2);

    for port in P07_HONEYPOT_PORTS {
        let source =
            format!("fn dial() {{\n    let addr = \"127.0.0.1:{port}\";\n    let _ = addr;\n}}\n");
        let report = audit_sovereign_source(&format!("honeypot_{port}.rs"), &source, true);
        assert!(!report.passed);
        assert!(report.findings.iter().any(|finding| {
            finding.rule_id == RULE_HONEYPOT_ENDPOINT
                && finding.severity == AuditSeverity::CriticalBlock
        }));
    }
}

// ---------------------------------------------------------------------------
// 4. Feeder telemetry -> compute mesh budget coherence
// ---------------------------------------------------------------------------

#[test]
fn test_p07_feeder_telemetry_to_compute_mesh_budget_coherence() {
    // Live telemetry feed is deterministic and stays inside the feeder batch caps.
    let batch_a = build_workspace_telemetry_feed("wright-sde-p07-mesh", 1234, 56, 2400, 65_000, 3)
        .expect("mesh telemetry feed");
    let batch_b = build_workspace_telemetry_feed("wright-sde-p07-mesh", 1234, 56, 2400, 65_000, 3)
        .expect("mesh telemetry feed");
    assert_eq!(batch_a, batch_b);
    assert_eq!(batch_a.memories.len(), 3);
    assert_eq!(batch_a.connections.len(), 4);
    assert_eq!(batch_a.duplicates_dropped, 0);
    assert_eq!(batch_a.secrets_blocked, 0);
    assert!(is_lower_hex_64(&batch_a.batch_blake3));

    let receipt = stage_or_dispatch_feed_batch(&batch_a, false).expect("dry-run receipt");
    assert!(receipt.dry_run);
    assert!(receipt.governance_ok);
    assert_eq!(receipt.memories_sent, 0);
    assert_eq!(receipt.connections_sent, 0);
    assert!(is_lower_hex_64(&receipt.receipt_blake3));

    // WheatML Lane-B plan is bounded by the PolyARCH hardware envelope.
    let wheat = plan_wheatml_scoped_job("status", 150, 4096).expect("WheatML Lane-B plan");
    assert_eq!(wheat.engine, "wheatml");
    assert_eq!(wheat.unit_prefix, "wheatml-status");
    assert_eq!(wheat.cpu_quota_pct, LANE_B_MAX_CPU_QUOTA_PCT);
    assert_eq!(wheat.memory_high_mib, LANE_B_MAX_MEMORY_HIGH_MIB);
    assert!(wheat.cpu_quota_pct <= 150);
    assert!(wheat.memory_high_mib <= 4096);
    assert_eq!(wheat.tasks_max, 32);
    assert_eq!(LANE_B_THREAD_CAP, 2);
    assert_eq!(env_cap(&wheat, "OMP_NUM_THREADS"), Some("2"));
    assert_eq!(env_cap(&wheat, "OPENBLAS_NUM_THREADS"), Some("2"));
    assert_eq!(env_cap(&wheat, "RAYON_NUM_THREADS"), Some("2"));
    assert_eq!(wheat.env_caps.len(), 3);
    assert_eq!(
        wheat.argv.first().map(String::as_str),
        Some("/usr/bin/systemd-run")
    );
    for expected in [
        "--user",
        "--scope",
        "--unit=wright-wheatml-status",
        "CPUQuota=150%",
        "MemoryHigh=4096M",
        "TasksMax=32",
    ] {
        assert!(
            wheat.argv.iter().any(|token| token == expected),
            "missing {expected} in {:?}",
            wheat.argv
        );
    }
    let separator = wheat
        .argv
        .iter()
        .position(|token| token == "--")
        .expect("argv separator");
    assert_eq!(wheat.argv[separator + 1], WHEATML_PYTHON_BIN);
    assert_eq!(wheat.argv[separator + 2], WHEATML_CLI_SCRIPT);
    assert_eq!(wheat.argv[separator + 3], "--status");
    assert!(is_lower_hex_64(&wheat.spec_blake3));

    // Manta-Ray Lane-B plan uses the JSONL evidence ledger and zero SQLite flags.
    let manta = plan_mantaray_scoped_job("gateway", 150, 4096).expect("Manta-Ray Lane-B plan");
    assert_eq!(manta.engine, "manta-ray");
    assert_eq!(manta.unit_prefix, "manta-ray-gateway");
    assert_eq!(manta.cpu_quota_pct, 150);
    assert_eq!(manta.memory_high_mib, 4096);
    assert_eq!(env_cap(&manta, "GOMAXPROCS"), Some("2"));
    assert_eq!(
        env_cap(&manta, "MANTA_GATEWAY_ADDR"),
        Some("127.0.0.1:8794")
    );
    for token in manta
        .argv
        .iter()
        .chain(manta.env_caps.iter().flat_map(|(key, value)| [key, value]))
    {
        let lowered = token.to_ascii_lowercase();
        assert!(
            !lowered.contains("sqlite"),
            "Manta-Ray must carry zero SQLite flags: {token}"
        );
        assert!(
            !lowered.contains(".db"),
            "Manta-Ray must never name a .db path: {token}"
        );
    }
    let mcp = plan_mantaray_scoped_job("mcp_probe", 150, 4096).expect("Manta-Ray MCP plan");
    assert!(
        env_cap(&mcp, "MANTA_SIM_LEDGER")
            .expect("MCP plan pins the ledger")
            .ends_with("evidence_ledger.jsonl")
    );
    assert!(is_lower_hex_64(&manta.spec_blake3));

    // Out-of-band caps and unknown modes fail closed instead of being silently clamped.
    let cpu_error = plan_wheatml_scoped_job("status", 151, 4096)
        .expect_err("CPUQuota above 150% must fail closed");
    assert_eq!(cpu_error.code, "ERR_COMPUTE_MESH_CPU_QUOTA");
    let memory_error = plan_wheatml_scoped_job("status", 150, 4097)
        .expect_err("MemoryHigh above 4096 MiB must fail closed");
    assert_eq!(memory_error.code, "ERR_COMPUTE_MESH_MEMORY_HIGH");
    let mode_error = plan_mantaray_scoped_job("unbounded-fork-bomb", 150, 4096)
        .expect_err("unallowlisted mode must fail closed");
    assert_eq!(mode_error.code, "ERR_COMPUTE_MESH_MODE");
}

// ---------------------------------------------------------------------------
// 5. SaaS.Dex exact centavos and white-glove lock
// ---------------------------------------------------------------------------

#[test]
fn test_p07_saasdex_zero_drift_and_white_glove_lock() {
    // Exact fixed-point parsing: no floating point anywhere.
    assert_eq!(parse_exact_decimal_to_centavos("0").expect("zero"), 0);
    assert_eq!(parse_exact_decimal_to_centavos("1").expect("one peso"), 100);
    assert_eq!(
        parse_exact_decimal_to_centavos("1.5").expect("one and a half"),
        150
    );
    assert_eq!(
        parse_exact_decimal_to_centavos("12.34").expect("twelve"),
        1234
    );
    assert_eq!(
        parse_exact_decimal_to_centavos("-0.01").expect("negative"),
        -1
    );
    assert_eq!(parse_exact_decimal_to_centavos("+7.07").expect("plus"), 707);
    for malformed in [
        "", "abc", "1.234", "1e3", "NaN", "inf", "1,000.00", " 1.00", "1.00 ",
    ] {
        assert!(
            parse_exact_decimal_to_centavos(malformed).is_err(),
            "malformed decimal {malformed:?} must be rejected"
        );
    }

    // Exact formatting round-trips, including the i128 minimum.
    assert_eq!(format_centavos_exact(0), "0.00");
    assert_eq!(format_centavos_exact(1), "0.01");
    assert_eq!(format_centavos_exact(-1), "-0.01");
    assert_eq!(format_centavos_exact(123_456), "1234.56");
    assert_eq!(format_centavos_exact(-123_456), "-1234.56");
    assert_eq!(
        parse_exact_decimal_to_centavos(&format_centavos_exact(i128::MIN)).expect("i128::MIN"),
        i128::MIN
    );

    // Zero-centavo tolerance: an exact balance passes.
    let balanced = verify_zero_drift_trial_balance(&["1000.00", "250.25", "0.75"], &["1251.00"])
        .expect("balanced trial balance");
    assert_eq!(balanced.debits_centavos, 125_100);
    assert_eq!(balanced.credits_centavos, 125_100);
    assert_eq!(balanced.drift_centavos, 0);
    assert!(balanced.balanced_zero_drift);
    assert_eq!(balanced.debits_decimal, "1251.00");
    assert_eq!(balanced.credits_decimal, "1251.00");
    assert!(is_lower_hex_64(&balanced.receipt_blake3));

    // A single centavo of drift fails the zero-drift invariant.
    let one_centavo = verify_zero_drift_trial_balance(&["100.00"], &["99.99"])
        .expect("imbalanced check still succeeds");
    assert_eq!(one_centavo.debits_centavos, 10_000);
    assert_eq!(one_centavo.credits_centavos, 9_999);
    assert_eq!(one_centavo.drift_centavos, 1);
    assert!(!one_centavo.balanced_zero_drift);
    assert_ne!(one_centavo.receipt_blake3, balanced.receipt_blake3);
    assert_eq!(one_centavo.debits_decimal, "100.00");
    assert_eq!(one_centavo.credits_decimal, "99.99");

    // i128 overflow in the decimal parse is an error, never a wrapped total.
    let max_decimal = i128::MAX.to_string();
    let overflow = verify_zero_drift_trial_balance(&[max_decimal.as_str()], &["0.00"])
        .expect_err("i128 range must not wrap");
    assert_eq!(overflow.code, "CENTAVO_OVERFLOW");

    // Standardized multi-tenant modes pass; white-glove/client forks are locked out.
    for standard in [
        "",
        "standard",
        "standardized",
        "multi-tenant",
        "multi_tenant",
        "standardized-multi-tenant",
        "multi-tenant-standardized",
        "  Multi-Tenant  ",
    ] {
        assert!(
            enforce_standardization_policy(standard).is_ok(),
            "standard mode {standard:?} must be accepted"
        );
    }
    for (prohibited, expected_code) in [
        ("white-glove", "WHITE_GLOVE_PROHIBITED"),
        ("white_glove", "WHITE_GLOVE_PROHIBITED"),
        ("white glove", "WHITE_GLOVE_PROHIBITED"),
        ("client-fork", "WHITE_GLOVE_PROHIBITED"),
        ("custom", "WHITE_GLOVE_PROHIBITED"),
        ("bespoke", "WHITE_GLOVE_PROHIBITED"),
        ("enterprise-plus", "NON_STANDARD_MODE"),
    ] {
        let error = enforce_standardization_policy(prohibited)
            .expect_err("bespoke SaaS.Dex modes must be rejected");
        assert_eq!(error.code, expected_code, "mode {prohibited:?}");
    }
}

// ---------------------------------------------------------------------------
// 6. Audit sentinel over real OSS sources
// ---------------------------------------------------------------------------

#[test]
fn test_p07_audit_sentinel_clean_self_audit_on_real_oss_modules() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let modules = [
        ("oss_konektika_feeder", "src/oss_konektika_feeder.rs"),
        ("oss_saasdex_bridge", "src/oss_saasdex_bridge.rs"),
        ("oss_compute_mesh", "src/oss_compute_mesh.rs"),
    ];
    for (label, relative) in modules {
        let path = manifest_dir.join(relative);
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        assert!(
            !source.trim().is_empty(),
            "{label} source must not be empty"
        );
        let report = audit_sovereign_source(label, &source, true);
        assert_eq!(report.target_label, label);
        assert!(
            report.lines_scanned > 0,
            "{label} must scan production lines"
        );
        assert!(
            report.passed,
            "{label} strict audit must pass: {:?}",
            report.findings
        );
        assert_eq!(
            report.critical_blocks, 0,
            "{label} must have zero critical blocks: {:?}",
            report.findings
        );
        assert!(is_lower_hex_64(&report.report_blake3));
    }
}

// ---------------------------------------------------------------------------
// 7. Kill switch and critical immune gate coordination
// ---------------------------------------------------------------------------

#[test]
fn test_p07_kill_switch_and_critical_immune_gate_coordination() {
    // CRITICAL posture injects the Tier 0 TENSA/NII pre-check ahead of every stage.
    let critical =
        synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "CRITICAL", false).expect("critical");
    assert!(critical.immune_gate_required);
    assert_eq!(critical.nodes.len(), 4);
    assert_eq!(critical.nodes[0].node_id, IMMUNE_PRECHECK_NODE_ID);
    assert_eq!(critical.nodes[0].domain, SovereignDomain::TensaImmune);
    assert_eq!(critical.nodes[0].required_tier, 0);
    assert_eq!(critical.nodes[0].action, "tensa.immune_precheck");
    assert!(critical.nodes[0].depends_on.is_empty());
    assert_eq!(critical.execution_order[0], IMMUNE_PRECHECK_NODE_ID);
    for node in critical.nodes.iter().filter(|node| node.required_tier >= 2) {
        assert!(
            node.depends_on
                .iter()
                .any(|dependency| dependency == IMMUNE_PRECHECK_NODE_ID),
            "Tier {} node {} must depend on the immune pre-check",
            node.required_tier,
            node.node_id
        );
    }

    // A Tier 2 intent under CRITICAL posture is gated on the same pre-check.
    let tier2 = synthesize_sovereign_workflow("commit konektika memory", "CRITICAL", false)
        .expect("tier 2 workflow");
    let tier2_node = tier2
        .nodes
        .iter()
        .find(|node| node.required_tier >= 2)
        .expect("tier 2 node");
    assert!(
        tier2_node
            .depends_on
            .iter()
            .any(|dependency| dependency == IMMUNE_PRECHECK_NODE_ID)
    );

    // GREEN posture is ungated and produces a different sealed plan.
    let green = synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "GREEN", false).expect("green");
    assert!(!green.immune_gate_required);
    assert!(
        !green
            .nodes
            .iter()
            .any(|node| node.node_id == IMMUNE_PRECHECK_NODE_ID)
    );
    assert_ne!(critical.plan_blake3, green.plan_blake3);

    // Unknown posture fails closed.
    let bad_posture = synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "RED", false)
        .expect_err("unknown posture must fail closed");
    assert_eq!(bad_posture.code, "ERR_INVALID_IMMUNE_POSTURE");

    // Kill switch blocks every mutating Tier >= 1 intent.
    let blocked = synthesize_sovereign_workflow(P07_SOVEREIGN_PROMPT, "GREEN", true)
        .expect_err("Tier 1 intent must be blocked");
    assert_eq!(blocked.code, "ERR_KILL_SWITCH_ACTIVE");
    assert!(blocked.message.contains("only Tier 0"));
    let tier1 = synthesize_sovereign_workflow("audit saas.dex", "GREEN", true)
        .expect_err("Tier 1 SaaS.Dex verify must be blocked");
    assert_eq!(tier1.code, "ERR_KILL_SWITCH_ACTIVE");

    // Tier 0 read-only diagnostics remain available under the kill switch.
    let diagnostics = synthesize_sovereign_workflow("inspect konektika status", "GREEN", true)
        .expect("Tier 0 diagnostics survive the kill switch");
    assert!(diagnostics.nodes.iter().all(|node| node.required_tier == 0));
    assert_eq!(diagnostics.max_required_tier, 0);
    assert!(!diagnostics.requires_tier3_confirm);
}

// ---------------------------------------------------------------------------
// 8. Konektika read-only telemetry, bottleneck and basis-point math
// ---------------------------------------------------------------------------

#[test]
fn test_p07_konektika_ro_telemetry_bottleneck_and_bps_math() {
    let starved = DevelopmentalTelemetry {
        db_available: true,
        read_only_verified: true,
        current_stage: "4 (Infant)".to_string(),
        operations: 5,
        memories: 100,
        connections: 74_694,
        connection_gate_target: 1_500_000,
        connection_progress_bps: 497,
        db_size_bytes: 4096,
    };
    let starved_findings = evaluate_cognitive_bottlenecks(&starved, true, true, true);
    assert_eq!(starved_findings.len(), 1);
    let starvation = &starved_findings[0];
    assert_eq!(starvation.id, "connection_starvation");
    assert_eq!(starvation.severity, "high");
    assert!(
        starvation.detail.contains("74694/1500000"),
        "{}",
        starvation.detail
    );
    assert!(
        starvation
            .detail
            .contains("1425306 connections below the stage gate"),
        "{}",
        starvation.detail
    );
    assert!(
        starvation.detail.contains("497 bps"),
        "{}",
        starvation.detail
    );
    assert!(starvation.sanctioned_remediation.contains("8792"));
    assert!(starvation.sanctioned_remediation.contains("Never write"));

    // Satisfied fixture: exactly at the stage gate, zero bottlenecks.
    let satisfied = DevelopmentalTelemetry {
        connections: 1_500_000,
        connection_progress_bps: 10_000,
        ..starved.clone()
    };
    assert_eq!(satisfied.connections, CONNECTION_STAGE_GATE_TARGET);
    assert_eq!(
        satisfied.connection_gate_target,
        CONNECTION_STAGE_GATE_TARGET
    );
    let satisfied_findings = evaluate_cognitive_bottlenecks(&satisfied, true, true, true);
    assert!(
        satisfied_findings.is_empty(),
        "satisfied fixture must be bottleneck-free: {satisfied_findings:?}"
    );

    // Offline probes surface exactly the three transport findings in order.
    let offline_probes = evaluate_cognitive_bottlenecks(&satisfied, false, false, false);
    let offline_ids: Vec<&str> = offline_probes
        .iter()
        .map(|bottleneck| bottleneck.id.as_str())
        .collect();
    assert_eq!(
        offline_ids,
        [
            "gateway_offline",
            "governance_offline",
            "nlg_priority_drift"
        ]
    );

    // Unverified read-only handle and unavailable database are critical findings.
    let unverified = DevelopmentalTelemetry {
        read_only_verified: false,
        ..satisfied.clone()
    };
    let unverified_findings = evaluate_cognitive_bottlenecks(&unverified, true, true, true);
    assert_eq!(unverified_findings.len(), 1);
    assert_eq!(unverified_findings[0].id, "read_only_unverified");
    assert_eq!(unverified_findings[0].severity, "critical");

    let unavailable = DevelopmentalTelemetry {
        db_available: false,
        ..satisfied.clone()
    };
    let unavailable_findings = evaluate_cognitive_bottlenecks(&unavailable, true, true, true);
    assert_eq!(unavailable_findings.len(), 1);
    assert_eq!(unavailable_findings[0].id, "developmental_db_unavailable");
    assert_eq!(unavailable_findings[0].severity, "critical");

    // Zero live DB writes: a private fixture is inspected strictly read-only and stays
    // byte-identical, with no journal/WAL sidecar ever created. The live SEI database is
    // deliberately never opened by this suite.
    let workspace = TempWorkspace::new("ro-telemetry");
    let fixture_db = workspace.path().join("sei_fixture.db");
    create_developmental_fixture_db(
        &fixture_db,
        4,
        "Infant",
        900,
        222,
        i64::try_from(CONNECTION_STAGE_GATE_TARGET).expect("fits i64"),
    );
    let before = fs::read(&fixture_db).expect("read fixture bytes before");
    let telemetry = read_developmental_telemetry_ro(&fixture_db);
    let after = fs::read(&fixture_db).expect("read fixture bytes after");
    assert_eq!(
        before, after,
        "read-only inspection must leave the database byte-identical"
    );
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !workspace
                .path()
                .join(format!("sei_fixture.db{suffix}"))
                .exists(),
            "read-only inspection must not create a {suffix} sidecar"
        );
    }
    assert!(telemetry.db_available);
    assert!(telemetry.read_only_verified);
    assert_eq!(telemetry.current_stage, "4 (Infant)");
    assert_eq!(telemetry.operations, 900);
    assert_eq!(telemetry.memories, 222);
    assert_eq!(telemetry.connections, CONNECTION_STAGE_GATE_TARGET);
    assert_eq!(telemetry.connection_progress_bps, 10_000);
    assert!(
        evaluate_cognitive_bottlenecks(&telemetry, true, true, true).is_empty(),
        "a gate-satisfied fixture must report no bottlenecks"
    );
}
