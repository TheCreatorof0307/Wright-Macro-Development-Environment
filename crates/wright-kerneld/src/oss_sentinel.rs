//! Never-Sleeping Security & Active Resource Sentinel (OSS v5.0).
//!
//! Pure, deterministic evaluator that fuses the Ring 0/1 security posture of the
//! Wright MDE Super System with the active resource envelope of the host. It is
//! called from the supervisor on every tick and must therefore be:
//!
//! - **Total:** every input combination yields a [`SentinelSnapshot`]; nothing panics.
//! - **Non-disruptive:** [`SentinelSnapshot::lane_a_protected`] is always `true`, so
//!   active workspaces and PTYs are never interrupted by background work.
//! - **Air-gapped by default:** [`SentinelInputs::allow_loopback_probe`] defaults to
//!   `false`; with it unset the sentinel opens zero sockets. When a workspace root is
//!   supplied, substrate observation is delegated to the strictly read-only
//!   [`crate::oss_telemetry_bridge`], whose honeypot denylist and bounded loopback
//!   policy remain in force.
//! - **Deterministic:** [`SentinelSnapshot::snapshot_blake3`] is a BLAKE3 digest over
//!   the posture, both scores, the alerts and the mitigations only. The volatile
//!   `captured_epoch_ms` is deliberately excluded, so identical state inputs produce
//!   a bit-identical digest.

use crate::oss_telemetry_bridge::{
    OSS_CANONICAL_SUBSTRATES, OSS_STATUS_ONLINE, capture_oss_telemetry_snapshot,
};
use crate::vcs::blake3_hex;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Domain separator for the deterministic sentinel snapshot digest.
const SENTINEL_FRAME_DOMAIN: &[u8] = b"wright-oss-sentinel-snapshot-v1";

/// Package temperature that triggers the thermal clamp (84.000 degrees Celsius).
const THERMAL_CLAMP_C_MILLI: i32 = 84_000;
/// Thermal ramp rate that triggers the thermal clamp (1.500 degrees Celsius/second).
const THERMAL_RAMP_MILLI_PER_SEC: i32 = 1_500;
/// Available host memory percentage below which memory pressure is declared.
const MEMORY_PRESSURE_PCT: u8 = 20;
/// Policy denials that indicate a burst requiring containment review.
const POLICY_BURST_THRESHOLD: u64 = 5;

const POSTURE_NOMINAL: &str = "SOVEREIGN_NOMINAL";
const POSTURE_GUARD: &str = "ADAPTIVE_GUARD";
const POSTURE_SECURITY_ALERT: &str = "SECURITY_ALERT";
const POSTURE_HALT: &str = "SOVEREIGNTY_HALT";

const KINEMATIC_REBALANCE: &str = "compute.rebalance_resources";
const KINEMATIC_SWEEP: &str = "security.sentinel_sweep";
const KINEMATIC_KILLSWITCH: &str = "security.killswitch_engage";

const THERMAL_MITIGATION: &str =
    "Background Lane B clamped to -j 1; Active Workspace Lane A pinned at full priority";
const MEMORY_MITIGATION: &str = "Idle cache trim armed; active buffers preserved";

/// Inputs sampled by the supervisor for one sentinel evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelInputs {
    /// Workspace root inspected read-only for operational substrate telemetry.
    /// An empty root skips probing entirely and reports the air-gap posture.
    pub workspace_root: String,
    /// Package temperature in milli-degrees Celsius.
    pub thermal_c_milli: i32,
    /// Package temperature ramp in milli-degrees Celsius per second.
    pub thermal_dt_milli_per_sec: i32,
    /// Available host memory percentage (`0..=100`).
    pub host_mem_avail_pct: u8,
    /// Shared-memory CRC/MAC frame integrity rejections observed so far.
    pub shm_crc_errors: u64,
    /// Cumulative policy-denial count across sessions.
    pub policy_blocked_total: u64,
    /// Whether the Ring 0 audit hash chain verified end to end.
    pub audit_chain_valid: bool,
    /// Whether the post-quantum trust authority self-check succeeded.
    pub pq_authority_verified: bool,
    /// Whether the human sovereignty kill-switch is engaged.
    pub kill_switch_active: bool,
    /// Whether autonomous agents are enabled by policy.
    pub agents_enabled: bool,
    /// Background jobs currently queued or running.
    pub active_background_jobs: u32,
    /// Whether bounded read-only loopback probing is permitted. Defaults to
    /// `false` so air-gap operation opens zero sockets.
    pub allow_loopback_probe: bool,
}

impl Default for SentinelInputs {
    fn default() -> Self {
        Self {
            workspace_root: String::new(),
            thermal_c_milli: 0,
            thermal_dt_milli_per_sec: 0,
            host_mem_avail_pct: 100,
            shm_crc_errors: 0,
            policy_blocked_total: 0,
            audit_chain_valid: true,
            pq_authority_verified: true,
            kill_switch_active: false,
            agents_enabled: true,
            active_background_jobs: 0,
            allow_loopback_probe: false,
        }
    }
}

/// One actionable sentinel finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelAlert {
    /// `"INFO"`, `"WARN"` or `"CRITICAL"`.
    pub severity: String,
    /// Stable machine-readable code, e.g. `"THERMAL_CLAMP"`.
    pub code: String,
    /// Human-readable explanation of the finding.
    pub message: String,
    /// Kinematic action recommended to the control plane.
    pub recommended_kinematic: String,
}

/// Immutable result of one sentinel evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelSnapshot {
    /// `"SOVEREIGN_NOMINAL"`, `"ADAPTIVE_GUARD"`, `"SECURITY_ALERT"` or
    /// `"SOVEREIGNTY_HALT"`.
    pub posture: String,
    /// Security posture score in `0..=100`.
    pub security_score: u8,
    /// Resource efficiency score in `0..=100`.
    pub resource_efficiency_score: u8,
    /// Always `true`: active workspaces and PTYs are never interrupted.
    pub lane_a_protected: bool,
    /// Background concurrency cap: `2` normally, `1` under thermal or memory
    /// pressure.
    pub lane_b_concurrency_cap: u8,
    /// Whether substrate observation ran in air-gap mode (zero sockets).
    pub airgap_offline: bool,
    /// Substrates reported `ONLINE`.
    pub substrate_online_count: u32,
    /// Substrates considered in this evaluation.
    pub substrate_total_count: u32,
    /// Ordered, deterministic list of findings.
    pub alerts: Vec<SentinelAlert>,
    /// Ordered, deterministic list of mitigations already applied.
    pub active_mitigations: Vec<String>,
    /// 64 lowercase hex characters: BLAKE3 over posture, scores, alerts and
    /// mitigations (never the volatile timestamp).
    pub snapshot_blake3: String,
    /// Capture time in milliseconds since the Unix epoch.
    pub captured_epoch_ms: u64,
}

fn alert(
    severity: &str,
    code: &str,
    message: impl Into<String>,
    recommended_kinematic: &str,
) -> SentinelAlert {
    SentinelAlert {
        severity: severity.to_string(),
        code: code.to_string(),
        message: message.into(),
        recommended_kinematic: recommended_kinematic.to_string(),
    }
}

/// Observes the operational substrates without ever panicking.
///
/// An empty workspace root skips probing, and any bridge policy error falls back
/// to the air-gap posture with the canonical substrate inventory and zero online.
fn observe_substrates(inputs: &SentinelInputs) -> (bool, u32, u32) {
    let canonical_total = u32::try_from(OSS_CANONICAL_SUBSTRATES.len()).unwrap_or(u32::MAX);
    if inputs.workspace_root.trim().is_empty() {
        return (true, 0, canonical_total);
    }
    match capture_oss_telemetry_snapshot(
        Path::new(&inputs.workspace_root),
        inputs.allow_loopback_probe,
    ) {
        Ok(bridge) => {
            let total = u32::try_from(bridge.substrates.len()).unwrap_or(u32::MAX);
            let online = u32::try_from(
                bridge
                    .substrates
                    .iter()
                    .filter(|substrate| substrate.status == OSS_STATUS_ONLINE)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            (bridge.airgap_offline, online, total)
        }
        Err(_) => (true, 0, canonical_total),
    }
}

/// Evaluates the security and active-resource sentinel for one tick.
///
/// This is a pure function of `inputs` apart from the read-only substrate probe
/// and the capture timestamp. It never panics and always protects Lane A.
pub fn evaluate_sentinel(inputs: &SentinelInputs) -> SentinelSnapshot {
    let mut alerts: Vec<SentinelAlert> = Vec::new();
    let mut mitigations: Vec<String> = Vec::new();

    let mut security_score: u8 = 100;
    let mut security_critical = false;

    if !inputs.audit_chain_valid {
        security_score = security_score.saturating_sub(50);
        security_critical = true;
        alerts.push(alert(
            "CRITICAL",
            "AUDIT_CHAIN_BROKEN",
            "Audit hash chain failed verification; evidence integrity cannot be trusted",
            KINEMATIC_SWEEP,
        ));
    }

    if inputs.shm_crc_errors > 0 {
        security_score = security_score.saturating_sub(25);
        security_critical = true;
        alerts.push(alert(
            "CRITICAL",
            "SHM_CRC_ANOMALY",
            format!(
                "Shared-memory integrity rejected {} CRC/MAC frame(s)",
                inputs.shm_crc_errors
            ),
            KINEMATIC_SWEEP,
        ));
    }

    if !inputs.pq_authority_verified {
        security_score = security_score.saturating_sub(20);
        alerts.push(alert(
            "WARN",
            "PQ_DEGRADED",
            "Post-quantum trust authority self-check failed; sealed mutations require re-verification",
            KINEMATIC_SWEEP,
        ));
    }

    if inputs.policy_blocked_total >= POLICY_BURST_THRESHOLD {
        alerts.push(alert(
            "WARN",
            "POLICY_BURST",
            format!(
                "Policy denials reached the containment-review threshold ({} >= {})",
                inputs.policy_blocked_total, POLICY_BURST_THRESHOLD
            ),
            KINEMATIC_SWEEP,
        ));
    }

    if inputs.kill_switch_active {
        alerts.push(alert(
            "CRITICAL",
            "KILL_SWITCH_ENGAGED",
            "Human sovereignty kill-switch is active; privileged mutations are halted",
            KINEMATIC_KILLSWITCH,
        ));
    }

    let thermal_clamped = inputs.thermal_c_milli >= THERMAL_CLAMP_C_MILLI
        || inputs.thermal_dt_milli_per_sec >= THERMAL_RAMP_MILLI_PER_SEC;
    let memory_pressure = inputs.host_mem_avail_pct < MEMORY_PRESSURE_PCT;
    let lane_b_concurrency_cap: u8 = if thermal_clamped || memory_pressure {
        1
    } else {
        2
    };

    let mut resource_efficiency_score: u8 = 100;
    if thermal_clamped {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(30);
        alerts.push(alert(
            "WARN",
            "THERMAL_CLAMP",
            format!(
                "Thermal envelope exceeded ({} mC, {} mC/s)",
                inputs.thermal_c_milli, inputs.thermal_dt_milli_per_sec
            ),
            KINEMATIC_REBALANCE,
        ));
        mitigations.push(THERMAL_MITIGATION.to_string());
    }

    if memory_pressure {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(25);
        alerts.push(alert(
            "WARN",
            "MEMORY_PRESSURE",
            format!(
                "Available host memory is {}% (< {}%)",
                inputs.host_mem_avail_pct, MEMORY_PRESSURE_PCT
            ),
            KINEMATIC_REBALANCE,
        ));
        mitigations.push(MEMORY_MITIGATION.to_string());
    }

    let posture = if inputs.kill_switch_active {
        POSTURE_HALT
    } else if security_critical {
        POSTURE_SECURITY_ALERT
    } else if alerts.is_empty() {
        POSTURE_NOMINAL
    } else {
        POSTURE_GUARD
    };

    let (airgap_offline, substrate_online_count, substrate_total_count) =
        observe_substrates(inputs);

    let mut snapshot = SentinelSnapshot {
        posture: posture.to_string(),
        security_score,
        resource_efficiency_score,
        lane_a_protected: true,
        lane_b_concurrency_cap,
        airgap_offline,
        substrate_online_count,
        substrate_total_count,
        alerts,
        active_mitigations: mitigations,
        snapshot_blake3: String::new(),
        captured_epoch_ms: epoch_ms(),
    };
    snapshot.snapshot_blake3 = compute_snapshot_blake3(&snapshot);
    snapshot
}

/// Length-prefixes one field so adjacent fields can never be ambiguous.
fn push_field(frame: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(bytes);
}

fn push_list_len(frame: &mut Vec<u8>, len: usize) {
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    frame.extend_from_slice(&len.to_le_bytes());
}

/// Deterministic BLAKE3 over posture, scores, alerts and mitigations.
///
/// `captured_epoch_ms` and the substrate observation are intentionally absent so
/// identical state inputs always produce the same digest.
fn compute_snapshot_blake3(snapshot: &SentinelSnapshot) -> String {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(SENTINEL_FRAME_DOMAIN);
    push_field(&mut frame, snapshot.posture.as_bytes());
    frame.push(snapshot.security_score);
    frame.push(snapshot.resource_efficiency_score);
    push_list_len(&mut frame, snapshot.alerts.len());
    for finding in &snapshot.alerts {
        push_field(&mut frame, finding.severity.as_bytes());
        push_field(&mut frame, finding.code.as_bytes());
        push_field(&mut frame, finding.message.as_bytes());
        push_field(&mut frame, finding.recommended_kinematic.as_bytes());
    }
    push_list_len(&mut frame, snapshot.active_mitigations.len());
    for mitigation in &snapshot.active_mitigations {
        push_field(&mut frame, mitigation.as_bytes());
    }
    blake3_hex(&frame)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn nominal_inputs() -> SentinelInputs {
        SentinelInputs {
            workspace_root: String::new(),
            thermal_c_milli: 60_000,
            thermal_dt_milli_per_sec: 0,
            host_mem_avail_pct: 60,
            shm_crc_errors: 0,
            policy_blocked_total: 0,
            audit_chain_valid: true,
            pq_authority_verified: true,
            kill_switch_active: false,
            agents_enabled: true,
            active_background_jobs: 0,
            allow_loopback_probe: false,
        }
    }

    fn temp_workspace() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "wright-oss-sentinel-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp workspace");
        root
    }

    fn has_alert(snapshot: &SentinelSnapshot, code: &str) -> bool {
        snapshot.alerts.iter().any(|alert| alert.code == code)
    }

    #[test]
    fn nominal_airgap_posture_scores_full_and_emits_no_alerts() {
        let inputs = SentinelInputs::default();
        assert!(!inputs.allow_loopback_probe, "air-gap must be the default");
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "SOVEREIGN_NOMINAL");
        assert_eq!(snapshot.security_score, 100);
        assert_eq!(snapshot.resource_efficiency_score, 100);
        assert!(snapshot.alerts.is_empty());
        assert!(snapshot.active_mitigations.is_empty());
        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.lane_b_concurrency_cap, 2);
        assert!(snapshot.airgap_offline);
        assert_eq!(snapshot.substrate_online_count, 0);
        assert_eq!(
            snapshot.substrate_total_count,
            u32::try_from(OSS_CANONICAL_SUBSTRATES.len()).unwrap_or(u32::MAX)
        );
        assert_eq!(snapshot.snapshot_blake3.len(), 64);
        assert!(
            snapshot
                .snapshot_blake3
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn broken_audit_chain_forces_security_alert() {
        let mut inputs = nominal_inputs();
        inputs.audit_chain_valid = false;
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "SECURITY_ALERT");
        assert_eq!(snapshot.security_score, 50);
        assert!(
            snapshot.alerts.iter().any(|alert| {
                alert.code == "AUDIT_CHAIN_BROKEN" && alert.severity == "CRITICAL"
            })
        );
    }

    #[test]
    fn thermal_ramp_clamps_lane_b_and_never_lane_a() {
        for (temperature, ramp) in [(84_000, 0), (60_000, 1_500)] {
            let mut inputs = nominal_inputs();
            inputs.thermal_c_milli = temperature;
            inputs.thermal_dt_milli_per_sec = ramp;
            let snapshot = evaluate_sentinel(&inputs);

            assert_eq!(snapshot.posture, "ADAPTIVE_GUARD");
            assert!(
                snapshot.lane_a_protected,
                "Lane A must never be interrupted"
            );
            assert_eq!(snapshot.lane_b_concurrency_cap, 1);
            assert!(snapshot.resource_efficiency_score < 100);
            assert!(has_alert(&snapshot, "THERMAL_CLAMP"));
            assert!(
                snapshot
                    .active_mitigations
                    .iter()
                    .any(|mitigation| mitigation == THERMAL_MITIGATION)
            );
        }
    }

    #[test]
    fn memory_pressure_clamps_and_preserves_active_buffers() {
        let mut inputs = nominal_inputs();
        inputs.host_mem_avail_pct = 19;
        let snapshot = evaluate_sentinel(&inputs);

        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.lane_b_concurrency_cap, 1);
        assert!(has_alert(&snapshot, "MEMORY_PRESSURE"));
        assert!(
            snapshot
                .active_mitigations
                .iter()
                .any(|mitigation| mitigation == MEMORY_MITIGATION)
        );
    }

    #[test]
    fn kill_switch_transitions_to_sovereignty_halt() {
        let mut inputs = nominal_inputs();
        inputs.kill_switch_active = true;
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "SOVEREIGNTY_HALT");
        assert!(
            snapshot.alerts.iter().any(|alert| {
                alert.code == "KILL_SWITCH_ENGAGED" && alert.severity == "CRITICAL"
            })
        );
        assert!(snapshot.lane_a_protected);
    }

    #[test]
    fn shm_crc_and_policy_burst_emit_alerts_and_lower_security() {
        let mut inputs = nominal_inputs();
        inputs.shm_crc_errors = 3;
        inputs.policy_blocked_total = POLICY_BURST_THRESHOLD;
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "SECURITY_ALERT");
        assert_eq!(snapshot.security_score, 75);
        assert!(has_alert(&snapshot, "SHM_CRC_ANOMALY"));
        assert!(has_alert(&snapshot, "POLICY_BURST"));
    }

    #[test]
    fn pq_degraded_is_warn_and_penalizes_twenty() {
        let mut inputs = nominal_inputs();
        inputs.pq_authority_verified = false;
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "ADAPTIVE_GUARD");
        assert_eq!(snapshot.security_score, 80);
        assert!(
            snapshot
                .alerts
                .iter()
                .any(|alert| { alert.code == "PQ_DEGRADED" && alert.severity == "WARN" })
        );
    }

    #[test]
    fn identical_inputs_yield_bit_identical_digests() {
        let inputs = nominal_inputs();
        let first = evaluate_sentinel(&inputs);
        let second = evaluate_sentinel(&inputs);

        assert_eq!(first.snapshot_blake3, second.snapshot_blake3);
        assert_eq!(first.alerts, second.alerts);
        assert_eq!(first.active_mitigations, second.active_mitigations);
    }

    #[test]
    fn airgap_bridge_integration_opens_no_sockets() {
        let root = temp_workspace();
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        inputs.allow_loopback_probe = false;
        let snapshot = evaluate_sentinel(&inputs);

        // Air-gap mode never opens a socket inside the bridge, so every canonical
        // substrate is reported blocked and none can be online.
        assert!(snapshot.airgap_offline);
        assert_eq!(snapshot.substrate_online_count, 0);
        assert_eq!(
            snapshot.substrate_total_count,
            u32::try_from(OSS_CANONICAL_SUBSTRATES.len()).unwrap_or(u32::MAX)
        );
        std::fs::remove_dir(&root).expect("remove temp workspace");
    }

    #[test]
    fn invalid_workspace_root_falls_back_to_airgap_without_panic() {
        let mut inputs = nominal_inputs();
        inputs.workspace_root = "/nonexistent/wright-oss-sentinel".to_string();
        let snapshot = evaluate_sentinel(&inputs);

        assert!(snapshot.airgap_offline);
        assert_eq!(snapshot.substrate_online_count, 0);
        assert_eq!(
            snapshot.substrate_total_count,
            u32::try_from(OSS_CANONICAL_SUBSTRATES.len()).unwrap_or(u32::MAX)
        );
        assert_eq!(snapshot.posture, "SOVEREIGN_NOMINAL");
    }
}
