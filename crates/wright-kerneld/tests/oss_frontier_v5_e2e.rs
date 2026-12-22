//! Frontier v5 end-to-end integration suite for the already-wired Phase-1/Wave-2
//! engines exported by `wright_kerneld`.
//!
//! Three self-contained tests probe the real host and the real freestanding
//! kernel instead of mocking anything:
//!
//! 1. `maia_compiler` -> `oss_fleet` -> bare-metal QEMU: compile real Maia
//!    source, prove exact host-VM parity, then deploy the raw `"MAIA"` wire
//!    image through a Tier-3 RBAC fleet session and assert the authenticated
//!    `OSS_TELEMETRY` frames, the clean debug-exit, the A/B slot state and the
//!    automatic OTA rollback on Ring-2 capability containment. A direct QEMU
//!    boot additionally captures the complete raw COM1 stream so the
//!    `OSS_MAIA_EXEC` lines emitted by `kernel/maia_runtime.c` are asserted
//!    verbatim (`OssQemuDeployOutcome::telemetry_lines` intentionally keeps only
//!    `OSS_TELEMETRY{}` frames).
//! 2. `oss_sys_governor`: real `/proc` RAM/CPU/process sampling, Lane-A
//!    protected-process refusals and a real transient cgroup v2 scope probe.
//! 3. `oss_live_fabric`: deterministic air-gapped fabric snapshot, the
//!    permanent BOUND block on Konektika identity mutators and deterministic
//!    local NLS synthesis.
//!
//! Host prerequisites (all verified present on PolyARCH): the kernel ELF
//! `/home/kira0/wright-oss/build/wright-oss.elf`, `/usr/bin/qemu-system-x86_64`
//! and a live systemd user session for `systemd-run --user --scope`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wright_kerneld::maia_compiler::{
    MAIA_HEADER_BYTES, MAIA_MAGIC, MAIA_MAX_STEPS, compile_maia_source, simulate_maia_bytecode,
};
use wright_kerneld::oss_fleet::{
    OssFleetManager, OssTargetKind, WROS_CAP_UNPRIV_DEFAULT, WROS_FLAG_PQ_PREVERIFIED,
    initialize_fleet_store,
};
use wright_kerneld::oss_wros_v2::pack_wros_v2_dev_signed_via_intake;
use wright_kerneld::oss_live_fabric::{
    capture_live_ecosystem_fabric, invoke_bound_local_tool, synthesize_live_nls,
};
use wright_kerneld::oss_sys_governor::{
    capture_live_sys_telemetry, enforce_background_throttle, run_cgroup_scoped_probe,
};
use wright_kerneld::rbac::RbacBroker;

/// Real freestanding Wright OSS kernel ELF built by the kernel repository.
const WRIGHT_OSS_ELF: &str = "/home/kira0/wright-oss/build/wright-oss.elf";
/// QEMU system emulator used by the fleet deployment path.
const QEMU_BIN: &str = "/usr/bin/qemu-system-x86_64";
/// Hard wall-clock bound for one direct QEMU boot (mirrors the fleet deploy bound).
const QEMU_BOOT_TIMEOUT: Duration = Duration::from_secs(10);
/// Capability-granted payload: telemetry (cap 0) is inside the 0x07 default mask.
const GOOD_MAIA_SOURCE: &str =
    "require cap telemetry; let a = 21; let b = 2; emit a * b; log \"MAIA_E2E_OK\"; halt";
/// Ring-2 capability drill: cap 31 is never granted, so the VM must contain it.
const DENIED_MAIA_SOURCE: &str = "require cap 31; emit 999; halt";

/// RAII temporary workspace rooted strictly under `/tmp/wright-oss-frontier-e2e-*`.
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
            "wright-oss-frontier-e2e-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .expect("create isolated frontier E2E temp workspace");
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

/// QEMU `isa-debug-exit` encodes the guest code as `(code << 1) | 1`; anything
/// else is an abnormal termination and never decodes to success.
fn decode_isa_debug_exit(raw: Option<i32>) -> i32 {
    match raw {
        Some(code) if code > 0 && (code & 1) == 1 => (code - 1) >> 1,
        _ => -1,
    }
}

/// Bounded tail of a raw COM1 capture, used only to keep panic messages readable.
fn com1_tail(text: &str) -> String {
    const TAIL_BYTES: usize = 2000;
    let mut start = text.len().saturating_sub(TAIL_BYTES);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

/// Returns the first raw COM1 line containing `marker`, with the full tail in the
/// panic message when it is absent.
fn com1_line(text: &str, marker: &str) -> String {
    text.lines()
        .find(|line| line.contains(marker))
        .unwrap_or_else(|| {
            panic!(
                "COM1 stream is missing {marker:?}; raw tail:\n{}",
                com1_tail(text)
            )
        })
        .to_string()
}

/// Returns the single `OSS_TELEMETRY{"event":"<event>",...}` frame from a raw
/// COM1 capture.
fn telemetry_frame(text: &str, event: &str) -> String {
    let needle = format!("\"event\":\"{event}\"");
    text.lines()
        .find(|line| line.contains("OSS_TELEMETRY{") && line.contains(&needle))
        .unwrap_or_else(|| {
            panic!(
                "COM1 stream is missing the OSS_TELEMETRY {event} frame; raw tail:\n{}",
                com1_tail(text)
            )
        })
        .to_string()
}

/// Boots one hand-packed WROS initrd directly on QEMU and returns
/// `(decoded isa-debug-exit code, complete raw COM1 text)`.
///
/// This mirrors the exact QEMU invocation of `OssFleetManager` while retaining
/// the whole serial stream, which is the only surface where the kernel's
/// `OSS_MAIA_EXEC` lines are observable.
fn boot_wros_on_qemu(ws: &TempWorkspace, wros: &[u8], tag: &str) -> (i32, String) {
    let initrd = ws.path().join(format!("{tag}.wros"));
    fs::write(&initrd, wros).expect("write WROS initrd for direct COM1 capture");
    let initrd_arg = initrd.to_string_lossy().into_owned();
    let mut child = Command::new(QEMU_BIN)
        .args([
            "-kernel",
            WRIGHT_OSS_ELF,
            "-initrd",
            initrd_arg.as_str(),
            "-display",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-m",
            "64M",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn qemu-system-x86_64 for direct COM1 capture");
    let mut stdout = child.stdout.take().expect("qemu stdout pipe");
    // Drain continuously so a full pipe can never deadlock the guest.
    let reader = std::thread::spawn(move || {
        let mut raw = Vec::new();
        let _ = stdout.read_to_end(&mut raw);
        raw
    });
    let deadline = Instant::now() + QEMU_BOOT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("direct QEMU boot '{tag}' exceeded its 10s deadline");
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("waiting on direct QEMU boot '{tag}' failed: {err}");
            }
        }
    };
    let raw = reader.join().unwrap_or_default();
    (
        decode_isa_debug_exit(status.code()),
        String::from_utf8_lossy(&raw).into_owned(),
    )
}

#[test]
fn test_frontier_e2e_maia_compile_simulate_and_baremetal_qemu_deploy() {
    // ---- 1. Real Maia source compiles into the frozen "MAIA" v1 wire image. ----
    let good = compile_maia_source(GOOD_MAIA_SOURCE).expect("compile good Maia source");
    assert!(good.bytecode.len() > MAIA_HEADER_BYTES);
    assert_eq!(&good.bytecode[..4], &MAIA_MAGIC.to_le_bytes());
    assert_eq!(good.required_caps_mask, 1); // OSS_CAP_TELEMETRY_TX (bit 0)
    assert_eq!(good.variable_slots.len(), 2);
    assert!(
        good.disassembly
            .iter()
            .any(|line| line.contains("CAP_CHECK cap=0"))
    );
    assert!(is_lower_hex_64(&good.bytecode_blake3));

    // ---- 2. Host verification VM parity: 21 * 2 = 42, clean halt, no faults. ----
    let host = simulate_maia_bytecode(&good.bytecode, WROS_CAP_UNPRIV_DEFAULT, MAIA_MAX_STEPS)
        .expect("simulate good Maia bytecode");
    assert_eq!(host.last_value, 42);
    assert!(host.halted);
    assert!(!host.contained);
    assert_eq!(host.faults, 0);
    assert_eq!(host.emitted_values, vec![42]);
    assert_eq!(host.log_lines.len(), 1);
    assert!(host.log_lines[0].contains("val 42"));

    // ---- 3. Denied-cap drill: Ring-2 containment, never a kernel fault. ----
    let denied = compile_maia_source(DENIED_MAIA_SOURCE).expect("compile denied-cap Maia drill");
    assert_eq!(denied.required_caps_mask, 1u32 << 31);
    let host_denied =
        simulate_maia_bytecode(&denied.bytecode, WROS_CAP_UNPRIV_DEFAULT, MAIA_MAX_STEPS)
            .expect("simulate denied-cap Maia drill");
    assert!(host_denied.halted);
    assert!(host_denied.contained);
    assert_eq!(host_denied.faults, 1);
    assert_eq!(host_denied.caps_requested, 1u32 << 31);

    // ---- 4. Tier-3 RBAC fleet registration of the real bare-metal ELF. ----
    let ws = TempWorkspace::new("maia-baremetal");
    initialize_fleet_store(ws.path()).expect("provision OSS fleet store");
    let broker = RbacBroker::new();
    let t3_operator = broker
        .open_session("u17-operator", "HumanOperator", 3, "frontier-v5-e2e", false)
        .expect("open Tier-3 HumanOperator session");
    let fleet = OssFleetManager::new();
    let registered = fleet
        .register_target_with_session(
            ws.path(),
            "qemu-x86-frontier",
            OssTargetKind::QemuX86BareMetal,
            WRIGHT_OSS_ELF,
            &broker,
            Some(&t3_operator.session_token),
        )
        .expect("register real bare-metal QEMU target");
    assert_eq!(registered.target_id, "qemu-x86-frontier");
    assert_eq!(registered.kind, OssTargetKind::QemuX86BareMetal);
    assert_eq!(registered.last_status, "REGISTERED");
    assert_eq!(registered.active_slot, 0);
    assert!(!registered.rollback_triggered);
    assert!(is_lower_hex_64(&registered.entry_mac));

    // ---- 5. Bare-metal deploy of the exact compiled bytecode: clean boot, slot A. ----
    let good_outcome = fleet
        .deploy_qemu_with_caps_and_session(
            ws.path(),
            "qemu-x86-frontier",
            "frontier-good-b1",
            &good.bytecode,
            0,
            None,
            false,
            false,
            false,
            &broker,
            Some(&t3_operator.session_token),
        )
        .expect("deploy good Maia payload to bare-metal QEMU");
    assert_eq!(good_outcome.target_id, "qemu-x86-frontier");
    assert_eq!(good_outcome.bundle_id, "frontier-good-b1");
    assert_eq!(good_outcome.qemu_exit_code, 0);
    assert!(!good_outcome.rollback_triggered);
    assert_eq!(good_outcome.active_slot, 0);
    assert_eq!(good_outcome.halt_reason, "CLEAN_BOOT");
    assert!(good_outcome.active_tasks >= 3);
    assert_eq!(good_outcome.pq_alg, "ML-DSA-65");
    assert!(!good_outcome.pq_signature_hex.is_empty());
    assert!(is_lower_hex_64(&good_outcome.wros_blake3));
    let payload_len_field = format!("\"payload_len\":{}", good.bytecode.len());
    assert!(
        good_outcome
            .telemetry_lines
            .iter()
            .any(|line| line.contains("\"event\":\"bundle\"")
                && line.contains("\"status\":0")
                && line.contains(&payload_len_field)),
        "bundle telemetry must authenticate the exact compiled payload: {:?}",
        good_outcome.telemetry_lines
    );
    assert!(
        good_outcome
            .telemetry_lines
            .iter()
            .any(|line| line.contains("\"event\":\"ota\"")
                && line.contains("\"active_slot\":0")
                && line.contains("\"rollback_triggered\":false"))
    );
    assert!(
        good_outcome
            .telemetry_lines
            .iter()
            .any(|line| line.contains("\"event\":\"halt\"")
                && line.contains("\"reason\":\"CLEAN_BOOT\""))
    );

    // ---- 6. Bare-metal denied-cap drill: real Ring-2 containment + A/B OTA rollback. ----
    let drill_outcome = fleet
        .deploy_qemu_with_caps_and_session(
            ws.path(),
            "qemu-x86-frontier",
            "frontier-drill-b1",
            &denied.bytecode,
            0,
            None,
            false,
            false,
            false,
            &broker,
            Some(&t3_operator.session_token),
        )
        .expect("deploy denied-cap Maia drill to bare-metal QEMU");
    assert_eq!(drill_outcome.qemu_exit_code, 0);
    assert!(drill_outcome.rollback_triggered);
    assert_eq!(drill_outcome.active_slot, 1);
    assert_eq!(drill_outcome.halt_reason, "CLEAN_BOOT");
    assert!(
        drill_outcome
            .telemetry_lines
            .iter()
            .any(|line| line.contains("\"event\":\"ota\"")
                && line.contains("\"active_slot\":1")
                && line.contains("\"rollback_triggered\":true"))
    );

    // ---- 7. The MAC-chained fleet journal records the rolled-back slot B state. ----
    let (targets, anchor) = fleet.list_targets(ws.path()).expect("list fleet targets");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target_id, "qemu-x86-frontier");
    assert_eq!(targets[0].last_status, "ROLLED_BACK");
    assert_eq!(targets[0].active_slot, 1);
    assert!(targets[0].rollback_triggered);
    assert_eq!(targets[0].last_bundle_id, "frontier-drill-b1");
    assert!(is_lower_hex_64(&targets[0].entry_mac));
    assert!(is_lower_hex_64(&anchor));

    // ---- 8. Raw COM1 parity: OSS_MAIA_EXEC proves the Ring-2 Maia runtime ran. ----
    let good_wros = pack_wros_v2_dev_signed_via_intake(
        "frontier-good-b1",
        "wright-oss-frontier",
        0,
        WROS_CAP_UNPRIV_DEFAULT,
        WROS_FLAG_PQ_PREVERIFIED,
        &good.bytecode,
    )
    .expect("pack good WROS v2 ML-DSA-65 initrd")
    .bytes;
    let (good_exit, good_com1) = boot_wros_on_qemu(&ws, &good_wros, "frontier-good-direct");
    assert_eq!(good_exit, 0);
    assert_eq!(good_com1.matches("OSS_MAIA_EXEC").count(), 1);
    let good_exec = com1_line(&good_com1, "OSS_MAIA_EXEC");
    assert!(good_exec.contains("name=wros-payload"));
    assert!(good_exec.contains("val=42"));
    assert!(good_exec.contains("contained=no"));
    assert!(good_exec.contains("halted=yes"));
    let good_ota = telemetry_frame(&good_com1, "ota");
    assert!(good_ota.contains("\"active_slot\":0"));
    assert!(good_ota.contains("\"rollback_triggered\":false"));
    assert!(telemetry_frame(&good_com1, "halt").contains("\"reason\":\"CLEAN_BOOT\""));

    let denied_wros = pack_wros_v2_dev_signed_via_intake(
        "frontier-drill-b1",
        "wright-oss-frontier",
        0,
        WROS_CAP_UNPRIV_DEFAULT,
        WROS_FLAG_PQ_PREVERIFIED,
        &denied.bytecode,
    )
    .expect("pack denied-cap WROS v2 ML-DSA-65 initrd")
    .bytes;
    let (drill_exit, drill_com1) = boot_wros_on_qemu(&ws, &denied_wros, "frontier-drill-direct");
    assert_eq!(drill_exit, 0);
    assert_eq!(drill_com1.matches("OSS_MAIA_EXEC").count(), 1);
    let drill_exec = com1_line(&drill_com1, "OSS_MAIA_EXEC");
    assert!(drill_exec.contains("name=wros-payload"));
    assert!(drill_exec.contains("contained=yes"));
    assert!(drill_exec.contains("halted=yes"));
    let drill_ota = telemetry_frame(&drill_com1, "ota");
    assert!(drill_ota.contains("\"active_slot\":1"));
    assert!(drill_ota.contains("\"rollback_triggered\":true"));
    assert!(telemetry_frame(&drill_com1, "halt").contains("\"reason\":\"CLEAN_BOOT\""));
}

#[test]
fn test_frontier_e2e_real_linux_cgroup_v2_and_protected_lane_a() {
    // ---- 1. Real /proc-backed host telemetry with a deterministic BLAKE3 digest. ----
    let snapshot = capture_live_sys_telemetry(12).expect("capture live sys telemetry");
    assert!(snapshot.mem_total_kib > 0);
    assert!(snapshot.mem_available_kib > 0);
    assert!(snapshot.mem_available_kib <= snapshot.mem_total_kib);
    assert!(snapshot.cpu_count >= 1);
    assert!(!snapshot.cpu_mhz_per_core.is_empty());
    assert!(snapshot.cpu_mhz_per_core.len() <= snapshot.cpu_count);
    assert!(snapshot.cpu_avg_mhz > 0);
    assert!(!snapshot.top_processes.is_empty());
    assert!(snapshot.top_processes.len() <= 12);
    assert!(is_lower_hex_64(&snapshot.snapshot_blake3));
    for sample in &snapshot.top_processes {
        assert!(sample.pid > 0);
        assert!(
            sample.lane_class == "LANE_A_PROTECTED"
                || sample.lane_class == "SYSTEM_CRITICAL"
                || sample.lane_class == "USER_BACKGROUND"
        );
    }

    // ---- 2. Lane-A protected processes (PID 1 and the test process itself) fail closed. ----
    for protected in [1u32, std::process::id()] {
        let err = enforce_background_throttle(protected, 15, true)
            .expect_err("protected process throttle must fail closed");
        assert_eq!(err.code, "ERR_PROTECTED_PROCESS");
        assert!(
            err.message
                .contains("refusing to throttle protected process")
        );
    }

    // ---- 3. Real transient cgroup v2 scope with CPU and memory caps. ----
    let probe = run_cgroup_scoped_probe(50, 128).expect("run real cgroup v2 scope probe");
    assert_eq!(probe.exit_code, 0);
    assert!(probe.unit.starts_with("wright-probe-"));
    assert_eq!(probe.cpu_quota_pct, 50);
    assert_eq!(probe.memory_high_mib, 128);
    assert!(is_lower_hex_64(&probe.receipt_blake3));
}

#[test]
fn test_frontier_e2e_local_sovereign_fabric_airgap_and_bound_contract() {
    // ---- 1. Air-gap default opens zero sockets and stays deterministic. ----
    let airgap_a =
        capture_live_ecosystem_fabric(false, "memory").expect("capture air-gapped fabric");
    assert!(airgap_a.airgap_offline);
    assert!(!airgap_a.konektika.online);
    assert_eq!(airgap_a.konektika.latency_us, 0);
    assert_eq!(airgap_a.konektika.stage_summary, "AIRGAP_BLOCKED");
    assert!(!airgap_a.bound.online);
    assert_eq!(airgap_a.bound.latency_us, 0);
    assert_eq!(airgap_a.bound.total_backends, 0);
    assert_eq!(airgap_a.bound.backends_summary, "AIRGAP_BLOCKED");
    assert!(!airgap_a.nii.online);
    assert_eq!(airgap_a.nii.latency_us, 0);
    assert_eq!(airgap_a.nii.status, "AIRGAP_BLOCKED");
    assert!(!airgap_a.saas_dex.online);
    assert_eq!(airgap_a.saas_dex.latency_us, 0);
    assert_eq!(airgap_a.saas_dex.status, "AIRGAP_BLOCKED");
    assert!(is_lower_hex_64(&airgap_a.fabric_blake3));
    let airgap_b =
        capture_live_ecosystem_fabric(false, "memory").expect("recapture air-gapped fabric");
    assert_eq!(airgap_a.fabric_blake3, airgap_b.fabric_blake3);

    // ---- 2. Konektika identity mutators are permanently blocked, even with Tier-3. ----
    let forbidden = invoke_bound_local_tool("reset_identity", "{}", true, true)
        .expect_err("reset_identity must be permanently blocked");
    assert_eq!(forbidden.code, "FORBIDDEN_TOOL");
    assert!(forbidden.message.contains("permanently blocked"));

    // ---- 3. A read-only tool still refuses to open a socket while air-gapped. ----
    let airgap_call = invoke_bound_local_tool("bound_health", "{}", false, false)
        .expect_err("air-gapped BOUND call must be blocked before any socket");
    assert_eq!(airgap_call.code, "AIRGAP_BLOCKED");

    // ---- 4. Deterministic local NLS synthesis with at least two real steps. ----
    let prompt = "evolve desktop and run security sentinel";
    let synth = synthesize_live_nls(prompt, false).expect("synthesize air-gapped NLS plan");
    assert!(synth.airgap_offline);
    assert_eq!(synth.original_prompt, prompt);
    assert!(synth.local_steps_count >= 2);
    assert!(synth.bound_tool_matches.is_empty());
    assert!(synth.konektika_memory_context.is_empty());
    assert!(is_lower_hex_64(&synth.local_plan_blake3));
    assert!(is_lower_hex_64(&synth.synthesis_blake3));
    let synth_again = synthesize_live_nls(prompt, false).expect("resynthesize air-gapped NLS plan");
    assert_eq!(synth.local_plan_id, synth_again.local_plan_id);
    assert_eq!(synth.synthesis_blake3, synth_again.synthesis_blake3);
}
