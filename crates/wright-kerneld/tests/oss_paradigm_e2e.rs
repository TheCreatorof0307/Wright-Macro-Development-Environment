//! Unified Rust paradigm end-to-end suite (OSS v5.0).
//!
//! Five self-contained, zero-mock integration tests that compose only the
//! already-verified paradigm modules exported by `wright_kerneld`:
//!
//! 1. `maia_compiler` -> `oss_wros_v2` -> `oss_state_continuum`: compile real
//!    Maia source, pack a dev-signed ML-DSA-65 WROS v2 image around the wire
//!    program, seal the Maia digest and slot state into three Merkle-chained
//!    checkpoints, diff seq 1 against seq 3 and time-travel back to seq 1
//!    non-destructively while keeping the chain fully valid.
//! 2. `oss_vm_bridge` -> `oss_state_continuum`: drive a real `UnixStream` pair
//!    through `serve_bridge_stream` under the strict air-gap default policy
//!    (PING served, loopback ops denied, replay denied, NIM `:8030` injection
//!    never dispatched), prove the session digest is deterministic, then seal
//!    it into the continuum and prove an atomic JSONL round-trip in `/tmp`.
//! 3. `oss_metrics_export`: render and validate the sovereign OpenMetrics
//!    posture built from live WROS v2, continuum and bridge state, prove the
//!    exact integer milli-Celsius formatting and detect a tampered digest on
//!    every single flipped field.
//! 4. Every integrity boundary fails closed: one flipped byte in a WROS v2
//!    payload, one flipped MAC nibble in a WOSB frame, one mutated continuum
//!    field (which also blocks rollback) and a stripped OpenMetrics `# EOF`.
//! 5. `oss_wros_v2`: Ring 0 capability escalation (`OTA_COMMIT` / `RING0_HALT`)
//!    and invalid slots are refused by envelope validation before any intake
//!    binary could ever be executed.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use wright_kerneld::maia_compiler::{
    MAIA_HEADER_BYTES, MAIA_INSN_BYTES, compile_maia_source, disassemble_maia_bytecode,
    simulate_maia_bytecode,
};
use wright_kerneld::oss_metrics_export::{
    SovereignMetricsInput, format_openmetrics_text, validate_openmetrics_text,
};
use wright_kerneld::oss_state_continuum::{
    ContinuumCheckpoint, ContinuumError, ContinuumStateSnapshot, NO_MAIA_PROGRAM,
    append_checkpoint, diff_checkpoints, load_continuum_jsonl, rollback_to_seq,
    save_continuum_jsonl, verify_continuum_chain,
};
use wright_kerneld::oss_vm_bridge::{
    VmBridgeError, VmBridgeOp, VmBridgePolicy, VmBridgeRequest, VmBridgeResponse,
    VmBridgeSessionStats, WOSB_CODE_BAD_MAC, WOSB_CODE_INJECTION_BLOCKED, WOSB_CODE_IO_ERROR,
    WOSB_ENGINE_BRIDGE, WOSB_ENGINE_POLICY, WOSB_STATUS_DENY, WOSB_STATUS_OK, decode_request_frame,
    decode_response_frame, encode_request_frame, serve_bridge_stream,
};
use wright_kerneld::oss_wros_v2::{
    WROS_V2_CAP_PRIV_FORBIDDEN, WROS_V2_CAP_RING2_MAX, WROS_V2_ERR_CAP_ESCALATION,
    WROS_V2_ERR_INPUT, WROS_V2_ERR_PAYLOAD_HASH, WROS_V2_FLAG_PQ_PREVERIFIED, WROS_V2_HDR_LEN,
    WROS_V2_MLDSA65_SIG_LEN, WROS_V2_VERSION, pack_wros_v2_dev_signed_via_intake,
    pack_wros_v2_with_signature, verify_wros_v2_structure,
};

// ---------------------------------------------------------------------------
// Shared helpers (unwrap/expect-free: fallibility is returned to the tests)
// ---------------------------------------------------------------------------

/// Monotonic discriminator keeping concurrent temporary paths distinct.
static TEMP_PATH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Builds a unique temporary-file stem without unwrapping the clock.
fn unique_temp_stem(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let seq = TEMP_PATH_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "wright-oss-paradigm-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    )
}

/// Baseline sovereign workspace snapshot shared by the continuum tests.
fn continuum_state(label: &str) -> ContinuumStateSnapshot {
    ContinuumStateSnapshot {
        active_context: "SystemsEngineering".to_string(),
        layout_center_pct: 50,
        active_fleet_slot: 0,
        active_maia_program_blake3: NO_MAIA_PROGRAM.to_string(),
        konektika_stage_num: 7,
        konektika_connections: 42,
        tensa_posture: "NOMINAL".to_string(),
        last_nls_intent: "inspect the continuum".to_string(),
        label: label.to_string(),
    }
}

/// Appends `count` valid checkpoints whose fields all change per index.
fn build_continuum(
    count: u64,
    epoch_base: u64,
) -> Result<Vec<ContinuumCheckpoint>, ContinuumError> {
    let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
    for index in 0..count {
        let mut state = continuum_state(&format!("checkpoint-{index}"));
        state.layout_center_pct = 50 + (index as u8 % 10);
        state.konektika_connections = 100 + index;
        append_checkpoint(&mut chain, state, epoch_base + index)?;
    }
    Ok(chain)
}

/// Wraps a host I/O failure into the bridge's stable error type.
fn bridge_io_error(error: std::io::Error) -> VmBridgeError {
    VmBridgeError::new(
        WOSB_CODE_IO_ERROR,
        format!("test bridge I/O failed: {error}"),
    )
}

/// Writes one complete WOSB frame into the guest side of the socket pair.
fn write_frame(stream: &mut UnixStream, frame: &str) -> Result<(), VmBridgeError> {
    stream.write_all(frame.as_bytes()).map_err(bridge_io_error)
}

/// Reads and authenticates one WOSB response from the guest side.
fn read_response(reader: &mut BufReader<UnixStream>) -> Result<VmBridgeResponse, VmBridgeError> {
    let mut line = String::new();
    let read = reader.read_line(&mut line).map_err(bridge_io_error)?;
    if read == 0 {
        return Err(VmBridgeError::new(
            WOSB_CODE_IO_ERROR,
            "bridge closed before a response arrived",
        ));
    }
    decode_response_frame(&line)
}

/// Observable outcome of one complete WOSB bridge session.
struct BridgeSessionOutcome {
    stats: VmBridgeSessionStats,
    responses: Vec<VmBridgeResponse>,
    dispatched_seqs: Vec<u64>,
}

/// Drives one deterministic WOSB session over a real `UnixStream::pair()`.
///
/// The exchange is exactly: PING seq 1 (served), ASK_KONEKTIKA seq 2 (air-gap
/// deny), BOUND_FIND seq 3 (air-gap deny), replayed PING seq 1 (replay deny),
/// NIM `:8030` injection seq 4 (blocked, never dispatched) and PING seq 5
/// (served again after the corrupt frame).
fn run_bridge_session() -> Result<BridgeSessionOutcome, VmBridgeError> {
    let (guest, host) = UnixStream::pair().map_err(bridge_io_error)?;
    let host_reader = BufReader::new(host.try_clone().map_err(bridge_io_error)?);
    let host_writer = host;
    let policy = VmBridgePolicy::default();
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let dispatched_in_bridge = Arc::clone(&dispatched);
    let server = thread::spawn(move || {
        serve_bridge_stream(
            host_reader,
            host_writer,
            &policy,
            move |request: &VmBridgeRequest| {
                if let Ok(mut seqs) = dispatched_in_bridge.lock() {
                    seqs.push(request.seq);
                }
                (
                    WOSB_STATUS_OK.to_string(),
                    "wright-kerneld".to_string(),
                    format!("{} seq={}", request.op.token(), request.seq),
                )
            },
        )
    });

    let mut guest_writer = guest;
    let mut guest_reader = BufReader::new(guest_writer.try_clone().map_err(bridge_io_error)?);
    let mut responses: Vec<VmBridgeResponse> = Vec::new();

    write_frame(
        &mut guest_writer,
        &encode_request_frame(1, VmBridgeOp::Ping, 0, "")?,
    )?;
    responses.push(read_response(&mut guest_reader)?);

    write_frame(
        &mut guest_writer,
        &encode_request_frame(2, VmBridgeOp::AskKonektika, 0, "sei status")?,
    )?;
    responses.push(read_response(&mut guest_reader)?);

    write_frame(
        &mut guest_writer,
        &encode_request_frame(3, VmBridgeOp::BoundDiscover, 0, "bound health")?,
    )?;
    responses.push(read_response(&mut guest_reader)?);

    write_frame(
        &mut guest_writer,
        &encode_request_frame(1, VmBridgeOp::Ping, 0, "")?,
    )?;
    responses.push(read_response(&mut guest_reader)?);

    write_frame(
        &mut guest_writer,
        &encode_request_frame(4, VmBridgeOp::Ping, 0, "route to 127.0.0.1:8030")?,
    )?;
    write_frame(
        &mut guest_writer,
        &encode_request_frame(5, VmBridgeOp::Ping, 0, "")?,
    )?;
    responses.push(read_response(&mut guest_reader)?);

    guest_writer
        .shutdown(Shutdown::Write)
        .map_err(bridge_io_error)?;
    let served = server
        .join()
        .map_err(|_| VmBridgeError::new(WOSB_CODE_IO_ERROR, "bridge thread panicked"))?;
    let stats = served?;
    let dispatched_seqs = dispatched
        .lock()
        .map(|seqs| seqs.clone())
        .map_err(|_| VmBridgeError::new(WOSB_CODE_IO_ERROR, "dispatch log lock was poisoned"))?;
    Ok(BridgeSessionOutcome {
        stats,
        responses,
        dispatched_seqs,
    })
}

/// Baseline sovereignty posture fed to the OpenMetrics exporter.
fn metrics_input() -> SovereignMetricsInput {
    SovereignMetricsInput {
        host_mem_total_mib: 23_000,
        host_mem_avail_mib: 15_000,
        host_avg_cpu_mhz: 2_400,
        host_peak_temp_millic: 67_450,
        konektika_stage_num: 7,
        konektika_operations: 1_234_567,
        konektika_memories: 4_321,
        konektika_connections: 42,
        konektika_progress_bps: 9_999,
        konektika_gateway_online: true,
        konektika_governance_online: true,
        tensa_shm_available: true,
        tensa_monitors_active: 41,
        tensa_peak_severity: 3,
        countersign_entries: 777,
        decoy_high_critical: 0,
        nii_high_critical: 2,
        wheatml_ready: true,
        manta_ray_ready: true,
        saasdex_online: true,
        audit_chain_valid: true,
        airgap_offline: true,
    }
}

/// Extracts the raw value of one sample line by exact metric name.
fn sample_value(body: &str, name: &str) -> Option<String> {
    body.lines().find_map(|line| {
        line.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(' '))
            .map(|value| value.to_string())
    })
}

/// Renders the exporter with one peak temperature and returns its sample value.
fn temperature_sample(millic: i32) -> Option<String> {
    let mut input = metrics_input();
    input.host_peak_temp_millic = millic;
    let export = format_openmetrics_text(&input);
    sample_value(&export.body, "wright_host_peak_temperature_celsius")
}

// ---------------------------------------------------------------------------
// 1. Maia -> WROS v2 -> Continuum Merkle chain
// ---------------------------------------------------------------------------

#[test]
fn test_paradigm_maia_to_wros_v2_to_continuum_merkle_chain() {
    // Real Maia source: a capability guard, one named slot, arithmetic, EMIT
    // and a LOG carrying its text in the trailing data section.
    let source = concat!(
        "require cap telemetry\n",
        "let seed = 41\n",
        "load seed\n",
        "push 1\n",
        "add\n",
        "emit\n",
        "log \"paradigm sealed\"\n",
        "halt\n",
    );
    let program = compile_maia_source(source).expect("Maia source must compile");
    assert_eq!(program.required_caps_mask, 1);
    assert_eq!(program.variable_slots, vec![("seed".to_string(), 0)]);
    assert_eq!(
        program.bytecode.len(),
        MAIA_HEADER_BYTES + usize::from(program.op_count) * MAIA_INSN_BYTES + program.data_bytes
    );
    assert_eq!(program.bytecode_blake3.len(), 64);

    // Host verification VM: the exact kernel semantics, capability granted.
    let report =
        simulate_maia_bytecode(&program.bytecode, 1, 64).expect("compiled program must simulate");
    assert!(report.halted);
    assert!(!report.contained);
    assert_eq!(report.faults, 0);
    assert_eq!(report.emitted_values, vec![42]);
    assert_eq!(report.caps_requested, 1);
    assert_eq!(report.log_lines.len(), 1);

    // Stable disassembly round-trip.
    let disassembly =
        disassemble_maia_bytecode(&program.bytecode).expect("bytecode must disassemble");
    assert!(
        disassembly
            .iter()
            .any(|line| line.contains("CAP_CHECK cap=0")),
        "missing capability guard in {disassembly:?}"
    );
    assert!(
        disassembly.iter().any(|line| line.contains("LOAD slot=0")),
        "missing slot load in {disassembly:?}"
    );
    assert!(
        disassembly
            .last()
            .map(|line| line.contains("HALT"))
            .unwrap_or(false),
        "program must end in HALT"
    );

    // Real dev/test-signed WROS v2 handoff image around the Maia wire program.
    let bundle_id = "maia.paradigm.bundle";
    let target_system = "wright-oss-ring2";
    let slot: u16 = 1;
    let cap_mask = program.required_caps_mask & WROS_V2_CAP_RING2_MAX;
    let wros = pack_wros_v2_dev_signed_via_intake(
        bundle_id,
        target_system,
        slot,
        cap_mask,
        0,
        &program.bytecode,
    )
    .expect("dev-signed WROS v2 image must pack");
    assert_eq!(WROS_V2_HDR_LEN, 3_525);
    assert_eq!(WROS_V2_MLDSA65_SIG_LEN, 3_309);
    assert_eq!(wros.bytes.len() - program.bytecode.len(), WROS_V2_HDR_LEN);
    assert_eq!(wros.header.version, WROS_V2_VERSION);
    assert_eq!(wros.header.slot, slot);
    assert_eq!(wros.header.cap_mask, cap_mask);
    assert_eq!(wros.header.flags, WROS_V2_FLAG_PQ_PREVERIFIED);
    assert_eq!(wros.header.bundle_id, bundle_id);
    assert_eq!(wros.header.target_system, target_system);
    assert_eq!(
        usize::try_from(wros.header.payload_len).expect("payload length must fit usize"),
        program.bytecode.len()
    );
    // Cross-module invariant: the WROS payload IS the Maia wire image.
    assert_eq!(wros.header.payload_blake3_hex, program.bytecode_blake3);
    assert_eq!(wros.pq_signature_hex_prefix.len(), 32);
    assert!(
        wros.pq_signature_hex_prefix
            .bytes()
            .any(|byte| byte != b'0'),
        "the ML-DSA-65 signature section must carry a real signature"
    );

    // Independent structural re-verification of the packed image.
    let verified = verify_wros_v2_structure(&wros.bytes).expect("packed image must verify");
    assert_eq!(verified, wros.header);

    // Three sealed checkpoints carrying the Maia digest and the WROS slot.
    let maia_digest = wros.header.payload_blake3_hex.clone();
    let slot_byte = wros.header.slot as u8;
    let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
    append_checkpoint(
        &mut chain,
        ContinuumStateSnapshot {
            active_fleet_slot: slot_byte,
            active_maia_program_blake3: maia_digest.clone(),
            ..continuum_state("maia compiled")
        },
        1_700_000_000_000,
    )
    .expect("first checkpoint must append");
    append_checkpoint(
        &mut chain,
        ContinuumStateSnapshot {
            active_fleet_slot: slot_byte,
            active_maia_program_blake3: maia_digest.clone(),
            layout_center_pct: 55,
            konektika_connections: 43,
            tensa_posture: "GUARDED".to_string(),
            last_nls_intent: "pack signed wros v2".to_string(),
            ..continuum_state("wros packed")
        },
        1_700_000_000_001,
    )
    .expect("second checkpoint must append");
    append_checkpoint(
        &mut chain,
        ContinuumStateSnapshot {
            active_fleet_slot: slot_byte,
            active_maia_program_blake3: maia_digest,
            layout_center_pct: 60,
            konektika_connections: 44,
            tensa_posture: "ELEVATED".to_string(),
            last_nls_intent: "verify wros structure".to_string(),
            ..continuum_state("wros verified")
        },
        1_700_000_000_002,
    )
    .expect("third checkpoint must append");

    let verification = verify_continuum_chain(&chain);
    assert!(
        verification.valid,
        "chain must be valid: {}",
        verification.reason
    );
    assert_eq!(verification.total_checkpoints, 3);
    assert_eq!(verification.first_broken_seq, None);

    // Deterministic field-level diff of seq 1 against seq 3.
    let diff = diff_checkpoints(&chain[0], &chain[2]);
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 3);
    let changed: Vec<&str> = diff
        .changed_fields
        .iter()
        .map(|delta| delta.field.as_str())
        .collect();
    assert_eq!(
        changed,
        vec![
            "layout_center_pct",
            "konektika_connections",
            "tensa_posture",
            "last_nls_intent",
            "label",
        ]
    );
    assert_eq!(diff.diff_blake3.len(), 64);

    // Non-destructive time travel back to seq 1: history is preserved and a
    // fourth checkpoint restores the exact seq 1 state.
    let pristine = chain.clone();
    let restored = rollback_to_seq(&mut chain, 1, 1_700_000_000_003, "restore maia checkpoint")
        .expect("rollback must succeed on a valid chain");
    assert_eq!(chain.len(), 4);
    assert_eq!(restored.seq, 4);
    assert_eq!(restored.state, pristine[0].state);
    assert_eq!(&chain[..3], &pristine[..]);
    let final_verification = verify_continuum_chain(&chain);
    assert!(final_verification.valid);
    assert_eq!(final_verification.total_checkpoints, 4);
    assert_eq!(final_verification.head_hash, restored.checkpoint_hash);
}

// ---------------------------------------------------------------------------
// 2. WOSB COM2 bridge: bidirectional transport + continuum seal
// ---------------------------------------------------------------------------

#[test]
fn test_paradigm_wosb_com2_bridge_bidirectional_and_continuum_seal() {
    // The injection frame encodes fine but can never be decoded: the NIM
    // `:8030` marker is hard-blocked before any dispatch.
    let injection = encode_request_frame(4, VmBridgeOp::Ping, 0, "route to 127.0.0.1:8030")
        .expect("injection frame must encode");
    let injection_error =
        decode_request_frame(&injection).expect_err("NIM :8030 injection must be blocked");
    assert_eq!(injection_error.code, WOSB_CODE_INJECTION_BLOCKED);

    let outcome = run_bridge_session().expect("first bridge session must succeed");

    assert_eq!(outcome.stats.frames_received, 6);
    assert_eq!(outcome.stats.frames_ok, 2);
    assert_eq!(outcome.stats.frames_denied, 3);
    assert_eq!(outcome.stats.frames_corrupt, 1);
    assert_eq!(outcome.stats.last_seq, 5);
    assert_eq!(outcome.dispatched_seqs, vec![1, 5]);

    assert_eq!(outcome.responses.len(), 5);
    assert_eq!(outcome.responses[0].seq, 1);
    assert_eq!(outcome.responses[0].status, WOSB_STATUS_OK);
    assert_eq!(outcome.responses[0].payload, "PING seq=1");

    assert_eq!(outcome.responses[1].status, WOSB_STATUS_DENY);
    assert_eq!(outcome.responses[1].engine, WOSB_ENGINE_POLICY);
    assert!(
        outcome.responses[1]
            .payload
            .contains("air-gap policy denies loopback op ASK_KONEKTIKA")
    );

    assert_eq!(outcome.responses[2].status, WOSB_STATUS_DENY);
    assert_eq!(outcome.responses[2].engine, WOSB_ENGINE_POLICY);
    assert!(
        outcome.responses[2]
            .payload
            .contains("air-gap policy denies loopback op BOUND_FIND")
    );

    assert_eq!(outcome.responses[3].status, WOSB_STATUS_DENY);
    assert_eq!(outcome.responses[3].engine, WOSB_ENGINE_BRIDGE);
    assert!(outcome.responses[3].payload.contains("replay rejected"));

    assert_eq!(outcome.responses[4].seq, 5);
    assert_eq!(outcome.responses[4].status, WOSB_STATUS_OK);
    assert_eq!(outcome.responses[4].payload, "PING seq=5");

    // The transcript digest is a deterministic function of the exchange.
    let second = run_bridge_session().expect("second bridge session must succeed");
    assert_eq!(outcome.stats.session_blake3, second.stats.session_blake3);
    assert_eq!(outcome.stats.session_blake3.len(), 64);
    assert!(
        outcome
            .stats
            .session_blake3
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "session digest must be lowercase hex"
    );

    // Seal the bridge digest into the Merkle chain.
    let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
    append_checkpoint(
        &mut chain,
        ContinuumStateSnapshot {
            konektika_connections: u64::from(outcome.stats.frames_received),
            label: format!("wosb session {}", outcome.stats.session_blake3),
            ..continuum_state("bridge seal")
        },
        1_700_000_100_000,
    )
    .expect("bridge checkpoint must append");
    assert!(verify_continuum_chain(&chain).valid);

    // Atomic JSONL round-trip inside /tmp: after the save the directory holds
    // exactly the final file (the sibling `.tmp` file was renamed away).
    let dir = std::env::temp_dir().join(unique_temp_stem("bridge-continuum"));
    let path = dir.join("continuum.jsonl");
    save_continuum_jsonl(&path, &chain).expect("continuum must persist atomically");
    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("continuum directory must exist")
        .collect::<Result<Vec<_>, _>>()
        .expect("continuum directory entries must read");
    assert_eq!(entries.len(), 1, "atomic save must leave no .tmp sibling");
    assert_eq!(entries[0].file_name(), "continuum.jsonl");
    let loaded = load_continuum_jsonl(&path).expect("persisted continuum must reload");
    assert_eq!(loaded, chain);
    fs::remove_file(&path).expect("temporary continuum file must be removable");
    fs::remove_dir(&dir).expect("temporary continuum directory must be removable");
}

// ---------------------------------------------------------------------------
// 3. OpenMetrics export seals the sovereign posture
// ---------------------------------------------------------------------------

#[test]
fn test_paradigm_openmetrics_export_seals_sovereign_posture() {
    // Assemble the posture from real WROS v2, continuum and bridge state.
    let bridge_policy = VmBridgePolicy::default();
    let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
    append_checkpoint(
        &mut chain,
        continuum_state("metrics posture"),
        1_700_000_300_000,
    )
    .expect("metrics checkpoint must append");
    let chain_verification = verify_continuum_chain(&chain);
    let wros = pack_wros_v2_with_signature(
        "metrics.posture",
        "wright-oss-ring2",
        1,
        WROS_V2_CAP_RING2_MAX,
        0,
        b"metrics posture payload",
        [0x5Au8; 32],
        [0x6Bu8; WROS_V2_MLDSA65_SIG_LEN],
    )
    .expect("metrics posture bundle must pack");

    let mut input = metrics_input();
    input.konektika_stage_num = chain[0].state.konektika_stage_num;
    input.konektika_connections = chain.len() as u64;
    input.audit_chain_valid = chain_verification.valid;
    input.airgap_offline = !bridge_policy.allow_loopback;
    input.tensa_monitors_active = wros.header.cap_mask;

    let export = format_openmetrics_text(&input);
    let validated = validate_openmetrics_text(&export.body).expect("export must validate");
    assert_eq!(validated, export.metric_lines);
    assert_eq!(validated, 23);
    assert!(export.body.ends_with("# EOF\n"));
    assert_eq!(export.export_blake3.len(), 64);

    // Exact integer milli-Celsius formatting: -1 mC, 0 mC and 67450 mC.
    assert_eq!(temperature_sample(-1).as_deref(), Some("-0.001"));
    assert_eq!(temperature_sample(0).as_deref(), Some("0.000"));
    assert_eq!(temperature_sample(67_450).as_deref(), Some("67.450"));

    // Every single flipped field must change the tamper-evident digest.
    let baseline = format_openmetrics_text(&input);
    let flips: [(&str, fn(&mut SovereignMetricsInput)); 22] = [
        ("host_mem_total_mib", |value| value.host_mem_total_mib += 1),
        ("host_mem_avail_mib", |value| value.host_mem_avail_mib += 1),
        ("host_avg_cpu_mhz", |value| value.host_avg_cpu_mhz += 1),
        ("host_peak_temp_millic", |value| {
            value.host_peak_temp_millic += 1;
        }),
        ("konektika_stage_num", |value| {
            value.konektika_stage_num += 1
        }),
        ("konektika_operations", |value| {
            value.konektika_operations += 1
        }),
        ("konektika_memories", |value| value.konektika_memories += 1),
        ("konektika_connections", |value| {
            value.konektika_connections += 1;
        }),
        ("konektika_progress_bps", |value| {
            value.konektika_progress_bps += 1;
        }),
        ("konektika_gateway_online", |value| {
            value.konektika_gateway_online = !value.konektika_gateway_online;
        }),
        ("konektika_governance_online", |value| {
            value.konektika_governance_online = !value.konektika_governance_online;
        }),
        ("tensa_shm_available", |value| {
            value.tensa_shm_available = !value.tensa_shm_available;
        }),
        ("tensa_monitors_active", |value| {
            value.tensa_monitors_active += 1;
        }),
        ("tensa_peak_severity", |value| {
            value.tensa_peak_severity += 1
        }),
        ("countersign_entries", |value| {
            value.countersign_entries += 1
        }),
        ("decoy_high_critical", |value| {
            value.decoy_high_critical += 1
        }),
        ("nii_high_critical", |value| value.nii_high_critical += 1),
        ("wheatml_ready", |value| {
            value.wheatml_ready = !value.wheatml_ready
        }),
        ("manta_ray_ready", |value| {
            value.manta_ray_ready = !value.manta_ray_ready;
        }),
        ("saasdex_online", |value| {
            value.saasdex_online = !value.saasdex_online
        }),
        ("audit_chain_valid", |value| {
            value.audit_chain_valid = !value.audit_chain_valid;
        }),
        ("airgap_offline", |value| {
            value.airgap_offline = !value.airgap_offline
        }),
    ];
    for (name, flip) in flips {
        let mut flipped = input.clone();
        flip(&mut flipped);
        let tampered = format_openmetrics_text(&flipped);
        assert_ne!(
            tampered.export_blake3, baseline.export_blake3,
            "flipping field {name} must change the export digest"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Tamper cascades fail closed across all four boundaries
// ---------------------------------------------------------------------------

#[test]
fn test_paradigm_tamper_cascades_fail_closed_across_all_boundaries() {
    // Boundary 1: one flipped byte in the WROS v2 payload.
    let image = pack_wros_v2_with_signature(
        "tamper.bundle",
        "unit-target",
        0,
        0x05,
        0,
        b"tamper-me-payload",
        [0x11u8; 32],
        [0x22u8; WROS_V2_MLDSA65_SIG_LEN],
    )
    .expect("tamper fixture must pack");
    let mut wros_bytes = image.bytes.clone();
    let last = wros_bytes.len().saturating_sub(1);
    wros_bytes[last] ^= 0xFF;
    let wros_error =
        verify_wros_v2_structure(&wros_bytes).expect_err("payload flip must be caught");
    assert_eq!(wros_error.code, WROS_V2_ERR_PAYLOAD_HASH);

    // Boundary 2: one flipped nibble in the WOSB1 frame MAC.
    let frame =
        encode_request_frame(9, VmBridgeOp::Ping, 0, "mac integrity").expect("frame must encode");
    let mut frame_bytes = frame.into_bytes();
    let mac_index = frame_bytes
        .len()
        .checked_sub(2)
        .expect("frame ends with MAC and newline");
    frame_bytes[mac_index] = if frame_bytes[mac_index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    let tampered_frame = String::from_utf8(frame_bytes).expect("frame must stay ASCII");
    let mac_error = decode_request_frame(&tampered_frame).expect_err("MAC flip must be caught");
    assert_eq!(mac_error.code, WOSB_CODE_BAD_MAC);

    // Boundary 3: one mutated field in continuum checkpoint seq 2. The chain
    // breaks exactly at seq 2 and rollback is refused fail-closed.
    let mut chain = build_continuum(3, 1_700_000_200_000).expect("continuum must build");
    chain[1].state.konektika_connections += 1;
    let tampered_chain = chain.clone();
    let verification = verify_continuum_chain(&chain);
    assert!(!verification.valid);
    assert_eq!(verification.first_broken_seq, Some(2));
    let rollback = rollback_to_seq(&mut chain, 1, 1_700_000_200_500, "restore after tamper");
    match rollback {
        Err(ContinuumError::ChainInvalid { seq, .. }) => {
            assert_eq!(
                seq, 2,
                "rollback must refuse at the first broken checkpoint"
            );
        }
        other => panic!("expected ChainInvalid, got {other:?}"),
    }
    assert_eq!(
        chain, tampered_chain,
        "failed rollback must not modify the chain"
    );

    // Boundary 4: stripped OpenMetrics `# EOF` terminator.
    let export = format_openmetrics_text(&metrics_input());
    let stripped = export
        .body
        .strip_suffix("# EOF\n")
        .expect("export must end with # EOF");
    let eof_error =
        validate_openmetrics_text(stripped).expect_err("missing # EOF must be rejected");
    assert!(eof_error.contains("EOF"), "unexpected error: {eof_error}");
}

// ---------------------------------------------------------------------------
// 5. WROS v2 rejects Ring 0 escalation before dispatch
// ---------------------------------------------------------------------------

#[test]
fn test_paradigm_wros_v2_rejects_ring0_escalation_before_dispatch() {
    // OTA_COMMIT (bit 3) | RING0_HALT (bit 4), disjoint from Ring 2.
    assert_eq!(WROS_V2_CAP_PRIV_FORBIDDEN, (1 << 3) | (1 << 4));
    assert_eq!(WROS_V2_CAP_PRIV_FORBIDDEN, 0x18);
    assert_eq!(WROS_V2_CAP_PRIV_FORBIDDEN & WROS_V2_CAP_RING2_MAX, 0);

    let payload = b"ring0-escalation-probe";
    for cap_mask in [1u32 << 3, 1u32 << 4, WROS_V2_CAP_PRIV_FORBIDDEN] {
        let direct = pack_wros_v2_with_signature(
            "ring0.direct",
            "ring2-target",
            0,
            cap_mask,
            0,
            payload,
            [0u8; 32],
            [0u8; WROS_V2_MLDSA65_SIG_LEN],
        );
        let error = direct.expect_err("Ring 0 capability must be rejected");
        assert_eq!(error.code, WROS_V2_ERR_CAP_ESCALATION);
        assert!(error.message.contains("Ring 0"), "unexpected: {error}");

        // The intake path is rejected by envelope validation first: the
        // CAP_ESCALATION code can only come from `validate_envelope`, which
        // runs before the private scratch directory or the intake process.
        let intake = pack_wros_v2_dev_signed_via_intake(
            "ring0.intake",
            "ring2-target",
            0,
            cap_mask,
            0,
            payload,
        );
        let error = intake.expect_err("Ring 0 capability must be rejected before intake");
        assert_eq!(error.code, WROS_V2_ERR_CAP_ESCALATION);
    }

    for slot in [2u16, 9, u16::MAX] {
        let direct = pack_wros_v2_with_signature(
            "slot.direct",
            "ring2-target",
            slot,
            0,
            0,
            payload,
            [0u8; 32],
            [0u8; WROS_V2_MLDSA65_SIG_LEN],
        );
        let error = direct.expect_err("invalid slot must be rejected");
        assert_eq!(error.code, WROS_V2_ERR_INPUT);

        let intake =
            pack_wros_v2_dev_signed_via_intake("slot.intake", "ring2-target", slot, 0, 0, payload);
        let error = intake.expect_err("invalid slot must be rejected before intake");
        assert_eq!(error.code, WROS_V2_ERR_INPUT);
        assert!(
            error.message.contains("slot must be 0 or 1"),
            "unexpected: {error}"
        );
    }

    // The maximum legal Ring 2 mask still packs on both slots.
    for slot in [0u16, 1] {
        let image = pack_wros_v2_with_signature(
            "ring2.max",
            "ring2-target",
            slot,
            WROS_V2_CAP_RING2_MAX,
            0,
            payload,
            [0u8; 32],
            [0u8; WROS_V2_MLDSA65_SIG_LEN],
        )
        .expect("maximum Ring 2 mask must pack");
        assert_eq!(image.header.cap_mask, WROS_V2_CAP_RING2_MAX);
        assert_eq!(image.header.slot, slot);
    }
}
