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

use crate::oss_kinematics::{
    HARDWARE_POLICY, LANE_B_MAX_NOMINAL, SensorState, memory_guard_engaged,
    read_live_mem_state, read_live_thermal_state, thermal_clamp_engaged,
};
use crate::maia_ir::sealed;
use crate::oss_telemetry_bridge::{
    OSS_CANONICAL_SUBSTRATES, OSS_STATUS_ONLINE, capture_oss_telemetry_snapshot,
};
use crate::vcs::{blake3_hex, hex_32, load_or_create_machine_anchor_key};
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

unsafe extern "C" {
    fn wright_blake3_keyed_hash_parts(
        key: *const u8,
        parts: *const *const u8,
        lens: *const usize,
        count: usize,
        out: *mut u8,
        out_len: usize,
    );
}

/// Domain separator for the deterministic sentinel snapshot digest.
const SENTINEL_FRAME_DOMAIN: &[u8] = b"wright-oss-sentinel-snapshot-v1";

/// Package temperature that triggers the thermal clamp (shared policy: 84.000 C).
const THERMAL_CLAMP_C_MILLI: i32 = HARDWARE_POLICY.thermal_clamp_enter_milli_c;
/// Thermal ramp rate that triggers the thermal clamp (shared policy: 1.500 C/second).
const THERMAL_RAMP_MILLI_PER_SEC: i32 =
    HARDWARE_POLICY.thermal_ramp_clamp_enter_milli_per_sec;
/// Available host memory percentage below which memory pressure is declared.
const MEMORY_PRESSURE_PCT: u8 = HARDWARE_POLICY.memory_guard_enter_pct;
/// Policy denials that indicate a burst requiring containment review.
const POLICY_BURST_THRESHOLD: u64 = 5;

/// Erase-evident kill-switch latch file kept at the workspace root (outside
/// `.wright`) by the stateful sensor-dropout / strict-hardware detector.
pub const SENSOR_KILLSWITCH_LATCH_FILE: &str = ".wright-sensor-killswitch.latch";
/// Explicit provisioning marker for the workspace-scoped sensor kill-switch
/// latch store. Its presence turns a missing latch into a fail-closed integrity
/// error instead of a silently healthy workspace.
pub const SENSOR_KILLSWITCH_INIT_MARKER_FILE: &str = ".wright-sensor-killswitch.initialized";
const SENSOR_LATCH_MAGIC: &str = "wright-sensor-killswitch-latch-v2";
const SENSOR_INIT_MARKER_MAGIC: &str = "wright-sensor-killswitch-init-v1";
const SENSOR_LATCH_MARKER_DOMAIN: &[u8] = b"wright-oss-sentinel-killswitch-marker-v1";
const SENSOR_LATCH_DOMAIN: &[u8] = b"wright-oss-sentinel-killswitch-latch-v2";
const SENSOR_STREAM_NAME: &str = "oss_sentinel";
const SENSOR_LATCH_MAX_BYTES: u64 = 512;
static SENSOR_LATCH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
const SENSOR_UNAVAILABLE_MITIGATION: &str =
    "Tier-2 background/swarm concurrency shed to 0 while sensor state is unavailable; Lane A pinned at full priority";
const SENSOR_DROPOUT_MITIGATION: &str =
    "Mid-session sensor dropout latched the full kill switch; Tier-2 concurrency stays shed and privileged mutations stay halted";
const STRICT_HARDWARE_LATCH_MITIGATION: &str =
    "Strict hardware mode: unavailable sensor latched the full kill switch; Tier-2 concurrency stays shed and privileged mutations stay halted";

/// Stable alert/diagnostic code emitted when a live sensor is unavailable.
pub const SENSOR_UNAVAILABLE_CODE: &str = "SENSOR_UNAVAILABLE";
/// Stable alert/diagnostic code emitted when a mid-session sensor dropout latched.
pub const SENSOR_DROPOUT_LATCHED_CODE: &str = "SENSOR_DROPOUT_LATCHED";
/// Stable alert/diagnostic code emitted when strict hardware mode latches due to
/// an unavailable sensor.
pub const STRICT_HARDWARE_LATCH_CODE: &str = "STRICT_HARDWARE_SENSOR_LATCH";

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
    /// Fail-closed defaults: trust booleans are `false` (unverified), autonomy
    /// is disabled, and legacy numeric sensor fields carry conservative
    /// clamp/guard values. Callers must supply explicit live probe results.
    fn default() -> Self {
        Self {
            workspace_root: String::new(),
            thermal_c_milli: THERMAL_CLAMP_C_MILLI,
            thermal_dt_milli_per_sec: 0,
            host_mem_avail_pct: 0,
            shm_crc_errors: 0,
            policy_blocked_total: 0,
            audit_chain_valid: false,
            pq_authority_verified: false,
            kill_switch_active: false,
            agents_enabled: false,
            active_background_jobs: 0,
            allow_loopback_probe: false,
        }
    }
}

/// Explicit sensor availability state for one sentinel evaluation.
///
/// The legacy [`SentinelInputs`] struct stays literal-compatible; callers that
/// have explicit probe state should pass this companion struct to
/// [`evaluate_sentinel_with_sensor_state`] (or use [`SentinelSensorState::from_live`]
/// / [`evaluate_live_sentinel`]). `Default` is fail-closed (`Unavailable`) so a
/// missing field can never fabricate a cool `0 C` or `100%` memory reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelSensorState {
    /// Explicit thermal sensor state. When `Unavailable`, `inputs.thermal_c_milli`
    /// is ignored and no fabricated value is used.
    pub thermal: SensorState<i32>,
    /// Thermal ramp in milli-degrees Celsius per second; ignored when thermal is
    /// unavailable.
    pub thermal_dt_milli_per_sec: i32,
    /// Explicit host-memory sensor state. When `Unavailable`,
    /// `inputs.host_mem_avail_pct` is ignored and no fabricated value is used.
    pub memory: SensorState<u8>,
    /// Mid-session dropout latch (sensor was live earlier, then vanished). When
    /// true this emits an explicit diagnostic and latches the full global
    /// kill switch (`SOVEREIGNTY_HALT`), while Tier-2 stays shed.
    pub mid_session_dropout: bool,
}

impl Default for SentinelSensorState {
    fn default() -> Self {
        Self {
            thermal: SensorState::Unavailable,
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Unavailable,
            mid_session_dropout: false,
        }
    }
}

impl SentinelSensorState {
    /// Probe the live host sensors explicitly without fabricating values.
    pub fn from_live() -> Self {
        Self {
            thermal: read_live_thermal_state(),
            thermal_dt_milli_per_sec: 0,
            memory: read_live_mem_state(),
            mid_session_dropout: false,
        }
    }

    /// Explicit state with both sensors unavailable (deterministic tests/fallback).
    pub fn unavailable() -> Self {
        Self {
            thermal: SensorState::Unavailable,
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Unavailable,
            mid_session_dropout: false,
        }
    }

    /// Mark the mid-session dropout latch explicitly.
    pub fn with_mid_session_dropout(mut self, latched: bool) -> Self {
        self.mid_session_dropout = latched;
        self
    }

    /// True when either sensor is explicitly unavailable.
    pub fn sensor_unavailable(&self) -> bool {
        !self.thermal.is_available() || !self.memory.is_available()
    }
}

/// Operating mode for the stateful sentinel sensor tracker.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SentinelOperatingMode {
    /// Standard mode: an initial unavailable reading sheds Tier-2 only; a
    /// mid-session live-to-unavailable dropout latches the full kill switch.
    Standard,
    /// Strict hardware mode: any unavailable sensor reading (including the
    /// first observation) latches the full kill switch immediately.
    StrictHardware,
}

/// Persisted contents of the sensor kill-switch latch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedSensorLatch {
    pub reason: String,
    pub epoch_ms: u64,
}

/// Fail-closed error returned by persisted sensor kill-switch latch helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelLatchError(pub String);

impl fmt::Display for SentinelLatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SentinelLatchError {}

fn sensor_latch_path(root: &Path) -> PathBuf {
    root.join(SENSOR_KILLSWITCH_LATCH_FILE)
}

fn canonical_sensor_root(workspace_root: &Path) -> Result<PathBuf, SentinelLatchError> {
    let root = fs::canonicalize(workspace_root).map_err(|e| {
        SentinelLatchError(format!(
            "invalid workspace root for sensor kill-switch latch: {e}"
        ))
    })?;
    if !root.is_dir() {
        return Err(SentinelLatchError(
            "sensor kill-switch workspace root is not a directory".into(),
        ));
    }
    Ok(root)
}

fn sensor_mac_key() -> Result<[u8; 32], SentinelLatchError> {
    load_or_create_machine_anchor_key().map_err(|e| {
        SentinelLatchError(format!(
            "machine anchor key unavailable for sensor kill-switch latch: {e}"
        ))
    })
}

fn safe_sensor_latch_meta(meta: &fs::Metadata) -> bool {
    // SAFETY: geteuid takes no arguments and has no failure mode.
    let euid = unsafe { libc::geteuid() };
    !meta.file_type().is_symlink()
        && meta.is_file()
        && meta.uid() == euid
        && meta.nlink() == 1
        && meta.mode() & 0o7777 == 0o600
        && meta.len() <= SENSOR_LATCH_MAX_BYTES
}

fn valid_latch_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Keyed BLAKE3 MAC bound to the machine anchor key, this stream name and the
/// canonical workspace root (matching the sealed-store `Signer::mac` framing).
fn sensor_mac(key: &[u8; 32], domain: &[u8], root: &Path, fields: &[&[u8]]) -> String {
    let prefix = sealed::frame(&[
        domain,
        SENSOR_STREAM_NAME.as_bytes(),
        root.as_os_str().as_bytes(),
    ]);
    let payload = sealed::frame(fields);
    let parts = [prefix.as_ptr(), payload.as_ptr()];
    let lens = [prefix.len(), payload.len()];
    let mut out = [0u8; 32];
    // SAFETY: `key` is 32 bytes, both framed slices are live, and `out` is 32 bytes.
    unsafe {
        wright_blake3_keyed_hash_parts(
            key.as_ptr(),
            parts.as_ptr(),
            lens.as_ptr(),
            parts.len(),
            out.as_mut_ptr(),
            out.len(),
        );
    }
    hex_32(&out)
}

fn encode_sensor_marker_text(key: &[u8; 32], root: &Path) -> String {
    let anchor = sensor_mac(key, SENSOR_LATCH_MARKER_DOMAIN, root, &[]);
    format!("{SENSOR_INIT_MARKER_MAGIC}\n{anchor}\n")
}

fn parse_sensor_marker_content(
    text: &str,
    key: &[u8; 32],
    root: &Path,
) -> Result<String, SentinelLatchError> {
    let mut lines = text.lines();
    if lines.next() != Some(SENSOR_INIT_MARKER_MAGIC) {
        return Err(SentinelLatchError(
            "malformed sensor kill-switch initialization marker".into(),
        ));
    }
    let Some(stored_mac) = lines.next() else {
        return Err(SentinelLatchError(
            "malformed sensor kill-switch initialization marker".into(),
        ));
    };
    if lines.next().is_some() {
        return Err(SentinelLatchError(
            "unexpected trailing sensor kill-switch initialization marker fields".into(),
        ));
    }
    let expected = sensor_mac(key, SENSOR_LATCH_MARKER_DOMAIN, root, &[]);
    if !sealed::matches_mac(stored_mac, &expected) {
        return Err(SentinelLatchError(
            "sensor kill-switch initialization marker MAC mismatch (tampered or transplanted)"
                .into(),
        ));
    }
    Ok(expected)
}

fn read_sensor_aux_file(
    root: &Path,
    file_name: &str,
) -> Result<Option<String>, SentinelLatchError> {
    let path = root.join(file_name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SentinelLatchError(format!(
                "{file_name} unreadable: {e}"
            )));
        }
    };
    if !safe_sensor_latch_meta(&meta) {
        return Err(SentinelLatchError(format!(
            "unsafe {file_name} metadata"
        )));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| SentinelLatchError(format!("cannot open {file_name}")))?;
    let fd_meta = file
        .metadata()
        .map_err(|_| SentinelLatchError(format!("cannot stat {file_name}")))?;
    // SAFETY: geteuid takes no arguments and has no failure mode.
    let euid = unsafe { libc::geteuid() };
    if !fd_meta.is_file()
        || fd_meta.uid() != euid
        || fd_meta.nlink() != 1
        || fd_meta.mode() & 0o7777 != 0o600
        || (fd_meta.dev(), fd_meta.ino()) != (meta.dev(), meta.ino())
    {
        return Err(SentinelLatchError(format!(
            "{file_name} changed during verification"
        )));
    }
    if fd_meta.len() > SENSOR_LATCH_MAX_BYTES {
        return Err(SentinelLatchError(format!("oversized {file_name}")));
    }
    let mut text = String::new();
    file.take(SENSOR_LATCH_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| SentinelLatchError(format!("{file_name} is not readable UTF-8")))?;
    if text.len() as u64 > SENSOR_LATCH_MAX_BYTES {
        return Err(SentinelLatchError(format!("oversized {file_name}")));
    }
    Ok(Some(text))
}

fn rename_sensor_aux_at(
    dir: &fs::File,
    from_name: &str,
    to_name: &str,
) -> std::io::Result<()> {
    let from = CString::new(from_name)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid temp file name"))?;
    let to = CString::new(to_name)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid target file name"))?;
    // SAFETY: both names are NUL-terminated and the directory fd remains live.
    let rc = unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn write_sensor_aux_file(
    root: &Path,
    file_name: &str,
    text: &str,
) -> Result<(), SentinelLatchError> {
    let path = root.join(file_name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !safe_sensor_latch_meta(&meta) => {
            return Err(SentinelLatchError(format!(
                "unsafe existing {file_name} path"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(SentinelLatchError(format!("{file_name} unreadable: {e}"))),
    }
    let dir = fs::File::open(root)
        .map_err(|e| SentinelLatchError(format!("cannot open sensor workspace root: {e}")))?;
    for _ in 0..8 {
        let nonce = SENSOR_LATCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".wright-sensor-killswitch.tmp.{}.{}",
            std::process::id(),
            nonce
        );
        let tmp_path = root.join(&tmp_name);
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(SentinelLatchError(format!(
                    "cannot create {file_name} temp file: {e}"
                )));
            }
        };
        let write_res = (|| -> std::io::Result<()> {
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            rename_sensor_aux_at(&dir, &tmp_name, file_name)?;
            dir.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SentinelLatchError(format!(
                "cannot persist {file_name}: {e}"
            )));
        }
        return Ok(());
    }
    Err(SentinelLatchError(format!(
        "cannot allocate {file_name} temp file"
    )))
}

fn read_sensor_marker(
    root: &Path,
    key: &[u8; 32],
) -> Result<Option<String>, SentinelLatchError> {
    match read_sensor_aux_file(root, SENSOR_KILLSWITCH_INIT_MARKER_FILE)? {
        None => Ok(None),
        Some(text) => parse_sensor_marker_content(&text, key, root).map(Some),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SignedSensorLatch {
    armed: bool,
    reason: String,
    epoch_ms: u64,
}

fn encode_sensor_latch_text(
    key: &[u8; 32],
    root: &Path,
    armed: bool,
    reason: &str,
    epoch_ms: u64,
    marker_anchor: &str,
) -> String {
    let state = if armed { "ARMED" } else { "CLEARED" };
    let epoch = epoch_ms.to_string();
    let mac = sensor_mac(
        key,
        SENSOR_LATCH_DOMAIN,
        root,
        &[
            state.as_bytes(),
            reason.as_bytes(),
            epoch.as_bytes(),
            marker_anchor.as_bytes(),
        ],
    );
    format!("{SENSOR_LATCH_MAGIC}\n{state}\n{reason}\n{epoch}\n{mac}\n")
}

fn parse_sensor_latch_content(
    text: &str,
    key: &[u8; 32],
    root: &Path,
    marker_anchor: &str,
) -> Result<SignedSensorLatch, SentinelLatchError> {
    let mut lines = text.lines();
    if lines.next() != Some(SENSOR_LATCH_MAGIC) {
        return Err(SentinelLatchError(
            "malformed sensor kill-switch latch magic".into(),
        ));
    }
    let state = lines
        .next()
        .filter(|state| *state == "ARMED" || *state == "CLEARED")
        .ok_or_else(|| SentinelLatchError("malformed sensor kill-switch latch state".into()))?;
    let reason = lines
        .next()
        .filter(|reason| valid_latch_reason(reason))
        .ok_or_else(|| SentinelLatchError("malformed sensor kill-switch latch reason".into()))?;
    let epoch_raw = lines
        .next()
        .ok_or_else(|| SentinelLatchError("malformed sensor kill-switch latch epoch".into()))?;
    let epoch_ms = epoch_raw
        .parse::<u64>()
        .map_err(|_| SentinelLatchError("malformed sensor kill-switch latch epoch".into()))?;
    let stored_mac = lines
        .next()
        .filter(|mac| mac.len() == 64)
        .ok_or_else(|| SentinelLatchError("malformed sensor kill-switch latch MAC".into()))?;
    if lines.next().is_some() {
        return Err(SentinelLatchError(
            "unexpected trailing sensor kill-switch latch fields".into(),
        ));
    }
    let expected_mac = sensor_mac(
        key,
        SENSOR_LATCH_DOMAIN,
        root,
        &[
            state.as_bytes(),
            reason.as_bytes(),
            epoch_raw.as_bytes(),
            marker_anchor.as_bytes(),
        ],
    );
    if !sealed::matches_mac(stored_mac, &expected_mac) {
        return Err(SentinelLatchError(
            "sensor kill-switch latch MAC mismatch (tampered or transplanted)".into(),
        ));
    }
    Ok(SignedSensorLatch {
        armed: state == "ARMED",
        reason: reason.to_string(),
        epoch_ms,
    })
}

fn read_sensor_latch_record(
    root: &Path,
    key: &[u8; 32],
    marker_anchor: &str,
) -> Result<Option<SignedSensorLatch>, SentinelLatchError> {
    match read_sensor_aux_file(root, SENSOR_KILLSWITCH_LATCH_FILE)? {
        None => Ok(None),
        Some(text) => parse_sensor_latch_content(&text, key, root, marker_anchor).map(Some),
    }
}

/// Explicitly provisions the workspace-scoped authenticated sensor
/// kill-switch latch store (marker + signed `CLEARED` baseline record).
///
/// Runtime reads/writes never create or reset this store implicitly. Calling
/// this on an already-provisioned workspace verifies the existing marker and
/// latch and returns `Ok(())` without disarming or rewriting state.
pub fn initialize_sensor_killswitch_store(
    workspace_root: &Path,
) -> Result<(), SentinelLatchError> {
    let root = canonical_sensor_root(workspace_root)?;
    let key = sensor_mac_key()?;
    if let Some(marker_anchor) = read_sensor_marker(&root, &key)? {
        match read_sensor_latch_record(&root, &key, &marker_anchor)? {
            Some(_) => return Ok(()),
            None => {
                return Err(SentinelLatchError(
                    "initialized sensor kill-switch latch store is missing its persisted latch"
                        .into(),
                ));
            }
        }
    }
    match fs::symlink_metadata(sensor_latch_path(&root)) {
        Ok(_) => {
            return Err(SentinelLatchError(
                "refusing to adopt uninitialized sensor kill-switch latch without provisioning marker"
                    .into(),
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SentinelLatchError(format!(
                "sensor kill-switch latch unreadable: {e}"
            )));
        }
    }
    let marker_anchor = sensor_mac(&key, SENSOR_LATCH_MARKER_DOMAIN, &root, &[]);
    let latch_text = encode_sensor_latch_text(
        &key,
        &root,
        false,
        "OPERATOR_CLEAR",
        epoch_ms(),
        &marker_anchor,
    );
    write_sensor_aux_file(&root, SENSOR_KILLSWITCH_LATCH_FILE, &latch_text)?;
    let marker_text = encode_sensor_marker_text(&key, &root);
    if let Err(e) =
        write_sensor_aux_file(&root, SENSOR_KILLSWITCH_INIT_MARKER_FILE, &marker_text)
    {
        let _ = fs::remove_file(sensor_latch_path(&root));
        return Err(e);
    }
    Ok(())
}

/// Backwards-compatible alias for [`initialize_sensor_killswitch_store`].
pub fn initialize_sensor_killswitch_latch_store(
    workspace_root: &Path,
) -> Result<(), SentinelLatchError> {
    initialize_sensor_killswitch_store(workspace_root)
}

/// Reads and verifies the persisted sensor kill-switch latch at `workspace_root`.
///
/// Missing markers, missing latches in an initialized workspace, unsafe
/// metadata (symlink, wrong owner/mode/nlink, oversized), malformed content,
/// tampered MACs, or cross-workspace transplants all fail closed with an error.
/// `Ok(None)` is returned only for a valid authenticated `CLEARED` record.
pub fn read_persisted_sensor_killswitch_latch(
    workspace_root: &Path,
) -> Result<Option<PersistedSensorLatch>, SentinelLatchError> {
    let root = canonical_sensor_root(workspace_root)?;
    let key = sensor_mac_key()?;
    let Some(marker_anchor) = read_sensor_marker(&root, &key)? else {
        return Err(SentinelLatchError(
            "sensor kill-switch latch store is not initialized or its provisioning marker is missing"
                .into(),
        ));
    };
    let Some(record) = read_sensor_latch_record(&root, &key, &marker_anchor)? else {
        return Err(SentinelLatchError(
            "initialized sensor kill-switch latch store is missing its persisted latch".into(),
        ));
    };
    if record.armed {
        Ok(Some(PersistedSensorLatch {
            reason: record.reason,
            epoch_ms: record.epoch_ms,
        }))
    } else {
        Ok(None)
    }
}

/// Atomically persists an authenticated authoritative sensor kill-switch latch
/// at the workspace root. Requires an already-initialized store and a valid
/// existing latch record; never creates a marker or adopts a missing latch.
pub fn write_persisted_sensor_killswitch_latch(
    workspace_root: &Path,
    reason: &str,
) -> Result<(), SentinelLatchError> {
    if !valid_latch_reason(reason) {
        return Err(SentinelLatchError(
            "invalid sensor kill-switch latch reason".into(),
        ));
    }
    let root = canonical_sensor_root(workspace_root)?;
    let key = sensor_mac_key()?;
    let Some(marker_anchor) = read_sensor_marker(&root, &key)? else {
        return Err(SentinelLatchError(
            "sensor kill-switch latch store is not initialized; explicit provisioning required"
                .into(),
        ));
    };
    if read_sensor_latch_record(&root, &key, &marker_anchor)?.is_none() {
        return Err(SentinelLatchError(
            "initialized sensor kill-switch latch store is missing its persisted latch; refusing to auto-create"
                .into(),
        ));
    }
    let text = encode_sensor_latch_text(
        &key,
        &root,
        true,
        reason,
        epoch_ms(),
        &marker_anchor,
    );
    write_sensor_aux_file(&root, SENSOR_KILLSWITCH_LATCH_FILE, &text)
}

/// Explicitly clears the persisted sensor kill-switch latch by replacing it
/// with an authenticated `CLEARED` tombstone record. Production callers must
/// gate this behind a verified Tier-3 human operator flow (or a successful
/// `mde_policy` disarm). Uninitialized workspaces and missing/tampered latches
/// fail closed; this never auto-creates or rewrites an invalid state.
pub fn clear_persisted_sensor_killswitch_latch(
    workspace_root: &Path,
) -> Result<(), SentinelLatchError> {
    let root = canonical_sensor_root(workspace_root)?;
    let key = sensor_mac_key()?;
    let Some(marker_anchor) = read_sensor_marker(&root, &key)? else {
        return Err(SentinelLatchError(
            "sensor kill-switch latch store is not initialized; refusing to clear".into(),
        ));
    };
    let Some(existing) = read_sensor_latch_record(&root, &key, &marker_anchor)? else {
        return Err(SentinelLatchError(
            "initialized sensor kill-switch latch store is missing its persisted latch; refusing to auto-create"
                .into(),
        ));
    };
    if !existing.armed {
        return Ok(());
    }
    let text = encode_sensor_latch_text(
        &key,
        &root,
        false,
        "OPERATOR_CLEAR",
        epoch_ms(),
        &marker_anchor,
    );
    write_sensor_aux_file(&root, SENSOR_KILLSWITCH_LATCH_FILE, &text)
}

/// Stateful detector for live-to-unavailable sensor transitions, strict
/// hardware mode, and the persisted authoritative kill-switch latch.
///
/// Callers must retain one tracker per workspace across ticks. The stateless
/// [`SentinelSensorState::from_live`] helper cannot detect dropouts by itself.
#[derive(Clone, Debug, Default)]
pub struct SentinelSensorTracker {
    thermal_was_live: bool,
    memory_was_live: bool,
    latch_engaged: bool,
    thermal_clamped_was: bool,
    memory_pressured_was: bool,
}

impl SentinelSensorTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the in-memory kill-switch latch is engaged.
    pub fn is_latch_engaged(&self) -> bool {
        self.latch_engaged
    }

    /// Evaluates one tick with injected sensor state, latching a full kill
    /// switch on a live-to-unavailable transition or strict-hardware fault and
    /// persisting the authoritative latch under `inputs.workspace_root`.
    pub fn evaluate(
        &mut self,
        inputs: &SentinelInputs,
        sensors: &SentinelSensorState,
        mode: SentinelOperatingMode,
    ) -> SentinelSnapshot {
        let thermal_live = sensors.thermal.is_available();
        let memory_live = sensors.memory.is_available();
        let dropout_now = (self.thermal_was_live && !thermal_live)
            || (self.memory_was_live && !memory_live);
        let strict_unavailable =
            mode == SentinelOperatingMode::StrictHardware && (!thermal_live || !memory_live);
        let trigger_now = dropout_now || strict_unavailable;

        if thermal_live {
            self.thermal_was_live = true;
        }
        if memory_live {
            self.memory_was_live = true;
        }

        let ws = inputs.workspace_root.trim();
        let mut persisted_present = false;
        let mut latch_read_ok = false;
        let mut latch_error: Option<String> = None;

        if ws.is_empty() {
            if trigger_now || self.latch_engaged {
                latch_error = Some(
                    "workspace_root empty: sensor kill-switch latch cannot be persisted".into(),
                );
            }
        } else {
            match read_persisted_sensor_killswitch_latch(Path::new(ws)) {
                Ok(Some(_)) => {
                    persisted_present = true;
                    latch_read_ok = true;
                    self.latch_engaged = true;
                }
                Ok(None) => {
                    latch_read_ok = true;
                }
                Err(e) => {
                    // Tampered/unreadable latch fails closed without overwriting evidence.
                    self.latch_engaged = true;
                    latch_error = Some(e.to_string());
                }
            }
        }

        if trigger_now || persisted_present {
            self.latch_engaged = true;
        }

        if self.latch_engaged {
            if ws.is_empty() {
                if latch_error.is_none() {
                    latch_error = Some(
                        "workspace_root empty: sensor kill-switch latch cannot be persisted".into(),
                    );
                }
            } else if latch_read_ok && !persisted_present {
                let reason = if strict_unavailable && !dropout_now {
                    "STRICT_HARDWARE_UNAVAILABLE"
                } else {
                    "SENSOR_DROPOUT"
                };
                if let Err(e) = write_persisted_sensor_killswitch_latch(Path::new(ws), reason) {
                    latch_error = Some(e.to_string());
                }
            }
        }

        let thermal_clamped = match sensors.thermal {
            SensorState::Available(milli) => {
                thermal_clamp_engaged(milli, self.thermal_clamped_was)
                    || sensors.thermal_dt_milli_per_sec >= THERMAL_RAMP_MILLI_PER_SEC
            }
            SensorState::Unavailable => false,
        };
        let memory_pressure = match sensors.memory {
            SensorState::Available(pct) => memory_guard_engaged(pct, self.memory_pressured_was),
            SensorState::Unavailable => false,
        };
        if sensors.thermal.is_available() {
            self.thermal_clamped_was = thermal_clamped;
        }
        if sensors.memory.is_available() {
            self.memory_pressured_was = memory_pressure;
        }

        let effective = SentinelSensorState {
            thermal: sensors.thermal,
            thermal_dt_milli_per_sec: sensors.thermal_dt_milli_per_sec,
            memory: sensors.memory,
            mid_session_dropout: sensors.mid_session_dropout || self.latch_engaged,
        };
        evaluate_sentinel_core(
            inputs,
            &effective,
            mode,
            Some((thermal_clamped, memory_pressure)),
            latch_error,
        )
    }

    /// Probes the live host sensors and evaluates one stateful tick.
    pub fn observe_live(
        &mut self,
        inputs: &SentinelInputs,
        mode: SentinelOperatingMode,
    ) -> SentinelSnapshot {
        let live = SentinelSensorState::from_live();
        self.evaluate(inputs, &live, mode)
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
    /// Background Tier-2 concurrency cap: `2` normally, `1` under thermal or
    /// memory pressure, `0` when a sensor is unavailable or dropout is latched.
    pub lane_b_concurrency_cap: u8,
    /// Whether the thermal sensor was available for this evaluation.
    pub thermal_sensor_available: bool,
    /// Whether the host-memory sensor was available for this evaluation.
    pub mem_sensor_available: bool,
    /// True when either sensor was explicitly unavailable (Tier-2 shed; in
    /// strict hardware mode or after a dropout latch this also halts).
    pub sensor_unavailable: bool,
    /// True when the mid-session dropout latch was supplied or statefully detected.
    pub mid_session_dropout_latched: bool,
    /// True when the effective full kill switch is engaged (operator kill
    /// switch, dropout latch, or strict-hardware sensor latch).
    pub kill_switch_active: bool,
    /// True when the sensor dropout / strict-hardware latch engaged the kill switch.
    pub sensor_latch_engaged: bool,
    /// True when this evaluation ran in strict hardware mode.
    pub strict_hardware_mode: bool,
    /// Diagnostic error when the authoritative kill-switch latch could not be
    /// persisted or read (the in-memory kill switch remains engaged regardless).
    pub latch_persistence_error: Option<String>,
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
///
/// Legacy compatibility entry point: it treats the thermal/memory fields in
/// `inputs` as available readings. Callers with explicit sensor state should use
/// [`evaluate_sentinel_with_sensor_state`] or [`evaluate_live_sentinel`].
pub fn evaluate_sentinel(inputs: &SentinelInputs) -> SentinelSnapshot {
    evaluate_sentinel_with_sensor_state(
        inputs,
        &SentinelSensorState {
            thermal: SensorState::Available(inputs.thermal_c_milli),
            thermal_dt_milli_per_sec: inputs.thermal_dt_milli_per_sec,
            memory: SensorState::Available(inputs.host_mem_avail_pct),
            mid_session_dropout: false,
        },
    )
}

/// Evaluates the sentinel using fresh live sensor probes with explicit
/// availability state. This stateless entry point cannot detect a mid-session
/// dropout transition; use [`SentinelSensorTracker`] for stateful latching.
/// Unavailable sensors shed Tier-2 concurrency to 0 and emit a CDDRM diagnostic.
pub fn evaluate_live_sentinel(inputs: &SentinelInputs) -> SentinelSnapshot {
    evaluate_sentinel_with_sensor_state(inputs, &SentinelSensorState::from_live())
}

/// Evaluates the security and active-resource sentinel using explicit sensor
/// availability state alongside the non-sensor `inputs` fields (standard mode).
pub fn evaluate_sentinel_with_sensor_state(
    inputs: &SentinelInputs,
    sensors: &SentinelSensorState,
) -> SentinelSnapshot {
    evaluate_sentinel_core(
        inputs,
        sensors,
        SentinelOperatingMode::Standard,
        None,
        None,
    )
}

/// Evaluates the sentinel in an explicit operating mode without stateful
/// transition tracking. An explicit `mid_session_dropout` latch always trips
/// the full kill switch; strict hardware mode also latches on any unavailable
/// sensor reading.
pub fn evaluate_sentinel_in_mode(
    inputs: &SentinelInputs,
    sensors: &SentinelSensorState,
    mode: SentinelOperatingMode,
) -> SentinelSnapshot {
    evaluate_sentinel_core(inputs, sensors, mode, None, None)
}

fn evaluate_sentinel_core(
    inputs: &SentinelInputs,
    sensors: &SentinelSensorState,
    mode: SentinelOperatingMode,
    hysteresis_override: Option<(bool, bool)>,
    latch_persistence_error: Option<String>,
) -> SentinelSnapshot {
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

    if !inputs.agents_enabled {
        alerts.push(alert(
            "INFO",
            "AGENTS_DISABLED",
            "Autonomous agent execution is disabled by policy; passive sentinel observation only",
            KINEMATIC_SWEEP,
        ));
    }

    let thermal_sensor_available = sensors.thermal.is_available();
    let mem_sensor_available = sensors.memory.is_available();
    let sensor_unavailable = !thermal_sensor_available || !mem_sensor_available;
    let dropout_latched = sensors.mid_session_dropout;
    let strict_hardware_mode = mode == SentinelOperatingMode::StrictHardware;
    let strict_latch = strict_hardware_mode && sensor_unavailable;
    let sensor_latch_engaged = dropout_latched || strict_latch;
    let kill_switch_active = inputs.kill_switch_active || sensor_latch_engaged;
    let tier2_shed = sensor_unavailable || sensor_latch_engaged;

    if kill_switch_active {
        let message = if dropout_latched {
            "Mid-session sensor dropout latched the full kill switch; privileged mutations are halted"
        } else if strict_latch {
            "Strict hardware mode: unavailable sensor latched the full kill switch; privileged mutations are halted"
        } else {
            "Human sovereignty kill-switch is active; privileged mutations are halted"
        };
        alerts.push(alert(
            "CRITICAL",
            "KILL_SWITCH_ENGAGED",
            message,
            KINEMATIC_KILLSWITCH,
        ));
    }

    let (thermal_clamped, memory_pressure) = match hysteresis_override {
        Some((thermal, memory)) => (
            thermal && thermal_sensor_available,
            memory && mem_sensor_available,
        ),
        None => {
            let thermal = match sensors.thermal {
                SensorState::Available(thermal_c_milli) => {
                    thermal_c_milli >= THERMAL_CLAMP_C_MILLI
                        || sensors.thermal_dt_milli_per_sec >= THERMAL_RAMP_MILLI_PER_SEC
                }
                SensorState::Unavailable => false,
            };
            let memory = match sensors.memory {
                SensorState::Available(host_mem_avail_pct) => {
                    host_mem_avail_pct < MEMORY_PRESSURE_PCT
                }
                SensorState::Unavailable => false,
            };
            (thermal, memory)
        }
    };
    let lane_b_concurrency_cap: u8 = if tier2_shed {
        0
    } else if thermal_clamped || memory_pressure {
        1
    } else {
        2
    };

    let mut resource_efficiency_score: u8 = 100;
    if inputs.active_background_jobs > u32::from(LANE_B_MAX_NOMINAL) {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(10);
        alerts.push(alert(
            "WARN",
            "BACKGROUND_LOAD",
            format!(
                "Active background jobs ({}) exceed the nominal Lane B cap ({})",
                inputs.active_background_jobs, LANE_B_MAX_NOMINAL
            ),
            KINEMATIC_REBALANCE,
        ));
    }
    if thermal_clamped && let Some(thermal_c_milli) = sensors.thermal.value() {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(30);
        alerts.push(alert(
            "WARN",
            "THERMAL_CLAMP",
            format!(
                "Thermal envelope exceeded ({} mC, {} mC/s)",
                thermal_c_milli, sensors.thermal_dt_milli_per_sec
            ),
            KINEMATIC_REBALANCE,
        ));
        mitigations.push(THERMAL_MITIGATION.to_string());
    }

    if memory_pressure && let Some(host_mem_avail_pct) = sensors.memory.value() {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(25);
        alerts.push(alert(
            "WARN",
            "MEMORY_PRESSURE",
            format!(
                "Available host memory is {}% (< {}%)",
                host_mem_avail_pct, MEMORY_PRESSURE_PCT
            ),
            KINEMATIC_REBALANCE,
        ));
        mitigations.push(MEMORY_MITIGATION.to_string());
    }

    if sensor_unavailable {
        resource_efficiency_score = resource_efficiency_score.saturating_sub(30);
        let missing = match (thermal_sensor_available, mem_sensor_available) {
            (false, false) => "thermal and memory sensors",
            (false, true) => "thermal sensor",
            (true, false) => "memory sensor",
            (true, true) => "",
        };
        alerts.push(alert(
            "WARN",
            SENSOR_UNAVAILABLE_CODE,
            format!(
                "CDDRM diagnostic: {missing} unavailable; Tier-2 background/swarm concurrency shed to 0 without fabricating readings. Lane A remains protected."
            ),
            KINEMATIC_REBALANCE,
        ));
        mitigations.push(SENSOR_UNAVAILABLE_MITIGATION.to_string());
    }

    if strict_latch {
        alerts.push(alert(
            "CRITICAL",
            STRICT_HARDWARE_LATCH_CODE,
            "CDDRM diagnostic: strict hardware mode observed an unavailable sensor; the full kill switch is latched until explicit Tier-3 operator recovery",
            KINEMATIC_KILLSWITCH,
        ));
        mitigations.push(STRICT_HARDWARE_LATCH_MITIGATION.to_string());
    }

    if dropout_latched {
        if !sensor_unavailable {
            resource_efficiency_score = resource_efficiency_score.saturating_sub(10);
        }
        alerts.push(alert(
            "CRITICAL",
            SENSOR_DROPOUT_LATCHED_CODE,
            "CDDRM diagnostic: mid-session sensor dropout latched (sensor was live then vanished); Tier-2 background/swarm work stays shed and the full global kill switch is engaged",
            KINEMATIC_KILLSWITCH,
        ));
        mitigations.push(SENSOR_DROPOUT_MITIGATION.to_string());
    }

    if let Some(ref persistence_error) = latch_persistence_error {
        alerts.push(alert(
            "CRITICAL",
            "SENSOR_KILLSWITCH_LATCH_PERSISTENCE_ERROR",
            format!(
                "Sensor kill-switch latch could not be persisted or read ({persistence_error}); in-memory kill switch remains engaged (fail-closed)"
            ),
            KINEMATIC_KILLSWITCH,
        ));
        mitigations.push(
            "In-memory sensor kill-switch latch remains engaged until persistent storage is repaired"
                .to_string(),
        );
    }

    let posture = if kill_switch_active {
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
        thermal_sensor_available,
        mem_sensor_available,
        sensor_unavailable,
        mid_session_dropout_latched: dropout_latched,
        kill_switch_active,
        sensor_latch_engaged,
        strict_hardware_mode,
        latch_persistence_error,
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
    frame.push(u8::from(snapshot.kill_switch_active));
    frame.push(u8::from(snapshot.sensor_latch_engaged));
    frame.push(u8::from(snapshot.strict_hardware_mode));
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
        // Isolated per-thread test machine anchor key/state (never real HOME).
        crate::vcs::ensure_test_machine_anchor_key();
        static TEMP_WS_SEQ: AtomicU64 = AtomicU64::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "wright-oss-sentinel-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp workspace");
        root
    }

    fn cleanup_workspace(root: &Path) {
        for name in [
            SENSOR_KILLSWITCH_LATCH_FILE,
            SENSOR_KILLSWITCH_INIT_MARKER_FILE,
        ] {
            match std::fs::remove_file(root.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => panic!("remove {name}: {e}"),
            }
        }
        std::fs::remove_dir(root).expect("remove temp workspace");
    }

    fn live_sensor_state() -> SentinelSensorState {
        SentinelSensorState {
            thermal: SensorState::Available(60_000),
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Available(60),
            mid_session_dropout: false,
        }
    }

    fn dropped_thermal_state() -> SentinelSensorState {
        SentinelSensorState {
            thermal: SensorState::Unavailable,
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Available(60),
            mid_session_dropout: false,
        }
    }

    fn has_alert(snapshot: &SentinelSnapshot, code: &str) -> bool {
        snapshot.alerts.iter().any(|alert| alert.code == code)
    }

    #[test]
    fn nominal_airgap_posture_scores_full_and_emits_no_alerts() {
        let inputs = nominal_inputs();
        assert!(!inputs.allow_loopback_probe, "air-gap must be the default");
        let snapshot = evaluate_sentinel(&inputs);

        assert_eq!(snapshot.posture, "SOVEREIGN_NOMINAL");
        assert_eq!(snapshot.security_score, 100);
        assert_eq!(snapshot.resource_efficiency_score, 100);
        assert!(snapshot.alerts.is_empty());
        assert!(!snapshot.kill_switch_active);
        assert!(!snapshot.sensor_latch_engaged);
        assert!(!snapshot.strict_hardware_mode);
        assert!(snapshot.latch_persistence_error.is_none());
        assert!(snapshot.active_mitigations.is_empty());
        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.lane_b_concurrency_cap, 2);
        assert!(snapshot.thermal_sensor_available);
        assert!(snapshot.mem_sensor_available);
        assert!(!snapshot.sensor_unavailable);
        assert!(!snapshot.mid_session_dropout_latched);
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

    #[test]
    fn explicit_unavailable_sensors_shed_tier2_without_kill_switch() {
        let inputs = nominal_inputs();
        let sensors = SentinelSensorState::unavailable();
        let snapshot = evaluate_sentinel_with_sensor_state(&inputs, &sensors);

        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.posture, "ADAPTIVE_GUARD");
        assert_eq!(snapshot.security_score, 100);
        assert_eq!(snapshot.lane_b_concurrency_cap, 0);
        assert!(snapshot.sensor_unavailable);
        assert!(!snapshot.thermal_sensor_available);
        assert!(!snapshot.mem_sensor_available);
        assert!(!snapshot.mid_session_dropout_latched);
        assert!(snapshot.resource_efficiency_score < 100);
        assert!(has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
        assert!(
            snapshot
                .alerts
                .iter()
                .any(|a| a.code == SENSOR_UNAVAILABLE_CODE && a.severity == "WARN")
        );
        assert!(!has_alert(&snapshot, "THERMAL_CLAMP"));
        assert!(!has_alert(&snapshot, "MEMORY_PRESSURE"));
        assert!(!has_alert(&snapshot, "KILL_SWITCH_ENGAGED"));
        assert!(
            snapshot
                .active_mitigations
                .iter()
                .any(|m| m == SENSOR_UNAVAILABLE_MITIGATION)
        );
    }

    #[test]
    fn explicit_unavailable_thermal_ignores_fabricated_input_value() {
        let mut inputs = nominal_inputs();
        inputs.thermal_c_milli = 99_000;
        inputs.thermal_dt_milli_per_sec = 5_000;
        let sensors = SentinelSensorState {
            thermal: SensorState::Unavailable,
            thermal_dt_milli_per_sec: inputs.thermal_dt_milli_per_sec,
            memory: SensorState::Available(60),
            mid_session_dropout: false,
        };
        let snapshot = evaluate_sentinel_with_sensor_state(&inputs, &sensors);

        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.lane_b_concurrency_cap, 0);
        assert!(snapshot.sensor_unavailable);
        assert!(!snapshot.thermal_sensor_available);
        assert!(snapshot.mem_sensor_available);
        assert!(!has_alert(&snapshot, "THERMAL_CLAMP"));
        assert!(has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
        assert_eq!(snapshot.posture, "ADAPTIVE_GUARD");
    }

    #[test]
    fn explicit_unavailable_memory_ignores_fabricated_input_value() {
        let mut inputs = nominal_inputs();
        inputs.host_mem_avail_pct = 5;
        let sensors = SentinelSensorState {
            thermal: SensorState::Available(60_000),
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Unavailable,
            mid_session_dropout: false,
        };
        let snapshot = evaluate_sentinel_with_sensor_state(&inputs, &sensors);

        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.lane_b_concurrency_cap, 0);
        assert!(snapshot.sensor_unavailable);
        assert!(snapshot.thermal_sensor_available);
        assert!(!snapshot.mem_sensor_available);
        assert!(!has_alert(&snapshot, "MEMORY_PRESSURE"));
        assert!(has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
        assert_eq!(snapshot.posture, "ADAPTIVE_GUARD");
    }

    #[test]
    fn mid_session_dropout_latch_engages_full_kill_switch() {
        let inputs = nominal_inputs();
        let sensors = SentinelSensorState {
            thermal: SensorState::Available(60_000),
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Available(60),
            mid_session_dropout: true,
        };
        let snapshot = evaluate_sentinel_with_sensor_state(&inputs, &sensors);

        assert!(snapshot.lane_a_protected);
        assert!(!inputs.kill_switch_active);
        assert!(snapshot.kill_switch_active);
        assert!(snapshot.sensor_latch_engaged);
        assert_eq!(snapshot.posture, "SOVEREIGNTY_HALT");
        assert_eq!(snapshot.lane_b_concurrency_cap, 0);
        assert!(snapshot.mid_session_dropout_latched);
        assert!(!snapshot.sensor_unavailable);
        assert!(snapshot.thermal_sensor_available);
        assert!(snapshot.mem_sensor_available);
        assert!(has_alert(&snapshot, SENSOR_DROPOUT_LATCHED_CODE));
        assert!(
            snapshot
                .alerts
                .iter()
                .any(|a| a.code == "KILL_SWITCH_ENGAGED" && a.severity == "CRITICAL")
        );
        assert!(
            snapshot
                .alerts
                .iter()
                .any(|a| a.code == SENSOR_DROPOUT_LATCHED_CODE && a.severity == "CRITICAL")
        );
        assert!(
            snapshot
                .active_mitigations
                .iter()
                .any(|m| m == SENSOR_DROPOUT_MITIGATION)
        );
    }

    #[test]
    fn live_sentinel_exposes_probe_availability_without_fabrication() {
        let inputs = nominal_inputs();
        let thermal = read_live_thermal_state();
        let memory = read_live_mem_state();
        let snapshot = evaluate_live_sentinel(&inputs);
        let sensor_unavailable = !thermal.is_available() || !memory.is_available();

        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.thermal_sensor_available, thermal.is_available());
        assert_eq!(snapshot.mem_sensor_available, memory.is_available());
        assert_eq!(snapshot.sensor_unavailable, sensor_unavailable);
        if sensor_unavailable {
            assert_eq!(snapshot.lane_b_concurrency_cap, 0);
            assert!(has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
            assert_ne!(snapshot.posture, "SOVEREIGNTY_HALT");
        } else {
            assert!(snapshot.lane_b_concurrency_cap <= 2);
            assert!(!has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
        }
    }

    #[test]
    fn sensor_state_default_fails_closed_without_fabricated_readings() {
        let sensors = SentinelSensorState::default();
        assert_eq!(sensors.thermal, SensorState::Unavailable);
        assert_eq!(sensors.memory, SensorState::Unavailable);
        assert!(sensors.sensor_unavailable());

        let inputs = nominal_inputs();
        let snapshot = evaluate_sentinel_with_sensor_state(&inputs, &sensors);
        assert!(snapshot.lane_a_protected);
        assert!(snapshot.sensor_unavailable);
        assert_eq!(snapshot.lane_b_concurrency_cap, 0);
        assert!(has_alert(&snapshot, SENSOR_UNAVAILABLE_CODE));
        assert_ne!(snapshot.posture, "SOVEREIGNTY_HALT");
        assert!(!snapshot.kill_switch_active);
        assert!(!snapshot.sensor_latch_engaged);
    }

    #[test]
    fn default_inputs_fail_closed_and_never_claim_nominal_trust() {
        let inputs = SentinelInputs::default();
        assert!(!inputs.audit_chain_valid);
        assert!(!inputs.pq_authority_verified);
        assert!(!inputs.agents_enabled);
        assert!(!inputs.kill_switch_active);
        assert!(!inputs.allow_loopback_probe);
        assert_eq!(inputs.thermal_c_milli, THERMAL_CLAMP_C_MILLI);
        assert_eq!(inputs.host_mem_avail_pct, 0);

        let snapshot = evaluate_sentinel(&inputs);
        assert!(snapshot.lane_a_protected);
        assert_eq!(snapshot.posture, "SECURITY_ALERT");
        assert!(snapshot.security_score < 100);
        // Legacy numeric fields now carry clamp/guard values, so numeric-only
        // consumers fail closed even without explicit sensor state.
        assert_eq!(snapshot.lane_b_concurrency_cap, 1);
        assert!(has_alert(&snapshot, "THERMAL_CLAMP"));
        assert!(has_alert(&snapshot, "MEMORY_PRESSURE"));
        assert!(has_alert(&snapshot, "AUDIT_CHAIN_BROKEN"));
        assert!(has_alert(&snapshot, "PQ_DEGRADED"));
        assert!(has_alert(&snapshot, "AGENTS_DISABLED"));
        assert!(snapshot.airgap_offline);

        let sensors = SentinelSensorState::default();
        let snap_state = evaluate_sentinel_with_sensor_state(&inputs, &sensors);
        assert_eq!(snap_state.lane_b_concurrency_cap, 0);
        assert!(snap_state.security_score < 100);
        assert_eq!(snap_state.posture, "SECURITY_ALERT");
        assert!(!snap_state.kill_switch_active);
    }

    #[test]
    fn stateful_tracker_latches_injected_dropout_and_persists_across_restart() {
        let root = temp_workspace();
        initialize_sensor_killswitch_store(&root).expect("initialize sensor latch store");
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        let live = live_sensor_state();
        let dropped = dropped_thermal_state();

        let mut tracker = SentinelSensorTracker::new();
        let first = tracker.evaluate(&inputs, &live, SentinelOperatingMode::Standard);
        assert_eq!(first.posture, "SOVEREIGN_NOMINAL");
        assert!(!first.kill_switch_active);
        assert!(first.latch_persistence_error.is_none());

        let second = tracker.evaluate(&inputs, &dropped, SentinelOperatingMode::Standard);
        assert!(second.sensor_unavailable);
        assert!(second.mid_session_dropout_latched);
        assert!(second.sensor_latch_engaged);
        assert!(second.kill_switch_active);
        assert_eq!(second.posture, "SOVEREIGNTY_HALT");
        assert_eq!(second.lane_b_concurrency_cap, 0);
        assert!(second.lane_a_protected);
        assert!(has_alert(&second, SENSOR_DROPOUT_LATCHED_CODE));
        assert!(
            second
                .alerts
                .iter()
                .any(|a| a.code == "KILL_SWITCH_ENGAGED" && a.severity == "CRITICAL")
        );
        assert!(second.latch_persistence_error.is_none());
        assert!(tracker.is_latch_engaged());

        let persisted =
            read_persisted_sensor_killswitch_latch(&root).expect("read persisted latch");
        let persisted = persisted.expect("latch file must be persisted");
        assert_eq!(persisted.reason, "SENSOR_DROPOUT");

        // A fresh tracker (simulated restart) must honor the persisted latch even
        // when both sensors are healthy again.
        let mut restarted = SentinelSensorTracker::new();
        let third = restarted.evaluate(&inputs, &live, SentinelOperatingMode::Standard);
        assert!(third.kill_switch_active);
        assert!(third.sensor_latch_engaged);
        assert_eq!(third.posture, "SOVEREIGNTY_HALT");
        assert!(has_alert(&third, SENSOR_DROPOUT_LATCHED_CODE));

        // Explicit operator clear writes a signed CLEARED tombstone and allows
        // recovery without permitting silent latch deletion.
        clear_persisted_sensor_killswitch_latch(&root).expect("clear latch");
        assert!(
            read_persisted_sensor_killswitch_latch(&root)
                .expect("read cleared latch")
                .is_none()
        );
        assert!(root.join(SENSOR_KILLSWITCH_LATCH_FILE).is_file());
        let mut fresh = SentinelSensorTracker::new();
        let recovered = fresh.evaluate(&inputs, &live, SentinelOperatingMode::Standard);
        assert!(!recovered.kill_switch_active);
        cleanup_workspace(&root);
    }

    #[test]
    fn deleted_persisted_latch_fails_closed_for_initialized_workspace() {
        let root = temp_workspace();
        initialize_sensor_killswitch_store(&root).expect("initialize sensor latch store");
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        write_persisted_sensor_killswitch_latch(&root, "SENSOR_DROPOUT")
            .expect("arm authenticated latch");
        let latch_path = root.join(SENSOR_KILLSWITCH_LATCH_FILE);
        assert!(latch_path.is_file());

        std::fs::remove_file(&latch_path).expect("delete latch");
        let err = read_persisted_sensor_killswitch_latch(&root)
            .expect_err("deleted latch in initialized workspace must fail closed");
        assert!(err.to_string().contains("missing its persisted latch"));

        let mut restarted = SentinelSensorTracker::new();
        let snap = restarted.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(snap.kill_switch_active);
        assert!(snap.sensor_latch_engaged);
        assert_eq!(snap.posture, "SOVEREIGNTY_HALT");
        assert!(snap.latch_persistence_error.is_some());
        assert!(has_alert(&snap, "SENSOR_KILLSWITCH_LATCH_PERSISTENCE_ERROR"));
        assert!(!latch_path.exists(), "failed-closed read must not auto-create latch");
        assert!(root.join(SENSOR_KILLSWITCH_INIT_MARKER_FILE).is_file());
        assert!(clear_persisted_sensor_killswitch_latch(&root).is_err());
        assert!(!latch_path.exists());
        cleanup_workspace(&root);
    }

    #[test]
    fn tampered_latch_or_marker_fails_closed() {
        let root = temp_workspace();
        initialize_sensor_killswitch_store(&root).expect("initialize sensor latch store");
        let latch_path = root.join(SENSOR_KILLSWITCH_LATCH_FILE);
        let marker_path = root.join(SENSOR_KILLSWITCH_INIT_MARKER_FILE);
        write_persisted_sensor_killswitch_latch(&root, "SENSOR_DROPOUT")
            .expect("arm authenticated latch");
        let original = std::fs::read_to_string(&latch_path).expect("read latch");
        let tampered = original.replacen("SENSOR_DROPOUT", "SENSOR_TAMPERED", 1);
        assert_ne!(tampered, original);
        std::fs::write(&latch_path, &tampered).expect("tamper latch");
        let err = read_persisted_sensor_killswitch_latch(&root)
            .expect_err("tampered latch must fail closed");
        assert!(err.to_string().contains("MAC mismatch"));

        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        let mut tracker = SentinelSensorTracker::new();
        let snap = tracker.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(snap.kill_switch_active);
        assert!(snap.sensor_latch_engaged);
        assert_eq!(snap.posture, "SOVEREIGNTY_HALT");
        assert!(snap.latch_persistence_error.is_some());
        assert_eq!(
            std::fs::read_to_string(&latch_path).expect("read tampered latch"),
            tampered,
            "failed-closed tracker must not overwrite tampered evidence"
        );

        std::fs::write(&latch_path, &original).expect("restore valid latch");
        assert!(read_persisted_sensor_killswitch_latch(&root).expect("valid latch").is_some());
        let marker_text = std::fs::read_to_string(&marker_path).expect("read marker");
        let mut lines: Vec<String> = marker_text.lines().map(str::to_string).collect();
        lines[1] = if let Some(rest) = lines[1].strip_prefix('a') {
            format!("b{rest}")
        } else if let Some(rest) = lines[1].strip_prefix('0') {
            format!("1{rest}")
        } else {
            format!("{}", lines[1].replacen(|c: char| c.is_ascii_hexdigit(), "0", 1))
        };
        let tampered_marker = format!("{}\n{}\n", lines[0], lines[1]);
        assert_ne!(tampered_marker, marker_text);
        std::fs::write(&marker_path, tampered_marker).expect("tamper marker");
        let marker_err = read_persisted_sensor_killswitch_latch(&root)
            .expect_err("tampered initialization marker must fail closed");
        assert!(marker_err.to_string().contains("MAC mismatch"));

        let mut marker_tracker = SentinelSensorTracker::new();
        let marker_snap =
            marker_tracker.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(marker_snap.kill_switch_active);
        assert_eq!(marker_snap.posture, "SOVEREIGNTY_HALT");
        assert!(marker_snap.latch_persistence_error.is_some());
        cleanup_workspace(&root);
    }

    #[test]
    fn transplanted_latch_from_other_workspace_fails_closed() {
        let root_a = temp_workspace();
        let root_b = temp_workspace();
        initialize_sensor_killswitch_store(&root_a).expect("initialize workspace A");
        initialize_sensor_killswitch_store(&root_b).expect("initialize workspace B");
        write_persisted_sensor_killswitch_latch(&root_a, "SENSOR_DROPOUT")
            .expect("arm workspace A latch");
        let latch_bytes =
            std::fs::read(root_a.join(SENSOR_KILLSWITCH_LATCH_FILE)).expect("read A latch");
        std::fs::write(root_b.join(SENSOR_KILLSWITCH_LATCH_FILE), &latch_bytes)
            .expect("transplant A latch into B");

        let err = read_persisted_sensor_killswitch_latch(&root_b)
            .expect_err("cross-workspace transplanted latch must fail closed");
        assert!(err.to_string().contains("MAC mismatch"));
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root_b.to_string_lossy().into_owned();
        let mut tracker = SentinelSensorTracker::new();
        let snap = tracker.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(snap.kill_switch_active);
        assert_eq!(snap.posture, "SOVEREIGNTY_HALT");
        assert!(snap.latch_persistence_error.is_some());
        assert!(
            read_persisted_sensor_killswitch_latch(&root_a)
                .expect("workspace A latch remains valid")
                .is_some()
        );
        cleanup_workspace(&root_a);
        cleanup_workspace(&root_b);
    }

    #[test]
    fn uninitialized_workspace_fails_closed_without_auto_create_and_initializes_explicitly() {
        let root = temp_workspace();
        let marker_path = root.join(SENSOR_KILLSWITCH_INIT_MARKER_FILE);
        let latch_path = root.join(SENSOR_KILLSWITCH_LATCH_FILE);
        let err = read_persisted_sensor_killswitch_latch(&root)
            .expect_err("uninitialized workspace must fail closed");
        assert!(err.to_string().contains("not initialized"));
        assert!(write_persisted_sensor_killswitch_latch(&root, "SENSOR_DROPOUT").is_err());
        assert!(clear_persisted_sensor_killswitch_latch(&root).is_err());
        assert!(!marker_path.exists());
        assert!(!latch_path.exists());

        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        let mut tracker = SentinelSensorTracker::new();
        let snap = tracker.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(snap.kill_switch_active);
        assert!(snap.sensor_latch_engaged);
        assert_eq!(snap.posture, "SOVEREIGNTY_HALT");
        assert!(snap.latch_persistence_error.is_some());
        assert!(has_alert(&snap, "SENSOR_KILLSWITCH_LATCH_PERSISTENCE_ERROR"));
        assert!(!marker_path.exists());
        assert!(!latch_path.exists());

        initialize_sensor_killswitch_store(&root).expect("explicit initialization");
        assert!(marker_path.is_file());
        assert!(latch_path.is_file());
        assert!(
            read_persisted_sensor_killswitch_latch(&root)
                .expect("read cleared baseline")
                .is_none()
        );
        initialize_sensor_killswitch_store(&root).expect("idempotent initialization");
        let mut healthy = SentinelSensorTracker::new();
        let recovered = healthy.evaluate(&inputs, &live_sensor_state(), SentinelOperatingMode::Standard);
        assert!(!recovered.kill_switch_active);
        assert_eq!(recovered.posture, "SOVEREIGN_NOMINAL");
        assert!(recovered.latch_persistence_error.is_none());

        std::fs::remove_file(&marker_path).expect("delete initialization marker");
        assert!(read_persisted_sensor_killswitch_latch(&root).is_err());
        let mut after_marker_loss = SentinelSensorTracker::new();
        let lost = after_marker_loss.evaluate(
            &inputs,
            &live_sensor_state(),
            SentinelOperatingMode::Standard,
        );
        assert!(lost.kill_switch_active);
        assert_eq!(lost.posture, "SOVEREIGNTY_HALT");
        assert!(lost.latch_persistence_error.is_some());

        std::fs::remove_file(&latch_path).expect("delete latch too");
        let mut after_total_loss = SentinelSensorTracker::new();
        let gone = after_total_loss.evaluate(
            &inputs,
            &live_sensor_state(),
            SentinelOperatingMode::Standard,
        );
        assert!(gone.kill_switch_active);
        assert!(gone.latch_persistence_error.is_some());
        assert!(!marker_path.exists());
        assert!(!latch_path.exists());
        cleanup_workspace(&root);
    }

    #[test]
    fn strict_hardware_mode_latches_initial_unavailable_sensor() {
        let root = temp_workspace();
        initialize_sensor_killswitch_store(&root).expect("initialize sensor latch store");
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        let unavailable = SentinelSensorState::unavailable();

        // Standard stateless/mode evaluation sheds Tier-2 without latching on a
        // first-observation unavailable reading.
        let standard =
            evaluate_sentinel_in_mode(&inputs, &unavailable, SentinelOperatingMode::Standard);
        assert_eq!(standard.lane_b_concurrency_cap, 0);
        assert!(!standard.kill_switch_active);
        assert_ne!(standard.posture, "SOVEREIGNTY_HALT");

        let mut tracker = SentinelSensorTracker::new();
        let strict = tracker.evaluate(
            &inputs,
            &unavailable,
            SentinelOperatingMode::StrictHardware,
        );
        assert!(strict.strict_hardware_mode);
        assert!(strict.kill_switch_active);
        assert!(strict.sensor_latch_engaged);
        assert_eq!(strict.posture, "SOVEREIGNTY_HALT");
        assert!(has_alert(&strict, STRICT_HARDWARE_LATCH_CODE));
        assert!(has_alert(&strict, "KILL_SWITCH_ENGAGED"));
        assert!(strict.latch_persistence_error.is_none());
        let persisted =
            read_persisted_sensor_killswitch_latch(&root).expect("read persisted latch");
        assert_eq!(
            persisted.expect("strict latch persisted").reason,
            "STRICT_HARDWARE_UNAVAILABLE"
        );

        // In-memory fail-closed if no workspace root is supplied for persistence.
        let mut inputs_no_ws = nominal_inputs();
        inputs_no_ws.workspace_root.clear();
        let mut no_ws_tracker = SentinelSensorTracker::new();
        let no_ws = no_ws_tracker.evaluate(
            &inputs_no_ws,
            &unavailable,
            SentinelOperatingMode::StrictHardware,
        );
        assert!(no_ws.kill_switch_active);
        assert_eq!(no_ws.posture, "SOVEREIGNTY_HALT");
        assert!(no_ws.latch_persistence_error.is_some());
        assert!(has_alert(&no_ws, "SENSOR_KILLSWITCH_LATCH_PERSISTENCE_ERROR"));
        cleanup_workspace(&root);
    }

    #[test]
    fn sentinel_uses_shared_threshold_boundaries_and_hysteresis() {
        assert_eq!(THERMAL_CLAMP_C_MILLI, 84_000);
        assert_eq!(MEMORY_PRESSURE_PCT, 20);
        assert_eq!(THERMAL_CLAMP_C_MILLI, HARDWARE_POLICY.thermal_clamp_enter_milli_c);
        assert_eq!(MEMORY_PRESSURE_PCT, HARDWARE_POLICY.memory_guard_enter_pct);

        let mut inputs = nominal_inputs();
        inputs.thermal_c_milli = 83_999;
        inputs.host_mem_avail_pct = 20;
        let pending = evaluate_sentinel(&inputs);
        assert_eq!(pending.posture, "SOVEREIGN_NOMINAL");
        assert_eq!(pending.lane_b_concurrency_cap, 2);

        let mut inputs = nominal_inputs();
        inputs.thermal_c_milli = 84_000;
        let hot = evaluate_sentinel(&inputs);
        assert_eq!(hot.posture, "ADAPTIVE_GUARD");
        assert_eq!(hot.lane_b_concurrency_cap, 1);
        assert!(has_alert(&hot, "THERMAL_CLAMP"));

        let mut inputs = nominal_inputs();
        inputs.host_mem_avail_pct = 19;
        let low = evaluate_sentinel(&inputs);
        assert_eq!(low.posture, "ADAPTIVE_GUARD");
        assert_eq!(low.lane_b_concurrency_cap, 1);
        assert!(has_alert(&low, "MEMORY_PRESSURE"));

        // Stateful tracker honors the shared 80.0 C release hysteresis.
        let root = temp_workspace();
        initialize_sensor_killswitch_store(&root).expect("initialize sensor latch store");
        let mut inputs = nominal_inputs();
        inputs.workspace_root = root.to_string_lossy().into_owned();
        let mut tracker = SentinelSensorTracker::new();
        let live = |milli: i32| SentinelSensorState {
            thermal: SensorState::Available(milli),
            thermal_dt_milli_per_sec: 0,
            memory: SensorState::Available(60),
            mid_session_dropout: false,
        };
        let entered = tracker.evaluate(&inputs, &live(84_000), SentinelOperatingMode::Standard);
        assert_eq!(entered.lane_b_concurrency_cap, 1);
        let held = tracker.evaluate(&inputs, &live(80_000), SentinelOperatingMode::Standard);
        assert_eq!(held.lane_b_concurrency_cap, 1);
        assert!(has_alert(&held, "THERMAL_CLAMP"));
        let released = tracker.evaluate(&inputs, &live(79_999), SentinelOperatingMode::Standard);
        assert_eq!(released.lane_b_concurrency_cap, 2);
        assert!(!has_alert(&released, "THERMAL_CLAMP"));
        cleanup_workspace(&root);
    }
}
