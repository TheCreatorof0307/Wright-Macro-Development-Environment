//! WheatML + Manta-Ray Cgroup-v2 Compute Mesh Orchestrator (OSS v5.0).
//!
//! Read-only readiness introspection of the two CPU-only PolyARCH compute engines and
//! construction of strictly Lane B-bounded job descriptors:
//!
//! | Engine | Source root | Launch surface |
//! |---|---|---|
//! | WheatML | `/home/kira0/konektika-unified/wheatml/` | `bin/wheat-python` (OpenBLAS `.venv-openblas`), `bin/wheat-trainer` |
//! | Manta-Ray | `/home/kira0/konektika-unified/manta/` | `manta_ctl_mcp.py` (stdio MCP), `go/manta-gateway`, `headless_sim.py` |
//!
//! Non-negotiable invariants:
//! 1. Air-gap default (`allow_loopback_gateway == false`): zero sockets are opened and the
//!    Manta-Ray gateway is reported offline without any network attempt.
//! 2. Bounded loopback probing (`allow_loopback_gateway == true`): exactly one strictly
//!    read-only `HTTP/1.1 GET 127.0.0.1:8794/api/health`, with a `<= 400 ms` wall-clock
//!    timeout, a `<= 4096` byte response cap, and the permanent `tensa-decoy.service`
//!    honeypot denylist checked before any socket call.
//! 3. Lane B hardware bounds: `CPUQuota <= 150%`, `MemoryHigh <= 4096M`, `TasksMax = 32`,
//!    and `OMP_NUM_THREADS = OPENBLAS_NUM_THREADS = RAYON_NUM_THREADS = 2` so Lane A
//!    (interactive + protected daemons) keeps its `0 ms` stall budget.
//! 4. Manta-Ray job descriptors reference only the local JSONL evidence ledger
//!    (`~/.local/share/manta/evidence_ledger.jsonl`), never Konektika's SQLite database.
//! 5. Zero `unsafe`, zero `PyTorch`/`CUDA` assumptions; WheatML is OpenBLAS on CPU and the
//!    Fortran manifold core keeps `REAL(16)` quad precision internally.

use crate::oss_sys_governor::build_cgroup_v2_scope_args;
use crate::vcs::blake3_hex;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ──────────────────────────────────────────────────────────────
// Verified PolyARCH paths and Lane B bounds
// ──────────────────────────────────────────────────────────────

/// WheatML runtime root (PolyARCH verified checkout).
pub const WHEATML_ROOT: &str = "/home/kira0/konektika-unified/wheatml";
/// WheatML OpenBLAS virtualenv resolved by `wheatml/bin/wheat-python`.
pub const WHEATML_OPENBLAS_VENV: &str = "/home/kira0/konektika-unified/.venv-openblas";
/// WheatML OpenBLAS launcher script.
pub const WHEATML_PYTHON_BIN: &str = "/home/kira0/konektika-unified/wheatml/bin/wheat-python";
/// WheatML unified CLI entrypoint (`--status`, `--benchmark`, `--nle <query>`).
pub const WHEATML_CLI_SCRIPT: &str = "/home/kira0/konektika-unified/wheatml/wheatml_cli.py";
/// Manta-Ray runtime root (PolyARCH verified checkout).
pub const MANTA_RAY_ROOT: &str = "/home/kira0/konektika-unified/manta";
/// Manta-Ray stdio MCP control plane (restored in the live checkout).
pub const MANTA_RAY_MCP_SERVER: &str = "/home/kira0/konektika-unified/manta/manta_ctl_mcp.py";
/// Manta-Ray headless simulation runner (JSONL ledger only, never SQLite).
pub const MANTA_RAY_HEADLESS_RUNNER: &str = "/home/kira0/konektika-unified/manta/headless_sim.py";
/// Manta-Ray Go telemetry gateway binary.
pub const MANTA_RAY_GATEWAY_BIN: &str = "/home/kira0/konektika-unified/manta/go/manta-gateway";
/// Local witnessed-evidence JSONL ledger (the only persistent Manta-Ray sink).
pub const MANTA_RAY_LEDGER_PATH: &str = "/home/kira0/.local/share/manta/evidence_ledger.jsonl";
/// Dedicated loopback gateway address (`gateway.go` default after the 8090 collision fix).
pub const MANTA_RAY_GATEWAY_ADDR: &str = "127.0.0.1:8794";
/// Gateway TCP port derived from [`MANTA_RAY_GATEWAY_ADDR`].
pub const MANTA_RAY_GATEWAY_PORT: u16 = 8794;
/// Read-only gateway health path.
pub const MANTA_RAY_GATEWAY_HEALTH_PATH: &str = "/api/health";

/// Lane B minimum CPU quota accepted by the governor (`systemd` `CPUQuota` floor).
pub const LANE_B_MIN_CPU_QUOTA_PCT: u32 = 10;
/// Lane B maximum CPU quota: `150%` leaves at least half of the 8-thread laptop to Lane A.
pub const LANE_B_MAX_CPU_QUOTA_PCT: u32 = 150;
/// Lane B minimum `MemoryHigh` in MiB.
pub const LANE_B_MIN_MEMORY_HIGH_MIB: u32 = 256;
/// Lane B maximum `MemoryHigh` in MiB (hardware headroom for Lane A daemons).
pub const LANE_B_MAX_MEMORY_HIGH_MIB: u32 = 4096;
/// Thread cap injected into every Lane B job (`OMP`/`OpenBLAS`/`Rayon`).
pub const LANE_B_THREAD_CAP: u32 = 2;
/// `TasksMax` for every transient Lane B scope (governor accepts `8..=1024`).
pub const LANE_B_TASKS_MAX: u32 = 32;
/// Lane A protection target: the interactive/protected lane must never stall.
pub const LANE_A_STALL_BUDGET_MS: u32 = 0;

const MESH_FRAME_DOMAIN: &[u8] = b"wright-oss-compute-mesh-snapshot-v5";
const JOB_FRAME_DOMAIN: &[u8] = b"wright-oss-compute-mesh-job-v5";
const MESH_PROBE_TIMEOUT_MS: u64 = 400;
const MESH_PROBE_MAX_RESPONSE_BYTES: usize = 4096;
const MANTA_GATEWAY_IDENTITY: &str = "manta-gateway";
const MODE_LABEL_MAX: usize = 64;
const WHEATML_ALLOWED_MODES: &[&str] = &["status", "benchmark", "nle"];
const MANTA_RAY_ALLOWED_MODES: &[&str] = &["mcp_probe", "gateway", "headless_tick"];

/// Permanent `tensa-decoy.service` honeypot ports; never connect to them.
const MESH_HONEYPOT_PORTS: &[u16] = &[2222, 3307, 5433, 6380];

// ──────────────────────────────────────────────────────────────
// Public types
// ──────────────────────────────────────────────────────────────

/// Fail-closed compute-mesh error carrying a stable machine code and a human message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeMeshError {
    pub code: String,
    pub message: String,
}

impl ComputeMeshError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ComputeMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ComputeMeshError {}

/// One read-only filesystem artifact check with an explicit precision class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactCheck {
    pub name: String,
    pub path: String,
    pub present: bool,
    pub size_bytes: u64,
    pub precision_class: String,
}

/// Live WheatML readiness across the CPU-only OpenBLAS and native kernel surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WheatMlMeshStatus {
    pub ready: bool,
    pub openblas_venv_present: bool,
    pub wheat_python_present: bool,
    pub artifacts: Vec<ArtifactCheck>,
    pub cpu_only_verified: bool,
    pub recommended_threads: u32,
}

/// Live Manta-Ray readiness across the ECS, RAY, gateway and MCP control surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MantaRayMeshStatus {
    pub ready: bool,
    pub gateway_addr: String,
    pub gateway_online: bool,
    pub mcp_server_present: bool,
    pub evidence_ledger_entries: u64,
    pub artifacts: Vec<ArtifactCheck>,
}

/// Deterministic compute-mesh snapshot (the wall-clock capture time is excluded from the digest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeMeshSnapshot {
    pub wheatml: WheatMlMeshStatus,
    pub manta_ray: MantaRayMeshStatus,
    pub mesh_blake3: String,
    pub captured_epoch_ms: u64,
}

/// A fully validated Lane B job descriptor for `systemd-run --user --scope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedComputeJobSpec {
    pub engine: String,
    pub unit_prefix: String,
    pub cpu_quota_pct: u32,
    pub memory_high_mib: u32,
    pub tasks_max: u32,
    pub env_caps: Vec<(String, String)>,
    pub argv: Vec<String>,
    pub spec_blake3: String,
}

// ──────────────────────────────────────────────────────────────
// Socket-attempt accounting (thread-local, test builds only)
// ──────────────────────────────────────────────────────────────

#[cfg(test)]
std::thread_local! {
    static MESH_SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_mesh_socket_attempt() {
    MESH_SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get() + 1));
}

#[cfg(not(test))]
fn record_mesh_socket_attempt() {}

#[cfg(test)]
fn mesh_socket_attempts() -> u64 {
    MESH_SOCKET_ATTEMPTS.with(|cell| cell.get())
}

// ──────────────────────────────────────────────────────────────
// Deterministic digest framing
// ──────────────────────────────────────────────────────────────

fn push_frame_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

fn flag_str(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

fn push_artifact_frame(frame: &mut Vec<u8>, artifact: &ArtifactCheck) {
    push_frame_field(frame, "artifact_name", &artifact.name);
    push_frame_field(frame, "artifact_path", &artifact.path);
    push_frame_field(frame, "artifact_present", flag_str(artifact.present));
    push_frame_field(
        frame,
        "artifact_size_bytes",
        &artifact.size_bytes.to_string(),
    );
    push_frame_field(frame, "artifact_precision", &artifact.precision_class);
}

/// Computes the deterministic 64-hex BLAKE3 mesh digest. `captured_epoch_ms` is deliberately
/// excluded; every readiness, artifact, ledger and gateway field is included.
fn compute_mesh_blake3(snapshot: &ComputeMeshSnapshot) -> String {
    let mut frame = Vec::with_capacity(4096);
    frame.extend_from_slice(MESH_FRAME_DOMAIN);
    frame.push(b'\n');
    let wheat = &snapshot.wheatml;
    push_frame_field(&mut frame, "wheatml_ready", flag_str(wheat.ready));
    push_frame_field(
        &mut frame,
        "openblas_venv_present",
        flag_str(wheat.openblas_venv_present),
    );
    push_frame_field(
        &mut frame,
        "wheat_python_present",
        flag_str(wheat.wheat_python_present),
    );
    push_frame_field(
        &mut frame,
        "cpu_only_verified",
        flag_str(wheat.cpu_only_verified),
    );
    push_frame_field(
        &mut frame,
        "recommended_threads",
        &wheat.recommended_threads.to_string(),
    );
    push_frame_field(
        &mut frame,
        "wheatml_artifact_count",
        &wheat.artifacts.len().to_string(),
    );
    for artifact in &wheat.artifacts {
        push_artifact_frame(&mut frame, artifact);
    }
    let manta = &snapshot.manta_ray;
    push_frame_field(&mut frame, "manta_ray_ready", flag_str(manta.ready));
    push_frame_field(&mut frame, "gateway_addr", &manta.gateway_addr);
    push_frame_field(&mut frame, "gateway_online", flag_str(manta.gateway_online));
    push_frame_field(
        &mut frame,
        "mcp_server_present",
        flag_str(manta.mcp_server_present),
    );
    push_frame_field(
        &mut frame,
        "evidence_ledger_entries",
        &manta.evidence_ledger_entries.to_string(),
    );
    push_frame_field(
        &mut frame,
        "manta_ray_artifact_count",
        &manta.artifacts.len().to_string(),
    );
    for artifact in &manta.artifacts {
        push_artifact_frame(&mut frame, artifact);
    }
    blake3_hex(&frame)
}

/// Computes the deterministic 64-hex BLAKE3 digest of a validated job descriptor.
fn compute_job_spec_blake3(spec: &ScopedComputeJobSpec) -> String {
    let mut frame = Vec::with_capacity(2048);
    frame.extend_from_slice(JOB_FRAME_DOMAIN);
    frame.push(b'\n');
    push_frame_field(&mut frame, "engine", &spec.engine);
    push_frame_field(&mut frame, "unit_prefix", &spec.unit_prefix);
    push_frame_field(&mut frame, "cpu_quota_pct", &spec.cpu_quota_pct.to_string());
    push_frame_field(
        &mut frame,
        "memory_high_mib",
        &spec.memory_high_mib.to_string(),
    );
    push_frame_field(&mut frame, "tasks_max", &spec.tasks_max.to_string());
    push_frame_field(&mut frame, "env_count", &spec.env_caps.len().to_string());
    for (key, value) in &spec.env_caps {
        push_frame_field(&mut frame, "env_key", key);
        push_frame_field(&mut frame, "env_value", value);
    }
    push_frame_field(&mut frame, "argv_count", &spec.argv.len().to_string());
    for arg in &spec.argv {
        push_frame_field(&mut frame, "argv", arg);
    }
    blake3_hex(&frame)
}

// ──────────────────────────────────────────────────────────────
// Filesystem probing
// ──────────────────────────────────────────────────────────────

fn epoch_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(delta) => delta.as_millis() as u64,
        Err(_) => 0,
    }
}

/// Checks one exact path. Only regular files count as present; directories and symlinks that
/// do not resolve to a regular file report `present == false` with `size_bytes == 0`.
fn file_artifact(name: &str, path: &Path, precision_class: &str) -> ArtifactCheck {
    let (present, size_bytes) = match fs::metadata(path) {
        Ok(meta) if meta.is_file() => (true, meta.len()),
        _ => (false, 0),
    };
    ArtifactCheck {
        name: name.to_string(),
        path: path.display().to_string(),
        present,
        size_bytes,
        precision_class: precision_class.to_string(),
    }
}

fn artifact_present(artifacts: &[ArtifactCheck], name: &str) -> bool {
    artifacts
        .iter()
        .find(|artifact| artifact.name == name)
        .map(|artifact| artifact.present)
        .unwrap_or(false)
}

/// Locates the bundled `libscipy_openblas*` kernel inside the venv's `numpy.libs`, with a
/// deterministic (sorted) scan so the mesh digest never jitters on directory ordering.
fn find_openblas_lib(venv: &Path) -> Option<PathBuf> {
    let lib_dir = venv.join("lib");
    let mut candidates: Vec<PathBuf> = Vec::new();
    let Ok(entries) = fs::read_dir(&lib_dir) else {
        return None;
    };
    for entry in entries.flatten() {
        let numpy_libs = entry.path().join("site-packages").join("numpy.libs");
        let Ok(files) = fs::read_dir(&numpy_libs) else {
            continue;
        };
        for file in files.flatten() {
            let name = file.file_name();
            if name.to_string_lossy().starts_with("libscipy_openblas") {
                candidates.push(file.path());
            }
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

/// Proves the WheatML launcher is CPU-only: it must resolve to `.venv-openblas` and must not
/// mention CUDA, a GPU, or PyTorch anywhere in its text.
fn verify_cpu_only_launcher(launcher: &Path) -> bool {
    let Ok(body) = fs::read_to_string(launcher) else {
        return false;
    };
    let lowered = body.to_ascii_lowercase();
    lowered.contains(".venv-openblas")
        && !lowered.contains("cuda")
        && !lowered.contains("gpu")
        && !lowered.contains("torch")
}

/// Counts non-empty JSONL rows in the Manta-Ray evidence ledger with O(1) memory.
/// A missing or unreadable ledger reports zero rows rather than failing the snapshot.
fn count_jsonl_entries(path: &Path) -> u64 {
    let Ok(file) = fs::File::open(path) else {
        return 0;
    };
    let mut reader = BufReader::new(file);
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut count: u64 = 0;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                if !buf.iter().all(|byte| byte.is_ascii_whitespace()) {
                    count = count.saturating_add(1);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    count
}

// ──────────────────────────────────────────────────────────────
// Bounded loopback gateway probe
// ──────────────────────────────────────────────────────────────

fn is_honeypot_port(port: u16) -> bool {
    MESH_HONEYPOT_PORTS.contains(&port)
}

fn deadline_remaining(started: Instant, timeout: Duration) -> Option<Duration> {
    timeout
        .checked_sub(started.elapsed())
        .filter(|remaining| !remaining.is_zero())
}

fn parse_http_status_code(response: &[u8]) -> Option<u16> {
    let line_end = match response.windows(2).position(|window| window == b"\r\n") {
        Some(pos) => pos,
        None => match response.iter().position(|&byte| byte == b'\n') {
            Some(pos) => pos,
            None => response.len(),
        },
    };
    let line = std::str::from_utf8(&response[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// One bounded, strictly read-only `HTTP/1.1 GET` to `127.0.0.1:8794/api/health`.
/// Online means: 2xx status AND the `manta-gateway` service identity in the response,
/// which prevents false positives from unrelated services that happen to hold the port.
fn probe_manta_gateway_online() -> bool {
    if is_honeypot_port(MANTA_RAY_GATEWAY_PORT) {
        return false;
    }
    record_mesh_socket_attempt();

    let started = Instant::now();
    let timeout = Duration::from_millis(MESH_PROBE_TIMEOUT_MS);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), MANTA_RAY_GATEWAY_PORT);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let Some(remaining) = deadline_remaining(started, timeout) else {
        return false;
    };
    if stream.set_read_timeout(Some(remaining)).is_err()
        || stream.set_write_timeout(Some(remaining)).is_err()
    {
        return false;
    }

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: wright-oss-compute-mesh/5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        path = MANTA_RAY_GATEWAY_HEALTH_PATH,
        addr = MANTA_RAY_GATEWAY_ADDR,
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }

    let mut response: Vec<u8> = Vec::with_capacity(1024);
    let mut limited = stream.take(MESH_PROBE_MAX_RESPONSE_BYTES as u64);
    let mut buf = [0u8; 512];
    loop {
        let Some(remaining) = deadline_remaining(started, timeout) else {
            break;
        };
        if limited.get_ref().set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buf[..read]);
                if response.len() >= MESH_PROBE_MAX_RESPONSE_BYTES {
                    break;
                }
                if contains_gateway_identity(&response) {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let status_ok =
        matches!(parse_http_status_code(&response), Some(code) if (200..300).contains(&code));
    status_ok && contains_gateway_identity(&response)
}

fn contains_gateway_identity(response: &[u8]) -> bool {
    let needle = MANTA_GATEWAY_IDENTITY.as_bytes();
    response
        .windows(needle.len())
        .any(|window| window == needle)
}

// ──────────────────────────────────────────────────────────────
// Readiness probes
// ──────────────────────────────────────────────────────────────

fn probe_wheatml_mesh() -> WheatMlMeshStatus {
    let venv = Path::new(WHEATML_OPENBLAS_VENV);
    let mut artifacts: Vec<ArtifactCheck> = Vec::new();

    let pyvenv_cfg = venv.join("pyvenv.cfg");
    artifacts.push(file_artifact(
        "openblas_pyvenv_cfg",
        &pyvenv_cfg,
        "f64_openblas_venv",
    ));
    let openblas_lib = find_openblas_lib(venv);
    if let Some(lib) = &openblas_lib {
        artifacts.push(file_artifact(
            "openblas_numpy_kernel",
            lib,
            "f64_openblas_native",
        ));
    }
    let openblas_venv_present = pyvenv_cfg.is_file() && openblas_lib.is_some();

    let wheat_python = Path::new(WHEATML_PYTHON_BIN);
    artifacts.push(file_artifact(
        "wheat_python_launcher",
        wheat_python,
        "f64_openblas_launcher",
    ));
    let wheat_python_present = wheat_python.is_file();

    let wheatml = Path::new(WHEATML_ROOT);
    artifacts.push(file_artifact(
        "wheat_tokenizer_avx2",
        &wheatml.join("libwheat_tokenizer.so"),
        "f32_avx2_c",
    ));
    artifacts.push(file_artifact(
        "wheat_systemic_decision",
        &wheatml.join("libsystemic_decision.so"),
        "f64_kahan_rust",
    ));
    artifacts.push(file_artifact(
        "wheat_manifold_dynamics",
        &wheatml.join("libmanifold_dynamics.so"),
        "f64_kahan_manifold",
    ));
    artifacts.push(file_artifact(
        "wheat_act_runtime",
        &wheatml.join("wheatact.so"),
        "f64_pyo3",
    ));
    artifacts.push(file_artifact(
        "wheat_trainer",
        &wheatml.join("bin/wheat-trainer"),
        "f64_rust_trainer",
    ));
    artifacts.push(file_artifact(
        "wheat_fortran_tensor_core",
        Path::new(
            "/home/kira0/konektika-unified/fortran_engine/cognitive_tensor.cpython-314-x86_64-linux-gnu.so",
        ),
        "f64_fortran_real8",
    ));

    let cpu_only_verified = verify_cpu_only_launcher(wheat_python);
    let ready = openblas_venv_present
        && wheat_python_present
        && cpu_only_verified
        && artifact_present(&artifacts, "wheat_tokenizer_avx2");

    WheatMlMeshStatus {
        ready,
        openblas_venv_present,
        wheat_python_present,
        artifacts,
        cpu_only_verified,
        recommended_threads: LANE_B_THREAD_CAP,
    }
}

fn probe_mantaray_mesh(allow_loopback_gateway: bool) -> MantaRayMeshStatus {
    let root = Path::new(MANTA_RAY_ROOT);
    let artifacts = vec![
        file_artifact(
            "manta_ecs_rust",
            &root.join("rust/target/release/libmanta_ecs.so"),
            "f64_rust_ecs",
        ),
        file_artifact(
            "manta_ray_search",
            Path::new("/mnt/kira1/build/cargo/release/libmanta_ray.so"),
            "f64_rust_search",
        ),
        file_artifact(
            "manta_gateway_go",
            Path::new(MANTA_RAY_GATEWAY_BIN),
            "go_static_gateway",
        ),
        file_artifact(
            "manta_ctl_mcp",
            Path::new(MANTA_RAY_MCP_SERVER),
            "python_stdio_mcp",
        ),
        file_artifact(
            "manta_manifold_geometry_fortran",
            &root.join("fortran/build/libmanifold_geometry.so"),
            "f128_quad_fortran_f64_boundary",
        ),
        file_artifact(
            "manta_headless_runner",
            Path::new(MANTA_RAY_HEADLESS_RUNNER),
            "python_jsonl_runner",
        ),
    ];

    let mcp_server_present = artifact_present(&artifacts, "manta_ctl_mcp");
    let evidence_ledger_entries = count_jsonl_entries(Path::new(MANTA_RAY_LEDGER_PATH));
    let gateway_online = if allow_loopback_gateway {
        probe_manta_gateway_online()
    } else {
        false
    };
    let ready = artifact_present(&artifacts, "manta_ecs_rust")
        && artifact_present(&artifacts, "manta_ray_search")
        && artifact_present(&artifacts, "manta_gateway_go")
        && mcp_server_present;

    MantaRayMeshStatus {
        ready,
        gateway_addr: MANTA_RAY_GATEWAY_ADDR.to_string(),
        gateway_online,
        mcp_server_present,
        evidence_ledger_entries,
        artifacts,
    }
}

/// Captures a strictly read-only WheatML + Manta-Ray compute mesh snapshot.
///
/// When `allow_loopback_gateway == false` (air-gap default) no socket is ever opened.
/// When `allow_loopback_gateway == true` exactly one bounded read-only health GET is made to
/// `127.0.0.1:8794`. Missing artifacts degrade to `present == false`; this function never fails.
pub fn probe_compute_mesh(allow_loopback_gateway: bool) -> ComputeMeshSnapshot {
    let wheatml = probe_wheatml_mesh();
    let manta_ray = probe_mantaray_mesh(allow_loopback_gateway);
    let mut snapshot = ComputeMeshSnapshot {
        wheatml,
        manta_ray,
        mesh_blake3: String::new(),
        captured_epoch_ms: epoch_ms(),
    };
    snapshot.mesh_blake3 = compute_mesh_blake3(&snapshot);
    snapshot
}

// ──────────────────────────────────────────────────────────────
// Lane B scoped job planning
// ──────────────────────────────────────────────────────────────

fn sanitize_mode_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MODE_LABEL_MAX));
    for ch in raw.chars() {
        if out.len() >= MODE_LABEL_MAX {
            break;
        }
        out.push(if ch.is_ascii_graphic() { ch } else { '?' });
    }
    out
}

fn invalid_mode_error(engine: &str, mode: &str, allowed: &[&str]) -> ComputeMeshError {
    ComputeMeshError::new(
        "ERR_COMPUTE_MESH_MODE",
        format!(
            "mode '{}' is not an allowlisted {engine} mode (allowed: {})",
            sanitize_mode_label(mode),
            allowed.join(", ")
        ),
    )
}

/// Validates a Lane B cap by clamping it to the permitted band and failing closed whenever the
/// clamp would change the requested value. The returned value is always inside `min..=max`.
fn bounded_cap(
    field: &str,
    value: u32,
    min: u32,
    max: u32,
    code: &str,
) -> Result<u32, ComputeMeshError> {
    let clamped = value.clamp(min, max);
    if clamped != value {
        return Err(ComputeMeshError::new(
            code,
            format!("{field} {value} outside the Lane B band {min}..={max} (fail closed)"),
        ));
    }
    Ok(clamped)
}

fn assemble_scoped_job(
    engine: &str,
    unit_prefix: &str,
    cpu_quota_pct: u32,
    memory_high_mib: u32,
    env_caps: Vec<(String, String)>,
    program: &str,
    args: &[String],
) -> Result<ScopedComputeJobSpec, ComputeMeshError> {
    let cpu_quota_pct = bounded_cap(
        "cpu_quota_pct",
        cpu_quota_pct,
        LANE_B_MIN_CPU_QUOTA_PCT,
        LANE_B_MAX_CPU_QUOTA_PCT,
        "ERR_COMPUTE_MESH_CPU_QUOTA",
    )?;
    let memory_high_mib = bounded_cap(
        "memory_high_mib",
        memory_high_mib,
        LANE_B_MIN_MEMORY_HIGH_MIB,
        LANE_B_MAX_MEMORY_HIGH_MIB,
        "ERR_COMPUTE_MESH_MEMORY_HIGH",
    )?;
    let argv = build_cgroup_v2_scope_args(
        unit_prefix,
        cpu_quota_pct,
        memory_high_mib,
        LANE_B_TASKS_MAX,
        program,
        args,
    )
    .map_err(|err| {
        ComputeMeshError::new(
            "ERR_COMPUTE_MESH_GOVERNOR",
            format!("{}: {}", err.code, err.message),
        )
    })?;
    let mut spec = ScopedComputeJobSpec {
        engine: engine.to_string(),
        unit_prefix: unit_prefix.to_string(),
        cpu_quota_pct,
        memory_high_mib,
        tasks_max: LANE_B_TASKS_MAX,
        env_caps,
        argv,
        spec_blake3: String::new(),
    };
    spec.spec_blake3 = compute_job_spec_blake3(&spec);
    Ok(spec)
}

fn thread_env_caps() -> Vec<(String, String)> {
    vec![
        ("OMP_NUM_THREADS".to_string(), LANE_B_THREAD_CAP.to_string()),
        (
            "OPENBLAS_NUM_THREADS".to_string(),
            LANE_B_THREAD_CAP.to_string(),
        ),
        (
            "RAYON_NUM_THREADS".to_string(),
            LANE_B_THREAD_CAP.to_string(),
        ),
    ]
}

/// Plans a Lane B WheatML job on the OpenBLAS interpreter.
///
/// Allowlisted modes: `status` (`--status`), `benchmark` (`--benchmark`) and `nle`
/// (`--nle mesh_status`). Every job runs through `wheatml/bin/wheat-python` inside a transient
/// `systemd-run --user --scope` unit with `CPUQuota <= 150%`, `MemoryHigh <= 4096M`,
/// `TasksMax = 32` and the three thread caps pinned to 2.
pub fn plan_wheatml_scoped_job(
    mode: &str,
    cpu_quota_pct: u32,
    memory_high_mib: u32,
) -> Result<ScopedComputeJobSpec, ComputeMeshError> {
    let mode_args: Vec<&str> = match mode {
        "status" => vec!["--status"],
        "benchmark" => vec!["--benchmark"],
        "nle" => vec!["--nle", "mesh_status"],
        _ => {
            return Err(invalid_mode_error("WheatML", mode, WHEATML_ALLOWED_MODES));
        }
    };
    let mut args: Vec<String> = vec![WHEATML_CLI_SCRIPT.to_string()];
    args.extend(mode_args.into_iter().map(str::to_string));
    assemble_scoped_job(
        "wheatml",
        &format!("wheatml-{mode}"),
        cpu_quota_pct,
        memory_high_mib,
        thread_env_caps(),
        WHEATML_PYTHON_BIN,
        &args,
    )
}

/// Fails closed when any planned Manta-Ray argv/env token references SQLite or a `.db` file.
/// The JSONL evidence ledger is the only persistent sink the mesh may name.
fn validate_no_sqlite_reference(
    argv: &[String],
    env_caps: &[(String, String)],
) -> Result<(), ComputeMeshError> {
    let env_tokens = env_caps
        .iter()
        .flat_map(|(key, value)| [key.as_str(), value.as_str()]);
    for token in argv.iter().map(String::as_str).chain(env_tokens) {
        let lowered = token.to_ascii_lowercase();
        if lowered.contains("sqlite") || lowered.contains(".db") || lowered.contains("konektika.db")
        {
            return Err(ComputeMeshError::new(
                "ERR_COMPUTE_MESH_SQLITE_FORBIDDEN",
                format!(
                    "Manta-Ray Lane B jobs must never reference SQLite or a .db path: '{}'",
                    sanitize_mode_label(token)
                ),
            ));
        }
    }
    Ok(())
}

/// Plans a Lane B Manta-Ray job on the local JSONL evidence ledger only.
///
/// Allowlisted modes:
/// - `mcp_probe`: starts the stdio MCP control plane with `MANTA_SIM_LEDGER` pinned.
/// - `gateway`: runs the Go telemetry gateway on `127.0.0.1:8794` with `GOMAXPROCS=2`.
/// - `headless_tick`: one bounded headless tick with an explicit `--ledger-path`.
///
/// Every descriptor is rejected if any token names SQLite or a `.db` path.
pub fn plan_mantaray_scoped_job(
    mode: &str,
    cpu_quota_pct: u32,
    memory_high_mib: u32,
) -> Result<ScopedComputeJobSpec, ComputeMeshError> {
    let (unit_prefix, program, args, env_caps): (&str, &str, Vec<String>, Vec<(String, String)>) =
        match mode {
            "mcp_probe" => (
                "manta-ray-mcp_probe",
                "/usr/bin/python3",
                vec![MANTA_RAY_MCP_SERVER.to_string()],
                vec![(
                    "MANTA_SIM_LEDGER".to_string(),
                    MANTA_RAY_LEDGER_PATH.to_string(),
                )],
            ),
            "gateway" => (
                "manta-ray-gateway",
                MANTA_RAY_GATEWAY_BIN,
                Vec::new(),
                vec![
                    (
                        "MANTA_GATEWAY_ADDR".to_string(),
                        MANTA_RAY_GATEWAY_ADDR.to_string(),
                    ),
                    ("GOMAXPROCS".to_string(), LANE_B_THREAD_CAP.to_string()),
                ],
            ),
            "headless_tick" => (
                "manta-ray-headless_tick",
                "/usr/bin/python3",
                vec![
                    MANTA_RAY_HEADLESS_RUNNER.to_string(),
                    "--ledger-path".to_string(),
                    MANTA_RAY_LEDGER_PATH.to_string(),
                    "--interval".to_string(),
                    "0.8".to_string(),
                    "--max-ticks".to_string(),
                    "1".to_string(),
                    "--batch-size".to_string(),
                    "1".to_string(),
                ],
                vec![(
                    "MANTA_SIM_LEDGER".to_string(),
                    MANTA_RAY_LEDGER_PATH.to_string(),
                )],
            ),
            _ => {
                return Err(invalid_mode_error(
                    "Manta-Ray",
                    mode,
                    MANTA_RAY_ALLOWED_MODES,
                ));
            }
        };
    validate_no_sqlite_reference(&args, &env_caps)?;
    assemble_scoped_job(
        "manta-ray",
        unit_prefix,
        cpu_quota_pct,
        memory_high_mib,
        env_caps,
        program,
        &args,
    )
}

// ──────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn is_hex_64(value: &str) -> bool {
        value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit())
    }

    #[test]
    fn mesh_t01_live_polyarch_compute_mesh_probes_real_artifacts() {
        let snapshot = probe_compute_mesh(false);
        assert!(
            snapshot.wheatml.openblas_venv_present,
            "OpenBLAS .venv-openblas must be present on PolyARCH"
        );
        assert!(
            snapshot.wheatml.wheat_python_present,
            "wheatml/bin/wheat-python must be present"
        );
        assert!(
            snapshot.wheatml.cpu_only_verified,
            "wheat-python must resolve to .venv-openblas with no CUDA/GPU/PyTorch tokens"
        );
        assert_eq!(snapshot.wheatml.recommended_threads, LANE_B_THREAD_CAP);
        assert!(
            snapshot.wheatml.ready,
            "WheatML mesh must be ready: {:?}",
            snapshot.wheatml.artifacts
        );
        assert!(
            snapshot.manta_ray.mcp_server_present,
            "Manta-Ray manta_ctl_mcp.py must be present"
        );
        assert!(
            snapshot.manta_ray.ready,
            "Manta-Ray mesh must be ready: {:?}",
            snapshot.manta_ray.artifacts
        );
        assert_eq!(snapshot.manta_ray.gateway_addr, MANTA_RAY_GATEWAY_ADDR);
        assert!(
            !snapshot.manta_ray.gateway_online,
            "air-gap default must report the gateway offline"
        );
        assert!(snapshot.captured_epoch_ms > 0);
        assert!(is_hex_64(&snapshot.mesh_blake3));
        for artifact in snapshot
            .wheatml
            .artifacts
            .iter()
            .chain(snapshot.manta_ray.artifacts.iter())
        {
            assert!(
                artifact.path.starts_with('/'),
                "artifact path must be absolute: {}",
                artifact.path
            );
            assert!(
                !artifact.precision_class.is_empty(),
                "artifact {} must declare a precision class",
                artifact.name
            );
            if artifact.present {
                assert!(
                    artifact.size_bytes > 0,
                    "artifact {} reported present but empty",
                    artifact.name
                );
            }
        }
        let tokenizer = snapshot
            .wheatml
            .artifacts
            .iter()
            .find(|artifact| artifact.name == "wheat_tokenizer_avx2");
        assert!(
            matches!(tokenizer, Some(check) if check.present && check.size_bytes > 0),
            "AVX2 libwheat_tokenizer.so must be a real built artifact"
        );
        let ecs = snapshot
            .manta_ray
            .artifacts
            .iter()
            .find(|artifact| artifact.name == "manta_ecs_rust");
        assert!(
            matches!(ecs, Some(check) if check.present && check.size_bytes > 0),
            "libmanta_ecs.so must be a real built artifact"
        );
        let ray = snapshot
            .manta_ray
            .artifacts
            .iter()
            .find(|artifact| artifact.name == "manta_ray_search");
        assert!(
            matches!(ray, Some(check) if check.present && check.size_bytes > 0),
            "libmanta_ray.so must be a real built artifact"
        );
    }

    #[test]
    fn mesh_t02_airgap_default_opens_zero_sockets_and_digest_is_deterministic() {
        let before = mesh_socket_attempts();
        let first = probe_compute_mesh(false);
        let second = probe_compute_mesh(false);
        assert_eq!(
            mesh_socket_attempts(),
            before,
            "air-gap default must open zero sockets"
        );
        assert!(!first.manta_ray.gateway_online);
        assert_eq!(
            first.mesh_blake3, second.mesh_blake3,
            "mesh_blake3 must be deterministic across identical air-gap probes"
        );
    }

    #[test]
    fn mesh_t03_allowed_probe_opens_exactly_one_bounded_socket() {
        let before = mesh_socket_attempts();
        let snapshot = probe_compute_mesh(true);
        assert_eq!(
            mesh_socket_attempts().saturating_sub(before),
            1,
            "an allowed probe must attempt exactly one loopback connection"
        );
        assert_eq!(snapshot.manta_ray.gateway_addr, MANTA_RAY_GATEWAY_ADDR);
    }

    #[test]
    fn mesh_t04_wheatml_modes_build_exact_lane_b_argv() {
        let spec = plan_wheatml_scoped_job("benchmark", 100, 1024)
            .expect("benchmark mode must produce a Lane B descriptor");
        assert_eq!(spec.engine, "wheatml");
        assert_eq!(spec.unit_prefix, "wheatml-benchmark");
        assert_eq!(spec.cpu_quota_pct, 100);
        assert_eq!(spec.memory_high_mib, 1024);
        assert_eq!(spec.tasks_max, LANE_B_TASKS_MAX);
        let expected: Vec<String> = [
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--unit=wright-wheatml-benchmark",
            "-p",
            "CPUQuota=100%",
            "-p",
            "MemoryHigh=1024M",
            "-p",
            "TasksMax=32",
            "--",
            WHEATML_PYTHON_BIN,
            WHEATML_CLI_SCRIPT,
            "--benchmark",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(spec.argv, expected);
        assert_eq!(
            spec.env_caps,
            vec![
                ("OMP_NUM_THREADS".to_string(), "2".to_string()),
                ("OPENBLAS_NUM_THREADS".to_string(), "2".to_string()),
                ("RAYON_NUM_THREADS".to_string(), "2".to_string()),
            ]
        );
        assert!(is_hex_64(&spec.spec_blake3));

        let status = plan_wheatml_scoped_job("status", 50, 512)
            .expect("status mode must produce a Lane B descriptor");
        assert_eq!(status.argv.last().map(String::as_str), Some("--status"));
        assert_eq!(status.argv[3], "--unit=wright-wheatml-status");

        let nle = plan_wheatml_scoped_job("nle", 50, 512)
            .expect("nle mode must produce a Lane B descriptor");
        assert_eq!(nle.argv[nle.argv.len() - 2], "--nle");
        assert_eq!(nle.argv[nle.argv.len() - 1], "mesh_status");
    }

    #[test]
    fn mesh_t05_mantaray_modes_use_jsonl_ledger_and_never_sqlite() {
        for mode in MANTA_RAY_ALLOWED_MODES.iter().copied() {
            let spec = plan_mantaray_scoped_job(mode, 120, 2048)
                .expect("allowlisted Manta-Ray mode must produce a descriptor");
            assert_eq!(spec.engine, "manta-ray");
            assert_eq!(spec.unit_prefix, format!("manta-ray-{mode}"));
            assert_eq!(spec.argv[0], "/usr/bin/systemd-run");
            assert_eq!(spec.argv[5], "CPUQuota=120%");
            assert_eq!(spec.argv[7], "MemoryHigh=2048M");
            let env_tokens = spec
                .env_caps
                .iter()
                .flat_map(|(key, value)| [key.as_str(), value.as_str()]);
            for token in spec.argv.iter().map(String::as_str).chain(env_tokens) {
                assert!(
                    !token.to_ascii_lowercase().contains("sqlite"),
                    "planned Manta-Ray token must never name SQLite: {token}"
                );
                assert!(
                    !token.to_ascii_lowercase().contains(".db"),
                    "planned Manta-Ray token must never name a .db path: {token}"
                );
            }
        }

        let headless = plan_mantaray_scoped_job("headless_tick", 100, 1024)
            .expect("headless_tick must produce a descriptor");
        assert!(
            headless
                .argv
                .windows(2)
                .any(|pair| pair[0] == "--ledger-path" && pair[1] == MANTA_RAY_LEDGER_PATH),
            "headless_tick must pass the JSONL ledger explicitly: {:?}",
            headless.argv
        );
        assert!(
            !headless.argv.iter().any(|arg| arg == "--db-path"),
            "headless_tick must never pass --db-path"
        );

        let probe = plan_mantaray_scoped_job("mcp_probe", 100, 1024)
            .expect("mcp_probe must produce a descriptor");
        assert!(
            probe.env_caps.iter().any(|(key, value)| {
                key == "MANTA_SIM_LEDGER" && value == MANTA_RAY_LEDGER_PATH
            })
        );

        let gateway = plan_mantaray_scoped_job("gateway", 100, 1024)
            .expect("gateway must produce a descriptor");
        assert!(gateway.env_caps.iter().any(|(key, value)| {
            key == "MANTA_GATEWAY_ADDR" && value == MANTA_RAY_GATEWAY_ADDR
        }));
        assert!(
            gateway
                .env_caps
                .iter()
                .any(|(key, value)| key == "GOMAXPROCS" && value == "2")
        );

        let err = validate_no_sqlite_reference(
            &[
                "--db-path".to_string(),
                "/home/kira0/.qwen/konektika.db".to_string(),
            ],
            &[],
        )
        .expect_err("SQLite references must fail closed");
        assert_eq!(err.code, "ERR_COMPUTE_MESH_SQLITE_FORBIDDEN");
    }

    #[test]
    fn mesh_t06_unknown_or_injected_modes_fail_closed() {
        for bad in [
            "",
            "STATUS",
            "benchmark ",
            " benchmark",
            "benchmark; rm -rf /",
            "../benchmark",
            "nle\n",
            "status/../..",
            "gateway",
            "mcp_probe",
        ] {
            let err = plan_wheatml_scoped_job(bad, 100, 1024)
                .expect_err("non-allowlisted WheatML mode must fail closed");
            assert_eq!(err.code, "ERR_COMPUTE_MESH_MODE", "mode input: {bad:?}");
        }
        for bad in [
            "",
            "MCP_PROBE",
            "Gateway",
            "gateway; id",
            "headless_tick --db-path /home/kira0/.qwen/konektika.db",
            "status",
            "benchmark",
            "nle",
        ] {
            let err = plan_mantaray_scoped_job(bad, 100, 1024)
                .expect_err("non-allowlisted Manta-Ray mode must fail closed");
            assert_eq!(err.code, "ERR_COMPUTE_MESH_MODE", "mode input: {bad:?}");
        }
    }

    #[test]
    fn mesh_t07_cpu_and_memory_caps_fail_closed_outside_lane_b_band() {
        for bad_cpu in [0u32, 9, 151, 1000, u32::MAX] {
            let err = plan_wheatml_scoped_job("status", bad_cpu, 1024)
                .expect_err("CPU quota outside Lane B band must fail closed");
            assert_eq!(err.code, "ERR_COMPUTE_MESH_CPU_QUOTA");
        }
        for bad_mem in [0u32, 255, 4097, u32::MAX] {
            let err = plan_wheatml_scoped_job("status", 100, bad_mem)
                .expect_err("memory cap outside Lane B band must fail closed");
            assert_eq!(err.code, "ERR_COMPUTE_MESH_MEMORY_HIGH");
        }
        let min = plan_wheatml_scoped_job("status", 10, 256)
            .expect("Lane B lower bounds must be accepted");
        assert_eq!((min.cpu_quota_pct, min.memory_high_mib), (10, 256));
        let max = plan_mantaray_scoped_job("gateway", 150, 4096)
            .expect("Lane B upper bounds must be accepted");
        assert_eq!((max.cpu_quota_pct, max.memory_high_mib), (150, 4096));
    }

    #[test]
    fn mesh_t08_job_spec_digest_is_deterministic_and_parameter_sensitive() {
        let first =
            plan_wheatml_scoped_job("status", 100, 1024).expect("status descriptor must be valid");
        let second =
            plan_wheatml_scoped_job("status", 100, 1024).expect("status descriptor must be valid");
        assert_eq!(first.spec_blake3, second.spec_blake3);
        assert_eq!(first.spec_blake3, compute_job_spec_blake3(&first));
        assert!(is_hex_64(&first.spec_blake3));

        let more_cpu =
            plan_wheatml_scoped_job("status", 101, 1024).expect("status descriptor must be valid");
        assert_ne!(first.spec_blake3, more_cpu.spec_blake3);
        let other_mode =
            plan_wheatml_scoped_job("nle", 100, 1024).expect("nle descriptor must be valid");
        assert_ne!(first.spec_blake3, other_mode.spec_blake3);
        let other_engine = plan_mantaray_scoped_job("gateway", 100, 1024)
            .expect("gateway descriptor must be valid");
        assert_ne!(first.spec_blake3, other_engine.spec_blake3);
    }

    #[test]
    fn mesh_t09_mesh_digest_ignores_wall_clock_and_tracks_readiness() {
        let snapshot = probe_compute_mesh(false);
        let mut later = snapshot.clone();
        later.captured_epoch_ms = snapshot.captured_epoch_ms.saturating_add(123_456);
        assert_eq!(
            compute_mesh_blake3(&snapshot),
            compute_mesh_blake3(&later),
            "captured_epoch_ms must never influence mesh_blake3"
        );
        let mut gateway_flipped = snapshot.clone();
        gateway_flipped.manta_ray.gateway_online = !snapshot.manta_ray.gateway_online;
        assert_ne!(
            compute_mesh_blake3(&snapshot),
            compute_mesh_blake3(&gateway_flipped),
            "gateway liveness must influence mesh_blake3"
        );
        let mut readiness_flipped = snapshot.clone();
        readiness_flipped.wheatml.ready = !snapshot.wheatml.ready;
        assert_ne!(
            compute_mesh_blake3(&snapshot),
            compute_mesh_blake3(&readiness_flipped),
            "WheatML readiness must influence mesh_blake3"
        );
    }

    #[test]
    fn mesh_t10_honeypots_are_denied_and_lane_b_bounds_hold() {
        for port in MESH_HONEYPOT_PORTS {
            assert!(is_honeypot_port(*port), "port {port} must stay denied");
        }
        assert!(!is_honeypot_port(MANTA_RAY_GATEWAY_PORT));
        assert_eq!(LANE_B_MAX_CPU_QUOTA_PCT, 150);
        assert_eq!(LANE_B_MAX_MEMORY_HIGH_MIB, 4096);
        assert_eq!(LANE_B_THREAD_CAP, 2);
        assert_eq!(LANE_A_STALL_BUDGET_MS, 0);
        assert!(LANE_B_MIN_CPU_QUOTA_PCT < LANE_B_MAX_CPU_QUOTA_PCT);
        assert!(LANE_B_MIN_MEMORY_HIGH_MIB < LANE_B_MAX_MEMORY_HIGH_MIB);
    }
}
