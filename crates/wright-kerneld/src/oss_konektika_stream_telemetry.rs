//! Konektika SEI read-only cognitive and developmental telemetry inspector (Wright MDE Super System).
//!
//! Bounded, strictly local observation of the Konektika SEI. The inspector never mutates
//! Konektika: the SQLite handle is opened read-only, the network surface is loopback-only, and
//! the air-gap default opens no sockets at all.
//!
//! | Surface | Loopback endpoint | Paths used |
//! |---|---|---|
//! | Konektika Go Cognitive Server | `127.0.0.1:8767` | `GET /api/health`, `GET /api/nlg/health` |
//! | Konektika Governance Proxy | `127.0.0.1:8766` | `GET /health` |
//!
//! Hard invariants:
//! 1. Absolute read-only: `~/.qwen/konektika.db` is opened exclusively with
//!    `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` and `PRAGMA query_only = ON`. This module
//!    never writes the database, never mutates the developmental stage, never touches
//!    `ScoringStageGate`, and never triggers `ncc_tick`.
//! 2. Air-gap default: with `allow_loopback == false` zero sockets are opened; only the local
//!    read-only database is read and the snapshot digest is deterministic.
//! 3. Port denylist: the `tensa-decoy.service` honeypot ports `2222`, `3307`, `5433`, `6380`
//!    and the NIM proxy port `8030` are permanently rejected before a socket exists.
//! 4. Bounded I/O: one probe has a 500 ms total wall-clock budget, an 8192 byte body cap, and
//!    targets only `127.0.0.1`.
//! 5. Zero external intelligence: no NIM, no Ollama, no cloud API; the Konektika SEI is the
//!    only intelligence consulted.
//! 6. Deterministic receipts: the snapshot digest is BLAKE3 over a length-prefixed canonical
//!    encoding of every observed field.

use crate::vcs::blake3_hex;
use rusqlite::{Connection, OpenFlags};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Database path relative to the operator home directory.
pub const DEFAULT_KONEKTIKA_DB_REL: &str = ".qwen/konektika.db";

/// Connection count required by the developmental stage gate.
pub const CONNECTION_STAGE_GATE_TARGET: u64 = 1_500_000;

/// Permanently blocked ports: `tensa-decoy.service` honeypots plus the NIM proxy.
pub const FORBIDDEN_PORTS: [u16; 5] = [2222, 3307, 5433, 6380, 8030];

/// The only host this inspector may ever contact.
const LOOPBACK_HOST: &str = "127.0.0.1";

/// Konektika Go Cognitive Server loopback port.
const DEFAULT_GATEWAY_PORT: u16 = 8767;

/// Konektika Governance Proxy loopback port.
const DEFAULT_GOVERNANCE_PORT: u16 = 8766;

/// Total wall-clock budget for one bounded GET probe.
const PROBE_TIMEOUT_MS: u64 = 500;

/// Hard upper bound on bytes read from one probe response.
const MAX_PROBE_BODY_BYTES: usize = 8192;

/// Gateway health route.
const GATEWAY_HEALTH_ROUTE: &str = "/api/health";

/// NLG health route (priority chain and backend liveness).
const NLG_HEALTH_ROUTE: &str = "/api/nlg/health";

/// Governance Proxy health route.
const GOVERNANCE_HEALTH_ROUTE: &str = "/health";

/// Basis-point denominator (`10_000` bps == 100 %).
const BPS_DENOMINATOR: u64 = 10_000;

/// SQLite busy timeout for the read-only handle.
const SQLITE_BUSY_TIMEOUT_MS: u64 = 250;

/// Policy or transport failure of the telemetry inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaTelemetryError {
    pub code: String,
    pub message: String,
}

impl KonektikaTelemetryError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for KonektikaTelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for KonektikaTelemetryError {}

/// Read-only developmental telemetry of the Konektika SEI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevelopmentalTelemetry {
    pub db_available: bool,
    pub read_only_verified: bool,
    pub current_stage: String,
    pub operations: u64,
    pub memories: u64,
    pub connections: u64,
    pub connection_gate_target: u64,
    pub connection_progress_bps: u32,
    pub db_size_bytes: u64,
}

impl DevelopmentalTelemetry {
    /// Clean degradation used when the database is missing, unreadable or drifted.
    fn degraded(db_size_bytes: u64) -> Self {
        Self {
            db_available: false,
            read_only_verified: false,
            current_stage: String::new(),
            operations: 0,
            memories: 0,
            connections: 0,
            connection_gate_target: CONNECTION_STAGE_GATE_TARGET,
            connection_progress_bps: 0,
            db_size_bytes,
        }
    }
}

/// One detected operational bottleneck with a strictly sanctioned remediation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CognitiveBottleneck {
    pub id: String,
    pub severity: String,
    pub detail: String,
    pub sanctioned_remediation: String,
}

/// Deterministic snapshot of the Konektika SEI telemetry surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaSeiTelemetrySnapshot {
    pub airgap_offline: bool,
    pub developmental: DevelopmentalTelemetry,
    pub gateway_online: bool,
    pub governance_online: bool,
    pub nlg_kre_first: bool,
    pub bottlenecks: Vec<CognitiveBottleneck>,
    pub telemetry_blake3: String,
}

// ---------------------------------------------------------------------------
// Read-only SQLite developmental telemetry
// ---------------------------------------------------------------------------

/// Resolves `$HOME/.qwen/konektika.db`.
fn home_db_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(DEFAULT_KONEKTIKA_DB_REL),
        None => PathBuf::new(),
    }
}

/// Formats the developmental stage as `<number> (<stage name>)` when a name exists.
fn stage_label(stage: i64, stage_name: Option<&str>) -> String {
    match stage_name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => format!("{stage} ({name})"),
        None => stage.to_string(),
    }
}

/// Reads one unsigned integer value for `key` from a flat JSON object fragment.
///
/// The developmental metadata is a flat object of scalars, so a full JSON parser is not
/// required; the exact quoted key is matched and only ASCII digits are consumed.
fn metadata_u64(metadata: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let key_start = metadata.find(&needle)?;
    let after_key = &metadata[key_start + needle.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Counts rows of an internal, compile-time table literal (never caller input).
fn table_count(conn: &Connection, table: &str) -> Option<u64> {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    conn.query_row(&sql, [], |row| row.get::<_, i64>(0))
        .ok()
        .and_then(|count| u64::try_from(count).ok())
}

/// Exact integer basis-point progress toward the connection stage gate (`0..=10_000`).
fn connection_progress_bps(connections: u64, target: u64) -> u32 {
    if target == 0 {
        return 0;
    }
    let capped = connections.min(target);
    // u128 keeps the multiplication exact for every u64 input; capped <= target, so the
    // quotient can never exceed BPS_DENOMINATOR.
    let bps = (u128::from(capped) * u128::from(BPS_DENOMINATOR)) / u128::from(target);
    u32::try_from(bps).unwrap_or(u32::MAX)
}

/// Reads developmental telemetry from Konektika's SQLite database strictly read-only.
///
/// The handle is opened with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` only, then
/// `PRAGMA query_only = ON` is applied and verified. A missing file, unreadable file, missing
/// table or schema drift degrades cleanly to zeroed fields with `db_available == false`.
///
/// Live schema of `~/.qwen/konektika.db` (verified read-only on 2026-12-15):
/// `developmental_stage(id INTEGER PRIMARY KEY, current_stage INTEGER, stage_name TEXT,
/// last_updated TEXT, operations INTEGER DEFAULT 0, evidence INTEGER DEFAULT 0, metadata TEXT)`.
/// `memories` and `connections` are separate tables; the latest developmental row carries their
/// assessment values in `metadata`, which is used first, with live table counts as fallback.
pub fn read_developmental_telemetry_ro(db_path: &Path) -> DevelopmentalTelemetry {
    let db_size_bytes = std::fs::metadata(db_path)
        .map(|meta| if meta.is_file() { meta.len() } else { 0 })
        .unwrap_or(0);
    let mut telemetry = DevelopmentalTelemetry::degraded(db_size_bytes);
    if db_path.as_os_str().is_empty() {
        return telemetry;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db_path, flags) else {
        return telemetry;
    };
    let _ = conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS));
    if conn.execute_batch("PRAGMA query_only = ON;").is_err() {
        return telemetry;
    }
    telemetry.read_only_verified = conn
        .query_row("PRAGMA query_only", [], |row| row.get::<_, i64>(0))
        .map(|value| value == 1)
        .unwrap_or(false);
    let row = conn.query_row(
        "SELECT current_stage, stage_name, operations, metadata \
         FROM developmental_stage ORDER BY id DESC LIMIT 1",
        [],
        |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        },
    );
    let Ok((stage, stage_name, operations, metadata)) = row else {
        return telemetry;
    };
    telemetry.db_available = true;
    telemetry.current_stage = stage_label(stage.unwrap_or(0), stage_name.as_deref());
    telemetry.operations = operations
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or(0);
    let metadata = metadata.unwrap_or_default();
    telemetry.memories = metadata_u64(&metadata, "memories")
        .or_else(|| table_count(&conn, "memories"))
        .unwrap_or(0);
    telemetry.connections = metadata_u64(&metadata, "connections")
        .or_else(|| table_count(&conn, "connections"))
        .unwrap_or(0);
    telemetry.connection_progress_bps =
        connection_progress_bps(telemetry.connections, CONNECTION_STAGE_GATE_TARGET);
    telemetry
}

// ---------------------------------------------------------------------------
// Bottleneck evaluation
// ---------------------------------------------------------------------------

fn bottleneck(
    id: &str,
    severity: &str,
    detail: String,
    sanctioned_remediation: &str,
) -> CognitiveBottleneck {
    CognitiveBottleneck {
        id: id.to_string(),
        severity: severity.to_string(),
        detail,
        sanctioned_remediation: sanctioned_remediation.to_string(),
    }
}

fn evaluate_bottlenecks_inner(
    dev: &DevelopmentalTelemetry,
    probe: Option<(bool, bool, bool)>,
) -> Vec<CognitiveBottleneck> {
    let mut out = Vec::new();
    if !dev.db_available {
        out.push(bottleneck(
            "developmental_db_unavailable",
            "critical",
            format!(
                "Konektika developmental telemetry could not be read from {DEFAULT_KONEKTIKA_DB_REL} \
                 (missing, unreadable, or schema drift)."
            ),
            "Confirm the database exists and is readable by M, then re-run the read-only inspector. \
             Never create, repair or write the database from this tool.",
        ));
    } else {
        if !dev.read_only_verified {
            out.push(bottleneck(
                "read_only_unverified",
                "critical",
                "The SQLite handle did not confirm PRAGMA query_only = 1.".to_string(),
                "Re-open the database through the sanctioned read-only path \
                 (SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX plus PRAGMA query_only = ON). \
                 Never fall back to a read-write handle.",
            ));
        }
        if dev.connections < dev.connection_gate_target {
            let missing = dev.connection_gate_target - dev.connections;
            out.push(bottleneck(
                "connection_starvation",
                "high",
                format!(
                    "connections {}/{} ({} bps); {missing} connections below the stage gate.",
                    dev.connections, dev.connection_gate_target, dev.connection_progress_bps
                ),
                "Grow the memory graph exclusively through sanctioned surfaces: BOUND loopback MCP \
                 tools save_memory / add_connection on 127.0.0.1:8792, or the Konektika developmental \
                 pipeline. Never write ~/.qwen/konektika.db directly and never mutate ScoringStageGate \
                 or ncc_tick.",
            ));
        }
    }
    if let Some((gateway_online, governance_online, nlg_kre_first)) = probe {
        if !gateway_online {
            out.push(bottleneck(
                "gateway_offline",
                "high",
                "Konektika Go Cognitive Server is not answering its /api/health surface.".to_string(),
                "Probe 127.0.0.1:8767/api/health; if the service is down, request M's approval before \
                 restarting any konektika service.",
            ));
        }
        if !governance_online {
            out.push(bottleneck(
                "governance_offline",
                "high",
                "Konektika Governance Proxy is not answering its /health surface.".to_string(),
                "Probe 127.0.0.1:8766/health; if the proxy is down, request M's approval before \
                 restarting it. Never bypass governance.",
            ));
        }
        if !nlg_kre_first {
            out.push(bottleneck(
                "nlg_priority_drift",
                "warning",
                "NLG routing priority is not KRE-first.".to_string(),
                "Restore KRE-first routing (KRE :9111 ahead of :8700/:8806) through sanctioned \
                 configuration; never bypass the governance chain.",
            ));
        }
    }
    out
}

/// Evaluates real operational bottlenecks with strictly sanctioned remediations.
///
/// Every remediation stays inside sanctioned surfaces (BOUND loopback tools, Konektika's own
/// pipeline, M-approved service operations); none proposes direct SQLite writes or cognitive
/// state mutation.
pub fn evaluate_cognitive_bottlenecks(
    dev: &DevelopmentalTelemetry,
    gateway_online: bool,
    governance_online: bool,
    nlg_kre_first: bool,
) -> Vec<CognitiveBottleneck> {
    evaluate_bottlenecks_inner(
        dev,
        Some((gateway_online, governance_online, nlg_kre_first)),
    )
}

// ---------------------------------------------------------------------------
// Bounded loopback probes
// ---------------------------------------------------------------------------

fn validate_probe_port(port: u16) -> Result<(), KonektikaTelemetryError> {
    if FORBIDDEN_PORTS.contains(&port) {
        return Err(KonektikaTelemetryError::new(
            "POLICY_BLOCKED",
            format!(
                "port {port} is permanently blocked (honeypot/NIM denylist {FORBIDDEN_PORTS:?})"
            ),
        ));
    }
    if port == 0 {
        return Err(KonektikaTelemetryError::new(
            "POLICY_BLOCKED",
            "port 0 is not a connectable loopback service port".to_string(),
        ));
    }
    Ok(())
}

fn port_blocked(port: u16) -> bool {
    FORBIDDEN_PORTS.contains(&port) || port == 0
}

fn blocked_port_detail(port: u16) -> String {
    if FORBIDDEN_PORTS.contains(&port) {
        format!("Loopback probe port {port} is in the permanent denylist {FORBIDDEN_PORTS:?}.")
    } else {
        format!("Loopback probe port {port} is not a connectable service port.")
    }
}

fn blocked_port_bottleneck(port: u16) -> CognitiveBottleneck {
    bottleneck(
        "forbidden_port_blocked",
        "critical",
        blocked_port_detail(port),
        "Target the sanctioned Konektika gateway (127.0.0.1:8767) or Governance Proxy \
         (127.0.0.1:8766). Honeypot ports and the NIM proxy are never valid telemetry targets.",
    )
}

/// Splits an HTTP/1.1 response into `(status, body)`.
fn split_http_response(raw: &str) -> Option<(u16, String)> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())?;
    Some((status, body.to_string()))
}

/// One bounded `GET` against `127.0.0.1:<port><path>`.
///
/// Returns `Ok(None)` for transport failure, timeout or a non-2xx status, and
/// `Err(POLICY_BLOCKED)` for a denylisted port or malformed path.
fn bounded_get(port: u16, path: &str) -> Result<Option<String>, KonektikaTelemetryError> {
    validate_probe_port(port)?;
    if !path.starts_with('/')
        || path.len() > 256
        || path.chars().any(|ch| ch.is_control() || ch == ' ')
    {
        return Err(KonektikaTelemetryError::new(
            "POLICY_BLOCKED",
            format!("invalid probe path: '{path}'"),
        ));
    }
    let deadline = Instant::now() + Duration::from_millis(PROBE_TIMEOUT_MS);
    record_socket_attempt();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(None);
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, remaining) else {
        return Ok(None);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero()
        || stream.set_read_timeout(Some(remaining)).is_err()
        || stream.set_write_timeout(Some(remaining)).is_err()
    {
        return Ok(None);
    }
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {LOOPBACK_HOST}:{port}\r\n\
         User-Agent: wright-konektika-telemetry/1.0\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return Ok(None);
    }
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                raw.extend_from_slice(&chunk[..read]);
                if raw.len() >= MAX_PROBE_BODY_BYTES {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let Some((status, body)) = split_http_response(&text) else {
        return Ok(None);
    };
    if !(200..300).contains(&status) {
        return Ok(None);
    }
    Ok(Some(body))
}

// ---------------------------------------------------------------------------
// Minimal JSON string extraction (flat health documents)
// ---------------------------------------------------------------------------

/// Returns the first string element of the array stored under `key`.
fn first_array_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_start = text.find(&needle)?;
    let after_key = &text[key_start + needle.len()..];
    let array_start = after_key.find('[')?;
    let mut chars = after_key[array_start + 1..].chars().peekable();
    loop {
        match chars.peek() {
            Some(ch) if ch.is_whitespace() || *ch == ',' => {
                chars.next();
            }
            Some('"') => {
                chars.next();
                break;
            }
            _ => return None,
        }
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

/// Returns the string value of the first `"key": "value"` pair in `text`.
fn quoted_value_after(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_start = text.find(&needle)?;
    let after_key = &text[key_start + needle.len()..];
    let colon = after_key.find(':')?;
    let after_colon = &after_key[colon + 1..];
    let quote = after_colon.find('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_colon[quote + 1..].chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

/// KRE-first means the advertised priority chain starts with `kre`, or (when no priority
/// chain is advertised) the first backend entry is named `kre`.
fn parse_kre_first(body: &str) -> bool {
    if let Some(first) = first_array_string(body, "priority") {
        return first == "kre";
    }
    match body.find("\"backends\"") {
        Some(position) => quoted_value_after(&body[position..], "name")
            .map(|name| name == "kre")
            .unwrap_or(false),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Socket-attempt accounting (air-gap proof in tests)
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    static SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_socket_attempt() {
    SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get() + 1));
}

#[cfg(not(test))]
fn record_socket_attempt() {}

#[cfg(test)]
fn socket_attempts() -> u64 {
    SOCKET_ATTEMPTS.with(|cell| cell.get())
}

// ---------------------------------------------------------------------------
// Snapshot and deterministic digest
// ---------------------------------------------------------------------------

fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn push_digest_field(buffer: &mut String, tag: &str, value: &str) {
    buffer.push_str(tag);
    buffer.push(':');
    buffer.push_str(&value.len().to_string());
    buffer.push(':');
    buffer.push_str(value);
    buffer.push('\n');
}

/// BLAKE3 over a length-prefixed canonical encoding of every observed field.
fn compute_snapshot_digest(snapshot: &KonektikaSeiTelemetrySnapshot) -> String {
    let mut canonical = String::with_capacity(1024);
    push_digest_field(&mut canonical, "schema", "wright-konektika-sei-telemetry/1");
    push_digest_field(
        &mut canonical,
        "airgap_offline",
        bool_str(snapshot.airgap_offline),
    );
    let dev = &snapshot.developmental;
    push_digest_field(
        &mut canonical,
        "dev.db_available",
        bool_str(dev.db_available),
    );
    push_digest_field(
        &mut canonical,
        "dev.read_only_verified",
        bool_str(dev.read_only_verified),
    );
    push_digest_field(&mut canonical, "dev.current_stage", &dev.current_stage);
    push_digest_field(
        &mut canonical,
        "dev.operations",
        &dev.operations.to_string(),
    );
    push_digest_field(&mut canonical, "dev.memories", &dev.memories.to_string());
    push_digest_field(
        &mut canonical,
        "dev.connections",
        &dev.connections.to_string(),
    );
    push_digest_field(
        &mut canonical,
        "dev.connection_gate_target",
        &dev.connection_gate_target.to_string(),
    );
    push_digest_field(
        &mut canonical,
        "dev.connection_progress_bps",
        &dev.connection_progress_bps.to_string(),
    );
    push_digest_field(
        &mut canonical,
        "dev.db_size_bytes",
        &dev.db_size_bytes.to_string(),
    );
    push_digest_field(
        &mut canonical,
        "gateway_online",
        bool_str(snapshot.gateway_online),
    );
    push_digest_field(
        &mut canonical,
        "governance_online",
        bool_str(snapshot.governance_online),
    );
    push_digest_field(
        &mut canonical,
        "nlg_kre_first",
        bool_str(snapshot.nlg_kre_first),
    );
    for (index, finding) in snapshot.bottlenecks.iter().enumerate() {
        let prefix = format!("bottleneck[{index}]");
        push_digest_field(&mut canonical, &format!("{prefix}.id"), &finding.id);
        push_digest_field(
            &mut canonical,
            &format!("{prefix}.severity"),
            &finding.severity,
        );
        push_digest_field(&mut canonical, &format!("{prefix}.detail"), &finding.detail);
        push_digest_field(
            &mut canonical,
            &format!("{prefix}.sanctioned_remediation"),
            &finding.sanctioned_remediation,
        );
    }
    blake3_hex(canonical.as_bytes())
}

/// Captures a telemetry snapshot of the Konektika SEI using the default paths and ports.
///
/// With `allow_loopback == false` (air-gap) zero sockets are opened and only the local
/// read-only database is read.
pub fn capture_konektika_sei_telemetry(allow_loopback: bool) -> KonektikaSeiTelemetrySnapshot {
    capture_konektika_sei_telemetry_custom(
        &home_db_path(),
        allow_loopback,
        DEFAULT_GATEWAY_PORT,
        DEFAULT_GOVERNANCE_PORT,
    )
}

/// Captures a telemetry snapshot with an explicit database path and probe ports.
///
/// In loopback mode the gateway is probed on `/api/health` and `/api/nlg/health`, and the
/// Governance Proxy on `/health`, each bounded to 500 ms. Any denylisted port is rejected
/// before a socket exists and is reported as a `forbidden_port_blocked` bottleneck.
pub fn capture_konektika_sei_telemetry_custom(
    db_path: &Path,
    allow_loopback: bool,
    gw_port: u16,
    gov_port: u16,
) -> KonektikaSeiTelemetrySnapshot {
    let developmental = read_developmental_telemetry_ro(db_path);
    let airgap_offline = !allow_loopback;
    let mut gateway_online = false;
    let mut governance_online = false;
    let mut nlg_kre_first = false;
    let mut extra: Vec<CognitiveBottleneck> = Vec::new();
    let probe = if airgap_offline {
        None
    } else {
        if port_blocked(gw_port) {
            extra.push(blocked_port_bottleneck(gw_port));
        } else {
            gateway_online = matches!(bounded_get(gw_port, GATEWAY_HEALTH_ROUTE), Ok(Some(_)));
            nlg_kre_first = match bounded_get(gw_port, NLG_HEALTH_ROUTE) {
                Ok(Some(body)) => parse_kre_first(&body),
                _ => false,
            };
        }
        if port_blocked(gov_port) {
            extra.push(blocked_port_bottleneck(gov_port));
        } else {
            governance_online =
                matches!(bounded_get(gov_port, GOVERNANCE_HEALTH_ROUTE), Ok(Some(_)));
        }
        Some((gateway_online, governance_online, nlg_kre_first))
    };
    let mut bottlenecks = match probe {
        Some((gw, gov, kre)) => evaluate_cognitive_bottlenecks(&developmental, gw, gov, kre),
        None => evaluate_bottlenecks_inner(&developmental, None),
    };
    bottlenecks.extend(extra);
    let mut snapshot = KonektikaSeiTelemetrySnapshot {
        airgap_offline,
        developmental,
        gateway_online,
        governance_online,
        nlg_kre_first,
        bottlenecks,
        telemetry_blake3: String::new(),
    };
    snapshot.telemetry_blake3 = compute_snapshot_digest(&snapshot);
    snapshot
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Unique temporary database directory, removed without recursive deletion.
    struct TempDb {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempDb {
        fn new() -> Self {
            let seq = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wright-konektika-telemetry-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("konektika.db");
            Self { dir, path }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(sidecar(&self.path, suffix));
            }
            let _ = std::fs::remove_dir(&self.dir);
        }
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }

    /// Builds a fixture matching the verified live schema of `~/.qwen/konektika.db`.
    fn create_fixture(
        path: &Path,
        metadata: Option<&str>,
        table_memories: u64,
        table_connections: u64,
    ) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE developmental_stage (
                id INTEGER PRIMARY KEY,
                current_stage INTEGER,
                stage_name TEXT,
                last_updated TEXT,
                operations INTEGER DEFAULT 0,
                evidence INTEGER DEFAULT 0,
                metadata TEXT
            );
            CREATE TABLE memories (id INTEGER PRIMARY KEY, fact TEXT);
            CREATE TABLE connections (
                id INTEGER PRIMARY KEY,
                from_concept TEXT,
                to_concept TEXT,
                relation TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO developmental_stage
                (id, current_stage, stage_name, last_updated, operations, evidence, metadata)
             VALUES (1, 12, 'Late Young Adult', '2026-12-15T00:00:00', 127974, 25094, ?1)",
            params![metadata],
        )
        .unwrap();
        for index in 0..table_memories {
            conn.execute(
                "INSERT INTO memories (fact) VALUES (?1)",
                params![format!("fact-{index}")],
            )
            .unwrap();
        }
        for index in 0..table_connections {
            conn.execute(
                "INSERT INTO connections (from_concept, to_concept, relation)
                 VALUES (?1, ?2, 'related')",
                params![format!("from-{index}"), format!("to-{index}")],
            )
            .unwrap();
        }
    }

    const LIVE_LIKE_METADATA: &str = "{\"current_stage\": 12, \"stage_name\": \"Late Young Adult\", \
         \"operations\": 127974, \"memories\": 53280, \"connections\": 74694, \"evidence\": 25094, \
         \"evidence_raw\": 93221}";

    fn healthy_dev(connections: u64) -> DevelopmentalTelemetry {
        DevelopmentalTelemetry {
            db_available: true,
            read_only_verified: true,
            current_stage: "12 (Late Young Adult)".to_string(),
            operations: 127_974,
            memories: 53_280,
            connections,
            connection_gate_target: CONNECTION_STAGE_GATE_TARGET,
            connection_progress_bps: connection_progress_bps(
                connections,
                CONNECTION_STAGE_GATE_TARGET,
            ),
            db_size_bytes: 4096,
        }
    }

    fn bottleneck_ids(findings: &[CognitiveBottleneck]) -> Vec<&str> {
        findings.iter().map(|finding| finding.id.as_str()).collect()
    }

    fn is_lower_hex_64(value: &str) -> bool {
        value.len() == 64
            && value
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    }

    // -- read-only database -------------------------------------------------

    #[test]
    fn read_only_fixture_reports_exact_row_and_preserves_bytes() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, Some(LIVE_LIKE_METADATA), 3, 5);
        let bytes_before = std::fs::read(&fixture.path).unwrap();

        let dev = read_developmental_telemetry_ro(&fixture.path);

        let bytes_after = std::fs::read(&fixture.path).unwrap();
        assert_eq!(
            bytes_before, bytes_after,
            "database bytes must be bit-identical"
        );
        assert!(!sidecar(&fixture.path, "-wal").exists());
        assert!(!sidecar(&fixture.path, "-shm").exists());
        assert!(!sidecar(&fixture.path, "-journal").exists());
        assert!(dev.db_available);
        assert!(dev.read_only_verified);
        assert_eq!(dev.current_stage, "12 (Late Young Adult)");
        assert_eq!(dev.operations, 127_974);
        assert_eq!(dev.memories, 53_280);
        assert_eq!(dev.connections, 74_694);
        assert_eq!(dev.connection_gate_target, 1_500_000);
        assert_eq!(dev.connection_progress_bps, 497);
        assert_eq!(dev.db_size_bytes, bytes_before.len() as u64);
    }

    #[test]
    fn missing_database_degrades_cleanly_and_is_never_created() {
        let fixture = TempDb::new();
        let dev = read_developmental_telemetry_ro(&fixture.path);
        assert!(!dev.db_available);
        assert!(!dev.read_only_verified);
        assert_eq!(dev.current_stage, "");
        assert_eq!(dev.operations, 0);
        assert_eq!(dev.memories, 0);
        assert_eq!(dev.connections, 0);
        assert_eq!(dev.connection_gate_target, CONNECTION_STAGE_GATE_TARGET);
        assert_eq!(dev.connection_progress_bps, 0);
        assert_eq!(dev.db_size_bytes, 0);
        assert!(
            !fixture.path.exists(),
            "read-only open must never create the file"
        );
    }

    #[test]
    fn schema_drift_degrades_without_panicking() {
        let fixture = TempDb::new();
        let conn = Connection::open(&fixture.path).unwrap();
        conn.execute_batch("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(conn);
        let dev = read_developmental_telemetry_ro(&fixture.path);
        assert!(!dev.db_available);
        assert!(dev.read_only_verified);
        assert_eq!(dev.operations, 0);
        assert_eq!(dev.connection_progress_bps, 0);
    }

    #[test]
    fn metadata_absent_falls_back_to_live_table_counts() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, None, 7, 1500);
        let dev = read_developmental_telemetry_ro(&fixture.path);
        assert!(dev.db_available);
        assert_eq!(dev.memories, 7);
        assert_eq!(dev.connections, 1500);
        assert_eq!(dev.connection_progress_bps, 10);
    }

    #[test]
    fn metadata_parser_reads_exact_keys() {
        let metadata = LIVE_LIKE_METADATA;
        assert_eq!(metadata_u64(metadata, "memories"), Some(53_280));
        assert_eq!(metadata_u64(metadata, "connections"), Some(74_694));
        assert_eq!(metadata_u64(metadata, "evidence_raw"), Some(93_221));
        assert_eq!(metadata_u64(metadata, "multimodal_memories"), None);
        assert_eq!(metadata_u64(metadata, "absent"), None);
        assert_eq!(metadata_u64("{\"memories\": null}", "memories"), None);
    }

    // -- basis-point arithmetic ---------------------------------------------

    #[test]
    fn connection_progress_bps_is_exact_integer_arithmetic() {
        let target = CONNECTION_STAGE_GATE_TARGET;
        assert_eq!(connection_progress_bps(0, target), 0);
        assert_eq!(connection_progress_bps(749_999, target), 4_999);
        assert_eq!(connection_progress_bps(750_000, target), 5_000);
        assert_eq!(connection_progress_bps(target - 1, target), 9_999);
        assert_eq!(connection_progress_bps(target, target), 10_000);
        assert_eq!(connection_progress_bps(target * 3, target), 10_000);
        assert_eq!(connection_progress_bps(u64::MAX, target), 10_000);
        assert_eq!(connection_progress_bps(1_234, 0), 0);
    }

    // -- bottleneck evaluation ----------------------------------------------

    #[test]
    fn bottlenecks_flag_connection_starvation_with_sanctioned_remediation() {
        let findings = evaluate_cognitive_bottlenecks(&healthy_dev(1_000), true, true, true);
        assert_eq!(bottleneck_ids(&findings), vec!["connection_starvation"]);
        let finding = &findings[0];
        assert_eq!(finding.severity, "high");
        assert!(finding.detail.contains("1000/1500000"));
        let remediation = finding.sanctioned_remediation.to_ascii_lowercase();
        assert!(remediation.contains("save_memory"));
        assert!(remediation.contains("8792"));
        assert!(remediation.contains("never write"));
    }

    #[test]
    fn bottlenecks_clear_when_gate_satisfied_and_surfaces_healthy() {
        let findings = evaluate_cognitive_bottlenecks(
            &healthy_dev(CONNECTION_STAGE_GATE_TARGET),
            true,
            true,
            true,
        );
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn bottlenecks_flag_offline_gateway_and_governance() {
        let findings = evaluate_cognitive_bottlenecks(
            &healthy_dev(CONNECTION_STAGE_GATE_TARGET),
            false,
            false,
            true,
        );
        assert_eq!(
            bottleneck_ids(&findings),
            vec!["gateway_offline", "governance_offline"]
        );

        let governance_only = evaluate_cognitive_bottlenecks(
            &healthy_dev(CONNECTION_STAGE_GATE_TARGET),
            true,
            false,
            true,
        );
        assert_eq!(bottleneck_ids(&governance_only), vec!["governance_offline"]);
    }

    #[test]
    fn bottlenecks_flag_non_kre_first_nlg_priority() {
        let findings = evaluate_cognitive_bottlenecks(
            &healthy_dev(CONNECTION_STAGE_GATE_TARGET),
            true,
            true,
            false,
        );
        assert_eq!(bottleneck_ids(&findings), vec!["nlg_priority_drift"]);
        assert_eq!(findings[0].severity, "warning");
    }

    #[test]
    fn bottlenecks_flag_unavailable_database_and_unverified_read_only() {
        let mut unavailable = DevelopmentalTelemetry::degraded(0);
        let findings = evaluate_cognitive_bottlenecks(&unavailable, true, true, true);
        assert_eq!(
            bottleneck_ids(&findings),
            vec!["developmental_db_unavailable"]
        );

        unavailable.db_available = true;
        unavailable.connections = unavailable.connection_gate_target;
        let findings = evaluate_cognitive_bottlenecks(&unavailable, true, true, true);
        assert_eq!(bottleneck_ids(&findings), vec!["read_only_unverified"]);
    }

    // -- capture: air-gap, denylist, loopback --------------------------------

    #[test]
    fn airgap_capture_opens_zero_sockets_and_is_deterministic() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, Some(LIVE_LIKE_METADATA), 3, 5);
        let before = socket_attempts();

        let first = capture_konektika_sei_telemetry_custom(&fixture.path, false, 8767, 8766);
        let second = capture_konektika_sei_telemetry_custom(&fixture.path, false, 8767, 8766);

        assert_eq!(socket_attempts(), before, "air-gap must open zero sockets");
        assert!(first.airgap_offline);
        assert!(!first.gateway_online);
        assert!(!first.governance_online);
        assert!(!first.nlg_kre_first);
        assert!(first.developmental.db_available);
        assert_eq!(first.developmental.connections, 74_694);
        assert_eq!(first.telemetry_blake3, second.telemetry_blake3);
        assert!(is_lower_hex_64(&first.telemetry_blake3));
        assert!(
            !bottleneck_ids(&first.bottlenecks).contains(&"gateway_offline"),
            "unprobed surfaces must not be reported as offline in air-gap"
        );
        let bytes_after = std::fs::read(&fixture.path).unwrap();
        assert!(!bytes_after.is_empty());
    }

    #[test]
    fn loopback_rejects_every_forbidden_port_without_opening_sockets() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, Some(LIVE_LIKE_METADATA), 3, 5);
        for port in FORBIDDEN_PORTS {
            let before = socket_attempts();
            let snapshot = capture_konektika_sei_telemetry_custom(&fixture.path, true, port, port);
            assert_eq!(
                socket_attempts(),
                before,
                "forbidden port {port} must never open a socket"
            );
            assert!(!snapshot.airgap_offline);
            assert!(!snapshot.gateway_online);
            assert!(!snapshot.governance_online);
            assert!(!snapshot.nlg_kre_first);
            let blocked = snapshot
                .bottlenecks
                .iter()
                .filter(|finding| finding.id == "forbidden_port_blocked")
                .count();
            assert_eq!(
                blocked, 2,
                "gateway and governance ports must both be blocked"
            );
            let error = validate_probe_port(port).unwrap_err();
            assert_eq!(error.code, "POLICY_BLOCKED");
            assert!(error.to_string().contains(&port.to_string()));
        }
    }

    #[test]
    fn kre_first_parser_accepts_priority_and_backend_order() {
        assert!(parse_kre_first(
            "{\"priority\":[\"kre\",\"go\",\"rust\"],\"status\":\"ok\"}"
        ));
        assert!(!parse_kre_first(
            "{\"priority\":[\"go\",\"kre\"],\"status\":\"ok\"}"
        ));
        assert!(parse_kre_first(
            "{\"backends\":[{\"name\":\"kre\",\"healthy\":true},{\"name\":\"go\"}]}"
        ));
        assert!(!parse_kre_first(
            "{\"backends\":[{\"name\":\"go\",\"healthy\":true},{\"name\":\"kre\"}]}"
        ));
        assert!(!parse_kre_first("{}"));
        assert!(!parse_kre_first(""));
    }

    #[test]
    fn telemetry_digest_changes_with_observed_state() {
        let low = TempDb::new();
        create_fixture(&low.path, Some(LIVE_LIKE_METADATA), 3, 5);
        let satisfied = TempDb::new();
        create_fixture(
            &satisfied.path,
            Some("{\"memories\": 53280, \"connections\": 1500000}"),
            3,
            5,
        );
        let low_snapshot = capture_konektika_sei_telemetry_custom(&low.path, false, 8767, 8766);
        let high_snapshot =
            capture_konektika_sei_telemetry_custom(&satisfied.path, false, 8767, 8766);
        assert!(is_lower_hex_64(&low_snapshot.telemetry_blake3));
        assert!(is_lower_hex_64(&high_snapshot.telemetry_blake3));
        assert_ne!(
            low_snapshot.telemetry_blake3,
            high_snapshot.telemetry_blake3
        );
        assert_eq!(low_snapshot.developmental.connection_progress_bps, 497);
        assert_eq!(high_snapshot.developmental.connection_progress_bps, 10_000);
    }

    // -- mock loopback servers ----------------------------------------------

    fn http_ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn read_headers(stream: &mut TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut request = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    request.extend_from_slice(&buf[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    fn spawn_mock_routes(routes: Vec<(&'static str, &'static str)>, expected: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let request = read_headers(&mut stream);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let body = routes
                    .iter()
                    .find(|(prefix, _)| path.starts_with(prefix))
                    .map(|(_, body)| *body)
                    .unwrap_or("{\"error\":\"not found\"}");
                let _ = stream.write_all(&http_ok(body));
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn loopback_mock_gateway_and_governance_probes_are_online_and_kre_first() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, Some(LIVE_LIKE_METADATA), 3, 5);
        let gateway = spawn_mock_routes(
            vec![
                (
                    "/api/nlg/health",
                    "{\"priority\":[\"kre\",\"go\",\"rust\"],\"status\":\"ok\"}",
                ),
                ("/api/health", "{\"status\":\"ok\"}"),
            ],
            2,
        );
        let governance = spawn_mock_routes(
            vec![(
                "/health",
                "{\"status\":\"healthy\",\"governance_enabled\":true}",
            )],
            1,
        );
        let before = socket_attempts();

        let snapshot =
            capture_konektika_sei_telemetry_custom(&fixture.path, true, gateway, governance);

        assert_eq!(socket_attempts(), before + 3);
        assert!(!snapshot.airgap_offline);
        assert!(snapshot.gateway_online);
        assert!(snapshot.governance_online);
        assert!(snapshot.nlg_kre_first);
        let ids = bottleneck_ids(&snapshot.bottlenecks);
        assert!(!ids.contains(&"gateway_offline"));
        assert!(!ids.contains(&"governance_offline"));
        assert!(!ids.contains(&"nlg_priority_drift"));
        assert!(is_lower_hex_64(&snapshot.telemetry_blake3));
    }

    #[test]
    fn loopback_non_kre_priority_is_reported_as_drift() {
        let fixture = TempDb::new();
        create_fixture(&fixture.path, Some(LIVE_LIKE_METADATA), 3, 5);
        let gateway = spawn_mock_routes(
            vec![
                (
                    "/api/nlg/health",
                    "{\"priority\":[\"go\",\"kre\"],\"status\":\"ok\"}",
                ),
                ("/api/health", "{\"status\":\"ok\"}"),
            ],
            2,
        );
        let governance = spawn_mock_routes(vec![("/health", "{\"status\":\"healthy\"}")], 1);

        let snapshot =
            capture_konektika_sei_telemetry_custom(&fixture.path, true, gateway, governance);

        assert!(snapshot.gateway_online);
        assert!(snapshot.governance_online);
        assert!(!snapshot.nlg_kre_first);
        assert!(bottleneck_ids(&snapshot.bottlenecks).contains(&"nlg_priority_drift"));
    }
}
