//! PolyARCH Operational Substrate Telemetry Bridge (M30, Wright MDE Super System).
//!
//! Strictly read-only, air-gap-respecting observation of the four canonical local
//! operational substrates exposed by the PolyARCH control plane:
//!
//! | Substrate | Loopback endpoint | Health path |
//! |---|---|---|
//! | `konektika-go` | `127.0.0.1:8767` | `/api/health` |
//! | `bound-gateway` | `127.0.0.1:8792` | `/api/bound/health` |
//! | `nii-orchestrator` | `127.0.0.1:9000` | `/api/v1/health` |
//! | `saas-dex-enterprise` | `127.0.0.1:8089` | `/health` |
//!
//! Hard security invariants:
//! 1. Read-only: only `HTTP/1.1 GET` is ever emitted, only to `127.0.0.1`, with a
//!    `<= 400 ms` connect/read/write timeout and a `<= 4096` byte response cap. No
//!    mutating verb exists in this module, and it never opens the Konektika
//!    `~/.qwen/konektika.db` or any TENSA path.
//! 2. Honeypot denylist: the `tensa-decoy.service` loopback ports `2222`, `3307`,
//!    `5433` and `6380` are permanently hard-blocked before any socket is created.
//! 3. Air-gap default: with `allow_loopback_probe == false` no socket is opened at
//!    all; every substrate reports `AIRGAP_BLOCKED` and the snapshot digest is
//!    deterministic.
//! 4. Bounded probing: a down local service yields `OFFLINE`, never an error for
//!    the whole snapshot.

use crate::vcs::blake3_hex;
use crate::workspace_scan::is_unbounded_workspace_root;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hard upper bound on bytes read from any loopback HTTP response.
pub const OSS_TELEMETRY_MAX_RESPONSE_BYTES: usize = 4096;

/// Hard upper bound on connect/read/write timeouts for any loopback HTTP probe.
pub const OSS_TELEMETRY_IO_TIMEOUT_MS: u64 = 400;

/// `tensa-decoy.service` honeypot ports that must never be contacted.
pub const OSS_HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];

/// The only host this bridge may ever contact.
pub const OSS_LOOPBACK_HOST: &str = "127.0.0.1";

/// Substrate answered with a 2xx status.
pub const OSS_STATUS_ONLINE: &str = "ONLINE";
/// Substrate unreachable, timed out, or answered non-2xx.
pub const OSS_STATUS_OFFLINE: &str = "OFFLINE";
/// Substrate not probed because the air-gap default forbids opening sockets.
pub const OSS_STATUS_AIRGAP_BLOCKED: &str = "AIRGAP_BLOCKED";

/// Canonical local operational substrates: `(name, host, port, health_path)`.
pub const OSS_CANONICAL_SUBSTRATES: [(&str, &str, u16, &str); 4] = [
    ("konektika-go", OSS_LOOPBACK_HOST, 8767, "/api/health"),
    (
        "bound-gateway",
        OSS_LOOPBACK_HOST,
        8792,
        "/api/bound/health",
    ),
    (
        "nii-orchestrator",
        OSS_LOOPBACK_HOST,
        9000,
        "/api/v1/health",
    ),
    (
        "saas-dex-enterprise",
        OSS_LOOPBACK_HOST,
        8089,
        "/health",
    ),
];

const SNAPSHOT_FRAME_DOMAIN: &[u8] = b"wright-oss-telemetry-snapshot-v1";
const AIRGAP_DETAIL: &str = "air-gap default: loopback probing disabled, zero sockets opened";
const MAX_HTTP_PATH_BYTES: usize = 512;

/// Policy or validation failure of the telemetry bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssTelemetryBridgeError {
    pub code: String,
    pub message: String,
}

impl OssTelemetryBridgeError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for OssTelemetryBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for OssTelemetryBridgeError {}

/// Result of one read-only substrate observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssSubstrateProbe {
    pub name: String,
    pub endpoint: String,
    pub status: String,
    pub latency_us: u64,
    pub detail: String,
}

/// Deterministic status frame over the canonical operational substrates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssTelemetrySnapshot {
    pub airgap_offline: bool,
    pub snapshot_blake3: String,
    pub captured_epoch_ms: u64,
    pub substrates: Vec<OssSubstrateProbe>,
}

/// Returns true for the permanently blocked `tensa-decoy.service` honeypot ports.
pub fn is_honeypot_port(port: u16) -> bool {
    OSS_HONEYPOT_PORTS.contains(&port)
}

fn reject_honeypot_port(port: u16) -> Result<(), OssTelemetryBridgeError> {
    if is_honeypot_port(port) {
        return Err(OssTelemetryBridgeError::new(
            "POLICY_BLOCKED",
            format!("honeypot port {port} is permanently blocked (tensa-decoy.service denylist)"),
        ));
    }
    Ok(())
}

fn validate_loopback_host(host: &str) -> Result<(), OssTelemetryBridgeError> {
    if host != OSS_LOOPBACK_HOST {
        return Err(OssTelemetryBridgeError::new(
            "POLICY_BLOCKED",
            format!("non-loopback host rejected: '{host}' (only 127.0.0.1 is permitted)"),
        ));
    }
    Ok(())
}

fn validate_http_get_path(path: &str) -> Result<(), OssTelemetryBridgeError> {
    if path.is_empty()
        || path.len() > MAX_HTTP_PATH_BYTES
        || !path.starts_with('/')
        || path.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(OssTelemetryBridgeError::new(
            "POLICY_BLOCKED",
            format!(
                "invalid read-only HTTP GET path (must start with '/' and contain no control/space characters): '{path}'"
            ),
        ));
    }
    Ok(())
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn parse_http_status_code(response: &[u8]) -> Option<u16> {
    let line_end = response
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(response.len());
    let line = std::str::from_utf8(&response[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn push_frame_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

/// Length-prefixed frame over the status fields. Volatile fields (`captured_epoch_ms`,
/// `latency_us`) are deliberately excluded so the digest is a deterministic function of the
/// observed status frame.
fn compute_snapshot_blake3(airgap_offline: bool, substrates: &[OssSubstrateProbe]) -> String {
    let mut frame = Vec::with_capacity(512);
    frame.extend_from_slice(SNAPSHOT_FRAME_DOMAIN);
    frame.push(b'\n');
    push_frame_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_frame_field(&mut frame, "substrate_count", &substrates.len().to_string());
    for substrate in substrates {
        push_frame_field(&mut frame, "name", &substrate.name);
        push_frame_field(&mut frame, "endpoint", &substrate.endpoint);
        push_frame_field(&mut frame, "status", &substrate.status);
        push_frame_field(&mut frame, "detail", &substrate.detail);
    }
    blake3_hex(&frame)
}

#[cfg(test)]
std::thread_local! {
    static PROBE_SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static PROBE_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_probe_socket_attempt() {
    PROBE_SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get() + 1));
}

#[cfg(not(test))]
fn record_probe_socket_attempt() {}

#[cfg(test)]
fn record_probe_bytes_read(bytes: u64) {
    PROBE_BYTES_READ.with(|cell| cell.set(cell.get() + bytes));
}

#[cfg(not(test))]
fn record_probe_bytes_read(_bytes: u64) {}

#[cfg(test)]
fn probe_socket_attempts() -> u64 {
    PROBE_SOCKET_ATTEMPTS.with(|cell| cell.get())
}

#[cfg(test)]
fn probe_bytes_read() -> u64 {
    PROBE_BYTES_READ.with(|cell| cell.get())
}

/// Performs one bounded, strictly read-only `HTTP/1.1 GET` against `127.0.0.1`.
///
/// Rejects any non-`127.0.0.1` host, any `tensa-decoy.service` honeypot port, and any
/// malformed request path with `POLICY_BLOCKED` before a socket is created. Connectivity
/// outcomes are returned as `Ok((online, latency_us, detail))` so a down local service can
/// never fail a whole snapshot: `online` is true only for a parsed 2xx status line.
pub fn probe_loopback_http_readonly(
    host: &str,
    port: u16,
    path: &str,
) -> Result<(bool, u64, String), OssTelemetryBridgeError> {
    validate_loopback_host(host)?;
    reject_honeypot_port(port)?;
    validate_http_get_path(path)?;
    record_probe_socket_attempt();

    let started = Instant::now();
    let timeout = Duration::from_millis(OSS_TELEMETRY_IO_TIMEOUT_MS);
    // Single absolute wall-clock deadline for the whole exchange: a slowloris
    // dribbling one byte at a time can never extend total read time past this.
    let deadline = started + Duration::from_millis(OSS_TELEMETRY_IO_TIMEOUT_MS);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(e) => {
            return Ok((false, elapsed_us(started), format!("connect failed: {e}")));
        }
    };
    let _ = stream.set_nodelay(true);
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return Ok((
            false,
            elapsed_us(started),
            "failed to configure bounded loopback I/O timeouts".to_string(),
        ));
    }
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: wright-oss-telemetry-bridge/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return Ok((
            false,
            elapsed_us(started),
            format!("request write failed: {e}"),
        ));
    }

    // Read only until the status line is complete (or the hard byte cap is hit), never the body.
    let mut response = Vec::new();
    let mut limited = stream.take(OSS_TELEMETRY_MAX_RESPONSE_BYTES as u64);
    let mut buf = [0u8; 512];
    loop {
        // Re-arm the read timeout with only the remaining wall-clock budget so
        // per-read timeouts can never be reset by a 1-byte slowloris dribble.
        // (`stream` was moved into `limited`, so the socket is reached via get_ref.)
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        let _ = limited.get_ref().set_read_timeout(Some(rem));
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                record_probe_bytes_read(n as u64);
                response.extend_from_slice(&buf[..n]);
                if response.windows(2).any(|w| w == b"\r\n")
                    || response.len() >= OSS_TELEMETRY_MAX_RESPONSE_BYTES
                {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => {
                return Ok((
                    false,
                    elapsed_us(started),
                    format!("response read failed: {e}"),
                ));
            }
        }
    }
    let latency_us = elapsed_us(started);
    if response.is_empty() {
        return Ok((
            false,
            latency_us,
            "read timeout: no HTTP response received".to_string(),
        ));
    }
    match parse_http_status_code(&response) {
        Some(code) if (200..300).contains(&code) => Ok((true, latency_us, format!("HTTP {code}"))),
        Some(code) => Ok((false, latency_us, format!("HTTP {code} (non-2xx)"))),
        None => Ok((false, latency_us, "malformed HTTP status line".to_string())),
    }
}

/// Captures the operational substrate status frame for a canonical workspace root.
///
/// In the default air-gap mode (`allow_loopback_probe == false`) zero sockets are opened and
/// every substrate reports `AIRGAP_BLOCKED`. When probing is explicitly allowed, each
/// canonical substrate is observed with a bounded read-only loopback GET; a down service is
/// reported as `OFFLINE` and never fails the snapshot.
pub fn capture_oss_telemetry_snapshot(
    ws_root: &Path,
    allow_loopback_probe: bool,
) -> Result<OssTelemetrySnapshot, OssTelemetryBridgeError> {
    let canon_root = fs::canonicalize(ws_root).map_err(|e| {
        OssTelemetryBridgeError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}"))
    })?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(OssTelemetryBridgeError::new(
            "POLICY_BLOCKED",
            format!(
                "unbounded or non-directory workspace root rejected: '{}'",
                canon_root.display()
            ),
        ));
    }

    let airgap_offline = !allow_loopback_probe;
    let mut substrates = Vec::with_capacity(OSS_CANONICAL_SUBSTRATES.len());
    for (name, host, port, path) in OSS_CANONICAL_SUBSTRATES {
        let endpoint = format!("{host}:{port}");
        if !allow_loopback_probe {
            substrates.push(OssSubstrateProbe {
                name: name.to_string(),
                endpoint,
                status: OSS_STATUS_AIRGAP_BLOCKED.to_string(),
                latency_us: 0,
                detail: AIRGAP_DETAIL.to_string(),
            });
            continue;
        }
        let (online, latency_us, detail) = probe_loopback_http_readonly(host, port, path)?;
        substrates.push(OssSubstrateProbe {
            name: name.to_string(),
            endpoint,
            status: if online {
                OSS_STATUS_ONLINE
            } else {
                OSS_STATUS_OFFLINE
            }
            .to_string(),
            latency_us,
            detail,
        });
    }

    let snapshot_blake3 = compute_snapshot_blake3(airgap_offline, &substrates);
    Ok(OssTelemetrySnapshot {
        airgap_offline,
        snapshot_blake3,
        captured_epoch_ms: epoch_ms(),
        substrates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::thread;

    fn temp_workspace(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wright-oss-telemetry-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn spawn_mock_http_server(
        response: &'static [u8],
        hold_open: bool,
    ) -> (u16, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            tx.send(String::from_utf8_lossy(&request).into_owned())
                .unwrap();
            let _ = stream.write_all(response);
            if hold_open {
                thread::sleep(Duration::from_millis(200));
            }
        });
        (port, rx, handle)
    }

    #[test]
    fn airgap_default_opens_zero_sockets_and_is_deterministic() {
        let root = temp_workspace("airgap");
        let before = probe_socket_attempts();
        let snapshot = capture_oss_telemetry_snapshot(&root, false).unwrap();
        let opened = probe_socket_attempts() - before;

        assert_eq!(opened, 0, "air-gap mode must open zero sockets");
        assert!(snapshot.airgap_offline);
        assert_eq!(snapshot.substrates.len(), 4);
        let expected = [
            ("konektika-go", "127.0.0.1:8767"),
            ("bound-gateway", "127.0.0.1:8792"),
            ("nii-orchestrator", "127.0.0.1:9000"),
            ("saas-dex-enterprise", "127.0.0.1:8089"),
        ];
        for (substrate, (name, endpoint)) in snapshot.substrates.iter().zip(expected) {
            assert_eq!(substrate.name, name);
            assert_eq!(substrate.endpoint, endpoint);
            assert_eq!(substrate.status, OSS_STATUS_AIRGAP_BLOCKED);
            assert_eq!(substrate.latency_us, 0);
        }
        assert_eq!(snapshot.snapshot_blake3.len(), 64);
        assert!(
            snapshot
                .snapshot_blake3
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        let again = capture_oss_telemetry_snapshot(&root, false).unwrap();
        assert_eq!(snapshot.snapshot_blake3, again.snapshot_blake3);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn honeypot_ports_are_permanently_blocked() {
        for port in OSS_HONEYPOT_PORTS {
            assert!(is_honeypot_port(port));
            let before = probe_socket_attempts();
            let err = probe_loopback_http_readonly("127.0.0.1", port, "/api/health").unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
            assert!(err.message.contains("honeypot"));
            assert_eq!(
                probe_socket_attempts(),
                before,
                "honeypot rejection must happen before any socket attempt"
            );
        }
        for port in [80u16, 8767, 8792, 9000, 11434, 0] {
            assert!(!is_honeypot_port(port));
        }
    }

    #[test]
    fn non_loopback_hosts_are_policy_blocked() {
        for host in [
            "localhost",
            "0.0.0.0",
            "::1",
            "192.168.1.10",
            "127.0.0.2",
            "",
        ] {
            let err = probe_loopback_http_readonly(host, 9000, "/api/v1/health").unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED", "host '{host}' must be rejected");
            assert!(err.message.contains("non-loopback"));
        }
    }

    #[test]
    fn malformed_request_paths_are_policy_blocked() {
        for path in [
            "",
            "api/health",
            "/api/health HTTP/1.1\r\nHost: evil",
            "/a b",
        ] {
            let err = probe_loopback_http_readonly("127.0.0.1", 9000, path).unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
        }
    }

    #[test]
    fn mock_loopback_listener_reports_online_with_latency() {
        let (port, request_rx, server) = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        );
        let (online, latency_us, detail) =
            probe_loopback_http_readonly("127.0.0.1", port, "/api/health").unwrap();
        assert!(online);
        assert_eq!(detail, "HTTP 200");
        assert!(latency_us <= OSS_TELEMETRY_IO_TIMEOUT_MS * 2 * 1000);
        let request = request_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(request.starts_with("GET /api/health HTTP/1.1\r\n"));
        assert!(request.contains("Host: 127.0.0.1:"));
        server.join().unwrap();
    }

    #[test]
    fn mock_loopback_non_2xx_reports_offline() {
        let (port, _request_rx, server) = spawn_mock_http_server(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        );
        let (online, _latency_us, detail) =
            probe_loopback_http_readonly("127.0.0.1", port, "/api/health").unwrap();
        assert!(!online);
        assert!(detail.contains("503"));
        server.join().unwrap();
    }

    #[test]
    fn refused_connection_is_offline_not_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let (online, _latency_us, detail) =
            probe_loopback_http_readonly("127.0.0.1", port, "/api/health").unwrap();
        assert!(!online);
        assert!(detail.starts_with("connect failed"));
    }

    #[test]
    fn response_reads_never_exceed_the_hard_byte_cap() {
        // No CRLF in the payload forces the reader to keep going until the 4096-byte cap.
        static OVERSIZED: &[u8] = &[b'A'; 64 * 1024];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 ");
            let _ = stream.write_all(OVERSIZED);
        });
        let before = probe_bytes_read();
        let (online, _latency_us, _detail) =
            probe_loopback_http_readonly("127.0.0.1", port, "/api/health").unwrap();
        let read = probe_bytes_read() - before;
        assert!(online);
        assert!(
            read <= OSS_TELEMETRY_MAX_RESPONSE_BYTES as u64,
            "read {} bytes, cap is {}",
            read,
            OSS_TELEMETRY_MAX_RESPONSE_BYTES
        );
        server.join().unwrap();
    }

    #[test]
    fn unbounded_or_invalid_workspace_roots_are_rejected() {
        let err = capture_oss_telemetry_snapshot(Path::new("/"), false).unwrap_err();
        assert_eq!(err.code, "POLICY_BLOCKED");
        let err = capture_oss_telemetry_snapshot(Path::new("/nonexistent/wright-oss"), false)
            .unwrap_err();
        assert_eq!(err.code, "POLICY_BLOCKED");
    }
}
