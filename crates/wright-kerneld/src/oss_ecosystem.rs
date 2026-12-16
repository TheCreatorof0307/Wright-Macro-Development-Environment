//! Unified PolyARCH Operational Ecosystem Intelligence Aggregator (OSS v5.0).
//!
//! Aggregates strictly read-only, air-gap-first capability and readiness intelligence
//! across the four canonical PolyARCH local operational substrates defined in
//! `oss_telemetry_bridge`:
//!
//! | Substrate | Role | Loopback Endpoint | Health Path |
//! |---|---|---|---|
//! | `konektika-go` | `IntelligenceSei` | `127.0.0.1:8767` | `/api/health` |
//! | `bound-gateway` | `ToolGateway` | `127.0.0.1:8792` | `/api/bound/health` |
//! | `nii-orchestrator` | `ImmuneSecurity` | `127.0.0.1:9000` | `/api/v1/health` |
//! | `saas-dex-enterprise` | `CommercialWorkspace` | `127.0.0.1:8089` | `/health` |
//!
//! Non-negotiable security invariants:
//! 1. Air-gap default (`allow_loopback_probe == false`): zero sockets are opened; every
//!    node reports `AIRGAP_BLOCKED` with `latency_us == 0` and a deterministic 64-hex
//!    BLAKE3 `ecosystem_blake3` digest.
//! 2. Bounded loopback probing (`allow_loopback_probe == true`): strictly read-only
//!    `HTTP/1.1 GET` to `127.0.0.1` only, `<= 400 ms` total wall-clock timeout,
//!    `<= 4096` byte response cap, and permanent `tensa-decoy.service` honeypot port
//!    denylist (`[2222, 3307, 5433, 6380]`) checked before any socket call.
//! 3. Zero filesystem secrets/database access: never opens `~/.qwen/konektika.db`, any
//!    TENSA path, or any `.env`/credential file.

use crate::oss_telemetry_bridge::{
    OSS_CANONICAL_SUBSTRATES, OSS_HONEYPOT_PORTS, OSS_LOOPBACK_HOST, OSS_STATUS_AIRGAP_BLOCKED,
    OSS_STATUS_OFFLINE, OSS_STATUS_ONLINE, OSS_TELEMETRY_IO_TIMEOUT_MS,
    OSS_TELEMETRY_MAX_RESPONSE_BYTES, OssTelemetryBridgeError, capture_oss_telemetry_snapshot,
};
use crate::vcs::blake3_hex;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// Hard maximum byte/character length for sanitized ASCII capability summaries.
pub const ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES: usize = 160;

const ECOSYSTEM_FRAME_DOMAIN: &[u8] = b"wright-oss-ecosystem-snapshot-v5";
const MAX_HTTP_PATH_BYTES: usize = 512;
const MAX_JSON_STRING_CAPTURE_BYTES: usize = 256;
const MAX_JSON_FIELD_VALUE_BYTES: usize = 48;
const MAX_JSON_SCALARS_SCANNED: usize = 128;

/// Operational role of a canonical PolyARCH ecosystem node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcosystemRole {
    /// Konektika SEI cognitive gateway (`konektika-go`).
    IntelligenceSei,
    /// Universal MCP tool router and gateway (`bound-gateway`).
    ToolGateway,
    /// Neural Infra Integration immune telemetry orchestrator (`nii-orchestrator`).
    ImmuneSecurity,
    /// Standardized commercial enterprise workspace (`saas-dex-enterprise`).
    CommercialWorkspace,
}

impl EcosystemRole {
    /// Canonical string identifier for this ecosystem role.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IntelligenceSei => "IntelligenceSei",
            Self::ToolGateway => "ToolGateway",
            Self::ImmuneSecurity => "ImmuneSecurity",
            Self::CommercialWorkspace => "CommercialWorkspace",
        }
    }
}

/// Read-only status and capability summary for one PolyARCH ecosystem node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcosystemNodeStatus {
    pub name: String,
    pub role: EcosystemRole,
    pub endpoint: String,
    pub status: String,
    pub latency_us: u64,
    pub capability_summary: String,
}

/// Aggregated deterministic snapshot of the PolyARCH operational ecosystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcosystemSnapshot {
    pub airgap_offline: bool,
    pub online_nodes: u32,
    pub total_nodes: u32,
    pub intelligence_ready: bool,
    pub immune_ready: bool,
    pub business_workspace_ready: bool,
    pub nodes: Vec<EcosystemNodeStatus>,
    pub ecosystem_blake3: String,
    pub captured_epoch_ms: u64,
}

fn role_for_substrate(name: &str) -> Option<EcosystemRole> {
    match name {
        "konektika-go" => Some(EcosystemRole::IntelligenceSei),
        "bound-gateway" => Some(EcosystemRole::ToolGateway),
        "nii-orchestrator" => Some(EcosystemRole::ImmuneSecurity),
        "saas-dex-enterprise" => Some(EcosystemRole::CommercialWorkspace),
        _ => None,
    }
}

fn canonical_substrate_spec(name: &str) -> Option<(&'static str, u16, &'static str)> {
    OSS_CANONICAL_SUBSTRATES
        .iter()
        .find(|(sub_name, _, _, _)| *sub_name == name)
        .map(|(_, host, port, path)| (*host, *port, *path))
}

fn reject_honeypot_port(port: u16) -> Result<(), OssTelemetryBridgeError> {
    if OSS_HONEYPOT_PORTS.contains(&port) {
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

#[cfg(test)]
std::thread_local! {
    static ECOSYSTEM_SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static ECOSYSTEM_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_ecosystem_socket_attempt() {
    ECOSYSTEM_SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get() + 1));
}

#[cfg(not(test))]
fn record_ecosystem_socket_attempt() {}

#[cfg(test)]
fn record_ecosystem_bytes_read(bytes: u64) {
    ECOSYSTEM_BYTES_READ.with(|cell| cell.set(cell.get() + bytes));
}

#[cfg(not(test))]
fn record_ecosystem_bytes_read(_bytes: u64) {}

#[cfg(test)]
fn ecosystem_socket_attempts() -> u64 {
    ECOSYSTEM_SOCKET_ATTEMPTS.with(|cell| cell.get())
}

#[cfg(test)]
fn ecosystem_bytes_read() -> u64 {
    ECOSYSTEM_BYTES_READ.with(|cell| cell.get())
}

fn parse_http_status_code(response: &[u8]) -> Option<u16> {
    let line_end = response
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| response.iter().position(|&b| b == b'\n'))
        .unwrap_or(response.len());
    let line = std::str::from_utf8(&response[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn find_header_body_split(response: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = response.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    if let Some(pos) = response.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, pos + 2));
    }
    None
}

fn parse_content_length(headers: &[u8]) -> Option<usize> {
    let header_text = std::str::from_utf8(headers).ok()?;
    for line in header_text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            return val.trim().parse::<usize>().ok();
        }
    }
    None
}

fn headers_indicate_chunked(headers: &[u8]) -> bool {
    let Ok(header_text) = std::str::from_utf8(headers) else {
        return false;
    };
    for line in header_text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            return true;
        }
    }
    false
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return raw.to_vec();
        };
        let size_slice = &raw[pos..pos + rel_end];
        let Ok(size_line) = std::str::from_utf8(size_slice) else {
            return raw.to_vec();
        };
        let hex_token = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_token, 16) else {
            return raw.to_vec();
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let avail = raw.len().saturating_sub(pos);
        let take_len = chunk_len.min(avail);
        decoded.extend_from_slice(&raw[pos..pos + take_len]);
        pos += take_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        } else {
            break;
        }
    }
    if decoded.is_empty() {
        raw.to_vec()
    } else {
        decoded
    }
}

/// Performs one bounded, strictly read-only `HTTP/1.1 GET` against `127.0.0.1` and
/// returns `(online_2xx, latency_us, bounded_body)`.
///
/// Enforces all non-negotiable security invariants before any socket call:
/// - `host == 127.0.0.1` (`OSS_LOOPBACK_HOST`)
/// - `port` not in `OSS_HONEYPOT_PORTS` (`[2222, 3307, 5433, 6380]`)
/// - valid read-only GET path with no control characters or spaces
/// - total wall-clock timeout `<= 400 ms` (`OSS_TELEMETRY_IO_TIMEOUT_MS`)
/// - hard read cap `<= 4096` bytes (`OSS_TELEMETRY_MAX_RESPONSE_BYTES`)
pub fn probe_loopback_health_body_readonly(
    host: &str,
    port: u16,
    path: &str,
) -> Result<(bool, u64, String), OssTelemetryBridgeError> {
    validate_loopback_host(host)?;
    reject_honeypot_port(port)?;
    validate_http_get_path(path)?;
    record_ecosystem_socket_attempt();

    let started = Instant::now();
    let timeout = Duration::from_millis(OSS_TELEMETRY_IO_TIMEOUT_MS);
    let deadline = started + timeout;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(_) => return Ok((false, elapsed_us(started), String::new())),
    };
    let _ = stream.set_nodelay(true);
    let Some(write_rem) = deadline.checked_duration_since(Instant::now()) else {
        return Ok((false, elapsed_us(started), String::new()));
    };
    if write_rem.is_zero()
        || stream.set_read_timeout(Some(write_rem)).is_err()
        || stream.set_write_timeout(Some(write_rem)).is_err()
    {
        return Ok((false, elapsed_us(started), String::new()));
    }

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: wright-oss-ecosystem/5.0\r\nAccept: application/json, text/plain;q=0.8, */*;q=0.1\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return Ok((false, elapsed_us(started), String::new()));
    }

    let mut response = Vec::with_capacity(1024);
    let mut limited = stream.take(OSS_TELEMETRY_MAX_RESPONSE_BYTES as u64);
    let mut buf = [0u8; 512];
    loop {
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
                record_ecosystem_bytes_read(n as u64);
                response.extend_from_slice(&buf[..n]);
                if response.len() >= OSS_TELEMETRY_MAX_RESPONSE_BYTES {
                    break;
                }
                if let Some((hdr_end, body_start)) = find_header_body_split(&response) {
                    let headers = &response[..hdr_end];
                    let body_slice = &response[body_start..];
                    if let Some(content_len) = parse_content_length(headers)
                        && body_slice.len() >= content_len
                    {
                        break;
                    }
                    if headers_indicate_chunked(headers) && body_slice.ends_with(b"0\r\n\r\n") {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => return Ok((false, elapsed_us(started), String::new())),
        }
    }

    let latency_us = elapsed_us(started);
    let Some(code) = parse_http_status_code(&response) else {
        return Ok((false, latency_us, String::new()));
    };
    if !(200..300).contains(&code) {
        return Ok((false, latency_us, String::new()));
    }

    let body = match find_header_body_split(&response) {
        Some((hdr_end, body_start)) => {
            let headers = &response[..hdr_end];
            let raw_body = &response[body_start..];
            let effective_body = if headers_indicate_chunked(headers) {
                decode_chunked_body(raw_body)
            } else {
                raw_body.to_vec()
            };
            String::from_utf8_lossy(&effective_body).into_owned()
        }
        None => String::new(),
    };

    Ok((true, latency_us, body))
}

/// Strips ANSI CSI escapes, control characters, and non-ASCII bytes, collapsing
/// consecutive whitespace into single spaces so the result is strictly printable ASCII
/// (`0x20..=0x7E`).
fn sanitize_printable_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len().min(256));
    let mut i = 0usize;
    let mut last_was_space = true;

    while i < bytes.len() {
        let b = bytes[i];
        // Strip ANSI CSI escape sequences (ESC '[' params final-byte).
        if b == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() {
                let c = bytes[i];
                i += 1;
                if (0x40..=0x7E).contains(&c) {
                    break;
                }
            }
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' || b >= 0x80 {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            i += 1;
            continue;
        }
        if (0x21..=0x7E).contains(&b) {
            out.push(b as char);
            last_was_space = false;
        }
        i += 1;
    }

    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_ascii_summary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_string();
    }
    let mut end = max_bytes - 3;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = s[..end].trim_end();
    let mut out = String::with_capacity(prefix.len() + 3);
    out.push_str(prefix);
    out.push_str("...");
    out
}

fn parse_json_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => {
                    if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
                        out.push('"');
                    }
                    i += 1;
                }
                b'\\' => {
                    if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
                        out.push('\\');
                    }
                    i += 1;
                }
                b'/' => {
                    if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
                        out.push('/');
                    }
                    i += 1;
                }
                b'n' | b'r' | b't' => {
                    if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
                        out.push(' ');
                    }
                    i += 1;
                }
                b'b' | b'f' => {
                    i += 1;
                }
                b'u' => {
                    if i + 5 <= bytes.len()
                        && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 5])
                        && let Ok(code) = u32::from_str_radix(hex, 16)
                    {
                        if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
                            if (0x20..=0x7E).contains(&code) {
                                out.push(code as u8 as char);
                            } else if code == 0x09 || code == 0x0A || code == 0x0D {
                                out.push(' ');
                            }
                        }
                        i += 5;
                    } else {
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }
        if out.len() < MAX_JSON_STRING_CAPTURE_BYTES {
            if b < 0x80 {
                out.push(b as char);
            } else {
                out.push(' ');
            }
        }
        i += 1;
    }
    None
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Lightweight, panic-free, zero-serde JSON scalar key-value scanner that tolerates
/// bodies truncated at the 4096-byte cap and records nesting depth for each match.
fn extract_json_scalars(body: &str) -> Vec<(usize, String, String)> {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut entries = Vec::new();

    while i < bytes.len() && entries.len() < MAX_JSON_SCALARS_SCANNED {
        i = skip_ascii_ws(bytes, i);
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'{' => {
                brace_depth = brace_depth.saturating_add(1);
                i += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket_depth = bracket_depth.saturating_add(1);
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let Some((token, next_i)) = parse_json_string(bytes, i) else {
                    break;
                };
                i = skip_ascii_ws(bytes, next_i);
                if brace_depth >= 1 && bytes.get(i) == Some(&b':') {
                    i = skip_ascii_ws(bytes, i + 1);
                    if i >= bytes.len() {
                        break;
                    }
                    let depth = brace_depth.saturating_add(bracket_depth);
                    match bytes[i] {
                        b'"' => {
                            let Some((val, after_val)) = parse_json_string(bytes, i) else {
                                break;
                            };
                            i = after_val;
                            if !token.is_empty() {
                                entries.push((depth, token, val));
                            }
                        }
                        b'-' | b'0'..=b'9' => {
                            let start = i;
                            while i < bytes.len()
                                && matches!(
                                    bytes[i],
                                    b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                                )
                            {
                                i += 1;
                            }
                            if !token.is_empty()
                                && let Ok(num) = std::str::from_utf8(&bytes[start..i])
                            {
                                entries.push((depth, token, num.to_string()));
                            }
                        }
                        b't' if bytes[i..].starts_with(b"true") => {
                            i += 4;
                            if !token.is_empty() {
                                entries.push((depth, token, "true".to_string()));
                            }
                        }
                        b'f' if bytes[i..].starts_with(b"false") => {
                            i += 5;
                            if !token.is_empty() {
                                entries.push((depth, token, "false".to_string()));
                            }
                        }
                        b'n' if bytes[i..].starts_with(b"null") => {
                            i += 4;
                        }
                        b'{' | b'[' => {
                            // Leave opening delimiter for next iteration to track nesting depth.
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    entries
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const SENSITIVE_SUBSTRINGS: [&str; 10] = [
        "secret",
        "token",
        "password",
        "passwd",
        "key",
        "auth",
        "cookie",
        "credential",
        "bearer",
        "jwt",
    ];
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn priority_keys_for_role(role: EcosystemRole) -> &'static [&'static str] {
    match role {
        EcosystemRole::IntelligenceSei => &[
            "status",
            "state",
            "stage",
            "current_stage",
            "service",
            "version",
            "connections",
            "operations",
            "memories",
            "healthy",
        ],
        EcosystemRole::ToolGateway => &[
            "status",
            "state",
            "backends",
            "registered_backends",
            "tools",
            "enabled_tools",
            "healthy",
            "version",
        ],
        EcosystemRole::ImmuneSecurity => &[
            "status", "state", "healthy", "degraded", "down", "uptime", "version", "sensors",
        ],
        EcosystemRole::CommercialWorkspace => &[
            "status", "state", "service", "version", "mode", "healthy", "ledger",
        ],
    }
}

fn extract_html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    if !trimmed.starts_with("<!doctype") && !trimmed.starts_with("<html") {
        return None;
    }
    let open_pos = lower.find("<title")?;
    let after_open = open_pos + "<title".len();
    let next_byte = lower.as_bytes().get(after_open).copied()?;
    if next_byte != b'>' && !next_byte.is_ascii_whitespace() {
        return None;
    }
    let close_tag_rel = lower[after_open..].find('>')?;
    let content_start = after_open + close_tag_rel + 1;
    let content_end_rel = lower[content_start..].find("</title>")?;
    let content_end = content_start + content_end_rel;
    if !body.is_char_boundary(content_start) || !body.is_char_boundary(content_end) {
        return None;
    }
    let raw_title = &body[content_start..content_end];
    let clean = sanitize_printable_ascii(raw_title);
    if clean.is_empty() { None } else { Some(clean) }
}

/// Extracts a safe, printable ASCII capability summary (`<= 160` bytes, zero control
/// characters or newlines) from a JSON, HTML, or plain-text health response body
/// without requiring `serde`.
pub fn parse_safe_capability_excerpt(body: &str, role: EcosystemRole) -> String {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let scalars = extract_json_scalars(trimmed);
        if !scalars.is_empty() {
            let mut parts: Vec<String> = Vec::new();
            for &wanted in priority_keys_for_role(role) {
                let best = scalars
                    .iter()
                    .filter(|(_, k, _)| k.eq_ignore_ascii_case(wanted))
                    .min_by_key(|(depth, _, _)| *depth);
                if let Some((_, _, raw_val)) = best {
                    let clean_val = truncate_ascii_summary(
                        &sanitize_printable_ascii(raw_val),
                        MAX_JSON_FIELD_VALUE_BYTES,
                    );
                    if !clean_val.is_empty() {
                        parts.push(format!("{wanted}={clean_val}"));
                    }
                }
            }
            if parts.is_empty() {
                for (_, k, raw_val) in scalars.iter().filter(|(d, _, _)| *d <= 2) {
                    if is_sensitive_key_name(k) {
                        continue;
                    }
                    let clean_k = truncate_ascii_summary(&sanitize_printable_ascii(k), 24);
                    let clean_val = truncate_ascii_summary(
                        &sanitize_printable_ascii(raw_val),
                        MAX_JSON_FIELD_VALUE_BYTES,
                    );
                    if !clean_k.is_empty() && !clean_val.is_empty() {
                        parts.push(format!("{clean_k}={clean_val}"));
                    }
                    if parts.len() >= 4 {
                        break;
                    }
                }
            }
            if !parts.is_empty() {
                return truncate_ascii_summary(
                    &parts.join("; "),
                    ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES,
                );
            }
            // All JSON keys were redacted or empty; never leak raw JSON payload via plain fallback.
            return truncate_ascii_summary(
                &format!("online ({} health OK)", role.as_str()),
                ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES,
            );
        }
    }

    if let Some(title) = extract_html_title(body) {
        return truncate_ascii_summary(
            &format!("html: {title}"),
            ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES,
        );
    }

    let plain = sanitize_printable_ascii(body);
    if plain.is_empty() {
        return truncate_ascii_summary(
            &format!("online ({} health OK)", role.as_str()),
            ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES,
        );
    }
    truncate_ascii_summary(&plain, ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES)
}

fn airgap_capability_summary(role: EcosystemRole) -> String {
    truncate_ascii_summary(
        &format!(
            "air-gap default: {} loopback probe disabled (0 sockets)",
            role.as_str()
        ),
        ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES,
    )
}

fn offline_capability_summary(role: EcosystemRole, detail: &str) -> String {
    let clean_detail = sanitize_printable_ascii(detail);
    let summary = if clean_detail.is_empty() {
        format!("offline ({}): unreachable", role.as_str())
    } else {
        format!("offline ({}): {clean_detail}", role.as_str())
    };
    truncate_ascii_summary(&summary, ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES)
}

fn push_frame_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

/// Computes a deterministic 64-hex BLAKE3 digest over canonical ecosystem node states
/// and derived readiness flags. Volatile fields (`captured_epoch_ms`, `latency_us`) are
/// deliberately excluded so air-gap and stable-state digests never jitter.
fn compute_ecosystem_blake3(snap: &EcosystemSnapshot) -> String {
    let mut frame = Vec::with_capacity(1024);
    frame.extend_from_slice(ECOSYSTEM_FRAME_DOMAIN);
    frame.push(b'\n');
    push_frame_field(
        &mut frame,
        "airgap_offline",
        if snap.airgap_offline { "1" } else { "0" },
    );
    push_frame_field(&mut frame, "online_nodes", &snap.online_nodes.to_string());
    push_frame_field(&mut frame, "total_nodes", &snap.total_nodes.to_string());
    push_frame_field(
        &mut frame,
        "intelligence_ready",
        if snap.intelligence_ready { "1" } else { "0" },
    );
    push_frame_field(
        &mut frame,
        "immune_ready",
        if snap.immune_ready { "1" } else { "0" },
    );
    push_frame_field(
        &mut frame,
        "business_workspace_ready",
        if snap.business_workspace_ready {
            "1"
        } else {
            "0"
        },
    );
    push_frame_field(&mut frame, "node_count", &snap.nodes.len().to_string());
    for node in &snap.nodes {
        push_frame_field(&mut frame, "name", &node.name);
        push_frame_field(&mut frame, "role", node.role.as_str());
        push_frame_field(&mut frame, "endpoint", &node.endpoint);
        push_frame_field(&mut frame, "status", &node.status);
        push_frame_field(&mut frame, "capability_summary", &node.capability_summary);
    }
    blake3_hex(&frame)
}

fn assemble_ecosystem_snapshot(
    airgap_offline: bool,
    nodes: Vec<EcosystemNodeStatus>,
    captured_epoch_ms: u64,
) -> EcosystemSnapshot {
    let online_nodes = nodes
        .iter()
        .filter(|n| n.status == OSS_STATUS_ONLINE)
        .count() as u32;
    let total_nodes = nodes.len() as u32;
    let intelligence_ready = nodes.iter().any(|n| {
        n.status == OSS_STATUS_ONLINE
            && matches!(
                n.role,
                EcosystemRole::IntelligenceSei | EcosystemRole::ToolGateway
            )
    });
    let immune_ready = nodes
        .iter()
        .any(|n| n.status == OSS_STATUS_ONLINE && n.role == EcosystemRole::ImmuneSecurity);
    let business_workspace_ready = nodes
        .iter()
        .any(|n| n.status == OSS_STATUS_ONLINE && n.role == EcosystemRole::CommercialWorkspace);

    let mut snap = EcosystemSnapshot {
        airgap_offline,
        online_nodes,
        total_nodes,
        intelligence_ready,
        immune_ready,
        business_workspace_ready,
        nodes,
        ecosystem_blake3: String::new(),
        captured_epoch_ms,
    };
    snap.ecosystem_blake3 = compute_ecosystem_blake3(&snap);
    snap
}

/// Captures a unified, strictly read-only PolyARCH ecosystem intelligence snapshot for a
/// canonical workspace root.
///
/// - When `allow_loopback_probe == false` (air-gap default): zero sockets are opened,
///   all four canonical nodes report `AIRGAP_BLOCKED` with `latency_us == 0`, and
///   `ecosystem_blake3` is deterministic across calls.
/// - When `allow_loopback_probe == true`: reuses `capture_oss_telemetry_snapshot` for
///   bounded loopback liveness and enriches `ONLINE` nodes with bounded (`<= 400 ms`,
///   `<= 4096` byte) read-only `HTTP/1.1 GET` capability excerpts.
pub fn capture_ecosystem_snapshot(
    workspace_root: &Path,
    allow_loopback_probe: bool,
) -> Result<EcosystemSnapshot, OssTelemetryBridgeError> {
    let telemetry = capture_oss_telemetry_snapshot(workspace_root, allow_loopback_probe)?;
    let mut nodes = Vec::with_capacity(telemetry.substrates.len());

    for probe in &telemetry.substrates {
        let Some(role) = role_for_substrate(&probe.name) else {
            return Err(OssTelemetryBridgeError::new(
                "POLICY_BLOCKED",
                format!("unrecognized canonical substrate: '{}'", probe.name),
            ));
        };

        if telemetry.airgap_offline || probe.status == OSS_STATUS_AIRGAP_BLOCKED {
            nodes.push(EcosystemNodeStatus {
                name: probe.name.clone(),
                role,
                endpoint: probe.endpoint.clone(),
                status: OSS_STATUS_AIRGAP_BLOCKED.to_string(),
                latency_us: 0,
                capability_summary: airgap_capability_summary(role),
            });
            continue;
        }

        if probe.status == OSS_STATUS_ONLINE {
            let capability_summary =
                if let Some((host, port, path)) = canonical_substrate_spec(&probe.name) {
                    let (body_ok, _body_latency_us, body) =
                        probe_loopback_health_body_readonly(host, port, path)?;
                    if body_ok && !body.trim().is_empty() {
                        parse_safe_capability_excerpt(&body, role)
                    } else {
                        parse_safe_capability_excerpt(&probe.detail, role)
                    }
                } else {
                    parse_safe_capability_excerpt(&probe.detail, role)
                };
            nodes.push(EcosystemNodeStatus {
                name: probe.name.clone(),
                role,
                endpoint: probe.endpoint.clone(),
                status: OSS_STATUS_ONLINE.to_string(),
                latency_us: probe.latency_us,
                capability_summary,
            });
            continue;
        }

        nodes.push(EcosystemNodeStatus {
            name: probe.name.clone(),
            role,
            endpoint: probe.endpoint.clone(),
            status: OSS_STATUS_OFFLINE.to_string(),
            latency_us: probe.latency_us,
            capability_summary: offline_capability_summary(role, &probe.detail),
        });
    }

    Ok(assemble_ecosystem_snapshot(
        telemetry.airgap_offline,
        nodes,
        telemetry.captured_epoch_ms,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wright-oss-ecosystem-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn make_node(
        name: &str,
        role: EcosystemRole,
        endpoint: &str,
        status: &str,
        latency_us: u64,
        summary: &str,
    ) -> EcosystemNodeStatus {
        EcosystemNodeStatus {
            name: name.to_string(),
            role,
            endpoint: endpoint.to_string(),
            status: status.to_string(),
            latency_us,
            capability_summary: summary.to_string(),
        }
    }

    fn spawn_mock_http_server(
        response: &'static [u8],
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
        });
        (port, rx, handle)
    }

    #[test]
    fn airgap_default_opens_zero_sockets_and_is_deterministic_across_all_roles() {
        let root = temp_workspace("airgap");
        let before = ecosystem_socket_attempts();
        let snap1 = capture_ecosystem_snapshot(&root, false).unwrap();
        let snap2 = capture_ecosystem_snapshot(&root, false).unwrap();
        let opened = ecosystem_socket_attempts() - before;

        assert_eq!(opened, 0, "air-gap mode must open zero sockets");
        assert!(snap1.airgap_offline);
        assert_eq!(snap1.online_nodes, 0);
        assert_eq!(snap1.total_nodes, 4);
        assert!(!snap1.intelligence_ready);
        assert!(!snap1.immune_ready);
        assert!(!snap1.business_workspace_ready);
        assert_eq!(snap1.nodes.len(), 4);

        let expected = [
            (
                "konektika-go",
                EcosystemRole::IntelligenceSei,
                "127.0.0.1:8767",
            ),
            (
                "bound-gateway",
                EcosystemRole::ToolGateway,
                "127.0.0.1:8792",
            ),
            (
                "nii-orchestrator",
                EcosystemRole::ImmuneSecurity,
                "127.0.0.1:9000",
            ),
            (
                "saas-dex-enterprise",
                EcosystemRole::CommercialWorkspace,
                "127.0.0.1:8089",
            ),
        ];
        for (node, (name, role, endpoint)) in snap1.nodes.iter().zip(expected) {
            assert_eq!(node.name, name);
            assert_eq!(node.role, role);
            assert_eq!(node.endpoint, endpoint);
            assert_eq!(node.status, OSS_STATUS_AIRGAP_BLOCKED);
            assert_eq!(node.latency_us, 0);
            assert!(!node.capability_summary.is_empty());
            assert!(node.capability_summary.len() <= ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES);
            assert!(
                node.capability_summary
                    .bytes()
                    .all(|b| (0x20..=0x7E).contains(&b))
            );
        }

        assert_eq!(snap1.ecosystem_blake3.len(), 64);
        assert!(
            snap1
                .ecosystem_blake3
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(
            snap1.ecosystem_blake3, snap2.ecosystem_blake3,
            "air-gap ecosystem_blake3 must be deterministic across invocations"
        );
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn unbounded_and_invalid_workspace_roots_are_rejected_fail_closed() {
        let before = ecosystem_socket_attempts();
        for bad_root in ["/", "/dev", "/proc", "/nonexistent/wright-oss-ecosystem"] {
            let err = capture_ecosystem_snapshot(Path::new(bad_root), false).unwrap_err();
            assert_eq!(
                err.code, "POLICY_BLOCKED",
                "workspace root '{bad_root}' must be rejected fail-closed"
            );
        }
        if let Ok(home) = std::env::var("HOME") {
            let err = capture_ecosystem_snapshot(Path::new(&home), false).unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
        }
        assert_eq!(ecosystem_socket_attempts(), before);
    }

    #[test]
    fn parse_safe_capability_excerpt_strips_controls_redacts_secrets_and_bounds_length() {
        let noisy = "  ok\r\n\t\x00\x07\x1b[31mALERT\x1b[0m \u{2014} ready\nsecond-line  ";
        let clean = parse_safe_capability_excerpt(noisy, EcosystemRole::IntelligenceSei);
        assert!(clean.len() <= ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES);
        assert!(clean.bytes().all(|b| (0x20..=0x7E).contains(&b)));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\x1b'));
        assert_eq!(clean, "ok ALERT ready second-line");

        let oversized = format!("{}\r\n{}", "A".repeat(400), "B".repeat(400));
        let bounded = parse_safe_capability_excerpt(&oversized, EcosystemRole::ToolGateway);
        assert!(bounded.len() <= ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES);
        assert!(bounded.ends_with("..."));
        assert!(bounded.bytes().all(|b| (0x20..=0x7E).contains(&b)));

        let bound_json = r#"{"status":"ok","backends":19,"enabled_tools":239,"version":"2.4"}"#;
        let bound_summary = parse_safe_capability_excerpt(bound_json, EcosystemRole::ToolGateway);
        assert!(bound_summary.contains("status=ok"));
        assert!(bound_summary.contains("backends=19"));
        assert!(bound_summary.contains("enabled_tools=239"));
        assert!(bound_summary.len() <= ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES);

        let nii_json = r#"{"degraded":0,"down":1,"healthy":1,"status":"degraded","subsystems":{"crowdsec":"healthy"},"uptime":"10h"}"#;
        let nii_summary = parse_safe_capability_excerpt(nii_json, EcosystemRole::ImmuneSecurity);
        assert!(nii_summary.contains("status=degraded"));
        assert!(nii_summary.contains("healthy=1"));
        assert!(nii_summary.contains("down=1"));

        let secret_json = r#"{"api_key":"sk-live-999","token":"abc","component":"ledger-core"}"#;
        let safe_summary =
            parse_safe_capability_excerpt(secret_json, EcosystemRole::CommercialWorkspace);
        assert!(!safe_summary.contains("sk-live-999"));
        assert!(!safe_summary.contains("token"));
        assert!(safe_summary.contains("component=ledger-core"));

        let all_secret_json = r#"{"api_key":"sk-live-999","secret_token":"top-secret"}"#;
        let redacted_fallback =
            parse_safe_capability_excerpt(all_secret_json, EcosystemRole::CommercialWorkspace);
        assert!(!redacted_fallback.contains("sk-live-999"));
        assert!(!redacted_fallback.contains("top-secret"));
        assert_eq!(redacted_fallback, "online (CommercialWorkspace health OK)");

        let html =
            "<!DOCTYPE html><html><head><title>SaaS.Dex \u{2014} Enterprise</title></head></html>";
        let html_summary = parse_safe_capability_excerpt(html, EcosystemRole::CommercialWorkspace);
        assert_eq!(html_summary, "html: SaaS.Dex Enterprise");

        let empty_summary =
            parse_safe_capability_excerpt(" \r\n\t\x00 ", EcosystemRole::ToolGateway);
        assert!(!empty_summary.is_empty());
        assert!(empty_summary.len() <= ECOSYSTEM_MAX_CAPABILITY_SUMMARY_BYTES);
    }

    #[test]
    fn role_readiness_flags_accurately_map_online_offline_and_airgap() {
        let make_all =
            |s0: &str, s1: &str, s2: &str, s3: &str, airgap: bool, lat: u64, epoch: u64| {
                assemble_ecosystem_snapshot(
                    airgap,
                    vec![
                        make_node(
                            "konektika-go",
                            EcosystemRole::IntelligenceSei,
                            "127.0.0.1:8767",
                            s0,
                            lat,
                            "sei",
                        ),
                        make_node(
                            "bound-gateway",
                            EcosystemRole::ToolGateway,
                            "127.0.0.1:8792",
                            s1,
                            lat,
                            "bound",
                        ),
                        make_node(
                            "nii-orchestrator",
                            EcosystemRole::ImmuneSecurity,
                            "127.0.0.1:9000",
                            s2,
                            lat,
                            "nii",
                        ),
                        make_node(
                            "saas-dex-enterprise",
                            EcosystemRole::CommercialWorkspace,
                            "127.0.0.1:8089",
                            s3,
                            lat,
                            "saasdex",
                        ),
                    ],
                    epoch,
                )
            };

        let all_airgap = make_all(
            OSS_STATUS_AIRGAP_BLOCKED,
            OSS_STATUS_AIRGAP_BLOCKED,
            OSS_STATUS_AIRGAP_BLOCKED,
            OSS_STATUS_AIRGAP_BLOCKED,
            true,
            0,
            1_000,
        );
        assert!(all_airgap.airgap_offline);
        assert_eq!(all_airgap.online_nodes, 0);
        assert_eq!(all_airgap.total_nodes, 4);
        assert!(!all_airgap.intelligence_ready);
        assert!(!all_airgap.immune_ready);
        assert!(!all_airgap.business_workspace_ready);

        let all_offline = make_all(
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            false,
            250,
            2_000,
        );
        assert!(!all_offline.airgap_offline);
        assert_eq!(all_offline.online_nodes, 0);
        assert!(!all_offline.intelligence_ready);
        assert!(!all_offline.immune_ready);
        assert!(!all_offline.business_workspace_ready);

        let sei_only = make_all(
            OSS_STATUS_ONLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            false,
            120,
            3_000,
        );
        assert_eq!(sei_only.online_nodes, 1);
        assert!(sei_only.intelligence_ready);
        assert!(!sei_only.immune_ready);
        assert!(!sei_only.business_workspace_ready);

        let bound_only = make_all(
            OSS_STATUS_OFFLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            false,
            140,
            4_000,
        );
        assert_eq!(bound_only.online_nodes, 1);
        assert!(bound_only.intelligence_ready);
        assert!(!bound_only.immune_ready);
        assert!(!bound_only.business_workspace_ready);

        let immune_only = make_all(
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_OFFLINE,
            false,
            160,
            5_000,
        );
        assert_eq!(immune_only.online_nodes, 1);
        assert!(!immune_only.intelligence_ready);
        assert!(immune_only.immune_ready);
        assert!(!immune_only.business_workspace_ready);

        let commercial_only = make_all(
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_OFFLINE,
            OSS_STATUS_ONLINE,
            false,
            180,
            6_000,
        );
        assert_eq!(commercial_only.online_nodes, 1);
        assert!(!commercial_only.intelligence_ready);
        assert!(!commercial_only.immune_ready);
        assert!(commercial_only.business_workspace_ready);

        let all_online_a = make_all(
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            false,
            100,
            7_000,
        );
        let all_online_b = make_all(
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            OSS_STATUS_ONLINE,
            false,
            9_999,
            8_888_888,
        );
        assert_eq!(all_online_a.online_nodes, 4);
        assert!(all_online_a.intelligence_ready);
        assert!(all_online_a.immune_ready);
        assert!(all_online_a.business_workspace_ready);
        assert_eq!(
            all_online_a.ecosystem_blake3, all_online_b.ecosystem_blake3,
            "digest must ignore volatile latency_us and captured_epoch_ms"
        );
        assert_ne!(all_online_a.ecosystem_blake3, all_offline.ecosystem_blake3);
    }

    #[test]
    fn honeypot_ports_and_non_loopback_hosts_are_permanently_blocked() {
        for port in OSS_HONEYPOT_PORTS {
            let before = ecosystem_socket_attempts();
            let err = probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, port, "/api/health")
                .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
            assert!(err.message.contains("honeypot"));
            assert_eq!(
                ecosystem_socket_attempts(),
                before,
                "honeypot port {port} must be rejected before any socket call"
            );
        }

        for host in [
            "localhost",
            "0.0.0.0",
            "::1",
            "192.168.1.5",
            "127.0.0.2",
            "",
        ] {
            let before = ecosystem_socket_attempts();
            let err = probe_loopback_health_body_readonly(host, 8767, "/api/health").unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
            assert_eq!(ecosystem_socket_attempts(), before);
        }

        for bad_path in [
            "",
            "api/health",
            "/api/health HTTP/1.1\r\nHost: evil",
            "/a b",
        ] {
            let before = ecosystem_socket_attempts();
            let err =
                probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, 8767, bad_path).unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
            assert_eq!(ecosystem_socket_attempts(), before);
        }

        for (_, _, port, _) in OSS_CANONICAL_SUBSTRATES {
            assert!(!OSS_HONEYPOT_PORTS.contains(&port));
        }
    }

    #[test]
    fn mock_loopback_body_probe_enforces_get_and_4096_byte_cap() {
        let (port, req_rx, server) = spawn_mock_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 41\r\nConnection: close\r\n\r\n{\"status\":\"ok\",\"backends\":19,\"tools\":239}",
        );
        let (online, latency_us, body) =
            probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, port, "/api/bound/health")
                .unwrap();
        assert!(online);
        assert!(latency_us <= OSS_TELEMETRY_IO_TIMEOUT_MS * 2 * 1000);
        let excerpt = parse_safe_capability_excerpt(&body, EcosystemRole::ToolGateway);
        assert_eq!(excerpt, "status=ok; backends=19; tools=239");

        let request = req_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(request.starts_with("GET /api/bound/health HTTP/1.1\r\n"));
        assert!(request.contains("Host: 127.0.0.1:"));
        server.join().unwrap();

        // Verify hard 4096-byte cap against an oversized 64 KiB body.
        static OVERSIZED_BODY: &[u8] = &[b'x'; 64 * 1024];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cap_port = listener.local_addr().unwrap().port();
        let cap_server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(OVERSIZED_BODY);
        });
        let before_bytes = ecosystem_bytes_read();
        let (cap_ok, _, cap_body) =
            probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, cap_port, "/api/health")
                .unwrap();
        let read_bytes = ecosystem_bytes_read() - before_bytes;
        assert!(cap_ok);
        assert!(read_bytes <= OSS_TELEMETRY_MAX_RESPONSE_BYTES as u64);
        assert!(cap_body.len() <= OSS_TELEMETRY_MAX_RESPONSE_BYTES);
        cap_server.join().unwrap();

        // Verify non-2xx yields offline (false) and refused port yields offline without error.
        let (err_port, _err_rx, err_server) = spawn_mock_http_server(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let (err_ok, _, err_body) =
            probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, err_port, "/api/health")
                .unwrap();
        assert!(!err_ok);
        assert!(err_body.is_empty());
        err_server.join().unwrap();

        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let (closed_ok, _, closed_body) =
            probe_loopback_health_body_readonly(OSS_LOOPBACK_HOST, closed_port, "/api/health")
                .unwrap();
        assert!(!closed_ok);
        assert!(closed_body.is_empty());
    }

    #[test]
    fn ecosystem_role_as_str_and_canonical_substrate_bijection_hold() {
        assert_eq!(EcosystemRole::IntelligenceSei.as_str(), "IntelligenceSei");
        assert_eq!(EcosystemRole::ToolGateway.as_str(), "ToolGateway");
        assert_eq!(EcosystemRole::ImmuneSecurity.as_str(), "ImmuneSecurity");
        assert_eq!(
            EcosystemRole::CommercialWorkspace.as_str(),
            "CommercialWorkspace"
        );
        assert_eq!(OSS_CANONICAL_SUBSTRATES.len(), 4);
        for (name, host, port, _) in OSS_CANONICAL_SUBSTRATES {
            assert_eq!(host, OSS_LOOPBACK_HOST);
            assert!(!OSS_HONEYPOT_PORTS.contains(&port));
            assert!(
                role_for_substrate(name).is_some(),
                "canonical substrate '{name}' must map to an EcosystemRole"
            );
        }
    }
}
