//! Standardized SaaS.Dex Enterprise fixed-point ledger bridge (Wright MDE Super System).
//!
//! Bounded, strictly local-loopback observation of the SaaS.Dex Enterprise control surface
//! combined with exact fixed-point trial-balance arithmetic for the Wright kernel.
//!
//! | Concern | Canonical value |
//! |---|---|
//! | Loopback endpoint | `127.0.0.1:8089` (`GET /api/health`, fallback `GET /health`) |
//! | Money representation | exact signed minor units (`i128` centavos) |
//! | Tolerance | 0 centavos (exact integer equality, no floating point anywhere) |
//! | Commercial policy | multi-tenant standardized; no bespoke client forks |
//!
//! Hard security invariants:
//! 1. Loopback only: the only host ever contacted is `127.0.0.1`.
//! 2. Honeypot and NIM denylist: ports `2222`, `3307`, `5433` and `6380` (the
//!    `tensa-decoy.service` honeypots) plus `8030` (NIM proxy) are rejected before any
//!    socket is created.
//! 3. Air-gap default: with `allow_loopback == false` zero sockets are opened and the
//!    snapshot is a deterministic offline capture.
//! 4. Bounded I/O: a 500 ms connect/read/write budget and an 8192 byte response cap.
//! 5. Zero floating point: every monetary value is an exact `i128` centavo count or an
//!    exact decimal string produced by integer division and remainder.
//! 6. This module never reads a credential store and never connects to a decoy port.

use crate::vcs::blake3_hex;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The only host this bridge may ever contact.
pub const SAASDEX_LOOPBACK_HOST: &str = "127.0.0.1";

/// SaaS.Dex Enterprise loopback port.
pub const SAASDEX_DEFAULT_PORT: u16 = 8089;

/// Human-readable standardization policy stamped on every snapshot.
pub const STANDARDIZATION_POLICY: &str =
    "Fixed-Point Decimal | 0-Centavo Tolerance | Multi-Tenant Standardized";

/// Ports that may never be contacted by this bridge: the `tensa-decoy.service` honeypots
/// (`2222`, `3307`, `5433`, `6380`) and the NIM proxy (`8030`).
pub const FORBIDDEN_PORTS: [u16; 5] = [2222, 3307, 5433, 6380, 8030];

/// Hard wall-clock budget for one bounded loopback HTTP exchange.
const BRIDGE_IO_TIMEOUT_MS: u64 = 500;

/// Hard upper bound on bytes read from one loopback HTTP response.
const BRIDGE_MAX_RESPONSE_BYTES: usize = 8192;

/// Hard upper bound on captured company identifiers and hashes.
const MAX_COMPANY_ID_CHARS: usize = 96;
const MAX_COMPANY_NAME_CHARS: usize = 128;
const MAX_DB_BACKEND_CHARS: usize = 64;
const MAX_STATUS_CHARS: usize = 64;
const MAX_HASH_CHARS: usize = 256;

const AIRGAP_STATUS: &str = "AIRGAP_BLOCKED";
const OFFLINE_STATUS: &str = "OFFLINE";
const UNKNOWN_STATUS: &str = "unknown";

/// Policy or parsing failure of the SaaS.Dex bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaasDexBridgeError {
    pub code: String,
    pub message: String,
}

impl fmt::Display for SaasDexBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SaasDexBridgeError {}

fn bridge_error(code: &str, message: impl Into<String>) -> SaasDexBridgeError {
    SaasDexBridgeError {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Exact fixed-point trial-balance receipt in signed centavos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecimalTrialCheck {
    pub debits_centavos: i128,
    pub credits_centavos: i128,
    pub drift_centavos: i128,
    pub balanced_zero_drift: bool,
    pub debits_decimal: String,
    pub credits_decimal: String,
    pub receipt_blake3: String,
}

/// Bounded observation of the SaaS.Dex Enterprise control surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaasDexEnterpriseSnapshot {
    pub airgap_offline: bool,
    pub online: bool,
    pub status: String,
    pub company_id: String,
    pub company_name: String,
    pub db_backend: String,
    pub fallback_active: bool,
    pub latest_journal_hash: String,
    pub hash_chain_format_valid: bool,
    pub latency_us: u64,
    pub standardization_note: String,
    pub snapshot_blake3: String,
}

// ---------------------------------------------------------------------------
// Exact fixed-point decimal arithmetic (zero floating point)
// ---------------------------------------------------------------------------

fn accumulate_decimal_digit(magnitude: u128, digit: u8) -> Option<u128> {
    magnitude.checked_mul(10)?.checked_add(u128::from(digit))
}

fn overflow_error(input: &str) -> SaasDexBridgeError {
    bridge_error(
        "CENTAVO_OVERFLOW",
        format!("decimal magnitude overflows i128 centavos: '{input}'"),
    )
}

/// Parses an ASCII decimal string into exact signed centavos (`i128`).
///
/// Grammar: `[+-]? DIGIT+ ('.' DIGIT{0,2})?`. Anything else is rejected: more than two
/// fractional digits, `NaN`, `inf`, scientific notation, separators, whitespace, or any
/// other garbage. No floating-point type is ever involved.
pub fn parse_exact_decimal_to_centavos(input: &str) -> Result<i128, SaasDexBridgeError> {
    if input.is_empty() {
        return Err(bridge_error(
            "EMPTY_DECIMAL",
            "empty decimal string is not a monetary amount",
        ));
    }
    let bytes = input.as_bytes();
    let (negative, mut index) = match bytes.first() {
        Some(b'-') => (true, 1usize),
        Some(b'+') => (false, 1usize),
        _ => (false, 0usize),
    };

    let mut magnitude: u128 = 0;
    let mut integer_digits = 0usize;
    while let Some(byte) = bytes.get(index) {
        if !byte.is_ascii_digit() {
            break;
        }
        magnitude = match accumulate_decimal_digit(magnitude, *byte - b'0') {
            Some(value) => value,
            None => return Err(overflow_error(input)),
        };
        integer_digits += 1;
        index += 1;
    }
    if integer_digits == 0 {
        return Err(bridge_error(
            "INVALID_DECIMAL",
            format!("decimal requires at least one integer digit: '{input}'"),
        ));
    }

    let mut fraction_digits = 0usize;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        while let Some(byte) = bytes.get(index) {
            if !byte.is_ascii_digit() {
                break;
            }
            fraction_digits += 1;
            if fraction_digits > 2 {
                return Err(bridge_error(
                    "INVALID_DECIMAL",
                    format!("more than 2 fractional digits (centavo precision): '{input}'"),
                ));
            }
            magnitude = match accumulate_decimal_digit(magnitude, *byte - b'0') {
                Some(value) => value,
                None => return Err(overflow_error(input)),
            };
            index += 1;
        }
    }
    if index != bytes.len() {
        return Err(bridge_error(
            "INVALID_DECIMAL",
            format!("unexpected trailing characters: '{input}'"),
        ));
    }

    let scale: u128 = match fraction_digits {
        0 => 100,
        1 => 10,
        _ => 1,
    };
    let magnitude = match magnitude.checked_mul(scale) {
        Some(value) => value,
        None => return Err(overflow_error(input)),
    };

    if negative {
        let min_magnitude = (i128::MAX as u128) + 1;
        if magnitude == min_magnitude {
            return Ok(i128::MIN);
        }
        match i128::try_from(magnitude) {
            Ok(value) => Ok(-value),
            Err(_) => Err(overflow_error(input)),
        }
    } else {
        match i128::try_from(magnitude) {
            Ok(value) => Ok(value),
            Err(_) => Err(overflow_error(input)),
        }
    }
}

/// Formats exact signed centavos as `[-]D.CC` using only integer division and remainder.
///
/// Handles `i128::MIN` exactly via `unsigned_abs`, so no negation ever overflows.
pub fn format_centavos_exact(centavos: i128) -> String {
    let magnitude = centavos.unsigned_abs();
    let whole = magnitude / 100;
    let fraction = magnitude % 100;
    let sign = if centavos < 0 { "-" } else { "" };
    format!("{sign}{whole}.{fraction:02}")
}

fn sum_centavos(values: &[&str], side: &str) -> Result<i128, SaasDexBridgeError> {
    let mut total: i128 = 0;
    for (index, value) in values.iter().enumerate() {
        let parsed = parse_exact_decimal_to_centavos(value).map_err(|error| {
            bridge_error(&error.code, format!("{side}[{index}]: {}", error.message))
        })?;
        total = match total.checked_add(parsed) {
            Some(sum) => sum,
            None => {
                return Err(bridge_error(
                    "CENTAVO_OVERFLOW",
                    format!("{side} summation overflows i128 at index {index}"),
                ));
            }
        };
    }
    Ok(total)
}

fn compute_trial_balance_receipt(
    debits: i128,
    credits: i128,
    drift: i128,
    balanced: bool,
) -> String {
    let mut frame = Vec::with_capacity(192);
    frame.extend_from_slice(b"wright-saasdex-trial-balance-v1\n");
    push_frame_field(&mut frame, "debits_centavos", &debits.to_string());
    push_frame_field(&mut frame, "credits_centavos", &credits.to_string());
    push_frame_field(&mut frame, "drift_centavos", &drift.to_string());
    push_frame_field(
        &mut frame,
        "balanced_zero_drift",
        if balanced { "1" } else { "0" },
    );
    blake3_hex(&frame)
}

/// Sums both sides with checked `i128` arithmetic and verifies exact equality.
///
/// The tolerance is exactly zero centavos: `balanced_zero_drift` is true only when
/// `debits == credits`. An imbalanced pair is still a successful *check* (`Ok`) whose
/// `balanced_zero_drift` flag is false and whose `drift_centavos` names the exact
/// difference; only malformed decimals or `i128` overflow return `Err`.
pub fn verify_zero_drift_trial_balance(
    debits_strs: &[&str],
    credits_strs: &[&str],
) -> Result<DecimalTrialCheck, SaasDexBridgeError> {
    let debits_centavos = sum_centavos(debits_strs, "debits")?;
    let credits_centavos = sum_centavos(credits_strs, "credits")?;
    let drift_centavos = match debits_centavos.checked_sub(credits_centavos) {
        Some(drift) => drift,
        None => {
            return Err(bridge_error(
                "CENTAVO_OVERFLOW",
                "trial-balance drift overflows i128",
            ));
        }
    };
    let balanced_zero_drift = drift_centavos == 0;
    Ok(DecimalTrialCheck {
        debits_centavos,
        credits_centavos,
        drift_centavos,
        balanced_zero_drift,
        debits_decimal: format_centavos_exact(debits_centavos),
        credits_decimal: format_centavos_exact(credits_centavos),
        receipt_blake3: compute_trial_balance_receipt(
            debits_centavos,
            credits_centavos,
            drift_centavos,
            balanced_zero_drift,
        ),
    })
}

// ---------------------------------------------------------------------------
// Standardization policy (white-glove prohibition)
// ---------------------------------------------------------------------------

/// Enforces the standardized multi-tenant SaaS.Dex commercial policy.
///
/// Any bespoke, white-glove, or client-fork marker fails closed. Only the empty flag or a
/// recognized standardized multi-tenant mode is accepted; everything else is rejected
/// rather than assumed standard.
pub fn enforce_standardization_policy(mode_flag: &str) -> Result<(), SaasDexBridgeError> {
    const FORBIDDEN_MARKERS: [&str; 10] = [
        "custom",
        "bespoke",
        "white-glove",
        "white_glove",
        "whiteglove",
        "white glove",
        "client-fork",
        "client_fork",
        "clientfork",
        "client fork",
    ];
    const STANDARD_MODES: [&str; 7] = [
        "",
        "standard",
        "standardized",
        "multi-tenant",
        "multi_tenant",
        "standardized-multi-tenant",
        "multi-tenant-standardized",
    ];
    let normalized = mode_flag.trim().to_ascii_lowercase();
    for marker in FORBIDDEN_MARKERS {
        if normalized.contains(marker) {
            return Err(bridge_error(
                "WHITE_GLOVE_PROHIBITED",
                format!(
                    "SaaS.Dex is standardized multi-tenant software; bespoke mode '{mode_flag}' is prohibited"
                ),
            ));
        }
    }
    if STANDARD_MODES.contains(&normalized.as_str()) {
        Ok(())
    } else {
        Err(bridge_error(
            "NON_STANDARD_MODE",
            format!(
                "unrecognized SaaS.Dex mode '{mode_flag}'; only standardized multi-tenant operation is supported"
            ),
        ))
    }
}

// ---------------------------------------------------------------------------
// Bounded loopback observation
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

#[cfg(test)]
fn reset_socket_attempts() {
    SOCKET_ATTEMPTS.with(|cell| cell.set(0));
}

fn elapsed_micros(started: Instant) -> u64 {
    match u64::try_from(started.elapsed().as_micros()) {
        Ok(value) => value,
        Err(_) => u64::MAX,
    }
}

fn parse_http_status(response: &[u8]) -> Option<u16> {
    let line_end = response.iter().position(|byte| *byte == b'\n')?;
    let line = std::str::from_utf8(&response[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let _version = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

/// Bounded loopback HTTP GET: `Some(body)` for a 2xx reply, `None` for any transport
/// failure, timeout, non-2xx status, or empty reply. Never contacts a non-loopback host.
fn loopback_http_get(port: u16, path: &str) -> Option<String> {
    record_socket_attempt();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout = Duration::from_millis(BRIDGE_IO_TIMEOUT_MS);
    let mut stream = TcpStream::connect_timeout(&address, timeout).ok()?;
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {SAASDEX_LOOPBACK_HOST}:{port}\r\nUser-Agent: wright-saasdex-bridge/1.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut response = Vec::new();
    let mut limited = stream.take(BRIDGE_MAX_RESPONSE_BYTES as u64);
    let mut buffer = [0u8; 512];
    loop {
        match limited.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buffer[..read]);
                if response.len() >= BRIDGE_MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if response.is_empty() {
        return None;
    }
    let status = parse_http_status(&response)?;
    if !(200..300).contains(&status) {
        return None;
    }
    let text = String::from_utf8_lossy(&response);
    let body = match text.split_once("\r\n\r\n") {
        Some((_, rest)) => rest.to_string(),
        None => String::new(),
    };
    Some(body)
}

// ---------------------------------------------------------------------------
// Minimal JSON readers (no external crates)
// ---------------------------------------------------------------------------

fn parse_json_string_at(text: &str, start: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Some((out, index + 1)),
            b'\\' => {
                let escape = *bytes.get(index + 1)?;
                match escape {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' => {
                        let hex = text.get(index + 2..index + 6)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        match char::from_u32(code) {
                            Some(ch) => out.push(ch),
                            None => out.push('?'),
                        }
                        index += 4;
                    }
                    _ => return None,
                }
                index += 2;
            }
            byte if byte < 0x20 => return None,
            _ => {
                let ch = text.get(index..)?.chars().next()?;
                out.push(ch);
                index += ch.len_utf8();
            }
        }
    }
    None
}

fn json_scalar_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(relative) = text.get(search..)?.find(&needle) {
        let key_start = search + relative;
        let after_key = key_start + needle.len();
        search = after_key;
        let before = text.get(..key_start)?.trim_end();
        if !(before.is_empty() || before.ends_with('{') || before.ends_with(',')) {
            continue;
        }
        let rest = text.get(after_key..)?.trim_start();
        let rest = match rest.strip_prefix(':') {
            Some(after_colon) => after_colon.trim_start(),
            None => continue,
        };
        if rest.is_empty() {
            return None;
        }
        return Some(rest);
    }
    None
}

fn json_string(text: &str, key: &str) -> Option<String> {
    let rest = json_scalar_after_key(text, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    parse_json_string_at(rest, 0).map(|(value, _)| value)
}

fn json_bool(text: &str, key: &str) -> Option<bool> {
    let rest = json_scalar_after_key(text, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Snapshot capture
// ---------------------------------------------------------------------------

/// Strips control characters, collapses whitespace, and caps the result.
fn sanitize_capped(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut kept = 0usize;
    let mut last_space = false;
    for ch in raw.chars() {
        if kept >= max_chars {
            break;
        }
        if ch.is_whitespace() || ch.is_control() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                kept += 1;
                last_space = true;
            }
        } else {
            out.push(ch);
            kept += 1;
            last_space = false;
        }
    }
    out.trim().to_string()
}

/// A journal hash is valid when it is even-length lowercase/uppercase hex of at least
/// 128 bits (32 hex characters); the live SaaS.Dex chain uses SHA3-512 (128 hex chars).
fn is_valid_hash_chain_format(hash: &str) -> bool {
    !hash.is_empty()
        && hash.len() >= 32
        && hash.len() % 2 == 0
        && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn push_frame_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

/// Deterministic snapshot digest. `latency_us` is wall-clock noise and is deliberately
/// excluded so identical observations always produce identical receipts.
fn compute_snapshot_blake3(snapshot: &SaasDexEnterpriseSnapshot) -> String {
    let mut frame = Vec::with_capacity(512);
    frame.extend_from_slice(b"wright-saasdex-enterprise-snapshot-v1\n");
    push_frame_field(
        &mut frame,
        "airgap_offline",
        if snapshot.airgap_offline { "1" } else { "0" },
    );
    push_frame_field(
        &mut frame,
        "online",
        if snapshot.online { "1" } else { "0" },
    );
    push_frame_field(&mut frame, "status", &snapshot.status);
    push_frame_field(&mut frame, "company_id", &snapshot.company_id);
    push_frame_field(&mut frame, "company_name", &snapshot.company_name);
    push_frame_field(&mut frame, "db_backend", &snapshot.db_backend);
    push_frame_field(
        &mut frame,
        "fallback_active",
        if snapshot.fallback_active { "1" } else { "0" },
    );
    push_frame_field(
        &mut frame,
        "latest_journal_hash",
        &snapshot.latest_journal_hash,
    );
    push_frame_field(
        &mut frame,
        "hash_chain_format_valid",
        if snapshot.hash_chain_format_valid {
            "1"
        } else {
            "0"
        },
    );
    blake3_hex(&frame)
}

fn offline_snapshot(airgap: bool, status: &str, latency_us: u64) -> SaasDexEnterpriseSnapshot {
    let mut snapshot = SaasDexEnterpriseSnapshot {
        airgap_offline: airgap,
        online: false,
        status: status.to_string(),
        company_id: String::new(),
        company_name: String::new(),
        db_backend: String::new(),
        fallback_active: false,
        latest_journal_hash: String::new(),
        hash_chain_format_valid: false,
        latency_us,
        standardization_note: STANDARDIZATION_POLICY.to_string(),
        snapshot_blake3: String::new(),
    };
    snapshot.snapshot_blake3 = compute_snapshot_blake3(&snapshot);
    snapshot
}

/// Captures a SaaS.Dex Enterprise snapshot on the canonical `:8089` loopback port.
///
/// See [`capture_saasdex_snapshot_on_port`] for the exact policy and transport behavior.
pub fn capture_saasdex_snapshot(
    allow_loopback: bool,
) -> Result<SaasDexEnterpriseSnapshot, SaasDexBridgeError> {
    capture_saasdex_snapshot_on_port(allow_loopback, SAASDEX_DEFAULT_PORT)
}

/// Captures a SaaS.Dex Enterprise snapshot.
///
/// - Any port in [`FORBIDDEN_PORTS`] is rejected with `POLICY_BLOCKED` before a socket is
///   created, regardless of `allow_loopback`.
/// - With `allow_loopback == false` zero sockets are opened and a deterministic air-gap
///   offline snapshot is returned.
/// - With `allow_loopback == true` a bounded 500 ms loopback HTTP GET is issued to
///   `127.0.0.1:<port>/api/health`, falling back to `/health`. Unreachable, timed-out, or
///   malformed services degrade gracefully to an offline/unknown snapshot instead of an
///   error; only policy violations return `Err`.
pub fn capture_saasdex_snapshot_on_port(
    allow_loopback: bool,
    port: u16,
) -> Result<SaasDexEnterpriseSnapshot, SaasDexBridgeError> {
    if FORBIDDEN_PORTS.contains(&port) {
        return Err(bridge_error(
            "POLICY_BLOCKED",
            format!(
                "port {port} is permanently blocked before socket creation (honeypot/NIM denylist)"
            ),
        ));
    }
    if !allow_loopback {
        return Ok(offline_snapshot(true, AIRGAP_STATUS, 0));
    }

    let started = Instant::now();
    let body = match loopback_http_get(port, "/api/health") {
        Some(body) => Some(body),
        None => loopback_http_get(port, "/health"),
    };
    let latency_us = elapsed_micros(started);
    let Some(body) = body else {
        return Ok(offline_snapshot(false, OFFLINE_STATUS, latency_us));
    };

    let status = match json_string(&body, "status") {
        Some(raw) => sanitize_capped(&raw, MAX_STATUS_CHARS),
        None => UNKNOWN_STATUS.to_string(),
    };
    let company_id = match json_string(&body, "company_id") {
        Some(raw) => sanitize_capped(&raw, MAX_COMPANY_ID_CHARS),
        None => String::new(),
    };
    let company_name = match json_string(&body, "company_name") {
        Some(raw) => sanitize_capped(&raw, MAX_COMPANY_NAME_CHARS),
        None => String::new(),
    };
    let db_backend = match json_string(&body, "db_backend") {
        Some(raw) => sanitize_capped(&raw, MAX_DB_BACKEND_CHARS),
        None => String::new(),
    };
    let fallback_active = match json_bool(&body, "fallback_active") {
        Some(value) => value,
        None => false,
    };
    let latest_journal_hash = match json_string(&body, "latest_journal_hash") {
        Some(raw) => sanitize_capped(&raw, MAX_HASH_CHARS),
        None => String::new(),
    };
    let hash_chain_format_valid = is_valid_hash_chain_format(&latest_journal_hash);

    let mut snapshot = SaasDexEnterpriseSnapshot {
        airgap_offline: false,
        online: true,
        status,
        company_id,
        company_name,
        db_backend,
        fallback_active,
        latest_journal_hash,
        hash_chain_format_valid,
        latency_us,
        standardization_note: STANDARDIZATION_POLICY.to_string(),
        snapshot_blake3: String::new(),
    };
    snapshot.snapshot_blake3 = compute_snapshot_blake3(&snapshot);
    Ok(snapshot)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    const TEST_JOURNAL_HASH: &str =
        "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
    const HEALTH_JSON: &str = "{\"status\":\"ok\",\"timestamp\":\"2026-12-15T00:00:00Z\",\"workspace\":{\"company_id\":\"mallard-company\",\"company_name\":\"Mallard Company\",\"db_backend\":\"postgres\",\"fallback_active\":false,\"latest_journal_hash\":\"aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999\"}}";

    fn read_test_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        let mut buffer = [0u8; 512];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    /// Serves `routes` (`(path, status, body)`) on a loopback ephemeral port forever.
    fn spawn_mock_router(routes: Vec<(&'static str, u16, &'static str)>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                let request = read_test_request(&mut stream);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let mut status = 404u16;
                let mut body = "{\"error\":\"not found\"}";
                for (route, code, payload) in &routes {
                    if path == *route {
                        status = *code;
                        body = payload;
                        break;
                    }
                }
                let reason = match status {
                    200 => "OK",
                    500 => "Internal Server Error",
                    _ => "Not Found",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        port
    }

    /// Accepts connections, reads the request, and closes without any HTTP response.
    fn spawn_silent_closer() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                drop(stream);
            }
        });
        port
    }

    #[test]
    fn constants_match_the_standardized_policy() {
        assert_eq!(SAASDEX_LOOPBACK_HOST, "127.0.0.1");
        assert_eq!(SAASDEX_DEFAULT_PORT, 8089);
        assert_eq!(
            STANDARDIZATION_POLICY,
            "Fixed-Point Decimal | 0-Centavo Tolerance | Multi-Tenant Standardized"
        );
        assert_eq!(FORBIDDEN_PORTS, [2222, 3307, 5433, 6380, 8030]);
    }

    #[test]
    fn parse_zero_and_whole_amounts() {
        assert_eq!(parse_exact_decimal_to_centavos("0"), Ok(0));
        assert_eq!(parse_exact_decimal_to_centavos("1234"), Ok(123400));
        assert_eq!(parse_exact_decimal_to_centavos("+7"), Ok(700));
        assert_eq!(parse_exact_decimal_to_centavos("-0"), Ok(0));
    }

    #[test]
    fn parse_fractional_amounts_exactly() {
        assert_eq!(parse_exact_decimal_to_centavos("1234.5"), Ok(123450));
        assert_eq!(parse_exact_decimal_to_centavos("1234.56"), Ok(123456));
        assert_eq!(parse_exact_decimal_to_centavos("-42.09"), Ok(-4209));
        assert_eq!(parse_exact_decimal_to_centavos("0.05"), Ok(5));
        assert_eq!(parse_exact_decimal_to_centavos("1234."), Ok(123400));
    }

    #[test]
    fn parse_rejects_more_than_two_fraction_digits() {
        for input in ["1.234", "-0.001", "9.999"] {
            let error = parse_exact_decimal_to_centavos(input).unwrap_err();
            assert_eq!(error.code, "INVALID_DECIMAL", "input {input:?}");
        }
    }

    #[test]
    fn parse_rejects_nan_inf_scientific_and_garbage() {
        for input in [
            "NaN", "nan", "inf", "-inf", "Infinity", "1e5", "1.2e3", "", "abc", "1,000", "12.3.4",
            "--1", " 1", "1 ", ".5", "+", "-", ".",
        ] {
            assert!(
                parse_exact_decimal_to_centavos(input).is_err(),
                "expected rejection for {input:?}"
            );
        }
    }

    #[test]
    fn parse_enforces_i128_bounds() {
        assert_eq!(
            parse_exact_decimal_to_centavos("1701411834604692317316873037158841057.27"),
            Ok(i128::MAX)
        );
        assert_eq!(
            parse_exact_decimal_to_centavos("-1701411834604692317316873037158841057.28"),
            Ok(i128::MIN)
        );
        assert!(
            parse_exact_decimal_to_centavos("1701411834604692317316873037158841057.28").is_err()
        );
        assert!(
            parse_exact_decimal_to_centavos("-1701411834604692317316873037158841057.29").is_err()
        );
        // A whole-unit string is scaled by 100, so i128::MAX whole units cannot fit.
        assert!(
            parse_exact_decimal_to_centavos("170141183460469231731687303715884105727").is_err()
        );
        assert!(
            parse_exact_decimal_to_centavos("999999999999999999999999999999999999999999").is_err()
        );
    }

    #[test]
    fn format_centavos_is_exact_and_round_trips() {
        assert_eq!(format_centavos_exact(0), "0.00");
        assert_eq!(format_centavos_exact(5), "0.05");
        assert_eq!(format_centavos_exact(-5), "-0.05");
        assert_eq!(format_centavos_exact(123456), "1234.56");
        assert_eq!(format_centavos_exact(-4209), "-42.09");
        for value in [
            0i128,
            1,
            -1,
            99,
            -99,
            100,
            -100,
            123456,
            -4209,
            i128::MAX,
            i128::MIN,
        ] {
            let text = format_centavos_exact(value);
            assert_eq!(
                parse_exact_decimal_to_centavos(&text),
                Ok(value),
                "round trip failed for {value} ({text})"
            );
        }
    }

    #[test]
    fn trial_balance_zero_drift_passes() {
        let check =
            verify_zero_drift_trial_balance(&["1000.00", "250.25", "-0.25"], &["1250.00"]).unwrap();
        assert_eq!(check.debits_centavos, 125000);
        assert_eq!(check.credits_centavos, 125000);
        assert_eq!(check.drift_centavos, 0);
        assert!(check.balanced_zero_drift);
        assert_eq!(check.debits_decimal, "1250.00");
        assert_eq!(check.credits_decimal, "1250.00");
        assert_eq!(check.receipt_blake3.len(), 64);
        assert!(
            check
                .receipt_blake3
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_eq!(
            check.receipt_blake3,
            verify_zero_drift_trial_balance(&["1250.00"], &["1000.00", "250.00"])
                .unwrap()
                .receipt_blake3
        );
    }

    #[test]
    fn trial_balance_detects_one_centavo_imbalance() {
        let check = verify_zero_drift_trial_balance(&["10.00"], &["9.99"]).unwrap();
        assert_eq!(check.drift_centavos, 1);
        assert!(!check.balanced_zero_drift);
        assert_eq!(check.debits_decimal, "10.00");
        assert_eq!(check.credits_decimal, "9.99");
        let negative = verify_zero_drift_trial_balance(&["9.99"], &["10.00"]).unwrap();
        assert_eq!(negative.drift_centavos, -1);
        assert!(!negative.balanced_zero_drift);
    }

    #[test]
    fn trial_balance_rejects_overflow_and_bad_decimals() {
        assert!(
            verify_zero_drift_trial_balance(&["170141183460469231731687303715884105727"], &["1"])
                .is_err()
        );
        assert!(verify_zero_drift_trial_balance(&["1.234"], &["1.23"]).is_err());
        assert!(verify_zero_drift_trial_balance(&[""], &["0"]).is_err());
    }

    #[test]
    fn standardization_policy_rejects_white_glove_modes() {
        for flag in [
            "custom",
            "CUSTOM",
            "bespoke",
            "white-glove",
            "White Glove",
            "client-fork",
            "custom-tenant-override",
        ] {
            let error = enforce_standardization_policy(flag).unwrap_err();
            assert_eq!(error.code, "WHITE_GLOVE_PROHIBITED", "flag {flag:?}");
        }
        for flag in [
            "",
            "standard",
            "Standardized",
            "multi-tenant",
            "standardized-multi-tenant",
        ] {
            assert_eq!(
                enforce_standardization_policy(flag),
                Ok(()),
                "flag {flag:?}"
            );
        }
        assert_eq!(
            enforce_standardization_policy("mystery-mode")
                .unwrap_err()
                .code,
            "NON_STANDARD_MODE"
        );
    }

    #[test]
    fn error_display_is_code_prefixed() {
        let error = bridge_error("POLICY_BLOCKED", "blocked port");
        assert_eq!(error.to_string(), "POLICY_BLOCKED: blocked port");
        assert_eq!(error.code, "POLICY_BLOCKED");
        assert_eq!(error.message, "blocked port");
    }

    #[test]
    fn airgap_snapshot_opens_zero_sockets_and_is_deterministic() {
        reset_socket_attempts();
        let first = capture_saasdex_snapshot(false).unwrap();
        let second = capture_saasdex_snapshot(false).unwrap();
        assert_eq!(socket_attempts(), 0);
        assert!(first.airgap_offline);
        assert!(!first.online);
        assert_eq!(first.status, "AIRGAP_BLOCKED");
        assert_eq!(first.latency_us, 0);
        assert_eq!(first.standardization_note, STANDARDIZATION_POLICY);
        assert_eq!(first.snapshot_blake3.len(), 64);
        assert_eq!(first.snapshot_blake3, second.snapshot_blake3);
        assert_eq!(first, second);
    }

    #[test]
    fn forbidden_ports_are_rejected_before_sockets() {
        for port in FORBIDDEN_PORTS {
            reset_socket_attempts();
            let error = capture_saasdex_snapshot_on_port(true, port).unwrap_err();
            assert_eq!(error.code, "POLICY_BLOCKED", "port {port}");
            assert_eq!(socket_attempts(), 0, "port {port} must not open a socket");
        }
        reset_socket_attempts();
        assert!(capture_saasdex_snapshot_on_port(false, 5433).is_err());
        assert_eq!(socket_attempts(), 0);
    }

    #[test]
    fn mock_loopback_snapshot_parses_workspace_metadata() {
        let port = spawn_mock_router(vec![("/api/health", 200, HEALTH_JSON)]);
        let snapshot = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert!(!snapshot.airgap_offline);
        assert!(snapshot.online);
        assert_eq!(snapshot.status, "ok");
        assert_eq!(snapshot.company_id, "mallard-company");
        assert_eq!(snapshot.company_name, "Mallard Company");
        assert_eq!(snapshot.db_backend, "postgres");
        assert!(!snapshot.fallback_active);
        assert!(snapshot.hash_chain_format_valid);
        assert_eq!(snapshot.latest_journal_hash, TEST_JOURNAL_HASH);
        assert_eq!(snapshot.standardization_note, STANDARDIZATION_POLICY);
        assert_eq!(snapshot.snapshot_blake3.len(), 64);
        let again = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert_eq!(snapshot.snapshot_blake3, again.snapshot_blake3);
    }

    #[test]
    fn mock_health_fallback_path_is_used() {
        let port = spawn_mock_router(vec![("/health", 200, HEALTH_JSON)]);
        let snapshot = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert!(snapshot.online);
        assert_eq!(snapshot.status, "ok");
        assert_eq!(snapshot.company_id, "mallard-company");
    }

    #[test]
    fn mock_malformed_payload_degrades_gracefully() {
        let port = spawn_mock_router(vec![("/api/health", 200, "not-json")]);
        let snapshot = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert!(snapshot.online);
        assert_eq!(snapshot.status, "unknown");
        assert_eq!(snapshot.company_id, "");
        assert_eq!(snapshot.latest_journal_hash, "");
        assert!(!snapshot.hash_chain_format_valid);
    }

    #[test]
    fn mock_invalid_hash_format_is_flagged() {
        let port = spawn_mock_router(vec![(
            "/api/health",
            200,
            "{\"status\":\"ok\",\"workspace\":{\"latest_journal_hash\":\"xyz123\"}}",
        )]);
        let snapshot = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert!(snapshot.online);
        assert!(!snapshot.hash_chain_format_valid);
    }

    #[test]
    fn closed_connection_returns_offline_snapshot() {
        let port = spawn_silent_closer();
        let snapshot = capture_saasdex_snapshot_on_port(true, port).unwrap();
        assert!(!snapshot.airgap_offline);
        assert!(!snapshot.online);
        assert_eq!(snapshot.status, "OFFLINE");
        assert_eq!(snapshot.snapshot_blake3.len(), 64);
    }
}
