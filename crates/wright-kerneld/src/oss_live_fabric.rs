//! Live Local Ecosystem Fabric & BOUND Synthesizer (Wright MDE Super System).
//!
//! Bounded, strictly local-loopback observation and synthesis across the four canonical
//! PolyARCH control-plane endpoints:
//!
//! | Substrate | Loopback endpoint | Paths used |
//! |---|---|---|
//! | Konektika SEI | `127.0.0.1:8767` | `GET /api/health`, `GET /api/memory/search` |
//! | BOUND gateway | `127.0.0.1:8792` | `GET /api/bound/health`, `GET /api/bound/find`, `POST /api/bound/call` |
//! | NII orchestrator | `127.0.0.1:9000` | `GET /api/v1/health`, `/alerts`, `/topics`, `/events` |
//! | SaaS.Dex Enterprise | `127.0.0.1:8089` | `GET /api/health` |
//!
//! Hard security invariants:
//! 1. Loopback only: every socket is opened to `127.0.0.1`; any other host string is rejected
//!    with `POLICY_BLOCKED` before a socket exists.
//! 2. Honeypot denylist: the `tensa-decoy.service` ports `2222`, `3307`, `5433` and `6380`
//!    are permanently blocked before any socket is created.
//! 3. Air-gap default: with `allow_loopback == false` zero sockets are opened and every
//!    report is a deterministic offline snapshot.
//! 4. Bounded I/O: a hard total deadline of `600 ms`, a `16384` byte response cap, control
//!    byte stripping, and secret-key redaction on every captured excerpt.
//! 5. Zero cloud: `POST /api/bound/call` always carries `"approve_cloud": false`, mutating
//!    Konektika developmental/identity tools are permanently blocked, and any tool that is
//!    not provably read-only requires explicit Tier-3 confirmation.
//! 6. This module never opens `~/.qwen/konektika.db`, any TENSA file, or any credential
//!    store: it speaks bounded HTTP to loopback services only.

use crate::oss_nls::compile_nls_sequence;
use crate::oss_telemetry_bridge::OSS_HONEYPOT_PORTS;
use crate::vcs::blake3_hex;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hard upper bound on bytes read from any loopback HTTP response.
pub const LIVE_FABRIC_MAX_BODY_BYTES: usize = 16384;

/// Hard total wall-clock deadline for one loopback HTTP exchange.
pub const LIVE_FABRIC_IO_TIMEOUT_MS: u64 = 600;

/// Hard upper bound on a request path (including query string).
pub const LIVE_FABRIC_MAX_PATH_BYTES: usize = 512;

/// Hard upper bound on a caller supplied BOUND argument object.
pub const LIVE_FABRIC_MAX_ARGS_BYTES: usize = 4096;

/// The only host this fabric may ever contact.
pub const LIVE_FABRIC_LOOPBACK_HOST: &str = "127.0.0.1";

/// Konektika SEI loopback port.
pub const LIVE_FABRIC_KONEKTIKA_PORT: u16 = 8767;
/// BOUND universal tool gateway loopback port.
pub const LIVE_FABRIC_BOUND_PORT: u16 = 8792;
/// NII / TENSA immune orchestrator loopback port.
pub const LIVE_FABRIC_NII_PORT: u16 = 9000;
/// SaaS.Dex Enterprise loopback port.
pub const LIVE_FABRIC_SAASDEX_PORT: u16 = 8089;

const AIRGAP_DETAIL: &str = "air-gap default: loopback probing disabled, zero sockets opened";
const OFFLINE_DETAIL: &str = "OFFLINE";
const AIRGAP_STATUS: &str = "AIRGAP_BLOCKED";

const SECRET_MARKERS: [&str; 6] = [
    "token",
    "secret",
    "password",
    "key",
    "authorization",
    "cookie",
];

/// Konektika developmental/identity mutators that are permanently forbidden.
const FORBIDDEN_KONEKTIKA_TOOLS: [&str; 8] = [
    "reset_identity",
    "ncc_tick",
    "transition_stage",
    "set_stage",
    "advance_stage",
    "mutate_identity",
    "reset_development",
    "score_gate",
];

/// Exact tool names that are provably read-only and safe without Tier-3 confirmation.
const READ_ONLY_TOOL_ALLOWLIST: [&str; 10] = [
    "bound_health",
    "bound_list",
    "bound_find",
    "bound_describe",
    "konektika_health",
    "konektika_identity",
    "konektika_stats",
    "konektika_memory_search",
    "konektika_connections",
    "saasdex_health",
];

/// Policy or transport failure of the live fabric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveFabricError {
    pub code: String,
    pub message: String,
}

impl LiveFabricError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for LiveFabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for LiveFabricError {}

/// Bounded observation of the Konektika SEI control surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaLiveReport {
    pub online: bool,
    pub latency_us: u64,
    pub connections: u64,
    pub stage_summary: String,
    pub memory_hits: Vec<String>,
    pub raw_excerpt: String,
}

/// One tool advertised by `BOUND /api/bound/find`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundToolMatch {
    pub name: String,
    pub backend: String,
    pub description: String,
}

/// Bounded observation of the BOUND universal tool gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundLiveReport {
    pub online: bool,
    pub latency_us: u64,
    pub healthy_backends: u32,
    pub total_backends: u32,
    pub backends_summary: String,
    pub matched_tools: Vec<BoundToolMatch>,
}

/// Bounded observation of the NII / TENSA immune orchestrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NiiLiveReport {
    pub online: bool,
    pub latency_us: u64,
    pub status: String,
    pub uptime: String,
    pub active_high_critical: u64,
    pub topics_summary: String,
    pub recent_events: Vec<String>,
}

/// Bounded observation of the SaaS.Dex Enterprise control surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaasDexLiveReport {
    pub online: bool,
    pub latency_us: u64,
    pub status: String,
    pub company_id: String,
    pub company_name: String,
    pub db_backend: String,
    pub fallback_active: bool,
    pub latest_journal_hash: String,
}

/// Deterministic frame over one live (or air-gapped) ecosystem capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveEcosystemFabricSnapshot {
    pub airgap_offline: bool,
    pub konektika: KonektikaLiveReport,
    pub bound: BoundLiveReport,
    pub nii: NiiLiveReport,
    pub saas_dex: SaasDexLiveReport,
    pub fabric_blake3: String,
    pub captured_epoch_ms: u64,
}

/// Receipt for one bounded `POST /api/bound/call` exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundToolCallReceipt {
    pub tool: String,
    pub http_status: u16,
    pub approve_cloud: bool,
    pub tier3_confirmed: bool,
    pub latency_us: u64,
    pub response_excerpt: String,
    pub receipt_blake3: String,
}

/// NLS plan synthesized locally and optionally enriched with live BOUND/Konektika context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveNlsSynthesisReport {
    pub airgap_offline: bool,
    pub original_prompt: String,
    pub local_plan_id: String,
    pub local_plan_blake3: String,
    pub local_steps_count: usize,
    pub max_required_tier: u8,
    pub requires_tier3_confirm: bool,
    pub bound_tool_matches: Vec<BoundToolMatch>,
    pub konektika_memory_context: Vec<String>,
    pub recommended_dispatch: String,
    pub synthesis_blake3: String,
}

// ---------------------------------------------------------------------------
// Policy validation
// ---------------------------------------------------------------------------

fn is_honeypot_port(port: u16) -> bool {
    OSS_HONEYPOT_PORTS.contains(&port)
}

fn validate_loopback_host(host: &str) -> Result<(), LiveFabricError> {
    if host != LIVE_FABRIC_LOOPBACK_HOST {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            format!("non-loopback host rejected: '{host}' (only 127.0.0.1 is permitted)"),
        ));
    }
    Ok(())
}

fn validate_port(port: u16) -> Result<(), LiveFabricError> {
    if is_honeypot_port(port) {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            format!("honeypot port {port} is permanently blocked (tensa-decoy.service denylist)"),
        ));
    }
    if port == 0 {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            "port 0 is not a connectable loopback service port".to_string(),
        ));
    }
    Ok(())
}

fn validate_http_path(path: &str) -> Result<(), LiveFabricError> {
    if path.is_empty()
        || path.len() > LIVE_FABRIC_MAX_PATH_BYTES
        || !path.starts_with('/')
        || path.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            format!(
                "invalid HTTP path (must start with '/' and contain no control/space characters): '{path}'"
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic helpers
// ---------------------------------------------------------------------------

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn cap_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

fn truncate_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            other => {
                out.push('%');
                out.push(char::from(HEX[usize::from(other >> 4)]));
                out.push(char::from(HEX[usize::from(other & 0x0F)]));
            }
        }
    }
    out
}

fn push_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

/// Strips control characters, normalizes whitespace, and keeps printable UTF-8.
fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

fn is_boundary_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

/// Redacts the values of `token`, `secret`, `password`, `key`, `authorization` and
/// `cookie` pairs (`key: value`, `key=value`, `"key":"value"`) with `[REDACTED]`.
fn redact_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for marker in SECRET_MARKERS {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(marker) {
            let start = search + rel;
            let end = start + marker.len();
            search = end;
            if !input.is_char_boundary(start) || !input.is_char_boundary(end) {
                continue;
            }
            if start > 0 && is_boundary_byte(bytes[start - 1]) {
                continue;
            }
            if end < bytes.len() && is_boundary_byte(bytes[end]) {
                continue;
            }
            let mut cursor = end;
            let mut separator = None;
            while cursor < bytes.len() && cursor - end <= 24 {
                match bytes[cursor] {
                    b':' | b'=' => {
                        separator = Some(cursor);
                        break;
                    }
                    b'"' | b'\'' | b' ' | b'\t' => cursor += 1,
                    _ => break,
                }
            }
            let Some(separator) = separator else { continue };
            let mut value_start = separator + 1;
            while value_start < bytes.len()
                && matches!(bytes[value_start], b' ' | b'\t' | b'"' | b'\'')
            {
                value_start += 1;
            }
            let mut value_end = value_start;
            while value_end < bytes.len() {
                let byte = bytes[value_end];
                if matches!(
                    byte,
                    b',' | b'}' | b']' | b'\n' | b'\r' | b';' | b'"' | b'&' | b' ' | b'\t'
                ) {
                    break;
                }
                value_end += 1;
            }
            if value_end > value_start
                && input.is_char_boundary(value_start)
                && input.is_char_boundary(value_end)
            {
                ranges.push((value_start, value_end));
            }
        }
    }
    if ranges.is_empty() {
        return input.to_string();
    }
    ranges.sort_unstable();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (start, end) in ranges {
        if start < cursor {
            continue;
        }
        out.push_str(&input[cursor..start]);
        out.push_str("[REDACTED]");
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn clean_excerpt(raw: &str, max_chars: usize) -> String {
    cap_chars(&redact_secrets(&sanitize_text(raw)), max_chars)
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
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' => {
                        let hex = text.get(i + 2..i + 6)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code).unwrap_or('?'));
                        i += 4;
                    }
                    _ => return None,
                }
                i += 2;
            }
            b if b < 0x20 => return None,
            _ => {
                let ch = text.get(i..)?.chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

fn json_string_pairs(text: &str) -> Vec<(String, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((key, next)) = parse_json_string_at(text, i) {
                let mut j = next;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'"' {
                        if let Some((value, after)) = parse_json_string_at(text, k) {
                            out.push((key, value));
                            i = after;
                            continue;
                        }
                    }
                }
                i = next;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn json_number_pairs(text: &str) -> Vec<(String, u64)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((key, next)) = parse_json_string_at(text, i) {
                let mut j = next;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let start = k;
                    while k < bytes.len() && bytes[k].is_ascii_digit() {
                        k += 1;
                    }
                    if k > start {
                        if let Ok(number) = text[start..k].parse::<u64>() {
                            out.push((key, number));
                        }
                    }
                }
                i = next;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Returns the scalar text (after `:`) that follows the first object-level `"key"`.
fn json_scalar_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(rel) = text[search..].find(&needle) {
        let key_start = search + rel;
        let after_key = key_start + needle.len();
        search = after_key;
        let before = text[..key_start].trim_end();
        if !(before.is_empty() || before.ends_with('{') || before.ends_with(',')) {
            continue;
        }
        let rest = text[after_key..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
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

fn json_u64(text: &str, key: &str) -> Option<u64> {
    let rest = json_scalar_after_key(text, key)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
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

fn find_top_level_array(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_str = false;
            }
        } else if *byte == b'"' {
            in_str = true;
        } else if *byte == b'[' {
            return Some(index);
        }
    }
    None
}

fn json_array_elements(text: &str) -> Vec<&str> {
    let Some(start) = find_top_level_array(text) else {
        return Vec::new();
    };
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    let mut element_start = start + 1;
    let mut i = start;
    while i < bytes.len() {
        let byte = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_str = false;
            }
        } else {
            match byte {
                b'"' => in_str = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let tail = text[element_start..i].trim();
                        if !tail.is_empty() {
                            out.push(tail);
                        }
                        break;
                    }
                }
                b',' if depth == 1 => {
                    let tail = text[element_start..i].trim();
                    if !tail.is_empty() {
                        out.push(tail);
                    }
                    element_start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    out
}

fn push_unique_hit(target: &mut Vec<String>, raw: &str, max_chars: usize) {
    let clean = clean_excerpt(raw, max_chars);
    if !clean.is_empty() && !target.contains(&clean) {
        target.push(clean);
    }
}

fn extract_memory_hits(body: &str) -> Vec<String> {
    const MEMORY_KEYS: [&str; 8] = [
        "text", "content", "memory", "snippet", "summary", "match", "value", "message",
    ];
    let mut hits: Vec<String> = Vec::new();
    for element in json_array_elements(body) {
        if element.starts_with('"') {
            if let Some((value, _)) = parse_json_string_at(element, 0) {
                push_unique_hit(&mut hits, &value, 240);
            }
            continue;
        }
        for key in MEMORY_KEYS {
            if let Some(value) = json_string(element, key) {
                push_unique_hit(&mut hits, &value, 240);
                break;
            }
        }
    }
    if hits.is_empty() {
        for (key, value) in json_string_pairs(body) {
            let lower = key.to_ascii_lowercase();
            if MEMORY_KEYS.iter().any(|marker| lower.contains(*marker)) {
                push_unique_hit(&mut hits, &value, 240);
            }
        }
    }
    hits.truncate(6);
    hits
}

fn extract_events(body: &str) -> Vec<String> {
    const EVENT_KEYS: [&str; 8] = [
        "message",
        "event",
        "description",
        "summary",
        "detail",
        "type",
        "source",
        "action",
    ];
    let mut events: Vec<String> = Vec::new();
    for element in json_array_elements(body) {
        let raw = if element.starts_with('"') {
            parse_json_string_at(element, 0)
                .map(|(value, _)| value)
                .unwrap_or_default()
        } else if element.starts_with('{') {
            let mut found = String::new();
            for key in EVENT_KEYS {
                if let Some(value) = json_string(element, key) {
                    found = value;
                    break;
                }
            }
            found
        } else {
            element.to_string()
        };
        push_unique_hit(&mut events, &raw, 160);
        if events.len() >= 8 {
            break;
        }
    }
    events
}

fn summarize_topics(body: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (key, number) in json_number_pairs(body) {
        if parts.len() >= 6 {
            break;
        }
        parts.push(format!("{}={}", cap_chars(&key, 32), number));
    }
    for (key, value) in json_string_pairs(body) {
        if parts.len() >= 6 {
            break;
        }
        if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) {
            parts.push(format!("{}={}", cap_chars(&key, 32), value));
        }
    }
    if parts.is_empty() {
        clean_excerpt(body, 160)
    } else {
        parts.join(" ")
    }
}

fn summarize_bound_backends(body: &str) -> (u32, u32, String) {
    let mut healthy = 0u32;
    let mut total = 0u32;
    let mut down: Vec<String> = Vec::new();
    for (name, state) in json_string_pairs(body) {
        let state = state.to_ascii_lowercase();
        if !matches!(
            state.as_str(),
            "healthy" | "degraded" | "down" | "offline" | "online" | "ok"
        ) {
            continue;
        }
        total = total.saturating_add(1);
        if matches!(state.as_str(), "healthy" | "online" | "ok") {
            healthy = healthy.saturating_add(1);
        } else {
            down.push(cap_chars(&name, 32));
        }
    }
    let summary = if total == 0 {
        format!("raw={}", clean_excerpt(body, 160))
    } else if down.is_empty() {
        format!("healthy={healthy} total={total} down=none")
    } else {
        format!("healthy={healthy} total={total} down={}", down.join(","))
    };
    (healthy, total, summary)
}

fn parse_bound_matches(body: &str) -> Vec<BoundToolMatch> {
    let mut out = Vec::new();
    for element in json_array_elements(body) {
        let name = json_string(element, "name").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let backend = json_string(element, "backend").unwrap_or_else(|| "unknown".to_string());
        let capability = json_string(element, "capability").unwrap_or_default();
        let description = json_string(element, "description").unwrap_or_default();
        let description = if capability.is_empty() {
            description
        } else {
            format!("[{capability}] {description}")
        };
        out.push(BoundToolMatch {
            name: clean_excerpt(&name, 96),
            backend: clean_excerpt(&backend, 64),
            description: clean_excerpt(&description, 200),
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Bounded HTTP/1.1 client (loopback only)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HttpReply {
    status: u16,
    body: String,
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

fn http_exchange(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<HttpReply, LiveFabricError> {
    validate_loopback_host(host)?;
    validate_port(port)?;
    validate_http_path(path)?;
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            format!("unsupported HTTP method: '{method}' (only GET and POST are permitted)"),
        ));
    }
    if method == "POST" && body.is_none() {
        return Err(LiveFabricError::new(
            "POLICY_BLOCKED",
            "POST requires an explicit request body".to_string(),
        ));
    }
    if let Some(payload) = body {
        if payload.len() > LIVE_FABRIC_MAX_BODY_BYTES {
            return Err(LiveFabricError::new(
                "POLICY_BLOCKED",
                format!(
                    "request body exceeds the {LIVE_FABRIC_MAX_BODY_BYTES} byte cap ({} bytes)",
                    payload.len()
                ),
            ));
        }
    }

    record_socket_attempt();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(LIVE_FABRIC_IO_TIMEOUT_MS);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(LiveFabricError::new(
            "TRANSPORT_ERROR",
            "loopback deadline exhausted before connect".to_string(),
        ));
    }
    let mut stream = TcpStream::connect_timeout(&addr, remaining).map_err(|e| {
        LiveFabricError::new(
            "TRANSPORT_ERROR",
            format!("connect to {host}:{port} failed: {e}"),
        )
    })?;
    let _ = stream.set_nodelay(true);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero()
        || stream.set_write_timeout(Some(remaining)).is_err()
        || stream.set_read_timeout(Some(remaining)).is_err()
    {
        return Err(LiveFabricError::new(
            "TRANSPORT_ERROR",
            "failed to configure bounded loopback I/O timeouts".to_string(),
        ));
    }

    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: wright-live-fabric/1.0\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if let Some(payload) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    request.push_str("\r\n");
    if let Some(payload) = body {
        request.push_str(payload);
    }
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return Err(LiveFabricError::new(
            "TRANSPORT_ERROR",
            format!("request write failed: {e}"),
        ));
    }

    let mut response = Vec::new();
    let mut limited = stream.take(LIVE_FABRIC_MAX_BODY_BYTES as u64);
    let mut buf = [0u8; 512];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = limited.get_ref().set_read_timeout(Some(remaining));
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() >= LIVE_FABRIC_MAX_BODY_BYTES {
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
                return Err(LiveFabricError::new(
                    "TRANSPORT_ERROR",
                    format!("response read failed: {e}"),
                ));
            }
        }
    }
    if response.is_empty() {
        return Err(LiveFabricError::new(
            "TRANSPORT_ERROR",
            "read timeout: no HTTP response received".to_string(),
        ));
    }
    let status = parse_http_status_code(&response).ok_or_else(|| {
        LiveFabricError::new("HTTP_ERROR", "malformed HTTP status line".to_string())
    })?;
    let text = String::from_utf8_lossy(&response);
    let body_text = text
        .split_once("\r\n\r\n")
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_default();
    Ok(HttpReply {
        status,
        body: body_text,
    })
}

/// Bounded loopback GET: `Ok(Some(reply))` for 2xx, `Ok(None)` for any offline or non-2xx
/// outcome, and `Err` only for policy violations.
fn bounded_get(port: u16, path: &str) -> Result<Option<HttpReply>, LiveFabricError> {
    match http_exchange(LIVE_FABRIC_LOOPBACK_HOST, port, "GET", path, None) {
        Ok(reply) if (200..300).contains(&reply.status) => Ok(Some(reply)),
        Ok(_) => Ok(None),
        Err(e) if e.code == "POLICY_BLOCKED" => Err(e),
        Err(_) => Ok(None),
    }
}

fn live_optional<T>(result: Result<T, LiveFabricError>) -> Result<Option<T>, LiveFabricError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.code == "POLICY_BLOCKED" => Err(e),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
std::thread_local! {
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
// Live probes
// ---------------------------------------------------------------------------

fn konektika_offline(latency_us: u64, detail: &str) -> KonektikaLiveReport {
    KonektikaLiveReport {
        online: false,
        latency_us,
        connections: 0,
        stage_summary: detail.to_string(),
        memory_hits: Vec::new(),
        raw_excerpt: String::new(),
    }
}

fn probe_konektika_memory(port: u16, query: &str) -> Result<Vec<String>, LiveFabricError> {
    let query = truncate_bytes(query, 128);
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let path = format!("/api/memory/search?query={}&limit=6", url_encode(query));
    match bounded_get(port, &path)? {
        Some(reply) => Ok(extract_memory_hits(&reply.body)),
        None => Ok(Vec::new()),
    }
}

fn probe_konektika(port: u16, hint: &str) -> Result<KonektikaLiveReport, LiveFabricError> {
    let started = Instant::now();
    let Some(health) = bounded_get(port, "/api/health")? else {
        return Ok(konektika_offline(elapsed_us(started), OFFLINE_DETAIL));
    };
    let connections = json_u64(&health.body, "connections").unwrap_or(0);
    let layers = json_u64(&health.body, "layers").unwrap_or(0);
    let growth = json_u64(&health.body, "growth").unwrap_or(0);
    let memory_hits = probe_konektika_memory(port, hint)?;
    Ok(KonektikaLiveReport {
        online: true,
        latency_us: elapsed_us(started),
        connections,
        stage_summary: format!("layers={layers} growth={growth}"),
        memory_hits,
        raw_excerpt: clean_excerpt(&health.body, 512),
    })
}

fn bound_offline(latency_us: u64, detail: &str) -> BoundLiveReport {
    BoundLiveReport {
        online: false,
        latency_us,
        healthy_backends: 0,
        total_backends: 0,
        backends_summary: detail.to_string(),
        matched_tools: Vec::new(),
    }
}

fn probe_bound_find(port: u16, query: &str) -> Result<Vec<BoundToolMatch>, LiveFabricError> {
    let query = truncate_bytes(query, 128);
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let path = format!("/api/bound/find?capability={}", url_encode(query));
    match bounded_get(port, &path)? {
        Some(reply) => Ok(parse_bound_matches(&reply.body)),
        None => Ok(Vec::new()),
    }
}

fn probe_bound(port: u16, hint: &str) -> Result<BoundLiveReport, LiveFabricError> {
    let started = Instant::now();
    let Some(health) = bounded_get(port, "/api/bound/health")? else {
        return Ok(bound_offline(elapsed_us(started), OFFLINE_DETAIL));
    };
    let (healthy, total, summary) = summarize_bound_backends(&health.body);
    let matched_tools = probe_bound_find(port, hint)?;
    Ok(BoundLiveReport {
        online: true,
        latency_us: elapsed_us(started),
        healthy_backends: healthy,
        total_backends: total,
        backends_summary: summary,
        matched_tools,
    })
}

fn nii_offline(latency_us: u64, detail: &str) -> NiiLiveReport {
    NiiLiveReport {
        online: false,
        latency_us,
        status: detail.to_string(),
        uptime: String::new(),
        active_high_critical: 0,
        topics_summary: String::new(),
        recent_events: Vec::new(),
    }
}

fn probe_nii(port: u16) -> Result<NiiLiveReport, LiveFabricError> {
    let started = Instant::now();
    let Some(health) = bounded_get(port, "/api/v1/health")? else {
        return Ok(nii_offline(elapsed_us(started), OFFLINE_DETAIL));
    };
    let status = json_string(&health.body, "status").unwrap_or_else(|| "unknown".to_string());
    let uptime = json_string(&health.body, "uptime").unwrap_or_default();
    let active_high_critical = match bounded_get(port, "/api/v1/alerts")? {
        Some(reply) => json_u64(&reply.body, "active_high_critical").unwrap_or(0),
        None => 0,
    };
    let topics_summary = match bounded_get(port, "/api/v1/topics")? {
        Some(reply) => summarize_topics(&reply.body),
        None => String::new(),
    };
    let recent_events = match bounded_get(port, "/api/v1/events")? {
        Some(reply) => extract_events(&reply.body),
        None => Vec::new(),
    };
    Ok(NiiLiveReport {
        online: true,
        latency_us: elapsed_us(started),
        status: clean_excerpt(&status, 64),
        uptime: clean_excerpt(&uptime, 64),
        active_high_critical,
        topics_summary,
        recent_events,
    })
}

fn saasdex_offline(latency_us: u64, detail: &str) -> SaasDexLiveReport {
    SaasDexLiveReport {
        online: false,
        latency_us,
        status: detail.to_string(),
        company_id: String::new(),
        company_name: String::new(),
        db_backend: String::new(),
        fallback_active: false,
        latest_journal_hash: String::new(),
    }
}

fn probe_saasdex(port: u16) -> Result<SaasDexLiveReport, LiveFabricError> {
    let started = Instant::now();
    let Some(reply) = bounded_get(port, "/api/health")? else {
        return Ok(saasdex_offline(elapsed_us(started), OFFLINE_DETAIL));
    };
    let status = json_string(&reply.body, "status").unwrap_or_else(|| "unknown".to_string());
    let company_id = json_string(&reply.body, "company_id").unwrap_or_default();
    let company_name = json_string(&reply.body, "company_name").unwrap_or_default();
    let db_backend = json_string(&reply.body, "db_backend").unwrap_or_default();
    let fallback_active = json_bool(&reply.body, "fallback_active").unwrap_or(false);
    let latest_journal_hash = json_string(&reply.body, "latest_journal_hash").unwrap_or_default();
    Ok(SaasDexLiveReport {
        online: true,
        latency_us: elapsed_us(started),
        status: clean_excerpt(&status, 64),
        company_id: clean_excerpt(&company_id, 96),
        company_name: clean_excerpt(&company_name, 128),
        db_backend: clean_excerpt(&db_backend, 64),
        fallback_active,
        latest_journal_hash: clean_excerpt(&latest_journal_hash, 128),
    })
}

fn compute_fabric_blake3(
    airgap_offline: bool,
    konektika: &KonektikaLiveReport,
    bound: &BoundLiveReport,
    nii: &NiiLiveReport,
    saas_dex: &SaasDexLiveReport,
) -> String {
    let mut frame = Vec::with_capacity(1024);
    frame.extend_from_slice(b"wright-live-ecosystem-fabric-v1\n");
    push_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_field(
        &mut frame,
        "konektika.online",
        if konektika.online { "1" } else { "0" },
    );
    push_field(
        &mut frame,
        "konektika.connections",
        &konektika.connections.to_string(),
    );
    push_field(&mut frame, "konektika.stage", &konektika.stage_summary);
    push_field(&mut frame, "konektika.excerpt", &konektika.raw_excerpt);
    for hit in &konektika.memory_hits {
        push_field(&mut frame, "konektika.memory", hit);
    }
    push_field(
        &mut frame,
        "bound.online",
        if bound.online { "1" } else { "0" },
    );
    push_field(
        &mut frame,
        "bound.healthy",
        &bound.healthy_backends.to_string(),
    );
    push_field(&mut frame, "bound.total", &bound.total_backends.to_string());
    push_field(&mut frame, "bound.summary", &bound.backends_summary);
    for tool in &bound.matched_tools {
        push_field(&mut frame, "bound.tool.name", &tool.name);
        push_field(&mut frame, "bound.tool.backend", &tool.backend);
        push_field(&mut frame, "bound.tool.description", &tool.description);
    }
    push_field(&mut frame, "nii.online", if nii.online { "1" } else { "0" });
    push_field(&mut frame, "nii.status", &nii.status);
    push_field(&mut frame, "nii.uptime", &nii.uptime);
    push_field(
        &mut frame,
        "nii.active_high_critical",
        &nii.active_high_critical.to_string(),
    );
    push_field(&mut frame, "nii.topics", &nii.topics_summary);
    for event in &nii.recent_events {
        push_field(&mut frame, "nii.event", event);
    }
    push_field(
        &mut frame,
        "saasdex.online",
        if saas_dex.online { "1" } else { "0" },
    );
    push_field(&mut frame, "saasdex.status", &saas_dex.status);
    push_field(&mut frame, "saasdex.company_id", &saas_dex.company_id);
    push_field(&mut frame, "saasdex.company_name", &saas_dex.company_name);
    push_field(&mut frame, "saasdex.db_backend", &saas_dex.db_backend);
    push_field(
        &mut frame,
        "saasdex.fallback_active",
        if saas_dex.fallback_active { "1" } else { "0" },
    );
    push_field(
        &mut frame,
        "saasdex.latest_journal_hash",
        &saas_dex.latest_journal_hash,
    );
    blake3_hex(&frame)
}

/// Captures the live local ecosystem fabric.
///
/// With `allow_loopback == false` (the air-gap default) zero sockets are opened and every
/// report is a deterministic offline snapshot. With `allow_loopback == true` each canonical
/// endpoint is observed with bounded loopback HTTP; a down service is reported offline and
/// never fails the whole capture. `query_hint` seeds `BOUND /api/bound/find` and
/// `Konektika /api/memory/search`.
pub fn capture_live_ecosystem_fabric(
    allow_loopback: bool,
    query_hint: &str,
) -> Result<LiveEcosystemFabricSnapshot, LiveFabricError> {
    let hint = clean_excerpt(query_hint, 256);
    let (konektika, bound, nii, saas_dex) = if allow_loopback {
        (
            probe_konektika(LIVE_FABRIC_KONEKTIKA_PORT, &hint)?,
            probe_bound(LIVE_FABRIC_BOUND_PORT, &hint)?,
            probe_nii(LIVE_FABRIC_NII_PORT)?,
            probe_saasdex(LIVE_FABRIC_SAASDEX_PORT)?,
        )
    } else {
        (
            konektika_offline(0, AIRGAP_STATUS),
            bound_offline(0, AIRGAP_STATUS),
            nii_offline(0, AIRGAP_STATUS),
            saasdex_offline(0, AIRGAP_STATUS),
        )
    };
    let airgap_offline = !allow_loopback;
    let fabric_blake3 = compute_fabric_blake3(airgap_offline, &konektika, &bound, &nii, &saas_dex);
    Ok(LiveEcosystemFabricSnapshot {
        airgap_offline,
        konektika,
        bound,
        nii,
        saas_dex,
        fabric_blake3,
        captured_epoch_ms: epoch_ms(),
    })
}

// ---------------------------------------------------------------------------
// BOUND local tool invocation
// ---------------------------------------------------------------------------

fn validate_tool_name(name: &str) -> Result<(), LiveFabricError> {
    let valid = !name.is_empty()
        && name.len() <= 96
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'));
    if !valid {
        return Err(LiveFabricError::new(
            "INVALID_TOOL_NAME",
            format!(
                "invalid tool name (must match [a-zA-Z0-9_.:-]{{1,96}}): '{}'",
                cap_chars(name, 120)
            ),
        ));
    }
    Ok(())
}

fn is_forbidden_konektika_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let tail = lower
        .rsplit(|c| c == '.' || c == ':')
        .next()
        .unwrap_or(lower.as_str());
    FORBIDDEN_KONEKTIKA_TOOLS.contains(&tail)
        || ["reset_identity", "ncc_tick", "transition_stage"]
            .iter()
            .any(|marker| lower.contains(*marker))
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = haystack[search..].find(word) {
        let start = search + rel;
        let end = start + word.len();
        search = end;
        let before_ok = start == 0 || !is_boundary_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_boundary_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn is_read_only_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const MUTATING: [&str; 17] = [
        "write",
        "create",
        "delete",
        "update",
        "set",
        "reset",
        "tick",
        "transition",
        "invoke",
        "exec",
        "run",
        "post",
        "put",
        "patch",
        "drop",
        "mutate",
        "apply",
    ];
    const READ_ONLY: [&str; 11] = [
        "get", "list", "read", "search", "find", "describe", "health", "status", "stats", "query",
        "inspect",
    ];
    if MUTATING.iter().any(|verb| contains_word(&lower, verb)) {
        return false;
    }
    if READ_ONLY.iter().any(|verb| contains_word(&lower, verb)) {
        return true;
    }
    let tail = lower
        .rsplit(|c| c == '.' || c == ':')
        .next()
        .unwrap_or(lower.as_str());
    READ_ONLY_TOOL_ALLOWLIST.contains(&tail)
}

fn is_valid_json_object(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() > LIVE_FABRIC_MAX_ARGS_BYTES
        || !trimmed.starts_with('{')
        || !trimmed.ends_with('}')
    {
        return false;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    for byte in trimmed.bytes() {
        if in_str {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_str = false;
            } else if byte < 0x20 {
                return false;
            }
        } else {
            match byte {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                other if other < 0x20 => return false,
                _ => {}
            }
        }
    }
    depth == 0 && !in_str && !escaped
}

fn build_bound_call_body(tool_name: &str, args_json: &str) -> String {
    // `tool_name` is charset-validated and `args_json` is a validated JSON object, and
    // `approve_cloud` is a literal `false`: cloud routing can never be requested.
    // BOUND's Go dispatcher (`dispatch.go:31`) decodes arguments under `"params"`.
    format!("{{\"tool\":\"{tool_name}\",\"params\":{args_json},\"approve_cloud\":false}}")
}

fn probe_bound_call(
    port: u16,
    tool_name: &str,
    args_json: &str,
    tier3_confirmed: bool,
) -> Result<BoundToolCallReceipt, LiveFabricError> {
    let body = build_bound_call_body(tool_name, args_json);
    let started = Instant::now();
    let reply = http_exchange(
        LIVE_FABRIC_LOOPBACK_HOST,
        port,
        "POST",
        "/api/bound/call",
        Some(&body),
    )?;
    let latency_us = elapsed_us(started);
    let excerpt = clean_excerpt(&reply.body, 512);
    let mut frame = Vec::with_capacity(1024);
    frame.extend_from_slice(b"wright-bound-local-call-v1\n");
    push_field(&mut frame, "tool", tool_name);
    push_field(&mut frame, "request_body", &body);
    push_field(&mut frame, "http_status", &reply.status.to_string());
    push_field(&mut frame, "approve_cloud", "0");
    push_field(
        &mut frame,
        "tier3_confirmed",
        if tier3_confirmed { "1" } else { "0" },
    );
    push_field(&mut frame, "response_excerpt", &excerpt);
    Ok(BoundToolCallReceipt {
        tool: tool_name.to_string(),
        http_status: reply.status,
        approve_cloud: false,
        tier3_confirmed,
        latency_us,
        response_excerpt: excerpt,
        receipt_blake3: blake3_hex(&frame),
    })
}

/// Invokes one BOUND tool over loopback with cloud routing hard-disabled.
///
/// Permanently rejects Konektika developmental/identity mutators, requires
/// `tier3_confirmed == true` for any tool that is not provably read-only, validates the
/// tool name and argument object, and honors the air-gap default. The request body always
/// carries `"approve_cloud": false`.
pub fn invoke_bound_local_tool(
    tool_name: &str,
    args_json: &str,
    allow_loopback: bool,
    tier3_confirmed: bool,
) -> Result<BoundToolCallReceipt, LiveFabricError> {
    validate_tool_name(tool_name)?;
    if is_forbidden_konektika_tool(tool_name) {
        return Err(LiveFabricError::new(
            "FORBIDDEN_TOOL",
            format!(
                "tool '{tool_name}' targets mutating Konektika developmental/identity state and is permanently blocked"
            ),
        ));
    }
    if !is_read_only_tool(tool_name) && !tier3_confirmed {
        return Err(LiveFabricError::new(
            "TIER3_REQUIRED",
            format!(
                "tool '{tool_name}' is not provably read-only and requires explicit Tier-3 confirmation"
            ),
        ));
    }
    if !is_valid_json_object(args_json) {
        return Err(LiveFabricError::new(
            "INVALID_ARGS",
            "args must be a bounded, well-formed JSON object".to_string(),
        ));
    }
    if !allow_loopback {
        return Err(LiveFabricError::new(
            "AIRGAP_BLOCKED",
            format!("{AIRGAP_DETAIL}: refusing to invoke '{tool_name}'"),
        ));
    }
    probe_bound_call(
        LIVE_FABRIC_BOUND_PORT,
        tool_name,
        args_json,
        tier3_confirmed,
    )
}

// ---------------------------------------------------------------------------
// NLS live synthesis
// ---------------------------------------------------------------------------

fn compute_synthesis_blake3(
    airgap_offline: bool,
    prompt: &str,
    plan_id: &str,
    plan_blake3: &str,
    steps: usize,
    max_tier: u8,
    tier3: bool,
    bound: &[BoundToolMatch],
    memory: &[String],
    dispatch: &str,
) -> String {
    let mut frame = Vec::with_capacity(1024);
    frame.extend_from_slice(b"wright-live-nls-synthesis-v1\n");
    push_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_field(&mut frame, "prompt", prompt);
    push_field(&mut frame, "plan_id", plan_id);
    push_field(&mut frame, "plan_blake3", plan_blake3);
    push_field(&mut frame, "steps", &steps.to_string());
    push_field(&mut frame, "max_tier", &max_tier.to_string());
    push_field(&mut frame, "tier3", if tier3 { "1" } else { "0" });
    for tool in bound {
        push_field(&mut frame, "bound.name", &tool.name);
        push_field(&mut frame, "bound.backend", &tool.backend);
        push_field(&mut frame, "bound.description", &tool.description);
    }
    for hit in memory {
        push_field(&mut frame, "memory", hit);
    }
    push_field(&mut frame, "dispatch", dispatch);
    blake3_hex(&frame)
}

/// Synthesizes a local NLS plan and, when loopback is allowed, enriches it with real
/// `BOUND /api/bound/find` tool matches and real `Konektika /api/memory/search` context.
///
/// This keeps prompts that are not covered by the 23 built-in NLS primitives resolvable to
/// real local tools and memory, with zero NIM and zero cloud routing.
pub fn synthesize_live_nls(
    prompt: &str,
    allow_loopback: bool,
) -> Result<LiveNlsSynthesisReport, LiveFabricError> {
    let plan = compile_nls_sequence(prompt)
        .map_err(|e| LiveFabricError::new("NLS_COMPILE_FAILED", e.to_string()))?;
    let airgap_offline = !allow_loopback;
    let mut bound_tool_matches: Vec<BoundToolMatch> = Vec::new();
    let mut konektika_memory_context: Vec<String> = Vec::new();
    if allow_loopback {
        bound_tool_matches =
            live_optional(probe_bound_find(LIVE_FABRIC_BOUND_PORT, prompt))?.unwrap_or_default();
        konektika_memory_context =
            live_optional(probe_konektika_memory(LIVE_FABRIC_KONEKTIKA_PORT, prompt))?
                .unwrap_or_default();
    }
    let recommended_dispatch = if plan.requires_tier3_confirm {
        format!(
            "TIER3_CONFIRM_REQUIRED: plan {} needs human sovereignty confirmation before dispatch",
            plan.plan_id
        )
    } else if let Some(first) = bound_tool_matches.first() {
        format!(
            "BOUND_LOCAL_DISPATCH: {} via backend {}",
            first.name, first.backend
        )
    } else if plan.steps.is_empty() {
        "NO_LOCAL_MATCH: no built-in primitive or local BOUND tool matched; remain air-gapped"
            .to_string()
    } else {
        format!(
            "AIRGAP_DETERMINISTIC_NLS: execute plan {} locally",
            plan.plan_id
        )
    };
    let original_prompt = cap_chars(prompt, 4096);
    let synthesis_blake3 = compute_synthesis_blake3(
        airgap_offline,
        &original_prompt,
        &plan.plan_id,
        &plan.plan_blake3,
        plan.steps.len(),
        plan.max_required_tier,
        plan.requires_tier3_confirm,
        &bound_tool_matches,
        &konektika_memory_context,
        &recommended_dispatch,
    );
    Ok(LiveNlsSynthesisReport {
        airgap_offline,
        original_prompt,
        local_plan_id: plan.plan_id,
        local_plan_blake3: plan.plan_blake3,
        local_steps_count: plan.steps.len(),
        max_required_tier: plan.max_required_tier,
        requires_tier3_confirm: plan.requires_tier3_confirm,
        bound_tool_matches,
        konektika_memory_context,
        recommended_dispatch,
        synthesis_blake3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    fn http_ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn read_test_request(stream: &mut TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        let mut header_end = None;
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    request.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        header_end = request
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                            .map(|p| p + 4);
                    }
                    let complete = if let Some(he) = header_end {
                        let headers = String::from_utf8_lossy(&request[..he]).to_ascii_lowercase();
                        let content_length = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        request.len() >= he.saturating_add(content_length)
                    } else {
                        false
                    };
                    if complete {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    fn spawn_mock_http(body: &str) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let payload = http_ok(body);
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let request = read_test_request(&mut stream);
                let _ = tx.send(request);
                let _ = stream.write_all(&payload);
            }
        });
        (port, rx)
    }

    fn spawn_mock_router(routes: Vec<(&'static str, String)>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let request = read_test_request(&mut stream);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let mut payload = "{\"error\":\"not found\"}".to_string();
                for (prefix, body) in &routes {
                    if path.starts_with(prefix) {
                        payload = body.clone();
                        break;
                    }
                }
                let _ = stream.write_all(&http_ok(&payload));
            }
        });
        port
    }

    const KONEKTIKA_HEALTH: &str = "{\"connections\":42,\"layers\":7,\"growth\":3}";
    const KONEKTIKA_MEMORY: &str = "{\"query\":\"numerical precision\",\"results\":[{\"text\":\"WheatML uses Kahan compensated summation against drift\",\"score\":0.93},{\"text\":\"api_key=hunter2 must never leak\",\"score\":0.51}]}";
    const BOUND_HEALTH: &str =
        "{\"bound\":\"healthy\",\"konektika-py\":\"healthy\",\"saas_dex\":\"degraded\"}";
    const BOUND_FIND: &str = "[{\"name\":\"konektika_memory_search\",\"backend\":\"konektika-py\",\"capability\":\"read\",\"description\":\"Search associative memory\"},{\"name\":\"bound_health\",\"backend\":\"bound\",\"capability\":\"read\",\"description\":\"Gateway health\"}]";
    const BOUND_CALL: &str = "{\"ok\":true,\"result\":\"done\",\"token\":\"leak-me\"}";
    const NII_HEALTH: &str = "{\"degraded\":1,\"down\":0,\"healthy\":10,\"status\":\"operational\",\"uptime\":\"72h\",\"subsystems\":{\"bus\":\"up\"}}";
    const NII_ALERTS: &str =
        "{\"active_high_critical\":3,\"source\":\"nii-correlator\",\"window\":\"15m\"}";
    const NII_TOPICS: &str = "{\"kernel\":12,\"auth\":5}";
    const NII_EVENTS: &str = "[{\"message\":\"ssh brute force blocked\",\"severity\":\"high\"},{\"message\":\"honeypot hit on 2222\"}]";
    const SAASDEX_HEALTH: &str = "{\"status\":\"ok\",\"timestamp\":\"2026-12-15T00:00:00Z\",\"workspace\":{\"company_id\":\"mallard-company\",\"company_name\":\"Mallard Company\",\"db_backend\":\"postgres\",\"fallback_active\":false,\"latest_journal_hash\":\"abc123hash\"}}";

    #[test]
    fn airgap_default_opens_zero_sockets_and_is_deterministic() {
        let before = socket_attempts();
        let snapshot = capture_live_ecosystem_fabric(false, "konektika memory").unwrap();
        let opened = socket_attempts() - before;
        assert_eq!(opened, 0, "air-gap mode must open zero sockets");
        assert!(snapshot.airgap_offline);
        assert!(!snapshot.konektika.online);
        assert!(!snapshot.bound.online);
        assert!(!snapshot.nii.online);
        assert!(!snapshot.saas_dex.online);
        assert_eq!(snapshot.konektika.stage_summary, AIRGAP_STATUS);
        assert_eq!(snapshot.bound.backends_summary, AIRGAP_STATUS);
        assert_eq!(snapshot.nii.status, AIRGAP_STATUS);
        assert_eq!(snapshot.saas_dex.status, AIRGAP_STATUS);
        assert!(snapshot.konektika.memory_hits.is_empty());
        assert_eq!(snapshot.fabric_blake3.len(), 64);
        assert!(
            snapshot
                .fabric_blake3
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        let again = capture_live_ecosystem_fabric(false, "konektika memory").unwrap();
        assert_eq!(snapshot.fabric_blake3, again.fabric_blake3);
    }

    #[test]
    fn airgap_nls_synthesis_is_deterministic_and_opens_zero_sockets() {
        let before = socket_attempts();
        let first = synthesize_live_nls("audit the workspace integrity", false).unwrap();
        let second = synthesize_live_nls("audit the workspace integrity", false).unwrap();
        assert_eq!(socket_attempts(), before, "air-gap synthesis must not dial");
        assert!(first.airgap_offline);
        assert_eq!(first.local_plan_id, second.local_plan_id);
        assert_eq!(first.synthesis_blake3, second.synthesis_blake3);
        assert!(first.bound_tool_matches.is_empty());
        assert!(first.konektika_memory_context.is_empty());
        assert_eq!(first.synthesis_blake3.len(), 64);
        let err = synthesize_live_nls("   ", false).unwrap_err();
        assert_eq!(err.code, "NLS_COMPILE_FAILED");
    }

    #[test]
    fn honeypot_ports_and_non_loopback_hosts_fail_closed() {
        let honeypots = crate::oss_telemetry_bridge::OSS_HONEYPOT_PORTS;
        let before = socket_attempts();
        for port in honeypots {
            let err = http_exchange(LIVE_FABRIC_LOOPBACK_HOST, port, "GET", "/api/health", None)
                .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
            assert!(err.message.contains("honeypot"));
        }
        for host in ["192.168.1.10", "localhost", "0.0.0.0", "::1"] {
            let err = http_exchange(host, LIVE_FABRIC_BOUND_PORT, "GET", "/api/health", None)
                .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED", "host {host}");
        }
        assert_eq!(
            socket_attempts(),
            before,
            "rejections must happen before any socket attempt"
        );
    }

    #[test]
    fn down_local_service_is_offline_not_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let report = probe_nii(port).unwrap();
        assert!(!report.online);
        assert_eq!(report.status, OFFLINE_DETAIL);
    }

    #[test]
    fn mock_bound_find_parses_real_tool_matches() {
        let (port, _rx) = spawn_mock_http(BOUND_FIND);
        let matches = probe_bound_find(port, "find memory tool").unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].name, "konektika_memory_search");
        assert_eq!(matches[0].backend, "konektika-py");
        assert!(matches[0].description.contains("Search associative memory"));
        assert_eq!(matches[1].name, "bound_health");
    }

    #[test]
    fn mock_bound_call_hardcodes_approve_cloud_false() {
        let (port, rx) = spawn_mock_http(BOUND_CALL);
        let receipt = probe_bound_call(port, "bound_health", "{}", false).unwrap();
        let request = rx.recv().unwrap();
        assert!(
            request.contains("\"approve_cloud\":false"),
            "POST body must hardcode approve_cloud=false: {request}"
        );
        assert!(
            request.contains("\"params\":{"),
            "POST body must use BOUND dispatch field 'params': {request}"
        );
        assert!(!request.contains("\"approve_cloud\":true"));
        assert!(request.starts_with("POST /api/bound/call HTTP/1.1"));
        assert!(!receipt.approve_cloud);
        assert_eq!(receipt.http_status, 200);
        assert!(
            !receipt.response_excerpt.contains("leak-me"),
            "secret value must be redacted: {}",
            receipt.response_excerpt
        );
        assert!(receipt.response_excerpt.contains("[REDACTED]"));
        assert_eq!(receipt.receipt_blake3.len(), 64);
    }

    #[test]
    fn mock_nii_router_parses_health_alerts_topics_and_events() {
        let port = spawn_mock_router(vec![
            ("/api/v1/health", NII_HEALTH.to_string()),
            ("/api/v1/alerts", NII_ALERTS.to_string()),
            ("/api/v1/topics", NII_TOPICS.to_string()),
            ("/api/v1/events", NII_EVENTS.to_string()),
        ]);
        let report = probe_nii(port).unwrap();
        assert!(report.online);
        assert_eq!(report.status, "operational");
        assert_eq!(report.uptime, "72h");
        assert_eq!(report.active_high_critical, 3);
        assert!(
            report.topics_summary.contains("kernel=12"),
            "{:?}",
            report.topics_summary
        );
        assert!(report.topics_summary.contains("auth=5"));
        assert!(
            report
                .recent_events
                .iter()
                .any(|event| event.contains("ssh brute force blocked"))
        );
        assert!(
            report
                .recent_events
                .iter()
                .any(|event| event.contains("honeypot hit on 2222"))
        );
    }

    #[test]
    fn mock_saasdex_health_parses_workspace_fields() {
        let (port, _rx) = spawn_mock_http(SAASDEX_HEALTH);
        let report = probe_saasdex(port).unwrap();
        assert!(report.online);
        assert_eq!(report.status, "ok");
        assert_eq!(report.company_id, "mallard-company");
        assert_eq!(report.company_name, "Mallard Company");
        assert_eq!(report.db_backend, "postgres");
        assert!(!report.fallback_active);
        assert_eq!(report.latest_journal_hash, "abc123hash");
    }

    #[test]
    fn mock_konektika_memory_search_returns_sanitized_hits() {
        let port = spawn_mock_router(vec![
            ("/api/memory/search", KONEKTIKA_MEMORY.to_string()),
            ("/api/health", KONEKTIKA_HEALTH.to_string()),
        ]);
        let hits = probe_konektika_memory(port, "numerical precision").unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits[0].contains("Kahan"));
        assert!(
            !hits[1].contains("hunter2"),
            "secret must be redacted: {}",
            hits[1]
        );
        assert!(hits[1].contains("api_key=[REDACTED]"));

        let port = spawn_mock_router(vec![
            ("/api/memory/search", KONEKTIKA_MEMORY.to_string()),
            ("/api/health", KONEKTIKA_HEALTH.to_string()),
        ]);
        let report = probe_konektika(port, "numerical precision").unwrap();
        assert!(report.online);
        assert_eq!(report.connections, 42);
        assert_eq!(report.stage_summary, "layers=7 growth=3");
        assert_eq!(report.memory_hits.len(), 2);
    }

    #[test]
    fn bound_health_summary_counts_backends() {
        let (port, _rx) = spawn_mock_http(BOUND_HEALTH);
        let report = probe_bound(port, "").unwrap();
        assert!(report.online);
        assert_eq!(report.total_backends, 3);
        assert_eq!(report.healthy_backends, 2);
        assert!(report.backends_summary.contains("down=saas_dex"));
    }

    #[test]
    fn forbidden_konektika_mutating_tools_are_blocked_even_with_tier3() {
        let before = socket_attempts();
        for tool in [
            "reset_identity",
            "ncc_tick",
            "transition_stage",
            "konektika.reset_identity",
            "konektika:ncc_tick",
        ] {
            let err = invoke_bound_local_tool(tool, "{}", true, true).unwrap_err();
            assert_eq!(err.code, "FORBIDDEN_TOOL", "tool {tool}");
        }
        assert_eq!(
            socket_attempts(),
            before,
            "forbidden tools must be rejected before any socket attempt"
        );
    }

    #[test]
    fn mutating_tool_requires_tier3_confirmation_before_any_socket() {
        let before = socket_attempts();
        let err = invoke_bound_local_tool("konektika.write_note", "{\"note\":\"x\"}", true, false)
            .unwrap_err();
        assert_eq!(err.code, "TIER3_REQUIRED");
        assert_eq!(socket_attempts(), before);
    }

    #[test]
    fn invoke_airgap_default_blocks_without_sockets() {
        let before = socket_attempts();
        let err = invoke_bound_local_tool("bound_health", "{}", false, true).unwrap_err();
        assert_eq!(err.code, "AIRGAP_BLOCKED");
        assert_eq!(socket_attempts(), before);
    }

    #[test]
    fn invalid_tool_names_and_args_are_rejected() {
        let long_name = "a".repeat(97);
        for bad in [
            "",
            "has space",
            "../etc/passwd",
            "tool/../../x",
            long_name.as_str(),
        ] {
            let err = invoke_bound_local_tool(bad, "{}", false, true).unwrap_err();
            assert_eq!(err.code, "INVALID_TOOL_NAME", "name {bad}");
        }
        for bad_args in ["", "{", "[1,2]", "{\"a\":", "not json"] {
            let err = invoke_bound_local_tool("bound_health", bad_args, false, true).unwrap_err();
            assert_eq!(err.code, "INVALID_ARGS", "args {bad_args}");
        }
    }

    #[test]
    fn secret_key_redaction_strips_all_sensitive_values() {
        let raw = "{\"token\":\"s3cr3t-token\",\"password\":\"hunter2\",\"authorization\":\"Bearer abc.def\",\"cookie\":\"session=xyz\",\"api_key\":\"k-123\",\"note\":\"ok\"}";
        let redacted = redact_secrets(raw);
        for secret in [
            "s3cr3t-token",
            "hunter2",
            "Bearer abc.def",
            "session=xyz",
            "k-123",
        ] {
            assert!(
                !redacted.contains(secret),
                "secret '{secret}' survived redaction: {redacted}"
            );
        }
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("\"note\":\"ok\""));
        assert_eq!(
            redact_secrets("plain text with monkey keys"),
            "plain text with monkey keys"
        );
    }
}
