//! Konektika Native Synthesis, NLG Health, Governance and SSE Bridge (Wright MDE Super System).
//!
//! Bounded, strictly local-loopback observation of, and native synthesis through, the
//! Konektika SEI control surface:
//!
//! | Substrate | Loopback endpoint | Paths used |
//! |---|---|---|
//! | Konektika Go cognitive server | `127.0.0.1:8767` | `GET /api/nlg/health`, `POST /api/chat/completions`, `GET /api/memory/search`, `GET /api/connections`, `GET /api/stream`, `POST /api/outcomes/witnessed` |
//! | Konektika KRE server | `127.0.0.1:9111` | `POST /v1/outcomes/witnessed` (witnessed-outcome fallback only) |
//! | Konektika Governance Proxy | `127.0.0.1:8766` | `GET /health` |
//!
//! Sovereignty mandate (non-negotiable):
//! 1. **Konektika SEI is the intelligence model.** Zero external LLM, zero Ollama, zero NIM,
//!    zero cloud. The NIM thinking proxy port `8030` is permanently blocked together with the
//!    `tensa-decoy.service` honeypot ports `2222`, `3307`, `5433` and `6380`.
//! 2. Loopback only: every socket is opened to `127.0.0.1`; any other host string is rejected
//!    with `POLICY_BLOCKED` before a socket exists.
//! 3. Air-gap default: with `allow_loopback == false` zero sockets are opened and every result
//!    is a deterministic offline snapshot with a stable BLAKE3 digest.
//! 4. Bounded I/O: at most `3500 ms` for a whole native synthesis, at most `600 ms` per health
//!    or memory/search exchange, at most `32 KiB` read from any response, control-byte
//!    stripping, UTF-8 lossy decoding, and secret-key redaction on every captured excerpt.
//! 5. This module never opens `~/.qwen/konektika.db`, never mutates developmental stage or
//!    identity, and never touches a credential store: it speaks bounded HTTP to loopback
//!    services only.
//!
//! The native synthesis path is the Konektika-owned chain: `POST /api/chat/completions` on
//! `:8767` routes through KRE `:9111` -> Python core `:8700` -> dictionary server `:8806` ->
//! Rust `unified_generate`, with Go/Rust/Lua/Python NLG backends behind it. Enrichment uses the
//! read-only `GET /api/memory/search` and `GET /api/connections` surfaces.

use crate::oss_telemetry_bridge::OSS_HONEYPOT_PORTS;
use crate::vcs::blake3_hex;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The only host this bridge may ever contact.
pub const KONEKTIKA_LOOPBACK_HOST: &str = "127.0.0.1";

/// Konektika Go cognitive server loopback port.
pub const KONEKTIKA_COGNITIVE_PORT: u16 = 8767;

/// Konektika Governance Proxy loopback port.
pub const KONEKTIKA_GOVERNANCE_PORT: u16 = 8766;

/// NIM thinking proxy port: permanently blocked, never contacted.
pub const KONEKTIKA_BLOCKED_NIM_PORT: u16 = 8030;

/// Hard cap on bytes read from any loopback HTTP response.
pub const KONEKTIKA_MAX_BODY_BYTES: usize = 32768;

/// Hard cap on one JSON request body.
pub const KONEKTIKA_MAX_REQUEST_BYTES: usize = 8192;

/// Hard cap on one request path (including query string).
pub const KONEKTIKA_MAX_PATH_BYTES: usize = 1024;

/// Hard cap on a prompt, in characters, before it enters a request body.
pub const KONEKTIKA_MAX_PROMPT_CHARS: usize = 1024;

/// Health, governance and memory-search wall-clock budget.
pub const KONEKTIKA_HEALTH_TIMEOUT_MS: u64 = 600;

/// Whole native-synthesis (chat + memory + connections) wall-clock budget.
pub const KONEKTIKA_SYNTHESIS_TIMEOUT_MS: u64 = 3500;

/// Hard cap on SSE events sampled per call.
pub const KONEKTIKA_SSE_MAX_EVENTS: usize = 16;

/// Hard cap on SSE wall-clock wait.
pub const KONEKTIKA_SSE_MAX_WAIT_MS: u64 = 800;

/// Default SEI capacity floor: `sei_minimum_capacity = 0.3` in `python/governance.py`.
pub const DEFAULT_SEI_CAPACITY_FLOOR_PCT: u32 = 30;

/// NLG backend health route.
pub const NLG_HEALTH_ROUTE: &str = "/api/nlg/health";

/// Governance Proxy health route.
pub const GOVERNANCE_HEALTH_ROUTE: &str = "/health";

/// OpenAI-compatible native chat route.
pub const CHAT_COMPLETIONS_ROUTE: &str = "/api/chat/completions";

/// Associative memory search route.
pub const MEMORY_SEARCH_ROUTE: &str = "/api/memory/search";

/// Knowledge-graph connections route.
pub const CONNECTIONS_ROUTE: &str = "/api/connections";

/// Server-sent-events stream route.
pub const STREAM_ROUTE: &str = "/api/stream";

/// Konektika KRE loopback port used as the witnessed-outcome fallback.
pub const KONEKTIKA_KRE_PORT: u16 = 9111;

/// Witnessed-outcome report route on the Konektika Go cognitive server.
pub const WITNESSED_OUTCOME_ROUTE: &str = "/api/outcomes/witnessed";

/// Witnessed-outcome fallback route on the Konektika KRE server.
pub const WITNESSED_OUTCOME_FALLBACK_ROUTE: &str = "/v1/outcomes/witnessed";

/// Whole witnessed-outcome report wall-clock budget, including any fallback.
pub const WITNESSED_OUTCOME_TIMEOUT_MS: u64 = 600;

/// Provenance stamped on every witnessed-outcome receipt.
pub const WITNESSED_OUTCOME_PROVENANCE: &str = "witnessed";

/// Source stamped on every witnessed-outcome receipt.
pub const WITNESSED_OUTCOME_SOURCE: &str = "wright-kerneld";

const WITNESSED_OUTCOME_INVALID_CODE: &str = "INVALID_OUTCOME_REPORT";
const WITNESSED_OUTCOME_AIRGAP_ENDPOINT: &str = "airgap-offline";
const WITNESSED_OUTCOME_AIRGAP_DETAIL: &str =
    "AIRGAP_BLOCKED: witnessed outcome not transmitted, zero sockets opened";

const AIRGAP_STATUS: &str = "AIRGAP_BLOCKED";
const OFFLINE_DETAIL: &str = "OFFLINE";
const AIRGAP_DETAIL: &str = "AIRGAP_BLOCKED: native synthesis disabled, zero sockets opened";

const SECRET_MARKERS: [&str; 6] = [
    "token",
    "secret",
    "password",
    "key",
    "authorization",
    "cookie",
];

/// Markers that identify an external (non-Konektika) model in a backend name.
const EXTERNAL_MODEL_MARKERS: [&str; 6] = ["nim", "ollama", "cloud", "openai", "anthropic", "gpt"];

/// Policy or transport failure of the native bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaNativeError {
    pub code: String,
    pub message: String,
}

impl KonektikaNativeError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for KonektikaNativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for KonektikaNativeError {}

/// Bounded view of the Konektika NLG backend chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaNlgHealth {
    pub online: bool,
    pub priority_chain: Vec<String>,
    pub kre_first: bool,
    pub backends_excerpt: String,
    pub latency_us: u64,
}

/// Bounded view of the Konektika Governance Proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaGovernanceStatus {
    pub online: bool,
    pub enabled: bool,
    pub fail_closed: bool,
    pub sei_capacity_floor_pct: u32,
    pub raw_excerpt: String,
    pub latency_us: u64,
}

/// One natively synthesized Konektika reply enriched with read-only memory context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaNativeSynthesisReply {
    pub airgap_offline: bool,
    pub prompt: String,
    pub response_text: String,
    pub synthesis_source: String,
    pub epistemic_honest: bool,
    pub memory_hits: Vec<String>,
    pub concept_links: Vec<String>,
    pub latency_us: u64,
    pub reply_blake3: String,
}

/// Bounded sample of the Konektika SSE stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaSseSample {
    pub airgap_offline: bool,
    pub connected: bool,
    pub events: Vec<String>,
    pub sample_blake3: String,
}

/// An externally approved, already-executed witnessed embodiment outcome report.
///
/// This bridge only reports the outcome; it never executes the plan itself.
#[derive(Clone, Debug, PartialEq)]
pub struct WitnessedOutcomeReport {
    pub plan_blake3: String,
    pub reward: f64,
    pub query: String,
    pub chosen: String,
    pub actual_winner: String,
}

/// Deterministic receipt for a witnessed outcome report (air-gap offline or delivered).
///
/// `serde` is not a dependency of this crate, so the receipt is returned as typed fields and
/// rendered into the RPC map without external serialization crates.
#[derive(Clone, Debug, PartialEq)]
pub struct WitnessedOutcomeReceipt {
    pub provenance: String,
    pub source: String,
    pub plan_blake3: String,
    pub reward: f64,
    pub query: String,
    pub chosen: String,
    pub actual_winner: String,
    pub airgap_offline: bool,
    pub delivered: bool,
    pub http_status: u16,
    pub endpoint: String,
    pub remote_receipt_id: String,
    pub response_excerpt: String,
    pub latency_us: u64,
    pub receipt_blake3: String,
}

// ---------------------------------------------------------------------------
// Policy validation
// ---------------------------------------------------------------------------

fn is_honeypot_port(port: u16) -> bool {
    OSS_HONEYPOT_PORTS.contains(&port)
}

fn validate_loopback_host(host: &str) -> Result<(), KonektikaNativeError> {
    if host != KONEKTIKA_LOOPBACK_HOST {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            format!("non-loopback host rejected: '{host}' (only 127.0.0.1 is permitted)"),
        ));
    }
    Ok(())
}

fn validate_port(port: u16) -> Result<(), KonektikaNativeError> {
    if is_honeypot_port(port) {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            format!("honeypot port {port} is permanently blocked (tensa-decoy.service denylist)"),
        ));
    }
    if port == KONEKTIKA_BLOCKED_NIM_PORT {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            format!(
                "port {port} (NIM thinking proxy) is permanently blocked: Konektika SEI is the only intelligence model"
            ),
        ));
    }
    if port == 0 {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            "port 0 is not a connectable loopback service port".to_string(),
        ));
    }
    Ok(())
}

fn validate_http_path(path: &str) -> Result<(), KonektikaNativeError> {
    if path.is_empty()
        || path.len() > KONEKTIKA_MAX_PATH_BYTES
        || !path.starts_with('/')
        || path.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(KonektikaNativeError::new(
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

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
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

/// Sanitizes a prompt for a request body: secret-redacted, control-stripped, capped.
fn clean_prompt(raw: &str) -> String {
    let redacted = redact_secrets(raw);
    let mut out = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        match ch {
            '\n' | '\t' => out.push(' '),
            control if control.is_control() => {}
            other => out.push(other),
        }
    }
    cap_chars(out.trim(), KONEKTIKA_MAX_PROMPT_CHARS)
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

fn json_f64(text: &str, key: &str) -> Option<f64> {
    let rest = json_scalar_after_key(text, key)?;
    let bytes = rest.as_bytes();
    let mut end = 0usize;
    if bytes.first() == Some(&b'-') {
        end = 1;
    }
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        end += 1;
    }
    rest.get(..end)?.parse::<f64>().ok()
}

/// Returns the tail of `text` starting at the `[` that follows the first `"key"`.
fn json_array_tail_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(rel) = text[search..].find(&needle) {
        let key_start = search + rel;
        let after_key = key_start + needle.len();
        search = after_key;
        let rest = text[after_key..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        if rest.starts_with('[') {
            return Some(rest);
        }
    }
    None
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

fn json_string_array_after_key(text: &str, key: &str) -> Vec<String> {
    let Some(tail) = json_array_tail_after_key(text, key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for element in json_array_elements(tail) {
        if element.starts_with('"') {
            if let Some((value, _)) = parse_json_string_at(element, 0) {
                if !value.is_empty() {
                    out.push(value);
                }
            }
        }
    }
    out
}

fn first_json_string(text: &str, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = json_string(text, key) {
            if !value.is_empty() {
                return value;
            }
        }
    }
    String::new()
}

fn push_unique(target: &mut Vec<String>, raw: &str, max_chars: usize) {
    let clean = clean_excerpt(raw, max_chars);
    if !clean.is_empty() && !target.contains(&clean) {
        target.push(clean);
    }
}

// ---------------------------------------------------------------------------
// Domain extractors
// ---------------------------------------------------------------------------

fn extract_backend_names(body: &str) -> Vec<String> {
    let Some(tail) = json_array_tail_after_key(body, "backends") else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for element in json_array_elements(tail) {
        if let Some(name) = json_string(element, "name") {
            let name = clean_excerpt(&name, 32);
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out.truncate(8);
    out
}

fn any_backend_healthy(body: &str) -> bool {
    let Some(tail) = json_array_tail_after_key(body, "backends") else {
        return false;
    };
    json_array_elements(tail)
        .into_iter()
        .any(|element| json_bool(element, "healthy").unwrap_or(false))
}

fn parse_nlg_health(body: &str, latency_us: u64) -> KonektikaNlgHealth {
    let status = json_string(body, "status").unwrap_or_default();
    // The router iterates its registered backends in order, so the backends array is the real
    // attempt chain. The advertised `priority` list is only a fallback (it has drifted before:
    // live `/api/nlg/health` omitted `kre` while KRE was still attempted first).
    let mut chain = extract_backend_names(body);
    if chain.is_empty() {
        chain = json_string_array_after_key(body, "priority");
        for name in &mut chain {
            *name = clean_excerpt(name, 32);
        }
        chain.retain(|name| !name.is_empty());
        chain.truncate(8);
    }
    let kre_first = chain
        .first()
        .map(|name| name.eq_ignore_ascii_case("kre"))
        .unwrap_or(false);
    let online = status.eq_ignore_ascii_case("ok")
        || status.eq_ignore_ascii_case("healthy")
        || any_backend_healthy(body);
    KonektikaNlgHealth {
        online,
        priority_chain: chain,
        kre_first,
        backends_excerpt: clean_excerpt(body, 512),
        latency_us,
    }
}

fn nlg_health_offline(latency_us: u64, detail: &str) -> KonektikaNlgHealth {
    KonektikaNlgHealth {
        online: false,
        priority_chain: Vec::new(),
        kre_first: false,
        backends_excerpt: detail.to_string(),
        latency_us,
    }
}

fn clamp_percent(value: f64) -> u32 {
    if !value.is_finite() {
        return DEFAULT_SEI_CAPACITY_FLOOR_PCT;
    }
    let rounded = value.round();
    if rounded <= 0.0 {
        0
    } else if rounded >= 100.0 {
        100
    } else {
        rounded as u32
    }
}

fn governance_capacity_floor_pct(body: &str) -> u32 {
    if let Some(value) = json_f64(body, "sei_capacity_floor_pct") {
        return clamp_percent(value);
    }
    if let Some(value) = json_f64(body, "sei_minimum_capacity") {
        return clamp_percent(value * 100.0);
    }
    DEFAULT_SEI_CAPACITY_FLOOR_PCT
}

fn parse_governance_status(body: &str, latency_us: u64) -> KonektikaGovernanceStatus {
    let status = json_string(body, "status").unwrap_or_default();
    let available = json_bool(body, "governance_available").unwrap_or(false);
    let enabled = json_bool(body, "governance_enabled").unwrap_or(false);
    let fail_closed = json_bool(body, "fail_closed").unwrap_or(false);
    let online =
        status.eq_ignore_ascii_case("healthy") || status.eq_ignore_ascii_case("ok") || available;
    KonektikaGovernanceStatus {
        online,
        enabled,
        fail_closed,
        sei_capacity_floor_pct: governance_capacity_floor_pct(body),
        raw_excerpt: clean_excerpt(body, 512),
        latency_us,
    }
}

fn governance_offline(latency_us: u64, detail: &str) -> KonektikaGovernanceStatus {
    KonektikaGovernanceStatus {
        online: false,
        enabled: false,
        fail_closed: false,
        sei_capacity_floor_pct: DEFAULT_SEI_CAPACITY_FLOOR_PCT,
        raw_excerpt: detail.to_string(),
        latency_us,
    }
}

fn extract_memory_hits(body: &str) -> Vec<String> {
    const MEMORY_KEYS: [&str; 8] = [
        "content", "text", "memory", "snippet", "summary", "match", "value", "message",
    ];
    let mut hits: Vec<String> = Vec::new();
    for element in json_array_elements(body) {
        if element.starts_with('"') {
            if let Some((value, _)) = parse_json_string_at(element, 0) {
                push_unique(&mut hits, &value, 240);
            }
            continue;
        }
        let value = first_json_string(element, &MEMORY_KEYS);
        if !value.is_empty() {
            push_unique(&mut hits, &value, 240);
        }
    }
    if hits.is_empty() {
        for (key, value) in json_string_pairs(body) {
            let lower = key.to_ascii_lowercase();
            if MEMORY_KEYS.iter().any(|marker| lower.contains(*marker)) {
                push_unique(&mut hits, &value, 240);
            }
        }
    }
    hits.truncate(6);
    hits
}

fn extract_connection_links(body: &str) -> Vec<String> {
    let tail = json_array_tail_after_key(body, "connections").unwrap_or(body);
    let mut links: Vec<String> = Vec::new();
    for element in json_array_elements(tail) {
        if element.starts_with('"') {
            if let Some((value, _)) = parse_json_string_at(element, 0) {
                push_unique(&mut links, &value, 240);
            }
            continue;
        }
        let from = first_json_string(
            element,
            &["from", "from_concept", "source", "concept_a", "concept"],
        );
        let to = first_json_string(
            element,
            &["to", "to_concept", "target", "concept_b", "related_concept"],
        );
        let relation = first_json_string(
            element,
            &["relation", "connection_type", "type", "predicate"],
        );
        let link = match (from.is_empty(), to.is_empty()) {
            (false, false) if relation.is_empty() => format!("{from} -> {to}"),
            (false, false) => format!("{from} -> {to} ({relation})"),
            (false, true) => from,
            (true, false) => to,
            (true, true) => first_json_string(element, &["name", "value", "description"]),
        };
        if !link.is_empty() {
            push_unique(&mut links, &link, 240);
        }
    }
    links.truncate(6);
    links
}

fn extract_chat_content(body: &str) -> Option<String> {
    if let Some(tail) = json_array_tail_after_key(body, "choices") {
        for element in json_array_elements(tail) {
            if let Some(content) = json_string(element, "content") {
                if !content.is_empty() {
                    return Some(content);
                }
            }
        }
    }
    json_string(body, "response")
        .filter(|value| !value.is_empty())
        .or_else(|| json_string(body, "text").filter(|value| !value.is_empty()))
}

fn is_sovereign_source(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    !EXTERNAL_MODEL_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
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
    timeout: Duration,
) -> Result<HttpReply, KonektikaNativeError> {
    validate_loopback_host(host)?;
    validate_port(port)?;
    validate_http_path(path)?;
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            format!("unsupported HTTP method: '{method}' (only GET and POST are permitted)"),
        ));
    }
    if method == "POST" && body.is_none() {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            "POST requires an explicit request body".to_string(),
        ));
    }
    if let Some(payload) = body {
        if payload.len() > KONEKTIKA_MAX_REQUEST_BYTES {
            return Err(KonektikaNativeError::new(
                "POLICY_BLOCKED",
                format!(
                    "request body exceeds the {KONEKTIKA_MAX_REQUEST_BYTES} byte cap ({} bytes)",
                    payload.len()
                ),
            ));
        }
    }

    let timeout = timeout.max(Duration::from_millis(1));
    record_socket_attempt();
    let started = Instant::now();
    let deadline = started + timeout;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
        KonektikaNativeError::new(
            "TRANSPORT_ERROR",
            format!("connect to {host}:{port} failed: {e}"),
        )
    })?;
    let _ = stream.set_nodelay(true);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let remaining = if remaining.is_zero() {
        Duration::from_millis(1)
    } else {
        remaining
    };
    if stream.set_write_timeout(Some(remaining)).is_err()
        || stream.set_read_timeout(Some(remaining)).is_err()
    {
        return Err(KonektikaNativeError::new(
            "TRANSPORT_ERROR",
            "failed to configure bounded loopback I/O timeouts".to_string(),
        ));
    }

    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: wright-konektika-native/1.0\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\n"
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
        return Err(KonektikaNativeError::new(
            "TRANSPORT_ERROR",
            format!("request write failed: {e}"),
        ));
    }

    let mut response = Vec::new();
    let mut limited = stream.take(KONEKTIKA_MAX_BODY_BYTES as u64);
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
                if response.len() >= KONEKTIKA_MAX_BODY_BYTES {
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
                return Err(KonektikaNativeError::new(
                    "TRANSPORT_ERROR",
                    format!("response read failed: {e}"),
                ));
            }
        }
    }
    if response.is_empty() {
        return Err(KonektikaNativeError::new(
            "TRANSPORT_ERROR",
            "read timeout: no HTTP response received".to_string(),
        ));
    }
    let status = parse_http_status_code(&response).ok_or_else(|| {
        KonektikaNativeError::new("HTTP_ERROR", "malformed HTTP status line".to_string())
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
fn bounded_get(
    port: u16,
    path: &str,
    timeout_ms: u64,
) -> Result<Option<HttpReply>, KonektikaNativeError> {
    match http_exchange(
        KONEKTIKA_LOOPBACK_HOST,
        port,
        "GET",
        path,
        None,
        Duration::from_millis(timeout_ms.max(1)),
    ) {
        Ok(reply) if (200..300).contains(&reply.status) => Ok(Some(reply)),
        Ok(_) => Ok(None),
        Err(e) if e.code == "POLICY_BLOCKED" => Err(e),
        Err(_) => Ok(None),
    }
}

fn bounded_timeout(deadline: Instant, cap_ms: u64) -> Duration {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let cap = Duration::from_millis(cap_ms.max(1));
    if remaining.is_zero() {
        Duration::from_millis(1)
    } else {
        remaining.min(cap)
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
// Port-parameterized probes (the public wrappers pin the sanctioned ports)
// ---------------------------------------------------------------------------

fn probe_nlg_health_on_port(
    port: u16,
    timeout_ms: u64,
) -> Result<KonektikaNlgHealth, KonektikaNativeError> {
    let started = Instant::now();
    match bounded_get(port, NLG_HEALTH_ROUTE, timeout_ms)? {
        Some(reply) => Ok(parse_nlg_health(&reply.body, elapsed_us(started))),
        None => Ok(nlg_health_offline(elapsed_us(started), OFFLINE_DETAIL)),
    }
}

fn probe_governance_on_port(
    port: u16,
    timeout_ms: u64,
) -> Result<KonektikaGovernanceStatus, KonektikaNativeError> {
    let started = Instant::now();
    match bounded_get(port, GOVERNANCE_HEALTH_ROUTE, timeout_ms)? {
        Some(reply) => Ok(parse_governance_status(&reply.body, elapsed_us(started))),
        None => Ok(governance_offline(elapsed_us(started), OFFLINE_DETAIL)),
    }
}

fn chat_request_body(prompt: &str) -> String {
    format!(
        "{{\"model\":\"konektika-native\",\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}],\"stream\":false,\"temperature\":0.0}}",
        json_escape(prompt)
    )
}

fn search_memory_bounded(
    port: u16,
    prompt: &str,
    deadline: Instant,
) -> Result<Vec<String>, KonektikaNativeError> {
    let query = truncate_bytes(prompt, 128);
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let path = format!("{MEMORY_SEARCH_ROUTE}?query={}&limit=6", url_encode(query));
    match http_exchange(
        KONEKTIKA_LOOPBACK_HOST,
        port,
        "GET",
        &path,
        None,
        bounded_timeout(deadline, KONEKTIKA_HEALTH_TIMEOUT_MS),
    ) {
        Ok(reply) if (200..300).contains(&reply.status) => Ok(extract_memory_hits(&reply.body)),
        Ok(_) => Ok(Vec::new()),
        Err(e) if e.code == "POLICY_BLOCKED" => Err(e),
        Err(_) => Ok(Vec::new()),
    }
}

fn query_connections_bounded(
    port: u16,
    concept: &str,
    deadline: Instant,
) -> Result<Vec<String>, KonektikaNativeError> {
    let concept = truncate_bytes(concept, 96);
    let path = format!(
        "{CONNECTIONS_ROUTE}?concept={}&limit=6",
        url_encode(concept)
    );
    match http_exchange(
        KONEKTIKA_LOOPBACK_HOST,
        port,
        "GET",
        &path,
        None,
        bounded_timeout(deadline, KONEKTIKA_HEALTH_TIMEOUT_MS),
    ) {
        Ok(reply) if (200..300).contains(&reply.status) => {
            Ok(extract_connection_links(&reply.body))
        }
        Ok(_) => Ok(Vec::new()),
        Err(e) if e.code == "POLICY_BLOCKED" => Err(e),
        Err(_) => Ok(Vec::new()),
    }
}

fn compute_synthesis_blake3(
    airgap_offline: bool,
    prompt: &str,
    response_text: &str,
    synthesis_source: &str,
    epistemic_honest: bool,
    memory_hits: &[String],
    concept_links: &[String],
) -> String {
    let mut frame = Vec::with_capacity(512);
    frame.extend_from_slice(b"wright-konektika-native-synthesis-v1\n");
    push_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_field(&mut frame, "prompt", prompt);
    push_field(&mut frame, "response_text", response_text);
    push_field(&mut frame, "synthesis_source", synthesis_source);
    push_field(
        &mut frame,
        "epistemic_honest",
        if epistemic_honest { "1" } else { "0" },
    );
    for hit in memory_hits {
        push_field(&mut frame, "memory_hit", hit);
    }
    for link in concept_links {
        push_field(&mut frame, "concept_link", link);
    }
    blake3_hex(&frame)
}

fn airgap_synthesis_reply(prompt: &str) -> KonektikaNativeSynthesisReply {
    let response_text = AIRGAP_DETAIL.to_string();
    let synthesis_source = "airgap".to_string();
    let epistemic_honest = true;
    let reply_blake3 = compute_synthesis_blake3(
        true,
        prompt,
        &response_text,
        &synthesis_source,
        epistemic_honest,
        &[],
        &[],
    );
    KonektikaNativeSynthesisReply {
        airgap_offline: true,
        prompt: prompt.to_string(),
        response_text,
        synthesis_source,
        epistemic_honest,
        memory_hits: Vec::new(),
        concept_links: Vec::new(),
        latency_us: 0,
        reply_blake3,
    }
}

fn synthesize_native_on_port(
    port: u16,
    prompt: &str,
) -> Result<KonektikaNativeSynthesisReply, KonektikaNativeError> {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(KONEKTIKA_SYNTHESIS_TIMEOUT_MS);
    let request_body = chat_request_body(prompt);
    let (response_text, synthesis_source) = match http_exchange(
        KONEKTIKA_LOOPBACK_HOST,
        port,
        "POST",
        CHAT_COMPLETIONS_ROUTE,
        Some(&request_body),
        bounded_timeout(deadline, KONEKTIKA_SYNTHESIS_TIMEOUT_MS),
    ) {
        Ok(reply) if (200..300).contains(&reply.status) => {
            let content = extract_chat_content(&reply.body).unwrap_or_default();
            let backend = json_string(&reply.body, "backend").unwrap_or_default();
            let text = if content.is_empty() {
                clean_excerpt(&reply.body, 512)
            } else {
                clean_excerpt(&content, 4096)
            };
            let source = if backend.is_empty() {
                "konektika-native".to_string()
            } else {
                clean_excerpt(&backend, 64)
            };
            (text, source)
        }
        Ok(reply) => (
            format!("HTTP {}: {}", reply.status, clean_excerpt(&reply.body, 240)),
            "http-error".to_string(),
        ),
        Err(e) if e.code == "POLICY_BLOCKED" => return Err(e),
        Err(e) => (
            format!(
                "OFFLINE: Konektika native synthesis unreachable: {}",
                e.message
            ),
            "offline".to_string(),
        ),
    };

    let (memory_hits, concept_links) =
        if matches!(synthesis_source.as_str(), "offline" | "http-error") {
            (Vec::new(), Vec::new())
        } else {
            let memory_hits = search_memory_bounded(port, prompt, deadline)?;
            let concept = memory_hits
                .first()
                .cloned()
                .unwrap_or_else(|| prompt.to_string());
            let concept_links = query_connections_bounded(port, &concept, deadline)?;
            (memory_hits, concept_links)
        };

    let epistemic_honest = is_sovereign_source(&synthesis_source);
    let reply_blake3 = compute_synthesis_blake3(
        false,
        prompt,
        &response_text,
        &synthesis_source,
        epistemic_honest,
        &memory_hits,
        &concept_links,
    );
    Ok(KonektikaNativeSynthesisReply {
        airgap_offline: false,
        prompt: prompt.to_string(),
        response_text,
        synthesis_source,
        epistemic_honest,
        memory_hits,
        concept_links,
        latency_us: elapsed_us(started),
        reply_blake3,
    })
}

// ---------------------------------------------------------------------------
// Bounded SSE sampling
// ---------------------------------------------------------------------------

fn clamp_sse_limits(max_events: usize, max_wait_ms: u64) -> (usize, u64) {
    (
        max_events.clamp(1, KONEKTIKA_SSE_MAX_EVENTS),
        max_wait_ms.clamp(1, KONEKTIKA_SSE_MAX_WAIT_MS),
    )
}

fn sse_data_payload(line: &str) -> Option<String> {
    let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let payload = line.strip_prefix("data:")?.trim();
    if payload.is_empty() || payload == "[DONE]" {
        return None;
    }
    Some(payload.to_string())
}

fn compute_sse_blake3(airgap_offline: bool, connected: bool, events: &[String]) -> String {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(b"wright-konektika-sse-sample-v1\n");
    push_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_field(&mut frame, "connected", if connected { "1" } else { "0" });
    for event in events {
        push_field(&mut frame, "event", event);
    }
    blake3_hex(&frame)
}

fn airgap_sse_sample() -> KonektikaSseSample {
    let events: Vec<String> = Vec::new();
    let sample_blake3 = compute_sse_blake3(true, false, &events);
    KonektikaSseSample {
        airgap_offline: true,
        connected: false,
        events,
        sample_blake3,
    }
}

fn read_sse_bounded(
    port: u16,
    path: &str,
    event_cap: usize,
    budget: Duration,
) -> Result<(bool, Vec<String>), KonektikaNativeError> {
    validate_loopback_host(KONEKTIKA_LOOPBACK_HOST)?;
    validate_port(port)?;
    validate_http_path(path)?;
    let budget = budget.max(Duration::from_millis(1));
    record_socket_attempt();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = match TcpStream::connect_timeout(&addr, budget) {
        Ok(stream) => stream,
        Err(_) => return Ok((false, Vec::new())),
    };
    let deadline = Instant::now() + budget;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(budget));
    let _ = stream.set_read_timeout(Some(budget));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {KONEKTIKA_LOOPBACK_HOST}:{port}\r\nUser-Agent: wright-konektika-native/1.0\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        let _ = stream.shutdown(Shutdown::Both);
        return Ok((false, Vec::new()));
    }
    let mut buffer: Vec<u8> = Vec::new();
    let mut line_buffer = String::new();
    let mut events: Vec<String> = Vec::new();
    let mut connected = false;
    let mut headers_done = false;
    loop {
        if events.len() >= event_cap {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let mut chunk = [0u8; 512];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if headers_done {
                    line_buffer.push_str(&String::from_utf8_lossy(&chunk[..n]));
                } else if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_end = position + 4;
                    connected = parse_http_status_code(&buffer[..header_end])
                        .map(|status| (200..300).contains(&status))
                        .unwrap_or(false);
                    headers_done = true;
                    if !connected {
                        break;
                    }
                    line_buffer.push_str(&String::from_utf8_lossy(&buffer[header_end..]));
                }
                while let Some(position) = line_buffer.find('\n') {
                    let line: String = line_buffer.drain(..=position).collect();
                    if let Some(payload) = sse_data_payload(&line) {
                        events.push(clean_excerpt(&payload, 200));
                        if events.len() >= event_cap {
                            break;
                        }
                    }
                }
                if buffer.len() >= KONEKTIKA_MAX_BODY_BYTES {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    Ok((connected, events))
}

fn sample_sse_on_port(
    port: u16,
    max_events: usize,
    max_wait_ms: u64,
) -> Result<KonektikaSseSample, KonektikaNativeError> {
    let (event_cap, wait_ms) = clamp_sse_limits(max_events, max_wait_ms);
    let (connected, events) = read_sse_bounded(
        port,
        STREAM_ROUTE,
        event_cap,
        Duration::from_millis(wait_ms),
    )?;
    let sample_blake3 = compute_sse_blake3(false, connected, &events);
    Ok(KonektikaSseSample {
        airgap_offline: false,
        connected,
        events,
        sample_blake3,
    })
}

// ---------------------------------------------------------------------------
// Witnessed embodiment outcome reporting (explicit operator-approved reports only)
// ---------------------------------------------------------------------------

const WITNESSED_OUTCOME_ENDPOINTS: [(u16, &str); 2] = [
    (KONEKTIKA_COGNITIVE_PORT, WITNESSED_OUTCOME_ROUTE),
    (KONEKTIKA_KRE_PORT, WITNESSED_OUTCOME_FALLBACK_ROUTE),
];

fn canonical_reward(reward: f64) -> f64 {
    if reward == 0.0 { 0.0 } else { reward }
}

fn witnessed_outcome_request_body(report: &WitnessedOutcomeReport) -> String {
    format!(
        "{{\"blake3_receipt\":\"{}\",\"reward\":{},\"query\":\"{}\",\"chosen\":\"{}\",\"actual_winner\":\"{}\",\"provenance\":\"{}\",\"source\":\"{}\"}}",
        json_escape(&report.plan_blake3),
        canonical_reward(report.reward),
        json_escape(&report.query),
        json_escape(&report.chosen),
        json_escape(&report.actual_winner),
        json_escape(WITNESSED_OUTCOME_PROVENANCE),
        json_escape(WITNESSED_OUTCOME_SOURCE),
    )
}

fn validate_witnessed_outcome_report(
    report: &WitnessedOutcomeReport,
) -> Result<(), KonektikaNativeError> {
    let invalid =
        |message: String| KonektikaNativeError::new(WITNESSED_OUTCOME_INVALID_CODE, message);
    let plan = &report.plan_blake3;
    if plan.len() != 64
        || !plan
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(format!(
            "plan_blake3 must be exactly 64 lowercase hex characters (got {} chars)",
            plan.len()
        )));
    }
    if plan.bytes().all(|byte| byte == b'0') {
        return Err(invalid("plan_blake3 must not be all zeros".to_string()));
    }
    if !report.reward.is_finite() || !(-1.0..=1.0).contains(&report.reward) {
        return Err(invalid(format!(
            "reward must be finite and within [-1.0, 1.0] (got {})",
            report.reward
        )));
    }
    for (field, value) in [
        ("query", report.query.as_str()),
        ("chosen", report.chosen.as_str()),
        ("actual_winner", report.actual_winner.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(invalid(format!("{field} must not be empty")));
        }
    }
    let body = witnessed_outcome_request_body(report);
    if body.len() > KONEKTIKA_MAX_REQUEST_BYTES {
        return Err(invalid(format!(
            "witnessed outcome request body exceeds the {KONEKTIKA_MAX_REQUEST_BYTES} byte cap ({} bytes)",
            body.len()
        )));
    }
    Ok(())
}

fn validate_witnessed_outcome_endpoint(port: u16, path: &str) -> Result<(), KonektikaNativeError> {
    validate_loopback_host(KONEKTIKA_LOOPBACK_HOST)?;
    validate_port(port)?;
    validate_http_path(path)
}

fn compute_witnessed_outcome_blake3(
    report: &WitnessedOutcomeReport,
    airgap_offline: bool,
    delivered: bool,
    http_status: u16,
    endpoint: &str,
    remote_receipt_id: &str,
    response_excerpt: &str,
) -> String {
    let mut frame = Vec::with_capacity(768);
    frame.extend_from_slice(b"wright-witnessed-embodiment-outcome-v1\n");
    push_field(&mut frame, "provenance", WITNESSED_OUTCOME_PROVENANCE);
    push_field(&mut frame, "source", WITNESSED_OUTCOME_SOURCE);
    push_field(&mut frame, "plan_blake3", &report.plan_blake3);
    push_field(
        &mut frame,
        "reward",
        &canonical_reward(report.reward).to_string(),
    );
    push_field(&mut frame, "query", &report.query);
    push_field(&mut frame, "chosen", &report.chosen);
    push_field(&mut frame, "actual_winner", &report.actual_winner);
    push_field(
        &mut frame,
        "airgap_offline",
        if airgap_offline { "1" } else { "0" },
    );
    push_field(&mut frame, "delivered", if delivered { "1" } else { "0" });
    push_field(&mut frame, "http_status", &http_status.to_string());
    push_field(&mut frame, "endpoint", endpoint);
    push_field(&mut frame, "remote_receipt_id", remote_receipt_id);
    push_field(&mut frame, "response_excerpt", response_excerpt);
    blake3_hex(&frame)
}

fn offline_witnessed_outcome_receipt(report: &WitnessedOutcomeReport) -> WitnessedOutcomeReceipt {
    let endpoint = WITNESSED_OUTCOME_AIRGAP_ENDPOINT.to_string();
    let response_excerpt = WITNESSED_OUTCOME_AIRGAP_DETAIL.to_string();
    let remote_receipt_id = String::new();
    let receipt_blake3 = compute_witnessed_outcome_blake3(
        report,
        true,
        false,
        0,
        &endpoint,
        &remote_receipt_id,
        &response_excerpt,
    );
    WitnessedOutcomeReceipt {
        provenance: WITNESSED_OUTCOME_PROVENANCE.to_string(),
        source: WITNESSED_OUTCOME_SOURCE.to_string(),
        plan_blake3: report.plan_blake3.clone(),
        reward: canonical_reward(report.reward),
        query: report.query.clone(),
        chosen: report.chosen.clone(),
        actual_winner: report.actual_winner.clone(),
        airgap_offline: true,
        delivered: false,
        http_status: 0,
        endpoint,
        remote_receipt_id,
        response_excerpt,
        latency_us: 0,
        receipt_blake3,
    }
}

fn parse_witnessed_outcome_remote_receipt_id(body: &str) -> String {
    let raw = first_json_string(body, &["receipt_id", "outcome_id", "id"]);
    clean_excerpt(&raw, 128)
}

fn report_witnessed_embodiment_outcome_on_endpoints(
    allow_loopback: bool,
    report: &WitnessedOutcomeReport,
    endpoints: &[(u16, &str)],
) -> Result<WitnessedOutcomeReceipt, KonektikaNativeError> {
    validate_witnessed_outcome_report(report)?;
    if !allow_loopback {
        return Ok(offline_witnessed_outcome_receipt(report));
    }
    if endpoints.is_empty() || endpoints.len() > 2 {
        return Err(KonektikaNativeError::new(
            "POLICY_BLOCKED",
            "witnessed outcome delivery allows one primary and at most one fallback endpoint"
                .to_string(),
        ));
    }
    // Validate every endpoint (loopback host, NIM/honeypot denylist, path shape) before any
    // socket can be constructed, including the fallback endpoint.
    for (port, path) in endpoints {
        validate_witnessed_outcome_endpoint(*port, path)?;
    }

    let started = Instant::now();
    let deadline = started + Duration::from_millis(WITNESSED_OUTCOME_TIMEOUT_MS);
    let body = witnessed_outcome_request_body(report);
    let mut failures: Vec<String> = Vec::new();
    let mut saw_http_error = false;
    let mut all_http_errors = true;
    // At most one primary attempt and one fallback attempt; never retried in a loop.
    for (port, path) in endpoints {
        let timeout = bounded_timeout(deadline, WITNESSED_OUTCOME_TIMEOUT_MS);
        match http_exchange(
            KONEKTIKA_LOOPBACK_HOST,
            *port,
            "POST",
            path,
            Some(&body),
            timeout,
        ) {
            Ok(reply) if (200..300).contains(&reply.status) => {
                let endpoint = format!("{KONEKTIKA_LOOPBACK_HOST}:{port}{path}");
                let response_excerpt = clean_excerpt(&reply.body, 512);
                let remote_receipt_id = parse_witnessed_outcome_remote_receipt_id(&reply.body);
                let receipt_blake3 = compute_witnessed_outcome_blake3(
                    report,
                    false,
                    true,
                    reply.status,
                    &endpoint,
                    &remote_receipt_id,
                    &response_excerpt,
                );
                return Ok(WitnessedOutcomeReceipt {
                    provenance: WITNESSED_OUTCOME_PROVENANCE.to_string(),
                    source: WITNESSED_OUTCOME_SOURCE.to_string(),
                    plan_blake3: report.plan_blake3.clone(),
                    reward: canonical_reward(report.reward),
                    query: report.query.clone(),
                    chosen: report.chosen.clone(),
                    actual_winner: report.actual_winner.clone(),
                    airgap_offline: false,
                    delivered: true,
                    http_status: reply.status,
                    endpoint,
                    remote_receipt_id,
                    response_excerpt,
                    latency_us: elapsed_us(started),
                    receipt_blake3,
                });
            }
            Ok(reply) => {
                saw_http_error = true;
                failures.push(format!(
                    "{KONEKTIKA_LOOPBACK_HOST}:{port}{path} -> HTTP {} ({})",
                    reply.status,
                    clean_excerpt(&reply.body, 120)
                ));
            }
            Err(e) if e.code == "POLICY_BLOCKED" => return Err(e),
            Err(e) => {
                all_http_errors = false;
                failures.push(format!(
                    "{KONEKTIKA_LOOPBACK_HOST}:{port}{path} -> {} ({})",
                    e.code,
                    clean_excerpt(&e.message, 120)
                ));
            }
        }
    }
    let code = if saw_http_error && all_http_errors {
        "HTTP_ERROR"
    } else {
        "DELIVERY_FAILED"
    };
    Err(KonektikaNativeError::new(
        code,
        format!(
            "witnessed outcome delivery failed after {} bounded loopback attempt(s): {}",
            endpoints.len(),
            failures.join("; ")
        ),
    ))
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Probes the Konektika NLG backend chain with `GET 127.0.0.1:8767/api/nlg/health`.
///
/// With `allow_loopback == false` (the air-gap default) zero sockets are opened and a
/// deterministic offline snapshot is returned. A down service is reported offline, never
/// as an error; only policy violations fail closed.
pub fn probe_konektika_nlg_health(
    allow_loopback: bool,
) -> Result<KonektikaNlgHealth, KonektikaNativeError> {
    if !allow_loopback {
        return Ok(nlg_health_offline(0, AIRGAP_STATUS));
    }
    probe_nlg_health_on_port(KONEKTIKA_COGNITIVE_PORT, KONEKTIKA_HEALTH_TIMEOUT_MS)
}

/// Probes the Konektika Governance Proxy with `GET 127.0.0.1:8766/health`.
///
/// With `allow_loopback == false` (the air-gap default) zero sockets are opened and a
/// deterministic offline snapshot is returned.
pub fn probe_konektika_governance(
    allow_loopback: bool,
) -> Result<KonektikaGovernanceStatus, KonektikaNativeError> {
    if !allow_loopback {
        return Ok(governance_offline(0, AIRGAP_STATUS));
    }
    probe_governance_on_port(KONEKTIKA_GOVERNANCE_PORT, KONEKTIKA_HEALTH_TIMEOUT_MS)
}

/// Synthesizes a reply with Konektika SEI natively, never with an external model.
///
/// With `allow_loopback == true` this posts to `127.0.0.1:8767/api/chat/completions` (the
/// Konektika-owned chain KRE `:9111` -> `:8700` -> dict-server `:8806` -> Rust
/// `unified_generate`, with local NLG backends behind it) and enriches the reply with the
/// read-only `GET /api/memory/search` and `GET /api/connections?concept=` surfaces. The whole
/// call shares one `3500 ms` deadline; health and search exchanges are capped at `600 ms`
/// each. With `allow_loopback == false` zero sockets are opened and a deterministic air-gap
/// reply is returned.
pub fn synthesize_with_konektika_native(
    prompt: &str,
    allow_loopback: bool,
) -> Result<KonektikaNativeSynthesisReply, KonektikaNativeError> {
    let prompt = clean_prompt(prompt);
    if prompt.is_empty() {
        return Err(KonektikaNativeError::new(
            "INVALID_PROMPT",
            "prompt is empty after sanitization".to_string(),
        ));
    }
    if !allow_loopback {
        return Ok(airgap_synthesis_reply(&prompt));
    }
    synthesize_native_on_port(KONEKTIKA_COGNITIVE_PORT, &prompt)
}

/// Samples `GET 127.0.0.1:8767/api/stream` with a bounded, non-blocking-style read.
///
/// `max_events` is clamped to `1..=16` and `max_wait_ms` to `1..=800`; the socket is shut
/// down cleanly when the event cap, the deadline or end-of-stream is reached. With
/// `allow_loopback == false` zero sockets are opened and a deterministic air-gap sample is
/// returned.
pub fn sample_konektika_sse_stream(
    allow_loopback: bool,
    max_events: usize,
    max_wait_ms: u64,
) -> Result<KonektikaSseSample, KonektikaNativeError> {
    if !allow_loopback {
        return Ok(airgap_sse_sample());
    }
    sample_sse_on_port(KONEKTIKA_COGNITIVE_PORT, max_events, max_wait_ms)
}

/// Reports an externally approved, already-executed witnessed embodiment outcome.
///
/// This function never executes a plan, opens a database, reads a secret or performs
/// auto-execution: it only validates and reports a witnessed outcome. Malformed reports are
/// rejected with `INVALID_OUTCOME_REPORT` before any socket exists.
///
/// With `allow_loopback == false` (the air-gap default) zero sockets are opened and a
/// deterministic offline receipt with a BLAKE3 digest over the canonical report fields is
/// returned. With `allow_loopback == true` this sends at most two bounded (`<= 600 ms`
/// combined) loopback POSTs: `POST 127.0.0.1:8767/api/outcomes/witnessed` with one fallback
/// `POST 127.0.0.1:9111/v1/outcomes/witnessed`. Non-loopback hosts, the NIM proxy `:8030`
/// and the `tensa-decoy.service` honeypot ports (`2222`, `3307`, `5433`, `6380`) are
/// permanently rejected before any socket is constructed.
pub fn report_witnessed_embodiment_outcome(
    allow_loopback: bool,
    report: &WitnessedOutcomeReport,
) -> Result<WitnessedOutcomeReceipt, KonektikaNativeError> {
    report_witnessed_embodiment_outcome_on_endpoints(
        allow_loopback,
        report,
        &WITNESSED_OUTCOME_ENDPOINTS,
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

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

    fn spawn_mock_router(routes: Vec<(&'static str, String)>) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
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
                let _ = tx.send(request);
                let mut payload = "{\"error\":\"not found\"}".to_string();
                for (prefix, body) in &routes {
                    if path.starts_with(*prefix) {
                        payload = body.clone();
                        break;
                    }
                }
                let _ = stream.write_all(&http_ok(&payload));
            }
        });
        (port, rx)
    }

    fn spawn_mock_sse(events: &[&str], hold_ms: u64) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut payload = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n",
        );
        for event in events {
            payload.push_str("event: heartbeat\ndata: ");
            payload.push_str(event);
            payload.push_str("\n\n");
        }
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_test_request(&mut stream);
                let _ = stream.write_all(payload.as_bytes());
                thread::sleep(Duration::from_millis(hold_ms));
            }
        });
        port
    }

    const NLG_HEALTH: &str = "{\"status\":\"ok\",\"backends\":[{\"name\":\"kre\",\"url\":\"http://127.0.0.1:9111\",\"healthy\":true},{\"name\":\"go\",\"url\":\"\",\"healthy\":true},{\"name\":\"rust\",\"url\":\"http://127.0.0.1:8800\",\"healthy\":true}],\"priority\":[\"go\",\"rust\"]}";
    const NLG_HEALTH_NO_KRE: &str = "{\"status\":\"ok\",\"backends\":[{\"name\":\"go\",\"healthy\":true}],\"priority\":[\"kre\",\"go\"]}";
    const GOVERNANCE_HEALTH: &str = "{\"status\":\"healthy\",\"governance_available\":true,\"governance_enabled\":true,\"fail_closed\":true,\"sei_minimum_capacity\":0.3}";
    const CHAT_REPLY: &str = "{\"id\":\"chatcmpl-konektika-1\",\"object\":\"chat.completion\",\"backend\":\"kre-v2-zero-llm\",\"intent\":\"general\",\"mood\":\"neutral\",\"confidence\":0.9,\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"Sovereign native synthesis from Konektika.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"total_tokens\":12}}";
    const MEMORY_RESULTS: &str = "[{\"id\":1,\"content\":\"Kahan summation controls numerical drift\",\"category\":\"math\"},{\"id\":2,\"content\":\"token=s3cr3t must be redacted\",\"category\":\"security\"}]";
    const CONNECTIONS: &str = "{\"count\":2,\"connections\":[{\"from\":\"Kahan\",\"to\":\"numerical drift\",\"relation\":\"controls\"},{\"from\":\"NCC\",\"to\":\"Soul\",\"relation\":\"feeds\"}],\"days\":90}";

    #[test]
    fn airgap_default_opens_zero_sockets_and_is_deterministic() {
        let before = socket_attempts();
        let health = probe_konektika_nlg_health(false).unwrap();
        let governance = probe_konektika_governance(false).unwrap();
        let reply_a = synthesize_with_konektika_native("sovereign synthesis", false).unwrap();
        let reply_b = synthesize_with_konektika_native("sovereign synthesis", false).unwrap();
        let sse_a = sample_konektika_sse_stream(false, 8, 400).unwrap();
        let sse_b = sample_konektika_sse_stream(false, 8, 400).unwrap();
        assert_eq!(
            socket_attempts(),
            before,
            "air-gap mode must open zero sockets"
        );
        assert!(!health.online);
        assert_eq!(health.backends_excerpt, AIRGAP_STATUS);
        assert!(health.priority_chain.is_empty());
        assert!(!governance.online);
        assert_eq!(governance.raw_excerpt, AIRGAP_STATUS);
        assert!(reply_a.airgap_offline);
        assert_eq!(reply_a.response_text, AIRGAP_DETAIL);
        assert_eq!(reply_a.synthesis_source, "airgap");
        assert!(reply_a.epistemic_honest);
        assert_eq!(reply_a.reply_blake3, reply_b.reply_blake3);
        assert_eq!(reply_a.reply_blake3.len(), 64);
        assert!(sse_a.airgap_offline);
        assert!(!sse_a.connected);
        assert!(sse_a.events.is_empty());
        assert_eq!(sse_a.sample_blake3, sse_b.sample_blake3);
        assert_eq!(sse_a.sample_blake3.len(), 64);
    }

    #[test]
    fn honeypot_nim_and_non_loopback_targets_are_permanently_blocked() {
        assert_eq!(KONEKTIKA_COGNITIVE_PORT, 8767);
        assert_eq!(KONEKTIKA_GOVERNANCE_PORT, 8766);
        assert_eq!(KONEKTIKA_BLOCKED_NIM_PORT, 8030);
        let before = socket_attempts();
        for port in OSS_HONEYPOT_PORTS {
            let err = http_exchange(
                KONEKTIKA_LOOPBACK_HOST,
                port,
                "GET",
                "/api/health",
                None,
                Duration::from_millis(50),
            )
            .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED", "port {port}");
            assert!(err.message.contains("honeypot"), "port {port}");
        }
        let err = http_exchange(
            KONEKTIKA_LOOPBACK_HOST,
            KONEKTIKA_BLOCKED_NIM_PORT,
            "GET",
            "/api/health",
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.code, "POLICY_BLOCKED");
        assert!(err.message.contains("NIM"));
        for host in ["192.168.1.10", "localhost", "0.0.0.0", "::1"] {
            let err = http_exchange(
                host,
                KONEKTIKA_COGNITIVE_PORT,
                "GET",
                "/api/health",
                None,
                Duration::from_millis(50),
            )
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
    fn mock_nlg_health_parses_kre_first_and_effective_chain() {
        let (port, _rx) = spawn_mock_http(NLG_HEALTH);
        let health = probe_nlg_health_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(health.online);
        assert_eq!(health.priority_chain, vec!["kre", "go", "rust"]);
        assert!(health.kre_first);
        assert!(health.backends_excerpt.contains("priority"));
    }

    #[test]
    fn mock_nlg_health_without_registered_kre_is_not_kre_first() {
        let (port, _rx) = spawn_mock_http(NLG_HEALTH_NO_KRE);
        let health = probe_nlg_health_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(health.online);
        assert_eq!(health.priority_chain, vec!["go"]);
        assert!(!health.kre_first);
    }

    #[test]
    fn mock_governance_health_parses_flags_and_capacity_floor() {
        let (port, _rx) = spawn_mock_http(GOVERNANCE_HEALTH);
        let governance = probe_governance_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(governance.online);
        assert!(governance.enabled);
        assert!(governance.fail_closed);
        assert_eq!(governance.sei_capacity_floor_pct, 30);
        assert_eq!(
            governance.sei_capacity_floor_pct,
            DEFAULT_SEI_CAPACITY_FLOOR_PCT
        );
        assert!(governance.raw_excerpt.contains("governance_enabled"));

        let (port, _rx) = spawn_mock_http("{\"status\":\"healthy\",\"governance_available\":true}");
        let defaulted = probe_governance_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(defaulted.online);
        assert!(!defaulted.enabled);
        assert!(!defaulted.fail_closed);
        assert_eq!(defaulted.sei_capacity_floor_pct, 30);
    }

    #[test]
    fn mock_native_synthesis_uses_chat_memory_and_connections() {
        let (port, rx) = spawn_mock_router(vec![
            ("/api/chat/completions", CHAT_REPLY.to_string()),
            ("/api/memory/search", MEMORY_RESULTS.to_string()),
            ("/api/connections", CONNECTIONS.to_string()),
        ]);
        let reply = synthesize_native_on_port(port, "explain sovereign synthesis").unwrap();
        assert!(!reply.airgap_offline);
        assert_eq!(
            reply.response_text,
            "Sovereign native synthesis from Konektika."
        );
        assert_eq!(reply.synthesis_source, "kre-v2-zero-llm");
        assert!(reply.epistemic_honest);
        assert_eq!(reply.memory_hits.len(), 2);
        assert!(reply.memory_hits[0].contains("Kahan"));
        assert!(reply.memory_hits[1].contains("[REDACTED]"));
        assert!(!reply.memory_hits[1].contains("s3cr3t"));
        assert_eq!(
            reply.concept_links,
            vec!["Kahan -> numerical drift (controls)", "NCC -> Soul (feeds)"]
        );
        assert_eq!(reply.reply_blake3.len(), 64);
        assert!(
            reply
                .reply_blake3
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        let mut requests = Vec::new();
        while let Ok(request) = rx.try_recv() {
            requests.push(request);
        }
        assert_eq!(requests.len(), 3);
        assert!(requests[0].starts_with("POST /api/chat/completions HTTP/1.1"));
        assert!(requests[0].contains("explain sovereign synthesis"));
        assert!(requests[0].contains("\"stream\":false"));
        assert!(requests[1].starts_with("GET /api/memory/search?query="));
        assert!(requests[1].contains("limit=6"));
        assert!(requests[2].starts_with("GET /api/connections?concept="));
    }

    #[test]
    fn external_backend_markers_are_not_epistemically_honest() {
        for source in [
            "nim-thinking-proxy",
            "ollama-local",
            "cloudflare-ai",
            "openai-compatible",
            "anthropic",
            "gpt-oss",
        ] {
            assert!(!is_sovereign_source(source), "source {source}");
        }
        for source in [
            "kre-v2-zero-llm",
            "konektika-native",
            "go",
            "dict",
            "offline",
            "airgap",
        ] {
            assert!(is_sovereign_source(source), "source {source}");
        }
    }

    #[test]
    fn sse_stream_reader_is_bounded_and_terminates_cleanly() {
        let port = spawn_mock_sse(&["{\"tick\":1}", "{\"tick\":2}", "{\"tick\":3}"], 600);
        let started = Instant::now();
        let sample = sample_sse_on_port(port, 16, 120).unwrap();
        let elapsed = started.elapsed();
        assert!(!sample.airgap_offline);
        assert!(sample.connected);
        assert_eq!(sample.events.len(), 3);
        assert!(sample.events[0].contains("tick"));
        assert!(sample.events[2].contains("tick"));
        assert_eq!(sample.sample_blake3.len(), 64);
        assert!(
            elapsed < Duration::from_millis(500),
            "bounded SSE read took {elapsed:?}"
        );
    }

    #[test]
    fn sse_limits_are_clamped_to_the_hard_budget() {
        assert_eq!(clamp_sse_limits(64, 5000), (16, 800));
        assert_eq!(clamp_sse_limits(0, 0), (1, 1));
        assert_eq!(clamp_sse_limits(5, 300), (5, 300));
    }

    #[test]
    fn oversized_response_body_is_capped() {
        let big = "x".repeat(64 * 1024);
        let body = format!("{{\"status\":\"ok\",\"blob\":\"{big}\"}}");
        let (port, _rx) = spawn_mock_http(&body);
        let health = probe_nlg_health_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(health.online);
        assert!(
            health.backends_excerpt.len() <= 515,
            "excerpt must be capped, got {} chars",
            health.backends_excerpt.len()
        );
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

    #[test]
    fn empty_prompt_is_rejected_before_any_socket() {
        let before = socket_attempts();
        for prompt in ["", "   ", "\t\n  \t"] {
            let err = synthesize_with_konektika_native(prompt, true).unwrap_err();
            assert_eq!(err.code, "INVALID_PROMPT");
        }
        assert_eq!(socket_attempts(), before);
    }

    #[test]
    fn down_local_service_is_offline_not_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let health = probe_nlg_health_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(!health.online);
        assert_eq!(health.backends_excerpt, OFFLINE_DETAIL);
        let governance = probe_governance_on_port(port, KONEKTIKA_HEALTH_TIMEOUT_MS).unwrap();
        assert!(!governance.online);
        assert_eq!(governance.raw_excerpt, OFFLINE_DETAIL);
        let reply = synthesize_native_on_port(port, "offline check").unwrap();
        assert_eq!(reply.synthesis_source, "offline");
        assert!(reply.epistemic_honest);
        assert!(reply.response_text.starts_with("OFFLINE:"));
        assert!(reply.memory_hits.is_empty());
        assert!(reply.concept_links.is_empty());
        let sample = sample_sse_on_port(port, 4, 200).unwrap();
        assert!(!sample.connected);
        assert!(sample.events.is_empty());
        assert_eq!(sample.sample_blake3.len(), 64);
    }

    fn http_response(status_line: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn sample_outcome_report() -> WitnessedOutcomeReport {
        WitnessedOutcomeReport {
            plan_blake3: "0123456789abcdef".repeat(4),
            reward: 0.75,
            query: "choose the verified next hop".to_string(),
            chosen: "loopback-witness".to_string(),
            actual_winner: "loopback-witness".to_string(),
        }
    }

    fn spawn_mock_outcome(
        status_line: &'static str,
        body: &'static str,
        max_connections: usize,
    ) -> (u16, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let payload = http_response(status_line, body);
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut served = 0usize;
            while served < max_connections && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let request = read_test_request(&mut stream);
                        let _ = tx.send(request);
                        let _ = stream.write_all(&payload);
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Write);
                        served += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, rx, handle)
    }

    fn spawn_silent_outcome_server(hold_ms: u64) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = read_test_request(&mut stream);
                        thread::sleep(Duration::from_millis(hold_ms));
                        let _ = stream.shutdown(Shutdown::Both);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn witnessed_outcome_airgap_default_is_deterministic_and_opens_zero_sockets() {
        let report = sample_outcome_report();
        let before = socket_attempts();
        let first = report_witnessed_embodiment_outcome(false, &report).unwrap();
        let second = report_witnessed_embodiment_outcome(false, &report).unwrap();
        assert_eq!(
            socket_attempts(),
            before,
            "air-gap witnessed outcome reporting must open zero sockets"
        );
        assert_eq!(first, second);
        assert!(first.airgap_offline);
        assert!(!first.delivered);
        assert_eq!(first.http_status, 0);
        assert_eq!(first.provenance, "witnessed");
        assert_eq!(first.source, "wright-kerneld");
        assert_eq!(first.plan_blake3, report.plan_blake3);
        assert_eq!(first.reward, report.reward);
        assert_eq!(first.query, report.query);
        assert_eq!(first.chosen, report.chosen);
        assert_eq!(first.actual_winner, report.actual_winner);
        assert_eq!(first.endpoint, WITNESSED_OUTCOME_AIRGAP_ENDPOINT);
        assert_eq!(first.latency_us, 0);
        assert_eq!(first.receipt_blake3.len(), 64);
        assert!(
            first
                .receipt_blake3
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(first.receipt_blake3, second.receipt_blake3);

        let mut other = report.clone();
        other.reward = -0.25;
        let third = report_witnessed_embodiment_outcome(false, &other).unwrap();
        assert_ne!(first.receipt_blake3, third.receipt_blake3);
    }

    #[test]
    fn witnessed_outcome_rejects_invalid_reports_before_any_socket() {
        let base = sample_outcome_report();
        let before = socket_attempts();
        let assert_invalid = |report: &WitnessedOutcomeReport| {
            for allow_loopback in [false, true] {
                let err = report_witnessed_embodiment_outcome(allow_loopback, report).unwrap_err();
                assert_eq!(err.code, WITNESSED_OUTCOME_INVALID_CODE, "{}", err.message);
            }
            assert_eq!(
                socket_attempts(),
                before,
                "invalid report must be rejected before any socket"
            );
        };

        let mut bad = base.clone();
        bad.plan_blake3 = "a".repeat(63);
        assert_invalid(&bad);
        bad.plan_blake3 = "a".repeat(65);
        assert_invalid(&bad);
        bad.plan_blake3 = "A".repeat(64);
        assert_invalid(&bad);
        bad.plan_blake3 = "g".repeat(64);
        assert_invalid(&bad);
        bad.plan_blake3 = "0".repeat(64);
        assert_invalid(&bad);

        for reward in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1.000_001,
            -1.000_001,
        ] {
            bad = base.clone();
            bad.reward = reward;
            assert_invalid(&bad);
        }

        bad = base.clone();
        bad.query = String::new();
        assert_invalid(&bad);
        bad.query = " \t\n ".to_string();
        assert_invalid(&bad);
        bad = base.clone();
        bad.chosen = "   ".to_string();
        assert_invalid(&bad);
        bad = base.clone();
        bad.actual_winner = String::new();
        assert_invalid(&bad);
        bad = base.clone();
        bad.query = "q".repeat(KONEKTIKA_MAX_REQUEST_BYTES);
        assert_invalid(&bad);

        for reward in [-1.0, 0.0, 1.0] {
            let mut ok = base.clone();
            ok.reward = reward;
            let receipt = report_witnessed_embodiment_outcome(false, &ok).unwrap();
            assert_eq!(receipt.reward, reward);
            assert!(receipt.airgap_offline);
        }
        assert_eq!(socket_attempts(), before);
    }

    #[test]
    fn witnessed_outcome_blocks_nim_honeypots_and_non_loopback_before_any_socket() {
        let report = sample_outcome_report();
        let before = socket_attempts();
        let mut blocked_ports: Vec<u16> = vec![KONEKTIKA_BLOCKED_NIM_PORT];
        blocked_ports.extend_from_slice(&OSS_HONEYPOT_PORTS);
        for port in blocked_ports {
            let err = report_witnessed_embodiment_outcome_on_endpoints(
                true,
                &report,
                &[(port, WITNESSED_OUTCOME_ROUTE)],
            )
            .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED", "port {port}");
            assert!(
                err.message.contains("NIM") || err.message.contains("honeypot"),
                "port {port}: {}",
                err.message
            );
        }
        // A denied fallback endpoint must fail before the primary endpoint opens any socket.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = report_witnessed_embodiment_outcome_on_endpoints(
            true,
            &report,
            &[
                (mock_port, WITNESSED_OUTCOME_ROUTE),
                (
                    KONEKTIKA_BLOCKED_NIM_PORT,
                    WITNESSED_OUTCOME_FALLBACK_ROUTE,
                ),
            ],
        )
        .unwrap_err();
        assert_eq!(err.code, "POLICY_BLOCKED");
        assert!(err.message.contains("NIM"));
        for host in ["localhost", "0.0.0.0", "192.168.1.10", "::1"] {
            let err = http_exchange(
                host,
                KONEKTIKA_COGNITIVE_PORT,
                "POST",
                WITNESSED_OUTCOME_ROUTE,
                Some("{}"),
                Duration::from_millis(50),
            )
            .unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED", "host {host}");
        }
        assert_eq!(
            socket_attempts(),
            before,
            "denylist and non-loopback rejections must happen before any socket attempt"
        );
    }

    #[test]
    fn witnessed_outcome_posts_loopback_json_and_parses_receipt() {
        let report = sample_outcome_report();
        let response_body = "{\"status\":\"accepted\",\"receipt_id\":\"outc_witness_0001\",\"token\":\"s3cr3t-witness\",\"provenance\":\"witnessed\"}";
        let (port, rx, handle) = spawn_mock_outcome("200 OK", response_body, 1);
        let receipt = report_witnessed_embodiment_outcome_on_endpoints(
            true,
            &report,
            &[(port, WITNESSED_OUTCOME_ROUTE)],
        )
        .unwrap();
        assert!(!receipt.airgap_offline);
        assert!(receipt.delivered);
        assert_eq!(receipt.http_status, 200);
        assert_eq!(receipt.provenance, "witnessed");
        assert_eq!(receipt.source, "wright-kerneld");
        assert_eq!(receipt.plan_blake3, report.plan_blake3);
        assert_eq!(receipt.reward, report.reward);
        assert_eq!(receipt.query, report.query);
        assert_eq!(receipt.chosen, report.chosen);
        assert_eq!(receipt.actual_winner, report.actual_winner);
        assert_eq!(
            receipt.endpoint,
            format!("127.0.0.1:{port}{WITNESSED_OUTCOME_ROUTE}")
        );
        assert_eq!(receipt.remote_receipt_id, "outc_witness_0001");
        assert!(receipt.response_excerpt.contains("accepted"));
        assert!(receipt.response_excerpt.contains("[REDACTED]"));
        assert!(!receipt.response_excerpt.contains("s3cr3t"));
        assert_eq!(receipt.receipt_blake3.len(), 64);
        assert!(
            receipt
                .receipt_blake3
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        let request = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        handle.join().unwrap();
        assert!(request.starts_with("POST /api/outcomes/witnessed HTTP/1.1"));
        assert!(request.contains(&format!("Host: 127.0.0.1:{port}")));
        assert!(request.contains("Content-Type: application/json"));
        assert!(request.contains(&format!("\"blake3_receipt\":\"{}\"", report.plan_blake3)));
        assert!(request.contains("\"reward\":0.75"));
        assert!(request.contains("\"query\":\"choose the verified next hop\""));
        assert!(request.contains("\"chosen\":\"loopback-witness\""));
        assert!(request.contains("\"actual_winner\":\"loopback-witness\""));
        assert!(request.contains("\"provenance\":\"witnessed\""));
        assert!(request.contains("\"source\":\"wright-kerneld\""));
    }

    #[test]
    fn witnessed_outcome_falls_back_once_to_kre_route() {
        let report = sample_outcome_report();
        let (primary_port, primary_rx, primary_handle) =
            spawn_mock_outcome("503 Service Unavailable", "{\"error\":\"busy\"}", 1);
        let (fallback_port, fallback_rx, fallback_handle) = spawn_mock_outcome(
            "201 Created",
            "{\"status\":\"ok\",\"receipt_id\":\"outc_fallback_0001\"}",
            1,
        );
        let receipt = report_witnessed_embodiment_outcome_on_endpoints(
            true,
            &report,
            &[
                (primary_port, WITNESSED_OUTCOME_ROUTE),
                (fallback_port, WITNESSED_OUTCOME_FALLBACK_ROUTE),
            ],
        )
        .unwrap();
        assert!(receipt.delivered);
        assert!(!receipt.airgap_offline);
        assert_eq!(receipt.http_status, 201);
        assert_eq!(receipt.remote_receipt_id, "outc_fallback_0001");
        assert_eq!(
            receipt.endpoint,
            format!("127.0.0.1:{fallback_port}{WITNESSED_OUTCOME_FALLBACK_ROUTE}")
        );
        let primary_request = primary_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let fallback_request = fallback_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        primary_handle.join().unwrap();
        fallback_handle.join().unwrap();
        assert!(primary_request.starts_with("POST /api/outcomes/witnessed HTTP/1.1"));
        assert!(fallback_request.starts_with("POST /v1/outcomes/witnessed HTTP/1.1"));
    }

    #[test]
    fn witnessed_outcome_http_error_and_timeout_fail_closed() {
        let report = sample_outcome_report();
        let (error_port, _error_rx, error_handle) =
            spawn_mock_outcome("500 Internal Server Error", "{\"error\":\"boom\"}", 1);
        let err = report_witnessed_embodiment_outcome_on_endpoints(
            true,
            &report,
            &[(error_port, WITNESSED_OUTCOME_ROUTE)],
        )
        .unwrap_err();
        assert_eq!(err.code, "HTTP_ERROR");
        assert!(err.message.contains("HTTP 500"), "{}", err.message);
        error_handle.join().unwrap();

        let (slow_port, slow_handle) = spawn_silent_outcome_server(900);
        let started = Instant::now();
        let err = report_witnessed_embodiment_outcome_on_endpoints(
            true,
            &report,
            &[(slow_port, WITNESSED_OUTCOME_ROUTE)],
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.code, "DELIVERY_FAILED");
        assert!(
            err.message.contains("read timeout") || err.message.contains("no HTTP response"),
            "{}",
            err.message
        );
        assert!(
            elapsed >= Duration::from_millis(400) && elapsed < Duration::from_millis(1500),
            "bounded timeout elapsed {elapsed:?}"
        );
        slow_handle.join().unwrap();
    }
}
