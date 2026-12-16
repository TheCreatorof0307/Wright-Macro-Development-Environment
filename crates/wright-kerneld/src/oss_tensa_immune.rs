//! Unified TENSA / NII / Decoy / Countersign Immune Posture Snapshot (OSS Immune).
//!
//! Strictly read-only, air-gap-respecting aggregation of the four local immune telemetry
//! surfaces that already exist on PolyARCH:
//!
//! | Source | Location | Access |
//! |---|---|---|
//! | TENSA daemon posture | `/dev/shm/tensa-status.json` | bounded read, `<= 64 KiB` |
//! | Countersign evidence chain | `~/.qwen/countersign.db` | SQLite `READ_ONLY | NO_MUTEX` |
//! | Decoy honeypot alerts | `/home/kira0/decoy_layer/logs/decoy_alerts.jsonl` | bounded tail read, `<= 64 KiB` |
//! | NII alerts and SSE | `127.0.0.1:9000` | bounded loopback GET, `<= 1200 ms`, `<= 8` SSE frames |
//!
//! Hard security invariants:
//!
//! 1. Read-only: this module never writes any TENSA, NII, Decoy or Countersign file. It never
//!    speaks to a control socket, so the mutating verbs `mt-unblock` and `mt-unquarantine` are
//!    unreachable by construction, and it never reads a credential store (`.tensa_env`).
//! 2. Honeypot denylist: the `tensa-decoy.service` loopback ports `2222`, `3307`, `5433` and
//!    `6380` are permanently hard-blocked before any socket is created.
//! 3. Air-gap default: with `allow_loopback_nii == false` zero sockets are opened, while the
//!    local read-only files are still sampled safely.
//! 4. Bounded I/O: every file read is capped, every network read is capped and deadline
//!    bound, and the SSE socket is closed immediately after at most eight data frames.
//! 5. Degradation, never failure: an absent, unreadable or malformed source yields
//!    `available: false` in its sub-summary; capture never panics.
//!
//! Live schema notes (verified on PolyARCH 2026-12-15):
//!
//! - `/dev/shm/tensa-status.json` is an object with `seq_no`, `collated_at_ns`,
//!   `daemon_uptime_secs`, `monitors.<id>.{status, payload, ...}`, `overall_health`,
//!   `wal_seq_high`, `wal_chain_tail_hex`, `daemon_rss_mb` and `daemon_cpu_pct`. Immune
//!   findings live at `monitors.immune.payload.findings[]` with
//!   `{adaptive, failed_logins, severity, type}`.
//! - `~/.qwen/countersign.db` has one table `entries(id, kind, claimant, statement,
//!   claim_hash, verdict, reason, ts, prev_hash, entry_hash)` with `kind` in
//!   `{claim, verdict}`.
//! - The decoy alert JSONL is written by the honeypot and is therefore attacker-influenced;
//!   retained lines are summarized from whitelisted scalar fields and every fallback text is
//!   sanitized and secret-redacted.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Live TENSA daemon status snapshot (rewritten atomically every 100 ms by `tensa-s`).
pub const TENSA_SHM_STATUS_PATH: &str = "/dev/shm/tensa-status.json";

/// Live decoy honeypot alert stream.
pub const DECOY_ALERTS_JSONL_PATH: &str = "/home/kira0/decoy_layer/logs/decoy_alerts.jsonl";

/// NII orchestrator REST and SSE loopback port.
pub const NII_ORCHESTRATOR_PORT: u16 = 9000;

/// `tensa-decoy.service` honeypot ports that must never be contacted.
pub const OSS_IMMUNE_HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];

/// Hard upper bound on bytes read from the TENSA status snapshot.
pub const TENSA_SHM_MAX_BYTES: usize = 64 * 1024;

/// Hard upper bound on bytes tail-read from the decoy alert stream.
pub const DECOY_JSONL_MAX_BYTES: usize = 64 * 1024;

/// Number of most recent decoy alert lines retained in a summary.
pub const DECOY_RECENT_LINES: usize = 10;

/// Hard wall-clock deadline shared by the NII alert and SSE exchanges.
pub const NII_SAMPLE_DEADLINE_MS: u64 = 1200;

/// Hard upper bound on SSE data frames consumed from the NII stream.
pub const NII_MAX_SSE_FRAMES: usize = 8;

/// Hard upper bound on bytes read from the NII SSE exchange.
pub const NII_SSE_MAX_BYTES: usize = 16 * 1024;

/// Hard upper bound on bytes read from the NII alert counter endpoint.
pub const NII_ALERTS_MAX_BYTES: usize = 8 * 1024;

/// Minimum finding severity that counts as an active campaign.
const CAMPAIGN_MIN_SEVERITY: u64 = 6;

/// Characters of the latest countersign entry hash retained in the summary.
const COUNTERSIGN_HASH_PREFIX_LEN: usize = 16;

/// Maximum JSON nesting accepted by the bounded parser.
const JSON_MAX_DEPTH: usize = 32;

/// Maximum characters of the TENSA raw snapshot retained.
const TENSA_RAW_EXCERPT_CHARS: usize = 512;

/// Domain separator for the deterministic unified immune digest.
const IMMUNE_DIGEST_DOMAIN: &[u8] = b"wright-oss-tensa-immune-v1\n";

/// Bounded, read-only posture extracted from `/dev/shm/tensa-status.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TensaShmPosture {
    /// True only when the snapshot was read and parsed.
    pub available: bool,
    /// `overall_health` (`Ok`, `Warning`, `Critical`, ...) or a degradation marker.
    pub status: String,
    /// Monitors whose last reported status is `Ok`.
    pub monitors_active: u32,
    /// Maximum severity across `monitors.immune.payload.findings[]`.
    pub peak_severity: u32,
    /// Distinct immune finding types at or above the campaign severity floor.
    pub active_campaigns: u32,
    /// Sum of `failed_logins` across immune findings.
    pub campaign_events_total: u64,
    /// Blocked latch count when the daemon exports it (absent today, then 0).
    pub blocked_count: u64,
    /// Quarantine latch count when the daemon exports it (absent today, then 0).
    pub quarantined_count: u64,
    /// Sanitized and redacted leading excerpt of the raw snapshot.
    pub raw_excerpt: String,
}

/// Read-only summary of the `entries` table in `~/.qwen/countersign.db`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountersignChainSummary {
    /// True only when the database was opened read-only and queried successfully.
    pub available: bool,
    /// Total rows in `entries`.
    pub total_entries: u64,
    /// Rows with `kind = 'claim'`.
    pub claims_count: u64,
    /// Rows with `kind = 'verdict'`.
    pub verdicts_count: u64,
    /// First 16 hex characters of the newest `entry_hash`.
    pub latest_hash_prefix: String,
}

/// Bounded tail summary of the decoy honeypot alert stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyAlertSummary {
    /// True only when the alert file was opened and read.
    pub available: bool,
    /// Alert lines observed inside the bounded tail window.
    pub alert_count: u64,
    /// Lines classified `HIGH` or `CRITICAL` inside the bounded tail window.
    pub high_or_critical: u64,
    /// Up to the last ten alert lines, sanitized and redacted.
    pub recent_lines: Vec<String>,
}

/// One bounded NII sample: alert counter plus up to eight SSE data frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NiiSseLiveSample {
    /// True when loopback sampling was not permitted, so zero sockets were opened.
    pub airgap_offline: bool,
    /// True when at least one bounded loopback exchange reached the orchestrator.
    pub online: bool,
    /// `active_high_critical` from `GET /api/v1/alerts`.
    pub active_high_critical: u64,
    /// Sanitized event summaries from up to eight SSE frames.
    pub recent_events: Vec<String>,
}

/// Unified immune posture across TENSA, Countersign, Decoy and NII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedImmuneSnapshot {
    /// One of `NOMINAL`, `GUARDED`, `ELEVATED`, `CRITICAL`.
    pub posture_level: String,
    /// TENSA shared-memory status posture.
    pub tensa_shm: TensaShmPosture,
    /// Countersign evidence chain summary.
    pub countersign: CountersignChainSummary,
    /// Decoy honeypot alert summary.
    pub decoy: DecoyAlertSummary,
    /// Bounded NII live sample.
    pub nii: NiiSseLiveSample,
    /// Deterministic BLAKE3 digest over every structured field (volatile fields excluded).
    pub immune_blake3: String,
    /// Wall-clock capture time in Unix epoch milliseconds.
    pub captured_epoch_ms: u64,
}

// ---------------------------------------------------------------------------
// Default paths
// ---------------------------------------------------------------------------

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

/// Default countersign evidence database path (`$HOME/.qwen/countersign.db`).
pub fn default_countersign_db_path() -> Option<PathBuf> {
    home_dir().map(|home| home.join(".qwen").join("countersign.db"))
}

// ---------------------------------------------------------------------------
// Bounded text sanitization and redaction
// ---------------------------------------------------------------------------

const SECRET_MARKERS: [&str; 6] = [
    "token",
    "secret",
    "password",
    "key",
    "authorization",
    "cookie",
];

fn cap_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

/// Strips control characters, normalizes whitespace and keeps printable UTF-8.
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

/// Redacts values of `token`, `secret`, `password`, `key`, `authorization` and `cookie`
/// pairs (`key: value`, `key=value`, `"key":"value"`) with `[REDACTED]`.
fn redact_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for marker in SECRET_MARKERS {
        let mut search = 0usize;
        while let Some(relative) = lower[search..].find(marker) {
            let start = search + relative;
            let end = start + marker.len();
            search = end;
            if !input.is_char_boundary(start) || !input.is_char_boundary(end) {
                continue;
            }
            if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
                continue;
            }
            if end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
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
            let Some(separator) = separator else {
                continue;
            };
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
// Minimal bounded JSON reader (std only, no external crates)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .rev()
                .find(|(entry_key, _)| entry_key == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(raw) => {
                let digits: String = raw.chars().take_while(char::is_ascii_digit).collect();
                if digits.is_empty() {
                    None
                } else {
                    digits.parse().ok()
                }
            }
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    text: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(byte) = self.text.get(self.pos) {
            if byte.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(literal.len())?;
        if self.text.get(self.pos..end)? != literal {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        self.skip_ws();
        let byte = *self.text.get(self.pos)?;
        match byte {
            b'n' => {
                self.expect_literal(b"null")?;
                Some(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Some(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Some(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.text.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.text.get(self.pos)?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    let escape = *self.text.get(self.pos + 1)?;
                    self.pos += 2;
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
                            let hex_end = self.pos.checked_add(4)?;
                            let hex = self.text.get(self.pos..hex_end)?;
                            let hex = std::str::from_utf8(hex).ok()?;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                            self.pos = hex_end;
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => {
                    let (ch, width) = decode_utf8_char(self.text.get(self.pos..)?)?;
                    out.push(ch);
                    self.pos += width;
                }
            }
        }
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        while let Some(byte) = self.text.get(self.pos) {
            if byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        std::str::from_utf8(self.text.get(start..self.pos)?)
            .ok()
            .map(str::to_string)
    }

    fn parse_array(&mut self) -> Option<JsonValue> {
        if self.depth >= JSON_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.text.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.text.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(JsonValue::Array(items))
    }

    fn parse_object(&mut self) -> Option<JsonValue> {
        if self.depth >= JSON_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.text.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.text.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.text.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(JsonValue::Object(entries))
    }
}

fn decode_utf8_char(bytes: &[u8]) -> Option<(char, usize)> {
    let first = *bytes.first()?;
    let width = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let slice = bytes.get(..width)?;
    let text = std::str::from_utf8(slice).ok()?;
    let ch = text.chars().next()?;
    Some((ch, width))
}

fn parse_json(text: &str) -> Option<JsonValue> {
    let mut parser = JsonParser {
        text: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.text.len() {
        return None;
    }
    Some(value)
}

// ---------------------------------------------------------------------------
// Bounded file readers
// ---------------------------------------------------------------------------

fn read_text_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let file = File::open(path)?;
    let mut limited = file.take(u64::try_from(max_bytes).unwrap_or(u64::MAX));
    let mut buffer = Vec::new();
    limited.read_to_end(&mut buffer)?;
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

fn read_tail_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut file = File::open(path)?;
    let start = meta.len().saturating_sub(cap);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut limited = file.take(cap);
    let mut buffer = Vec::new();
    limited.read_to_end(&mut buffer)?;
    if start > 0 {
        match buffer.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                buffer.drain(..=index);
            }
            None => buffer.clear(),
        }
    }
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

// ---------------------------------------------------------------------------
// TENSA shared-memory posture
// ---------------------------------------------------------------------------

fn nested_counter(root: &JsonValue, keys: &[&str]) -> u64 {
    for key in keys {
        if let Some(value) = root.get(key).and_then(JsonValue::as_u64) {
            return value;
        }
    }
    for container in ["monster", "monster_terminator", "mt"] {
        if let Some(object) = root.get(container) {
            for key in keys {
                if let Some(value) = object.get(key).and_then(JsonValue::as_u64) {
                    return value;
                }
            }
        }
    }
    0
}

/// Reads and parses the TENSA daemon status snapshot with a hard byte bound.
///
/// Missing or unreadable paths return `available: false` with status `UNAVAILABLE`;
/// malformed content returns `available: false` with status `UNPARSEABLE`. No error path
/// panics.
pub fn read_tensa_shm_status(path: &Path) -> TensaShmPosture {
    let mut posture = TensaShmPosture {
        available: false,
        status: "UNAVAILABLE".to_string(),
        monitors_active: 0,
        peak_severity: 0,
        active_campaigns: 0,
        campaign_events_total: 0,
        blocked_count: 0,
        quarantined_count: 0,
        raw_excerpt: String::new(),
    };
    let Ok(text) = read_text_bounded(path, TENSA_SHM_MAX_BYTES) else {
        return posture;
    };
    posture.raw_excerpt = clean_excerpt(&text, TENSA_RAW_EXCERPT_CHARS);
    let Some(root) = parse_json(&text) else {
        posture.status = "UNPARSEABLE".to_string();
        return posture;
    };
    posture.available = true;
    posture.status = root
        .get("overall_health")
        .and_then(JsonValue::as_str)
        .map(|value| clean_excerpt(value, 64))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    if let Some(monitors) = root.get("monitors").and_then(JsonValue::as_object) {
        let mut active = 0u32;
        for (_, monitor) in monitors {
            if monitor.get("status").and_then(JsonValue::as_str) == Some("Ok") {
                active = active.saturating_add(1);
            }
        }
        posture.monitors_active = active;
    }
    if let Some(immune_payload) = root
        .get("monitors")
        .and_then(|monitors| monitors.get("immune"))
        .and_then(|immune| immune.get("payload"))
        && let Some(findings) = immune_payload.get("findings").and_then(JsonValue::as_array)
    {
        let mut peak = 0u64;
        let mut campaign_events = 0u64;
        let mut campaign_types: Vec<String> = Vec::new();
        for finding in findings {
            let severity = finding
                .get("severity")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            peak = peak.max(severity);
            campaign_events = campaign_events.saturating_add(
                finding
                    .get("failed_logins")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0),
            );
            if severity >= CAMPAIGN_MIN_SEVERITY {
                let kind = finding
                    .get("type")
                    .and_then(JsonValue::as_str)
                    .map(|value| clean_excerpt(value, 48))
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                if !campaign_types.contains(&kind) {
                    campaign_types.push(kind);
                }
            }
        }
        posture.peak_severity = u32::try_from(peak).unwrap_or(u32::MAX);
        posture.campaign_events_total = campaign_events;
        posture.active_campaigns = u32::try_from(campaign_types.len()).unwrap_or(u32::MAX);
    }
    posture.blocked_count = nested_counter(&root, &["blocked_count", "blocked"]);
    posture.quarantined_count = nested_counter(&root, &["quarantined_count", "quarantined"]);
    posture
}

// ---------------------------------------------------------------------------
// Countersign evidence chain (read-only SQLite)
// ---------------------------------------------------------------------------

fn sanitize_hash_prefix(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_hexdigit)
        .take(COUNTERSIGN_HASH_PREFIX_LEN)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Opens the countersign evidence database strictly read-only and summarizes its chain.
///
/// The handle uses `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`, so the file can never be
/// created, written or locked for mutation by this module. A missing file, missing table or
/// schema drift degrades to `available: false` with zeroed fields.
pub fn read_countersign_chain(db_path: &Path) -> CountersignChainSummary {
    let mut summary = CountersignChainSummary {
        available: false,
        total_entries: 0,
        claims_count: 0,
        verdicts_count: 0,
        latest_hash_prefix: String::new(),
    };
    if db_path.as_os_str().is_empty() {
        return summary;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db_path, flags) else {
        return summary;
    };
    let _ = conn.busy_timeout(Duration::from_millis(250));
    let Ok(entries_table) = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'entries'",
        [],
        |row| row.get::<_, i64>(0),
    ) else {
        return summary;
    };
    if entries_table <= 0 {
        return summary;
    }
    let Ok(total) = conn.query_row("SELECT COUNT(*) FROM entries", [], |row| {
        row.get::<_, i64>(0)
    }) else {
        return summary;
    };
    let Ok(claims) = conn.query_row(
        "SELECT COUNT(*) FROM entries WHERE kind = 'claim'",
        [],
        |row| row.get::<_, i64>(0),
    ) else {
        return summary;
    };
    let Ok(verdicts) = conn.query_row(
        "SELECT COUNT(*) FROM entries WHERE kind = 'verdict'",
        [],
        |row| row.get::<_, i64>(0),
    ) else {
        return summary;
    };
    let latest_hash = conn
        .query_row(
            "SELECT entry_hash FROM entries WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten();
    summary.available = true;
    summary.total_entries = u64::try_from(total).unwrap_or(0);
    summary.claims_count = u64::try_from(claims).unwrap_or(0);
    summary.verdicts_count = u64::try_from(verdicts).unwrap_or(0);
    summary.latest_hash_prefix = latest_hash
        .as_deref()
        .map(sanitize_hash_prefix)
        .unwrap_or_default();
    summary
}

// ---------------------------------------------------------------------------
// Decoy honeypot alert stream
// ---------------------------------------------------------------------------

fn decoy_line_is_high_or_critical(line: &str) -> bool {
    if let Some(value) = parse_json(line) {
        match value.get("severity") {
            Some(JsonValue::Str(severity)) => {
                let upper = severity.trim().to_ascii_uppercase();
                return upper == "HIGH" || upper == "CRITICAL";
            }
            Some(JsonValue::Number(raw)) => {
                return raw
                    .parse::<u64>()
                    .map(|severity| severity >= 7)
                    .unwrap_or(false);
            }
            _ => {}
        }
    }
    let upper = line.to_ascii_uppercase();
    upper
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| token == "HIGH" || token == "CRITICAL")
}

fn summarize_decoy_line(line: &str) -> String {
    if let Some(value) = parse_json(line) {
        let mut parts: Vec<String> = Vec::new();
        for key in [
            "timestamp",
            "service",
            "event_type",
            "severity",
            "source_ip",
        ] {
            if let Some(raw) = value.get(key).and_then(JsonValue::as_str) {
                let clean = clean_excerpt(raw, 48);
                if !clean.is_empty() {
                    parts.push(format!("{key}={clean}"));
                }
            }
        }
        if !parts.is_empty() {
            return cap_chars(&parts.join(" "), 200);
        }
    }
    clean_excerpt(line, 160)
}

/// Tail-reads the decoy alert JSONL with a hard byte bound and summarizes it.
///
/// The file is attacker-influenced honeypot output: retained lines are reconstructed from
/// whitelisted scalar fields when the line is valid JSON, and otherwise sanitized plus
/// secret-redacted. A missing file degrades to `available: false`.
pub fn read_decoy_alerts(path: &Path) -> DecoyAlertSummary {
    let mut summary = DecoyAlertSummary {
        available: false,
        alert_count: 0,
        high_or_critical: 0,
        recent_lines: Vec::new(),
    };
    let Ok(tail) = read_tail_bounded(path, DECOY_JSONL_MAX_BYTES) else {
        return summary;
    };
    summary.available = true;
    let lines: Vec<&str> = tail
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    summary.alert_count = u64::try_from(lines.len()).unwrap_or(u64::MAX);
    for line in &lines {
        if decoy_line_is_high_or_critical(line) {
            summary.high_or_critical = summary.high_or_critical.saturating_add(1);
        }
    }
    for line in lines.iter().rev().take(DECOY_RECENT_LINES).rev().copied() {
        summary.recent_lines.push(summarize_decoy_line(line));
    }
    summary
}

// ---------------------------------------------------------------------------
// NII bounded loopback HTTP + SSE
// ---------------------------------------------------------------------------

#[cfg(test)]
std::thread_local! {
    static NII_SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static NII_SSE_FRAMES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_nii_socket_attempt() {
    NII_SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get().saturating_add(1)));
}

#[cfg(not(test))]
fn record_nii_socket_attempt() {}

#[cfg(test)]
fn record_nii_sse_frame() {
    NII_SSE_FRAMES_READ.with(|cell| cell.set(cell.get().saturating_add(1)));
}

#[cfg(not(test))]
fn record_nii_sse_frame() {}

#[cfg(test)]
fn nii_socket_attempts() -> u64 {
    NII_SOCKET_ATTEMPTS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn nii_sse_frames_read() -> u64 {
    NII_SSE_FRAMES_READ.with(std::cell::Cell::get)
}

fn parse_http_status_code(response: &[u8]) -> Option<u16> {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(response.len());
    let line = std::str::from_utf8(response.get(..line_end)?).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// One bounded loopback GET returning the 2xx body, or `None` on any offline outcome.
///
/// The caller owns the absolute deadline; every read re-arms the socket timeout with only
/// the remaining wall-clock budget so a slow peer cannot extend the exchange.
fn bounded_loopback_get(
    port: u16,
    path: &str,
    max_bytes: usize,
    deadline: Instant,
) -> Option<String> {
    let remaining = deadline.checked_duration_since(Instant::now())?;
    if remaining.is_zero() {
        return None;
    }
    record_nii_socket_attempt();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = TcpStream::connect_timeout(&addr, remaining).ok()?;
    let _ = stream.set_nodelay(true);
    let remaining = deadline.checked_duration_since(Instant::now())?;
    if remaining.is_zero() {
        return None;
    }
    stream.set_read_timeout(Some(remaining)).ok()?;
    stream.set_write_timeout(Some(remaining)).ok()?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: wright-oss-tensa-immune/1.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    let mut limited = stream.take(u64::try_from(max_bytes).unwrap_or(u64::MAX));
    let mut chunk = [0u8; 512];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = limited.get_ref().set_read_timeout(Some(remaining));
        match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&chunk[..n]);
                if response.len() >= max_bytes {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let status = parse_http_status_code(&response)?;
    if !(200..300).contains(&status) {
        return None;
    }
    let text = String::from_utf8_lossy(&response).into_owned();
    Some(
        text.split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or_default(),
    )
}

fn collect_sse_events(data: &str, out: &mut Vec<String>) {
    if out.len() >= NII_MAX_SSE_FRAMES {
        return;
    }
    let Some(root) = parse_json(data) else {
        return;
    };
    if let Some(events) = root.get("events").and_then(JsonValue::as_array) {
        for event in events {
            if out.len() >= NII_MAX_SSE_FRAMES {
                return;
            }
            let mut parts: Vec<String> = Vec::new();
            for key in ["source", "event_type", "severity", "topic", "event_id"] {
                if let Some(raw) = event.get(key).and_then(JsonValue::as_str) {
                    let clean = clean_excerpt(raw, 48);
                    if !clean.is_empty() {
                        parts.push(format!("{key}={clean}"));
                    }
                }
            }
            if !parts.is_empty() {
                let line = cap_chars(&parts.join(" "), 200);
                if !out.contains(&line) {
                    out.push(line);
                }
            }
        }
    } else if let Some(active) = root.get("active_alerts").and_then(JsonValue::as_u64) {
        let line = format!("frame active_alerts={active}");
        if !out.contains(&line) {
            out.push(line);
        }
    }
}

/// Consumes the NII SSE stream until eight data frames, the byte cap or the deadline.
///
/// Returns `(frames_read, event_summaries, connected)`. The socket is dropped (closed)
/// immediately on return; the stream is never polled and no reconnect is attempted.
fn read_nii_sse_bounded(port: u16, deadline: Instant) -> (u64, Vec<String>, bool) {
    let mut frames_read = 0u64;
    let mut events: Vec<String> = Vec::new();
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return (frames_read, events, false);
    };
    if remaining.is_zero() {
        return (frames_read, events, false);
    }
    record_nii_socket_attempt();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, remaining) else {
        return (frames_read, events, false);
    };
    let _ = stream.set_nodelay(true);
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return (frames_read, events, true);
    };
    if remaining.is_zero()
        || stream.set_read_timeout(Some(remaining)).is_err()
        || stream.set_write_timeout(Some(remaining)).is_err()
    {
        return (frames_read, events, true);
    }
    let request = format!(
        "GET /api/v1/events/stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: wright-oss-tensa-immune/1.0\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return (frames_read, events, true);
    }

    let mut limited = stream.take(u64::try_from(NII_SSE_MAX_BYTES).unwrap_or(u64::MAX));
    let mut line_buffer: Vec<u8> = Vec::with_capacity(256);
    let mut data_lines: Vec<String> = Vec::new();
    let mut chunk = [0u8; 512];
    'read: loop {
        if frames_read >= NII_MAX_SSE_FRAMES as u64 {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = limited.get_ref().set_read_timeout(Some(remaining));
        match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &byte in &chunk[..n] {
                    if byte == b'\n' {
                        let mut line = std::mem::take(&mut line_buffer);
                        if line.last() == Some(&b'\r') {
                            line.pop();
                        }
                        if line.is_empty() {
                            if !data_lines.is_empty() {
                                frames_read = frames_read.saturating_add(1);
                                record_nii_sse_frame();
                                let joined = data_lines.join("\n");
                                data_lines.clear();
                                collect_sse_events(&joined, &mut events);
                                if frames_read >= NII_MAX_SSE_FRAMES as u64 {
                                    break 'read;
                                }
                            }
                        } else if let Some(rest) = line.strip_prefix(&b"data:"[..]) {
                            let text = String::from_utf8_lossy(rest);
                            let mut payload: String = text.chars().take(4096).collect();
                            if payload.starts_with(' ') {
                                payload.remove(0);
                            }
                            data_lines.push(payload);
                        }
                    } else if line_buffer.len() < 4096 {
                        line_buffer.push(byte);
                    }
                }
                if limited.limit() == 0 {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    drop(limited);
    (frames_read, events, true)
}

/// Samples NII alerts and the SSE stream over loopback, or nothing when air-gapped.
///
/// With `allow_loopback_nii == false` zero sockets are opened. Honeypot ports are rejected
/// before any socket is created. Both exchanges share one 1200 ms deadline and the SSE side
/// stops after eight data frames.
pub fn sample_nii_sse(allow_loopback_nii: bool, nii_port: u16) -> NiiSseLiveSample {
    let mut sample = NiiSseLiveSample {
        airgap_offline: !allow_loopback_nii,
        online: false,
        active_high_critical: 0,
        recent_events: Vec::new(),
    };
    if !allow_loopback_nii || OSS_IMMUNE_HONEYPOT_PORTS.contains(&nii_port) {
        return sample;
    }
    let Some(deadline) = Instant::now().checked_add(Duration::from_millis(NII_SAMPLE_DEADLINE_MS))
    else {
        return sample;
    };
    if let Some(body) =
        bounded_loopback_get(nii_port, "/api/v1/alerts", NII_ALERTS_MAX_BYTES, deadline)
    {
        sample.online = true;
        sample.active_high_critical = parse_json(&body)
            .and_then(|value| {
                value
                    .get("active_high_critical")
                    .and_then(JsonValue::as_u64)
            })
            .unwrap_or(0);
    }
    let (frames, events, connected) = read_nii_sse_bounded(nii_port, deadline);
    if connected || frames > 0 {
        sample.online = true;
    }
    sample.recent_events = events;
    sample
}

// ---------------------------------------------------------------------------
// Unified snapshot
// ---------------------------------------------------------------------------

fn bool_flag(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

fn push_digest_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

fn derive_posture_level(
    tensa: &TensaShmPosture,
    countersign: &CountersignChainSummary,
    decoy: &DecoyAlertSummary,
    nii: &NiiSseLiveSample,
) -> String {
    let tensa_status = tensa.status.to_ascii_uppercase();
    let critical = tensa.peak_severity >= 9
        || decoy.high_or_critical > 0
        || nii.active_high_critical > 0
        || tensa_status == "CRITICAL"
        || tensa_status == "DOWN";
    if critical {
        return "CRITICAL".to_string();
    }
    let elevated = u64::from(tensa.peak_severity) >= CAMPAIGN_MIN_SEVERITY
        || decoy.alert_count > 0
        || tensa_status == "WARNING"
        || tensa_status == "DEGRADED";
    if elevated {
        return "ELEVATED".to_string();
    }
    if !tensa.available || !countersign.available || !decoy.available {
        return "GUARDED".to_string();
    }
    "NOMINAL".to_string()
}

/// Deterministic digest over every structured field. `raw_excerpt`, `captured_epoch_ms` and
/// transport-only details are deliberately excluded so identical observations collide
/// exactly while volatile timestamps do not perturb the digest.
fn compute_immune_blake3(
    posture: &str,
    tensa: &TensaShmPosture,
    countersign: &CountersignChainSummary,
    decoy: &DecoyAlertSummary,
    nii: &NiiSseLiveSample,
) -> String {
    let mut frame = Vec::with_capacity(1024);
    frame.extend_from_slice(IMMUNE_DIGEST_DOMAIN);
    push_digest_field(&mut frame, "posture", posture);
    push_digest_field(&mut frame, "tensa_available", bool_flag(tensa.available));
    push_digest_field(&mut frame, "tensa_status", &tensa.status);
    push_digest_field(
        &mut frame,
        "tensa_monitors_active",
        &tensa.monitors_active.to_string(),
    );
    push_digest_field(
        &mut frame,
        "tensa_peak_severity",
        &tensa.peak_severity.to_string(),
    );
    push_digest_field(
        &mut frame,
        "tensa_active_campaigns",
        &tensa.active_campaigns.to_string(),
    );
    push_digest_field(
        &mut frame,
        "tensa_campaign_events_total",
        &tensa.campaign_events_total.to_string(),
    );
    push_digest_field(
        &mut frame,
        "tensa_blocked",
        &tensa.blocked_count.to_string(),
    );
    push_digest_field(
        &mut frame,
        "tensa_quarantined",
        &tensa.quarantined_count.to_string(),
    );
    push_digest_field(
        &mut frame,
        "countersign_available",
        bool_flag(countersign.available),
    );
    push_digest_field(
        &mut frame,
        "countersign_total",
        &countersign.total_entries.to_string(),
    );
    push_digest_field(
        &mut frame,
        "countersign_claims",
        &countersign.claims_count.to_string(),
    );
    push_digest_field(
        &mut frame,
        "countersign_verdicts",
        &countersign.verdicts_count.to_string(),
    );
    push_digest_field(
        &mut frame,
        "countersign_latest_prefix",
        &countersign.latest_hash_prefix,
    );
    push_digest_field(&mut frame, "decoy_available", bool_flag(decoy.available));
    push_digest_field(
        &mut frame,
        "decoy_alert_count",
        &decoy.alert_count.to_string(),
    );
    push_digest_field(
        &mut frame,
        "decoy_high_or_critical",
        &decoy.high_or_critical.to_string(),
    );
    for line in &decoy.recent_lines {
        push_digest_field(&mut frame, "decoy_line", line);
    }
    push_digest_field(&mut frame, "nii_airgap", bool_flag(nii.airgap_offline));
    push_digest_field(&mut frame, "nii_online", bool_flag(nii.online));
    push_digest_field(
        &mut frame,
        "nii_active_high_critical",
        &nii.active_high_critical.to_string(),
    );
    for event in &nii.recent_events {
        push_digest_field(&mut frame, "nii_event", event);
    }
    blake3_hex(&frame)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Captures the unified immune snapshot from the live PolyARCH defaults.
///
/// TENSA, decoy and NII use their canonical live locations; the countersign database is
/// `$HOME/.qwen/countersign.db`. Loopback NII sampling stays air-gapped unless explicitly
/// enabled.
pub fn capture_unified_immune_snapshot(allow_loopback_nii: bool) -> UnifiedImmuneSnapshot {
    let countersign_db = default_countersign_db_path().unwrap_or_default();
    capture_unified_immune_snapshot_from_paths(
        Path::new(TENSA_SHM_STATUS_PATH),
        &countersign_db,
        Path::new(DECOY_ALERTS_JSONL_PATH),
        allow_loopback_nii,
        NII_ORCHESTRATOR_PORT,
    )
}

/// Captures the unified immune snapshot from explicit paths and an explicit NII port.
///
/// This is the path-injectable form used by tests and by callers that relocate the
/// read-only inputs. It performs no writes and opens no socket when
/// `allow_loopback_nii == false`.
pub fn capture_unified_immune_snapshot_from_paths(
    tensa_shm_path: &Path,
    countersign_db: &Path,
    decoy_jsonl: &Path,
    allow_loopback_nii: bool,
    nii_port: u16,
) -> UnifiedImmuneSnapshot {
    let tensa_shm = read_tensa_shm_status(tensa_shm_path);
    let countersign = read_countersign_chain(countersign_db);
    let decoy = read_decoy_alerts(decoy_jsonl);
    let nii = sample_nii_sse(allow_loopback_nii, nii_port);
    let posture_level = derive_posture_level(&tensa_shm, &countersign, &decoy, &nii);
    let immune_blake3 =
        compute_immune_blake3(&posture_level, &tensa_shm, &countersign, &decoy, &nii);
    UnifiedImmuneSnapshot {
        posture_level,
        tensa_shm,
        countersign,
        decoy,
        nii,
        immune_blake3,
        captured_epoch_ms: epoch_ms(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Shape-faithful excerpt of the live `/dev/shm/tensa-status.json` schema.
    const TENSA_STATUS_FIXTURE: &str = r#"{
        "seq_no": 442480,
        "collated_at_ns": 1797348799921362437,
        "daemon_uptime_secs": 44248.176341929,
        "monitors": {
            "connections": {"monitor_id": "connections", "observe_seq": 0, "observed_at_ns": 1, "status": "Ok", "last_observation": "275 conns, 274 est.", "latency_us": 3303300, "error_count": 0, "payload": {"established": 274, "listen": 0, "suspicious": 1, "total": 275}},
            "immune": {"monitor_id": "immune", "observe_seq": 0, "observed_at_ns": 2, "status": "Degraded", "last_observation": "1 threat detected, 1 antibodies, 1 memory cells, stage=Infant, mode=HYPERVIGILANT", "latency_us": 9201257, "error_count": 0, "payload": {"adaptive": {"antibodies": 1, "cytokine": 1.0, "energy": 0.1, "heart_rate": 5.0, "inflammation": "CRITICAL", "memory_cells": 1, "patrol_mode": "HYPERVIGILANT", "sensitized": 2, "stage": "Infant", "suppressed": 0, "wbc": 500.0}, "auth_failures": 156, "connections": false, "findings": [{"adaptive": true, "failed_logins": 156, "severity": 10, "type": "auth_attack"}], "threats_found": 1}},
            "kernel": {"monitor_id": "kernel", "observe_seq": 0, "observed_at_ns": 3, "status": "Ok", "last_observation": "9 params at expected values", "latency_us": 203346, "error_count": 0, "payload": {"drift_count": 0, "drifts": [], "params_checked": 9}},
            "process": {"monitor_id": "process", "observe_seq": 1, "observed_at_ns": 4, "status": "Degraded", "last_observation": "408 procs, 4 running, 1 zombie", "latency_us": 796818, "error_count": 0, "payload": {"running": 4, "sleeping": 315, "total": 408, "zombie": 1}},
            "ports": {"monitor_id": "ports", "observe_seq": 0, "observed_at_ns": 5, "status": "Ok", "last_observation": "0 ports listening, all nominal", "latency_us": 2999856, "error_count": 0, "payload": {"count": 0, "listeners": []}}
        },
        "overall_health": "Warning",
        "wal_seq_high": 1574200,
        "wal_chain_tail_hex": ["0b9313237aa4ee8769c2bd399dfa315449725f49266ab1a72abfa8612587f9fe3f7c033e072dd5d3b16f45e3428b5804ed340686fb8ecfd0a8cbe8dc2ba8a8f8"],
        "daemon_rss_mb": 298.296875,
        "daemon_cpu_pct": 0.0
    }"#;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wright-tensa-immune-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_countersign_fixture(path: &Path) -> String {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE entries (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 kind TEXT NOT NULL,
                 entry_hash TEXT NOT NULL
             );",
        )
        .unwrap();
        for (kind, hash) in [
            (
                "claim",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
            (
                "claim",
                "2222222222222222222222222222222222222222222222222222222222222222",
            ),
            (
                "verdict",
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            ),
        ] {
            conn.execute(
                "INSERT INTO entries (kind, entry_hash) VALUES (?1, ?2)",
                rusqlite::params![kind, hash],
            )
            .unwrap();
        }
        "abcdef0123456789".to_string()
    }

    fn write_tensa_fixture(dir: &Path) -> PathBuf {
        let path = dir.join("tensa-status.json");
        fs::write(&path, TENSA_STATUS_FIXTURE).unwrap();
        path
    }

    #[test]
    fn tensa_shm_parses_real_live_schema_fixture() {
        let dir = unique_temp_dir("tensa-schema");
        let path = write_tensa_fixture(&dir);
        let posture = read_tensa_shm_status(&path);
        assert!(posture.available);
        assert_eq!(posture.status, "Warning");
        assert_eq!(posture.monitors_active, 3);
        assert_eq!(posture.peak_severity, 10);
        assert_eq!(posture.active_campaigns, 1);
        assert_eq!(posture.campaign_events_total, 156);
        assert_eq!(posture.blocked_count, 0);
        assert_eq!(posture.quarantined_count, 0);
        assert!(!posture.raw_excerpt.is_empty());
        assert!(posture.raw_excerpt.chars().count() <= TENSA_RAW_EXCERPT_CHARS);
        assert!(posture.raw_excerpt.contains("seq_no"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tensa_shm_missing_file_degrades_without_panic() {
        let dir = unique_temp_dir("tensa-missing");
        let posture = read_tensa_shm_status(&dir.join("absent-status.json"));
        assert!(!posture.available);
        assert_eq!(posture.status, "UNAVAILABLE");
        assert_eq!(posture.monitors_active, 0);
        assert_eq!(posture.peak_severity, 0);
        assert!(posture.raw_excerpt.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tensa_shm_malformed_and_oversized_inputs_degrade() {
        let dir = unique_temp_dir("tensa-malformed");
        let path = dir.join("tensa-status.json");
        fs::write(&path, b"{ this is not json }").unwrap();
        let posture = read_tensa_shm_status(&path);
        assert!(!posture.available);
        assert_eq!(posture.status, "UNPARSEABLE");
        fs::write(&path, b"").unwrap();
        let empty = read_tensa_shm_status(&path);
        assert!(!empty.available);
        assert_eq!(empty.status, "UNPARSEABLE");
        fs::write(&path, vec![b'A'; 128 * 1024]).unwrap();
        let oversized = read_tensa_shm_status(&path);
        assert!(!oversized.available);
        assert_eq!(oversized.status, "UNPARSEABLE");
        assert!(oversized.raw_excerpt.chars().count() <= TENSA_RAW_EXCERPT_CHARS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn countersign_read_only_sqlite_stats() {
        let dir = unique_temp_dir("countersign");
        let db = dir.join("countersign.db");
        let expected_prefix = write_countersign_fixture(&db);
        let before = fs::read(&db).unwrap();
        let summary = read_countersign_chain(&db);
        let after = fs::read(&db).unwrap();
        assert_eq!(before, after, "read-only open must not modify the database");
        assert!(summary.available);
        assert_eq!(summary.total_entries, 3);
        assert_eq!(summary.claims_count, 2);
        assert_eq!(summary.verdicts_count, 1);
        assert_eq!(summary.latest_hash_prefix, expected_prefix);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn countersign_missing_or_empty_path_degrades() {
        let dir = unique_temp_dir("countersign-missing");
        let summary = read_countersign_chain(&dir.join("absent.db"));
        assert!(!summary.available);
        assert_eq!(summary.total_entries, 0);
        assert_eq!(summary.claims_count, 0);
        assert_eq!(summary.verdicts_count, 0);
        assert!(summary.latest_hash_prefix.is_empty());
        let empty_path = read_countersign_chain(Path::new(""));
        assert!(!empty_path.available);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decoy_jsonl_severity_counting_and_tail() {
        let dir = unique_temp_dir("decoy");
        let path = dir.join("decoy_alerts.jsonl");
        let mut lines: Vec<String> = Vec::new();
        for index in 0..20u32 {
            let severity = match index % 5 {
                0 => "HIGH",
                1 => "CRITICAL",
                2 => "MEDIUM",
                3 => "LOW",
                _ => "HIGH",
            };
            let event_type = if index == 19 {
                "LAST_EVENT".to_string()
            } else {
                format!("EVENT_{index}")
            };
            lines.push(format!(
                "{{\"timestamp\":\"2026-12-15T00:00:{index:02}Z\",\"service\":\"ssh\",\"event_type\":\"{event_type}\",\"severity\":\"{severity}\",\"source_ip\":\"127.0.0.1\",\"payload\":\"probe\"}}"
            ));
        }
        lines.push("not-json severity=CRITICAL payload password=hunter2 trailing".to_string());
        fs::write(&path, lines.join("\n")).unwrap();
        let summary = read_decoy_alerts(&path);
        assert!(summary.available);
        assert_eq!(summary.alert_count, 21);
        assert_eq!(summary.high_or_critical, 13);
        assert_eq!(summary.recent_lines.len(), DECOY_RECENT_LINES);
        assert!(
            summary
                .recent_lines
                .last()
                .map(|line| line.contains("[REDACTED]"))
                .unwrap_or(false),
            "fallback line must redact secrets: {:?}",
            summary.recent_lines
        );
        assert!(
            summary
                .recent_lines
                .iter()
                .all(|line| !line.contains("hunter2"))
        );
        assert!(
            summary
                .recent_lines
                .iter()
                .any(|line| line.contains("LAST_EVENT"))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decoy_missing_file_degrades() {
        let dir = unique_temp_dir("decoy-missing");
        let summary = read_decoy_alerts(&dir.join("absent.jsonl"));
        assert!(!summary.available);
        assert_eq!(summary.alert_count, 0);
        assert_eq!(summary.high_or_critical, 0);
        assert!(summary.recent_lines.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nii_airgap_opens_zero_sockets() {
        let before = nii_socket_attempts();
        let sample = sample_nii_sse(false, NII_ORCHESTRATOR_PORT);
        assert_eq!(nii_socket_attempts(), before);
        assert!(sample.airgap_offline);
        assert!(!sample.online);
        assert_eq!(sample.active_high_critical, 0);
        assert!(sample.recent_events.is_empty());
    }

    #[test]
    fn nii_honeypot_ports_rejected_before_socket() {
        for port in OSS_IMMUNE_HONEYPOT_PORTS {
            let before = nii_socket_attempts();
            let sample = sample_nii_sse(true, port);
            assert_eq!(
                nii_socket_attempts(),
                before,
                "honeypot port {port} must be rejected before any socket attempt"
            );
            assert!(!sample.airgap_offline);
            assert!(!sample.online);
            assert_eq!(sample.active_high_critical, 0);
        }
    }

    /// Single loopback listener that serves the alerts JSON on the first connection and a
    /// 12-frame SSE stream on the second.
    fn spawn_mock_nii_pair() -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut served = 0u32;
            while served < 2 && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_millis(500)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut chunk = [0u8; 256];
                        while request.len() < 4096 {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    request.extend_from_slice(&chunk[..n]);
                                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if served == 0 {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"active_high_critical\":500,\"source\":\"redis\",\"window\":\"48h\"}",
                            );
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                            );
                            for index in 0..12u32 {
                                let frame = format!(
                                    "data:{{\"events\":[{{\"source\":\"crowdsec\",\"event_type\":\"exploit\",\"severity\":\"high\",\"topic\":\"threat.crowdsec\",\"event_id\":\"cs-{index}\"}}],\"topic_counts\":{{}},\"active_alerts\":0}}\n\n"
                                );
                                if stream.write_all(frame.as_bytes()).is_err() {
                                    break;
                                }
                            }
                            let _ = stream.flush();
                        }
                        served += 1;
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn nii_sse_mock_bounded_read_and_disconnect() {
        let (port, server) = spawn_mock_nii_pair();
        assert!(!OSS_IMMUNE_HONEYPOT_PORTS.contains(&port));
        let frames_before = nii_sse_frames_read();
        let sample = sample_nii_sse(true, port);
        let frames = nii_sse_frames_read().saturating_sub(frames_before);
        assert!(sample.online);
        assert!(!sample.airgap_offline);
        assert_eq!(sample.active_high_critical, 500);
        assert_eq!(frames, NII_MAX_SSE_FRAMES as u64);
        assert_eq!(sample.recent_events.len(), NII_MAX_SSE_FRAMES);
        server.join().unwrap();
    }

    #[test]
    fn unified_snapshot_deterministic_immune_blake3() {
        let dir = unique_temp_dir("unified");
        let tensa = write_tensa_fixture(&dir);
        let countersign = dir.join("countersign.db");
        let _prefix = write_countersign_fixture(&countersign);
        let decoy = dir.join("decoy_alerts.jsonl");
        fs::write(
            &decoy,
            "{\"timestamp\":\"t1\",\"service\":\"ssh\",\"event_type\":\"CONNECTION\",\"severity\":\"MEDIUM\"}\n",
        )
        .unwrap();
        let first = capture_unified_immune_snapshot_from_paths(
            &tensa,
            &countersign,
            &decoy,
            false,
            NII_ORCHESTRATOR_PORT,
        );
        let second = capture_unified_immune_snapshot_from_paths(
            &tensa,
            &countersign,
            &decoy,
            false,
            NII_ORCHESTRATOR_PORT,
        );
        assert_eq!(first.immune_blake3, second.immune_blake3);
        assert_eq!(first.posture_level, second.posture_level);
        assert_eq!(first.posture_level, "CRITICAL");
        assert_eq!(first.immune_blake3.len(), 64);
        assert!(first.captured_epoch_ms > 0);
        assert!(first.nii.airgap_offline);
        fs::write(
            &decoy,
            "{\"timestamp\":\"t2\",\"service\":\"ssh\",\"event_type\":\"AUTH_ATTEMPT\",\"severity\":\"CRITICAL\"}\n",
        )
        .unwrap();
        let mutated = capture_unified_immune_snapshot_from_paths(
            &tensa,
            &countersign,
            &decoy,
            false,
            NII_ORCHESTRATOR_PORT,
        );
        assert_ne!(first.immune_blake3, mutated.immune_blake3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_snapshot_missing_paths_airgap_default() {
        let dir = unique_temp_dir("unified-missing");
        let snapshot = capture_unified_immune_snapshot_from_paths(
            &dir.join("absent-tensa.json"),
            &dir.join("absent.db"),
            &dir.join("absent.jsonl"),
            false,
            NII_ORCHESTRATOR_PORT,
        );
        assert!(!snapshot.tensa_shm.available);
        assert!(!snapshot.countersign.available);
        assert!(!snapshot.decoy.available);
        assert!(snapshot.nii.airgap_offline);
        assert!(!snapshot.nii.online);
        assert_eq!(snapshot.posture_level, "GUARDED");
        assert_eq!(snapshot.immune_blake3.len(), 64);
        let again = capture_unified_immune_snapshot_from_paths(
            &dir.join("absent-tensa.json"),
            &dir.join("absent.db"),
            &dir.join("absent.jsonl"),
            false,
            NII_ORCHESTRATOR_PORT,
        );
        assert_eq!(snapshot.immune_blake3, again.immune_blake3);
        let _ = fs::remove_dir_all(&dir);
    }
}
