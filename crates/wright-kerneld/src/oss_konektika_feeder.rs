//! Sanctioned Konektika SEI data feeder (Wright MDE Super System).
//!
//! Streams structured workspace, AST, system and security telemetry into Konektika SEI
//! exclusively through sanctioned loopback HTTP surfaces, never through direct SQLite access.
//!
//! Hard invariants:
//! 1. `~/.qwen/konektika.db` is never opened, read or written by this module. All writes go
//!    through `POST 127.0.0.1:8792/api/bound/call` (`save_memory` / `add_connection`) carrying
//!    `"approve_cloud": false`, and every item is stamped `source="wright-kerneld"`. The direct
//!    `127.0.0.1:8767/api/memories` route is also sanctioned but deliberately not used here:
//!    the Go thin insert bypasses the embedding, zuna-layer and phasor cascade that the MCP
//!    `save_memory` tool runs (research dossier R02, section 3.2).
//! 2. Air-gap default: with `live_dispatch == false` zero sockets are opened; the batch is
//!    validated, deduplicated and staged with a deterministic BLAKE3 batch digest.
//! 3. Governance gate: before any live dispatch the Governance Proxy at `127.0.0.1:8766` must
//!    report `status=healthy`, `governance_available=true` and `governance_enabled=true`, or
//!    the feeder fails closed. Per-batch caps (25 memories, 50 connections) sit far below the
//!    `ncc_ingest 100/hour` budget (research dossier R07, section 2.7).
//! 4. Quality gate: secret-bearing items are blocked, empty facts are rejected, facts above
//!    1024 bytes are rejected (matching `konektikad.py:117 MAX_FACT_BYTES`), and identical
//!    facts or edges are content-hash deduplicated inside every batch.

use crate::oss_telemetry_bridge::OSS_HONEYPOT_PORTS;
use crate::vcs::blake3_hex;
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Hard cap on one memory fact, matching `konektikad.py:117 MAX_FACT_BYTES = 1024`.
pub const MAX_FACT_BYTES: usize = 1024;

/// Hard cap on memories per single feed batch (well below the `ncc_ingest 100/hour` budget).
pub const MAX_MEMORIES_PER_BATCH: usize = 25;

/// Hard cap on connections per single feed batch.
pub const MAX_CONNECTIONS_PER_BATCH: usize = 50;

/// Hard cap on a memory category string.
pub const MAX_CATEGORY_BYTES: usize = 128;

/// Hard cap on one connection concept string.
pub const MAX_CONCEPT_BYTES: usize = 256;

/// Hard cap on one connection relation string.
pub const MAX_RELATION_BYTES: usize = 64;

/// Hard cap on a workspace tag.
pub const MAX_WORKSPACE_TAG_BYTES: usize = 96;

/// The only actor/source stamp this feeder may ever attach to an item.
pub const ACTOR_SOURCE: &str = "wright-kerneld";

/// Konektika SEI loopback port (sanctioned direct memory route lives here).
pub const KONEKTIKA_PORT: u16 = 8767;

/// Governance Proxy loopback port.
pub const GOVERNANCE_PORT: u16 = 8766;

/// BOUND universal tool gateway loopback port.
pub const BOUND_PORT: u16 = 8792;

/// Sanctioned direct memory route on Konektika (`POST /api/memories`).
pub const KONEKTIKA_MEMORY_ROUTE: &str = "/api/memories";

/// Sanctioned BOUND tool-call route (`POST /api/bound/call`).
pub const BOUND_CALL_ROUTE: &str = "/api/bound/call";

/// Governance health route (`GET /health`).
pub const GOVERNANCE_HEALTH_ROUTE: &str = "/health";

/// MCP tool used to persist one memory.
pub const SAVE_MEMORY_TOOL: &str = "save_memory";

/// MCP tool used to persist one knowledge-graph edge.
pub const ADD_CONNECTION_TOOL: &str = "add_connection";

/// Hard total wall-clock deadline for one loopback HTTP exchange.
pub const FEED_IO_TIMEOUT_MS: u64 = 600;

/// Hard cap on bytes read from any loopback HTTP response.
pub const FEED_MAX_RESPONSE_BYTES: usize = 16384;

/// Hard cap on one JSON request body.
pub const FEED_MAX_REQUEST_BYTES: usize = 8192;

/// Hard cap on one request path.
pub const FEED_MAX_PATH_BYTES: usize = 256;

const MAX_CONFIDENCE: f64 = 0.8;

/// Returns the sanctioned loopback write surfaces this feeder may ever speak to.
///
/// The first entry is Konektika's direct memory route, the second is the BOUND tool-call
/// route used by this feeder (both are sanctioned; see the module documentation for why
/// BOUND is preferred).
pub fn sanctioned_feed_routes() -> [(u16, &'static str); 2] {
    [
        (KONEKTIKA_PORT, KONEKTIKA_MEMORY_ROUTE),
        (BOUND_PORT, BOUND_CALL_ROUTE),
    ]
}

/// Markers that make an item a credential-bearing item; such items are blocked fail-closed.
const SECRET_MARKERS: [&str; 7] = [
    "password",
    "api_key",
    "secret",
    "token",
    "begin private key",
    ".env",
    ".secrets.env",
];

/// Policy, quality-gate or transport failure of the feeder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeederError {
    pub code: String,
    pub message: String,
}

impl FeederError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for FeederError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FeederError {}

/// One sanitized memory item ready for Konektika SEI ingestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaMemoryItem {
    pub category: String,
    pub fact: String,
    pub actor_source: String,
    pub content_blake3: String,
}

/// One sanitized knowledge-graph edge ready for Konektika SEI ingestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaConnectionItem {
    pub from_concept: String,
    pub to_concept: String,
    pub relation: String,
    pub edge_blake3: String,
}

/// A validated, deduplicated, deterministic feed batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaFeedBatch {
    pub workspace_tag: String,
    pub memories: Vec<KonektikaMemoryItem>,
    pub connections: Vec<KonektikaConnectionItem>,
    pub duplicates_dropped: usize,
    pub secrets_blocked: usize,
    pub batch_blake3: String,
}

/// Receipt for one staged (dry-run) or dispatched feed batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KonektikaFeedReceipt {
    pub dry_run: bool,
    pub governance_ok: bool,
    pub memories_sent: usize,
    pub connections_sent: usize,
    pub duplicates_dropped: usize,
    pub secrets_blocked: usize,
    pub batch_blake3: String,
    pub receipt_blake3: String,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Deterministic helpers
// ---------------------------------------------------------------------------

/// Returns true when `text` mentions any credential marker (case-insensitive, fail-closed).
fn contains_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Escapes a string for embedding inside a JSON string literal.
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

/// Appends one length-prefixed field to a deterministic digest frame.
fn push_field(frame: &mut Vec<u8>, tag: &str, value: &str) {
    frame.extend_from_slice(tag.as_bytes());
    frame.push(b'=');
    frame.extend_from_slice(&(value.len() as u64).to_le_bytes());
    frame.push(b':');
    frame.extend_from_slice(value.as_bytes());
    frame.push(b'\n');
}

/// Canonical content hash of one memory fact.
fn compute_content_blake3(fact: &str) -> String {
    blake3_hex(fact.as_bytes())
}

/// Canonical content hash of one connection triple.
fn compute_edge_blake3(from: &str, to: &str, relation: &str) -> String {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"wright-konektika-feed-edge-v1\n");
    push_field(&mut frame, "from", from);
    push_field(&mut frame, "to", to);
    push_field(&mut frame, "relation", relation);
    blake3_hex(&frame)
}

/// Canonical BLAKE3 digest over a whole batch (order-independent by content hash).
fn compute_batch_blake3(batch: &KonektikaFeedBatch) -> String {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"wright-konektika-feed-batch-v1\n");
    push_field(&mut frame, "workspace_tag", &batch.workspace_tag);
    push_field(
        &mut frame,
        "duplicates_dropped",
        &batch.duplicates_dropped.to_string(),
    );
    push_field(
        &mut frame,
        "secrets_blocked",
        &batch.secrets_blocked.to_string(),
    );
    let mut memories: Vec<&KonektikaMemoryItem> = batch.memories.iter().collect();
    memories.sort_by(|left, right| left.content_blake3.cmp(&right.content_blake3));
    for item in memories {
        push_field(&mut frame, "memory.category", &item.category);
        push_field(&mut frame, "memory.fact", &item.fact);
        push_field(&mut frame, "memory.actor_source", &item.actor_source);
        push_field(&mut frame, "memory.content_blake3", &item.content_blake3);
    }
    let mut connections: Vec<&KonektikaConnectionItem> = batch.connections.iter().collect();
    connections.sort_by(|left, right| left.edge_blake3.cmp(&right.edge_blake3));
    for edge in connections {
        push_field(&mut frame, "connection.from", &edge.from_concept);
        push_field(&mut frame, "connection.to", &edge.to_concept);
        push_field(&mut frame, "connection.relation", &edge.relation);
        push_field(&mut frame, "connection.edge_blake3", &edge.edge_blake3);
    }
    blake3_hex(&frame)
}

/// Canonical BLAKE3 digest over a receipt.
fn compute_receipt_blake3(
    dry_run: bool,
    governance_ok: bool,
    memories_sent: usize,
    connections_sent: usize,
    duplicates_dropped: usize,
    secrets_blocked: usize,
    batch_blake3: &str,
    detail: &str,
) -> String {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"wright-konektika-feed-receipt-v1\n");
    push_field(&mut frame, "dry_run", if dry_run { "1" } else { "0" });
    push_field(
        &mut frame,
        "governance_ok",
        if governance_ok { "1" } else { "0" },
    );
    push_field(&mut frame, "memories_sent", &memories_sent.to_string());
    push_field(
        &mut frame,
        "connections_sent",
        &connections_sent.to_string(),
    );
    push_field(
        &mut frame,
        "duplicates_dropped",
        &duplicates_dropped.to_string(),
    );
    push_field(&mut frame, "secrets_blocked", &secrets_blocked.to_string());
    push_field(&mut frame, "batch_blake3", batch_blake3);
    push_field(&mut frame, "detail", detail);
    blake3_hex(&frame)
}

// ---------------------------------------------------------------------------
// Batch construction and quality gate
// ---------------------------------------------------------------------------

fn validate_workspace_tag(workspace_tag: &str) -> Result<&str, FeederError> {
    let tag = workspace_tag.trim();
    if tag.is_empty() {
        return Err(FeederError::new(
            "INVALID_WORKSPACE_TAG",
            "workspace tag must not be empty",
        ));
    }
    if tag.len() > MAX_WORKSPACE_TAG_BYTES {
        return Err(FeederError::new(
            "INVALID_WORKSPACE_TAG",
            format!(
                "workspace tag is {} bytes, exceeding the {MAX_WORKSPACE_TAG_BYTES} byte cap",
                tag.len()
            ),
        ));
    }
    if !tag.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
    }) {
        return Err(FeederError::new(
            "INVALID_WORKSPACE_TAG",
            "workspace tag may contain only [A-Za-z0-9._:/-]",
        ));
    }
    if contains_secret_marker(tag) {
        return Err(FeederError::new(
            "SECRET_BLOCKED",
            "workspace tag contains a credential marker; refusing to build a feed batch",
        ));
    }
    Ok(tag)
}

/// Builds a validated, deduplicated, deterministic feed batch.
///
/// Every raw memory is `(category, fact)`; every raw edge is `(from, to, relation)`.
/// Secret-bearing items are dropped and counted, duplicate facts/edges are dropped and
/// counted, empty facts and facts above [`MAX_FACT_BYTES`] are rejected with an error.
pub fn build_sanctioned_feed_batch(
    workspace_tag: &str,
    raw_memories: &[(String, String)],
    raw_edges: &[(String, String, String)],
) -> Result<KonektikaFeedBatch, FeederError> {
    let workspace_tag = validate_workspace_tag(workspace_tag)?;
    let mut memories: Vec<KonektikaMemoryItem> = Vec::new();
    let mut connections: Vec<KonektikaConnectionItem> = Vec::new();
    let mut duplicates_dropped = 0usize;
    let mut secrets_blocked = 0usize;
    let mut seen_memories: BTreeSet<String> = BTreeSet::new();
    let mut seen_edges: BTreeSet<String> = BTreeSet::new();

    for (raw_category, raw_fact) in raw_memories {
        let category = raw_category.trim();
        let fact = raw_fact.trim();
        if fact.is_empty() {
            return Err(FeederError::new(
                "EMPTY_FACT",
                "memory fact must not be empty",
            ));
        }
        if fact.len() > MAX_FACT_BYTES {
            return Err(FeederError::new(
                "FACT_TOO_LARGE",
                format!(
                    "memory fact is {} bytes, exceeding the {MAX_FACT_BYTES} byte Konektika cap",
                    fact.len()
                ),
            ));
        }
        if category.is_empty() {
            return Err(FeederError::new(
                "INVALID_CATEGORY",
                "memory category must not be empty",
            ));
        }
        if category.len() > MAX_CATEGORY_BYTES {
            return Err(FeederError::new(
                "INVALID_CATEGORY",
                format!(
                    "memory category is {} bytes, exceeding the {MAX_CATEGORY_BYTES} byte cap",
                    category.len()
                ),
            ));
        }
        if contains_secret_marker(fact) || contains_secret_marker(category) {
            secrets_blocked = secrets_blocked.saturating_add(1);
            continue;
        }
        let content_blake3 = compute_content_blake3(fact);
        if !seen_memories.insert(content_blake3.clone()) {
            duplicates_dropped = duplicates_dropped.saturating_add(1);
            continue;
        }
        memories.push(KonektikaMemoryItem {
            category: category.to_string(),
            fact: fact.to_string(),
            actor_source: ACTOR_SOURCE.to_string(),
            content_blake3,
        });
    }

    for (raw_from, raw_to, raw_relation) in raw_edges {
        let from_concept = raw_from.trim();
        let to_concept = raw_to.trim();
        let relation = raw_relation.trim();
        if from_concept.is_empty() || to_concept.is_empty() || relation.is_empty() {
            return Err(FeederError::new(
                "INVALID_EDGE",
                "connection endpoints and relation must not be empty",
            ));
        }
        if from_concept.len() > MAX_CONCEPT_BYTES || to_concept.len() > MAX_CONCEPT_BYTES {
            return Err(FeederError::new(
                "INVALID_EDGE",
                format!("connection concept exceeds the {MAX_CONCEPT_BYTES} byte cap"),
            ));
        }
        if relation.len() > MAX_RELATION_BYTES {
            return Err(FeederError::new(
                "INVALID_EDGE",
                format!(
                    "connection relation is {} bytes, exceeding the {MAX_RELATION_BYTES} byte cap",
                    relation.len()
                ),
            ));
        }
        if contains_secret_marker(from_concept)
            || contains_secret_marker(to_concept)
            || contains_secret_marker(relation)
        {
            secrets_blocked = secrets_blocked.saturating_add(1);
            continue;
        }
        let edge_blake3 = compute_edge_blake3(from_concept, to_concept, relation);
        if !seen_edges.insert(edge_blake3.clone()) {
            duplicates_dropped = duplicates_dropped.saturating_add(1);
            continue;
        }
        connections.push(KonektikaConnectionItem {
            from_concept: from_concept.to_string(),
            to_concept: to_concept.to_string(),
            relation: relation.to_string(),
            edge_blake3,
        });
    }

    memories.sort_by(|left, right| left.content_blake3.cmp(&right.content_blake3));
    connections.sort_by(|left, right| left.edge_blake3.cmp(&right.edge_blake3));

    if memories.len() > MAX_MEMORIES_PER_BATCH {
        return Err(FeederError::new(
            "BATCH_TOO_LARGE",
            format!(
                "batch holds {} memories, exceeding the {MAX_MEMORIES_PER_BATCH} per-batch cap",
                memories.len()
            ),
        ));
    }
    if connections.len() > MAX_CONNECTIONS_PER_BATCH {
        return Err(FeederError::new(
            "BATCH_TOO_LARGE",
            format!(
                "batch holds {} connections, exceeding the {MAX_CONNECTIONS_PER_BATCH} per-batch cap",
                connections.len()
            ),
        ));
    }

    let mut batch = KonektikaFeedBatch {
        workspace_tag: workspace_tag.to_string(),
        memories,
        connections,
        duplicates_dropped,
        secrets_blocked,
        batch_blake3: String::new(),
    };
    batch.batch_blake3 = compute_batch_blake3(&batch);
    Ok(batch)
}

/// Classifies a package thermal reading in millidegrees Celsius.
fn thermal_class(thermal_millic: i32) -> &'static str {
    if thermal_millic >= 90_000 {
        "throttle-risk"
    } else if thermal_millic >= 75_000 {
        "elevated"
    } else if thermal_millic >= 0 {
        "nominal"
    } else {
        "sensor-invalid"
    }
}

/// Builds a rich structured operational telemetry batch for one workspace.
///
/// Produces memory facts for the AST symbol graph, FFI boundary count, host clock and
/// thermal state, and NII security pressure, plus causal concept edges that connect them.
pub fn build_workspace_telemetry_feed(
    workspace_tag: &str,
    symbol_count: usize,
    ffi_edges: usize,
    cpu_mhz: u64,
    thermal_millic: i32,
    active_nii_alerts: u64,
) -> Result<KonektikaFeedBatch, FeederError> {
    let workspace_tag = validate_workspace_tag(workspace_tag)?;
    let thermal = thermal_class(thermal_millic);
    let raw_memories: Vec<(String, String)> = vec![
        (
            "wright/telemetry".to_string(),
            format!(
                "workspace {workspace_tag} AST index reports {symbol_count} symbols and {ffi_edges} cross-language FFI edges"
            ),
        ),
        (
            "wright/telemetry".to_string(),
            format!(
                "host CPU clock {cpu_mhz} MHz with package thermal {thermal_millic} millidegrees Celsius ({thermal})"
            ),
        ),
        (
            "wright/security".to_string(),
            format!(
                "{active_nii_alerts} active NII alerts correlated against workspace {workspace_tag}"
            ),
        ),
    ];
    let raw_edges: Vec<(String, String, String)> = vec![
        (
            format!("workspace:{workspace_tag}"),
            format!("ast:{workspace_tag}"),
            "contains_symbol_graph".to_string(),
        ),
        (
            format!("ffi:{workspace_tag}"),
            format!("ast:{workspace_tag}"),
            "crosses_language_boundary".to_string(),
        ),
        (
            "host:cpu".to_string(),
            "host:thermal".to_string(),
            "generates_heat".to_string(),
        ),
        (
            "nii:alerts".to_string(),
            format!("workspace:{workspace_tag}"),
            "raises_security_pressure".to_string(),
        ),
    ];
    build_sanctioned_feed_batch(workspace_tag, &raw_memories, &raw_edges)
}

// ---------------------------------------------------------------------------
// Batch integrity validation
// ---------------------------------------------------------------------------

fn validate_batch(batch: &KonektikaFeedBatch) -> Result<(), FeederError> {
    if batch.workspace_tag.trim().is_empty() {
        return Err(FeederError::new(
            "INVALID_WORKSPACE_TAG",
            "batch workspace tag must not be empty",
        ));
    }
    if batch.memories.len() > MAX_MEMORIES_PER_BATCH {
        return Err(FeederError::new(
            "BATCH_TOO_LARGE",
            format!(
                "batch holds {} memories, exceeding the {MAX_MEMORIES_PER_BATCH} per-batch cap",
                batch.memories.len()
            ),
        ));
    }
    if batch.connections.len() > MAX_CONNECTIONS_PER_BATCH {
        return Err(FeederError::new(
            "BATCH_TOO_LARGE",
            format!(
                "batch holds {} connections, exceeding the {MAX_CONNECTIONS_PER_BATCH} per-batch cap",
                batch.connections.len()
            ),
        ));
    }
    for item in &batch.memories {
        if item.fact.is_empty() || item.fact.len() > MAX_FACT_BYTES {
            return Err(FeederError::new(
                "FACT_TOO_LARGE",
                "batch memory fact is empty or exceeds the Konektika 1024 byte cap",
            ));
        }
        if item.category.is_empty() {
            return Err(FeederError::new(
                "INVALID_CATEGORY",
                "batch memory category must not be empty",
            ));
        }
        if item.actor_source != ACTOR_SOURCE {
            return Err(FeederError::new(
                "ACTOR_SOURCE_MISMATCH",
                format!(
                    "batch memory actor source '{}' is not the mandatory '{ACTOR_SOURCE}' stamp",
                    item.actor_source
                ),
            ));
        }
        if contains_secret_marker(&item.fact) || contains_secret_marker(&item.category) {
            return Err(FeederError::new(
                "SECRET_BLOCKED",
                "batch memory contains a credential marker; refusing to dispatch",
            ));
        }
        if compute_content_blake3(&item.fact) != item.content_blake3 {
            return Err(FeederError::new(
                "HASH_MISMATCH",
                "batch memory content hash does not match its fact",
            ));
        }
    }
    for edge in &batch.connections {
        if edge.from_concept.is_empty() || edge.to_concept.is_empty() || edge.relation.is_empty() {
            return Err(FeederError::new(
                "INVALID_EDGE",
                "batch connection endpoints and relation must not be empty",
            ));
        }
        if contains_secret_marker(&edge.from_concept)
            || contains_secret_marker(&edge.to_concept)
            || contains_secret_marker(&edge.relation)
        {
            return Err(FeederError::new(
                "SECRET_BLOCKED",
                "batch connection contains a credential marker; refusing to dispatch",
            ));
        }
        if compute_edge_blake3(&edge.from_concept, &edge.to_concept, &edge.relation)
            != edge.edge_blake3
        {
            return Err(FeederError::new(
                "HASH_MISMATCH",
                "batch connection edge hash does not match its triple",
            ));
        }
    }
    if compute_batch_blake3(batch) != batch.batch_blake3 {
        return Err(FeederError::new(
            "BATCH_DIGEST_MISMATCH",
            "batch digest does not match its content; refusing to stage or dispatch",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded loopback HTTP/1.1 client (127.0.0.1 only, structural)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HttpReply {
    status: u16,
    body: String,
}

fn validate_loopback_port(port: u16) -> Result<(), FeederError> {
    if port == 0 {
        return Err(FeederError::new(
            "POLICY_BLOCKED",
            "port 0 is not a connectable loopback service port",
        ));
    }
    if OSS_HONEYPOT_PORTS.contains(&port) {
        return Err(FeederError::new(
            "POLICY_BLOCKED",
            format!("honeypot port {port} is permanently blocked (tensa-decoy.service denylist)"),
        ));
    }
    Ok(())
}

fn validate_http_path(path: &str) -> Result<(), FeederError> {
    if path.is_empty()
        || path.len() > FEED_MAX_PATH_BYTES
        || !path.starts_with('/')
        || path.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(FeederError::new(
            "POLICY_BLOCKED",
            format!(
                "invalid HTTP path (must start with '/' and contain no control/space characters): '{path}'"
            ),
        ));
    }
    Ok(())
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

/// Performs one bounded HTTP exchange against `127.0.0.1:port`.
///
/// The host is structural: this function has no host parameter and can only ever dial
/// IPv4 loopback. Honeypot ports are rejected before a socket exists.
fn http_exchange(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<HttpReply, FeederError> {
    validate_loopback_port(port)?;
    validate_http_path(path)?;
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err(FeederError::new(
            "POLICY_BLOCKED",
            format!("unsupported HTTP method: '{method}' (only GET and POST are permitted)"),
        ));
    }
    if method == "POST" && body.is_none() {
        return Err(FeederError::new(
            "POLICY_BLOCKED",
            "POST requires an explicit request body",
        ));
    }
    if let Some(payload) = body {
        if payload.len() > FEED_MAX_REQUEST_BYTES {
            return Err(FeederError::new(
                "POLICY_BLOCKED",
                format!(
                    "request body exceeds the {FEED_MAX_REQUEST_BYTES} byte cap ({} bytes)",
                    payload.len()
                ),
            ));
        }
    }

    record_socket_attempt();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(FEED_IO_TIMEOUT_MS);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(FeederError::new(
            "TRANSPORT_ERROR",
            "loopback deadline exhausted before connect",
        ));
    }
    let mut stream = TcpStream::connect_timeout(&addr, remaining).map_err(|error| {
        FeederError::new(
            "TRANSPORT_ERROR",
            format!("connect to 127.0.0.1:{port} failed: {error}"),
        )
    })?;
    let _ = stream.set_nodelay(true);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero()
        || stream.set_write_timeout(Some(remaining)).is_err()
        || stream.set_read_timeout(Some(remaining)).is_err()
    {
        return Err(FeederError::new(
            "TRANSPORT_ERROR",
            "failed to configure bounded loopback I/O timeouts",
        ));
    }

    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: wright-konektika-feeder/1.0\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if let Some(payload) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    request.push_str("\r\n");
    if let Some(payload) = body {
        request.push_str(payload);
    }
    stream.write_all(request.as_bytes()).map_err(|error| {
        FeederError::new(
            "TRANSPORT_ERROR",
            format!("loopback request write failed: {error}"),
        )
    })?;

    let mut response = Vec::new();
    let mut limited = stream.take(FEED_MAX_RESPONSE_BYTES as u64);
    let mut buffer = [0u8; 512];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = limited.get_ref().set_read_timeout(Some(remaining));
        match limited.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buffer[..read]);
                if response.len() >= FEED_MAX_RESPONSE_BYTES {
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
            Err(error) => {
                return Err(FeederError::new(
                    "TRANSPORT_ERROR",
                    format!("loopback response read failed: {error}"),
                ));
            }
        }
    }
    if response.is_empty() {
        return Err(FeederError::new(
            "TRANSPORT_ERROR",
            "read timeout: no HTTP response received",
        ));
    }
    let status = parse_http_status_code(&response)
        .ok_or_else(|| FeederError::new("HTTP_ERROR", "malformed HTTP status line"))?;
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
                        out.push(char::from_u32(code).unwrap_or('?'));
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

/// Returns the scalar text (after `:`) that follows the first object-level `"key"`.
fn json_value_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(relative) = text[search..].find(&needle) {
        let key_start = search + relative;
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
        return Some(rest.trim_start());
    }
    None
}

fn json_string(text: &str, key: &str) -> Option<String> {
    let rest = json_value_after_key(text, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    parse_json_string_at(rest, 0).map(|(value, _)| value)
}

fn json_bool(text: &str, key: &str) -> Option<bool> {
    let rest = json_value_after_key(text, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Governance gate and sanctioned dispatch
// ---------------------------------------------------------------------------

fn check_governance_health(port: u16) -> Result<(), FeederError> {
    let reply = http_exchange(port, "GET", GOVERNANCE_HEALTH_ROUTE, None).map_err(|error| {
        // A policy denial (honeypot/denylist port) keeps its own code: it is
        // refused before any socket exists and must not be relabelled as a
        // governance failure. Everything else is a governance pre-check miss.
        if error.code == "POLICY_BLOCKED" {
            return error;
        }
        FeederError::new(
            "GOVERNANCE_BLOCKED",
            format!(
                "governance pre-check failed closed: {}: {}",
                error.code, error.message
            ),
        )
    })?;
    if reply.status != 200 {
        return Err(FeederError::new(
            "GOVERNANCE_BLOCKED",
            format!(
                "governance proxy returned HTTP {} on {GOVERNANCE_HEALTH_ROUTE}",
                reply.status
            ),
        ));
    }
    let status = json_string(&reply.body, "status").unwrap_or_default();
    let available = json_bool(&reply.body, "governance_available").unwrap_or(false);
    let enabled = json_bool(&reply.body, "governance_enabled").unwrap_or(false);
    if status != "healthy" || !available || !enabled {
        return Err(FeederError::new(
            "GOVERNANCE_BLOCKED",
            format!(
                "governance proxy reports status='{status}' available={available} enabled={enabled}; refusing to dispatch"
            ),
        ));
    }
    for key in ["budget_exceeded", "over_budget", "governance_blocked"] {
        if json_bool(&reply.body, key) == Some(true) {
            return Err(FeederError::new(
                "GOVERNANCE_BLOCKED",
                format!("governance proxy reports {key}=true; refusing to dispatch"),
            ));
        }
    }
    Ok(())
}

/// Exact BOUND `save_memory` payload: cloud routing pinned false, source stamped.
fn build_save_memory_body(item: &KonektikaMemoryItem) -> String {
    format!(
        "{{\"tool\":\"{SAVE_MEMORY_TOOL}\",\"params\":{{\"fact\":\"{}\",\"category\":\"{}\",\"source\":\"{}\",\"confidence\":{MAX_CONFIDENCE}}},\"approve_cloud\":false}}",
        json_escape(&item.fact),
        json_escape(&item.category),
        json_escape(&item.actor_source),
    )
}

/// Exact BOUND `add_connection` payload: cloud routing pinned false, source stamped.
fn build_add_connection_body(edge: &KonektikaConnectionItem) -> String {
    format!(
        "{{\"tool\":\"{ADD_CONNECTION_TOOL}\",\"params\":{{\"from_concept\":\"{}\",\"to_concept\":\"{}\",\"relation\":\"{}\",\"source\":\"{}\"}},\"approve_cloud\":false}}",
        json_escape(&edge.from_concept),
        json_escape(&edge.to_concept),
        json_escape(&edge.relation),
        ACTOR_SOURCE,
    )
}

fn send_bound_tool_call(port: u16, body: &str) -> Result<(), FeederError> {
    let reply = http_exchange(port, "POST", BOUND_CALL_ROUTE, Some(body))?;
    if !(200..300).contains(&reply.status) {
        return Err(FeederError::new(
            "DISPATCH_REJECTED",
            format!("BOUND tool call returned HTTP {}", reply.status),
        ));
    }
    if json_bool(&reply.body, "ok") == Some(false) {
        return Err(FeederError::new(
            "DISPATCH_REJECTED",
            "BOUND tool call reported ok=false",
        ));
    }
    Ok(())
}

/// Stages a batch in dry-run mode (zero sockets) or dispatches it live after the
/// governance health gate.
pub fn stage_or_dispatch_feed_batch(
    batch: &KonektikaFeedBatch,
    live_dispatch: bool,
) -> Result<KonektikaFeedReceipt, FeederError> {
    stage_or_dispatch_feed_batch_on_ports(batch, live_dispatch, GOVERNANCE_PORT, BOUND_PORT)
}

/// Port-parameterized variant of [`stage_or_dispatch_feed_batch`] used by tests.
pub fn stage_or_dispatch_feed_batch_on_ports(
    batch: &KonektikaFeedBatch,
    live_dispatch: bool,
    governance_port: u16,
    bound_port: u16,
) -> Result<KonektikaFeedReceipt, FeederError> {
    validate_batch(batch)?;

    if !live_dispatch {
        let detail = format!(
            "dry-run staging only: {} memories and {} connections validated; governance not consulted; zero sockets opened",
            batch.memories.len(),
            batch.connections.len()
        );
        let receipt_blake3 = compute_receipt_blake3(
            true,
            true,
            0,
            0,
            batch.duplicates_dropped,
            batch.secrets_blocked,
            &batch.batch_blake3,
            &detail,
        );
        return Ok(KonektikaFeedReceipt {
            dry_run: true,
            governance_ok: true,
            memories_sent: 0,
            connections_sent: 0,
            duplicates_dropped: batch.duplicates_dropped,
            secrets_blocked: batch.secrets_blocked,
            batch_blake3: batch.batch_blake3.clone(),
            receipt_blake3,
            detail,
        });
    }

    check_governance_health(governance_port)?;

    let mut memories_sent = 0usize;
    let mut connections_sent = 0usize;
    for item in &batch.memories {
        let body = build_save_memory_body(item);
        if let Err(error) = send_bound_tool_call(bound_port, &body) {
            let message = format!(
                "dispatch aborted after {memories_sent} memories and {connections_sent} connections: {}",
                error.message
            );
            return Err(FeederError::new(error.code, message));
        }
        memories_sent = memories_sent.saturating_add(1);
    }
    for edge in &batch.connections {
        let body = build_add_connection_body(edge);
        if let Err(error) = send_bound_tool_call(bound_port, &body) {
            let message = format!(
                "dispatch aborted after {memories_sent} memories and {connections_sent} connections: {}",
                error.message
            );
            return Err(FeederError::new(error.code, message));
        }
        connections_sent = connections_sent.saturating_add(1);
    }

    let detail = format!(
        "live dispatch accepted: {memories_sent} memories and {connections_sent} connections via governance :{governance_port} and bound :{bound_port}"
    );
    let receipt_blake3 = compute_receipt_blake3(
        false,
        true,
        memories_sent,
        connections_sent,
        batch.duplicates_dropped,
        batch.secrets_blocked,
        &batch.batch_blake3,
        &detail,
    );
    Ok(KonektikaFeedReceipt {
        dry_run: false,
        governance_ok: true,
        memories_sent,
        connections_sent,
        duplicates_dropped: batch.duplicates_dropped,
        secrets_blocked: batch.secrets_blocked,
        batch_blake3: batch.batch_blake3.clone(),
        receipt_blake3,
        detail,
    })
}

// ---------------------------------------------------------------------------
// Test-only socket attempt counter
// ---------------------------------------------------------------------------

#[cfg(test)]
std::thread_local! {
    static SOCKET_ATTEMPTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_socket_attempt() {
    SOCKET_ATTEMPTS.with(|cell| cell.set(cell.get().saturating_add(1)));
}

#[cfg(not(test))]
fn record_socket_attempt() {}

#[cfg(test)]
fn socket_attempts() -> u64 {
    SOCKET_ATTEMPTS.with(|cell| cell.get())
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
        let mut buffer = [0u8; 1024];
        let mut header_end = None;
        loop {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if header_end.is_none() {
                        header_end = request
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .map(|position| position + 4);
                    }
                    let complete = if let Some(head) = header_end {
                        let headers =
                            String::from_utf8_lossy(&request[..head]).to_ascii_lowercase();
                        let content_length = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        request.len() >= head.saturating_add(content_length)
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
        let (sender, receiver) = mpsc::channel();
        let payload = http_ok(body);
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let request = read_test_request(&mut stream);
                let _ = sender.send(request);
                let _ = stream.write_all(&payload);
            }
        });
        (port, receiver)
    }

    fn spawn_mock_sequence(bodies: Vec<&'static str>) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            for body in bodies {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let request = read_test_request(&mut stream);
                let _ = sender.send(request);
                let _ = stream.write_all(&http_ok(body));
            }
        });
        (port, receiver)
    }

    fn recv_required(receiver: &mpsc::Receiver<String>) -> String {
        receiver
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default()
    }

    #[test]
    fn duplicate_facts_and_edges_are_dropped_once() {
        let memories = vec![
            (
                "wright/ast".to_string(),
                "workspace has 12 symbols".to_string(),
            ),
            (
                "wright/ast".to_string(),
                "workspace has 12 symbols".to_string(),
            ),
            (
                "wright/ffi".to_string(),
                "workspace has 3 ffi edges".to_string(),
            ),
        ];
        let edges = vec![
            (
                "ast:wright-sde".to_string(),
                "ffi:wright-sde".to_string(),
                "exposes".to_string(),
            ),
            (
                "ast:wright-sde".to_string(),
                "ffi:wright-sde".to_string(),
                "exposes".to_string(),
            ),
        ];
        let batch = build_sanctioned_feed_batch("wright-sde", &memories, &edges).unwrap();
        assert_eq!(batch.memories.len(), 2);
        assert_eq!(batch.connections.len(), 1);
        assert_eq!(batch.duplicates_dropped, 2);
        assert_eq!(batch.secrets_blocked, 0);
        assert_eq!(batch.batch_blake3.len(), 64);
        assert!(
            batch
                .memories
                .iter()
                .all(|item| item.actor_source == ACTOR_SOURCE)
        );
        let again = build_sanctioned_feed_batch("wright-sde", &memories, &edges).unwrap();
        assert_eq!(batch.batch_blake3, again.batch_blake3);
    }

    #[test]
    fn secret_bearing_items_are_blocked_fail_closed() {
        let memories = vec![
            ("wright/env".to_string(), "api_key=abcd1234".to_string()),
            (
                "wright/key".to_string(),
                concat!("-----BEGIN ", "PRIVATE KEY-----").to_string(),
            ),
            ("wright/env".to_string(), "loaded .secrets.env".to_string()),
            ("wright/ok".to_string(), "clean telemetry fact".to_string()),
        ];
        let edges = vec![(
            "database".to_string(),
            "operator".to_string(),
            "password".to_string(),
        )];
        let batch = build_sanctioned_feed_batch("wright-sde", &memories, &edges).unwrap();
        assert_eq!(batch.memories.len(), 1);
        assert!(batch.connections.is_empty());
        assert_eq!(batch.secrets_blocked, 4);
        assert_eq!(batch.memories[0].fact, "clean telemetry fact");
    }

    #[test]
    fn oversized_and_empty_facts_are_rejected() {
        let oversized = "x".repeat(MAX_FACT_BYTES + 1);
        let error = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), oversized)],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, "FACT_TOO_LARGE");

        let error = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), "   ".to_string())],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, "EMPTY_FACT");

        let exact = "y".repeat(MAX_FACT_BYTES);
        let batch =
            build_sanctioned_feed_batch("wright-sde", &[("wright/ast".to_string(), exact)], &[])
                .unwrap();
        assert_eq!(batch.memories.len(), 1);
        assert_eq!(batch.memories[0].fact.len(), MAX_FACT_BYTES);
    }

    #[test]
    fn batch_limits_are_enforced() {
        let over_memories: Vec<(String, String)> = (0..=MAX_MEMORIES_PER_BATCH)
            .map(|index| ("wright/ast".to_string(), format!("symbol fact {index}")))
            .collect();
        let error = build_sanctioned_feed_batch("wright-sde", &over_memories, &[]).unwrap_err();
        assert_eq!(error.code, "BATCH_TOO_LARGE");

        let at_memories: Vec<(String, String)> = (0..MAX_MEMORIES_PER_BATCH)
            .map(|index| ("wright/ast".to_string(), format!("symbol fact {index}")))
            .collect();
        let batch = build_sanctioned_feed_batch("wright-sde", &at_memories, &[]).unwrap();
        assert_eq!(batch.memories.len(), MAX_MEMORIES_PER_BATCH);

        let over_edges: Vec<(String, String, String)> = (0..=MAX_CONNECTIONS_PER_BATCH)
            .map(|index| {
                (
                    format!("from-{index}"),
                    format!("to-{index}"),
                    "links".to_string(),
                )
            })
            .collect();
        let error = build_sanctioned_feed_batch("wright-sde", &[], &over_edges).unwrap_err();
        assert_eq!(error.code, "BATCH_TOO_LARGE");
    }

    #[test]
    fn dry_run_opens_zero_sockets_and_is_deterministic() {
        let batch = build_workspace_telemetry_feed("wright-sde", 128, 7, 2400, 61_000, 2).unwrap();
        let before = socket_attempts();
        let first = stage_or_dispatch_feed_batch(&batch, false).unwrap();
        let second = stage_or_dispatch_feed_batch(&batch, false).unwrap();
        assert_eq!(socket_attempts(), before, "dry-run must open zero sockets");
        assert!(first.dry_run);
        assert!(first.governance_ok);
        assert_eq!(first.memories_sent, 0);
        assert_eq!(first.connections_sent, 0);
        assert_eq!(first.batch_blake3, batch.batch_blake3);
        assert_eq!(first.receipt_blake3, second.receipt_blake3);
        assert_eq!(first.receipt_blake3.len(), 64);
        assert!(first.detail.contains("zero sockets"));
    }

    #[test]
    fn live_dispatch_checks_governance_and_sends_exact_payloads() {
        let (governance_port, governance_receiver) = spawn_mock_http(
            "{\"status\":\"healthy\",\"governance_available\":true,\"governance_enabled\":true}",
        );
        let (bound_port, bound_receiver) =
            spawn_mock_sequence(vec!["{\"ok\":true}", "{\"ok\":true}"]);
        let batch = build_sanctioned_feed_batch(
            "wright-sde",
            &[(
                "wright/ast".to_string(),
                "workspace has 12 symbols".to_string(),
            )],
            &[(
                "ast:wright-sde".to_string(),
                "ffi:wright-sde".to_string(),
                "crosses_boundary".to_string(),
            )],
        )
        .unwrap();

        let receipt =
            stage_or_dispatch_feed_batch_on_ports(&batch, true, governance_port, bound_port)
                .unwrap();
        assert!(!receipt.dry_run);
        assert!(receipt.governance_ok);
        assert_eq!(receipt.memories_sent, 1);
        assert_eq!(receipt.connections_sent, 1);
        assert_eq!(receipt.receipt_blake3.len(), 64);

        let governance_request = recv_required(&governance_receiver);
        assert!(governance_request.starts_with("GET /health HTTP/1.1"));
        assert!(governance_request.contains("Host: 127.0.0.1:"));

        let save_request = recv_required(&bound_receiver);
        assert!(save_request.starts_with("POST /api/bound/call HTTP/1.1"));
        assert!(save_request.contains("\"tool\":\"save_memory\""));
        assert!(save_request.contains("\"fact\":\"workspace has 12 symbols\""));
        assert!(save_request.contains("\"category\":\"wright/ast\""));
        assert!(save_request.contains("\"source\":\"wright-kerneld\""));
        assert!(save_request.contains("\"approve_cloud\":false"));
        assert!(!save_request.contains("\"approve_cloud\":true"));

        let edge_request = recv_required(&bound_receiver);
        assert!(edge_request.starts_with("POST /api/bound/call HTTP/1.1"));
        assert!(edge_request.contains("\"tool\":\"add_connection\""));
        assert!(edge_request.contains("\"from_concept\":\"ast:wright-sde\""));
        assert!(edge_request.contains("\"to_concept\":\"ffi:wright-sde\""));
        assert!(edge_request.contains("\"relation\":\"crosses_boundary\""));
        assert!(edge_request.contains("\"source\":\"wright-kerneld\""));
        assert!(edge_request.contains("\"approve_cloud\":false"));
    }

    #[test]
    fn live_dispatch_fails_closed_when_governance_is_disabled() {
        let (governance_port, _governance_receiver) = spawn_mock_http(
            "{\"status\":\"healthy\",\"governance_available\":true,\"governance_enabled\":false}",
        );
        let batch = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), "fact one".to_string())],
            &[],
        )
        .unwrap();
        let before = socket_attempts();
        let error =
            stage_or_dispatch_feed_batch_on_ports(&batch, true, governance_port, BOUND_PORT)
                .unwrap_err();
        assert_eq!(error.code, "GOVERNANCE_BLOCKED");
        assert_eq!(
            socket_attempts() - before,
            1,
            "only the governance health probe may dial"
        );
    }

    #[test]
    fn live_dispatch_fails_closed_when_governance_is_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let batch = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), "fact one".to_string())],
            &[],
        )
        .unwrap();
        let error =
            stage_or_dispatch_feed_batch_on_ports(&batch, true, port, BOUND_PORT).unwrap_err();
        assert_eq!(error.code, "GOVERNANCE_BLOCKED");
    }

    #[test]
    fn telemetry_feed_is_rich_structured_and_deterministic() {
        let batch =
            build_workspace_telemetry_feed("wright-sde", 1200, 42, 2400, 61_000, 3).unwrap();
        assert!(batch.memories.len() >= 3);
        assert!(batch.connections.len() >= 4);
        assert!(
            batch
                .memories
                .iter()
                .all(|item| item.fact.len() <= MAX_FACT_BYTES)
        );
        assert!(
            batch
                .memories
                .iter()
                .any(|item| item.fact.contains("1200 symbols"))
        );
        assert!(
            batch
                .memories
                .iter()
                .any(|item| item.fact.contains("nominal"))
        );
        assert!(
            batch
                .connections
                .iter()
                .any(|edge| edge.relation == "generates_heat")
        );
        let hot = build_workspace_telemetry_feed("wright-sde", 1200, 42, 2400, 91_000, 3).unwrap();
        assert!(
            hot.memories
                .iter()
                .any(|item| item.fact.contains("throttle-risk"))
        );
        let again =
            build_workspace_telemetry_feed("wright-sde", 1200, 42, 2400, 61_000, 3).unwrap();
        assert_eq!(batch.batch_blake3, again.batch_blake3);
    }

    #[test]
    fn tampered_batch_is_rejected_before_any_socket() {
        let mut batch = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), "original fact".to_string())],
            &[],
        )
        .unwrap();
        batch.memories[0].fact = "tampered fact".to_string();
        let before = socket_attempts();
        let error = stage_or_dispatch_feed_batch(&batch, false).unwrap_err();
        assert_eq!(error.code, "HASH_MISMATCH");
        assert_eq!(socket_attempts(), before);

        let mut batch = build_sanctioned_feed_batch(
            "wright-sde",
            &[("wright/ast".to_string(), "original fact".to_string())],
            &[],
        )
        .unwrap();
        batch.batch_blake3 = "0".repeat(64);
        let error = stage_or_dispatch_feed_batch(&batch, false).unwrap_err();
        assert_eq!(error.code, "BATCH_DIGEST_MISMATCH");
    }

    #[test]
    fn honeypot_ports_are_blocked_before_any_socket() {
        let routes = sanctioned_feed_routes();
        assert_eq!(routes[0], (KONEKTIKA_PORT, KONEKTIKA_MEMORY_ROUTE));
        assert_eq!(routes[1], (BOUND_PORT, BOUND_CALL_ROUTE));
        let before = socket_attempts();
        for port in OSS_HONEYPOT_PORTS {
            let error = http_exchange(port, "GET", "/health", None).unwrap_err();
            assert_eq!(error.code, "POLICY_BLOCKED", "port {port}");
        }
        assert_eq!(
            socket_attempts(),
            before,
            "honeypot rejections must happen before any socket attempt"
        );
    }
}
