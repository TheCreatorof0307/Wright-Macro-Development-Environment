//! WOSB v1 (Wright OS Sovereign Bridge) framed protocol engine for the QEMU
//! guest COM2 line bridge between bare-metal `wright-oss` and host
//! `wright-kerneld`.
//!
//! The guest side of the bridge is a bare-metal C UART driver on the QEMU
//! `-serial chardev:com2` port (`0x2F8`), so the wire format is deliberately
//! ASCII-safe, newline-delimited and parser-trivial: no JSON, no length
//! prefixes, no binary encodings that would drag a parser into ring 0. The
//! host side dispatches validated requests to the Konektika SEI (native
//! `:8767` / KRE `:9111`), TENSA/NII immune posture, BOUND (`:8792`,
//! `approve_cloud=false`) and the Compute Mesh through callbacks wired in
//! `main.rs`.
//!
//! This module itself performs no network, filesystem or database I/O of any
//! kind: it depends only on `std` and the in-crate `crate::vcs::blake3_hex`
//! digest helper, and it never speaks to NIM `:8030`, any cloud LLM, the
//! `tensa-decoy.service` honeypot ports, or `~/.qwen/konektika.db`.
//!
//! ## Wire format (frozen, WOSB1)
//!
//! ```text
//! Request:  WOSB1 REQ <seq:u64> <op> <flags_hex:u32> <payload_escaped> <blake3_16hex>\n
//! Response: WOSB1 RSP <seq:u64> <status:OK|ERR|DENY> <engine> <payload_escaped> <blake3_16hex>\n
//! ```
//!
//! - A frame is at most [`MAX_WOSB_FRAME_BYTES`] (4096) bytes including the
//!   terminating `\n`, and contains printable ASCII (0x20-0x7E) only.
//! - `<seq>` is canonical decimal (no sign, no leading zeros), `<flags_hex>` is
//!   exactly eight lowercase hex digits.
//! - `<blake3_16hex>` is the first 16 lowercase hex characters of
//!   `blake3_hex(b"WOSB1|<dir>|<seq>|<field3>|<field4>|<payload>")`, where
//!   `field3`/`field4` are `op`/`flags_hex` for requests and
//!   `status`/`engine` for responses. Every UART bit flip, truncation or
//!   spoofed field breaks the MAC immediately.
//! - Payloads are percent-escaped by [`escape_wosb_payload`] (`%` -> `%25`,
//!   space -> `%20`, `\n` -> `%0A`, `\r` -> `%0D`, `\t` -> `%09`, every other
//!   non-printable byte -> `%XX`), so a payload can never inject a delimiter,
//!   a newline or a control byte into the frame. Empty payloads are carried as
//!   an empty field (two consecutive spaces).
//!
//! ## Guest operations
//!
//! | Wire token | Variant | Tier | Loopback |
//! |---|---|---|---|
//! | `PING` | [`VmBridgeOp::Ping`] | 0 | no |
//! | `ASK_KONEKTIKA` | [`VmBridgeOp::AskKonektika`] | 0 | yes |
//! | `IMMUNE_STATUS` | [`VmBridgeOp::ImmunePosture`] | 0 | no |
//! | `MESH_STATUS` | [`VmBridgeOp::ComputeMeshStatus`] | 0 | no |
//! | `SEI_TELEMETRY` | [`VmBridgeOp::KonektikaTelemetry`] | 0 | no |
//! | `FEED_DRYRUN` | [`VmBridgeOp::FeederStageDryRun`] | 1 | no |
//! | `BOUND_FIND` | [`VmBridgeOp::BoundDiscover`] | 0 | yes |
//! | `WORKFLOW_PLAN` | [`VmBridgeOp::SovereignWorkflowPlan`] | 0 | no |
//!
//! Tier 0 operations are read-only or air-gap safe. Tier 1 operations are
//! active but socketless (a redacted, zero-socket dry-run batch receipt), so a
//! policy capped at [`VmBridgePolicy::max_tier`] `0` denies them.
//!
//! ## Security invariants
//!
//! 1. **Fail closed**: malformed, oversized, non-printable, non-canonical,
//!    MAC-invalid or injection-bearing frames are rejected; corrupt frames are
//!    counted and never reach the handler.
//! 2. **Replay protection**: [`serve_bridge_stream`] enforces strictly
//!    monotonic `seq` per session; a replayed or reordered frame is answered
//!    with a signed `DENY` and never dispatched.
//! 3. **Air-gap default**: [`VmBridgePolicy::default`] has
//!    `allow_loopback == false` and `max_tier == 0`, so loopback operations and
//!    tier 1 operations are denied unless the operator opts in.
//! 4. **Injection hard-block**: request payloads mentioning NIM `:8030`,
//!    cloud LLM vendors, honeypot ports, `rm -rf` families or
//!    `konektika.db` write verbs are rejected in [`decode_request_frame`].
//! 5. **Bounded**: frames, engine tokens and per-session frame counts are all
//!    capped, so a hostile guest cannot grow host memory without bound.
//! 6. **Tamper-evident sessions**: [`VmBridgeSessionStats::session_blake3`]
//!    digests the full transcript of frames written and events observed.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use std::fmt;
use std::io::{BufRead, Read, Write};

/// Protocol magic and version prefix shared by every WOSB v1 frame.
pub const WOSB_PROTOCOL_VERSION: &str = "WOSB1";

/// Hard upper bound on one complete frame, including the terminating `\n`.
pub const MAX_WOSB_FRAME_BYTES: usize = 4096;

/// Length of the truncated BLAKE3 frame MAC carried on the wire.
pub const WOSB_MAC16_LEN: usize = 16;

/// Hard upper bound on an engine token carried in a response frame.
pub const MAX_WOSB_ENGINE_TOKEN_LEN: usize = 48;

/// Request direction tag.
pub const WOSB_DIR_REQUEST: &str = "REQ";

/// Response direction tag.
pub const WOSB_DIR_RESPONSE: &str = "RSP";

/// Successful response status.
pub const WOSB_STATUS_OK: &str = "OK";

/// Failed response status.
pub const WOSB_STATUS_ERR: &str = "ERR";

/// Policy-denied response status.
pub const WOSB_STATUS_DENY: &str = "DENY";

/// Engine token used by the bridge itself for protocol-level responses.
pub const WOSB_ENGINE_BRIDGE: &str = "wosb-bridge";

/// Engine token used for policy denials.
pub const WOSB_ENGINE_POLICY: &str = "wosb-policy";

/// NIM thinking proxy port that must never appear in a bridged payload.
pub const WOSB_BLOCKED_NIM_PORT: u16 = 8030;

/// `tensa-decoy.service` honeypot ports that must never appear in a payload.
pub const WOSB_HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];

/// Colon-prefixed port markers rejected in request payloads, in the order
/// NIM first, then honeypots. Kept in sync with [`WOSB_BLOCKED_NIM_PORT`] and
/// [`WOSB_HONEYPOT_PORTS`] by a unit test.
const BLOCKED_PORT_MARKERS: [&str; 5] = [":8030", ":2222", ":3307", ":5433", ":6380"];

/// Cloud / external LLM vendor markers rejected (case-insensitive) in request
/// payloads.
const BLOCKED_CLOUD_LLM_MARKERS: [&str; 10] = [
    "openai",
    "anthropic",
    "gemini",
    "bedrock",
    "huggingface",
    "groq",
    "mistral",
    "cohere",
    "replicate",
    "together.ai",
];

/// Destructive shell markers rejected (after case folding and whitespace
/// normalization) in request payloads.
const BLOCKED_DESTRUCTIVE_MARKERS: [&str; 7] = [
    "rm -rf",
    "rm -fr",
    "rm -r -f",
    "rm -f -r",
    "rm --recursive --force",
    "rm --force --recursive",
    "--no-preserve-root",
];

/// SQLite write verbs that, combined with a `konektika.db` mention, are
/// rejected in request payloads.
const BLOCKED_DB_WRITE_VERBS: [&str; 13] = [
    "insert", "update", "delete", "drop", "alter", "replace", "attach", "detach", "vacuum",
    "pragma", "truncate", "create", "write",
];

// ---------------------------------------------------------------------------
// Stable error codes
// ---------------------------------------------------------------------------

/// Frame exceeded [`MAX_WOSB_FRAME_BYTES`].
pub const WOSB_CODE_FRAME_TOO_LARGE: &str = "FRAME_TOO_LARGE";
/// Frame was empty.
pub const WOSB_CODE_EMPTY_FRAME: &str = "EMPTY_FRAME";
/// Frame carried a non-printable or non-ASCII byte.
pub const WOSB_CODE_NON_PRINTABLE: &str = "NON_PRINTABLE";
/// Frame did not start with [`WOSB_PROTOCOL_VERSION`].
pub const WOSB_CODE_BAD_PREFIX: &str = "BAD_PREFIX";
/// Frame carried the wrong direction tag.
pub const WOSB_CODE_BAD_DIRECTION: &str = "BAD_DIRECTION";
/// Frame did not have exactly seven space-separated fields.
pub const WOSB_CODE_BAD_FIELD_COUNT: &str = "BAD_FIELD_COUNT";
/// Sequence number was not canonical decimal `u64`.
pub const WOSB_CODE_BAD_SEQ: &str = "BAD_SEQ";
/// Operation token was unknown.
pub const WOSB_CODE_BAD_OP: &str = "BAD_OP";
/// Flags field was not eight lowercase hex digits.
pub const WOSB_CODE_BAD_FLAGS: &str = "BAD_FLAGS";
/// Frame MAC was malformed or did not match the frame contents.
pub const WOSB_CODE_BAD_MAC: &str = "BAD_MAC";
/// Percent escape was truncated, non-hex or produced invalid UTF-8.
pub const WOSB_CODE_BAD_ESCAPE: &str = "BAD_ESCAPE";
/// Payload decoded to a NUL byte.
pub const WOSB_CODE_NUL_BYTE: &str = "NUL_BYTE";
/// Payload carried a literal or decoded control byte.
pub const WOSB_CODE_CONTROL_BYTE: &str = "CONTROL_BYTE";
/// Payload carried a hard-blocked injection marker.
pub const WOSB_CODE_INJECTION_BLOCKED: &str = "INJECTION_BLOCKED";
/// Response status was not `OK`, `ERR` or `DENY`.
pub const WOSB_CODE_BAD_STATUS: &str = "BAD_STATUS";
/// Engine token was empty, overlong or contained illegal characters.
pub const WOSB_CODE_BAD_ENGINE: &str = "BAD_ENGINE";
/// Underlying reader or writer failed.
pub const WOSB_CODE_IO_ERROR: &str = "IO_ERROR";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Fail-closed WOSB error with a stable machine-readable [`code`](Self::code)
/// and a human-readable [`message`](Self::message).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmBridgeError {
    /// Stable error code, one of the `WOSB_CODE_*` constants.
    pub code: String,
    /// Human-readable explanation. Never contains the raw offending payload.
    pub message: String,
}

impl VmBridgeError {
    /// Builds a new error from a code and message.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for VmBridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "WOSB {}: {}", self.code, self.message)
    }
}

impl std::error::Error for VmBridgeError {}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Guest operations understood by the WOSB v1 bridge.
///
/// The numeric `tier` classifies the host-side effect: tier 0 operations are
/// read-only or air-gap safe, tier 1 operations are active but socketless.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VmBridgeOp {
    /// Liveness probe, answered locally by the bridge.
    Ping,
    /// Natural-language or analytical query routed to the Konektika SEI
    /// (native `:8767` / KRE `:9111`). Requires loopback opt-in.
    AskKonektika,
    /// Immune posture snapshot from TENSA shared memory, Countersign and
    /// optionally NII.
    ImmunePosture,
    /// Air-gap safe WheatML and Manta-Ray compute mesh status.
    ComputeMeshStatus,
    /// Read-only Konektika developmental stage and gate progress telemetry.
    KonektikaTelemetry,
    /// Zero-socket, redacted feeder dry-run batch receipt (tier 1).
    FeederStageDryRun,
    /// Read-only BOUND capability search on `:8792` with
    /// `approve_cloud=false`. Requires loopback opt-in.
    BoundDiscover,
    /// Deterministic Kahn topological synthesis of a sovereign workflow DAG.
    SovereignWorkflowPlan,
}

impl VmBridgeOp {
    /// Every operation, in wire-table order.
    pub const ALL: [VmBridgeOp; 8] = [
        VmBridgeOp::Ping,
        VmBridgeOp::AskKonektika,
        VmBridgeOp::ImmunePosture,
        VmBridgeOp::ComputeMeshStatus,
        VmBridgeOp::KonektikaTelemetry,
        VmBridgeOp::FeederStageDryRun,
        VmBridgeOp::BoundDiscover,
        VmBridgeOp::SovereignWorkflowPlan,
    ];

    /// Canonical wire token for this operation.
    pub fn token(self) -> &'static str {
        match self {
            VmBridgeOp::Ping => "PING",
            VmBridgeOp::AskKonektika => "ASK_KONEKTIKA",
            VmBridgeOp::ImmunePosture => "IMMUNE_STATUS",
            VmBridgeOp::ComputeMeshStatus => "MESH_STATUS",
            VmBridgeOp::KonektikaTelemetry => "SEI_TELEMETRY",
            VmBridgeOp::FeederStageDryRun => "FEED_DRYRUN",
            VmBridgeOp::BoundDiscover => "BOUND_FIND",
            VmBridgeOp::SovereignWorkflowPlan => "WORKFLOW_PLAN",
        }
    }

    /// Parses a canonical wire token. Matching is exact and case-sensitive.
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "PING" => Some(VmBridgeOp::Ping),
            "ASK_KONEKTIKA" => Some(VmBridgeOp::AskKonektika),
            "IMMUNE_STATUS" => Some(VmBridgeOp::ImmunePosture),
            "MESH_STATUS" => Some(VmBridgeOp::ComputeMeshStatus),
            "SEI_TELEMETRY" => Some(VmBridgeOp::KonektikaTelemetry),
            "FEED_DRYRUN" => Some(VmBridgeOp::FeederStageDryRun),
            "BOUND_FIND" => Some(VmBridgeOp::BoundDiscover),
            "WORKFLOW_PLAN" => Some(VmBridgeOp::SovereignWorkflowPlan),
            _ => None,
        }
    }

    /// Policy tier: `0` for read-only / air-gap safe, `1` for active dry-run.
    pub fn tier(self) -> u8 {
        match self {
            VmBridgeOp::FeederStageDryRun => 1,
            _ => 0,
        }
    }

    /// Whether the host-side handler needs loopback network access.
    pub fn requires_loopback(self) -> bool {
        matches!(self, VmBridgeOp::AskKonektika | VmBridgeOp::BoundDiscover)
    }
}

// ---------------------------------------------------------------------------
// Frames and policy
// ---------------------------------------------------------------------------

/// A decoded, MAC-verified WOSB request frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmBridgeRequest {
    /// Guest sequence number, strictly monotonic per session.
    pub seq: u64,
    /// Parsed operation.
    pub op: VmBridgeOp,
    /// Opaque 32-bit caller flags, echoed and MAC-covered.
    pub flags: u32,
    /// Unescaped payload text.
    pub payload: String,
    /// The 16-hex MAC exactly as received on the wire.
    pub frame_mac16: String,
}

/// A decoded, MAC-verified WOSB response frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmBridgeResponse {
    /// Sequence number of the request this response answers.
    pub seq: u64,
    /// One of `OK`, `ERR` or `DENY`.
    pub status: String,
    /// Engine that produced the response, e.g. `wright-kerneld`.
    pub engine: String,
    /// Unescaped payload text.
    pub payload: String,
    /// The 16-hex MAC exactly as received on the wire.
    pub frame_mac16: String,
}

/// Session policy enforced by [`serve_bridge_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmBridgePolicy {
    /// Whether loopback operations ([`VmBridgeOp::AskKonektika`],
    /// [`VmBridgeOp::BoundDiscover`]) may be dispatched.
    pub allow_loopback: bool,
    /// Highest dispatchable [`VmBridgeOp::tier`].
    pub max_tier: u8,
    /// Hard cap on complete frames consumed per session.
    pub max_frames_per_session: u32,
}

impl Default for VmBridgePolicy {
    /// Strict air-gap default: no loopback, tier 0 only, 256 frames.
    fn default() -> Self {
        Self {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 256,
        }
    }
}

/// Tamper-evident summary of one [`serve_bridge_stream`] session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmBridgeSessionStats {
    /// Complete newline-terminated frames consumed.
    pub frames_received: u32,
    /// Frames dispatched to the handler with a response written.
    pub frames_ok: u32,
    /// Frames rejected by replay or policy checks (signed `DENY` written).
    pub frames_denied: u32,
    /// Frames rejected as malformed, MAC-invalid or oversized.
    pub frames_corrupt: u32,
    /// Highest MAC-verified request sequence number observed.
    pub last_seq: u64,
    /// BLAKE3 hex digest of the full session transcript.
    pub session_blake3: String,
}

// ---------------------------------------------------------------------------
// Payload escaping
// ---------------------------------------------------------------------------

/// Renders one hex nibble as a lowercase hex character.
fn hex_digit(nibble: u8) -> char {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    HEX[(nibble & 0x0F) as usize]
}

/// Decodes one ASCII hex character, accepting both cases.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-escapes a payload into printable ASCII with no spaces.
///
/// `%` becomes `%25`, space `%20`, `\n` `%0A`, `\r` `%0D`, `\t` `%09`, and
/// every other non-printable byte `%XX` (uppercase hex). The transform is
/// lossless for arbitrary bytes; [`unescape_wosb_payload`] is the strict
/// inverse that additionally rejects NUL and hostile control bytes.
pub fn escape_wosb_payload(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'%' => escaped.push_str("%25"),
            b' ' => escaped.push_str("%20"),
            b'\n' => escaped.push_str("%0A"),
            b'\r' => escaped.push_str("%0D"),
            b'\t' => escaped.push_str("%09"),
            0x21..=0x7E => escaped.push(byte as char),
            _ => {
                escaped.push('%');
                escaped.push(hex_digit(byte >> 4).to_ascii_uppercase());
                escaped.push(hex_digit(byte & 0x0F).to_ascii_uppercase());
            }
        }
    }
    escaped
}

/// Strictly reverses [`escape_wosb_payload`].
///
/// Literal printable ASCII passes through; `%XX` sequences decode to bytes.
/// The result is rejected when an escape is truncated or non-hex, when a NUL
/// byte is decoded, when a control byte other than `\n`, `\r` or `\t` is
/// decoded (or appears literally), or when the decoded bytes are not valid
/// UTF-8.
pub fn unescape_wosb_payload(escaped: &str) -> Result<String, VmBridgeError> {
    let bytes = escaped.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len() {
                return Err(VmBridgeError::new(
                    WOSB_CODE_BAD_ESCAPE,
                    "truncated percent escape at end of payload",
                ));
            }
            let high = hex_value(bytes[index + 1]).ok_or_else(|| {
                VmBridgeError::new(WOSB_CODE_BAD_ESCAPE, "percent escape has non-hex digits")
            })?;
            let low = hex_value(bytes[index + 2]).ok_or_else(|| {
                VmBridgeError::new(WOSB_CODE_BAD_ESCAPE, "percent escape has non-hex digits")
            })?;
            let value = (high << 4) | low;
            match value {
                0x00 => {
                    return Err(VmBridgeError::new(
                        WOSB_CODE_NUL_BYTE,
                        "NUL byte is not permitted in a WOSB payload",
                    ));
                }
                b'\n' | b'\r' | b'\t' => decoded.push(value),
                0x01..=0x1F | 0x7F => {
                    return Err(VmBridgeError::new(
                        WOSB_CODE_CONTROL_BYTE,
                        "control byte is not permitted in a WOSB payload",
                    ));
                }
                _ => decoded.push(value),
            }
            index += 3;
        } else if byte.is_ascii_graphic() || byte == b' ' {
            decoded.push(byte);
            index += 1;
        } else {
            return Err(VmBridgeError::new(
                WOSB_CODE_CONTROL_BYTE,
                "literal control or non-ASCII byte in payload",
            ));
        }
    }
    String::from_utf8(decoded)
        .map_err(|_| VmBridgeError::new(WOSB_CODE_BAD_ESCAPE, "payload is not valid UTF-8"))
}

// ---------------------------------------------------------------------------
// Frame MAC
// ---------------------------------------------------------------------------

/// Computes the truncated 16-hex frame MAC over the canonical field tuple.
fn frame_mac16(direction: &str, seq: u64, field3: &str, field4: &str, payload: &str) -> String {
    let canonical = format!("WOSB1|{direction}|{seq}|{field3}|{field4}|{payload}");
    blake3_hex(canonical.as_bytes())
        .chars()
        .take(WOSB_MAC16_LEN)
        .collect()
}

/// Compares two MAC strings without early exit.
fn mac_matches(expected: &str, provided: &str) -> bool {
    let expected = expected.as_bytes();
    let provided = provided.as_bytes();
    if expected.len() != provided.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(provided.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

// ---------------------------------------------------------------------------
// Field validation
// ---------------------------------------------------------------------------

/// Splits one frame line into its seven fields after structural validation.
fn tokenize_frame<'a>(line: &'a str, direction: &str) -> Result<[&'a str; 7], VmBridgeError> {
    let content = line.strip_suffix('\n').unwrap_or(line);
    if content.len() >= MAX_WOSB_FRAME_BYTES {
        return Err(VmBridgeError::new(
            WOSB_CODE_FRAME_TOO_LARGE,
            format!(
                "frame content is {} bytes, maximum is {}",
                content.len(),
                MAX_WOSB_FRAME_BYTES - 1
            ),
        ));
    }
    if content.is_empty() {
        return Err(VmBridgeError::new(WOSB_CODE_EMPTY_FRAME, "frame is empty"));
    }
    if !content.bytes().all(|byte| (0x20..=0x7E).contains(&byte)) {
        return Err(VmBridgeError::new(
            WOSB_CODE_NON_PRINTABLE,
            "frame contains a non-printable or non-ASCII byte",
        ));
    }
    let mut fields = [""; 7];
    let mut count = 0;
    for token in content.split(' ') {
        if count == fields.len() {
            return Err(VmBridgeError::new(
                WOSB_CODE_BAD_FIELD_COUNT,
                "frame has more than seven fields",
            ));
        }
        fields[count] = token;
        count += 1;
    }
    if count != fields.len() {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_FIELD_COUNT,
            format!("frame has {count} fields, expected 7"),
        ));
    }
    if fields[0] != WOSB_PROTOCOL_VERSION {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_PREFIX,
            "frame does not start with the WOSB1 magic",
        ));
    }
    if fields[1] != direction {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_DIRECTION,
            format!("frame direction is not {direction}"),
        ));
    }
    Ok(fields)
}

/// Parses a canonical decimal `u64` (digits only, no leading zeros).
fn parse_canonical_seq(token: &str) -> Result<u64, VmBridgeError> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_SEQ,
            "sequence number is not an unsigned decimal integer",
        ));
    }
    let seq: u64 = token
        .parse()
        .map_err(|_| VmBridgeError::new(WOSB_CODE_BAD_SEQ, "sequence number overflows u64"))?;
    if seq.to_string() != token {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_SEQ,
            "sequence number is not canonical decimal",
        ));
    }
    Ok(seq)
}

/// Parses eight lowercase hex digits into a `u32`.
fn parse_flags_hex(token: &str) -> Result<u32, VmBridgeError> {
    if token.len() != 8
        || !token
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_FLAGS,
            "flags must be exactly eight lowercase hex digits",
        ));
    }
    u32::from_str_radix(token, 16)
        .map_err(|_| VmBridgeError::new(WOSB_CODE_BAD_FLAGS, "flags are not a valid u32"))
}

/// Validates a 16-character lowercase hex MAC field.
fn validate_mac16(token: &str) -> Result<(), VmBridgeError> {
    if token.len() != WOSB_MAC16_LEN
        || !token
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_MAC,
            "frame MAC must be exactly 16 lowercase hex digits",
        ));
    }
    Ok(())
}

/// Validates a response status token.
fn validate_status(status: &str) -> Result<(), VmBridgeError> {
    match status {
        WOSB_STATUS_OK | WOSB_STATUS_ERR | WOSB_STATUS_DENY => Ok(()),
        _ => Err(VmBridgeError::new(
            WOSB_CODE_BAD_STATUS,
            "status must be one of OK, ERR or DENY",
        )),
    }
}

/// Validates an engine token: 1-48 chars of `[A-Za-z0-9._-]`.
fn validate_engine(engine: &str) -> Result<(), VmBridgeError> {
    let legal = engine
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if engine.is_empty() || engine.len() > MAX_WOSB_ENGINE_TOKEN_LEN || !legal {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_ENGINE,
            "engine token must be 1-48 chars of [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Injection hard-block
// ---------------------------------------------------------------------------

/// Builds the failure for one blocked marker category. Only the marker from
/// our own constant list is echoed, never the raw payload.
fn blocked_marker(marker: &str) -> VmBridgeError {
    VmBridgeError::new(
        WOSB_CODE_INJECTION_BLOCKED,
        format!("payload contains hard-blocked marker {marker:?}"),
    )
}

/// Scans an unescaped request payload for forbidden injection markers.
///
/// This is defense in depth: the primary boundary remains that host handlers
/// never pass guest payloads to a shell, SQL writer or socket opener.
fn scan_forbidden_markers(payload: &str) -> Result<(), VmBridgeError> {
    let lowered = payload.to_ascii_lowercase();
    for marker in BLOCKED_PORT_MARKERS {
        if lowered.contains(marker) {
            return Err(blocked_marker(marker));
        }
    }
    if lowered
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|token| token == "8030")
    {
        return Err(blocked_marker("8030"));
    }
    for vendor in BLOCKED_CLOUD_LLM_MARKERS {
        if lowered.contains(vendor) {
            return Err(blocked_marker(vendor));
        }
    }
    let normalized = lowered.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in BLOCKED_DESTRUCTIVE_MARKERS {
        if normalized.contains(marker) {
            return Err(blocked_marker(marker));
        }
    }
    if lowered.contains("konektika.db") {
        for verb in BLOCKED_DB_WRITE_VERBS {
            if lowered.contains(verb) {
                return Err(blocked_marker("konektika.db write"));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Frame encoding
// ---------------------------------------------------------------------------

/// Encodes one request frame, terminated by `\n`.
pub fn encode_request_frame(
    seq: u64,
    op: VmBridgeOp,
    flags: u32,
    payload: &str,
) -> Result<String, VmBridgeError> {
    let escaped = escape_wosb_payload(payload);
    let flags_hex = format!("{flags:08x}");
    let mac16 = frame_mac16(WOSB_DIR_REQUEST, seq, op.token(), &flags_hex, &escaped);
    let frame = format!(
        "{WOSB_PROTOCOL_VERSION} {WOSB_DIR_REQUEST} {seq} {} {flags_hex} {escaped} {mac16}\n",
        op.token()
    );
    if frame.len() > MAX_WOSB_FRAME_BYTES {
        return Err(VmBridgeError::new(
            WOSB_CODE_FRAME_TOO_LARGE,
            format!(
                "encoded frame is {} bytes, maximum is {}",
                frame.len(),
                MAX_WOSB_FRAME_BYTES
            ),
        ));
    }
    Ok(frame)
}

/// Encodes one response frame, terminated by `\n`.
pub fn encode_response_frame(
    seq: u64,
    status: &str,
    engine: &str,
    payload: &str,
) -> Result<String, VmBridgeError> {
    validate_status(status)?;
    validate_engine(engine)?;
    let escaped = escape_wosb_payload(payload);
    let mac16 = frame_mac16(WOSB_DIR_RESPONSE, seq, status, engine, &escaped);
    let frame = format!(
        "{WOSB_PROTOCOL_VERSION} {WOSB_DIR_RESPONSE} {seq} {status} {engine} {escaped} {mac16}\n"
    );
    if frame.len() > MAX_WOSB_FRAME_BYTES {
        return Err(VmBridgeError::new(
            WOSB_CODE_FRAME_TOO_LARGE,
            format!(
                "encoded frame is {} bytes, maximum is {}",
                frame.len(),
                MAX_WOSB_FRAME_BYTES
            ),
        ));
    }
    Ok(frame)
}

// ---------------------------------------------------------------------------
// Frame decoding
// ---------------------------------------------------------------------------

/// Decodes and authenticates one request frame.
///
/// Rejects frames that are oversized, non-printable, non-canonical, carry an
/// unknown operation, fail the BLAKE3 MAC, carry NUL/control bytes, or carry a
/// hard-blocked injection marker.
pub fn decode_request_frame(line: &str) -> Result<VmBridgeRequest, VmBridgeError> {
    let fields = tokenize_frame(line, WOSB_DIR_REQUEST)?;
    let seq = parse_canonical_seq(fields[2])?;
    let op = VmBridgeOp::from_token(fields[3]).ok_or_else(|| {
        VmBridgeError::new(
            WOSB_CODE_BAD_OP,
            format!("unknown operation token {:?}", fields[3]),
        )
    })?;
    let flags_hex = fields[4];
    let flags = parse_flags_hex(flags_hex)?;
    let payload_wire = fields[5];
    let mac16 = fields[6];
    validate_mac16(mac16)?;
    let expected = frame_mac16(WOSB_DIR_REQUEST, seq, op.token(), flags_hex, payload_wire);
    if !mac_matches(&expected, mac16) {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_MAC,
            "request frame MAC does not match its contents",
        ));
    }
    let payload = unescape_wosb_payload(payload_wire)?;
    scan_forbidden_markers(&payload)?;
    Ok(VmBridgeRequest {
        seq,
        op,
        flags,
        payload,
        frame_mac16: mac16.to_string(),
    })
}

/// Decodes and authenticates one response frame.
pub fn decode_response_frame(line: &str) -> Result<VmBridgeResponse, VmBridgeError> {
    let fields = tokenize_frame(line, WOSB_DIR_RESPONSE)?;
    let seq = parse_canonical_seq(fields[2])?;
    let status = fields[3];
    validate_status(status)?;
    let engine = fields[4];
    validate_engine(engine)?;
    let payload_wire = fields[5];
    let mac16 = fields[6];
    validate_mac16(mac16)?;
    let expected = frame_mac16(WOSB_DIR_RESPONSE, seq, status, engine, payload_wire);
    if !mac_matches(&expected, mac16) {
        return Err(VmBridgeError::new(
            WOSB_CODE_BAD_MAC,
            "response frame MAC does not match its contents",
        ));
    }
    let payload = unescape_wosb_payload(payload_wire)?;
    Ok(VmBridgeResponse {
        seq,
        status: status.to_string(),
        engine: engine.to_string(),
        payload,
        frame_mac16: mac16.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Stream server
// ---------------------------------------------------------------------------

/// Writes one signed response frame and appends it to the session transcript.
fn emit_response<W: Write>(
    writer: &mut W,
    transcript: &mut String,
    seq: u64,
    status: &str,
    engine: &str,
    payload: &str,
) -> Result<(), VmBridgeError> {
    let frame = encode_response_frame(seq, status, engine, payload)?;
    writer.write_all(frame.as_bytes()).map_err(|error| {
        VmBridgeError::new(WOSB_CODE_IO_ERROR, format!("bridge write failed: {error}"))
    })?;
    transcript.push_str(frame.trim_end_matches('\n'));
    transcript.push('\n');
    Ok(())
}

/// Serves one WOSB session over a guest reader and a host writer.
///
/// For every complete frame the function:
///
/// 1. enforces the 4096-byte frame cap and counts the frame,
/// 2. enforces [`VmBridgePolicy::max_frames_per_session`],
/// 3. decodes and authenticates it (corrupt frames are counted, never
///    dispatched and never answered),
/// 4. enforces strictly monotonic `seq` replay protection,
/// 5. enforces [`VmBridgePolicy::allow_loopback`] and
///    [`VmBridgePolicy::max_tier`],
/// 6. calls `handler` and writes its signed response.
///
/// Policy and replay denials are answered with a signed `DENY` frame. The
/// returned [`VmBridgeSessionStats::session_blake3`] digests the transcript of
/// every frame written plus every corrupt/limit event observed, so any
/// divergence between two runs is detectable.
pub fn serve_bridge_stream<R, W, F>(
    mut reader: R,
    mut writer: W,
    policy: &VmBridgePolicy,
    mut handler: F,
) -> Result<VmBridgeSessionStats, VmBridgeError>
where
    R: BufRead,
    W: Write,
    F: FnMut(&VmBridgeRequest) -> (String, String, String),
{
    let mut stats = VmBridgeSessionStats {
        frames_received: 0,
        frames_ok: 0,
        frames_denied: 0,
        frames_corrupt: 0,
        last_seq: 0,
        session_blake3: String::new(),
    };
    let mut transcript = String::new();
    let mut last_seq: Option<u64> = None;

    loop {
        let mut line = String::new();
        let read = {
            let mut bounded = reader.by_ref().take(MAX_WOSB_FRAME_BYTES as u64 + 1);
            bounded.read_line(&mut line).map_err(|error| {
                VmBridgeError::new(WOSB_CODE_IO_ERROR, format!("bridge read failed: {error}"))
            })?
        };
        if read == 0 {
            break;
        }
        if line.len() > MAX_WOSB_FRAME_BYTES {
            stats.frames_corrupt = stats.frames_corrupt.saturating_add(1);
            transcript.push_str("!CORRUPT ");
            transcript.push_str(WOSB_CODE_FRAME_TOO_LARGE);
            transcript.push('\n');
            return Err(VmBridgeError::new(
                WOSB_CODE_FRAME_TOO_LARGE,
                "frame exceeds the 4096-byte WOSB limit",
            ));
        }
        if !line.ends_with('\n') {
            stats.frames_corrupt = stats.frames_corrupt.saturating_add(1);
            transcript.push_str("!CORRUPT TRUNCATED\n");
            break;
        }
        stats.frames_received = stats.frames_received.saturating_add(1);
        if stats.frames_received > policy.max_frames_per_session {
            stats.frames_denied = stats.frames_denied.saturating_add(1);
            if let Ok(request) = decode_request_frame(&line) {
                emit_response(
                    &mut writer,
                    &mut transcript,
                    request.seq,
                    WOSB_STATUS_DENY,
                    WOSB_ENGINE_POLICY,
                    "session frame limit exceeded",
                )?;
            }
            transcript.push_str("!LIMIT\n");
            break;
        }
        let request = match decode_request_frame(&line) {
            Ok(request) => request,
            Err(error) => {
                stats.frames_corrupt = stats.frames_corrupt.saturating_add(1);
                transcript.push_str("!CORRUPT ");
                transcript.push_str(&error.code);
                transcript.push('\n');
                continue;
            }
        };
        if let Some(previous) = last_seq {
            if request.seq <= previous {
                stats.frames_denied = stats.frames_denied.saturating_add(1);
                let reason = format!(
                    "replay rejected: seq {} is not greater than {previous}",
                    request.seq
                );
                emit_response(
                    &mut writer,
                    &mut transcript,
                    request.seq,
                    WOSB_STATUS_DENY,
                    WOSB_ENGINE_BRIDGE,
                    &reason,
                )?;
                continue;
            }
        }
        last_seq = Some(request.seq);
        stats.last_seq = request.seq;
        if request.op.requires_loopback() && !policy.allow_loopback {
            stats.frames_denied = stats.frames_denied.saturating_add(1);
            let reason = format!("air-gap policy denies loopback op {}", request.op.token());
            emit_response(
                &mut writer,
                &mut transcript,
                request.seq,
                WOSB_STATUS_DENY,
                WOSB_ENGINE_POLICY,
                &reason,
            )?;
            continue;
        }
        if request.op.tier() > policy.max_tier {
            stats.frames_denied = stats.frames_denied.saturating_add(1);
            let reason = format!(
                "tier {} op {} exceeds policy max tier {}",
                request.op.tier(),
                request.op.token(),
                policy.max_tier
            );
            emit_response(
                &mut writer,
                &mut transcript,
                request.seq,
                WOSB_STATUS_DENY,
                WOSB_ENGINE_POLICY,
                &reason,
            )?;
            continue;
        }
        let (status, engine, payload) = handler(&request);
        match emit_response(
            &mut writer,
            &mut transcript,
            request.seq,
            &status,
            &engine,
            &payload,
        ) {
            Ok(()) => {
                stats.frames_ok = stats.frames_ok.saturating_add(1);
            }
            Err(_) => {
                stats.frames_corrupt = stats.frames_corrupt.saturating_add(1);
                emit_response(
                    &mut writer,
                    &mut transcript,
                    request.seq,
                    WOSB_STATUS_ERR,
                    WOSB_ENGINE_BRIDGE,
                    "handler returned an unencodable response",
                )?;
            }
        }
    }
    writer.flush().map_err(|error| {
        VmBridgeError::new(WOSB_CODE_IO_ERROR, format!("bridge flush failed: {error}"))
    })?;
    stats.session_blake3 = blake3_hex(transcript.as_bytes());
    Ok(stats)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Cursor};
    use std::os::unix::net::UnixStream;
    use std::thread;

    fn io_to_bridge(error: std::io::Error) -> VmBridgeError {
        VmBridgeError::new(WOSB_CODE_IO_ERROR, format!("test io error: {error}"))
    }

    fn ok_handler(request: &VmBridgeRequest) -> (String, String, String) {
        (
            WOSB_STATUS_OK.to_string(),
            "test-engine".to_string(),
            format!(
                "{} seq={} flags={:08x}",
                request.op.token(),
                request.seq,
                request.flags
            ),
        )
    }

    fn run_serve<F>(
        input: &str,
        policy: &VmBridgePolicy,
        handler: F,
    ) -> Result<(String, VmBridgeSessionStats), VmBridgeError>
    where
        F: FnMut(&VmBridgeRequest) -> (String, String, String),
    {
        let reader = Cursor::new(input.as_bytes().to_vec());
        let mut output: Vec<u8> = Vec::new();
        let stats = serve_bridge_stream(reader, &mut output, policy, handler)?;
        let text = String::from_utf8(output)
            .map_err(|_| VmBridgeError::new("TEST_UTF8", "bridge output was not UTF-8"))?;
        Ok((text, stats))
    }

    fn decode_response_lines(output: &str) -> Result<Vec<VmBridgeResponse>, VmBridgeError> {
        output.lines().map(decode_response_frame).collect()
    }

    fn request_line(seq: u64, op_token: &str, flags_hex: &str, payload_wire: &str) -> String {
        let mac16 = frame_mac16(WOSB_DIR_REQUEST, seq, op_token, flags_hex, payload_wire);
        format!("WOSB1 REQ {seq} {op_token} {flags_hex} {payload_wire} {mac16}\n")
    }

    fn error_code<T>(result: Result<T, VmBridgeError>) -> Option<String> {
        result.err().map(|error| error.code)
    }

    #[test]
    fn op_catalog_tokens_tiers_and_loopback_are_canonical() {
        assert_eq!(VmBridgeOp::ALL.len(), 8);
        for op in VmBridgeOp::ALL {
            assert_eq!(VmBridgeOp::from_token(op.token()), Some(op));
        }
        assert_eq!(VmBridgeOp::from_token("ping"), None);
        assert_eq!(VmBridgeOp::from_token("UNKNOWN"), None);
        assert_eq!(VmBridgeOp::Ping.tier(), 0);
        assert_eq!(VmBridgeOp::FeederStageDryRun.tier(), 1);
        assert!(VmBridgeOp::AskKonektika.requires_loopback());
        assert!(VmBridgeOp::BoundDiscover.requires_loopback());
        assert!(!VmBridgeOp::Ping.requires_loopback());
        assert!(!VmBridgeOp::ComputeMeshStatus.requires_loopback());
        let mut tokens: Vec<&str> = VmBridgeOp::ALL.iter().map(|op| op.token()).collect();
        tokens.sort();
        tokens.dedup();
        assert_eq!(tokens.len(), 8);
    }

    #[test]
    fn blocked_port_markers_cover_nim_and_honeypots() {
        let nim = format!(":{}", WOSB_BLOCKED_NIM_PORT);
        assert!(BLOCKED_PORT_MARKERS.contains(&nim.as_str()));
        for port in WOSB_HONEYPOT_PORTS {
            let marker = format!(":{port}");
            assert!(BLOCKED_PORT_MARKERS.contains(&marker.as_str()));
        }
    }

    #[test]
    fn payload_escape_roundtrip_for_printable_and_whitespace() -> Result<(), VmBridgeError> {
        let raw = "hello world\t100%\nline2\r end";
        let escaped = escape_wosb_payload(raw);
        assert!(!escaped.contains(' '));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\t'));
        assert!(!escaped.contains('\r'));
        assert!(escaped.is_ascii());
        assert_eq!(unescape_wosb_payload(&escaped)?, raw);
        Ok(())
    }

    #[test]
    fn payload_escape_is_ascii_safe_and_unescape_rejects_hostile_bytes() -> Result<(), VmBridgeError>
    {
        assert_eq!(escape_wosb_payload("\0"), "%00");
        assert_eq!(escape_wosb_payload("a b"), "a%20b");
        assert_eq!(unescape_wosb_payload("%0A")?, "\n");
        assert_eq!(unescape_wosb_payload("plain text")?, "plain text");
        assert_eq!(
            error_code(unescape_wosb_payload("%00")),
            Some(WOSB_CODE_NUL_BYTE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("%01")),
            Some(WOSB_CODE_CONTROL_BYTE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("%7F")),
            Some(WOSB_CODE_CONTROL_BYTE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("bad\tinput")),
            Some(WOSB_CODE_CONTROL_BYTE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("%zz")),
            Some(WOSB_CODE_BAD_ESCAPE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("%2")),
            Some(WOSB_CODE_BAD_ESCAPE.to_string())
        );
        assert_eq!(
            error_code(unescape_wosb_payload("%FF")),
            Some(WOSB_CODE_BAD_ESCAPE.to_string())
        );
        Ok(())
    }

    #[test]
    fn payload_escape_roundtrips_utf8_via_percent_encoding() -> Result<(), VmBridgeError> {
        let raw = "café — ünïcode";
        let escaped = escape_wosb_payload(raw);
        assert!(escaped.is_ascii());
        assert!(!escaped.contains(' '));
        assert_eq!(unescape_wosb_payload(&escaped)?, raw);
        Ok(())
    }

    #[test]
    fn request_frame_roundtrip_across_all_ops() -> Result<(), VmBridgeError> {
        for (index, op) in VmBridgeOp::ALL.iter().enumerate() {
            let seq = index as u64 + 10;
            let frame = encode_request_frame(seq, *op, 0xA5A5_0001, "payload 100% ok")?;
            assert!(frame.ends_with('\n'));
            assert!(frame.len() <= MAX_WOSB_FRAME_BYTES);
            assert!(frame.is_ascii());
            let decoded = decode_request_frame(&frame)?;
            assert_eq!(decoded.seq, seq);
            assert_eq!(decoded.op, *op);
            assert_eq!(decoded.flags, 0xA5A5_0001);
            assert_eq!(decoded.payload, "payload 100% ok");
            assert_eq!(decoded.frame_mac16.len(), WOSB_MAC16_LEN);
            assert!(
                decoded
                    .frame_mac16
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert_eq!(decode_request_frame(frame.trim_end())?, decoded);
        }
        Ok(())
    }

    #[test]
    fn request_frame_empty_payload_roundtrip() -> Result<(), VmBridgeError> {
        let frame = encode_request_frame(42, VmBridgeOp::Ping, 0, "")?;
        assert!(frame.contains("00000000  "));
        let decoded = decode_request_frame(&frame)?;
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.payload, "");
        Ok(())
    }

    #[test]
    fn response_frame_roundtrip() -> Result<(), VmBridgeError> {
        let frame = encode_response_frame(9, WOSB_STATUS_ERR, "wright-kerneld", "bad 100% thing")?;
        let decoded = decode_response_frame(&frame)?;
        assert_eq!(decoded.seq, 9);
        assert_eq!(decoded.status, WOSB_STATUS_ERR);
        assert_eq!(decoded.engine, "wright-kerneld");
        assert_eq!(decoded.payload, "bad 100% thing");
        assert_eq!(decoded.frame_mac16.len(), WOSB_MAC16_LEN);
        assert_eq!(
            error_code(encode_response_frame(1, "MAYBE", "e", "p")),
            Some(WOSB_CODE_BAD_STATUS.to_string())
        );
        assert_eq!(
            error_code(encode_response_frame(1, WOSB_STATUS_OK, "bad engine", "p")),
            Some(WOSB_CODE_BAD_ENGINE.to_string())
        );
        assert_eq!(
            error_code(encode_response_frame(
                1,
                WOSB_STATUS_OK,
                &"e".repeat(MAX_WOSB_ENGINE_TOKEN_LEN + 1),
                "p"
            )),
            Some(WOSB_CODE_BAD_ENGINE.to_string())
        );
        let tampered = frame.replacen("bad", "had", 1);
        assert_eq!(
            error_code(decode_response_frame(&tampered)),
            Some(WOSB_CODE_BAD_MAC.to_string())
        );
        Ok(())
    }

    #[test]
    fn request_mac_detects_payload_and_mac_corruption() -> Result<(), VmBridgeError> {
        let frame = encode_request_frame(1, VmBridgeOp::Ping, 0, "hello")?;
        let tampered_payload = frame.replacen("hello", "hellp", 1);
        assert_eq!(
            error_code(decode_request_frame(&tampered_payload)),
            Some(WOSB_CODE_BAD_MAC.to_string())
        );
        let truncated_mac = &frame[..frame.len() - 2];
        assert_eq!(
            error_code(decode_request_frame(truncated_mac)),
            Some(WOSB_CODE_BAD_MAC.to_string())
        );
        let swapped_op = frame.replacen(" PING ", " MESH_STATUS ", 1);
        assert_eq!(
            error_code(decode_request_frame(&swapped_op)),
            Some(WOSB_CODE_BAD_MAC.to_string())
        );
        Ok(())
    }

    #[test]
    fn mac_covers_every_frame_field() {
        let base = frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000000", "payload");
        assert_ne!(
            base,
            frame_mac16(WOSB_DIR_REQUEST, 2, "PING", "00000000", "payload")
        );
        assert_ne!(
            base,
            frame_mac16(WOSB_DIR_REQUEST, 1, "MESH_STATUS", "00000000", "payload")
        );
        assert_ne!(
            base,
            frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000001", "payload")
        );
        assert_ne!(
            base,
            frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000000", "payload2")
        );
        assert_ne!(
            base,
            frame_mac16(WOSB_DIR_RESPONSE, 1, "PING", "00000000", "payload")
        );
        assert_eq!(base.len(), WOSB_MAC16_LEN);
        assert!(
            base.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
    }

    #[test]
    fn oversized_frames_are_rejected_by_encode_and_decode() {
        let big = "a".repeat(5000);
        assert_eq!(
            error_code(encode_request_frame(1, VmBridgeOp::Ping, 0, &big)),
            Some(WOSB_CODE_FRAME_TOO_LARGE.to_string())
        );
        let oversized_line = format!("WOSB1 REQ 1 PING 00000000 {big} 0000000000000000\n");
        assert_eq!(
            error_code(decode_request_frame(&oversized_line)),
            Some(WOSB_CODE_FRAME_TOO_LARGE.to_string())
        );
        assert_eq!(
            error_code(encode_response_frame(
                1,
                WOSB_STATUS_OK,
                "wright-kerneld",
                &big
            )),
            Some(WOSB_CODE_FRAME_TOO_LARGE.to_string())
        );
    }

    #[test]
    fn unknown_op_is_rejected() {
        let line = request_line(1, "SELF_DESTRUCT", "00000000", "hello");
        assert_eq!(
            error_code(decode_request_frame(&line)),
            Some(WOSB_CODE_BAD_OP.to_string())
        );
        assert_eq!(
            error_code(decode_request_frame(
                "WOSB2 REQ 1 PING 00000000 x 0000000000000000\n"
            )),
            Some(WOSB_CODE_BAD_PREFIX.to_string())
        );
        assert_eq!(
            error_code(decode_request_frame(
                "WOSB1 RSP 1 PING 00000000 x 0000000000000000\n"
            )),
            Some(WOSB_CODE_BAD_DIRECTION.to_string())
        );
        assert_eq!(
            error_code(decode_request_frame("WOSB1 REQ 1 PING 00000000\n")),
            Some(WOSB_CODE_BAD_FIELD_COUNT.to_string())
        );
        assert_eq!(
            error_code(decode_request_frame(
                "WOSB1 REQ 01 PING 00000000 x 0000000000000000\n"
            )),
            Some(WOSB_CODE_BAD_SEQ.to_string())
        );
        assert_eq!(
            error_code(decode_request_frame(
                "WOSB1 REQ 1 PING DEADBEEF x 0000000000000000\n"
            )),
            Some(WOSB_CODE_BAD_FLAGS.to_string())
        );
    }

    #[test]
    fn non_printable_and_nul_payloads_are_rejected() {
        let tab_payload = "bad\tpayload";
        let tab_mac = frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000000", tab_payload);
        let tab_line = format!("WOSB1 REQ 1 PING 00000000 {tab_payload} {tab_mac}\n");
        assert_eq!(
            error_code(decode_request_frame(&tab_line)),
            Some(WOSB_CODE_NON_PRINTABLE.to_string())
        );
        let nul_mac = frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000000", "bad%00payload");
        let nul_line = format!("WOSB1 REQ 1 PING 00000000 bad%00payload {nul_mac}\n");
        assert_eq!(
            error_code(decode_request_frame(&nul_line)),
            Some(WOSB_CODE_NUL_BYTE.to_string())
        );
        let control_mac = frame_mac16(WOSB_DIR_REQUEST, 1, "PING", "00000000", "bad%01payload");
        let control_line = format!("WOSB1 REQ 1 PING 00000000 bad%01payload {control_mac}\n");
        assert_eq!(
            error_code(decode_request_frame(&control_line)),
            Some(WOSB_CODE_CONTROL_BYTE.to_string())
        );
    }

    #[test]
    fn injection_markers_are_hard_blocked() -> Result<(), VmBridgeError> {
        let payloads = [
            "127.0.0.1:8030",
            "openai",
            "127.0.0.1:5433",
            "konektika.db INSERT INTO memories VALUES (1)",
            "rm -rf /home/kira0",
            "OpenAI",
            "please use port 8030",
            "rm   -rf  /tmp/x",
        ];
        for payload in payloads {
            let frame = encode_request_frame(1, VmBridgeOp::Ping, 0, payload)?;
            assert_eq!(
                error_code(decode_request_frame(&frame)),
                Some(WOSB_CODE_INJECTION_BLOCKED.to_string()),
                "payload {payload:?} must be hard-blocked"
            );
        }
        let benign = encode_request_frame(1, VmBridgeOp::Ping, 0, "status ok; mesh 3 nodes")?;
        assert!(decode_request_frame(&benign).is_ok());
        Ok(())
    }

    #[test]
    fn serve_stream_happy_path_emits_signed_responses() -> Result<(), VmBridgeError> {
        let mut input = String::new();
        input.push_str(&encode_request_frame(
            1,
            VmBridgeOp::Ping,
            0,
            "hello world",
        )?);
        input.push_str(&encode_request_frame(
            2,
            VmBridgeOp::ImmunePosture,
            0xDEAD_BEEF,
            "posture",
        )?);
        let policy = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 8,
        };
        let (output, stats) = run_serve(&input, &policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].seq, 1);
        assert_eq!(responses[0].status, WOSB_STATUS_OK);
        assert_eq!(responses[0].engine, "test-engine");
        assert!(responses[0].payload.contains("PING"));
        assert_eq!(responses[1].seq, 2);
        assert!(responses[1].payload.contains("IMMUNE_STATUS"));
        assert!(responses[1].payload.contains("deadbeef"));
        assert_eq!(stats.frames_received, 2);
        assert_eq!(stats.frames_ok, 2);
        assert_eq!(stats.frames_denied, 0);
        assert_eq!(stats.frames_corrupt, 0);
        assert_eq!(stats.last_seq, 2);
        assert_eq!(stats.session_blake3.len(), 64);
        Ok(())
    }

    #[test]
    fn serve_stream_rejects_replayed_and_non_monotonic_seq() -> Result<(), VmBridgeError> {
        let mut input = String::new();
        input.push_str(&encode_request_frame(5, VmBridgeOp::Ping, 0, "a")?);
        input.push_str(&encode_request_frame(5, VmBridgeOp::Ping, 0, "b")?);
        input.push_str(&encode_request_frame(4, VmBridgeOp::Ping, 0, "c")?);
        input.push_str(&encode_request_frame(6, VmBridgeOp::Ping, 0, "d")?);
        let policy = VmBridgePolicy {
            max_frames_per_session: 16,
            ..VmBridgePolicy::default()
        };
        let (output, stats) = run_serve(&input, &policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 4);
        assert_eq!(responses[0].status, WOSB_STATUS_OK);
        assert_eq!(responses[1].status, WOSB_STATUS_DENY);
        assert!(responses[1].payload.contains("replay"));
        assert_eq!(responses[2].status, WOSB_STATUS_DENY);
        assert_eq!(responses[3].status, WOSB_STATUS_OK);
        assert_eq!(stats.frames_ok, 2);
        assert_eq!(stats.frames_denied, 2);
        assert_eq!(stats.last_seq, 6);
        Ok(())
    }

    #[test]
    fn serve_stream_airgap_policy_denies_loopback_ops() -> Result<(), VmBridgeError> {
        let ops = [
            VmBridgeOp::Ping,
            VmBridgeOp::AskKonektika,
            VmBridgeOp::ImmunePosture,
            VmBridgeOp::ComputeMeshStatus,
            VmBridgeOp::KonektikaTelemetry,
            VmBridgeOp::BoundDiscover,
            VmBridgeOp::SovereignWorkflowPlan,
        ];
        let mut input = String::new();
        for (index, op) in ops.iter().enumerate() {
            input.push_str(&encode_request_frame(index as u64 + 1, *op, 0, "probe")?);
        }
        let policy = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 16,
        };
        let (output, stats) = run_serve(&input, &policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 7);
        for index in [0usize, 2, 3, 4, 6] {
            assert_eq!(
                responses[index].status, WOSB_STATUS_OK,
                "op {:?} must be allowed under air-gap policy",
                ops[index]
            );
        }
        assert_eq!(responses[1].status, WOSB_STATUS_DENY);
        assert!(responses[1].payload.contains("ASK_KONEKTIKA"));
        assert_eq!(responses[5].status, WOSB_STATUS_DENY);
        assert!(responses[5].payload.contains("BOUND_FIND"));
        assert_eq!(stats.frames_ok, 5);
        assert_eq!(stats.frames_denied, 2);

        let loopback_policy = VmBridgePolicy {
            allow_loopback: true,
            max_tier: 0,
            max_frames_per_session: 16,
        };
        let (output, stats) = run_serve(&input, &loopback_policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 7);
        assert!(
            responses
                .iter()
                .all(|response| response.status == WOSB_STATUS_OK)
        );
        assert_eq!(stats.frames_ok, 7);
        assert_eq!(stats.frames_denied, 0);
        Ok(())
    }

    #[test]
    fn serve_stream_tier_cap_blocks_feeder_dry_run() -> Result<(), VmBridgeError> {
        let frame = encode_request_frame(1, VmBridgeOp::FeederStageDryRun, 0, "batch")?;
        let strict = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 4,
        };
        let (output, stats) = run_serve(&frame, &strict, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses[0].status, WOSB_STATUS_DENY);
        assert!(responses[0].payload.contains("tier 1"));
        assert_eq!(stats.frames_denied, 1);
        assert_eq!(stats.frames_ok, 0);

        let relaxed = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 1,
            max_frames_per_session: 4,
        };
        let (output, stats) = run_serve(&frame, &relaxed, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses[0].status, WOSB_STATUS_OK);
        assert_eq!(stats.frames_ok, 1);
        assert_eq!(stats.frames_denied, 0);
        Ok(())
    }

    #[test]
    fn serve_stream_enforces_frame_limit() -> Result<(), VmBridgeError> {
        let mut input = String::new();
        input.push_str(&encode_request_frame(1, VmBridgeOp::Ping, 0, "a")?);
        input.push_str(&encode_request_frame(2, VmBridgeOp::Ping, 0, "b")?);
        input.push_str(&encode_request_frame(3, VmBridgeOp::Ping, 0, "c")?);
        let policy = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 1,
        };
        let (output, stats) = run_serve(&input, &policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].status, WOSB_STATUS_OK);
        assert_eq!(responses[1].status, WOSB_STATUS_DENY);
        assert!(responses[1].payload.contains("frame limit"));
        assert_eq!(stats.frames_received, 2);
        assert_eq!(stats.frames_ok, 1);
        assert_eq!(stats.frames_denied, 1);
        Ok(())
    }

    #[test]
    fn serve_stream_counts_corrupt_frames_and_continues() -> Result<(), VmBridgeError> {
        let mut input = String::new();
        input.push_str(&encode_request_frame(2, VmBridgeOp::Ping, 0, "good")?);
        input.push_str("WOSB1 REQ 3 PING 00000000 tampered 0000000000000000\n");
        input.push_str(&encode_request_frame(4, VmBridgeOp::Ping, 0, "good")?);
        let policy = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 8,
        };
        let (output, stats) = run_serve(&input, &policy, ok_handler)?;
        let responses = decode_response_lines(&output)?;
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].seq, 2);
        assert_eq!(responses[1].seq, 4);
        assert_eq!(stats.frames_received, 3);
        assert_eq!(stats.frames_ok, 2);
        assert_eq!(stats.frames_corrupt, 1);
        assert_eq!(stats.frames_denied, 0);
        assert_eq!(stats.last_seq, 4);
        Ok(())
    }

    #[test]
    fn serve_stream_session_digest_is_deterministic() -> Result<(), VmBridgeError> {
        let mut input = String::new();
        input.push_str(&encode_request_frame(1, VmBridgeOp::Ping, 0, "one")?);
        input.push_str(&encode_request_frame(
            2,
            VmBridgeOp::AskKonektika,
            0,
            "two",
        )?);
        input.push_str(&encode_request_frame(3, VmBridgeOp::Ping, 0, "three")?);
        let policy = VmBridgePolicy {
            allow_loopback: false,
            max_tier: 0,
            max_frames_per_session: 8,
        };
        let (output_a, stats_a) = run_serve(&input, &policy, ok_handler)?;
        let (output_b, stats_b) = run_serve(&input, &policy, ok_handler)?;
        assert_eq!(output_a, output_b);
        assert_eq!(stats_a, stats_b);
        assert_eq!(stats_a.session_blake3.len(), 64);
        let mut extended = input.clone();
        extended.push_str(&encode_request_frame(99, VmBridgeOp::Ping, 0, "extra")?);
        let (_, stats_c) = run_serve(&extended, &policy, ok_handler)?;
        assert_ne!(stats_a.session_blake3, stats_c.session_blake3);
        Ok(())
    }

    #[test]
    fn unix_socket_guest_host_exchange_is_bidirectional_and_deterministic()
    -> Result<(), VmBridgeError> {
        fn run_exchange() -> Result<(Vec<VmBridgeResponse>, VmBridgeSessionStats), VmBridgeError> {
            let (guest, host) = UnixStream::pair().map_err(io_to_bridge)?;
            let request_frames = [
                encode_request_frame(1, VmBridgeOp::Ping, 0, "ping from wright-oss")?,
                encode_request_frame(2, VmBridgeOp::ImmunePosture, 0, "immune posture please")?,
            ];
            let guest_thread =
                thread::spawn(move || -> Result<Vec<VmBridgeResponse>, VmBridgeError> {
                    let mut guest_writer = guest;
                    for frame in &request_frames {
                        guest_writer
                            .write_all(frame.as_bytes())
                            .map_err(io_to_bridge)?;
                    }
                    let mut guest_reader = BufReader::new(guest_writer);
                    let mut responses = Vec::new();
                    for _ in 0..request_frames.len() {
                        let mut line = String::new();
                        guest_reader.read_line(&mut line).map_err(io_to_bridge)?;
                        responses.push(decode_response_frame(&line)?);
                    }
                    Ok(responses)
                });
            let policy = VmBridgePolicy {
                allow_loopback: false,
                max_tier: 0,
                max_frames_per_session: 8,
            };
            let host_reader = BufReader::new(host.try_clone().map_err(io_to_bridge)?);
            let stats = serve_bridge_stream(host_reader, host, &policy, ok_handler)?;
            let responses = guest_thread
                .join()
                .map_err(|_| VmBridgeError::new("TEST_THREAD", "guest thread panicked"))??;
            Ok((responses, stats))
        }

        let (responses_a, stats_a) = run_exchange()?;
        let (responses_b, stats_b) = run_exchange()?;
        assert_eq!(responses_a.len(), 2);
        assert_eq!(responses_a[0].seq, 1);
        assert_eq!(responses_a[0].status, WOSB_STATUS_OK);
        assert_eq!(responses_a[1].seq, 2);
        assert_eq!(responses_a[1].status, WOSB_STATUS_OK);
        assert_eq!(stats_a.frames_received, 2);
        assert_eq!(stats_a.frames_ok, 2);
        assert_eq!(stats_a.last_seq, 2);
        assert_eq!(stats_a.session_blake3.len(), 64);
        assert_eq!(responses_a, responses_b);
        assert_eq!(stats_a, stats_b);
        Ok(())
    }
}
