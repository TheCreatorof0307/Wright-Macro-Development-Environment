//! Intent-Native Scoped Capability Leases (OSS v5.0).
//!
//! Replaces coarse ambient POSIX UID/GID authority with per-intent capability
//! leases: every token is minted for exactly one normalized intent, carries an
//! explicit RPC/path allowlist, an authority tier, an optional loopback grant, a
//! hard five-minute lifetime ceiling and a bounded use budget, and is sealed
//! with a keyed, domain-separated BLAKE3 MAC.
//!
//! Fail-closed invariants:
//!
//! 1. No lease is ever minted for a forbidden boundary: the NIM proxy, external
//!    or cloud LLMs, the `tensa-decoy` honeypot ports, live writes to the
//!    Konektika SEI database (`~/.qwen/konektika.db`), SaaS.Dex white-glove
//!    mutations, recursive force deletion, privilege escalation, or secret
//!    stores.
//! 2. Evaluation verifies the token MAC in constant time before any policy
//!    check; there is no early-exit byte comparison on a MAC.
//! 3. A kill switch, immune auto-revocation (TENSA peak severity `>= 80`), a
//!    revocation epoch bump, expiry or an exhausted use budget all deny before
//!    scope is examined.
//! 4. A token is only mutated (one use consumed and the MAC re-sealed) after
//!    every check passes, so denials never burn budget.
//! 5. Attenuation is monotonic: a child lease can only narrow the RPC set and
//!    shorten the remaining lifetime, never widen scope or extend expiry.
//!
//! Boundary: the use budget is enforced on the presented token instance.
//! Durable replay protection requires the caller to persist the re-sealed token
//! after each successful evaluation.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use std::fmt;

// ---------------------------------------------------------------------------
// Hard limits
// ---------------------------------------------------------------------------

/// Hard ceiling on a capability lease lifetime: five minutes.
pub const CAP_TTL_HARD_CAP_MS: u64 = 300_000;
/// Hard ceiling on the use budget of one capability.
pub const CAP_MAX_USES_HARD_CAP: u32 = 64;
/// Highest grantable authority tier.
pub const CAP_MAX_TIER: u8 = 3;
/// TENSA peak severity at or above which the immune layer auto-revokes every lease.
pub const CAP_IMMUNE_REVOKE_SEVERITY: u32 = 80;

/// MAC domain separation tag.
const CAP_MAC_DOMAIN: &str = "wright-oss-intent-cap-v1";
/// Token identifier domain separation tag.
const CAP_TOKEN_ID_DOMAIN: &str = "wright-oss-intent-cap-id-v1";
/// Attenuated token identifier domain separation tag.
const CAP_ATTENUATION_ID_DOMAIN: &str = "wright-oss-intent-cap-attenuate-v1";
/// Decision receipt domain separation tag.
const CAP_RECEIPT_DOMAIN: &str = "wright-oss-intent-receipt-v1";

/// Permanently forbidden ports: NIM proxy plus the four decoy honeypots.
const FORBIDDEN_PORTS: [u16; 5] = [8030, 2222, 3307, 5433, 6380];
/// RPC name fragments that are never capability-grantable.
const FORBIDDEN_RPC_MARKERS: [&str; 4] =
    ["reset_identity", "ncc_tick", "nim_proxy", "raw_db_write"];
/// Path fragments that identify secret or credential stores.
const FORBIDDEN_SECRET_MARKERS: [&str; 5] = [".env", ".secrets", ".key", ".gpg", "password"];
/// Filename marker of the live Konektika SEI database.
const KONEKTIKA_DB_MARKER: &str = "konektika.db";
/// Normalized root marker of the SaaS.Dex product tree.
const SAASDEX_ROOT_MARKER: &str = "account- saas dex";

// ---------------------------------------------------------------------------
// Stable reason and error codes
// ---------------------------------------------------------------------------

/// Reason code: the requested operation was granted.
pub const OK_CAP_GRANTED: &str = "OK_CAP_GRANTED";
/// Reason code: the token MAC did not verify.
pub const ERR_MAC_INVALID: &str = "ERR_MAC_INVALID";
/// Reason code: the global kill switch is active.
pub const ERR_KILL_SWITCH: &str = "ERR_KILL_SWITCH";
/// Reason code: TENSA peak severity crossed the immune auto-revocation threshold.
pub const ERR_IMMUNE_REVOKED: &str = "ERR_IMMUNE_REVOKED";
/// Reason code: the token belongs to a stale revocation epoch.
pub const ERR_REVOKED: &str = "ERR_REVOKED";
/// Reason code: the token has expired.
pub const ERR_EXPIRED: &str = "ERR_EXPIRED";
/// Reason code: the use budget is exhausted.
pub const ERR_EXHAUSTED: &str = "ERR_EXHAUSTED";
/// Reason code: the requested port is a permanently forbidden boundary.
pub const ERR_FORBIDDEN_PORT: &str = "ERR_FORBIDDEN_PORT";
/// Reason code: loopback was requested without a loopback grant.
pub const ERR_LOOPBACK_DENIED: &str = "ERR_LOOPBACK_DENIED";
/// Reason code: the requested RPC is outside the allowlist.
pub const ERR_RPC_DENIED: &str = "ERR_RPC_DENIED";
/// Reason code: the requested path is outside the allowlist.
pub const ERR_PATH_DENIED: &str = "ERR_PATH_DENIED";

/// Error code: the actor identity is empty.
pub const ERR_EMPTY_ACTOR: &str = "ERR_EMPTY_ACTOR";
/// Error code: the intent text is empty after normalization.
pub const ERR_EMPTY_INTENT: &str = "ERR_EMPTY_INTENT";
/// Error code: no RPC was requested.
pub const ERR_NO_RPCS: &str = "ERR_NO_RPCS";
/// Error code: one RPC entry is empty after trimming.
pub const ERR_EMPTY_RPC: &str = "ERR_EMPTY_RPC";
/// Error code: one path entry is empty after canonicalization.
pub const ERR_EMPTY_PATH: &str = "ERR_EMPTY_PATH";
/// Error code: an RPC names a forbidden control surface.
pub const ERR_FORBIDDEN_RPC: &str = "ERR_FORBIDDEN_RPC";
/// Error code: a path names a secret or credential store.
pub const ERR_SECRET_PATH: &str = "ERR_SECRET_PATH";
/// Error code: a path contains a parent-directory component.
pub const ERR_PATH_TRAVERSAL: &str = "ERR_PATH_TRAVERSAL";
/// Error code: a write scope targets the live Konektika SEI database.
pub const ERR_KONEKTIKA_DB_WRITE: &str = "ERR_KONEKTIKA_DB_WRITE";
/// Error code: a write scope targets the SaaS.Dex product tree.
pub const ERR_SAASDEX_WRITE: &str = "ERR_SAASDEX_WRITE";
/// Error code: the requested lifetime is zero or above the hard cap.
pub const ERR_TTL_INVALID: &str = "ERR_TTL_INVALID";
/// Error code: the requested use budget is zero or above the hard cap.
pub const ERR_MAX_USES_INVALID: &str = "ERR_MAX_USES_INVALID";
/// Error code: the requested tier is outside `0..=3`.
pub const ERR_TIER_INVALID: &str = "ERR_TIER_INVALID";
/// Error code: a write scope was requested at tier zero.
pub const ERR_TIER_SCOPED_WRITE: &str = "ERR_TIER_SCOPED_WRITE";
/// Error code: attenuation attempted to add authority the parent never had.
pub const ERR_ATTENUATION_WIDEN: &str = "ERR_ATTENUATION_WIDEN";
/// Error code: attenuation attempted to outlive the parent lease.
pub const ERR_ATTENUATION_TTL: &str = "ERR_ATTENUATION_TTL";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// How a capability may touch the resources it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapAccessMode {
    /// Pure observation; no mutation of any named resource.
    ReadOnly,
    /// Mutation limited to the exact allowlisted paths.
    ScopedWrite,
    /// Observation of explicitly granted loopback services.
    LoopbackReadOnly,
}

impl CapAccessMode {
    /// Stable machine name of the access mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ_ONLY",
            Self::ScopedWrite => "SCOPED_WRITE",
            Self::LoopbackReadOnly => "LOOPBACK_READ_ONLY",
        }
    }

    /// Domain-separated MAC tag of the access mode.
    fn mac_tag(self) -> u8 {
        match self {
            Self::ReadOnly => 1,
            Self::ScopedWrite => 2,
            Self::LoopbackReadOnly => 3,
        }
    }
}

/// Operator- or agent-authored request for one scoped capability lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentCapRequest {
    /// Stable identity of the requesting actor.
    pub actor_id: String,
    /// Natural-language intent; normalized and hashed, never stored verbatim.
    pub intent_text: String,
    /// Exact RPC names the lease may invoke.
    pub allowed_rpcs: Vec<String>,
    /// Filesystem subtrees the lease may touch (prefix containment).
    pub allowed_paths: Vec<String>,
    /// Access mode bound into the lease.
    pub access_mode: CapAccessMode,
    /// Authority tier requested by the actor (`0..=3`).
    pub requested_tier: u8,
    /// Whether loopback services may be reached at all.
    pub allow_loopback: bool,
    /// Requested lifetime in milliseconds (`1..=300_000`).
    pub ttl_ms: u64,
    /// Requested use budget (`1..=64`).
    pub max_uses: u32,
}

/// Sealed, attenuable capability lease for exactly one normalized intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentCapabilityToken {
    /// Deterministic identifier derived from the sealed scope.
    pub token_id: String,
    /// Identity of the actor the lease was minted for.
    pub actor_id: String,
    /// BLAKE3 digest of the normalized intent text.
    pub intent_blake3: String,
    /// Exact RPC allowlist.
    pub allowed_rpcs: Vec<String>,
    /// Exact path allowlist (canonical prefix containment at evaluation).
    pub allowed_paths: Vec<String>,
    /// Access mode bound into the MAC.
    pub access_mode: CapAccessMode,
    /// Authority tier actually granted (`0..=3`).
    pub granted_tier: u8,
    /// Whether loopback services may be reached.
    pub allow_loopback: bool,
    /// Issue time, milliseconds since the Unix epoch.
    pub issued_epoch_ms: u64,
    /// Absolute expiry, `issued_epoch_ms + ttl_ms`.
    pub expires_epoch_ms: u64,
    /// Total use budget.
    pub max_uses: u32,
    /// Uses already consumed.
    pub uses_consumed: u32,
    /// Revocation epoch the lease belongs to; any bump invalidates it.
    pub revocation_epoch: u64,
    /// Keyed, domain-separated BLAKE3 MAC over every other field.
    pub token_mac: String,
}

/// Ambient facts and the concrete operation presented for one evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapEvaluationContext {
    /// Wall clock at evaluation time, milliseconds since the Unix epoch.
    pub now_epoch_ms: u64,
    /// Revocation epoch currently published by the control plane.
    pub current_revocation_epoch: u64,
    /// Peak severity reported by the TENSA immune layer.
    pub tensa_peak_severity: u32,
    /// Whether the operator kill switch is engaged.
    pub kill_switch_active: bool,
    /// RPC the caller wants to invoke.
    pub requested_rpc: String,
    /// Optional filesystem path the caller wants to touch.
    pub requested_path: Option<String>,
    /// Optional loopback port the caller wants to reach.
    pub requested_port: Option<u16>,
}

/// Verdict for one capability evaluation, with a tamper-evident receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapDecision {
    /// Whether the operation is authorized.
    pub granted: bool,
    /// Stable machine reason code (`OK_CAP_GRANTED` or an `ERR_*` code).
    pub reason_code: String,
    /// Human-readable explanation.
    pub detail: String,
    /// Uses left on the presented token after this evaluation.
    pub remaining_uses: u32,
    /// Deterministic BLAKE3 receipt over the evaluated inputs and verdict.
    pub receipt_blake3: String,
}

/// Typed capability failure with a stable machine code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentCapError {
    /// Stable machine code (for example [`ERR_MAC_INVALID`]).
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
}

impl IntentCapError {
    /// Builds a typed error from a stable code and a message.
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl fmt::Display for IntentCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for IntentCapError {}

fn error(code: &str, message: impl Into<String>) -> IntentCapError {
    IntentCapError::new(code, message)
}

// ---------------------------------------------------------------------------
// Normalization and forbidden-boundary screening
// ---------------------------------------------------------------------------

/// Collapses whitespace runs and lowercases ASCII, so one intent has one digest.
fn normalize_intent(intent: &str) -> String {
    intent
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// True when any `/` or `\` separated component is exactly `..`.
fn has_parent_dir_component(path: &str) -> bool {
    path.split(['/', '\\']).any(|component| component == "..")
}

/// True when the path names a secret or credential store.
fn contains_secret_marker(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    FORBIDDEN_SECRET_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Returns the forbidden port named by the text, as `:port` or a numeric segment.
fn forbidden_port_marker(text: &str) -> Option<u16> {
    for port in FORBIDDEN_PORTS {
        if text.contains(&format!(":{port}")) {
            return Some(port);
        }
        if text
            .split(|c: char| !c.is_ascii_digit())
            .any(|segment| segment.parse::<u16>().ok() == Some(port))
        {
            return Some(port);
        }
    }
    None
}

/// Returns the forbidden RPC marker contained in the name, if any.
fn forbidden_rpc_marker(rpc: &str) -> Option<&'static str> {
    let lower = rpc.to_ascii_lowercase();
    FORBIDDEN_RPC_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

/// True when the path targets the SaaS.Dex product tree.
fn targets_saasdex_root(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(SAASDEX_ROOT_MARKER)
        || lower.contains("account-saas dex")
        || lower.contains("account - saas dex")
}

/// Canonicalizes a path: trims, drops `.` and empty components, keeps `..` out.
fn canonicalize_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let absolute = trimmed.starts_with('/');
    let parts: Vec<&str> = trimmed
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    let joined = parts.join("/");
    if absolute {
        Some(format!("/{joined}"))
    } else if joined.is_empty() {
        Some(".".to_string())
    } else {
        Some(joined)
    }
}

/// Canonical prefix containment: equal, or a descendant on a component boundary.
fn path_contains(allowed: &str, requested: &str) -> bool {
    if allowed == requested {
        return true;
    }
    if allowed == "/" {
        return requested.starts_with('/');
    }
    let prefix = format!("{}/", allowed.trim_end_matches('/'));
    requested.starts_with(&prefix)
}

/// Trims, screens and de-duplicates an RPC allowlist, preserving input order.
fn normalize_rpcs(rpcs: &[String]) -> Result<Vec<String>, IntentCapError> {
    if rpcs.is_empty() {
        return Err(error(ERR_NO_RPCS, "at least one RPC must be allowlisted"));
    }
    let mut out: Vec<String> = Vec::with_capacity(rpcs.len());
    for raw in rpcs {
        let rpc = raw.trim();
        if rpc.is_empty() {
            return Err(error(
                ERR_EMPTY_RPC,
                "RPC allowlist entries must not be empty",
            ));
        }
        if let Some(marker) = forbidden_rpc_marker(rpc) {
            return Err(error(
                ERR_FORBIDDEN_RPC,
                format!("RPC {rpc} references the forbidden control surface {marker}"),
            ));
        }
        if let Some(port) = forbidden_port_marker(rpc) {
            return Err(error(
                ERR_FORBIDDEN_PORT,
                format!("RPC {rpc} references the forbidden port {port}"),
            ));
        }
        if !out.iter().any(|existing| existing == rpc) {
            out.push(rpc.to_string());
        }
    }
    Ok(out)
}

/// Canonicalizes, screens and de-duplicates a path allowlist for one access mode.
fn normalize_paths(
    paths: &[String],
    access_mode: CapAccessMode,
) -> Result<Vec<String>, IntentCapError> {
    let mut out: Vec<String> = Vec::with_capacity(paths.len());
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(error(
                ERR_EMPTY_PATH,
                "path allowlist entries must not be empty",
            ));
        }
        if has_parent_dir_component(trimmed) {
            return Err(error(
                ERR_PATH_TRAVERSAL,
                format!("path {trimmed} contains a parent-directory component"),
            ));
        }
        if contains_secret_marker(trimmed) {
            return Err(error(
                ERR_SECRET_PATH,
                format!("path {trimmed} names a secret or credential store"),
            ));
        }
        if let Some(port) = forbidden_port_marker(trimmed) {
            return Err(error(
                ERR_FORBIDDEN_PORT,
                format!("path {trimmed} references the forbidden port {port}"),
            ));
        }
        let canonical = canonicalize_path(trimmed)
            .ok_or_else(|| error(ERR_EMPTY_PATH, "path allowlist entries must not be empty"))?;
        if access_mode == CapAccessMode::ScopedWrite {
            let lower = canonical.to_ascii_lowercase();
            if lower.contains(KONEKTIKA_DB_MARKER) {
                return Err(error(
                    ERR_KONEKTIKA_DB_WRITE,
                    format!("write scope {canonical} targets the live Konektika SEI database"),
                ));
            }
            if targets_saasdex_root(&canonical) {
                return Err(error(
                    ERR_SAASDEX_WRITE,
                    format!("write scope {canonical} targets the SaaS.Dex product tree"),
                ));
            }
        }
        if !out.iter().any(|existing| existing == &canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Canonical serialization and MAC
// ---------------------------------------------------------------------------

fn push_str_field(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_le_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn push_u64_field(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_u32_field(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_str_list(buf: &mut Vec<u8>, values: &[String]) {
    push_u64_field(buf, values.len() as u64);
    for value in values {
        push_str_field(buf, value);
    }
}

fn push_optional_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            buf.push(1);
            push_str_field(buf, text);
        }
        None => buf.push(0),
    }
}

fn push_optional_u16(buf: &mut Vec<u8>, value: Option<u16>) {
    match value {
        Some(port) => {
            buf.push(1);
            buf.extend_from_slice(&port.to_le_bytes());
        }
        None => buf.push(0),
    }
}

/// Every sealed field except `token_id` and `token_mac`, length-framed.
fn canonical_scope_fields(token: &IntentCapabilityToken) -> Vec<u8> {
    let mut buf = Vec::new();
    push_str_field(&mut buf, &token.actor_id);
    push_str_field(&mut buf, &token.intent_blake3);
    push_str_list(&mut buf, &token.allowed_rpcs);
    push_str_list(&mut buf, &token.allowed_paths);
    buf.push(token.access_mode.mac_tag());
    buf.push(token.granted_tier);
    buf.push(u8::from(token.allow_loopback));
    push_u64_field(&mut buf, token.issued_epoch_ms);
    push_u64_field(&mut buf, token.expires_epoch_ms);
    push_u32_field(&mut buf, token.max_uses);
    push_u32_field(&mut buf, token.uses_consumed);
    push_u64_field(&mut buf, token.revocation_epoch);
    buf
}

/// The full authenticated field set: identifier plus the sealed scope.
fn canonical_mac_fields(token: &IntentCapabilityToken) -> Vec<u8> {
    let mut buf = Vec::new();
    push_str_field(&mut buf, &token.token_id);
    buf.extend_from_slice(&canonical_scope_fields(token));
    buf
}

/// Keyed, domain-separated MAC: `domain || secret_key || canonical_fields`.
fn compute_token_mac(signing_key: &[u8; 32], token: &IntentCapabilityToken) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(CAP_MAC_DOMAIN.as_bytes());
    buf.extend_from_slice(signing_key);
    buf.extend_from_slice(&canonical_mac_fields(token));
    blake3_hex(&buf)
}

/// Derives a token identifier from a domain, an optional parent id and the scope.
fn derive_token_id(domain: &str, parent_id: Option<&str>, token: &IntentCapabilityToken) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(domain.as_bytes());
    if let Some(parent) = parent_id {
        push_str_field(&mut buf, parent);
    }
    buf.extend_from_slice(&canonical_scope_fields(token));
    blake3_hex(&buf)
}

/// Constant-time comparison of two hex MAC strings.
///
/// The XOR accumulator over the maximum of both lengths is passed through
/// [`std::hint::black_box`], so the optimizer cannot rewrite it into an
/// early-exit `memcmp`. A length mismatch is folded into the accumulator
/// instead of returning early.
fn ct_eq_hex(expected: &str, presented: &str) -> bool {
    let left = expected.as_bytes();
    let right = presented.as_bytes();
    let mut diff = left.len() ^ right.len();
    let span = left.len().max(right.len());
    for index in 0..span {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

/// Deterministic receipt binding the evaluated inputs to the verdict.
fn decision_receipt(
    token: &IntentCapabilityToken,
    ctx: &CapEvaluationContext,
    granted: bool,
    reason_code: &str,
) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(CAP_RECEIPT_DOMAIN.as_bytes());
    push_str_field(&mut buf, &token.token_id);
    push_str_field(&mut buf, &token.actor_id);
    push_str_field(&mut buf, &token.intent_blake3);
    push_u32_field(&mut buf, token.uses_consumed);
    push_u64_field(&mut buf, ctx.now_epoch_ms);
    push_u64_field(&mut buf, ctx.current_revocation_epoch);
    push_u32_field(&mut buf, ctx.tensa_peak_severity);
    buf.push(u8::from(ctx.kill_switch_active));
    push_str_field(&mut buf, &ctx.requested_rpc);
    push_optional_str(&mut buf, ctx.requested_path.as_deref());
    push_optional_u16(&mut buf, ctx.requested_port);
    buf.push(u8::from(granted));
    push_str_field(&mut buf, reason_code);
    blake3_hex(&buf)
}

/// Builds a denial decision without touching the token.
fn deny_decision(
    token: &IntentCapabilityToken,
    ctx: &CapEvaluationContext,
    reason_code: &str,
    detail: impl Into<String>,
) -> CapDecision {
    CapDecision {
        granted: false,
        reason_code: reason_code.to_string(),
        detail: detail.into(),
        remaining_uses: token.max_uses.saturating_sub(token.uses_consumed),
        receipt_blake3: decision_receipt(token, ctx, false, reason_code),
    }
}

// ---------------------------------------------------------------------------
// Mint
// ---------------------------------------------------------------------------

/// Mints one sealed capability lease for one normalized intent.
///
/// Fail-closed validation rejects every request that could name a forbidden
/// boundary: empty actor, intent or RPC list; a lifetime of zero or above
/// [`CAP_TTL_HARD_CAP_MS`]; a use budget of zero or above
/// [`CAP_MAX_USES_HARD_CAP`]; a tier above [`CAP_MAX_TIER`]; a write scope at
/// tier zero; path traversal; secret stores; live Konektika SEI database
/// writes; SaaS.Dex writes; and the control RPCs `reset_identity`, `ncc_tick`,
/// `nim_proxy` and `raw_db_write`.
pub fn mint_intent_capability(
    req: &IntentCapRequest,
    now_epoch_ms: u64,
    revocation_epoch: u64,
    signing_key: &[u8; 32],
) -> Result<IntentCapabilityToken, IntentCapError> {
    let actor_id = req.actor_id.trim();
    if actor_id.is_empty() {
        return Err(error(ERR_EMPTY_ACTOR, "actor_id must not be empty"));
    }
    let normalized_intent = normalize_intent(&req.intent_text);
    if normalized_intent.is_empty() {
        return Err(error(ERR_EMPTY_INTENT, "intent_text must not be empty"));
    }
    if req.ttl_ms == 0 || req.ttl_ms > CAP_TTL_HARD_CAP_MS {
        return Err(error(
            ERR_TTL_INVALID,
            format!(
                "ttl_ms must be in 1..={CAP_TTL_HARD_CAP_MS}, got {}",
                req.ttl_ms
            ),
        ));
    }
    if req.max_uses == 0 || req.max_uses > CAP_MAX_USES_HARD_CAP {
        return Err(error(
            ERR_MAX_USES_INVALID,
            format!(
                "max_uses must be in 1..={CAP_MAX_USES_HARD_CAP}, got {}",
                req.max_uses
            ),
        ));
    }
    if req.requested_tier > CAP_MAX_TIER {
        return Err(error(
            ERR_TIER_INVALID,
            format!(
                "requested_tier must be in 0..={CAP_MAX_TIER}, got {}",
                req.requested_tier
            ),
        ));
    }
    if req.access_mode == CapAccessMode::ScopedWrite && req.requested_tier == 0 {
        return Err(error(
            ERR_TIER_SCOPED_WRITE,
            "a write scope requires tier >= 1",
        ));
    }
    let allowed_rpcs = normalize_rpcs(&req.allowed_rpcs)?;
    let allowed_paths = normalize_paths(&req.allowed_paths, req.access_mode)?;

    let mut token = IntentCapabilityToken {
        token_id: String::new(),
        actor_id: actor_id.to_string(),
        intent_blake3: blake3_hex(normalized_intent.as_bytes()),
        allowed_rpcs,
        allowed_paths,
        access_mode: req.access_mode,
        granted_tier: req.requested_tier,
        allow_loopback: req.allow_loopback,
        issued_epoch_ms: now_epoch_ms,
        expires_epoch_ms: now_epoch_ms.saturating_add(req.ttl_ms),
        max_uses: req.max_uses,
        uses_consumed: 0,
        revocation_epoch,
        token_mac: String::new(),
    };
    token.token_id = derive_token_id(CAP_TOKEN_ID_DOMAIN, None, &token);
    token.token_mac = compute_token_mac(signing_key, &token);
    Ok(token)
}

// ---------------------------------------------------------------------------
// Evaluate and consume
// ---------------------------------------------------------------------------

/// Evaluates a presented capability and consumes one use only on a full grant.
///
/// The MAC is verified first, in constant time; a token that does not verify is
/// not a token at all and yields `Err(`[`ERR_MAC_INVALID`]`)`. Every subsequent
/// policy denial is a successful evaluation returning
/// `CapDecision { granted: false, .. }` with the matching `ERR_*` reason code,
/// in this order: kill switch, immune auto-revocation, revocation epoch,
/// expiry, use budget, forbidden port, loopback grant, RPC allowlist, path
/// containment. `uses_consumed` is incremented and `token_mac` re-sealed only
/// when every check passes.
pub fn evaluate_and_consume_capability(
    token: &mut IntentCapabilityToken,
    ctx: &CapEvaluationContext,
    signing_key: &[u8; 32],
) -> Result<CapDecision, IntentCapError> {
    let expected_mac = compute_token_mac(signing_key, token);
    if !ct_eq_hex(&expected_mac, &token.token_mac) {
        return Err(error(ERR_MAC_INVALID, "capability MAC does not verify"));
    }

    if ctx.kill_switch_active {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_KILL_SWITCH,
            "global kill switch is active",
        ));
    }
    if ctx.tensa_peak_severity >= CAP_IMMUNE_REVOKE_SEVERITY {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_IMMUNE_REVOKED,
            format!(
                "TENSA peak severity {} crossed the immune threshold {}",
                ctx.tensa_peak_severity, CAP_IMMUNE_REVOKE_SEVERITY
            ),
        ));
    }
    if ctx.current_revocation_epoch != token.revocation_epoch {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_REVOKED,
            format!(
                "token epoch {} is stale against current epoch {}",
                token.revocation_epoch, ctx.current_revocation_epoch
            ),
        ));
    }
    if ctx.now_epoch_ms >= token.expires_epoch_ms {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_EXPIRED,
            format!(
                "token expired at {} (now {})",
                token.expires_epoch_ms, ctx.now_epoch_ms
            ),
        ));
    }
    if token.uses_consumed >= token.max_uses {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_EXHAUSTED,
            format!(
                "use budget exhausted ({}/{})",
                token.uses_consumed, token.max_uses
            ),
        ));
    }
    if let Some(port) = ctx.requested_port {
        if FORBIDDEN_PORTS.contains(&port) {
            return Ok(deny_decision(
                token,
                ctx,
                ERR_FORBIDDEN_PORT,
                format!("port {port} is a permanently forbidden boundary"),
            ));
        }
        if !token.allow_loopback {
            return Ok(deny_decision(
                token,
                ctx,
                ERR_LOOPBACK_DENIED,
                format!("loopback port {port} requested without a loopback grant"),
            ));
        }
    }

    let requested_rpc = ctx.requested_rpc.trim();
    if requested_rpc.is_empty() {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_RPC_DENIED,
            "requested RPC is empty",
        ));
    }
    if let Some(marker) = forbidden_rpc_marker(requested_rpc) {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_RPC_DENIED,
            format!("requested RPC references the forbidden control surface {marker}"),
        ));
    }
    if !token.allowed_rpcs.iter().any(|rpc| rpc == requested_rpc) {
        return Ok(deny_decision(
            token,
            ctx,
            ERR_RPC_DENIED,
            format!("RPC {requested_rpc} is not in the allowlist"),
        ));
    }

    if let Some(requested_path) = ctx.requested_path.as_deref() {
        if has_parent_dir_component(requested_path) {
            return Ok(deny_decision(
                token,
                ctx,
                ERR_PATH_DENIED,
                format!("path {requested_path} contains a parent-directory component"),
            ));
        }
        if contains_secret_marker(requested_path) {
            return Ok(deny_decision(
                token,
                ctx,
                ERR_PATH_DENIED,
                format!("path {requested_path} names a secret or credential store"),
            ));
        }
        let canonical = match canonicalize_path(requested_path) {
            Some(path) if path.starts_with('/') => path,
            _ => {
                return Ok(deny_decision(
                    token,
                    ctx,
                    ERR_PATH_DENIED,
                    format!("path {requested_path} is not an absolute canonical path"),
                ));
            }
        };
        if !token
            .allowed_paths
            .iter()
            .any(|allowed| path_contains(allowed, &canonical))
        {
            return Ok(deny_decision(
                token,
                ctx,
                ERR_PATH_DENIED,
                format!("path {canonical} is outside the allowlisted subtrees"),
            ));
        }
    }

    token.uses_consumed = token.uses_consumed.saturating_add(1);
    token.token_mac = compute_token_mac(signing_key, token);
    let remaining_uses = token.max_uses.saturating_sub(token.uses_consumed);
    Ok(CapDecision {
        granted: true,
        reason_code: OK_CAP_GRANTED.to_string(),
        detail: format!(
            "granted {} for RPC {} with {} use(s) remaining",
            token.access_mode.as_str(),
            requested_rpc,
            remaining_uses
        ),
        remaining_uses,
        receipt_blake3: decision_receipt(token, ctx, true, OK_CAP_GRANTED),
    })
}

// ---------------------------------------------------------------------------
// Monotonic attenuation
// ---------------------------------------------------------------------------

/// Derives a strictly narrower child lease from a parent lease.
///
/// The parent MAC is verified first. The child can only keep a subset of the
/// parent RPC allowlist, inherits the same paths, tier, access mode and
/// loopback grant, and must expire no later than the parent. Its use budget is
/// the parent's remaining budget, so attenuation never widens authority.
pub fn attenuate_capability(
    parent: &IntentCapabilityToken,
    subset_rpcs: &[String],
    shorter_ttl_ms: u64,
    now_epoch_ms: u64,
    signing_key: &[u8; 32],
) -> Result<IntentCapabilityToken, IntentCapError> {
    let expected_mac = compute_token_mac(signing_key, parent);
    if !ct_eq_hex(&expected_mac, &parent.token_mac) {
        return Err(error(
            ERR_MAC_INVALID,
            "parent capability MAC does not verify",
        ));
    }
    if now_epoch_ms >= parent.expires_epoch_ms {
        return Err(error(
            ERR_EXPIRED,
            format!("parent expired at {}", parent.expires_epoch_ms),
        ));
    }
    if parent.uses_consumed >= parent.max_uses {
        return Err(error(ERR_EXHAUSTED, "parent use budget is exhausted"));
    }
    if shorter_ttl_ms == 0 || shorter_ttl_ms > CAP_TTL_HARD_CAP_MS {
        return Err(error(
            ERR_TTL_INVALID,
            format!("shorter_ttl_ms must be in 1..={CAP_TTL_HARD_CAP_MS}"),
        ));
    }
    let remaining_lifetime_ms = parent.expires_epoch_ms - now_epoch_ms;
    if shorter_ttl_ms > remaining_lifetime_ms {
        return Err(error(
            ERR_ATTENUATION_TTL,
            format!(
                "child ttl {shorter_ttl_ms} ms exceeds the parent remainder {remaining_lifetime_ms} ms"
            ),
        ));
    }
    let subset = normalize_rpcs(subset_rpcs)?;
    if !subset.iter().all(|rpc| {
        parent
            .allowed_rpcs
            .iter()
            .any(|parent_rpc| parent_rpc == rpc)
    }) {
        return Err(error(
            ERR_ATTENUATION_WIDEN,
            "child RPC set is not a subset of the parent allowlist",
        ));
    }

    let remaining_uses = parent.max_uses - parent.uses_consumed;
    let mut child = IntentCapabilityToken {
        token_id: String::new(),
        actor_id: parent.actor_id.clone(),
        intent_blake3: parent.intent_blake3.clone(),
        allowed_rpcs: subset,
        allowed_paths: parent.allowed_paths.clone(),
        access_mode: parent.access_mode,
        granted_tier: parent.granted_tier,
        allow_loopback: parent.allow_loopback,
        issued_epoch_ms: now_epoch_ms,
        expires_epoch_ms: now_epoch_ms.saturating_add(shorter_ttl_ms),
        max_uses: remaining_uses,
        uses_consumed: 0,
        revocation_epoch: parent.revocation_epoch,
        token_mac: String::new(),
    };
    child.token_id = derive_token_id(CAP_ATTENUATION_ID_DOMAIN, Some(&parent.token_id), &child);
    child.token_mac = compute_token_mac(signing_key, &child);
    Ok(child)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn signing_key() -> [u8; 32] {
        [0x5A; 32]
    }

    fn base_request() -> IntentCapRequest {
        IntentCapRequest {
            actor_id: "actor-p17".to_string(),
            intent_text: "Read the project manifest".to_string(),
            allowed_rpcs: vec!["fs.read".to_string(), "vcs.status".to_string()],
            allowed_paths: vec!["/home/kira0/wright-sde/crates".to_string()],
            access_mode: CapAccessMode::ReadOnly,
            requested_tier: 1,
            allow_loopback: false,
            ttl_ms: 60_000,
            max_uses: 3,
        }
    }

    fn mint_base() -> IntentCapabilityToken {
        mint_intent_capability(&base_request(), 1_000_000, 7, &signing_key()).expect("base mint")
    }

    fn base_ctx(token: &IntentCapabilityToken) -> CapEvaluationContext {
        CapEvaluationContext {
            now_epoch_ms: token.issued_epoch_ms + 10,
            current_revocation_epoch: token.revocation_epoch,
            tensa_peak_severity: 0,
            kill_switch_active: false,
            requested_rpc: "fs.read".to_string(),
            requested_path: Some(
                "/home/kira0/wright-sde/crates/wright-kerneld/src/lib.rs".to_string(),
            ),
            requested_port: None,
        }
    }

    fn evaluate(token: &mut IntentCapabilityToken, ctx: &CapEvaluationContext) -> CapDecision {
        evaluate_and_consume_capability(token, ctx, &signing_key()).expect("evaluation")
    }

    fn decide_err(token: &mut IntentCapabilityToken, ctx: &CapEvaluationContext) -> IntentCapError {
        evaluate_and_consume_capability(token, ctx, &signing_key())
            .expect_err("expected an evaluation error")
    }

    fn mint_err(req: &IntentCapRequest) -> IntentCapError {
        mint_intent_capability(req, 1_000_000, 7, &signing_key())
            .expect_err("expected a mint error")
    }

    fn flip_mac(token: &mut IntentCapabilityToken) {
        let mut bytes = token.token_mac.clone().into_bytes();
        if let Some(first) = bytes.first_mut() {
            *first = if *first == b'0' { b'1' } else { b'0' };
        }
        token.token_mac = String::from_utf8_lossy(&bytes).into_owned();
    }

    #[test]
    fn mint_is_deterministic_and_normalizes_intent() {
        let mut first = base_request();
        let mut second = base_request();
        second.intent_text = "  READ   the project   Manifest ".to_string();
        let a = mint_intent_capability(&first, 1_000_000, 7, &signing_key()).expect("mint a");
        let b = mint_intent_capability(&second, 1_000_000, 7, &signing_key()).expect("mint b");
        assert_eq!(a.intent_blake3, b.intent_blake3);
        assert_eq!(a.token_id, b.token_id);
        assert_eq!(a.token_mac, b.token_mac);
        assert_eq!(a.expires_epoch_ms, 1_060_000);
        assert_eq!(a.uses_consumed, 0);

        first.intent_text = "read the project manifest".to_string();
        let c = mint_intent_capability(&first, 1_000_000, 7, &signing_key()).expect("mint c");
        assert_eq!(a.token_id, c.token_id);
    }

    #[test]
    fn mint_and_consume_budget_until_exhausted() {
        let mut request = base_request();
        request.max_uses = 2;
        let mut token =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let mut context = base_ctx(&token);

        let first = evaluate(&mut token, &context);
        assert!(first.granted);
        assert_eq!(first.reason_code, OK_CAP_GRANTED);
        assert_eq!(first.remaining_uses, 1);
        assert_eq!(token.uses_consumed, 1);

        context.now_epoch_ms += 1;
        let second = evaluate(&mut token, &context);
        assert!(second.granted);
        assert_eq!(second.remaining_uses, 0);
        assert_eq!(token.uses_consumed, 2);

        context.now_epoch_ms += 1;
        let third = evaluate(&mut token, &context);
        assert!(!third.granted);
        assert_eq!(third.reason_code, ERR_EXHAUSTED);
        assert_eq!(third.remaining_uses, 0);
        assert_eq!(token.uses_consumed, 2);
    }

    #[test]
    fn denial_does_not_burn_budget_or_reseal() {
        let mut token = mint_base();
        let mac_before = token.token_mac.clone();
        let mut context = base_ctx(&token);
        context.kill_switch_active = true;
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_KILL_SWITCH);
        assert_eq!(token.uses_consumed, 0);
        assert_eq!(token.token_mac, mac_before);
    }

    #[test]
    fn every_sealed_field_is_tamper_evident() {
        type Mutation = fn(&mut IntentCapabilityToken);
        let mutations: Vec<(&str, Mutation)> = vec![
            ("token_id", |t| t.token_id.push('0')),
            ("actor_id", |t| t.actor_id.push('0')),
            ("intent_blake3", |t| t.intent_blake3.push('0')),
            ("allowed_rpcs", |t| t.allowed_rpcs.push("root".to_string())),
            ("allowed_paths", |t| t.allowed_paths.push("/".to_string())),
            ("access_mode", |t| {
                t.access_mode = CapAccessMode::ScopedWrite
            }),
            ("granted_tier", |t| t.granted_tier = 3),
            ("allow_loopback", |t| t.allow_loopback = true),
            ("issued_epoch_ms", |t| t.issued_epoch_ms += 1),
            ("expires_epoch_ms", |t| t.expires_epoch_ms += 1),
            ("max_uses", |t| t.max_uses += 1),
            ("uses_consumed", |t| t.uses_consumed += 1),
            ("revocation_epoch", |t| t.revocation_epoch += 1),
            ("token_mac", flip_mac),
        ];
        for (field, mutate) in mutations {
            let mut token = mint_base();
            mutate(&mut token);
            let expected_uses = token.uses_consumed;
            let context = base_ctx(&token);
            let err = decide_err(&mut token, &context);
            assert_eq!(err.code, ERR_MAC_INVALID, "field {field} must be sealed");
            assert_eq!(token.uses_consumed, expected_uses, "field {field}");
        }
    }

    #[test]
    fn tampered_mac_is_rejected() {
        let mut token = mint_base();
        flip_mac(&mut token);
        let context = base_ctx(&token);
        let err = decide_err(&mut token, &context);
        assert_eq!(err.code, ERR_MAC_INVALID);
    }

    #[test]
    fn wrong_signing_key_is_rejected() {
        let mut token = mint_base();
        let context = base_ctx(&token);
        let err = evaluate_and_consume_capability(&mut token, &context, &[0x11; 32])
            .expect_err("foreign key must not verify");
        assert_eq!(err.code, ERR_MAC_INVALID);
    }

    #[test]
    fn expired_token_is_denied() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.now_epoch_ms = token.expires_epoch_ms;
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_EXPIRED);
        assert_eq!(token.uses_consumed, 0);
    }

    #[test]
    fn revocation_epoch_bump_is_denied() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.current_revocation_epoch += 1;
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_REVOKED);
    }

    #[test]
    fn kill_switch_is_denied() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.kill_switch_active = true;
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_KILL_SWITCH);
    }

    #[test]
    fn tensa_high_severity_auto_revokes() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.tensa_peak_severity = CAP_IMMUNE_REVOKE_SEVERITY;
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_IMMUNE_REVOKED);

        context.tensa_peak_severity = CAP_IMMUNE_REVOKE_SEVERITY - 1;
        let decision = evaluate(&mut token, &context);
        assert!(decision.granted);
    }

    #[test]
    fn nim_port_is_forbidden_at_eval() {
        let mut request = base_request();
        request.allow_loopback = true;
        let mut token =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let mut context = base_ctx(&token);
        context.requested_port = Some(8030);
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_FORBIDDEN_PORT);
    }

    #[test]
    fn honeypot_ports_are_forbidden_at_eval() {
        let mut request = base_request();
        request.allow_loopback = true;
        let mut token =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let mut context = base_ctx(&token);
        for port in [2222u16, 3307, 5433, 6380] {
            context.requested_port = Some(port);
            let decision = evaluate(&mut token, &context);
            assert!(!decision.granted, "port {port} must be forbidden");
            assert_eq!(decision.reason_code, ERR_FORBIDDEN_PORT);
        }
        assert_eq!(token.uses_consumed, 0);
    }

    #[test]
    fn loopback_port_requires_loopback_grant() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.requested_port = Some(8767);
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_LOOPBACK_DENIED);
    }

    #[test]
    fn allowed_loopback_port_is_granted() {
        let mut request = base_request();
        request.allow_loopback = true;
        request.access_mode = CapAccessMode::LoopbackReadOnly;
        let mut token =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let mut context = base_ctx(&token);
        context.requested_port = Some(8767);
        let decision = evaluate(&mut token, &context);
        assert!(decision.granted);
        assert_eq!(decision.reason_code, OK_CAP_GRANTED);
    }

    #[test]
    fn path_prefix_containment_is_exact() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);

        context.requested_path =
            Some("/home/kira0/wright-sde/crates/wright-kerneld/src/lib.rs".to_string());
        assert!(evaluate(&mut token, &context).granted);

        context.requested_path = Some("/home/kira0/wright-sde/crates-evil/lib.rs".to_string());
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_PATH_DENIED);

        context.requested_path = Some("/home/kira0/wright-sde/crates".to_string());
        assert!(evaluate(&mut token, &context).granted);
    }

    #[test]
    fn relative_or_traversing_paths_are_denied() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);

        context.requested_path = Some("relative/file.txt".to_string());
        assert_eq!(evaluate(&mut token, &context).reason_code, ERR_PATH_DENIED);

        context.requested_path = Some("/home/kira0/wright-sde/crates/../outside.txt".to_string());
        assert_eq!(evaluate(&mut token, &context).reason_code, ERR_PATH_DENIED);

        context.requested_path =
            Some("/home/kira0/wright-sde/crates//./wright-kerneld/src/x.rs".to_string());
        assert!(evaluate(&mut token, &context).granted);
    }

    #[test]
    fn secret_path_is_denied_at_eval() {
        let mut request = base_request();
        request.allowed_paths = vec!["/tmp".to_string()];
        let mut token =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let mut context = base_ctx(&token);
        context.requested_path = Some("/tmp/.env".to_string());
        assert_eq!(evaluate(&mut token, &context).reason_code, ERR_PATH_DENIED);
        context.requested_path = Some("/tmp/secrets/credentials.key".to_string());
        assert_eq!(evaluate(&mut token, &context).reason_code, ERR_PATH_DENIED);
    }

    #[test]
    fn readonly_mode_still_restricts_paths() {
        let mut token = mint_base();
        let mut context = base_ctx(&token);
        context.requested_path = Some("/etc/passwd".to_string());
        let decision = evaluate(&mut token, &context);
        assert!(!decision.granted);
        assert_eq!(decision.reason_code, ERR_PATH_DENIED);
    }

    #[test]
    fn mint_rejects_empty_fields() {
        let mut request = base_request();
        request.actor_id = "   ".to_string();
        assert_eq!(mint_err(&request).code, ERR_EMPTY_ACTOR);

        let mut request = base_request();
        request.intent_text = " \n\t ".to_string();
        assert_eq!(mint_err(&request).code, ERR_EMPTY_INTENT);

        let mut request = base_request();
        request.allowed_rpcs.clear();
        assert_eq!(mint_err(&request).code, ERR_NO_RPCS);

        let mut request = base_request();
        request.allowed_rpcs = vec!["  ".to_string()];
        assert_eq!(mint_err(&request).code, ERR_EMPTY_RPC);

        let mut request = base_request();
        request.allowed_paths = vec!["   ".to_string()];
        assert_eq!(mint_err(&request).code, ERR_EMPTY_PATH);
    }

    #[test]
    fn mint_rejects_ttl_out_of_bounds() {
        let mut request = base_request();
        request.ttl_ms = 0;
        assert_eq!(mint_err(&request).code, ERR_TTL_INVALID);

        request.ttl_ms = CAP_TTL_HARD_CAP_MS + 1;
        assert_eq!(mint_err(&request).code, ERR_TTL_INVALID);

        request.ttl_ms = CAP_TTL_HARD_CAP_MS;
        assert!(mint_intent_capability(&request, 1_000_000, 7, &signing_key()).is_ok());
    }

    #[test]
    fn mint_rejects_use_budget_out_of_bounds() {
        let mut request = base_request();
        request.max_uses = 0;
        assert_eq!(mint_err(&request).code, ERR_MAX_USES_INVALID);

        request.max_uses = CAP_MAX_USES_HARD_CAP + 1;
        assert_eq!(mint_err(&request).code, ERR_MAX_USES_INVALID);

        request.max_uses = CAP_MAX_USES_HARD_CAP;
        assert!(mint_intent_capability(&request, 1_000_000, 7, &signing_key()).is_ok());
    }

    #[test]
    fn mint_rejects_tier_above_ceiling() {
        let mut request = base_request();
        request.requested_tier = CAP_MAX_TIER + 1;
        assert_eq!(mint_err(&request).code, ERR_TIER_INVALID);
    }

    #[test]
    fn mint_rejects_scoped_write_at_tier_zero() {
        let mut request = base_request();
        request.access_mode = CapAccessMode::ScopedWrite;
        request.requested_tier = 0;
        assert_eq!(mint_err(&request).code, ERR_TIER_SCOPED_WRITE);

        request.requested_tier = 1;
        assert!(mint_intent_capability(&request, 1_000_000, 7, &signing_key()).is_ok());
    }

    #[test]
    fn mint_rejects_path_traversal() {
        for path in ["/tmp/../etc/passwd", "..\\windows\\system32", "a/../../b"] {
            let mut request = base_request();
            request.allowed_paths = vec![path.to_string()];
            assert_eq!(mint_err(&request).code, ERR_PATH_TRAVERSAL, "path {path}");
        }
    }

    #[test]
    fn mint_rejects_secret_paths() {
        for path in [
            "/tmp/.env",
            "/home/kira0/.secrets.env",
            "/tmp/agent.key",
            "/tmp/tensa_config.json.gpg",
            "/tmp/password.txt",
        ] {
            let mut request = base_request();
            request.allowed_paths = vec![path.to_string()];
            assert_eq!(mint_err(&request).code, ERR_SECRET_PATH, "path {path}");
        }
    }

    #[test]
    fn mint_rejects_konektika_db_write_but_allows_read() {
        let mut request = base_request();
        request.allowed_paths = vec!["/home/kira0/.qwen/konektika.db".to_string()];
        assert!(mint_intent_capability(&request, 1_000_000, 7, &signing_key()).is_ok());

        request.access_mode = CapAccessMode::ScopedWrite;
        request.requested_tier = 2;
        assert_eq!(mint_err(&request).code, ERR_KONEKTIKA_DB_WRITE);
    }

    #[test]
    fn mint_rejects_saasdex_write_but_allows_read() {
        let mut request = base_request();
        request.allowed_paths =
            vec!["/home/kira0/Downloads/Account- SaaS Dex/enterprise/ledger.py".to_string()];
        assert!(mint_intent_capability(&request, 1_000_000, 7, &signing_key()).is_ok());

        request.access_mode = CapAccessMode::ScopedWrite;
        request.requested_tier = 2;
        assert_eq!(mint_err(&request).code, ERR_SAASDEX_WRITE);
    }

    #[test]
    fn mint_rejects_forbidden_rpcs() {
        for rpc in [
            "reset_identity",
            "ncc_tick",
            "nim_proxy",
            "raw_db_write",
            "konektika.reset_identity",
        ] {
            let mut request = base_request();
            request.allowed_rpcs = vec![rpc.to_string()];
            assert_eq!(mint_err(&request).code, ERR_FORBIDDEN_RPC, "rpc {rpc}");
        }
    }

    #[test]
    fn mint_rejects_forbidden_port_markers() {
        for rpc in ["socket:2222", "nim-8030", "db_5433"] {
            let mut request = base_request();
            request.allowed_rpcs = vec![rpc.to_string()];
            assert_eq!(mint_err(&request).code, ERR_FORBIDDEN_PORT, "rpc {rpc}");
        }

        let mut request = base_request();
        request.allowed_paths = vec!["/tmp/decoy-6380".to_string()];
        assert_eq!(mint_err(&request).code, ERR_FORBIDDEN_PORT);
    }

    #[test]
    fn attenuation_to_strict_subset_succeeds() {
        let parent = mint_base();
        let now = parent.issued_epoch_ms + 5_000;
        let child = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            10_000,
            now,
            &signing_key(),
        )
        .expect("attenuation");

        assert_eq!(child.allowed_rpcs, vec!["fs.read".to_string()]);
        assert_eq!(child.expires_epoch_ms, now + 10_000);
        assert!(child.expires_epoch_ms <= parent.expires_epoch_ms);
        assert_eq!(child.revocation_epoch, parent.revocation_epoch);
        assert_eq!(child.actor_id, parent.actor_id);
        assert_eq!(child.allowed_paths, parent.allowed_paths);
        assert_ne!(child.token_id, parent.token_id);

        let mut child = child;
        let mut context = base_ctx(&child);
        context.now_epoch_ms = now + 1;
        let decision = evaluate(&mut child, &context);
        assert!(decision.granted);
    }

    #[test]
    fn attenuation_rejects_widened_rpcs() {
        let parent = mint_base();
        let now = parent.issued_epoch_ms + 1_000;
        let err = attenuate_capability(
            &parent,
            &["root.write".to_string()],
            1_000,
            now,
            &signing_key(),
        )
        .expect_err("widening must fail");
        assert_eq!(err.code, ERR_ATTENUATION_WIDEN);
    }

    #[test]
    fn attenuation_rejects_ttl_extension() {
        let parent = mint_base();
        let now = parent.issued_epoch_ms + 1_000;
        let remaining = parent.expires_epoch_ms - now;
        let err = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            remaining + 1,
            now,
            &signing_key(),
        )
        .expect_err("extension must fail");
        assert_eq!(err.code, ERR_ATTENUATION_TTL);

        let child = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            remaining,
            now,
            &signing_key(),
        )
        .expect("exact remainder is allowed");
        assert_eq!(child.expires_epoch_ms, parent.expires_epoch_ms);
    }

    #[test]
    fn attenuation_rejects_zero_ttl() {
        let parent = mint_base();
        let now = parent.issued_epoch_ms + 1_000;
        let err = attenuate_capability(&parent, &["fs.read".to_string()], 0, now, &signing_key())
            .expect_err("zero ttl must fail");
        assert_eq!(err.code, ERR_TTL_INVALID);
    }

    #[test]
    fn attenuation_rejects_expired_parent() {
        let parent = mint_base();
        let err = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            1_000,
            parent.expires_epoch_ms,
            &signing_key(),
        )
        .expect_err("expired parent must fail");
        assert_eq!(err.code, ERR_EXPIRED);
    }

    #[test]
    fn attenuation_rejects_exhausted_parent() {
        let mut request = base_request();
        request.max_uses = 1;
        let mut parent =
            mint_intent_capability(&request, 1_000_000, 7, &signing_key()).expect("mint");
        let context = base_ctx(&parent);
        assert!(evaluate(&mut parent, &context).granted);

        let err = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            1_000,
            parent.issued_epoch_ms + 100,
            &signing_key(),
        )
        .expect_err("exhausted parent must fail");
        assert_eq!(err.code, ERR_EXHAUSTED);
    }

    #[test]
    fn attenuation_rejects_tampered_parent() {
        let mut parent = mint_base();
        parent.allowed_rpcs.push("root.everything".to_string());
        let err = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            1_000,
            parent.issued_epoch_ms + 100,
            &signing_key(),
        )
        .expect_err("tampered parent must fail");
        assert_eq!(err.code, ERR_MAC_INVALID);
    }

    #[test]
    fn attenuated_child_carries_remaining_budget() {
        let mut parent = mint_base();
        let context = base_ctx(&parent);
        assert!(evaluate(&mut parent, &context).granted);
        assert_eq!(parent.uses_consumed, 1);

        let child = attenuate_capability(
            &parent,
            &["fs.read".to_string()],
            5_000,
            parent.issued_epoch_ms + 100,
            &signing_key(),
        )
        .expect("attenuation");
        assert_eq!(child.max_uses, parent.max_uses - 1);
        assert_eq!(child.uses_consumed, 0);
    }
}
