pub mod agent_providers;
pub mod artifacts;
pub mod cad_core;
pub mod cicd;
pub mod compliance;
pub mod creative_suite;
pub mod crud;
pub mod debugger;
pub mod effort;
pub mod extensions;
pub mod ffi_arena;
pub mod flight_recorder;
pub mod frontier_audit_assurance;
pub mod frontier_cddrm;
pub mod frontier_cdr;
pub mod frontier_crypto_policy;
pub mod frontier_ddil_maia;
pub mod frontier_mils_policy;
pub mod git_workbench;
pub mod graph_cache;
pub mod integrity;
pub mod lsp_mux;
pub mod maia_compiler;
pub mod maia_ir;
pub mod mde_federation;
pub mod mde_policy;
pub mod mde_twin;
pub mod mega_swarm;
pub mod mesh_tls;
pub mod modalities;
pub mod oss_adaptive_env;
pub mod oss_audit_sentinel;
pub mod oss_cognitive_scheduler;
pub mod oss_compute_mesh;
pub mod oss_ecosystem;
pub mod oss_fleet;
pub mod oss_intent_capability;
pub mod oss_kinematics;
pub mod oss_konektika_feeder;
pub mod oss_konektika_native;
pub mod oss_konektika_stream_telemetry;
pub mod oss_live_fabric;
pub mod oss_metrics_export;
pub mod oss_nls;
pub mod oss_nls_v2_router;
pub mod oss_saasdex_bridge;
pub mod oss_sentinel;
pub mod oss_sovereign_workflow;
pub mod oss_state_continuum;
pub mod oss_sys_governor;
pub mod oss_telemetry_bridge;
pub mod oss_tensa_immune;
pub mod oss_wros_v2;
pub mod pipeline;
pub mod policy_matrix;
pub mod pq;
pub mod pq_trust;
pub mod quorum;
pub mod rapid_governance;
pub mod rbac;
pub mod registry;
pub mod resource_lease;
pub mod ring1_core;
pub mod scheduled_tasks;
pub mod semantic;
pub mod shm_mux;
pub mod shm_simd;
pub mod super_system;
pub mod supervisor;
pub mod surfaces;
pub mod swarm_pipeline;
pub mod swarm_vcs;
pub mod sync_mesh;
pub mod synthesis;
pub mod vcs;
pub mod workspace_customizations;
pub mod workspace_objects;
pub mod workspace_scan;
pub mod workload_interconnect;
pub mod wright_bus;

use shm_simd::avx2_contains_subslice;
use std::fmt;
use std::fs;
use std::path::Path;

/// Deterministic execution tiers enforced by `wright-kerneld`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CapabilityTier {
    Tier0Read = 0,
    Tier1Build = 1,
    Tier2Debug = 2,
    Tier3Quarantine = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub tool_name: String,
    pub args: Vec<String>,
    pub tier: CapabilityTier,
    pub interactive_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelResponse {
    pub ok: bool,
    pub exit_code: i32,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PremiseViolationKind {
    QuadPrecisionDowngrade,
    KahanSummationRemoved,
    FixedDecimalDowngrade,
    IntegrityCheckDisabled,
    CustomInvariant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PremiseViolation {
    pub kind: PremiseViolationKind,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PremiseRule {
    pub id: String,
    pub globs: Vec<String>,
    pub kind: PremiseViolationKind,
    pub forbid_removed_tokens: Vec<String>,
    pub forbid_added_tokens: Vec<String>,
    pub require_paired_trigger: Vec<String>,
    pub require_paired_forbidden: Vec<String>,
    pub max_files: Option<usize>,
    pub max_net_lines: Option<usize>,
    pub detail: String,
}

pub const DEFAULT_PREMISE_CONF: &str = r#"# Wright SDE Declarative Premise Invariants (Language-Agnostic)
[rule]
id = quad_precision_lock
glob = *
kind = QuadPrecisionDowngrade
forbid_removed_token = REAL(16),f128,long double
detail = blocked downgrade removing REAL(16)/f128 precision

[rule]
id = kahan_compensation_lock
glob = *
kind = KahanCompensationRemoved
forbid_removed_token = kahan,compensated_sum
detail = blocked removal of Kahan compensated summation

[rule]
id = fixed_decimal_lock
glob = *
kind = FixedDecimalDowngrade
require_paired_trigger = Decimal
require_paired_forbidden = float(,: f64,double 
detail = blocked replacement of fixed-point Decimal with binary float

[rule]
id = integrity_assertion_lock
glob = *
kind = IntegrityCheckDisabled
forbid_removed_token = assert!,verify_hash_chain
detail = blocked removal of invariant assertion or hash-chain verification
"#;

pub fn default_premise_rules() -> Vec<PremiseRule> {
    parse_premise_conf(DEFAULT_PREMISE_CONF)
}

pub fn load_or_init_premise_rules(path: &Path) -> Vec<PremiseRule> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, DEFAULT_PREMISE_CONF);
        return default_premise_rules();
    }
    match fs::read_to_string(path) {
        Ok(content) => {
            let rules = parse_premise_conf(&content);
            if rules.is_empty() {
                default_premise_rules()
            } else {
                rules
            }
        }
        Err(_) => default_premise_rules(),
    }
}

pub fn parse_premise_conf(text: &str) -> Vec<PremiseRule> {
    let mut rules = Vec::new();
    let mut cur: Option<PremiseRule> = None;

    let flush = |cur: &mut Option<PremiseRule>, out: &mut Vec<PremiseRule>| {
        if let Some(r) = cur.take()
            && !r.id.is_empty()
        {
            out.push(r);
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[rule]" || line == "[[rule]]" {
            flush(&mut cur, &mut rules);
            cur = Some(PremiseRule {
                id: String::new(),
                globs: vec!["*".to_string()],
                kind: PremiseViolationKind::CustomInvariant,
                forbid_removed_tokens: Vec::new(),
                forbid_added_tokens: Vec::new(),
                require_paired_trigger: Vec::new(),
                require_paired_forbidden: Vec::new(),
                max_files: None,
                max_net_lines: None,
                detail: "violated declarative premise rule".to_string(),
            });
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let Some(ref mut r) = cur else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let split_csv = |s: &str| -> Vec<String> {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        };
        match key {
            "id" => r.id = val.to_string(),
            "glob" => r.globs = split_csv(val),
            "kind" => {
                r.kind = match val {
                    "QuadPrecisionDowngrade" => PremiseViolationKind::QuadPrecisionDowngrade,
                    "KahanCompensationRemoved" | "KahanSummationRemoved" => {
                        PremiseViolationKind::KahanSummationRemoved
                    }
                    "FixedDecimalDowngrade" | "DecimalReplacedWithFloat" => {
                        PremiseViolationKind::FixedDecimalDowngrade
                    }
                    "IntegrityCheckDisabled" => PremiseViolationKind::IntegrityCheckDisabled,
                    _ => PremiseViolationKind::CustomInvariant,
                };
            }
            "forbid_removed_token" => r.forbid_removed_tokens = split_csv(val),
            "forbid_added_token" => r.forbid_added_tokens = split_csv(val),
            "require_paired_token" | "require_paired_trigger" => {
                r.require_paired_trigger = split_csv(val);
            }
            "require_paired_forbidden" => r.require_paired_forbidden = split_csv(val),
            "max_files" => r.max_files = val.parse().ok(),
            "max_net_lines" => r.max_net_lines = val.parse().ok(),
            "detail" => r.detail = val.to_string(),
            _ => {}
        }
    }
    flush(&mut cur, &mut rules);
    rules
}

pub fn match_simple_glob(pattern: &str, target: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return target.ends_with(suffix);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return target.starts_with(prefix);
    }
    target == pattern
}

/// Validates proposed code transitions against declarative Premise rules + scope limits.
pub fn validate_patch_with_rules(
    rules: &[PremiseRule],
    target_path: Option<&str>,
    before: &str,
    after: &str,
    file_count: Option<usize>,
    net_lines: Option<usize>,
) -> Result<(), Vec<PremiseViolation>> {
    let mut violations = Vec::new();
    let target = target_path.unwrap_or("*");

    #[inline(always)]
    fn fast_contains(haystack: &[u8], needle: &[u8]) -> bool {
        let n = needle.len();
        if n == 0 {
            return true;
        }
        if n > haystack.len() {
            return false;
        }
        if haystack.len() < 128 {
            let first = needle[0];
            let end = haystack.len() - n + 1;
            let mut i = 0usize;
            while i < end {
                if haystack[i] == first && &haystack[i..i + n] == needle {
                    return true;
                }
                i += 1;
            }
            return false;
        }
        avx2_contains_subslice(haystack, needle)
    }

    for rule in rules {
        let glob_ok = rule.globs.is_empty()
            || rule.globs.iter().any(|g| match_simple_glob(g, target));
        if !glob_ok {
            continue;
        }

        if let (Some(max_f), Some(actual_f)) = (rule.max_files, file_count)
            && actual_f > max_f
        {
            violations.push(PremiseViolation {
                kind: rule.kind.clone(),
                detail: format!("{} (files={actual_f} > max_files={max_f})", rule.detail),
            });
        }
        if let (Some(max_l), Some(actual_l)) = (rule.max_net_lines, net_lines)
            && actual_l > max_l
        {
            violations.push(PremiseViolation {
                kind: rule.kind.clone(),
                detail: format!("{} (net_lines={actual_l} > max_net_lines={max_l})", rule.detail),
            });
        }

        if !rule.forbid_removed_tokens.is_empty() {
            let before_b = before.as_bytes();
            let after_b = after.as_bytes();
            let mut removed = false;
            for t in &rule.forbid_removed_tokens {
                let tb = t.as_bytes();
                if fast_contains(before_b, tb) {
                    if !fast_contains(after_b, tb)
                        || after.matches(t.as_str()).count() < before.matches(t.as_str()).count()
                    {
                        removed = true;
                        break;
                    }
                }
            }
            if removed {
                violations.push(PremiseViolation {
                    kind: rule.kind.clone(),
                    detail: rule.detail.clone(),
                });
            }
        }

        if !rule.forbid_added_tokens.is_empty() {
            let before_b = before.as_bytes();
            let after_b = after.as_bytes();
            let added_forbidden = rule.forbid_added_tokens.iter().any(|t| {
                let tb = t.as_bytes();
                fast_contains(after_b, tb)
                    && (!fast_contains(before_b, tb)
                        || after.matches(t.as_str()).count() > before.matches(t.as_str()).count())
            });
            if added_forbidden {
                violations.push(PremiseViolation {
                    kind: rule.kind.clone(),
                    detail: rule.detail.clone(),
                });
            }
        }

        if !rule.require_paired_trigger.is_empty() {
            let had_trigger = rule
                .require_paired_trigger
                .iter()
                .any(|t| fast_contains(before.as_bytes(), t.as_bytes()));
            if had_trigger {
                let has_trigger = rule
                    .require_paired_trigger
                    .iter()
                    .any(|t| fast_contains(after.as_bytes(), t.as_bytes()));
                if !has_trigger {
                    let added_bad = rule.require_paired_forbidden.is_empty()
                        || rule
                            .require_paired_forbidden
                            .iter()
                            .any(|t| fast_contains(after.as_bytes(), t.as_bytes()));
                    if added_bad {
                        violations.push(PremiseViolation {
                            kind: rule.kind.clone(),
                            detail: rule.detail.clone(),
                        });
                    }
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Validates proposed code transitions using the built-in declarative Premise presets.
pub fn validate_patch_against_premise(before: &str, after: &str) -> Result<(), Vec<PremiseViolation>> {
    validate_patch_with_rules(&default_premise_rules(), None, before, after, None, None)
}

/// Extracts comparable `before` and `after` text projections from a unified diff patch.
pub fn extract_patch_before_after(patch_text: &str) -> (String, String) {
    let est = (patch_text.len() / 2).max(64);
    let mut before = String::with_capacity(est);
    let mut after = String::with_capacity(est);
    for line in patch_text.lines() {
        if line.starts_with("--- ") || line.starts_with("+++ ") || line.starts_with("@@") {
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            before.push_str(rest);
            before.push('\n');
        } else if let Some(rest) = line.strip_prefix('+') {
            after.push_str(rest);
            after.push('\n');
        } else {
            let ctx = line.strip_prefix(' ').unwrap_or(line);
            before.push_str(ctx);
            before.push('\n');
            after.push_str(ctx);
            after.push('\n');
        }
    }
    (before, after)
}

/// Zero-dependency deterministic MessagePack subset with u32 big-endian length framing.
pub mod wire {
    use super::fmt;

    pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_MSGPACK_DEPTH: usize = 64;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum MsgValue {
        Nil,
        Bool(bool),
        Int(i64),
        Uint(u64),
        Str(String),
        Bin(Vec<u8>),
        Array(Vec<MsgValue>),
        Map(Vec<(MsgValue, MsgValue)>),
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum WireError {
        FrameTooLarge(usize),
        Truncated,
        UnsupportedTag(u8),
        InvalidUtf8,
        TrailingBytes,
        MaxDepthExceeded,
    }

    impl fmt::Display for WireError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::FrameTooLarge(n) => write!(f, "frame exceeds max bytes: {n}"),
                Self::Truncated => write!(f, "truncated messagepack frame"),
                Self::UnsupportedTag(t) => write!(f, "unsupported messagepack tag: 0x{t:02x}"),
                Self::InvalidUtf8 => write!(f, "invalid UTF-8 string in messagepack"),
                Self::TrailingBytes => write!(f, "trailing bytes after root value"),
                Self::MaxDepthExceeded => write!(f, "messagepack nesting depth exceeds {MAX_MSGPACK_DEPTH}"),
            }
        }
    }

    impl std::error::Error for WireError {}

    pub fn encode_frame(val: &MsgValue) -> Result<Vec<u8>, WireError> {
        let payload = encode_raw(val)?;
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(&payload);
        Ok(framed)
    }

    pub fn encode_raw(val: &MsgValue) -> Result<Vec<u8>, WireError> {
        let mut payload = Vec::with_capacity(512);
        encode_raw_into(val, &mut payload)?;
        Ok(payload)
    }

    pub fn encode_raw_into(val: &MsgValue, out: &mut Vec<u8>) -> Result<(), WireError> {
        out.clear();
        encode_value(val, out)?;
        if out.len() > MAX_FRAME_BYTES {
            out.clear();
            return Err(WireError::FrameTooLarge(out.len()));
        }
        Ok(())
    }

    pub fn decode_raw(payload: &[u8]) -> Result<MsgValue, WireError> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(payload.len()));
        }
        let mut pos = 0usize;
        let val = decode_value(payload, &mut pos, 0)?;
        if pos != payload.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(val)
    }

    pub fn decode_frame(framed: &[u8]) -> Result<MsgValue, WireError> {
        if framed.len() < 4 {
            return Err(WireError::Truncated);
        }
        let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(WireError::FrameTooLarge(len));
        }
        if framed.len() < 4 + len {
            return Err(WireError::Truncated);
        }
        decode_raw(&framed[4..4 + len])
    }

    fn encode_value(val: &MsgValue, out: &mut Vec<u8>) -> Result<(), WireError> {
        match val {
            MsgValue::Nil => out.push(0xc0),
            MsgValue::Bool(false) => out.push(0xc2),
            MsgValue::Bool(true) => out.push(0xc3),
            MsgValue::Uint(v) => encode_uint(*v, out),
            MsgValue::Int(v) if *v >= 0 => encode_uint(*v as u64, out),
            MsgValue::Int(v) => encode_neg_int(*v, out),
            MsgValue::Str(s) => {
                let b = s.as_bytes();
                if b.len() <= 31 {
                    out.push(0xa0 | (b.len() as u8));
                } else if b.len() <= u8::MAX as usize {
                    out.push(0xd9);
                    out.push(b.len() as u8);
                } else if b.len() <= u16::MAX as usize {
                    out.push(0xda);
                    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                } else {
                    out.push(0xdb);
                    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                }
                out.extend_from_slice(b);
            }
            MsgValue::Bin(b) => {
                if b.len() <= u8::MAX as usize {
                    out.push(0xc4);
                    out.push(b.len() as u8);
                } else if b.len() <= u16::MAX as usize {
                    out.push(0xc5);
                    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                } else {
                    out.push(0xc6);
                    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                }
                out.extend_from_slice(b);
            }
            MsgValue::Array(items) => {
                if items.len() <= 15 {
                    out.push(0x90 | (items.len() as u8));
                } else if items.len() <= u16::MAX as usize {
                    out.push(0xdc);
                    out.extend_from_slice(&(items.len() as u16).to_be_bytes());
                } else {
                    out.push(0xdd);
                    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
                }
                for item in items {
                    encode_value(item, out)?;
                }
            }
            MsgValue::Map(entries) => {
                if entries.len() <= 15 {
                    out.push(0x80 | (entries.len() as u8));
                } else if entries.len() <= u16::MAX as usize {
                    out.push(0xde);
                    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                } else {
                    out.push(0xdf);
                    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
                }
                for (k, v) in entries {
                    encode_value(k, out)?;
                    encode_value(v, out)?;
                }
            }
        }
        Ok(())
    }

    fn encode_uint(v: u64, out: &mut Vec<u8>) {
        if v <= 0x7f {
            out.push(v as u8);
        } else if v <= u8::MAX as u64 {
            out.push(0xcc);
            out.push(v as u8);
        } else if v <= u16::MAX as u64 {
            out.push(0xcd);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        } else if v <= u32::MAX as u64 {
            out.push(0xce);
            out.extend_from_slice(&(v as u32).to_be_bytes());
        } else {
            out.push(0xcf);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn encode_neg_int(v: i64, out: &mut Vec<u8>) {
        if v >= -32 {
            out.push((v as i8) as u8);
        } else if v >= i8::MIN as i64 {
            out.push(0xd0);
            out.push((v as i8) as u8);
        } else if v >= i16::MIN as i64 {
            out.push(0xd1);
            out.extend_from_slice(&(v as i16).to_be_bytes());
        } else if v >= i32::MIN as i64 {
            out.push(0xd2);
            out.extend_from_slice(&(v as i32).to_be_bytes());
        } else {
            out.push(0xd3);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], WireError> {
        let end = pos.checked_add(n).ok_or(WireError::Truncated)?;
        if end > buf.len() {
            return Err(WireError::Truncated);
        }
        let s = &buf[*pos..end];
        *pos = end;
        Ok(s)
    }

    fn decode_value(buf: &[u8], pos: &mut usize, depth: usize) -> Result<MsgValue, WireError> {
        if depth > MAX_MSGPACK_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let tag = take(buf, pos, 1)?[0];
        match tag {
            0x00..=0x7f => Ok(MsgValue::Uint(tag as u64)),
            0xe0..=0xff => Ok(MsgValue::Int((tag as i8) as i64)),
            0x80..=0x8f => decode_map(buf, pos, (tag & 0x0f) as usize, depth + 1),
            0x90..=0x9f => decode_array(buf, pos, (tag & 0x0f) as usize, depth + 1),
            0xa0..=0xbf => decode_str(buf, pos, (tag & 0x1f) as usize),
            0xc0 => Ok(MsgValue::Nil),
            0xc2 => Ok(MsgValue::Bool(false)),
            0xc3 => Ok(MsgValue::Bool(true)),
            0xc4 => {
                let n = take(buf, pos, 1)?[0] as usize;
                Ok(MsgValue::Bin(take(buf, pos, n)?.to_vec()))
            }
            0xc5 => {
                let b = take(buf, pos, 2)?;
                let n = u16::from_be_bytes([b[0], b[1]]) as usize;
                Ok(MsgValue::Bin(take(buf, pos, n)?.to_vec()))
            }
            0xc6 => {
                let b = take(buf, pos, 4)?;
                let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                Ok(MsgValue::Bin(take(buf, pos, n)?.to_vec()))
            }
            0xcc => Ok(MsgValue::Uint(take(buf, pos, 1)?[0] as u64)),
            0xcd => {
                let b = take(buf, pos, 2)?;
                Ok(MsgValue::Uint(u16::from_be_bytes([b[0], b[1]]) as u64))
            }
            0xce => {
                let b = take(buf, pos, 4)?;
                Ok(MsgValue::Uint(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64))
            }
            0xcf => {
                let b = take(buf, pos, 8)?;
                Ok(MsgValue::Uint(u64::from_be_bytes(b.try_into().unwrap())))
            }
            0xd0 => Ok(MsgValue::Int((take(buf, pos, 1)?[0] as i8) as i64)),
            0xd1 => {
                let b = take(buf, pos, 2)?;
                Ok(MsgValue::Int(i16::from_be_bytes([b[0], b[1]]) as i64))
            }
            0xd2 => {
                let b = take(buf, pos, 4)?;
                Ok(MsgValue::Int(i32::from_be_bytes([b[0], b[1], b[2], b[3]]) as i64))
            }
            0xd3 => {
                let b = take(buf, pos, 8)?;
                Ok(MsgValue::Int(i64::from_be_bytes(b.try_into().unwrap())))
            }
            0xd9 => {
                let n = take(buf, pos, 1)?[0] as usize;
                decode_str(buf, pos, n)
            }
            0xda => {
                let b = take(buf, pos, 2)?;
                let n = u16::from_be_bytes([b[0], b[1]]) as usize;
                decode_str(buf, pos, n)
            }
            0xdb => {
                let b = take(buf, pos, 4)?;
                let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                decode_str(buf, pos, n)
            }
            0xdc => {
                let b = take(buf, pos, 2)?;
                let n = u16::from_be_bytes([b[0], b[1]]) as usize;
                decode_array(buf, pos, n, depth + 1)
            }
            0xdd => {
                let b = take(buf, pos, 4)?;
                let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                decode_array(buf, pos, n, depth + 1)
            }
            0xde => {
                let b = take(buf, pos, 2)?;
                let n = u16::from_be_bytes([b[0], b[1]]) as usize;
                decode_map(buf, pos, n, depth + 1)
            }
            0xdf => {
                let b = take(buf, pos, 4)?;
                let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                decode_map(buf, pos, n, depth + 1)
            }
            other => Err(WireError::UnsupportedTag(other)),
        }
    }

    fn decode_str(buf: &[u8], pos: &mut usize, n: usize) -> Result<MsgValue, WireError> {
        let b = take(buf, pos, n)?;
        let s = std::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?;
        Ok(MsgValue::Str(s.to_string()))
    }

    fn decode_array(
        buf: &[u8],
        pos: &mut usize,
        n: usize,
        depth: usize,
    ) -> Result<MsgValue, WireError> {
        if depth > MAX_MSGPACK_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut items = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            items.push(decode_value(buf, pos, depth)?);
        }
        Ok(MsgValue::Array(items))
    }

    fn decode_map(
        buf: &[u8],
        pos: &mut usize,
        n: usize,
        depth: usize,
    ) -> Result<MsgValue, WireError> {
        if depth > MAX_MSGPACK_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut entries = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let k = decode_value(buf, pos, depth)?;
            let v = decode_value(buf, pos, depth)?;
            entries.push((k, v));
        }
        Ok(MsgValue::Map(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::ffi_arena::{
        HopKind, OwnedBuffer, PieceTable, TSInputEdit, TSPoint, UniversalParser, uring_read_file,
    };
    use super::wire::{MsgValue, decode_frame, encode_frame};
    use super::{
        PremiseViolationKind, parse_premise_conf, validate_patch_against_premise,
        validate_patch_with_rules,
    };
    use std::fs;
    use std::path::Path;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wright_sde_{name}_{nanos}.tmp"))
    }

    #[test]
    fn test_uring_read_and_mmap_piece_table() {
        let path = unique_temp_path("arena");
        let seed = b"int alpha(void) { return 1; }\nint beta(void) { return 2; }\n";
        fs::write(&path, seed).unwrap();

        let uring_bytes = uring_read_file(&path, 0, 1024).unwrap();
        assert_eq!(uring_bytes.as_slice(), seed);

        let owned = OwnedBuffer::open(&path).unwrap();
        assert_eq!(owned.slice(0, 9).unwrap(), b"int alpha");

        let mut pt = PieceTable::from_owned(owned);
        pt.insert(4, b"static_").unwrap();
        let edited = pt.materialize_slice(0, 16).unwrap();
        assert_eq!(&edited, b"int static_alpha");

        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn test_zero_sigbus_external_truncation_proof() {
        let path = std::path::PathBuf::from(format!(
            "/tmp/wright-m7-sigbus-{}.rs",
            std::process::id()
        ));
        let payload = "pub fn step(x: f128) -> f128 { x * 2.0 }\n".repeat(1600);
        assert!(payload.len() >= 64 * 1024);
        fs::write(&path, payload.as_bytes()).unwrap();

        let buf = OwnedBuffer::open(&path).unwrap();
        let mut pt = PieceTable::from_owned(buf.clone());

        // Externally truncate file to 0 bytes on disk while buffer & piece table remain live.
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(0).unwrap();
        drop(f);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        // Must NOT raise SIGBUS; reads cleanly from owned heap snapshot!
        assert_eq!(buf.as_bytes().len(), payload.len());
        pt.insert(0, b"// safe snapshot\n").unwrap();
        let tail = pt
            .materialize_slice(payload.len(), payload.len() + 17)
            .unwrap();
        assert_eq!(tail.len(), 17);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_dlopen_polyglot_proximity_and_fallback() {
        let mut parser = UniversalParser::new().unwrap();
        let langs = parser.discovered_languages();
        assert!(langs.len() >= 10, "expected >=10 dlopen grammars, found {langs:?}");

        let cases: &[(&str, &[u8], &[u8], &str)] = &[
            (
                "lib.rs",
                b"struct Matrix { n: usize }\nfn norm(x: f64) -> f64 { x * x }\n",
                b"x * x",
                "rust",
            ),
            (
                "mod.py",
                b"class Engine:\n    pass\n\ndef compute(x):\n    return x + 1\n",
                b"return x + 1",
                "python",
            ),
            (
                "main.go",
                b"package main\ntype State struct { X int }\nfunc step(v int) int {\n\treturn v + 1\n}\n",
                b"return v + 1",
                "go",
            ),
            (
                "kernel.f90",
                b"module math_core\ncontains\nsubroutine saxpy(n)\n  integer :: n\nend subroutine saxpy\nend module math_core\n",
                b"integer :: n",
                "fortran",
            ),
            (
                "sim.jl",
                b"struct Body\n  m::Float64\nend\nfunction energy(b)\n  return b.m\nend\n",
                b"return b.m",
                "julia",
            ),
            (
                "abi.c",
                b"struct Pair { int a; };\nint add(int a, int b) { return a + b; }\n",
                b"a + b",
                "c",
            ),
            (
                "custom.xyz",
                b"schema Widget {\n  id: u64;\n}\ntask compile_dsl {\n  emit ok;\n}\n",
                b"emit ok;",
                "xyz",
            ),
        ];

        for (filename, src, marker, expected_lang) in cases {
            let cursor = src
                .windows(marker.len())
                .position(|w| w == *marker)
                .unwrap() as u32;
            let (lang, spans) = parser
                .extract_proximity(Path::new(filename), src, cursor)
                .unwrap();
            assert_eq!(lang, *expected_lang);
            let local_cnt = spans.iter().filter(|s| s.hop_kind == HopKind::LocalBody).count();
            let sig_cnt = spans.iter().filter(|s| s.hop_kind == HopKind::ModuleSig).count();
            assert!(
                local_cnt >= 1 && sig_cnt >= 1,
                "{filename} ({lang}) failed: local={local_cnt}, sig={sig_cnt}, spans={spans:?}"
            );
        }
    }

    #[test]
    fn test_incremental_ts_tree_edit_sla() {
        let mut parser = UniversalParser::new().unwrap();
        let before = b"fn a(x: i32) -> i32 { x + 1 }\nfn b(y: i32) -> i32 { y + 2 }\n";
        let after = b"fn a(x: i32) -> i32 { x + 10 }\nfn b(y: i32) -> i32 { y + 2 }\n";
        let mut tree = parser.parse_tree("rust", before, None).unwrap().unwrap();
        let edit = TSInputEdit {
            start_byte: 26,
            old_end_byte: 27,
            new_end_byte: 28,
            start_point: TSPoint { row: 0, column: 26 },
            old_end_point: TSPoint { row: 0, column: 27 },
            new_end_point: TSPoint { row: 0, column: 28 },
        };
        let t0 = Instant::now();
        for _ in 0..50 {
            UniversalParser::apply_edit(&mut tree, &edit);
            tree = parser.parse_tree("rust", after, Some(&tree)).unwrap().unwrap();
        }
        let avg_us = t0.elapsed().as_micros() / 50;
        assert!(avg_us < 1000, "unexpectedly slow debug incremental reparse: {avg_us} us");
    }

    #[test]
    fn test_premise_invariant_locks_and_declarative_conf() {
        let before_quad = "fn step(x: f128) -> f128 { kahan_sum(x) }";
        let bad_quad = "fn step(x: f64) -> f64 { naive_sum(x) }";
        let errs = validate_patch_against_premise(before_quad, bad_quad).unwrap_err();
        assert!(errs.iter().any(|e| e.kind == PremiseViolationKind::QuadPrecisionDowngrade));
        assert!(errs.iter().any(|e| e.kind == PremiseViolationKind::KahanSummationRemoved));

        let before_dec = "let total = Decimal::from_str(\"10.00\");";
        let bad_dec = "let total = float(10.00);";
        let dec_errs = validate_patch_against_premise(before_dec, bad_dec).unwrap_err();
        assert!(dec_errs.iter().any(|e| e.kind == PremiseViolationKind::FixedDecimalDowngrade));

        let custom_conf = "[rule]\nid = fortran_quad\nglob = *.f90\nkind = QuadPrecisionDowngrade\nforbid_removed_token = REAL(16)\nforbid_added_token = REAL(8)\nmax_files = 4\nmax_net_lines = 150\ndetail = blocked f90 precision downgrade\n";
        let rules = parse_premise_conf(custom_conf);
        assert!(
            validate_patch_with_rules(&rules, Some("solver.f90"), "REAL(16) :: x", "REAL(8) :: x", Some(1), Some(2)).is_err()
        );
        assert!(
            validate_patch_with_rules(&rules, Some("notes.md"), "REAL(16) :: x", "REAL(8) :: x", Some(1), Some(2)).is_ok()
        );
        assert!(
            validate_patch_with_rules(&rules, Some("solver.f90"), "REAL(16) :: x", "REAL(16) :: x", Some(5), Some(10)).is_err()
        );
    }

    #[test]
    fn test_wire_msgpack_roundtrip() {
        let msg = MsgValue::Map(vec![
            (MsgValue::Str("op".into()), MsgValue::Str("read_slice".into())),
            (MsgValue::Str("hop".into()), MsgValue::Int(-1)),
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (MsgValue::Str("bytes".into()), MsgValue::Bin(vec![0xde, 0xad, 0xbe, 0xef])),
        ]);
        let framed = encode_frame(&msg).unwrap();
        let decoded = decode_frame(&framed).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_avx2_simd_kernels_and_shm_futex_ring() {
        use super::shm_simd::{
            ShmArena, avx2_contains_subslice, avx2_line_offsets, scalar_line_offsets,
        };
        let mut sample = Vec::with_capacity(4096);
        for i in 0..120 {
            sample.extend_from_slice(format!("line_{i:04}: fn test_alpha(x: f128) -> f128 {{ x }}\n").as_bytes());
        }
        assert_eq!(avx2_line_offsets(&sample), scalar_line_offsets(&sample));
        assert!(avx2_contains_subslice(&sample, b"test_alpha"));
        assert!(avx2_contains_subslice(&sample, b"f128"));
        assert!(!avx2_contains_subslice(&sample, b"nonexistent_token_xyz"));

        let shm_name = format!("/wright-sde-test-{}", std::process::id());
        let srv = ShmArena::create_server(&shm_name).unwrap();
        let cli = ShmArena::open_client(&shm_name).unwrap();

        let t = std::thread::spawn(move || {
            let req = srv.req_slot();
            assert_eq!(srv.wait_slot(req, 1), Some(1));
            let len = req.payload_len as usize;
            assert_eq!(srv.req_payload(len), b"ping_shm");
            srv.publish_resp(1, b"pong_shm", 777).unwrap();
            srv
        });

        let (resp, kns) = cli.client_call(1, b"ping_shm").unwrap();
        assert_eq!(resp, b"pong_shm");
        assert_eq!(kns, 777);
        let _srv = t.join().unwrap();
    }

    #[test]
    fn test_avx2_4mib_throughput() {
        use super::shm_simd::{avx2_line_offsets, scalar_line_offsets};
        let line = b"fn compute_step(x: f128, y: f128) -> f128 { kahan_sum(x + y) }\n";
        let mut buf = Vec::with_capacity(4 * 1024 * 1024);
        while buf.len() + line.len() <= 4 * 1024 * 1024 {
            buf.extend_from_slice(line);
        }
        buf.resize(4 * 1024 * 1024, b'a');

        let _ = avx2_line_offsets(&buf);
        let t0 = Instant::now();
        let mut sum_a = 0usize;
        for _ in 0..32 {
            sum_a += avx2_line_offsets(&buf).len();
        }
        let dt_avx2 = t0.elapsed().as_secs_f64();

        let t1 = Instant::now();
        let mut sum_s = 0usize;
        for _ in 0..32 {
            sum_s += scalar_line_offsets(&buf).len();
        }
        let dt_scalar = t1.elapsed().as_secs_f64();

        assert_eq!(sum_a, sum_s);
        let total_gib = (32.0 * buf.len() as f64) / (1024.0 * 1024.0 * 1024.0);
        println!(
            "AVX2_4MIB_BENCH: avx2={:.2} GiB/s ({:.3} ms/pass) | scalar={:.2} GiB/s ({:.3} ms/pass)",
            total_gib / dt_avx2,
            (dt_avx2 / 32.0) * 1000.0,
            total_gib / dt_scalar,
            (dt_scalar / 32.0) * 1000.0
        );
    }

    fn unique_vcs_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::path::PathBuf::from(format!("/tmp/wright-vcs-{name}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn test_vcs_fastcdc_blake3_zstd_roundtrip_and_corruption() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::{VcsEngine, VcsError, blake3_hex, zstd_compress, zstd_decompress};

        super::vcs::ensure_test_machine_anchor_key();
        let payload = b"quad precision kahan telemetry block\n".repeat(400);
        let compressed = zstd_compress(&payload, 3).unwrap();
        assert!(compressed.len() < payload.len());
        let recovered = zstd_decompress(&compressed, None).unwrap();
        assert_eq!(recovered, payload);

        let repo = unique_vcs_dir("corrupt");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("data.txt"), &payload).unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();
        let snap1 = engine.snapshot(&repo, "seed", &mut parser).unwrap();
        assert_eq!(snap1.file_count, 1);
        assert!(snap1.total_chunks >= 1);

        // Corrupt a CAS .zst chunk on disk: M11B RS(4,2) ECC transparently heals 1-shard bit-flip;
        // once the ECC parity sidecar is also absent, restore must abort before modifying workdir.
        let expected_hash = blake3_hex(&payload);
        let cas_file = repo
            .join(".wright/cas")
            .join(&expected_hash[..2])
            .join(format!("{expected_hash}.zst"));
        let target_chunk = if cas_file.exists() {
            cas_file
        } else {
            let cas_root = repo.join(".wright/cas");
            let mut found = None;
            for e in fs::read_dir(&cas_root).unwrap().flatten() {
                if e.file_name() != "tmp" && e.path().is_dir() {
                    if let Some(ch) = fs::read_dir(e.path()).unwrap().flatten().next() {
                        found = Some(ch.path());
                        break;
                    }
                }
            }
            found.expect("at least one cas chunk")
        };
        let mut raw_zst = fs::read(&target_chunk).unwrap();
        let last = raw_zst.len() - 1;
        raw_zst[last] ^= 0xff;
        fs::write(&target_chunk, &raw_zst).unwrap();
        // With M11B parity present, single-shard corruption heals cleanly.
        fs::write(repo.join("data.txt"), b"changed").unwrap();
        engine.restore(&repo, &snap1.op.op_hash).unwrap();
        assert_eq!(fs::read(repo.join("data.txt")).unwrap(), payload);

        // Now re-write the corrupted bytes AND remove ECC parity sidecar -> unrecoverable corruption must abort cleanly.
        fs::write(&target_chunk, &raw_zst).unwrap();
        if let Some(stem) = target_chunk.file_stem().and_then(|s| s.to_str()) {
            let ecc_path = repo.join(".wright/ecc").join(format!("{stem}.ecc"));
            let _ = fs::remove_file(ecc_path);
        }
        fs::write(repo.join("data.txt"), b"changed").unwrap();
        let err = engine.restore(&repo, &snap1.op.op_hash).unwrap_err();
        assert!(
            matches!(
                err,
                VcsError::Zstd(_) | VcsError::CorruptChunk { .. } | VcsError::EccUncorrectable(_)
            ),
            "unexpected error on corrupted chunk: {err}"
        );
        // Workspace untouched because corruption caught in Phase 1 verification!
        assert_eq!(fs::read(repo.join("data.txt")).unwrap(), b"changed");

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_vcs_subfile_dedup_2mib_proof() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::VcsEngine;

        super::vcs::ensure_test_machine_anchor_key();
        let repo = unique_vcs_dir("dedup");
        fs::create_dir_all(&repo).unwrap();
        let size = 2 * 1024 * 1024usize;
        let mut buf = Vec::with_capacity(size);
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..(size / 8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            buf.extend_from_slice(&state.to_le_bytes());
        }
        let blob_path = repo.join("model.bin");
        fs::write(&blob_path, &buf).unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();

        let t0 = Instant::now();
        let snap1 = engine.snapshot(&repo, "2mib baseline", &mut parser).unwrap();
        let dt1 = t0.elapsed().as_secs_f64();

        // Insert 128 bytes cleanly in the exact middle.
        let mid = buf.len() / 2;
        let mut edited = Vec::with_capacity(buf.len() + 128);
        edited.extend_from_slice(&buf[..mid]);
        edited.extend_from_slice(&[0xA5u8; 128]);
        edited.extend_from_slice(&buf[mid..]);
        fs::write(&blob_path, &edited).unwrap();

        let t1 = Instant::now();
        let snap2 = engine.snapshot(&repo, "2mib +128B mid", &mut parser).unwrap();
        let dt2 = t1.elapsed().as_secs_f64();

        let reuse_pct = (snap2.reused_chunks as f64 / snap2.total_chunks as f64) * 100.0;
        let mib1 = (snap1.bytes_ingested as f64 / (1024.0 * 1024.0)) / dt1;
        let mib2 = (snap2.bytes_ingested as f64 / (1024.0 * 1024.0)) / dt2;
        println!(
            "WRIGHT_VCS_DEDUP_2MIB: base_chunks={} | after_insert_total={} new={} reused={} ({:.2}% reuse) | ingest1={:.1} MiB/s | ingest2={:.1} MiB/s",
            snap1.total_chunks,
            snap2.total_chunks,
            snap2.new_chunks,
            snap2.reused_chunks,
            reuse_pct,
            mib1,
            mib2
        );
        assert!(snap1.total_chunks >= 64, "expected CDC chunks, got {}", snap1.total_chunks);
        assert!(reuse_pct >= 85.0, "dedup reuse too low: {reuse_pct:.2}%");

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_vcs_merkle_ast_reorder_invariance_proof() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::VcsEngine;

        super::vcs::ensure_test_machine_anchor_key();
        let repo = unique_vcs_dir("merkle");
        fs::create_dir_all(&repo).unwrap();
        let rs_file = repo.join("core.rs");
        let py_file = repo.join("sim.py");

        fs::write(
            &rs_file,
            "fn alpha(x: f64) -> f64 {\n    // compute square\n    x * x\n}\n\nfn beta(y: f64) -> f64 {\n    y + 42.0\n}\n",
        )
        .unwrap();
        fs::write(
            &py_file,
            "def step_one(a):\n    return a + 1\n\ndef step_two(b):\n    return b * 2\n",
        )
        .unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();
        let base_snap = engine.snapshot(&repo, "ordered", &mut parser).unwrap();

        // Swap function order AND alter comments/whitespace in both Rust and Python!
        fs::write(
            &rs_file,
            "fn beta(  y: f64 ) -> f64 {  y+42.0  }\n\nfn alpha(x:f64)->f64 {\n    /* reformatted */ x*x\n}\n",
        )
        .unwrap();
        fs::write(
            &py_file,
            "def step_two( b ):\n    # reordered\n    return b*2\n\ndef step_one(  a  ):\n    return a+1\n",
        )
        .unwrap();

        let diff = engine
            .diff(&repo, Some(&base_snap.op.op_hash), None, &mut parser)
            .unwrap();
        assert_eq!(diff.summary.modified, 0, "expected 0 modified: {:?}", diff.deltas);
        assert_eq!(diff.summary.added, 0, "expected 0 added: {:?}", diff.deltas);
        assert_eq!(diff.summary.removed, 0, "expected 0 removed: {:?}", diff.deltas);
        assert!(
            diff.summary.reordered >= 4,
            "expected >= 4 reordered across rs+py, got {} ({:?})",
            diff.summary.reordered,
            diff.deltas
        );

        let reordered_snap = engine.snapshot(&repo, "reordered", &mut parser).unwrap();
        assert_eq!(
            base_snap.op.ast_merkle_hash, reordered_snap.op.ast_merkle_hash,
            "repo AST Merkle root must remain invariant across pure symbol reordering + reformatting"
        );

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_vcs_premise_commit_gate_proof() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::{CommitOutcome, VcsEngine, blake3_hex};
        use super::{DEFAULT_PREMISE_CONF, default_premise_rules};

        super::vcs::ensure_test_machine_anchor_key();
        let repo = unique_vcs_dir("premise");
        fs::create_dir_all(&repo).unwrap();
        let file = repo.join("solver.rs");
        fs::write(&file, "pub fn integrate(x: f128) -> f128 {\n    kahan(x)\n}\n").unwrap();

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();

        let ok1 = engine
            .commit(&repo, "baseline quad solver", &rules, &rules_sha, &mut parser)
            .unwrap();
        let CommitOutcome::Committed(c1) = ok1 else {
            panic!("baseline commit should pass");
        };
        assert!(!c1.op.premise_receipt_hash.is_empty());

        let log_before = engine.log(&repo, 20).unwrap().len();

        // Downgrade f128 -> f64: commit MUST fail with QuadPrecisionDowngrade and write 0 rows!
        fs::write(&file, "pub fn integrate(x: f64) -> f64 {\n    kahan(x)\n}\n").unwrap();
        let rej = engine
            .commit(&repo, "bad downgrade", &rules, &rules_sha, &mut parser)
            .unwrap();
        let CommitOutcome::Rejected(violations) = rej else {
            panic!("downgrade commit should have been rejected by Premise");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.kind == PremiseViolationKind::QuadPrecisionDowngrade),
            "expected QuadPrecisionDowngrade, got {violations:?}"
        );
        let log_after_reject = engine.log(&repo, 20).unwrap().len();
        assert_eq!(log_before, log_after_reject, "rejected commit must write 0 oplog rows");

        // Clean commit keeping f128 MUST pass!
        fs::write(
            &file,
            "pub fn integrate(x: f128) -> f128 {\n    kahan(x) + 0.0\n}\n",
        )
        .unwrap();
        let ok2 = engine
            .commit(&repo, "clean quad update", &rules, &rules_sha, &mut parser)
            .unwrap();
        let CommitOutcome::Committed(c2) = ok2 else {
            panic!("clean commit should pass");
        };
        assert!(!c2.op.premise_receipt_hash.is_empty());
        assert_ne!(c1.op.op_hash, c2.op.op_hash);

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_vcs_nondestructive_time_travel_proof() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::VcsEngine;

        super::vcs::ensure_test_machine_anchor_key();
        let repo = unique_vcs_dir("timetravel");
        fs::create_dir_all(&repo).unwrap();
        let a_path = repo.join("a.rs");
        let b_path = repo.join("extra.txt");
        let bytes_v1 = b"fn v1() -> i32 { 1 }\n";
        let bytes_v2 = b"fn v2() -> i32 { 999 }\n";

        fs::write(&a_path, bytes_v1).unwrap();
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();
        let s1 = engine.snapshot(&repo, "state v1", &mut parser).unwrap();

        fs::write(&a_path, bytes_v2).unwrap();
        fs::write(&b_path, b"ephemeral file").unwrap();
        let s2 = engine.snapshot(&repo, "state v2", &mut parser).unwrap();

        let r1 = engine.restore(&repo, &s1.op.op_hash).unwrap();
        assert_eq!(fs::read(&a_path).unwrap(), bytes_v1);
        assert!(!b_path.exists());
        assert_eq!(r1.op.kind, "restore");

        // Roll forward to s2 via restore (undo is itself undoable).
        let r2 = engine.restore(&repo, &s2.op.op_hash).unwrap();
        assert_eq!(fs::read(&a_path).unwrap(), bytes_v2);
        assert_eq!(fs::read(&b_path).unwrap(), b"ephemeral file");
        assert_eq!(r2.op.kind, "restore");

        let history = engine.log(&repo, 10).unwrap();
        assert!(history.len() >= 5);
        assert_eq!(history[0].kind, "restore");
        assert_eq!(history[1].kind, "restore");

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn test_vcs_latency_bench_n200() {
        use super::ffi_arena::UniversalParser;
        use super::vcs::VcsEngine;

        super::vcs::ensure_test_machine_anchor_key();
        let repo = unique_vcs_dir("bench");
        fs::create_dir_all(&repo).unwrap();
        let rs_file = repo.join("calc.rs");
        let py_file = repo.join("model.py");
        let c_file = repo.join("abi.c");

        let rs_v1 = "pub fn norm(x: f128) -> f128 { x * x }\npub fn bias(y: f128) -> f128 { y + 1.0 }\n";
        let rs_v2 = "pub fn bias(y: f128) -> f128 { y + 1.0 }\npub fn norm(x: f128) -> f128 { x * x }\n";
        fs::write(&rs_file, rs_v1).unwrap();
        fs::write(&py_file, "def step(v):\n    return v + 1\n").unwrap();
        fs::write(&c_file, "int add(int a, int b) { return a + b; }\n").unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&repo).unwrap();
        let op1 = engine.snapshot(&repo, "v1", &mut parser).unwrap().op.op_hash;
        fs::write(&rs_file, rs_v2).unwrap();
        let op2 = engine.snapshot(&repo, "v2", &mut parser).unwrap().op.op_hash;

        // 10-iteration warmup waking CPU governor & WAL cache
        for i in 0..10 {
            let _ = engine.snapshot(&repo, if i % 2 == 0 { "w0" } else { "w1" }, &mut parser).unwrap();
            let _ = engine.diff(&repo, Some(&op1), Some(&op2), &mut parser).unwrap();
            let _ = engine.restore(&repo, if i % 2 == 0 { &op1 } else { &op2 }).unwrap();
        }

        const N: usize = 200;
        let mut t_snap = Vec::with_capacity(N);
        let mut t_diff = Vec::with_capacity(N);
        let mut t_rest = Vec::with_capacity(N);

        for i in 0..N {
            let t0 = Instant::now();
            let _ = engine.snapshot(&repo, "bench", &mut parser).unwrap();
            t_snap.push(t0.elapsed().as_micros() as u64);

            let t1 = Instant::now();
            let _ = engine.diff(&repo, Some(&op1), Some(&op2), &mut parser).unwrap();
            t_diff.push(t1.elapsed().as_micros() as u64);

            let target = if i % 2 == 0 { &op1 } else { &op2 };
            let t2 = Instant::now();
            let _ = engine.restore(&repo, target).unwrap();
            t_rest.push(t2.elapsed().as_micros() as u64);
        }

        let pct = |v: &mut Vec<u64>| -> (u64, u64) {
            v.sort_unstable();
            let p50 = v[v.len() / 2];
            let p99 = v[(v.len() * 99) / 100];
            (p50, p99)
        };
        let (sp50, sp99) = pct(&mut t_snap);
        let (dp50, dp99) = pct(&mut t_diff);
        let (rp50, rp99) = pct(&mut t_rest);
        println!(
            "WRIGHT_VCS_BENCH_N200: vcs_snapshot p50={sp50}us p99={sp99}us | vcs_diff p50={dp50}us p99={dp99}us | vcs_restore p50={rp50}us p99={rp99}us"
        );

        let _ = fs::remove_dir_all(&repo);
    }
}
