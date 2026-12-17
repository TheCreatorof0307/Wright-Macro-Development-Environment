use crate::ffi_arena::{OwnedBuffer, detect_language};
use crate::semantic::{AstQueryEngine, validate_premise_ast};
use crate::{PremiseRule, validate_patch_with_rules};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const PLUGIN_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const PLUGIN_DEFAULT_TIMEOUT_MS: u64 = 5000;
pub const PLUGIN_MAX_TIMEOUT_MS: u64 = 30_000;

pub const BLOCKED_NETWORK_SYSCALL_NAMES: &[&str] = &[
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "setsockopt",
    "getsockopt",
    "shutdown",
];

#[derive(Debug)]
pub enum SynthesisError {
    InvalidInput(String),
    Io(std::io::Error),
    PolicyBlocked(String),
    Exec(String),
}

impl fmt::Display for SynthesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "INVALID_INPUT: {msg}"),
            Self::Io(e) => write!(f, "IO_ERROR: {e}"),
            Self::PolicyBlocked(msg) => write!(f, "{msg}"),
            Self::Exec(msg) => write!(f, "EXEC_ERROR: {msg}"),
        }
    }
}

impl std::error::Error for SynthesisError {}

impl From<std::io::Error> for SynthesisError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesisViolation {
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct QuarantinedPatch {
    pub patch_id: String,
    pub target_path: String,
    pub unified_diff: String,
    pub synthesized_content: String,
    pub premise_ok: bool,
    pub type_check_ok: bool,
    pub violations: Vec<SynthesisViolation>,
    pub patch_sha256: String,
    pub requires_operator_commit: bool,
    pub synth_us: u64,
}

#[derive(Clone, Debug)]
pub struct SynthesisPluginReport {
    pub ok: bool,
    pub code: String,
    pub seccomp_enforced: bool,
    pub network_blocked: bool,
    pub blocked_syscalls: Vec<String>,
    pub exit_code: i32,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub stdout: String,
    pub stderr: String,
    pub patch: Option<QuarantinedPatch>,
    pub elapsed_us: u64,
}

pub fn sha256_bytes_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn normalize_target_path(raw: &str) -> Result<String, SynthesisError> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Err(SynthesisError::InvalidInput("empty target_path".into()));
    }
    let p = Path::new(&trimmed);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SynthesisError::InvalidInput(format!(
                "path traversal not allowed in target_path: {trimmed}"
            )));
        }
    }
    Ok(trimmed)
}

fn resolve_read_target(
    workspace_root: Option<&Path>,
    rel_or_abs: &str,
) -> Result<(String, Option<PathBuf>), SynthesisError> {
    let clean = normalize_target_path(rel_or_abs)?;
    if let Some(ws) = workspace_root {
        let canon_ws = fs::canonicalize(ws)?;
        let candidate = if Path::new(&clean).is_absolute() {
            PathBuf::from(&clean)
        } else {
            canon_ws.join(&clean)
        };
        if let Ok(canon_cand) = fs::canonicalize(&candidate) {
            if !canon_cand.starts_with(&canon_ws) {
                return Err(SynthesisError::InvalidInput(format!(
                    "target_path escapes workspace_root: {clean}"
                )));
            }
            let rel = canon_cand
                .strip_prefix(&canon_ws)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or(clean);
            return Ok((rel, Some(canon_cand)));
        }
        return Ok((clean, Some(candidate)));
    }
    Ok((clean, None))
}

fn read_source_ro(
    workspace_root: Option<&Path>,
    target_path: &str,
    base_content: Option<&str>,
) -> Result<(String, String), SynthesisError> {
    let (norm_rel, abs_opt) = resolve_read_target(workspace_root, target_path)?;
    if let Some(provided) = base_content {
        return Ok((norm_rel, provided.to_string()));
    }
    if let Some(abs) = abs_opt
        && abs.is_file()
    {
        let buf = OwnedBuffer::open(&abs).map_err(|e| SynthesisError::Exec(e.to_string()))?;
        let text = String::from_utf8_lossy(buf.as_bytes()).into_owned();
        return Ok((norm_rel, text));
    }
    Err(SynthesisError::InvalidInput(format!(
        "base_content not provided and target file not readable: {target_path}"
    )))
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Eq(&'a str),
    Del(&'a str),
    Add(&'a str),
}

pub fn compute_unified_diff(target_path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let clean = target_path.trim().replace('\\', "/");
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();

    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < a.len()
        && prefix + suffix < b.len()
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let mut ops: Vec<DiffOp<'_>> = Vec::with_capacity(a.len() + b.len());

    let ctx_before = prefix.saturating_sub(3);
    for line in &a[ctx_before..prefix] {
        ops.push(DiffOp::Eq(line));
    }

    if a_mid.len() <= 512 && b_mid.len() <= 512 {
        let m = a_mid.len();
        let n = b_mid.len();
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if a_mid[i] == b_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if a_mid[i] == b_mid[j] {
                ops.push(DiffOp::Eq(a_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Del(a_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Add(b_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Del(a_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Add(b_mid[j]));
            j += 1;
        }
    } else {
        for line in a_mid {
            ops.push(DiffOp::Del(line));
        }
        for line in b_mid {
            ops.push(DiffOp::Add(line));
        }
    }

    let ctx_after_end = (a.len() - suffix + 3).min(a.len());
    for line in &a[a.len() - suffix..ctx_after_end] {
        ops.push(DiffOp::Eq(line));
    }

    let a_start = ctx_before + 1;
    let b_start = ctx_before + 1;
    let a_count = ops
        .iter()
        .filter(|op| matches!(op, DiffOp::Eq(_) | DiffOp::Del(_)))
        .count();
    let b_count = ops
        .iter()
        .filter(|op| matches!(op, DiffOp::Eq(_) | DiffOp::Add(_)))
        .count();

    let mut out = format!(
        "--- a/{clean}\n+++ b/{clean}\n@@ -{a_start},{a_count} +{b_start},{b_count} @@\n"
    );
    for op in ops {
        match op {
            DiffOp::Eq(l) => {
                out.push(' ');
                out.push_str(l);
                out.push('\n');
            }
            DiffOp::Del(l) => {
                out.push('-');
                out.push_str(l);
                out.push('\n');
            }
            DiffOp::Add(l) => {
                out.push('+');
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SynthAbiType {
    Void,
    Bool,
    Char8,
    SignedInt(u16),
    UnsignedInt(u16),
    Isize,
    Usize,
    Float(u16),
    Ptr { is_const: bool, pointee: Box<SynthAbiType> },
    Struct(String),
}

impl SynthAbiType {
    fn to_rust_str(&self) -> String {
        match self {
            Self::Void => "()".into(),
            Self::Bool => "bool".into(),
            Self::Char8 => "core::ffi::c_char".into(),
            Self::SignedInt(bits) => format!("i{bits}"),
            Self::UnsignedInt(bits) => format!("u{bits}"),
            Self::Isize => "isize".into(),
            Self::Usize => "usize".into(),
            Self::Float(bits) => format!("f{bits}"),
            Self::Ptr { is_const, pointee } => {
                let mut p_str = if matches!(pointee.as_ref(), Self::Void) {
                    "core::ffi::c_void".to_string()
                } else {
                    pointee.to_rust_str()
                };
                if p_str == "()" {
                    p_str = "core::ffi::c_void".into();
                }
                if *is_const {
                    format!("*const {p_str}")
                } else {
                    format!("*mut {p_str}")
                }
            }
            Self::Struct(name) => name.clone(),
        }
    }

    fn display_abi(&self) -> String {
        self.to_rust_str()
    }
}

#[derive(Clone, Debug)]
struct ParsedFnDecl {
    name: String,
    params: Vec<(String, SynthAbiType)>,
    ret: SynthAbiType,
}

/// Maximum pointer indirection depth accepted by C/Rust ABI type parsers.
/// Bounds both parse/compare work and recursive `Box` drop depth to O(1) stack.
const MAX_ABI_PTR_DEPTH: usize = 32;

fn parse_c_abi_type(raw: &str) -> SynthAbiType {
    let mut s = raw.trim().replace('*', " * ");
    let mut parts: Vec<&str> = s.split_whitespace().collect();
    let mut ptr_layers: Vec<bool> = Vec::new();
    while let Some(star_idx) = parts.iter().rposition(|p| *p == "*") {
        if ptr_layers.len() >= MAX_ABI_PTR_DEPTH {
            return SynthAbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
        }
        let seg_start = parts[..star_idx]
            .iter()
            .rposition(|p| *p == "*")
            .map_or(0, |i| i + 1);
        let is_const = parts[seg_start..star_idx].contains(&"const");
        ptr_layers.push(is_const);
        parts.truncate(star_idx);
    }
    s = parts
        .into_iter()
        .filter(|t| *t != "const" && *t != "volatile" && *t != "restrict" && *t != "struct")
        .collect::<Vec<_>>()
        .join(" ");
    let mut ty = match s.as_str() {
        "" | "void" => SynthAbiType::Void,
        "bool" | "_Bool" => SynthAbiType::Bool,
        "char" | "signed char" => SynthAbiType::Char8,
        "unsigned char" => SynthAbiType::UnsignedInt(8),
        "int8_t" => SynthAbiType::SignedInt(8),
        "uint8_t" => SynthAbiType::UnsignedInt(8),
        "short" | "short int" | "signed short" | "int16_t" => SynthAbiType::SignedInt(16),
        "unsigned short" | "unsigned short int" | "uint16_t" => SynthAbiType::UnsignedInt(16),
        "int" | "signed" | "signed int" | "int32_t" => SynthAbiType::SignedInt(32),
        "unsigned" | "unsigned int" | "uint32_t" => SynthAbiType::UnsignedInt(32),
        "long" | "long int" | "signed long" | "long long" | "long long int" | "int64_t" => {
            SynthAbiType::SignedInt(64)
        }
        "ssize_t" | "ptrdiff_t" | "intptr_t" => SynthAbiType::Isize,
        "unsigned long" | "unsigned long int" | "unsigned long long"
        | "unsigned long long int" | "uint64_t" => SynthAbiType::UnsignedInt(64),
        "size_t" | "uintptr_t" => SynthAbiType::Usize,
        "float" => SynthAbiType::Float(32),
        "double" => SynthAbiType::Float(64),
        "long double" | "__float128" | "_Float128" => SynthAbiType::Float(128),
        other => SynthAbiType::Struct(other.to_string()),
    };
    for is_const in ptr_layers.into_iter().rev() {
        ty = SynthAbiType::Ptr {
            is_const,
            pointee: Box::new(ty),
        };
    }
    ty
}

fn parse_rust_abi_type(raw: &str) -> SynthAbiType {
    let mut s = raw.trim();
    let mut ptr_layers: Vec<bool> = Vec::new();
    loop {
        if let Some(rest) = s.strip_prefix("*const ") {
            if ptr_layers.len() >= MAX_ABI_PTR_DEPTH {
                return SynthAbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
            }
            ptr_layers.push(true);
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*mut ") {
            if ptr_layers.len() >= MAX_ABI_PTR_DEPTH {
                return SynthAbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
            }
            ptr_layers.push(false);
            s = rest.trim_start();
            continue;
        }
        break;
    }
    let clean = s.rsplit("::").next().unwrap_or(s).trim();
    let mut ty = match clean {
        "()" | "c_void" => SynthAbiType::Void,
        "bool" => SynthAbiType::Bool,
        "c_char" => SynthAbiType::Char8,
        "i8" | "c_schar" => SynthAbiType::SignedInt(8),
        "u8" | "c_uchar" => SynthAbiType::UnsignedInt(8),
        "i16" | "c_short" => SynthAbiType::SignedInt(16),
        "u16" | "c_ushort" => SynthAbiType::UnsignedInt(16),
        "i32" | "c_int" => SynthAbiType::SignedInt(32),
        "u32" | "c_uint" => SynthAbiType::UnsignedInt(32),
        "i64" | "c_long" | "c_longlong" => SynthAbiType::SignedInt(64),
        "isize" => SynthAbiType::Isize,
        "u64" | "c_ulong" | "c_ulonglong" => SynthAbiType::UnsignedInt(64),
        "usize" => SynthAbiType::Usize,
        "f32" | "c_float" => SynthAbiType::Float(32),
        "f64" | "c_double" => SynthAbiType::Float(64),
        "f128" => SynthAbiType::Float(128),
        other => SynthAbiType::Struct(other.to_string()),
    };
    for is_const in ptr_layers.into_iter().rev() {
        ty = SynthAbiType::Ptr {
            is_const,
            pointee: Box::new(ty),
        };
    }
    ty
}

fn strip_c_comments_local(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn parse_c_declarations(src: &str) -> Vec<ParsedFnDecl> {
    let clean = strip_c_comments_local(src);
    let mut out = Vec::new();
    let mut acc = String::new();
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !acc.is_empty() {
            acc.push(' ');
        }
        acc.push_str(trimmed);
        if trimmed.contains('{') {
            acc.clear();
            continue;
        }
        while let Some(semi_pos) = acc.find(';') {
            let stmt = acc[..semi_pos].trim().to_string();
            acc = acc[semi_pos + 1..].trim().to_string();
            if let Some(open_p) = stmt.find('(')
                && let Some(close_p) = stmt.rfind(')')
                && close_p > open_p
            {
                let before_paren = stmt[..open_p].trim();
                let params_str = stmt[open_p + 1..close_p].trim();
                let tokens: Vec<&str> = before_paren.split_whitespace().collect();
                if tokens.len() >= 2 && !tokens.contains(&"typedef") {
                    let mut fn_name = *tokens.last().expect("len >= 2");
                    let mut ret_tokens = tokens[..tokens.len() - 1].to_vec();
                    while let Some(stripped) = fn_name.strip_prefix('*') {
                        fn_name = stripped;
                        ret_tokens.push("*");
                    }
                    let ret = parse_c_abi_type(&ret_tokens.join(" "));
                    let mut params = Vec::new();
                    if !params_str.is_empty() && params_str != "void" {
                        for (idx, p) in params_str.split(',').enumerate() {
                            let pt = p.trim();
                            if pt.is_empty() || pt == "..." {
                                continue;
                            }
                            let parts: Vec<&str> = pt.split_whitespace().collect();
                            if parts.len() == 1 {
                                params.push((format!("arg{idx}"), parse_c_abi_type(parts[0])));
                            } else {
                                let last = *parts.last().expect("nonempty");
                                let mut type_str = parts[..parts.len() - 1].join(" ");
                                let mut pname = last;
                                while let Some(s) = pname.strip_prefix('*') {
                                    type_str.push_str(" *");
                                    pname = s;
                                }
                                let clean_name = if pname.is_empty() {
                                    format!("arg{idx}")
                                } else {
                                    pname.trim_end_matches("[]").to_string()
                                };
                                if last.ends_with("[]") {
                                    type_str.push_str(" *");
                                }
                                params.push((clean_name, parse_c_abi_type(&type_str)));
                            }
                        }
                    }
                    out.push(ParsedFnDecl {
                        name: fn_name.to_string(),
                        params,
                        ret,
                    });
                }
            }
        }
    }
    out
}

fn split_rust_params_local(params_raw: &str) -> Vec<(String, SynthAbiType)> {
    let mut out = Vec::new();
    let trimmed = params_raw.trim();
    if trimmed.is_empty() {
        return out;
    }
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'<' => depth += 1,
            b')' | b']' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if let Some((pname, pty)) = trimmed[start..i].trim().split_once(':') {
                    out.push((pname.trim().to_string(), parse_rust_abi_type(pty)));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if let Some((pname, pty)) = trimmed[start..].trim().split_once(':') {
        out.push((pname.trim().to_string(), parse_rust_abi_type(pty)));
    }
    out
}

fn parse_rust_extern_fns(src: &str) -> (Vec<ParsedFnDecl>, BTreeMap<String, bool>) {
    let mut fns = Vec::new();
    let mut structs = BTreeMap::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    let mut recent_repr_c = false;
    let mut in_extern = false;
    let mut brace_depth = 0isize;
    let mut extern_depth = 0isize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.contains("#[repr(C") || trimmed.contains("#[repr(transparent") {
            recent_repr_c = true;
        }
        if let Some(after_struct) = trimmed
            .strip_prefix("pub struct ")
            .or_else(|| trimmed.strip_prefix("struct "))
        {
            let sname = after_struct
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_string();
            if !sname.is_empty() {
                structs.insert(sname, recent_repr_c);
            }
            recent_repr_c = false;
        } else if !trimmed.starts_with('#') && !trimmed.is_empty() {
            recent_repr_c = false;
        }

        let opens = trimmed.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = trimmed.bytes().filter(|&b| b == b'}').count() as isize;
        if (trimmed.starts_with("extern \"C\"") || trimmed.starts_with("unsafe extern \"C\""))
            && trimmed.contains('{')
            && !trimmed.contains("fn ")
        {
            in_extern = true;
            extern_depth = brace_depth;
        }
        if let Some(fn_pos) = trimmed.find("fn ")
            && (in_extern || trimmed.contains("extern \"C\""))
        {
            let mut acc = trimmed[fn_pos + 3..].to_string();
            let mut j = i + 1;
            while !acc.contains(';') && !acc.contains('{') && j < lines.len() {
                acc.push(' ');
                acc.push_str(lines[j].trim());
                j += 1;
            }
            if let Some(op) = acc.find('(')
                && let Some(cp) = acc.rfind(')')
                && cp > op
            {
                let fname = acc[..op].trim().to_string();
                let params = split_rust_params_local(&acc[op + 1..cp]);
                let after_cp = acc[cp + 1..].trim();
                let ret = if let Some(arrow_pos) = after_cp.find("->") {
                    let end = after_cp[arrow_pos + 2..]
                        .find([';', '{'])
                        .unwrap_or(after_cp.len() - arrow_pos - 2);
                    parse_rust_abi_type(&after_cp[arrow_pos + 2..arrow_pos + 2 + end])
                } else {
                    SynthAbiType::Void
                };
                fns.push(ParsedFnDecl {
                    name: fname,
                    params,
                    ret,
                });
            }
        }

        brace_depth = (brace_depth + opens - closes).max(0);
        if in_extern && brace_depth <= extern_depth {
            in_extern = false;
        }
        i += 1;
    }
    (fns, structs)
}

fn abi_types_compatible(mut expected: &SynthAbiType, mut actual: &SynthAbiType) -> Option<&'static str> {
    let mut constness_mismatch = false;
    let mut depth = 0usize;
    loop {
        if depth > MAX_ABI_PTR_DEPTH {
            return Some("FFI_TYPE_MISMATCH");
        }
        match (expected, actual) {
            (
                SynthAbiType::Ptr { is_const: ec, pointee: ep },
                SynthAbiType::Ptr { is_const: ac, pointee: ap },
            ) => {
                if *ec != *ac {
                    constness_mismatch = true;
                }
                expected = ep;
                actual = ap;
                depth += 1;
            }
            _ => break,
        }
    }
    let leaf_err = if expected == actual {
        None
    } else {
        match (expected, actual) {
            (SynthAbiType::SignedInt(eb), SynthAbiType::SignedInt(ab)) if ab < eb => {
                Some("FFI_NARROWING_RISK")
            }
            (SynthAbiType::UnsignedInt(eb), SynthAbiType::UnsignedInt(ab)) if ab < eb => {
                Some("FFI_NARROWING_RISK")
            }
            (SynthAbiType::Usize, SynthAbiType::UnsignedInt(ab)) => {
                if *ab < 64 { Some("FFI_NARROWING_RISK") } else { None }
            }
            (SynthAbiType::UnsignedInt(64), SynthAbiType::Usize) => None,
            (SynthAbiType::Isize, SynthAbiType::SignedInt(ab)) => {
                if *ab < 64 { Some("FFI_NARROWING_RISK") } else { None }
            }
            (SynthAbiType::SignedInt(64), SynthAbiType::Isize) => None,
            (SynthAbiType::Float(eb), SynthAbiType::Float(ab)) if ab < eb => {
                Some("FFI_NARROWING_RISK")
            }
            _ => Some("FFI_TYPE_MISMATCH"),
        }
    };
    if leaf_err.is_some() {
        leaf_err
    } else if constness_mismatch {
        Some("FFI_CONSTNESS_MISMATCH")
    } else {
        None
    }
}

fn compare_ffi_signatures(
    c_decls: &[ParsedFnDecl],
    r_fns: &[ParsedFnDecl],
    r_structs: &BTreeMap<String, bool>,
    violations: &mut Vec<SynthesisViolation>,
) {
    let mut c_map: BTreeMap<&str, &ParsedFnDecl> = BTreeMap::new();
    for cd in c_decls {
        c_map.insert(cd.name.as_str(), cd);
    }

    for rf in r_fns {
        for (_, pty) in &rf.params {
            let inner = match pty {
                SynthAbiType::Ptr { pointee, .. } => pointee.as_ref(),
                other => other,
            };
            if let SynthAbiType::Struct(sname) = inner
                && let Some(&has_repr) = r_structs.get(sname)
                && !has_repr
            {
                violations.push(SynthesisViolation {
                    kind: "MISSING_REPR_C".into(),
                    detail: format!(
                        "Rust struct '{sname}' passed across extern \"C\" boundary of '{}' lacks #[repr(C)]",
                        rf.name
                    ),
                });
            }
        }
        if let Some(cf) = c_map.get(rf.name.as_str()) {
            if cf.params.len() != rf.params.len() {
                violations.push(SynthesisViolation {
                    kind: "FFI_ARG_COUNT_MISMATCH".into(),
                    detail: format!(
                        "'{}': C declares {} args, Rust declares {}",
                        rf.name,
                        cf.params.len(),
                        rf.params.len()
                    ),
                });
                continue;
            }
            for (idx, ((_, ct), (pname, rt))) in cf.params.iter().zip(rf.params.iter()).enumerate() {
                if let Some(kind) = abi_types_compatible(ct, rt) {
                    violations.push(SynthesisViolation {
                        kind: kind.into(),
                        detail: format!(
                            "'{}' param #{idx} ('{pname}'): expected {}, got {}",
                            rf.name,
                            ct.display_abi(),
                            rt.display_abi()
                        ),
                    });
                }
            }
            if let Some(kind) = abi_types_compatible(&cf.ret, &rf.ret) {
                violations.push(SynthesisViolation {
                    kind: kind.into(),
                    detail: format!(
                        "'{}' return type: expected {}, got {}",
                        rf.name,
                        cf.ret.display_abi(),
                        rf.ret.display_abi()
                    ),
                });
            }
        }
    }
}

fn verify_candidate_patch(
    workspace_root: Option<&Path>,
    target_path: &str,
    before: &str,
    after: &str,
    extra_c_decls: Option<&str>,
    rules: &[PremiseRule],
) -> (bool, bool, Vec<SynthesisViolation>) {
    let mut violations = Vec::new();
    let mut premise_ok = true;
    let mut type_check_ok = true;

    // 1. Line + AST Premise gate (zero bypass via comments/strings).
    if let Err(vs) = validate_patch_with_rules(rules, Some(target_path), before, after, None, None) {
        premise_ok = false;
        for v in vs {
            violations.push(SynthesisViolation {
                kind: format!("{:?}", v.kind),
                detail: v.detail,
            });
        }
    }
    let lang = detect_language(Path::new(target_path), after.as_bytes());
    if let Ok(mut ast_engine) = AstQueryEngine::new() {
        let ast_res = validate_premise_ast(
            &mut ast_engine,
            Path::new(target_path),
            before,
            after,
            rules,
            &[],
        );
        if !ast_res.ok {
            premise_ok = false;
            for v in ast_res.violations {
                if !violations
                    .iter()
                    .any(|existing| existing.kind == v.kind && existing.detail == v.detail)
                {
                    violations.push(SynthesisViolation {
                        kind: v.kind,
                        detail: v.detail,
                    });
                }
            }
        }

        // 2. Tree-sitter parse error gate on synthesized content.
        if let Ok(err_hits) = ast_engine.exec_ts_query(&lang, after.as_bytes(), "(ERROR) @err")
            && !err_hits.is_empty()
        {
            type_check_ok = false;
            violations.push(SynthesisViolation {
                kind: "SYNTAX_ERROR".into(),
                detail: format!(
                    "Tree-sitter reported {} syntax error node(s) in synthesized '{target_path}'",
                    err_hits.len()
                ),
            });
        }
    }

    // 3. In-memory cross-FFI ABI compatibility check (never writes to workspace disk).
    let mut c_decls = Vec::new();
    let mut r_fns = Vec::new();
    let mut r_structs = BTreeMap::new();

    if let Some(c_src) = extra_c_decls {
        c_decls.extend(parse_c_declarations(c_src));
    }

    let target_norm = target_path.trim().replace('\\', "/");
    let target_ext = Path::new(&target_norm)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(target_ext, "h" | "hpp" | "hh" | "hxx") {
        c_decls.extend(parse_c_declarations(after));
    } else if target_ext == "rs" {
        let (fns, sts) = parse_rust_extern_fns(after);
        r_structs.extend(sts);

        // Also guard against FFI narrowing between `before` and `after` in the same file.
        let (before_fns, _) = parse_rust_extern_fns(before);
        compare_ffi_signatures(&before_fns, &fns, &r_structs, &mut violations);
        r_fns.extend(fns);
    }

    if let Some(ws) = workspace_root
        && let Ok(canon_ws) = fs::canonicalize(ws)
        && let Ok(files) = crate::vcs::collect_workspace_files(&canon_ws)
    {
        for (rel, abs, _) in files {
            if rel == target_norm {
                continue;
            }
            let ext = Path::new(&rel).extension().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(ext, "h" | "hpp" | "hh" | "hxx" | "rs") {
                continue;
            }
            let Ok(buf) = OwnedBuffer::open(&abs) else {
                continue;
            };
            let text = String::from_utf8_lossy(buf.as_bytes());
            if ext == "rs" {
                let (fns, sts) = parse_rust_extern_fns(&text);
                r_fns.extend(fns);
                r_structs.extend(sts);
            } else {
                c_decls.extend(parse_c_declarations(&text));
            }
        }
    }

    let mut ffi_violations = Vec::new();
    compare_ffi_signatures(&c_decls, &r_fns, &r_structs, &mut ffi_violations);
    for fv in ffi_violations {
        if !violations.contains(&fv) {
            violations.push(fv);
        }
    }
    if violations.iter().any(|v| {
        matches!(
            v.kind.as_str(),
            "FFI_NARROWING_RISK"
                | "FFI_TYPE_MISMATCH"
                | "FFI_CONSTNESS_MISMATCH"
                | "FFI_ARG_COUNT_MISMATCH"
                | "MISSING_REPR_C"
                | "SYNTAX_ERROR"
        )
    }) {
        type_check_ok = false;
    }

    (premise_ok, type_check_ok, violations)
}

fn finalize_quarantined_patch(
    workspace_root: Option<&Path>,
    target_path: String,
    before: &str,
    after: String,
    extra_c_decls: Option<&str>,
    rules: &[PremiseRule],
    t0: Instant,
) -> QuarantinedPatch {
    let diff = compute_unified_diff(&target_path, before, &after);
    let (premise_ok, type_check_ok, violations) =
        verify_candidate_patch(workspace_root, &target_path, before, &after, extra_c_decls, rules);

    let mut hash_input = Vec::with_capacity(target_path.len() + diff.len() + after.len() + 4);
    hash_input.extend_from_slice(target_path.as_bytes());
    hash_input.push(0);
    hash_input.extend_from_slice(diff.as_bytes());
    hash_input.push(0);
    hash_input.extend_from_slice(after.as_bytes());
    let patch_sha256 = sha256_bytes_hex(&hash_input);
    let patch_id = patch_sha256[..16].to_string();

    QuarantinedPatch {
        patch_id,
        target_path,
        unified_diff: diff,
        synthesized_content: after,
        premise_ok,
        type_check_ok,
        violations,
        patch_sha256,
        requires_operator_commit: true,
        synth_us: t0.elapsed().as_micros() as u64,
    }
}

fn find_ast_function_insertion_byte(
    src: &str,
    lang: &str,
    symbol_name: Option<&str>,
) -> Option<(usize, String)> {
    let mut engine = AstQueryEngine::new().ok()?;
    let query = match lang {
        "rust" => "(function_item name: (identifier) @fn_name body: (block) @body) @fn",
        "c" | "cpp" => "(function_definition declarator: (_) @fn_name body: (compound_statement) @body) @fn",
        "python" => "(function_definition name: (identifier) @fn_name body: (block) @body) @fn",
        "go" => "(function_declaration name: (identifier) @fn_name body: (block) @body) @fn",
        _ => return None,
    };
    let hits = engine.exec_ts_query(lang, src.as_bytes(), query).ok()?;

    let mut cur_fn: Option<(usize, usize)> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_body: Option<usize> = None;
    let mut chosen: Option<(usize, usize)> = None;

    let try_commit = |cur_fn: &Option<(usize, usize)>,
                      cur_name: &Option<String>,
                      cur_body: &Option<usize>,
                      chosen: &mut Option<(usize, usize)>| {
        if let (Some((fs, _)), Some(bs)) = (cur_fn, cur_body) {
            let matches = match symbol_name {
                Some(w) => cur_name
                    .as_deref()
                    .is_some_and(|n| n == w || n.starts_with(&format!("{w}("))),
                None => true,
            };
            if matches && chosen.is_none() {
                *chosen = Some((*fs, *bs));
            }
        }
    };

    for h in hits {
        match h.capture_name.as_str() {
            "fn" => {
                try_commit(&cur_fn, &cur_name, &cur_body, &mut chosen);
                cur_fn = Some((h.start_byte as usize, h.end_byte as usize));
                cur_name = None;
                cur_body = None;
            }
            "fn_name" => cur_name = Some(h.text.trim().to_string()),
            "body" => cur_body = Some(h.start_byte as usize),
            _ => {}
        }
    }
    try_commit(&cur_fn, &cur_name, &cur_body, &mut chosen);

    let (fn_start, body_start) = chosen?;
    let after_delim = if lang == "python" {
        src[fn_start..body_start]
            .rfind(':')
            .map(|rel| fn_start + rel + 1)
            .unwrap_or(body_start)
    } else {
        body_start + 1
    };

    let mut line_start = fn_start;
    while line_start > 0 && src.as_bytes()[line_start - 1] != b'\n' {
        line_start -= 1;
    }
    let base_indent: String = src[line_start..fn_start]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let inner_indent = format!("{base_indent}    ");
    Some((after_delim, inner_indent))
}

pub fn synthesize_transform(
    workspace_root: Option<&Path>,
    target_path: &str,
    transform_kind: &str,
    symbol_name: Option<&str>,
    guard_expr: Option<&str>,
    base_content: Option<&str>,
    candidate_content: Option<&str>,
    rules: &[PremiseRule],
) -> Result<QuarantinedPatch, SynthesisError> {
    let t0 = Instant::now();
    let (clean_path, before) = read_source_ro(workspace_root, target_path, base_content)?;
    let lang = detect_language(Path::new(&clean_path), before.as_bytes());

    let after = match transform_kind {
        "wrap_with_premise_guard" => {
            let expr = guard_expr
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SynthesisError::InvalidInput(
                        "Enter a boolean invariant in Guard (e.g. amount >= 0 or x.is_finite()); blank guards are rejected".into(),
                    )
                })?;
            if matches!(expr, "True" | "assert (True)") {
                return Err(SynthesisError::InvalidInput(
                    "Refusing trivial no-op Python guard 'True'; provide a real invariant (e.g. amount >= 0)".into(),
                ));
            }
            if before.contains("[wright:premise_guard]") {
                before.clone()
            } else if let Some((ins_byte, indent)) =
                find_ast_function_insertion_byte(&before, &lang, symbol_name)
            {
                let snippet = match lang.as_str() {
                    "rust" => format!(
                        "\n{indent}// [wright:premise_guard]\n{indent}debug_assert!({expr});"
                    ),
                    "c" => format!(
                        "\n{indent}/* [wright:premise_guard] */\n{indent}_Static_assert({expr}, \"wright_premise\");"
                    ),
                    "cpp" => format!(
                        "\n{indent}/* [wright:premise_guard] */\n{indent}static_assert({expr}, \"wright_premise\");"
                    ),
                    "python" => format!("\n{indent}# [wright:premise_guard]\n{indent}assert ({expr})"),
                    "go" => format!(
                        "\n{indent}// [wright:premise_guard]\n{indent}if !({expr}) {{ panic(\"wright_premise\") }}"
                    ),
                    _ => format!("\n{indent}// [wright:premise_guard]"),
                };
                let mut s = String::with_capacity(before.len() + snippet.len());
                s.push_str(&before[..ins_byte]);
                s.push_str(&snippet);
                s.push_str(&before[ins_byte..]);
                s
            } else {
                return Err(SynthesisError::InvalidInput(format!(
                    "no matching AST function node found in '{clean_path}' ({lang})"
                )));
            }
        }
        "normalize_numeric_precision_comment" => {
            if before.contains("[wright:precision_lock]") {
                before.clone()
            } else {
                let mut engine = AstQueryEngine::new().map_err(SynthesisError::Exec)?;
                let q = match lang.as_str() {
                    "rust" => "(function_item) @fn",
                    "c" | "cpp" | "python" => "(function_definition) @fn",
                    _ => "(function_declaration) @fn",
                };
                let hits = engine
                    .exec_ts_query(&lang, before.as_bytes(), q)
                    .map_err(SynthesisError::Exec)?;
                let mut insert_offsets: Vec<usize> = hits
                    .into_iter()
                    .filter(|h| {
                        h.text.contains("f128")
                            || h.text.contains("__float128")
                            || h.text.contains("Decimal")
                    })
                    .map(|h| h.start_byte as usize)
                    .collect();
                insert_offsets.sort_unstable();
                insert_offsets.dedup();
                if insert_offsets.is_empty() {
                    before.clone()
                } else {
                    let marker = match lang.as_str() {
                        "python" => "# [wright:precision_lock] preserve quad/fixed precision\n",
                        _ => "// [wright:precision_lock] preserve quad/fixed precision\n",
                    };
                    let mut out = String::with_capacity(before.len() + insert_offsets.len() * marker.len());
                    let mut cursor = 0usize;
                    for off in insert_offsets {
                        out.push_str(&before[cursor..off]);
                        out.push_str(marker);
                        cursor = off;
                    }
                    out.push_str(&before[cursor..]);
                    out
                }
            }
        }
        "apply_candidate" => candidate_content
            .ok_or_else(|| {
                SynthesisError::InvalidInput(
                    "transform_kind 'apply_candidate' requires 'candidate_content'".into(),
                )
            })?
            .to_string(),
        other => {
            return Err(SynthesisError::InvalidInput(format!(
                "unsupported transform_kind '{other}'"
            )));
        }
    };

    Ok(finalize_quarantined_patch(
        workspace_root,
        clean_path,
        &before,
        after,
        None,
        rules,
        t0,
    ))
}

pub fn synthesize_ffi_shim(
    workspace_root: Option<&Path>,
    target_path: &str,
    c_declaration: &str,
    base_content: Option<&str>,
    rules: &[PremiseRule],
) -> Result<QuarantinedPatch, SynthesisError> {
    let t0 = Instant::now();
    let clean_path = normalize_target_path(target_path)?;
    let before = if let Some(b) = base_content {
        b.to_string()
    } else if let Some(ws) = workspace_root
        && let Ok((_, Some(abs))) = resolve_read_target(Some(ws), &clean_path)
        && abs.is_file()
    {
        OwnedBuffer::open(&abs)
            .map(|b| String::from_utf8_lossy(b.as_bytes()).into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let decls = parse_c_declarations(c_declaration);
    if decls.is_empty() {
        return Err(SynthesisError::InvalidInput(
            "could not parse any C function declaration from 'c_declaration'".into(),
        ));
    }

    let mut generated = String::new();
    generated.push_str("// [wright:synthesized_ffi_shim] deterministic C -> Rust ABI binding\n");
    generated.push_str("unsafe extern \"C\" {\n");
    for d in &decls {
        let params: Vec<String> = d
            .params
            .iter()
            .map(|(n, ty)| format!("{n}: {}", ty.to_rust_str()))
            .collect();
        let ret_suffix = if matches!(d.ret, SynthAbiType::Void) {
            String::new()
        } else {
            format!(" -> {}", d.ret.to_rust_str())
        };
        generated.push_str(&format!(
            "    pub fn {}({}){};\n",
            d.name,
            params.join(", "),
            ret_suffix
        ));
    }
    generated.push_str("}\n");

    for d in &decls {
        let ret_suffix = if matches!(d.ret, SynthAbiType::Void) {
            String::new()
        } else {
            format!(" -> {}", d.ret.to_rust_str())
        };
        let mut safe_params = Vec::new();
        let mut call_args = Vec::new();
        let mut idx = 0usize;
        while idx < d.params.len() {
            let (pname, pty) = &d.params[idx];
            if let SynthAbiType::Ptr { is_const: true, pointee } = pty
                && !matches!(pointee.as_ref(), SynthAbiType::Void | SynthAbiType::Char8)
                && idx + 1 < d.params.len()
                && matches!(d.params[idx + 1].1, SynthAbiType::Usize | SynthAbiType::UnsignedInt(64))
                && (d.params[idx + 1].0.contains("len")
                    || d.params[idx + 1].0.contains("count")
                    || d.params[idx + 1].0.contains("size"))
            {
                let inner_ty = pointee.to_rust_str();
                safe_params.push(format!("{pname}: &[{inner_ty}]"));
                call_args.push(format!("{pname}.as_ptr()"));
                if matches!(d.params[idx + 1].1, SynthAbiType::Usize) {
                    call_args.push(format!("{pname}.len()"));
                } else {
                    call_args.push(format!("{pname}.len() as u64"));
                }
                idx += 2;
                continue;
            }
            safe_params.push(format!("{pname}: {}", pty.to_rust_str()));
            call_args.push(pname.clone());
            idx += 1;
        }
        generated.push_str(&format!(
            "\npub fn {}_safe({}){} {{\n    // SAFETY: Deterministic FFI shim generated directly from verified C prototype.\n    unsafe {{ {}({}) }}\n}}\n",
            d.name,
            safe_params.join(", "),
            ret_suffix,
            d.name,
            call_args.join(", ")
        ));
    }

    let after = if before.trim().is_empty() {
        generated
    } else if before.ends_with('\n') {
        format!("{before}\n{generated}")
    } else {
        format!("{before}\n\n{generated}")
    };

    Ok(finalize_quarantined_patch(
        workspace_root,
        clean_path,
        &before,
        after,
        Some(c_declaration),
        rules,
        t0,
    ))
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// Network-only deny list for external synthesis plugins. `SYS_openat2` is intentionally
// absent (default-allow profile): C2 dirfd-relative path resolution must not silently EPERM.
// io_uring setup/enter/register are denied too because io_uring can submit IORING_OP_SOCKET
// in kernel context and would otherwise bypass the network syscall filters above.
const STRICT_PLUGIN_BLOCKED_NRS: [u32; 16] = [
    libc::SYS_socket as u32,
    libc::SYS_connect as u32,
    libc::SYS_bind as u32,
    libc::SYS_listen as u32,
    libc::SYS_accept as u32,
    libc::SYS_accept4 as u32,
    libc::SYS_sendto as u32,
    libc::SYS_recvfrom as u32,
    libc::SYS_sendmsg as u32,
    libc::SYS_recvmsg as u32,
    libc::SYS_setsockopt as u32,
    libc::SYS_getsockopt as u32,
    libc::SYS_shutdown as u32,
    libc::SYS_io_uring_setup as u32,
    libc::SYS_io_uring_enter as u32,
    libc::SYS_io_uring_register as u32,
];
const STRICT_PLUGIN_BPF_LEN: usize = 5 + STRICT_PLUGIN_BLOCKED_NRS.len() + 2;

/// Builds the x86_64 cBPF program for `install_strict_plugin_seccomp` on the stack so it
/// remains allocation-free and async-signal-safe when installed from `pre_exec`.
fn build_strict_plugin_seccomp_program() -> [SockFilter; STRICT_PLUGIN_BPF_LEN] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const DENY_IDX: usize = 5 + STRICT_PLUGIN_BLOCKED_NRS.len();
    const ALLOW_IDX: usize = DENY_IDX + 1;

    let mut prog_insns = [SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    }; STRICT_PLUGIN_BPF_LEN];
    // 0: load arch (offset 4)
    prog_insns[0] = SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 };
    // 1: require AUDIT_ARCH_X86_64 -> skip deny at idx 2
    prog_insns[1] = SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 };
    // 2: wrong arch -> EPERM
    prog_insns[2] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM };
    // 3: load syscall nr (offset 0)
    prog_insns[3] = SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 };
    // 4: deny x32 ABI (__X32_SYSCALL_BIT = 0x4000_0000) and high-bit syscalls -> DENY
    prog_insns[4] = SockFilter {
        code: BPF_JMP_JGE_K,
        jt: (DENY_IDX - 5) as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    };
    // 5..: match any blocked network/io_uring syscall -> jump to DENY
    for (i, &nr) in STRICT_PLUGIN_BLOCKED_NRS.iter().enumerate() {
        let cur = 5 + i;
        let is_last = i + 1 == STRICT_PLUGIN_BLOCKED_NRS.len();
        prog_insns[cur] = SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: (DENY_IDX - (cur + 1)) as u8,
            jf: if is_last { 1 } else { 0 },
            k: nr,
        };
    }
    // DENY_IDX (default deny for matched network/io_uring syscalls) -> EPERM
    prog_insns[DENY_IDX] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM };
    // ALLOW_IDX: allow remaining syscalls (including SYS_openat2 / open / openat / read / write)
    prog_insns[ALLOW_IDX] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    prog_insns
}

/// Installs fail-closed `PR_SET_NO_NEW_PRIVS` + x86_64 cBPF `seccomp` filter blocking all
/// socket/network syscalls and io_uring while leaving `SYS_openat2` permitted for C2 path
/// resolution confinement.
unsafe fn install_strict_plugin_seccomp() -> i32 {
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_SET_SECCOMP: libc::c_int = 22;
    const SECCOMP_MODE_FILTER: libc::c_int = 2;

    let prog_insns = build_strict_plugin_seccomp_program();
    let prog = SockFprog {
        len: prog_insns.len() as u16,
        filter: prog_insns.as_ptr(),
    };
    unsafe {
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return -1;
        }
        if libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as *const c_void,
            0,
            0,
        ) != 0
        {
            return -1;
        }
    }
    0
}

fn read_bounded_pipe<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = cap.saturating_sub(out.len());
                    if rem > 0 {
                        let take = rem.min(n);
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (out, truncated)
    })
}

fn hex_encode_utf8(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode_utf8(hex: &str) -> Option<String> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut raw = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let part = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let val = u8::from_str_radix(part, 16).ok()?;
        raw.push(val);
    }
    String::from_utf8(raw).ok()
}

// Mirror of `include/wright_synthesis_abi.h` v1 C ABI structs for internal sandboxed `.so` execution.
#[repr(C)]
struct CProximitySlice {
    file_path: *const c_char,
    symbol_name: *const c_char,
    utf8_slice: *const c_char,
    slice_len: usize,
    start_byte: u64,
    end_byte: u64,
    hop_kind: c_int,
    ast_sha256: [u8; 32],
}

#[repr(C)]
struct CPremiseLock {
    invariant_id: *const c_char,
    kind: c_int,
    locked: bool,
    constraint_expr: *const c_char,
}

#[repr(C)]
struct CQuarantinedPatch {
    target_path: *const c_char,
    unified_diff: *const c_char,
    diff_len: usize,
    expected_base_sha256: [u8; 32],
    requires_ast_grep_gate: bool,
    requires_operator_commit: bool,
}

#[repr(C)]
struct CWrightPluginVTable {
    abi_version: u32,
    plugin_name: *const c_char,
    init: Option<unsafe extern "C" fn(*const c_char) -> c_int>,
    synthesize_patch: Option<
        unsafe extern "C" fn(
            *const CProximitySlice,
            usize,
            *const CPremiseLock,
            usize,
            *mut CQuarantinedPatch,
        ) -> c_int,
    >,
    release_patch: Option<unsafe extern "C" fn(*mut CQuarantinedPatch)>,
    shutdown: Option<unsafe extern "C" fn()>,
}

type CEntryFn = unsafe extern "C" fn() -> *const CWrightPluginVTable;

/// Builds the second, stricter x86_64 cBPF `seccomp` program installed INSIDE
/// `--internal-plugin-worker` BEFORE `dlopen` (so even malicious ELF constructors cannot write
/// to disk or spawn processes). Enforces the C ABI `"plugins never write directly"` invariant
/// by returning `EPERM` on process creation/exec, filesystem mutation syscalls, and
/// write-mode `open`/`openat`.
///
/// `SYS_openat2` stays unconditionally denied: classic cBPF cannot dereference the
/// pointer-referenced `struct open_how` to inspect its flags, so a write-mode mask is
/// impossible here. Read-only path resolution uses `open`/`openat` (flag-masked below) or
/// runs in the default-allow strict-plugin profile (`install_strict_plugin_seccomp`), which
/// explicitly permits `SYS_openat2` for C2 path-resolution confinement.
fn build_so_worker_post_dlopen_seccomp_program() -> Vec<SockFilter> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_JMP_JSET_K: u16 = 0x45;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const WRITE_OPEN_FLAGS: u32 = (libc::O_WRONLY
        | libc::O_RDWR
        | libc::O_CREAT
        | libc::O_TRUNC
        | libc::O_APPEND) as u32;

    const BLOCKED_MUTATING_NRS: [u32; 32] = [
        libc::SYS_execve as u32,
        libc::SYS_execveat as u32,
        libc::SYS_fork as u32,
        libc::SYS_vfork as u32,
        libc::SYS_clone as u32,
        libc::SYS_clone3 as u32,
        libc::SYS_unlink as u32,
        libc::SYS_unlinkat as u32,
        libc::SYS_rename as u32,
        libc::SYS_renameat as u32,
        libc::SYS_renameat2 as u32,
        libc::SYS_chmod as u32,
        libc::SYS_fchmod as u32,
        libc::SYS_fchmodat as u32,
        libc::SYS_mkdir as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_rmdir as u32,
        libc::SYS_truncate as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_link as u32,
        libc::SYS_linkat as u32,
        libc::SYS_symlink as u32,
        libc::SYS_symlinkat as u32,
        libc::SYS_creat as u32,
        // Fail-closed: open_how.flags cannot be inspected by classic cBPF.
        libc::SYS_openat2 as u32,
        libc::SYS_io_uring_setup as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        libc::SYS_name_to_handle_at as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_mknod as u32,
        libc::SYS_mknodat as u32,
    ];

    let mut insns: Vec<SockFilter> = Vec::with_capacity(48);
    // 0..2: enforce x86_64 arch
    insns.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 });
    insns.push(SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 });
    insns.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    // 3: load syscall nr
    insns.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 });

    // Exact layout after idx 3:
    //   idx 4: deny x32/high-bit syscall numbers -> DENY
    //   idx 5..5+N: each nr in BLOCKED_MUTATING_NRS -> DENY
    //   idx 5+N: if nr == SYS_open -> jt=0 (load args[1]), jf=2 (openat check)
    //   idx 6+N: load args[1] (offset 24)
    //   idx 7+N: JSET WRITE_OPEN_FLAGS -> jt=3 (DENY), jf=4 (ALLOW)
    //   idx 8+N: if nr == SYS_openat -> jt=0 (load args[2]), jf=3 (ALLOW)
    //   idx 9+N: load args[2] (offset 32)
    //   idx 10+N: JSET WRITE_OPEN_FLAGS -> jt=0 (DENY), jf=1 (ALLOW)
    //   idx 11+N: DENY (EPERM)
    //   idx 12+N: ALLOW
    let n = BLOCKED_MUTATING_NRS.len();
    let deny_idx = 5 + n + 6; // 11 + n
    let allow_idx = deny_idx + 1; // 12 + n

    // 4: deny x32 ABI (__X32_SYSCALL_BIT = 0x4000_0000) and high-bit syscalls -> DENY
    insns.push(SockFilter {
        code: BPF_JMP_JGE_K,
        jt: (deny_idx - 5) as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    });

    for (i, &nr) in BLOCKED_MUTATING_NRS.iter().enumerate() {
        let cur = 5 + i;
        let jt = (deny_idx - (cur + 1)) as u8;
        insns.push(SockFilter { code: BPF_JMP_JEQ_K, jt, jf: 0, k: nr });
    }
    // Check SYS_open (idx = 5 + n)
    insns.push(SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 2, k: libc::SYS_open as u32 });
    // idx = 6 + n: load open flags (args[1], offset 24)
    insns.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 24 });
    // idx = 7 + n: if flags & WRITE_OPEN_FLAGS != 0 -> DENY (jt=3); else ALLOW (jf=4)
    insns.push(SockFilter { code: BPF_JMP_JSET_K, jt: 3, jf: 4, k: WRITE_OPEN_FLAGS });
    // Check SYS_openat (idx = 8 + n)
    insns.push(SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 3, k: libc::SYS_openat as u32 });
    // idx = 9 + n: load openat flags (args[2], offset 32)
    insns.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 32 });
    // idx = 10 + n: if flags & WRITE_OPEN_FLAGS != 0 -> DENY (jt=0); else ALLOW (jf=1)
    insns.push(SockFilter { code: BPF_JMP_JSET_K, jt: 0, jf: 1, k: WRITE_OPEN_FLAGS });
    // idx = 11 + n (deny_idx)
    debug_assert_eq!(insns.len(), deny_idx);
    insns.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    // idx = 12 + n (allow_idx)
    debug_assert_eq!(insns.len(), allow_idx);
    insns.push(SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    insns
}

/// Installs the pre-dlopen write/exec confinement program before loading any third-party
/// shared object, so ELF constructors run already confined.
unsafe fn install_so_worker_post_dlopen_seccomp() -> i32 {
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_SET_SECCOMP: libc::c_int = 22;
    const SECCOMP_MODE_FILTER: libc::c_int = 2;

    let insns = build_so_worker_post_dlopen_seccomp_program();
    let prog = SockFprog {
        len: insns.len() as u16,
        filter: insns.as_ptr(),
    };
    unsafe {
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return -1;
        }
        if libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as *const c_void,
            0,
            0,
        ) != 0
        {
            return -1;
        }
    }
    0
}

/// Executed ONLY in a fresh seccomp-confined child spawned via `--internal-plugin-worker`.
pub fn run_internal_so_worker(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("missing plugin .so path");
        return 2;
    }
    let Ok(c_so) = CString::new(args[0].as_str()) else {
        eprintln!("invalid plugin path");
        return 2;
    };
    let target_arg = args.get(1).map(String::as_str).unwrap_or("src/lib.rs");
    let content_arg = args.get(2).map(String::as_str).unwrap_or("");
    let c_target = CString::new(target_arg).unwrap_or_else(|_| CString::new("target.rs").unwrap());
    let c_sym = CString::new("target").unwrap();
    let c_slice = CString::new(content_arg).unwrap_or_default();
    let c_inv = CString::new("quad_f128").unwrap();
    let c_expr = CString::new("no f128->f64 downgrade").unwrap();
    let c_cfg = CString::new("{}").unwrap();
    let sym_name = CString::new("wright_synthesis_entry").unwrap();

    // SAFETY: Runs inside single-threaded post-execve child already isolated by PR_SET_NO_NEW_PRIVS + network seccomp BPF.
    // Install the second seccomp filter (blocking exec/fork/clone and all FS writes/mutations) BEFORE `dlopen`
    // so even malicious ELF constructors (`__attribute__((constructor))`) cannot write to disk or spawn processes.
    unsafe {
        if install_so_worker_post_dlopen_seccomp() != 0 {
            eprintln!("failed installing pre-dlopen write/exec seccomp confinement");
            return 126;
        }
        let handle = libc::dlopen(c_so.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            let err = libc::dlerror();
            let msg = if err.is_null() {
                "dlopen failed".into()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            eprintln!("{msg}");
            return 3;
        }
        let sym = libc::dlsym(handle, sym_name.as_ptr());
        if sym.is_null() {
            libc::dlclose(handle);
            eprintln!("missing symbol wright_synthesis_entry");
            return 4;
        }
        let entry: CEntryFn = std::mem::transmute(sym);
        let vt_ptr = entry();
        if vt_ptr.is_null() || (*vt_ptr).abi_version != 1 {
            libc::dlclose(handle);
            eprintln!("ABI version mismatch");
            return 5;
        }
        let vt = &*vt_ptr;
        if let Some(init_fn) = vt.init {
            let rc = init_fn(c_cfg.as_ptr());
            if rc != 0 {
                libc::dlclose(handle);
                return rc;
            }
        }
        let slice = CProximitySlice {
            file_path: c_target.as_ptr(),
            symbol_name: c_sym.as_ptr(),
            utf8_slice: c_slice.as_ptr(),
            slice_len: content_arg.len(),
            start_byte: 0,
            end_byte: content_arg.len() as u64,
            hop_kind: 0,
            ast_sha256: [0u8; 32],
        };
        let lock = CPremiseLock {
            invariant_id: c_inv.as_ptr(),
            kind: 1,
            locked: true,
            constraint_expr: c_expr.as_ptr(),
        };
        let mut out_patch = CQuarantinedPatch {
            target_path: std::ptr::null(),
            unified_diff: std::ptr::null(),
            diff_len: 0,
            expected_base_sha256: [0u8; 32],
            requires_ast_grep_gate: true,
            requires_operator_commit: true,
        };
        let rc = if let Some(synth_fn) = vt.synthesize_patch {
            synth_fn(&slice, 1, &lock, 1, &mut out_patch)
        } else {
            -1
        };
        if rc == 0 && !out_patch.unified_diff.is_null() && out_patch.diff_len > 0 {
            let t_str = if out_patch.target_path.is_null() {
                target_arg.to_string()
            } else {
                CStr::from_ptr(out_patch.target_path).to_string_lossy().into_owned()
            };
            let diff_slice = std::slice::from_raw_parts(out_patch.unified_diff as *const u8, out_patch.diff_len);
            let diff_str = String::from_utf8_lossy(diff_slice);
            println!("WRIGHT_SO_TARGET_HEX={}", hex_encode_utf8(&t_str));
            println!("WRIGHT_SO_DIFF_HEX={}", hex_encode_utf8(&diff_str));
        }
        if let Some(rel_fn) = vt.release_patch {
            rel_fn(&mut out_patch);
        }
        if let Some(shut_fn) = vt.shutdown {
            shut_fn();
        }
        libc::dlclose(handle);
        rc
    }
}

pub fn run_synthesis_plugin(
    plugin_path: &str,
    args: &[String],
    workspace_root: Option<&Path>,
    target_path: Option<&str>,
    base_content: Option<&str>,
    allow_agents: bool,
    timeout_ms: u64,
    rules: &[PremiseRule],
) -> Result<SynthesisPluginReport, SynthesisError> {
    let t0 = Instant::now();
    if !allow_agents {
        return Err(SynthesisError::PolicyBlocked(
            "POLICY_BLOCKED: synthesis plugin execution is disabled (WRIGHT_ENABLE_AGENTS=OFF / allow_agents=false)".into(),
        ));
    }

    let canon_plugin = fs::canonicalize(plugin_path)?;
    if !canon_plugin.is_file() {
        return Err(SynthesisError::InvalidInput(format!(
            "plugin_path is not a file: {}",
            canon_plugin.display()
        )));
    }
    let is_shared_obj = canon_plugin
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e == "so");

    let bounded_timeout = timeout_ms.clamp(50, PLUGIN_MAX_TIMEOUT_MS);
    let mut cmd = if is_shared_obj {
        let self_exe = std::env::current_exe()?;
        let mut c = Command::new(self_exe);
        c.arg("--internal-plugin-worker")
            .arg(&canon_plugin)
            .arg(target_path.unwrap_or("src/lib.rs"))
            .arg(base_content.unwrap_or(""));
        c
    } else {
        let mut c = Command::new(&canon_plugin);
        c.args(args);
        c
    };

    if let Some(ws) = workspace_root {
        cmd.current_dir(ws);
    }
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(home) = std::env::var("HOME") {
        cmd.env("HOME", home);
    }

    // SAFETY: Async-signal-safe setup inside pre_exec: isolated process group + close_range + fail-closed seccomp BPF.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                libc::_exit(125);
            }
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32);
            if install_strict_plugin_seccomp() != 0 {
                libc::_exit(126);
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    let pid = child.id() as libc::pid_t;
    let out_pipe = child
        .stdout
        .take()
        .ok_or_else(|| SynthesisError::Exec("missing stdout pipe".into()))?;
    let err_pipe = child
        .stderr
        .take()
        .ok_or_else(|| SynthesisError::Exec("missing stderr pipe".into()))?;
    let _ = out_pipe.as_raw_fd();

    let h_out = read_bounded_pipe(out_pipe, PLUGIN_MAX_OUTPUT_BYTES);
    let h_err = read_bounded_pipe(err_pipe, PLUGIN_MAX_OUTPUT_BYTES);

    let deadline = Instant::now() + Duration::from_millis(bounded_timeout);
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            // SAFETY: Kill entire isolated process group owned by child.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            let st = child.wait()?;
            break st;
        }
        thread::sleep(Duration::from_millis(5));
    };

    let (raw_out, trunc_out) = h_out.join().unwrap_or_default();
    let (raw_err, trunc_err) = h_err.join().unwrap_or_default();
    let output_truncated = trunc_out || trunc_err;
    let stdout = String::from_utf8_lossy(&raw_out).into_owned();
    let stderr = String::from_utf8_lossy(&raw_err).into_owned();

    let exit_code = status.code().unwrap_or(-1);
    let saw_connect = stdout.contains("NET_CONNECTED") || stderr.contains("NET_CONNECTED");
    let lower_all = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let saw_eperm = lower_all.contains("eperm")
        || lower_all.contains("operation not permitted")
        || lower_all.contains("net_blocked")
        || lower_all.contains("errno=1");
    let network_blocked = !saw_connect && (saw_eperm || !timed_out);

    // Check whether plugin emitted a candidate patch (via .so ABI output or candidate marker).
    let mut patch_opt: Option<QuarantinedPatch> = None;
    let mut so_target = None;
    let mut so_diff = None;
    for line in stdout.lines() {
        if let Some(hex) = line.strip_prefix("WRIGHT_SO_TARGET_HEX=") {
            so_target = hex_decode_utf8(hex.trim());
        } else if let Some(hex) = line.strip_prefix("WRIGHT_SO_DIFF_HEX=") {
            so_diff = hex_decode_utf8(hex.trim());
        }
    }
    if let (Some(tpath), Some(diff_txt)) = (so_target, so_diff)
        && let Ok((norm_t, base_txt)) = read_source_ro(workspace_root, &tpath, base_content)
    {
        // Derive synthesized_content if unified diff is trivial or full candidate marker present.
        let (premise_ok, type_check_ok, violations) =
            verify_candidate_patch(workspace_root, &norm_t, &base_txt, &diff_txt, None, rules);
        let patch_sha256 = sha256_bytes_hex(diff_txt.as_bytes());
        patch_opt = Some(QuarantinedPatch {
            patch_id: patch_sha256[..16].to_string(),
            target_path: norm_t,
            unified_diff: diff_txt.clone(),
            synthesized_content: diff_txt,
            premise_ok,
            type_check_ok,
            violations,
            patch_sha256,
            requires_operator_commit: true,
            synth_us: t0.elapsed().as_micros() as u64,
        });
    } else if let Some(cand) = stdout
        .split_once("WRIGHT_PATCH_CANDIDATE:\n")
        .map(|(_, rest)| rest)
        && let Some(tp) = target_path
        && let Ok((norm_t, base_txt)) = read_source_ro(workspace_root, tp, base_content)
    {
        patch_opt = Some(finalize_quarantined_patch(
            workspace_root,
            norm_t,
            &base_txt,
            cand.to_string(),
            None,
            rules,
            t0,
        ));
    }

    let code = if timed_out {
        "TIMEOUT"
    } else if exit_code == 126 {
        "SECCOMP_ABORT"
    } else {
        "OK"
    };

    Ok(SynthesisPluginReport {
        ok: !timed_out && exit_code != 126,
        code: code.into(),
        seccomp_enforced: exit_code != 126,
        network_blocked,
        blocked_syscalls: BLOCKED_NETWORK_SYSCALL_NAMES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        exit_code,
        timed_out,
        output_truncated,
        stdout,
        stderr,
        patch: patch_opt,
        elapsed_us: t0.elapsed().as_micros() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_PREMISE_CONF, parse_premise_conf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct M11cSandbox(PathBuf);

    impl M11cSandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m11c-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M11cSandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m11c-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_m11c_f1_deterministic_ast_ffi_synthesis_and_quarantine() {
        let sb = M11cSandbox::new("f1_det");
        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let src_path = ws.join("src/kernel.rs");
        let original = "pub fn step_energy(val: f64) -> f64 {\n    val * 2.0\n}\n";
        fs::write(&src_path, original).unwrap();

        let p1 = synthesize_transform(
            Some(&ws),
            "src/kernel.rs",
            "wrap_with_premise_guard",
            Some("step_energy"),
            Some("val.is_finite()"),
            None,
            None,
            &rules,
        )
        .unwrap();
        let p2 = synthesize_transform(
            Some(&ws),
            "src/kernel.rs",
            "wrap_with_premise_guard",
            Some("step_energy"),
            Some("val.is_finite()"),
            None,
            None,
            &rules,
        )
        .unwrap();

        assert_eq!(p1.patch_sha256, p2.patch_sha256);
        assert_eq!(p1.patch_id, p2.patch_id);
        assert_eq!(p1.unified_diff, p2.unified_diff);
        assert!(p1.premise_ok && p1.type_check_ok && p1.violations.is_empty(), "{p1:?}");
        assert!(p1.unified_diff.contains("debug_assert!(val.is_finite());"));
        // Quarantine invariant I1: disk source file MUST remain byte-for-byte untouched!
        assert_eq!(fs::read_to_string(&src_path).unwrap(), original);

        let c_decl = "double compute_kernel(const uint32_t *ptr, size_t len, uint64_t flags);";
        let s1 = synthesize_ffi_shim(Some(&ws), "src/ffi_shim.rs", c_decl, None, &rules).unwrap();
        let s2 = synthesize_ffi_shim(Some(&ws), "src/ffi_shim.rs", c_decl, None, &rules).unwrap();
        assert_eq!(s1.patch_sha256, s2.patch_sha256);
        assert!(s1.premise_ok && s1.type_check_ok && s1.violations.is_empty(), "{s1:?}");
        assert!(s1.synthesized_content.contains("pub fn compute_kernel(ptr: *const u32, len: usize, flags: u64) -> f64;"));
        assert!(s1.synthesized_content.contains("pub fn compute_kernel_safe(ptr: &[u32], flags: u64) -> f64"));
        assert!(!ws.join("src/ffi_shim.rs").exists(), "FFI shim must remain quarantined in memory");
    }

    #[test]
    fn test_m11c_f2_adversarial_premise_and_ffi_type_rejection() {
        let sb = M11cSandbox::new("f2_reject");
        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("include")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("include/abi.h"), "double compute_val(uint64_t n);\n").unwrap();
        let base_rs = "pub fn compute_val(x: f128) -> f128 {\n    x\n}\n";
        fs::write(ws.join("src/math.rs"), base_rs).unwrap();

        // 1. Candidate introducing f128 -> f64 downgrade + narrowing extern "C" against abi.h
        let poisoned = "extern \"C\" { fn compute_val(n: u32) -> f32; }\npub fn downgraded(x: f64) -> f64 { x }\n";
        let rep = synthesize_transform(
            Some(&ws),
            "src/math.rs",
            "apply_candidate",
            None,
            None,
            Some(base_rs),
            Some(poisoned),
            &rules,
        )
        .unwrap();

        assert!(!rep.premise_ok, "expected Premise violation to reject f128->f64");
        assert!(!rep.type_check_ok, "expected FFI width violation to reject ABI narrowing");
        assert!(!rep.violations.is_empty());
        assert_eq!(fs::read_to_string(ws.join("src/math.rs")).unwrap(), base_rs);
    }

    #[test]
    fn test_m11c_f3_seccomp_bpf_plugin_network_block_and_policy_gate() {
        let sb = M11cSandbox::new("f3_seccomp");
        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let c_src = sb.0.join("plugin_net_probe.c");
        let bin_path = sb.0.join("plugin_net_probe");

        fs::write(
            &c_src,
            r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <unistd.h>
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
struct wright_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

static int probe_openat2_allowed(void) {
    struct wright_open_how how;
    memset(&how, 0, sizeof(how));
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, "/dev/null", &how, sizeof(how));
    if (fd < 0) {
        printf("OPENAT2_BLOCKED errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    close(fd);
    printf("OPENAT2_ALLOWED\n");
    return 0;
}

int main(void) {
    // The network-only plugin profile must leave SYS_openat2 allowed for C2 path confinement.
    if (probe_openat2_allowed() != 0) {
        return 2;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("NET_BLOCKED socket errno=%d (%s)\n", errno, strerror(errno));
        return 0;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(80);
    inet_pton(AF_INET, "192.0.2.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        printf("NET_BLOCKED connect errno=%d (%s)\n", errno, strerror(errno));
        close(fd);
        return 0;
    }
    printf("NET_CONNECTED\n");
    close(fd);
    return 1;
}
"#,
        )
        .unwrap();

        let status = Command::new("/usr/bin/clang")
            .args([
                c_src.to_string_lossy().as_ref(),
                "-O2",
                "-o",
                bin_path.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "clang failed to compile test seccomp probe");

        // 1. Policy gate MUST reject cleanly when allow_agents == false
        let blocked = run_synthesis_plugin(
            bin_path.to_string_lossy().as_ref(),
            &[],
            Some(&sb.0),
            None,
            None,
            false,
            5000,
            &rules,
        )
        .unwrap_err();
        assert!(blocked.to_string().contains("POLICY_BLOCKED"), "got {blocked}");

        // 2. Executed with allow_agents == true -> PR_SET_NO_NEW_PRIVS + seccomp BPF blocks socket/connect with EPERM
        let rep = run_synthesis_plugin(
            bin_path.to_string_lossy().as_ref(),
            &[],
            Some(&sb.0),
            None,
            None,
            true,
            5000,
            &rules,
        )
        .unwrap();
        assert!(rep.ok && rep.seccomp_enforced && rep.network_blocked, "{rep:?}");
        assert!(
            rep.stdout.contains("OPENAT2_ALLOWED"),
            "strict plugin seccomp must allow SYS_openat2 (C2 path confinement): {}",
            rep.stdout
        );
        assert!(
            rep.stdout.contains("NET_BLOCKED") && rep.stdout.contains("Operation not permitted"),
            "stdout: {}",
            rep.stdout
        );
    }

    #[test]
    fn test_m11c_bench_latency_sla() {
        let sb = M11cSandbox::new("bench");
        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let ast_src = "pub fn compute(x: f64) -> f64 {\n    x + 1.0\n}\n";
        let c_decl = "double compute_kernel(const uint32_t *ptr, size_t len, uint64_t flags);";

        const N: usize = 30;
        let mut t_shim = Vec::with_capacity(N);
        let mut t_ast = Vec::with_capacity(N);
        for _ in 0..N {
            let s0 = Instant::now();
            std::hint::black_box(
                synthesize_ffi_shim(None, "src/ffi_shim.rs", c_decl, None, &rules).unwrap(),
            );
            t_shim.push(s0.elapsed().as_micros() as u64);

            let s1 = Instant::now();
            std::hint::black_box(
                synthesize_transform(
                    None,
                    "src/kernel.rs",
                    "wrap_with_premise_guard",
                    Some("compute"),
                    Some("x.is_finite()"),
                    Some(ast_src),
                    None,
                    &rules,
                )
                .unwrap(),
            );
            t_ast.push(s1.elapsed().as_micros() as u64);
        }
        t_shim.sort_unstable();
        t_ast.sort_unstable();
        println!(
            "M11C_RELEASE_BENCH: synth_ffi_shim p50={}us | synth_ast_transform p50={}us",
            t_shim[N / 2],
            t_ast[N / 2]
        );
    }

    #[test]
    fn test_m185_synthesis_rejects_empty_noop_guard() {
        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let py_src = "def step(amount: float) -> float:\n    return amount * 2.0\n";
        let err_blank = synthesize_transform(
            None,
            "src/app.py",
            "wrap_with_premise_guard",
            Some("step"),
            Some("   "),
            Some(py_src),
            None,
            &rules,
        )
        .expect_err("blank guard must be rejected");
        let msg = err_blank.to_string();
        assert!(msg.contains("Guard") || msg.contains("invariant"), "unexpected error: {msg}");

        let err_none = synthesize_transform(
            None,
            "src/app.py",
            "wrap_with_premise_guard",
            Some("step"),
            None,
            Some(py_src),
            None,
            &rules,
        )
        .expect_err("None guard must be rejected");
        assert!(!err_none.to_string().contains("assert (True)"));

        let ok_real = synthesize_transform(
            None,
            "src/app.py",
            "wrap_with_premise_guard",
            Some("step"),
            Some("amount >= 0.0"),
            Some(py_src),
            None,
            &rules,
        )
        .expect("real invariant should succeed");
        assert!(ok_real.synthesized_content.contains("assert (amount >= 0.0)"));
        assert!(!ok_real.synthesized_content.contains("assert (True)"));
    }

    #[test]
    fn test_wave_a_h9_abi_type_parser_200k_stars_no_stack_overflow() {
        let c_bomb = format!("const int {}", "*".repeat(200_000));
        let c_ty = parse_c_abi_type(&c_bomb);
        assert_eq!(
            c_ty,
            SynthAbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string())
        );

        let r_bomb = format!("{}i32", "*const ".repeat(200_000));
        let r_ty = parse_rust_abi_type(&r_bomb);
        assert_eq!(
            r_ty,
            SynthAbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string())
        );

        // Normal multi-level pointers within MAX_ABI_PTR_DEPTH still parse & compare accurately.
        let c_ok = parse_c_abi_type("const int * const *");
        let r_ok = parse_rust_abi_type("*const *const i32");
        let r_mut = parse_rust_abi_type("*mut *const i32");
        assert_eq!(abi_types_compatible(&c_ok, &r_ok), None);
        assert_eq!(
            abi_types_compatible(&c_ok, &r_mut),
            Some("FFI_CONSTNESS_MISMATCH")
        );
        assert_eq!(
            abi_types_compatible(&parse_c_abi_type("const int * *"), &r_mut),
            None
        );
        // Leaf parity with integrity.rs: x86_64 SysV `long double` is 16-byte Float(128), not f64.
        assert_eq!(parse_c_abi_type("long double"), SynthAbiType::Float(128));
    }

    #[derive(Clone, Copy)]
    struct SeccompEvalInput {
        arch: u32,
        nr: u32,
        args: [u64; 6],
    }

    fn eval_seccomp_program(prog: &[SockFilter], input: &SeccompEvalInput) -> u32 {
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x15;
        const BPF_JMP_JGE_K: u16 = 0x35;
        const BPF_JMP_JSET_K: u16 = 0x45;
        const BPF_RET_K: u16 = 0x06;
        let mut a: u32 = 0;
        let mut pc: usize = 0;
        for _ in 0..1024 {
            assert!(pc < prog.len(), "BPF pc out of bounds: {pc}");
            let ins = prog[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    a = match ins.k {
                        0 => input.nr,
                        4 => input.arch,
                        off if off >= 16 && (off - 16) % 8 == 0 => {
                            let idx = ((off - 16) / 8) as usize;
                            assert!(idx < input.args.len(), "BPF arg load index out of range: {idx}");
                            input.args[idx] as u32
                        }
                        other => panic!("unsupported BPF load offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let cond = a == ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_JMP_JGE_K => {
                    let cond = a >= ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_JMP_JSET_K => {
                    let cond = (a & ins.k) != 0;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_RET_K => return ins.k,
                other => panic!("unsupported BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    #[test]
    fn test_r10_seccomp_profiles_openat2_and_write_flag_masks() {
        const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        const RET_ALLOW: u32 = 0x7FFF_0000;
        const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

        let make = |nr: i64, args: [u64; 6]| SeccompEvalInput {
            arch: AUDIT_ARCH_X86_64,
            nr: nr as u32,
            args,
        };

        // 1. External plugin network profile: default allow, so SYS_openat2 for C2 path
        // resolution must not be denied; network + io_uring are blocked.
        let strict = build_strict_plugin_seccomp_program();
        assert_eq!(
            eval_seccomp_program(&strict, &make(libc::SYS_openat2, [0; 6])),
            RET_ALLOW,
            "SYS_openat2 must be allowed by strict plugin network profile"
        );
        assert_eq!(eval_seccomp_program(&strict, &make(libc::SYS_open, [0; 6])), RET_ALLOW);
        assert_eq!(eval_seccomp_program(&strict, &make(libc::SYS_openat, [0; 6])), RET_ALLOW);
        assert_eq!(eval_seccomp_program(&strict, &make(libc::SYS_read, [0; 6])), RET_ALLOW);
        for &nr in &STRICT_PLUGIN_BLOCKED_NRS {
            let input = SeccompEvalInput {
                arch: AUDIT_ARCH_X86_64,
                nr,
                args: [0; 6],
            };
            assert_eq!(eval_seccomp_program(&strict, &input), RET_EPERM, "strict nr {nr}");
        }
        assert_eq!(
            eval_seccomp_program(
                &strict,
                &make(((libc::SYS_openat2 as u32) | X32_SYSCALL_BIT) as i64, [0; 6])
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_seccomp_program(
                &strict,
                &SeccompEvalInput {
                    arch: 0xdead_beef,
                    nr: libc::SYS_openat2 as u32,
                    args: [0; 6],
                }
            ),
            RET_EPERM
        );

        // 2. Internal .so plugin post-dlopen profile: open/openat write-flag masks stay
        // enforced and SYS_openat2 remains fail-closed (cBPF cannot inspect open_how).
        let worker = build_so_worker_post_dlopen_seccomp_program();
        assert_eq!(
            eval_seccomp_program(&worker, &make(libc::SYS_openat2, [0; 6])),
            RET_EPERM,
            "SYS_openat2 must remain denied in write-confined .so worker"
        );
        for flag in [
            libc::O_WRONLY,
            libc::O_RDWR,
            libc::O_CREAT,
            libc::O_TRUNC,
            libc::O_APPEND,
        ] {
            let open_write = SeccompEvalInput {
                arch: AUDIT_ARCH_X86_64,
                nr: libc::SYS_open as u32,
                args: [0, flag as u64, 0, 0, 0, 0],
            };
            assert_eq!(
                eval_seccomp_program(&worker, &open_write),
                RET_EPERM,
                "open write flag {flag:#x} must be denied"
            );
            let openat_write = SeccompEvalInput {
                arch: AUDIT_ARCH_X86_64,
                nr: libc::SYS_openat as u32,
                args: [0, 0, flag as u64, 0, 0, 0],
            };
            assert_eq!(
                eval_seccomp_program(&worker, &openat_write),
                RET_EPERM,
                "openat write flag {flag:#x} must be denied"
            );
        }
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &make(libc::SYS_open, [0, libc::O_RDONLY as u64, 0, 0, 0, 0])
            ),
            RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &make(
                    libc::SYS_open,
                    [0, (libc::O_RDONLY | libc::O_CLOEXEC) as u64, 0, 0, 0, 0]
                )
            ),
            RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &make(libc::SYS_openat, [0, 0, libc::O_RDONLY as u64, 0, 0, 0])
            ),
            RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &make(
                    libc::SYS_openat,
                    [0, 0, (libc::O_RDONLY | libc::O_DIRECTORY) as u64, 0, 0, 0]
                )
            ),
            RET_ALLOW
        );
        for nr in [
            libc::SYS_execve,
            libc::SYS_fork,
            libc::SYS_unlinkat,
            libc::SYS_io_uring_setup,
            libc::SYS_renameat2,
        ] {
            assert_eq!(
                eval_seccomp_program(&worker, &make(nr, [0; 6])),
                RET_EPERM,
                "worker nr {nr} must be denied"
            );
        }
        assert_eq!(eval_seccomp_program(&worker, &make(libc::SYS_read, [0; 6])), RET_ALLOW);
        assert_eq!(eval_seccomp_program(&worker, &make(libc::SYS_write, [0; 6])), RET_ALLOW);
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &SeccompEvalInput {
                    arch: 0,
                    nr: libc::SYS_read as u32,
                    args: [0; 6],
                }
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_seccomp_program(
                &worker,
                &make(((libc::SYS_read as u32) | X32_SYSCALL_BIT) as i64, [0; 6])
            ),
            RET_EPERM
        );
    }
}
