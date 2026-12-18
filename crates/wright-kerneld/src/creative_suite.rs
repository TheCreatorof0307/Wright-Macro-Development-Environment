//! Bespoke Creative Suite core for Wright MDE (P4).
//!
//! This module provides a deterministic, CPU-first non-linear media core:
//! * Versioned project manifests with strict validation and canonical JSON.
//! * Content-addressed, authenticated project snapshots in a sealed ledger.
//! * Media ingest with BLAKE3 content addressing and FFprobe metadata.
//! * Timeline edit operations (tracks, clips, split, trim, move, ripple delete,
//!   fades, opacity/volume, allowlisted filters).
//! * Bounded FFmpeg render/export with sealed render receipts and thread caps.
//! * Derivation helpers (thumbnail, waveform peaks, preview proxy).
//! * ImageMagick image transformations and FFmpeg audio processing.
//!
//! Security and hardware invariants:
//! * All output paths are confined under `<workspace>/.wright/creative/`.
//! * Secret-like paths are rejected for media ingest/image/audio sources.
//! * Subprocesses are invoked directly (no shell) with bounded timeouts,
//!   bounded captured output, and explicit CPU thread caps (`-threads 2`).
//! * Runtime reads/writes of authenticated snapshots and receipts fail closed
//!   until explicit provisioning creates the sealed ledger store.

use crate::flight_recorder::journal::{
    self, Stream, blocked, digest, id, invalid, number, text,
};
use crate::maia_ir::sealed;
use crate::vcs::blake3_hex;
use crate::workspace_scan::is_unbounded_workspace_root;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

journal::engine_error!(CreativeError);

impl CreativeError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

// ============================================================================
// Bounds and ABI constants
// ============================================================================

pub const PROJECT_FORMAT_VERSION: u32 = 1;
pub const LEDGER_STREAM_NAME: &str = "creative_ledger";
pub const MAX_PROJECT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PROJECTS: usize = 128;
pub const MAX_RENDERS: usize = 512;
pub const MAX_TRACKS: usize = 16;
pub const MAX_CLIPS_PER_TRACK: usize = 512;
pub const MAX_TOTAL_CLIPS: usize = 1024;
pub const MAX_MARKERS: usize = 64;
pub const MIN_CLIP_MS: u64 = 40;
pub const MAX_TIMELINE_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_MEDIA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_MEDIA_ASSETS: usize = 512;
pub const MAX_NAME_BYTES: usize = 128;
pub const MIN_CANVAS: u32 = 64;
pub const MAX_CANVAS: u32 = 4096;
pub const MIN_SAMPLE_RATE: u32 = 8_000;
pub const MAX_SAMPLE_RATE: u32 = 192_000;
pub const MAX_RENDER_DURATION_MS: u64 = 30 * 60 * 1000;
pub const RENDER_THREADS: u32 = 2;
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const RENDER_TIMEOUT_MS: u64 = 240_000;
pub const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

const CREATIVE_DIR: &str = ".wright/creative";
const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const NOFOLLOW_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC;

pub(crate) static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Minimal strict JSON (objects, arrays, strings, bools, null, integers)
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn stringify(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Uint(n) => out.push_str(&n.to_string()),
            Self::Float(f) => {
                if f.is_finite() {
                    let mut s = f.to_string();
                    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                        s.push_str(".0");
                    }
                    out.push_str(&s);
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_json_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Self::Object(fields) => {
                out.push('{');
                for (i, (key, val)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, key);
                    out.push(':');
                    val.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

pub(crate) fn write_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
}

struct JsonCursor<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json, CreativeError> {
        self.skip_ws();
        if self.depth >= 48 {
            return Err(CreativeError::new("INVALID_ARGUMENT", "JSON nesting too deep"));
        }
        match self.peek() {
            Some(b'{') => {
                self.depth += 1;
                let res = self.parse_object();
                self.depth -= 1;
                res
            }
            Some(b'[') => {
                self.depth += 1;
                let res = self.parse_array();
                self.depth -= 1;
                res
            }
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("unexpected JSON byte `{}` at offset {}", other as char, self.pos),
            )),
            None => Err(CreativeError::new("INVALID_ARGUMENT", "unexpected end of JSON")),
        }
    }

    fn expect_literal(&mut self, lit: &str) -> Result<(), CreativeError> {
        let end = self.pos + lit.len();
        if self.src.len() >= end && &self.src.as_bytes()[self.pos..end] == lit.as_bytes() {
            self.pos = end;
            Ok(())
        } else {
            Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("invalid JSON literal at offset {}", self.pos),
            ))
        }
    }

    fn parse_number(&mut self) -> Result<Json, CreativeError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(CreativeError::new("INVALID_ARGUMENT", "invalid JSON number"));
        }
        let int_digits = &self.src[digits_start..self.pos];
        if int_digits.len() > 1 && int_digits.starts_with('0') {
            return Err(CreativeError::new("INVALID_ARGUMENT", "leading zero in JSON number"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(CreativeError::new("INVALID_ARGUMENT", "invalid JSON fraction"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(CreativeError::new("INVALID_ARGUMENT", "invalid JSON exponent"));
            }
        }
        let slice = &self.src[start..self.pos];
        if is_float {
            let v: f64 = slice
                .parse()
                .map_err(|_| CreativeError::new("INVALID_ARGUMENT", "invalid JSON float"))?;
            if !v.is_finite() {
                return Err(CreativeError::new("INVALID_ARGUMENT", "non-finite JSON float"));
            }
            Ok(Json::Float(v))
        } else if let Some(rest) = slice.strip_prefix('-') {
            let n: u64 = rest
                .parse()
                .map_err(|_| CreativeError::new("INVALID_ARGUMENT", "JSON integer out of range"))?;
            let signed = i64::try_from(n)
                .map_err(|_| CreativeError::new("INVALID_ARGUMENT", "JSON integer out of range"))?;
            Ok(Json::Int(-signed))
        } else {
            let n: u64 = slice
                .parse()
                .map_err(|_| CreativeError::new("INVALID_ARGUMENT", "JSON integer out of range"))?;
            Ok(Json::Uint(n))
        }
    }

    fn parse_object(&mut self) -> Result<Json, CreativeError> {
        self.bump(); // {
        let mut fields: Vec<(String, Json)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("expected JSON object key at offset {}", self.pos),
                ));
            }
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("duplicate JSON field `{key}`"),
                ));
            }
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("expected `:` in JSON object at offset {}", self.pos),
                ));
            }
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Json::Object(fields)),
                _ => {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        format!("expected `,` or `}}` at offset {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, CreativeError> {
        self.bump(); // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Json::Array(items)),
                _ => {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        format!("expected `,` or `]` at offset {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, CreativeError> {
        if self.bump() != Some(b'"') {
            return Err(CreativeError::new("INVALID_ARGUMENT", "expected JSON string"));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(CreativeError::new("INVALID_ARGUMENT", "unterminated JSON string")),
                Some(b'"') => return Ok(out),
                Some(b'\\') => {
                    let esc = self.bump().ok_or_else(|| {
                        CreativeError::new("INVALID_ARGUMENT", "truncated JSON escape")
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.read_hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&unit) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(CreativeError::new(
                                        "INVALID_ARGUMENT",
                                        "invalid JSON surrogate pair",
                                    ));
                                }
                                let low = self.read_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(CreativeError::new(
                                        "INVALID_ARGUMENT",
                                        "invalid JSON low surrogate",
                                    ));
                                }
                                0x1_0000
                                    + ((u32::from(unit) - 0xd800) << 10)
                                    + (u32::from(low) - 0xdc00)
                            } else if (0xdc00..=0xdfff).contains(&unit) {
                                return Err(CreativeError::new(
                                    "INVALID_ARGUMENT",
                                    "lone JSON low surrogate",
                                ));
                            } else {
                                u32::from(unit)
                            };
                            out.push(char::from_u32(code).ok_or_else(|| {
                                CreativeError::new("INVALID_ARGUMENT", "invalid JSON scalar")
                            })?);
                        }
                        _ => {
                            return Err(CreativeError::new(
                                "INVALID_ARGUMENT",
                                "invalid JSON escape",
                            ));
                        }
                    }
                }
                Some(b) if b < 0x20 => {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        "raw control character in JSON string",
                    ));
                }
                Some(_) => {
                    let start = self.pos - 1;
                    let ch = self.src[start..].chars().next().ok_or_else(|| {
                        CreativeError::new("INVALID_ARGUMENT", "invalid UTF-8 in JSON string")
                    })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, CreativeError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let b = self
                .bump()
                .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", "truncated JSON unicode escape"))?;
            let digit = (b as char).to_digit(16).ok_or_else(|| {
                CreativeError::new("INVALID_ARGUMENT", "invalid JSON unicode escape")
            })?;
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }
}

pub(crate) fn parse_json(text: &str) -> Result<Json, CreativeError> {
    if text.len() > MAX_PROJECT_BYTES * 2 {
        return Err(CreativeError::new("LIMIT_EXCEEDED", "JSON input too large"));
    }
    let mut cursor = JsonCursor::new(text);
    let value = cursor.parse_value()?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("trailing content in JSON at offset {}", cursor.pos),
        ));
    }
    Ok(value)
}

pub(crate) fn json_obj<'a>(j: &'a Json, ctx: &str) -> Result<&'a [(String, Json)], CreativeError> {
    match j {
        Json::Object(fields) => Ok(fields),
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be a JSON object"),
        )),
    }
}

pub(crate) fn expect_keys(
    fields: &[(String, Json)],
    expected: &[&str],
    ctx: &str,
) -> Result<(), CreativeError> {
    let mut seen = BTreeSet::new();
    for (k, _) in fields {
        if !expected.contains(&k.as_str()) {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: unknown field `{k}`"),
            ));
        }
        if !seen.insert(k.as_str()) {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: duplicate field `{k}`"),
            ));
        }
    }
    for key in expected {
        if !seen.contains(key) {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: missing field `{key}`"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn field<'a>(
    fields: &'a [(String, Json)],
    key: &str,
    ctx: &str,
) -> Result<&'a Json, CreativeError> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", format!("{ctx}: missing `{key}`")))
}

pub(crate) fn j_str<'a>(v: &'a Json, ctx: &str) -> Result<&'a str, CreativeError> {
    match v {
        Json::Str(s) => Ok(s),
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be a string"),
        )),
    }
}

pub(crate) fn j_u64(v: &Json, ctx: &str) -> Result<u64, CreativeError> {
    match v {
        Json::Uint(n) => Ok(*n),
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be an unsigned integer"),
        )),
    }
}

pub(crate) fn j_u32(v: &Json, ctx: &str) -> Result<u32, CreativeError> {
    let n = j_u64(v, ctx)?;
    u32::try_from(n)
        .map_err(|_| CreativeError::new("INVALID_ARGUMENT", format!("{ctx} out of u32 range")))
}

pub(crate) fn j_i32(v: &Json, ctx: &str) -> Result<i32, CreativeError> {
    match v {
        Json::Int(n) => i32::try_from(*n)
            .map_err(|_| CreativeError::new("INVALID_ARGUMENT", format!("{ctx} out of i32 range"))),
        Json::Uint(n) => i32::try_from(*n)
            .map_err(|_| CreativeError::new("INVALID_ARGUMENT", format!("{ctx} out of i32 range"))),
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be an integer"),
        )),
    }
}

pub(crate) fn opt_i32(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> Result<Option<i32>, CreativeError> {
    match fields.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
        None => Ok(None),
        Some(v) => Ok(Some(j_i32(v, &format!("{ctx}.{key}"))?)),
    }
}

pub(crate) fn j_bool(v: &Json, ctx: &str) -> Result<bool, CreativeError> {
    match v {
        Json::Bool(b) => Ok(*b),
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be a boolean"),
        )),
    }
}

pub(crate) fn validate_id(value: &str, ctx: &str) -> Result<(), CreativeError> {
    if id(value) {
        Ok(())
    } else {
        Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must match [A-Za-z0-9][A-Za-z0-9_.:-]{{0,127}}"),
        ))
    }
}

pub(crate) fn validate_label(value: &str, ctx: &str) -> Result<(), CreativeError> {
    if value.is_empty() || (value.len() <= MAX_NAME_BYTES && value.trim() == value && !value.chars().any(char::is_control)) {
        Ok(())
    } else {
        Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must be at most {MAX_NAME_BYTES} bytes, trimmed, without control characters"),
        ))
    }
}

pub(crate) fn validate_required_name(value: &str, ctx: &str) -> Result<(), CreativeError> {
    if value.is_empty() {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx} must not be empty"),
        ));
    }
    validate_label(value, ctx)
}

// ============================================================================
// Project manifest model
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackKind {
    Video,
    Audio,
}

impl TrackKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::Audio => "audio",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CreativeError> {
        match s {
            "video" => Ok(Self::Video),
            "audio" => Ok(Self::Audio),
            _ => Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("invalid track kind `{s}` (expected video|audio)"),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipFilter {
    None,
    Grayscale,
    Sepia,
    Invert,
    HighContrast,
    Cinematic,
    Blur,
}

impl ClipFilter {
    pub const ALL: [Self; 7] = [
        Self::None,
        Self::Grayscale,
        Self::Sepia,
        Self::Invert,
        Self::HighContrast,
        Self::Cinematic,
        Self::Blur,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Grayscale => "grayscale",
            Self::Sepia => "sepia",
            Self::Invert => "invert",
            Self::HighContrast => "high_contrast",
            Self::Cinematic => "cinematic",
            Self::Blur => "blur",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CreativeError> {
        for f in Self::ALL {
            if f.as_str() == s {
                return Ok(f);
            }
        }
        Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("invalid clip filter `{s}`"),
        ))
    }

    fn ffmpeg_filter(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Grayscale => Some("hue=s=0"),
            Self::Sepia => Some(
                "colorchannelmixer=.393:.769:.189:0:.349:.686:.168:0:.272:.534:.131:0",
            ),
            Self::Invert => Some("negate"),
            Self::HighContrast => Some("eq=contrast=1.35:saturation=1.05"),
            Self::Cinematic => {
                Some("eq=contrast=1.10:brightness=-0.03:saturation=0.90,colorbalance=rs=-0.05:bs=0.06")
            }
            Self::Blur => Some("boxblur=6:1"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipTransition {
    None,
    Fade,
    SlideLeft,
    SlideRight,
    SlideUp,
    SlideDown,
}

impl ClipTransition {
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::Fade,
        Self::SlideLeft,
        Self::SlideRight,
        Self::SlideUp,
        Self::SlideDown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Fade => "fade",
            Self::SlideLeft => "slide_left",
            Self::SlideRight => "slide_right",
            Self::SlideUp => "slide_up",
            Self::SlideDown => "slide_down",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CreativeError> {
        for t in Self::ALL {
            if t.as_str() == s {
                return Ok(t);
            }
        }
        Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("invalid clip transition `{s}` (expected none|fade|slide_left|slide_right|slide_up|slide_down)"),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caption {
    pub caption_id: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marker {
    pub time_ms: u64,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clip {
    pub clip_id: String,
    pub asset_id: String,
    pub label: String,
    pub timeline_start_ms: u64,
    pub source_in_ms: u64,
    pub source_out_ms: u64,
    pub fade_in_ms: u32,
    pub fade_out_ms: u32,
    pub opacity_pct: u32,
    pub volume_pct: u32,
    pub filter: ClipFilter,
    pub brightness: i32,
    pub contrast: u32,
    pub saturation: u32,
    pub gamma_pct: u32,
    pub hue_deg: i32,
    pub temperature: i32,
    pub eq_low_db: i32,
    pub eq_mid_db: i32,
    pub eq_high_db: i32,
    pub compressor: bool,
    pub transition: ClipTransition,
    pub transition_ms: u32,
}

impl Clip {
    pub fn source_duration_ms(&self) -> u64 {
        self.source_out_ms.saturating_sub(self.source_in_ms)
    }

    pub fn timeline_end_ms(&self) -> u64 {
        self.timeline_start_ms
            .saturating_add(self.source_duration_ms())
    }

    pub fn validate(&self, kind: TrackKind, ctx: &str) -> Result<(), CreativeError> {
        validate_id(&self.clip_id, &format!("{ctx}.clip_id"))?;
        if !digest(&self.asset_id) {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}.asset_id must be a 64-hex BLAKE3 digest"),
            ));
        }
        validate_label(&self.label, &format!("{ctx}.label"))?;
        if self.source_in_ms >= self.source_out_ms {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: source_in_ms must be < source_out_ms"),
            ));
        }
        if self.source_out_ms > MAX_TIMELINE_MS {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("{ctx}: source range exceeds timeline limit"),
            ));
        }
        let dur = self.source_duration_ms();
        if dur < MIN_CLIP_MS {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: clip duration below {MIN_CLIP_MS} ms"),
            ));
        }
        if self.timeline_start_ms > MAX_TIMELINE_MS
            || self.timeline_start_ms.checked_add(dur).is_none_or(|e| e > MAX_TIMELINE_MS)
        {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("{ctx}: clip extends past maximum timeline length"),
            ));
        }
        if u64::from(self.fade_in_ms) + u64::from(self.fade_out_ms) > dur {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: fade_in_ms + fade_out_ms exceeds clip duration"),
            ));
        }
        if self.opacity_pct > 100 {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}.opacity_pct must be <= 100"),
            ));
        }
        if self.volume_pct > 200 {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}.volume_pct must be <= 200"),
            ));
        }
        if kind == TrackKind::Audio && self.filter != ClipFilter::None {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: video filters are not allowed on audio tracks"),
            ));
        }
        if !(-100..=100).contains(&self.brightness) {
            return Err(CreativeError::new("INVALID_ARGUMENT", format!("{ctx}.brightness must be -100..=100")));
        }
        if !(0..=200).contains(&self.contrast)
            || !(0..=200).contains(&self.saturation)
            || !(50..=200).contains(&self.gamma_pct)
        {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: contrast/saturation must be 0..=200 and gamma_pct 50..=200"),
            ));
        }
        if !(-180..=180).contains(&self.hue_deg) {
            return Err(CreativeError::new("INVALID_ARGUMENT", format!("{ctx}.hue_deg must be -180..=180")));
        }
        if !(-100..=100).contains(&self.temperature) {
            return Err(CreativeError::new("INVALID_ARGUMENT", format!("{ctx}.temperature must be -100..=100")));
        }
        if !(-24..=24).contains(&self.eq_low_db)
            || !(-24..=24).contains(&self.eq_mid_db)
            || !(-24..=24).contains(&self.eq_high_db)
        {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: audio EQ gains must be -24..=24 dB"),
            ));
        }
        if u64::from(self.transition_ms) > dur {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}.transition_ms must not exceed clip duration"),
            ));
        }
        if kind == TrackKind::Audio {
            if self.transition != ClipTransition::None {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("{ctx}: video transitions are not allowed on audio tracks"),
                ));
            }
            if self.brightness != 0
                || self.contrast != 100
                || self.saturation != 100
                || self.gamma_pct != 100
                || self.hue_deg != 0
                || self.temperature != 0
            {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("{ctx}: color grading is not allowed on audio tracks"),
                ));
            }
        }
        if kind == TrackKind::Video
            && (self.eq_low_db != 0 || self.eq_mid_db != 0 || self.eq_high_db != 0 || self.compressor)
        {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: audio EQ/compressor are only allowed on audio tracks"),
            ));
        }
        Ok(())
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("clip_id".into(), Json::Str(self.clip_id.clone())),
            ("asset_id".into(), Json::Str(self.asset_id.clone())),
            ("label".into(), Json::Str(self.label.clone())),
            ("timeline_start_ms".into(), Json::Uint(self.timeline_start_ms)),
            ("source_in_ms".into(), Json::Uint(self.source_in_ms)),
            ("source_out_ms".into(), Json::Uint(self.source_out_ms)),
            ("fade_in_ms".into(), Json::Uint(u64::from(self.fade_in_ms))),
            ("fade_out_ms".into(), Json::Uint(u64::from(self.fade_out_ms))),
            ("opacity_pct".into(), Json::Uint(u64::from(self.opacity_pct))),
            ("volume_pct".into(), Json::Uint(u64::from(self.volume_pct))),
            ("filter".into(), Json::Str(self.filter.as_str().into())),
            ("brightness".into(), Json::Int(i64::from(self.brightness))),
            ("contrast".into(), Json::Uint(u64::from(self.contrast))),
            ("saturation".into(), Json::Uint(u64::from(self.saturation))),
            ("gamma_pct".into(), Json::Uint(u64::from(self.gamma_pct))),
            ("hue_deg".into(), Json::Int(i64::from(self.hue_deg))),
            ("temperature".into(), Json::Int(i64::from(self.temperature))),
            ("eq_low_db".into(), Json::Int(i64::from(self.eq_low_db))),
            ("eq_mid_db".into(), Json::Int(i64::from(self.eq_mid_db))),
            ("eq_high_db".into(), Json::Int(i64::from(self.eq_high_db))),
            ("compressor".into(), Json::Bool(self.compressor)),
            ("transition".into(), Json::Str(self.transition.as_str().into())),
            ("transition_ms".into(), Json::Uint(u64::from(self.transition_ms))),
        ])
    }

    fn from_json(j: &Json, ctx: &str) -> Result<Self, CreativeError> {
        const KEYS: [&str; 23] = [
            "clip_id",
            "asset_id",
            "label",
            "timeline_start_ms",
            "source_in_ms",
            "source_out_ms",
            "fade_in_ms",
            "fade_out_ms",
            "opacity_pct",
            "volume_pct",
            "filter",
            "brightness",
            "contrast",
            "saturation",
            "gamma_pct",
            "hue_deg",
            "temperature",
            "eq_low_db",
            "eq_mid_db",
            "eq_high_db",
            "compressor",
            "transition",
            "transition_ms",
        ];
        let fields = json_obj(j, ctx)?;
        check_allowed(fields, &KEYS, ctx)?;
        let clip = Self {
            clip_id: j_str(field(fields, "clip_id", ctx)?, &format!("{ctx}.clip_id"))?.to_owned(),
            asset_id: j_str(field(fields, "asset_id", ctx)?, &format!("{ctx}.asset_id"))?.to_owned(),
            label: j_str(field(fields, "label", ctx)?, &format!("{ctx}.label"))?.to_owned(),
            timeline_start_ms: j_u64(
                field(fields, "timeline_start_ms", ctx)?,
                &format!("{ctx}.timeline_start_ms"),
            )?,
            source_in_ms: j_u64(
                field(fields, "source_in_ms", ctx)?,
                &format!("{ctx}.source_in_ms"),
            )?,
            source_out_ms: j_u64(
                field(fields, "source_out_ms", ctx)?,
                &format!("{ctx}.source_out_ms"),
            )?,
            fade_in_ms: j_u32(
                field(fields, "fade_in_ms", ctx)?,
                &format!("{ctx}.fade_in_ms"),
            )?,
            fade_out_ms: j_u32(
                field(fields, "fade_out_ms", ctx)?,
                &format!("{ctx}.fade_out_ms"),
            )?,
            opacity_pct: j_u32(
                field(fields, "opacity_pct", ctx)?,
                &format!("{ctx}.opacity_pct"),
            )?,
            volume_pct: j_u32(
                field(fields, "volume_pct", ctx)?,
                &format!("{ctx}.volume_pct"),
            )?,
            filter: ClipFilter::parse(j_str(
                field(fields, "filter", ctx)?,
                &format!("{ctx}.filter"),
            )?)?,
            brightness: opt_i32(fields, "brightness", ctx)?.unwrap_or(0),
            contrast: opt_u32(fields, "contrast", ctx)?.unwrap_or(100),
            saturation: opt_u32(fields, "saturation", ctx)?.unwrap_or(100),
            gamma_pct: opt_u32(fields, "gamma_pct", ctx)?.unwrap_or(100),
            hue_deg: opt_i32(fields, "hue_deg", ctx)?.unwrap_or(0),
            temperature: opt_i32(fields, "temperature", ctx)?.unwrap_or(0),
            eq_low_db: opt_i32(fields, "eq_low_db", ctx)?.unwrap_or(0),
            eq_mid_db: opt_i32(fields, "eq_mid_db", ctx)?.unwrap_or(0),
            eq_high_db: opt_i32(fields, "eq_high_db", ctx)?.unwrap_or(0),
            compressor: opt_bool(fields, "compressor", ctx)?.unwrap_or(false),
            transition: match opt_str(fields, "transition", ctx)? {
                Some(v) => ClipTransition::parse(v)?,
                None => ClipTransition::None,
            },
            transition_ms: opt_u32(fields, "transition_ms", ctx)?.unwrap_or(0),
        };
        Ok(clip)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Track {
    pub track_id: String,
    pub kind: TrackKind,
    pub name: String,
    pub muted: bool,
    pub locked: bool,
    pub clips: Vec<Clip>,
}

impl Track {
    fn validate(&self, ctx: &str) -> Result<(), CreativeError> {
        validate_id(&self.track_id, &format!("{ctx}.track_id"))?;
        validate_required_name(&self.name, &format!("{ctx}.name"))?;
        if self.clips.len() > MAX_CLIPS_PER_TRACK {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("{ctx}: too many clips (max {MAX_CLIPS_PER_TRACK})"),
            ));
        }
        let mut sorted: Vec<(u64, u64, &str)> = Vec::with_capacity(self.clips.len());
        for (i, clip) in self.clips.iter().enumerate() {
            clip.validate(self.kind, &format!("{ctx}.clips[{i}]"))?;
            sorted.push((clip.timeline_start_ms, clip.timeline_end_ms(), &clip.clip_id));
        }
        sorted.sort_by_key(|(start, end, _)| (*start, *end));
        for window in sorted.windows(2) {
            if window[0].1 > window[1].0 {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!(
                        "{ctx}: clips `{}` and `{}` overlap on the timeline",
                        window[0].2, window[1].2
                    ),
                ));
            }
        }
        Ok(())
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("track_id".into(), Json::Str(self.track_id.clone())),
            ("kind".into(), Json::Str(self.kind.as_str().into())),
            ("name".into(), Json::Str(self.name.clone())),
            ("muted".into(), Json::Bool(self.muted)),
            ("locked".into(), Json::Bool(self.locked)),
            (
                "clips".into(),
                Json::Array(self.clips.iter().map(Clip::to_json).collect()),
            ),
        ])
    }

    fn from_json(j: &Json, ctx: &str) -> Result<Self, CreativeError> {
        const KEYS: [&str; 6] = ["track_id", "kind", "name", "muted", "locked", "clips"];
        let fields = json_obj(j, ctx)?;
        expect_keys(fields, &KEYS, ctx)?;
        let clips_j = match field(fields, "clips", ctx)? {
            Json::Array(items) => items,
            _ => {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("{ctx}.clips must be an array"),
                ));
            }
        };
        let mut clips = Vec::with_capacity(clips_j.len());
        for (i, cj) in clips_j.iter().enumerate() {
            clips.push(Clip::from_json(cj, &format!("{ctx}.clips[{i}]"))?);
        }
        Ok(Self {
            track_id: j_str(field(fields, "track_id", ctx)?, &format!("{ctx}.track_id"))?.to_owned(),
            kind: TrackKind::parse(j_str(field(fields, "kind", ctx)?, &format!("{ctx}.kind"))?)?,
            name: j_str(field(fields, "name", ctx)?, &format!("{ctx}.name"))?.to_owned(),
            muted: j_bool(field(fields, "muted", ctx)?, &format!("{ctx}.muted"))?,
            locked: j_bool(field(fields, "locked", ctx)?, &format!("{ctx}.locked"))?,
            clips,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectManifest {
    pub format_version: u32,
    pub project_id: String,
    pub name: String,
    pub created_epoch_ms: u64,
    pub updated_epoch_ms: u64,
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub fps_num: u32,
    pub fps_den: u32,
    pub sample_rate: u32,
    pub tracks: Vec<Track>,
    pub markers: Vec<Marker>,
    pub captions: Vec<Caption>,
}

impl ProjectManifest {
    pub fn duration_ms(&self) -> u64 {
        self.tracks
            .iter()
            .flat_map(|t| t.clips.iter())
            .map(Clip::timeline_end_ms)
            .max()
            .unwrap_or(0)
    }

    pub fn canonical_json(&self) -> String {
        self.to_json().stringify()
    }

    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("format_version".into(), Json::Uint(u64::from(self.format_version))),
            ("project_id".into(), Json::Str(self.project_id.clone())),
            ("name".into(), Json::Str(self.name.clone())),
            ("created_epoch_ms".into(), Json::Uint(self.created_epoch_ms)),
            ("updated_epoch_ms".into(), Json::Uint(self.updated_epoch_ms)),
            ("canvas_width".into(), Json::Uint(u64::from(self.canvas_width))),
            ("canvas_height".into(), Json::Uint(u64::from(self.canvas_height))),
            ("fps_num".into(), Json::Uint(u64::from(self.fps_num))),
            ("fps_den".into(), Json::Uint(u64::from(self.fps_den))),
            ("sample_rate".into(), Json::Uint(u64::from(self.sample_rate))),
            ("tracks".into(), Json::Array(self.tracks.iter().map(Track::to_json).collect())),
            (
                "markers".into(),
                Json::Array(
                    self.markers
                        .iter()
                        .map(|m| {
                            Json::Object(vec![
                                ("time_ms".into(), Json::Uint(m.time_ms)),
                                ("label".into(), Json::Str(m.label.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "captions".into(),
                Json::Array(
                    self.captions
                        .iter()
                        .map(|c| {
                            Json::Object(vec![
                                ("caption_id".into(), Json::Str(c.caption_id.clone())),
                                ("start_ms".into(), Json::Uint(c.start_ms)),
                                ("end_ms".into(), Json::Uint(c.end_ms)),
                                ("text".into(), Json::Str(c.text.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json_str(text: &str) -> Result<Self, CreativeError> {
        if text.len() > MAX_PROJECT_BYTES {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                "project manifest exceeds size bound",
            ));
        }
        let root = parse_json(text)?;
        const KEYS: [&str; 13] = [
            "format_version",
            "project_id",
            "name",
            "created_epoch_ms",
            "updated_epoch_ms",
            "canvas_width",
            "canvas_height",
            "fps_num",
            "fps_den",
            "sample_rate",
            "tracks",
            "markers",
            "captions",
        ];
        let fields = json_obj(&root, "project")?;
        check_allowed(fields, &KEYS, "project")?;
        let tracks_j = match field(fields, "tracks", "project")? {
            Json::Array(items) => items,
            _ => {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "project.tracks must be an array",
                ));
            }
        };
        let mut tracks = Vec::with_capacity(tracks_j.len());
        for (i, tj) in tracks_j.iter().enumerate() {
            tracks.push(Track::from_json(tj, &format!("project.tracks[{i}]"))?);
        }
        let markers_j = match field(fields, "markers", "project")? {
            Json::Array(items) => items,
            _ => {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "project.markers must be an array",
                ));
            }
        };
        let mut markers = Vec::with_capacity(markers_j.len());
        for (i, mj) in markers_j.iter().enumerate() {
            let ctx = format!("project.markers[{i}]");
            let mf = json_obj(mj, &ctx)?;
            expect_keys(mf, &["time_ms", "label"], &ctx)?;
            markers.push(Marker {
                time_ms: j_u64(field(mf, "time_ms", &ctx)?, &format!("{ctx}.time_ms"))?,
                label: j_str(field(mf, "label", &ctx)?, &format!("{ctx}.label"))?.to_owned(),
            });
        }
        let mut captions = Vec::new();
        if let Some(caps_j) = opt_field(fields, "captions") {
            let Json::Array(items) = caps_j else {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "project.captions must be an array",
                ));
            };
            for (i, cj) in items.iter().enumerate() {
                let ctx = format!("project.captions[{i}]");
                let cf = json_obj(cj, &ctx)?;
                expect_keys(cf, &["caption_id", "start_ms", "end_ms", "text"], &ctx)?;
                captions.push(Caption {
                    caption_id: j_str(field(cf, "caption_id", &ctx)?, &format!("{ctx}.caption_id"))?.to_owned(),
                    start_ms: j_u64(field(cf, "start_ms", &ctx)?, &format!("{ctx}.start_ms"))?,
                    end_ms: j_u64(field(cf, "end_ms", &ctx)?, &format!("{ctx}.end_ms"))?,
                    text: j_str(field(cf, "text", &ctx)?, &format!("{ctx}.text"))?.to_owned(),
                });
            }
        }
        let manifest = Self {
            format_version: j_u32(
                field(fields, "format_version", "project")?,
                "project.format_version",
            )?,
            project_id: j_str(field(fields, "project_id", "project")?, "project.project_id")?
                .to_owned(),
            name: j_str(field(fields, "name", "project")?, "project.name")?.to_owned(),
            created_epoch_ms: j_u64(
                field(fields, "created_epoch_ms", "project")?,
                "project.created_epoch_ms",
            )?,
            updated_epoch_ms: j_u64(
                field(fields, "updated_epoch_ms", "project")?,
                "project.updated_epoch_ms",
            )?,
            canvas_width: j_u32(field(fields, "canvas_width", "project")?, "project.canvas_width")?,
            canvas_height: j_u32(
                field(fields, "canvas_height", "project")?,
                "project.canvas_height",
            )?,
            fps_num: j_u32(field(fields, "fps_num", "project")?, "project.fps_num")?,
            fps_den: j_u32(field(fields, "fps_den", "project")?, "project.fps_den")?,
            sample_rate: j_u32(field(fields, "sample_rate", "project")?, "project.sample_rate")?,
            tracks,
            markers,
            captions,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), CreativeError> {
        if self.format_version != PROJECT_FORMAT_VERSION {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!(
                    "unsupported creative project format_version {} (expected {PROJECT_FORMAT_VERSION})",
                    self.format_version
                ),
            ));
        }
        validate_id(&self.project_id, "project.project_id")?;
        validate_required_name(&self.name, "project.name")?;
        if self.created_epoch_ms == 0 || self.updated_epoch_ms < self.created_epoch_ms {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                "project timestamps are invalid",
            ));
        }
        if self.canvas_width < MIN_CANVAS
            || self.canvas_width > MAX_CANVAS
            || self.canvas_height < MIN_CANVAS
            || self.canvas_height > MAX_CANVAS
            || self.canvas_width % 2 != 0
            || self.canvas_height % 2 != 0
        {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!(
                    "canvas dimensions must be even integers in {MIN_CANVAS}..={MAX_CANVAS}"
                ),
            ));
        }
        if self.fps_num == 0 || self.fps_num > 240 || self.fps_den == 0 || self.fps_den > 1001 {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                "fps must be expressed as 1..=240 / 1..=1001",
            ));
        }
        if self.sample_rate < MIN_SAMPLE_RATE || self.sample_rate > MAX_SAMPLE_RATE {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("sample_rate must be in {MIN_SAMPLE_RATE}..={MAX_SAMPLE_RATE}"),
            ));
        }
        if self.tracks.len() > MAX_TRACKS {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("too many tracks (max {MAX_TRACKS})"),
            ));
        }
        let mut track_ids = BTreeSet::new();
        let mut clip_ids = BTreeSet::new();
        let mut total_clips = 0usize;
        for (i, track) in self.tracks.iter().enumerate() {
            let ctx = format!("project.tracks[{i}]");
            track.validate(&ctx)?;
            if !track_ids.insert(track.track_id.as_str()) {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("duplicate track_id `{}`", track.track_id),
                ));
            }
            for clip in &track.clips {
                total_clips += 1;
                if !clip_ids.insert(clip.clip_id.as_str()) {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        format!("duplicate clip_id `{}`", clip.clip_id),
                    ));
                }
            }
        }
        if total_clips > MAX_TOTAL_CLIPS {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("too many clips (max {MAX_TOTAL_CLIPS})"),
            ));
        }
        if self.markers.len() > MAX_MARKERS {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                format!("too many markers (max {MAX_MARKERS})"),
            ));
        }
        let mut prev_marker = 0u64;
        for (i, marker) in self.markers.iter().enumerate() {
            validate_required_name(&marker.label, &format!("project.markers[{i}].label"))?;
            if marker.time_ms > MAX_TIMELINE_MS || (i > 0 && marker.time_ms < prev_marker) {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "markers must be ordered and within timeline bounds",
                ));
            }
            prev_marker = marker.time_ms;
        }
        if self.captions.len() > 512 {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                "too many captions (max 512)",
            ));
        }
        let mut prev_caption_end = 0u64;
        let mut caption_ids = BTreeSet::new();
        for (i, cap) in self.captions.iter().enumerate() {
            validate_id(&cap.caption_id, &format!("project.captions[{i}].caption_id"))?;
            if !caption_ids.insert(cap.caption_id.as_str()) {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("duplicate caption_id `{}`", cap.caption_id),
                ));
            }
            if cap.text.is_empty()
                || cap.text.len() > 256
                || cap.text.trim().is_empty()
                || cap.text.chars().any(|c| c.is_control() && c != '\n')
            {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("project.captions[{i}].text must be 1..=256 bytes without control characters"),
                ));
            }
            if cap.start_ms >= cap.end_ms || cap.end_ms > MAX_TIMELINE_MS {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("project.captions[{i}] must have start_ms < end_ms within timeline bounds"),
                ));
            }
            if i > 0 && cap.start_ms < prev_caption_end {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "captions must be ordered and must not overlap",
                ));
            }
            prev_caption_end = cap.end_ms;
        }
        Ok(())
    }
}

// ============================================================================
// Paths, private directories and bounded file helpers
// ============================================================================

pub(crate) fn verify_workspace_root(workspace_root: &Path) -> Result<PathBuf, CreativeError> {
    let root = fs::canonicalize(workspace_root)
        .map_err(|e| CreativeError::new("INVALID_ARGUMENT", format!("invalid workspace_root: {e}")))?;
    if !root.is_dir() {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "workspace_root is not a directory",
        ));
    }
    if is_unbounded_workspace_root(&root) {
        return Err(CreativeError::new(
            "POLICY_BLOCKED",
            "workspace_root is too broad for creative suite state",
        ));
    }
    Ok(root)
}

pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), CreativeError> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            let uid = unsafe { libc::geteuid() };
            if !md.file_type().is_dir()
                || md.file_type().is_symlink()
                || md.uid() != uid
                || md.mode() & 0o077 != 0
            {
                return Err(CreativeError::new(
                    "INTEGRITY_ERROR",
                    format!("unsafe creative directory: {}", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(PRIVATE_DIR_MODE)
                .create(path)
                .map_err(|e| CreativeError::new("IO_ERROR", format!("create {}: {e}", path.display())))?;
            // Tighten mode in case umask widened it (defensive; create mode already 0700).
            fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
                .map_err(|e| CreativeError::new("IO_ERROR", format!("chmod {}: {e}", path.display())))?;
            Ok(())
        }
        Err(e) => Err(CreativeError::new(
            "IO_ERROR",
            format!("stat {}: {e}", path.display()),
        )),
    }
}

fn creative_dir(root: &Path, sub: Option<&str>) -> Result<PathBuf, CreativeError> {
    let base = root.join(CREATIVE_DIR);
    let wright = root.join(".wright");
    ensure_private_dir(&wright)?;
    let creative = base;
    ensure_private_dir(&creative)?;
    match sub {
        None => Ok(creative),
        Some(sub) => {
            if sub.is_empty() || sub.contains('/') || sub.contains("..") {
                return Err(CreativeError::new("INVALID_ARGUMENT", "invalid creative subdir"));
            }
            let dir = creative.join(sub);
            ensure_private_dir(&dir)?;
            Ok(dir)
        }
    }
}

pub(crate) fn timestamp_ms() -> Result<u64, CreativeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| CreativeError::new("CLOCK_ERROR", "invalid epoch time"))
}

pub(crate) fn blake3_file_hex(path: &Path) -> Result<String, CreativeError> {
    #[repr(C, align(8))]
    struct HasherOpaque {
        bytes: [u8; 2048],
    }
    unsafe extern "C" {
        fn blake3_hasher_init(hasher: *mut c_void);
        fn blake3_hasher_update(hasher: *mut c_void, input: *const c_void, input_len: usize);
        fn blake3_hasher_finalize(hasher: *const c_void, out: *mut u8, out_len: usize);
    }
    let mut file = File::open(path)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("open {}: {e}", path.display())))?;
    // SAFETY: HasherOpaque is an aligned 2048-byte buffer, larger than the
    // linked libblake3 1.8.x blake3_hasher (1912 bytes), and is only accessed by
    // the blake3_hasher_* C API below.
    let mut hasher = HasherOpaque { bytes: [0u8; 2048] };
    unsafe { blake3_hasher_init(&mut hasher as *mut HasherOpaque as *mut c_void) };
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CreativeError::new("IO_ERROR", format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        // SAFETY: buf[..n] is initialized and valid for reads of n bytes.
        unsafe {
            blake3_hasher_update(
                &mut hasher as *mut HasherOpaque as *mut c_void,
                buf.as_ptr() as *const c_void,
                n,
            )
        };
    }
    let mut out = [0u8; 32];
    // SAFETY: out is a valid 32-byte buffer; hasher remains initialized.
    unsafe { blake3_hasher_finalize(&hasher as *const HasherOpaque as *const c_void, out.as_mut_ptr(), 32) };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(hex)
}

pub(crate) fn write_private_temp(dir: &Path, prefix: &str, data: &[u8]) -> Result<PathBuf, CreativeError> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".{prefix}-{}-{seq}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(&temp)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("create temp {}: {e}", temp.display())))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| CreativeError::new("IO_ERROR", format!("write temp: {e}")))?;
    Ok(temp)
}

pub(crate) fn read_bounded_private_file(path: &Path, limit: usize) -> Result<Vec<u8>, CreativeError> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| CreativeError::new("INTEGRITY_ERROR", format!("missing creative file {}: {e}", path.display())))?;
    let uid = unsafe { libc::geteuid() };
    if !md.file_type().is_file()
        || md.file_type().is_symlink()
        || md.uid() != uid
        || md.mode() & 0o022 != 0
        || md.nlink() < 1
        || md.len() > limit as u64
    {
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            format!("unsafe creative file: {}", path.display()),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(path)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("open {}: {e}", path.display())))?;
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take((limit as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("read {}: {e}", path.display())))?;
    if buf.len() > limit {
        return Err(CreativeError::new("LIMIT_EXCEEDED", "creative file exceeds bound"));
    }
    Ok(buf)
}

pub(crate) fn publish_content_addressed(
    dir: &Path,
    hash: &str,
    extension: &str,
    data: &[u8],
) -> Result<PathBuf, CreativeError> {
    if !digest(hash) || extension.is_empty() || !extension.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(CreativeError::new("INVALID_ARGUMENT", "invalid content-addressed name"));
    }
    let target = dir.join(format!("{hash}.{extension}"));
    if let Ok(md) = fs::symlink_metadata(&target) {
        let uid = unsafe { libc::geteuid() };
        if !md.file_type().is_file()
            || md.file_type().is_symlink()
            || md.uid() != uid
            || md.mode() & 0o022 != 0
            || md.len() != data.len() as u64
        {
            return Err(CreativeError::new("INTEGRITY_ERROR", "cached blob metadata mismatch"));
        }
        let existing = read_bounded_private_file(&target, MAX_PROJECT_BYTES.max(data.len()))?;
        if existing != data {
            return Err(CreativeError::new("INTEGRITY_ERROR", "cached blob content mismatch"));
        }
        return Ok(target);
    }
    let temp = write_private_temp(dir, "blob", data)?;
    let link = fs::hard_link(&temp, &target);
    let _ = fs::remove_file(&temp);
    match link {
        Ok(()) => Ok(target),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = read_bounded_private_file(&target, MAX_PROJECT_BYTES.max(data.len()))?;
            if existing != data {
                return Err(CreativeError::new("INTEGRITY_ERROR", "cached blob content mismatch"));
            }
            Ok(target)
        }
        Err(e) => Err(CreativeError::new("IO_ERROR", format!("publish blob: {e}"))),
    }
}

fn file_extension_allowlisted(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "mp4" => Some("mp4"),
        "mov" => Some("mov"),
        "mkv" => Some("mkv"),
        "webm" => Some("webm"),
        "avi" => Some("avi"),
        "m4v" => Some("m4v"),
        "mp3" => Some("mp3"),
        "wav" => Some("wav"),
        "flac" => Some("flac"),
        "ogg" | "oga" => Some("ogg"),
        "m4a" => Some("m4a"),
        "aac" => Some("aac"),
        "opus" => Some("opus"),
        _ => None,
    }
}

fn path_denylisted(path_text: &str) -> bool {
    let lower = path_text.to_ascii_lowercase();
    [
        ".env",
        ".secrets",
        "password",
        ".key",
        ".gpg",
        ".npmrc",
        "token",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "credential",
        "secret",
        ".pem",
        ".p12",
        ".pfx",
        "/.git",
        "/.wright",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

// ============================================================================
// Sealed ledger (authenticated project heads + render receipts)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderReceipt {
    pub seq: u64,
    pub receipt_id: String,
    pub project_id: String,
    pub project_hash: String,
    pub output_hash: String,
    pub output_rel: String,
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
    pub fps_num: u32,
    pub fps_den: u32,
    pub size_bytes: u64,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreativeLedgerSnapshot {
    pub projects: BTreeMap<String, String>,
    pub project_seqs: BTreeMap<String, u64>,
    pub renders: Vec<RenderReceipt>,
}

#[derive(Default)]
struct CreativeLedger {
    state: CreativeLedgerSnapshot,
}

const RENDER_FIELD_COUNT: usize = 11;

impl Stream for CreativeLedger {
    const NAME: &'static str = LEDGER_STREAM_NAME;
    const LIMIT: u64 = 4096;

    fn apply(
        &mut self,
        _signer: &sealed::Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), crate::maia_ir::MaiaError> {
        match (kind, fields) {
            ("project", [project_id, snapshot_hash]) => {
                if !id(project_id) || !digest(snapshot_hash) {
                    return Err(invalid("invalid project ledger event"));
                }
                if !self.state.projects.contains_key(*project_id)
                    && self.state.projects.len() >= MAX_PROJECTS
                {
                    return Err(CreativeError::new(
                        "LIMIT_EXCEEDED",
                        "creative project limit reached",
                    )
                    .into_maia_error());
                }
                if let Some(prev) = self.state.projects.get(*project_id)
                    && prev == snapshot_hash
                {
                    return Err(blocked("project snapshot already published"));
                }
                self.state
                    .projects
                    .insert((*project_id).to_owned(), (*snapshot_hash).to_owned());
                self.state.project_seqs.insert((*project_id).to_owned(), seq);
                Ok(())
            }
            ("render", fields) if fields.len() == RENDER_FIELD_COUNT => {
                if self.state.renders.len() >= MAX_RENDERS {
                    return Err(CreativeError::new(
                        "LIMIT_EXCEEDED",
                        "creative render receipt limit reached",
                    )
                    .into_maia_error());
                }
                let project_id = fields[0];
                let project_hash = fields[1];
                let output_hash = fields[2];
                let output_rel = fields[3];
                if !id(project_id)
                    || !digest(project_hash)
                    || !digest(output_hash)
                    || !self.state.projects.contains_key(project_id)
                    || !matches!(
                        self.state.projects.get(project_id).map(String::as_str),
                        Some(head) if head == project_hash
                    )
                {
                    return Err(invalid("render receipt must reference the current project head"));
                }
                if output_rel.len() > 160
                    || !output_rel.starts_with("renders/")
                    || output_rel.contains("..")
                    || output_rel.chars().any(|c| c.is_control() || c == '\\')
                    || !text(output_rel, 160)
                {
                    return Err(invalid("invalid render output path"));
                }
                let duration_ms = number(fields[4])?;
                let width = u32::try_from(number(fields[5])?).map_err(|_| invalid("invalid width"))?;
                let height =
                    u32::try_from(number(fields[6])?).map_err(|_| invalid("invalid height"))?;
                let fps_num =
                    u32::try_from(number(fields[7])?).map_err(|_| invalid("invalid fps_num"))?;
                let fps_den =
                    u32::try_from(number(fields[8])?).map_err(|_| invalid("invalid fps_den"))?;
                let size_bytes = number(fields[9])?;
                let created_epoch_ms = number(fields[10])?;
                if duration_ms == 0
                    || duration_ms > MAX_RENDER_DURATION_MS
                    || width < MIN_CANVAS
                    || width > MAX_CANVAS
                    || height < MIN_CANVAS
                    || height > MAX_CANVAS
                    || fps_num == 0
                    || fps_den == 0
                    || size_bytes == 0
                {
                    return Err(invalid("render receipt fields out of bounds"));
                }
                self.state.renders.push(RenderReceipt {
                    seq,
                    receipt_id: format!("render-{seq:08}"),
                    project_id: project_id.to_owned(),
                    project_hash: project_hash.to_owned(),
                    output_hash: output_hash.to_owned(),
                    output_rel: output_rel.to_owned(),
                    duration_ms,
                    width,
                    height,
                    fps_num,
                    fps_den,
                    size_bytes,
                    created_epoch_ms,
                });
                Ok(())
            }
            _ => Err(invalid("unknown creative ledger event")),
        }
    }
}

trait CreativeErrorConvert {
    fn into_maia_error(self) -> crate::maia_ir::MaiaError;
}

impl CreativeErrorConvert for CreativeError {
    fn into_maia_error(self) -> crate::maia_ir::MaiaError {
        crate::maia_ir::MaiaError::new(self.code, self.message)
    }
}

/// Provision the sealed creative ledger store in `<workspace>/.wright`.
/// Runtime reads and writes fail closed until this explicit provisioning runs.
pub fn initialize_creative_suite_store(workspace_root: &Path) -> Result<(), CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    sealed::provision_journal_named(&root, LEDGER_STREAM_NAME)?;
    let _ = creative_dir(&root, Some("projects"))?;
    let _ = creative_dir(&root, Some("media"))?;
    let _ = creative_dir(&root, Some("derived"))?;
    let _ = creative_dir(&root, Some("renders"))?;
    let _ = creative_dir(&root, Some("images"))?;
    let _ = creative_dir(&root, Some("audio"))?;
    Ok(())
}

fn read_ledger(root: &Path) -> Result<CreativeLedgerSnapshot, CreativeError> {
    let (ledger, _anchor) = journal::read::<CreativeLedger>(root)?;
    Ok(ledger.state)
}

fn project_snapshot_path(root: &Path, project_id: &str, hash: &str) -> Result<PathBuf, CreativeError> {
    validate_id(project_id, "project_id")?;
    if !digest(hash) {
        return Err(CreativeError::new("INVALID_ARGUMENT", "invalid project snapshot hash"));
    }
    let projects = creative_dir(root, Some("projects"))?;
    let dir = projects.join(project_id);
    ensure_private_dir(&dir)?;
    Ok(dir.join(format!("{hash}.json")))
}

fn write_project_snapshot(
    root: &Path,
    manifest: &ProjectManifest,
) -> Result<(String, String), CreativeError> {
    manifest.validate()?;
    let json = manifest.canonical_json();
    if json.len() > MAX_PROJECT_BYTES {
        return Err(CreativeError::new(
            "LIMIT_EXCEEDED",
            "project manifest exceeds size bound",
        ));
    }
    let hash = blake3_hex(json.as_bytes());
    let dir = creative_dir(root, Some("projects"))?.join(&manifest.project_id);
    ensure_private_dir(&dir)?;
    let target = dir.join(format!("{hash}.json"));
    if target.exists() {
        let existing = read_bounded_private_file(&target, MAX_PROJECT_BYTES)?;
        if existing != json.as_bytes() {
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "content-addressed project snapshot mismatch",
            ));
        }
    } else {
        let temp = write_private_temp(&dir, "project", json.as_bytes())?;
        let linked = fs::hard_link(&temp, &target);
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_bounded_private_file(&target, MAX_PROJECT_BYTES)?;
                if existing != json.as_bytes() {
                    return Err(CreativeError::new(
                        "INTEGRITY_ERROR",
                        "content-addressed project snapshot mismatch",
                    ));
                }
            }
            Err(e) => {
                return Err(CreativeError::new(
                    "IO_ERROR",
                    format!("publish project snapshot: {e}"),
                ));
            }
        }
    }
    Ok((hash, json))
}

fn commit_project_snapshot(
    root: &Path,
    manifest: &ProjectManifest,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    let (hash, _json) = write_project_snapshot(root, manifest)?;
    let updated = journal::update::<CreativeLedger, _>(root, |edit| {
        if edit.state.state.projects.get(&manifest.project_id) == Some(&hash) {
            return Ok(*edit.state.state.project_seqs.get(&manifest.project_id).unwrap_or(&0));
        }
        let (ledger, _anchor) = edit.append("project", &[&manifest.project_id, &hash])?;
        let seq = *ledger
            .state
            .project_seqs
            .get(&manifest.project_id)
            .ok_or_else(|| invalid("project head missing after commit"))?;
        Ok(seq)
    })?;
    Ok((manifest.clone(), hash, updated))
}

fn load_project_snapshot(
    root: &Path,
    project_id: &str,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    validate_id(project_id, "project_id")?;
    let ledger = read_ledger(root)?;
    let hash = ledger
        .projects
        .get(project_id)
        .ok_or_else(|| CreativeError::new("NOT_FOUND", format!("unknown creative project `{project_id}`")))?
        .clone();
    let seq = *ledger.project_seqs.get(project_id).unwrap_or(&0);
    let path = project_snapshot_path(root, project_id, &hash)?;
    let bytes = read_bounded_private_file(&path, MAX_PROJECT_BYTES)?;
    if blake3_hex(&bytes) != hash {
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "authenticated project snapshot hash mismatch",
        ));
    }
    let json = std::str::from_utf8(&bytes)
        .map_err(|_| CreativeError::new("INTEGRITY_ERROR", "project snapshot is not UTF-8"))?;
    let manifest = ProjectManifest::from_json_str(json)?;
    if manifest.project_id != project_id {
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "project snapshot id does not match authenticated head",
        ));
    }
    Ok((manifest, hash, seq))
}

// ============================================================================
// Media catalog (FFprobe + content-addressed blobs)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaAsset {
    pub asset_id: String,
    pub original_name: String,
    pub stored_rel: String,
    pub extension: String,
    pub size_bytes: u64,
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
    pub fps_num: u32,
    pub fps_den: u32,
    pub has_video: bool,
    pub has_audio: bool,
    pub video_codec: String,
    pub audio_codec: String,
    pub sample_rate: u32,
    pub channels: u32,
    pub created_epoch_ms: u64,
}

impl MediaAsset {
    fn to_json(&self) -> Json {
        Json::Object(vec![
            ("asset_id".into(), Json::Str(self.asset_id.clone())),
            ("original_name".into(), Json::Str(self.original_name.clone())),
            ("stored_rel".into(), Json::Str(self.stored_rel.clone())),
            ("extension".into(), Json::Str(self.extension.clone())),
            ("size_bytes".into(), Json::Uint(self.size_bytes)),
            ("duration_ms".into(), Json::Uint(self.duration_ms)),
            ("width".into(), Json::Uint(u64::from(self.width))),
            ("height".into(), Json::Uint(u64::from(self.height))),
            ("fps_num".into(), Json::Uint(u64::from(self.fps_num))),
            ("fps_den".into(), Json::Uint(u64::from(self.fps_den))),
            ("has_video".into(), Json::Bool(self.has_video)),
            ("has_audio".into(), Json::Bool(self.has_audio)),
            ("video_codec".into(), Json::Str(self.video_codec.clone())),
            ("audio_codec".into(), Json::Str(self.audio_codec.clone())),
            ("sample_rate".into(), Json::Uint(u64::from(self.sample_rate))),
            ("channels".into(), Json::Uint(u64::from(self.channels))),
            ("created_epoch_ms".into(), Json::Uint(self.created_epoch_ms)),
        ])
    }

    fn meta_json(&self) -> String {
        self.to_json().stringify()
    }

    fn from_json_str(text: &str) -> Result<Self, CreativeError> {
        const KEYS: [&str; 17] = [
            "asset_id",
            "original_name",
            "stored_rel",
            "extension",
            "size_bytes",
            "duration_ms",
            "width",
            "height",
            "fps_num",
            "fps_den",
            "has_video",
            "has_audio",
            "video_codec",
            "audio_codec",
            "sample_rate",
            "channels",
            "created_epoch_ms",
        ];
        let root = parse_json(text)?;
        let fields = json_obj(&root, "media_asset")?;
        expect_keys(fields, &KEYS, "media_asset")?;
        let asset = Self {
            asset_id: j_str(field(fields, "asset_id", "media_asset")?, "asset_id")?.to_owned(),
            original_name: j_str(field(fields, "original_name", "media_asset")?, "original_name")?
                .to_owned(),
            stored_rel: j_str(field(fields, "stored_rel", "media_asset")?, "stored_rel")?.to_owned(),
            extension: j_str(field(fields, "extension", "media_asset")?, "extension")?.to_owned(),
            size_bytes: j_u64(field(fields, "size_bytes", "media_asset")?, "size_bytes")?,
            duration_ms: j_u64(field(fields, "duration_ms", "media_asset")?, "duration_ms")?,
            width: j_u32(field(fields, "width", "media_asset")?, "width")?,
            height: j_u32(field(fields, "height", "media_asset")?, "height")?,
            fps_num: j_u32(field(fields, "fps_num", "media_asset")?, "fps_num")?,
            fps_den: j_u32(field(fields, "fps_den", "media_asset")?, "fps_den")?,
            has_video: j_bool(field(fields, "has_video", "media_asset")?, "has_video")?,
            has_audio: j_bool(field(fields, "has_audio", "media_asset")?, "has_audio")?,
            video_codec: j_str(field(fields, "video_codec", "media_asset")?, "video_codec")?
                .to_owned(),
            audio_codec: j_str(field(fields, "audio_codec", "media_asset")?, "audio_codec")?
                .to_owned(),
            sample_rate: j_u32(field(fields, "sample_rate", "media_asset")?, "sample_rate")?,
            channels: j_u32(field(fields, "channels", "media_asset")?, "channels")?,
            created_epoch_ms: j_u64(
                field(fields, "created_epoch_ms", "media_asset")?,
                "created_epoch_ms",
            )?,
        };
        validate_asset(&asset)?;
        Ok(asset)
    }
}

fn validate_asset(asset: &MediaAsset) -> Result<(), CreativeError> {
    if !digest(&asset.asset_id)
        || asset.duration_ms == 0
        || !asset.has_video && !asset.has_audio
        || asset.stored_rel.contains("..")
        || asset.stored_rel.contains('/')
        || asset.extension.is_empty()
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "invalid creative media asset metadata",
        ));
    }
    validate_label(&asset.original_name, "original_name")?;
    Ok(())
}

fn media_meta_path(root: &Path, asset_id: &str) -> Result<PathBuf, CreativeError> {
    if !digest(asset_id) {
        return Err(CreativeError::new("INVALID_ARGUMENT", "asset_id must be BLAKE3 hex"));
    }
    Ok(creative_dir(root, Some("media"))?.join(format!("{asset_id}.meta.json")))
}

fn media_blob_path(root: &Path, asset: &MediaAsset) -> Result<PathBuf, CreativeError> {
    if !digest(&asset.asset_id)
        || asset.stored_rel.contains("..")
        || asset.stored_rel.contains('/')
        || asset.stored_rel.is_empty()
    {
        return Err(CreativeError::new("INTEGRITY_ERROR", "unsafe media asset path"));
    }
    let path = creative_dir(root, Some("media"))?.join(&asset.stored_rel);
    if path.file_name().and_then(|n| n.to_str()) != Some(asset.stored_rel.as_str()) {
        return Err(CreativeError::new("INTEGRITY_ERROR", "unsafe media asset path"));
    }
    Ok(path)
}

fn load_asset_meta(root: &Path, asset_id: &str) -> Result<MediaAsset, CreativeError> {
    let path = media_meta_path(root, asset_id)?;
    let bytes = read_bounded_private_file(&path, 16 * 1024)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CreativeError::new("INTEGRITY_ERROR", "media metadata is not UTF-8"))?;
    let asset = MediaAsset::from_json_str(text)?;
    if asset.asset_id != asset_id {
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "media metadata asset_id mismatch",
        ));
    }
    Ok(asset)
}

fn list_assets_internal(root: &Path) -> Result<Vec<MediaAsset>, CreativeError> {
    let dir = creative_dir(root, Some("media"))?;
    let mut assets = Vec::new();
    let entries = fs::read_dir(&dir)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("read media dir: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| CreativeError::new("IO_ERROR", format!("read media dir: {e}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(asset_hex) = name.strip_suffix(".meta.json") else {
            continue;
        };
        if !digest(asset_hex) {
            continue;
        }
        let asset = load_asset_meta(root, asset_hex)?;
        let blob = media_blob_path(root, &asset)?;
        if !blob.is_file() {
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                format!("media blob missing for asset {asset_hex}"),
            ));
        }
        assets.push(asset);
        if assets.len() > MAX_MEDIA_ASSETS {
            return Err(CreativeError::new(
                "LIMIT_EXCEEDED",
                "creative media asset limit reached",
            ));
        }
    }
    assets.sort_by(|a, b| a.created_epoch_ms.cmp(&b.created_epoch_ms).then(a.asset_id.cmp(&b.asset_id)));
    Ok(assets)
}

fn validate_project_assets(project: &ProjectManifest, root: &Path) -> Result<(), CreativeError> {
    let mut cache: BTreeMap<String, MediaAsset> = BTreeMap::new();
    for track in &project.tracks {
        for clip in &track.clips {
            let asset = if let Some(a) = cache.get(&clip.asset_id) {
                a.clone()
            } else {
                let a = load_asset_meta(root, &clip.asset_id)?;
                let blob = media_blob_path(root, &a)?;
                if !blob.is_file() {
                    return Err(CreativeError::new(
                        "INTEGRITY_ERROR",
                        format!("media blob missing for asset {}", clip.asset_id),
                    ));
                }
                cache.insert(clip.asset_id.clone(), a.clone());
                a
            };
            match track.kind {
                TrackKind::Video if !asset.has_video => {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        format!(
                            "clip `{}` on video track references audio-only asset {}",
                            clip.clip_id, clip.asset_id
                        ),
                    ));
                }
                TrackKind::Audio if !asset.has_audio => {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        format!(
                            "clip `{}` on audio track references video-only asset {}",
                            clip.clip_id, clip.asset_id
                        ),
                    ));
                }
                _ => {}
            }
            if clip.source_out_ms > asset.duration_ms {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!(
                        "clip `{}` source_out_ms {} exceeds asset duration {} ms",
                        clip.clip_id, clip.source_out_ms, asset.duration_ms
                    ),
                ));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Bounded subprocess execution
// ============================================================================

pub(crate) struct CommandOutput {
    pub(crate) success: bool,
    pub(crate) status_code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

pub(crate) fn run_bounded(
    program: &str,
    args: &[String],
    timeout: Duration,
    capture_limit: usize,
) -> Result<CommandOutput, CreativeError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CreativeError::new("TOOL_UNAVAILABLE", format!("spawn {program}: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CreativeError::new("IO_ERROR", "missing child stdout pipe"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CreativeError::new("IO_ERROR", "missing child stderr pipe"))?;
    let stdout_handle = std::thread::spawn(move || read_capped(stdout, capture_limit));
    let stderr_handle = std::thread::spawn(move || read_capped(stderr, capture_limit));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CreativeError::new(
                        "TIMEOUT",
                        format!("{program} exceeded {} ms", timeout.as_millis()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(CreativeError::new("IO_ERROR", format!("wait {program}: {e}")));
            }
        }
    };
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(CommandOutput {
        success: status.success(),
        status_code: status.code(),
        stdout,
        stderr,
    })
}

fn read_capped<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = (limit - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    if truncated {
        // Marker to make truncation observable; output is diagnostic only.
        out.extend_from_slice(b"\n[output truncated]");
    }
    out
}

pub(crate) fn stderr_excerpt(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() > 6 {
        lines = lines.split_off(lines.len() - 6);
    }
    let mut out = lines.join(" | ");
    if out.len() > 900 {
        let mut end = 900;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

fn probe_media_with_ffprobe(path: &Path) -> Result<MediaAsset, CreativeError> {
    let args = vec![
        "-v".to_string(),
        "error".to_string(),
        "-print_format".to_string(),
        "json".to_string(),
        "-show_format".to_string(),
        "-show_streams".to_string(),
        path.to_string_lossy().into_owned(),
    ];
    let out = run_bounded("ffprobe", &args, Duration::from_millis(DEFAULT_TIMEOUT_MS), MAX_CAPTURE_BYTES)?;
    if !out.success {
        return Err(CreativeError::new(
            "TOOL_ERROR",
            format!("ffprobe failed: {}", stderr_excerpt(&out.stderr)),
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| CreativeError::new("TOOL_ERROR", "ffprobe output is not UTF-8"))?;
    parse_ffprobe_json(&text)
}

fn parse_ffprobe_json(text: &str) -> Result<MediaAsset, CreativeError> {
    let root = parse_json(text)?;
    let fields = json_obj(&root, "ffprobe")?;
    let streams = fields
        .iter()
        .find(|(k, _)| k == "streams")
        .and_then(|(_, v)| match v {
            Json::Array(items) => Some(items.as_slice()),
            _ => None,
        })
        .ok_or_else(|| CreativeError::new("TOOL_ERROR", "ffprobe output missing streams"))?;
    let format = fields
        .iter()
        .find(|(k, _)| k == "format")
        .and_then(|(_, v)| match v {
            Json::Object(f) => Some(f.as_slice()),
            _ => None,
        });
    let mut duration_ms = 0u64;
    if let Some(fmt) = format
        && let Some((_, Json::Str(dur))) = fmt.iter().find(|(k, _)| k == "duration")
        && let Ok(secs) = dur.parse::<f64>()
        && secs.is_finite()
        && secs > 0.0
    {
        duration_ms = (secs * 1000.0).round() as u64;
    }
    let mut asset = MediaAsset {
        asset_id: String::new(),
        original_name: String::new(),
        stored_rel: String::new(),
        extension: String::new(),
        size_bytes: 0,
        duration_ms,
        width: 0,
        height: 0,
        fps_num: 0,
        fps_den: 1,
        has_video: false,
        has_audio: false,
        video_codec: String::new(),
        audio_codec: String::new(),
        sample_rate: 0,
        channels: 0,
        created_epoch_ms: 0,
    };
    for stream in streams {
        let Ok(sf) = json_obj(stream, "stream") else { continue };
        let codec_type = sf
            .iter()
            .find(|(k, _)| k == "codec_type")
            .and_then(|(_, v)| match v {
                Json::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .unwrap_or("");
        let codec_name = sf
            .iter()
            .find(|(k, _)| k == "codec_name")
            .and_then(|(_, v)| match v {
                Json::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default();
        if duration_ms == 0
            && let Some((_, Json::Str(dur))) = sf.iter().find(|(k, _)| k == "duration")
            && let Ok(secs) = dur.parse::<f64>()
            && secs.is_finite()
            && secs > 0.0
        {
            duration_ms = (secs * 1000.0).round() as u64;
        }
        match codec_type {
            "video" if !asset.has_video => {
                asset.has_video = true;
                asset.video_codec = truncate_codec(&codec_name);
                asset.width = sf
                    .iter()
                    .find(|(k, _)| k == "width")
                    .and_then(|(_, v)| match v {
                        Json::Uint(n) => u32::try_from(*n).ok(),
                        _ => None,
                    })
                    .unwrap_or(0);
                asset.height = sf
                    .iter()
                    .find(|(k, _)| k == "height")
                    .and_then(|(_, v)| match v {
                        Json::Uint(n) => u32::try_from(*n).ok(),
                        _ => None,
                    })
                    .unwrap_or(0);
                let rate = sf
                    .iter()
                    .find(|(k, _)| k == "avg_frame_rate")
                    .or_else(|| sf.iter().find(|(k, _)| k == "r_frame_rate"))
                    .and_then(|(_, v)| match v {
                        Json::Str(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .unwrap_or("0/1");
                let (num, den) = parse_rate(rate).unwrap_or((0, 1));
                asset.fps_num = num;
                asset.fps_den = den;
            }
            "audio" if !asset.has_audio => {
                asset.has_audio = true;
                asset.audio_codec = truncate_codec(&codec_name);
                asset.sample_rate = sf
                    .iter()
                    .find(|(k, _)| k == "sample_rate")
                    .and_then(|(_, v)| match v {
                        Json::Str(s) => s.parse::<u32>().ok(),
                        Json::Uint(n) => u32::try_from(*n).ok(),
                        _ => None,
                    })
                    .unwrap_or(0);
                asset.channels = sf
                    .iter()
                    .find(|(k, _)| k == "channels")
                    .and_then(|(_, v)| match v {
                        Json::Uint(n) => u32::try_from(*n).ok(),
                        _ => None,
                    })
                    .unwrap_or(0);
            }
            _ => {}
        }
    }
    if !asset.has_video && !asset.has_audio {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "media file has no video or audio streams",
        ));
    }
    if asset.duration_ms == 0 {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "media duration could not be determined",
        ));
    }
    Ok(asset)
}

fn truncate_codec(codec: &str) -> String {
    let filtered: String = codec
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(32)
        .collect();
    if filtered.is_empty() {
        "unknown".to_string()
    } else {
        filtered
    }
}

fn parse_rate(rate: &str) -> Option<(u32, u32)> {
    let (num, den) = rate.split_once('/')?;
    let num: u32 = num.parse().ok()?;
    let den: u32 = den.parse().ok()?;
    if num == 0 || den == 0 {
        return None;
    }
    Some(simplify_rate(num, den))
}

fn simplify_rate(mut num: u32, mut den: u32) -> (u32, u32) {
    let mut a = num;
    let mut b = den;
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    if a > 1 {
        num /= a;
        den /= a;
    }
    (num, den)
}

pub fn ingest_media(workspace_root: &Path, source_path: &Path) -> Result<MediaAsset, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?; // fail closed if ledger not provisioned
    let source_text = source_path.to_string_lossy();
    if path_denylisted(&source_text) {
        return Err(CreativeError::new(
            "POLICY_BLOCKED",
            "media source path is denylisted (secret/credential path)",
        ));
    }
    let source = fs::canonicalize(source_path)
        .map_err(|e| CreativeError::new("INVALID_ARGUMENT", format!("invalid source_path: {e}")))?;
    let md = fs::symlink_metadata(&source)
        .map_err(|e| CreativeError::new("INVALID_ARGUMENT", format!("stat source: {e}")))?;
    if !md.file_type().is_file() || md.file_type().is_symlink() {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "media source must be a regular file (symlinks rejected)",
        ));
    }
    if md.len() == 0 || md.len() > MAX_MEDIA_BYTES {
        return Err(CreativeError::new(
            "LIMIT_EXCEEDED",
            "media source size is empty or exceeds 4 GiB bound",
        ));
    }
    let Some(ext) = file_extension_allowlisted(&source) else {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "unsupported media extension (allowed: mp4, mov, mkv, webm, avi, m4v, mp3, wav, flac, ogg, m4a, aac, opus)",
        ));
    };
    let original_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", "source file has no valid name"))?
        .to_string();
    let original_name: String = original_name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_BYTES)
        .collect();
    if original_name.is_empty() {
        return Err(CreativeError::new("INVALID_ARGUMENT", "source file name invalid"));
    }
    let existing_assets = list_assets_internal(&root)?;
    if existing_assets.len() >= MAX_MEDIA_ASSETS
        && !existing_assets.iter().any(|a| a.original_name == original_name)
    {
        // Limit is enforced again after hashing if a new asset would be added.
    }
    let asset_id = blake3_file_hex(&source)?;
    let existing_meta = media_meta_path(&root, &asset_id)?;
    if existing_meta.exists() {
        let asset = load_asset_meta(&root, &asset_id)?;
        let blob = media_blob_path(&root, &asset)?;
        if !blob.is_file() || blake3_file_hex(&blob)? != asset.asset_id {
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "existing media blob failed content verification",
            ));
        }
        return Ok(asset);
    }
    if existing_assets.len() >= MAX_MEDIA_ASSETS {
        return Err(CreativeError::new(
            "LIMIT_EXCEEDED",
            "creative media asset limit reached",
        ));
    }
    let media_dir = creative_dir(&root, Some("media"))?;
    let stored_name = format!("{asset_id}.{ext}");
    let blob_path = media_dir.join(&stored_name);
    if let Ok(md) = fs::symlink_metadata(&blob_path) {
        let uid = unsafe { libc::geteuid() };
        if !md.file_type().is_file() || md.file_type().is_symlink() || md.uid() != uid {
            return Err(CreativeError::new("INTEGRITY_ERROR", "unsafe existing media blob"));
        }
        if blake3_file_hex(&blob_path)? != asset_id {
            return Err(CreativeError::new("INTEGRITY_ERROR", "existing media blob corrupt"));
        }
    } else {
        let temp = media_dir.join(format!(
            ".ingest-{}-{}.tmp",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut src = File::open(&source)
            .map_err(|e| CreativeError::new("IO_ERROR", format!("open source: {e}")))?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(NOFOLLOW_FLAGS)
            .open(&temp)
            .map_err(|e| CreativeError::new("IO_ERROR", format!("create ingest temp: {e}")))?;
        let copied = std::io::copy(&mut src, &mut dst);
        let sync = dst.sync_all();
        drop(dst);
        if let Err(e) = copied.and_then(|_| sync) {
            let _ = fs::remove_file(&temp);
            return Err(CreativeError::new("IO_ERROR", format!("copy media source: {e}")));
        }
        if blake3_file_hex(&temp)? != asset_id {
            let _ = fs::remove_file(&temp);
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "media source changed during ingest",
            ));
        }
        let linked = fs::hard_link(&temp, &blob_path);
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if blake3_file_hex(&blob_path)? != asset_id {
                    return Err(CreativeError::new(
                        "INTEGRITY_ERROR",
                        "existing media blob corrupt",
                    ));
                }
            }
            Err(e) => return Err(CreativeError::new("IO_ERROR", format!("publish media blob: {e}"))),
        }
    }
    let mut probed = probe_media_with_ffprobe(&blob_path)?;
    probed.asset_id = asset_id.clone();
    probed.original_name = original_name;
    probed.stored_rel = stored_name;
    probed.extension = ext.to_string();
    probed.size_bytes = md.len();
    probed.created_epoch_ms = timestamp_ms()?;
    validate_asset(&probed)?;
    let meta_bytes = probed.meta_json();
    let meta_path = media_meta_path(&root, &asset_id)?;
    if meta_path.exists() {
        let existing = read_bounded_private_file(&meta_path, 16 * 1024)?;
        if existing != meta_bytes.as_bytes() {
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "media metadata already exists with different content",
            ));
        }
    } else {
        let temp = write_private_temp(&media_dir, "meta", meta_bytes.as_bytes())?;
        let linked = fs::hard_link(&temp, &meta_path);
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(CreativeError::new("IO_ERROR", format!("publish media meta: {e}"))),
        }
    }
    Ok(probed)
}

pub fn list_media(workspace_root: &Path) -> Result<Vec<MediaAsset>, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    list_assets_internal(&root)
}

pub fn media_path(workspace_root: &Path, asset_id: &str) -> Result<PathBuf, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let asset = load_asset_meta(&root, asset_id)?;
    let blob = media_blob_path(&root, &asset)?;
    if !blob.is_file() {
        return Err(CreativeError::new("INTEGRITY_ERROR", "media blob missing"));
    }
    Ok(blob)
}

// ============================================================================
// Derived media (thumbnail, waveform peaks, preview proxy)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaDerived {
    pub asset_id: String,
    pub kind: String,
    pub path: String,
    pub rel_path: String,
    pub content_hash: String,
    pub size_bytes: u64,
    pub peaks: Vec<u16>,
}

fn derived_target(root: &Path, asset_id: &str, suffix: &str) -> Result<PathBuf, CreativeError> {
    if !digest(asset_id) {
        return Err(CreativeError::new("INVALID_ARGUMENT", "invalid asset_id"));
    }
    Ok(creative_dir(root, Some("derived"))?.join(format!("{asset_id}.{suffix}")))
}

fn replace_private_file(target: &Path, data: &[u8]) -> Result<(), CreativeError> {
    let dir = target
        .parent()
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", "invalid output path"))?;
    let temp = write_private_temp(dir, "replace", data)?;
    if let Err(e) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("IO_ERROR", format!("rename output: {e}")));
    }
    Ok(())
}

fn derived_waveform(root: &Path, asset: &MediaAsset, input: &Path) -> Result<(PathBuf, Vec<u16>, String, u64), CreativeError> {
    let target = derived_target(root, &asset.asset_id, "waveform.json")?;
    if target.is_file() {
        if let Ok(bytes) = read_bounded_private_file(&target, 64 * 1024)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && let Ok(root_j) = parse_json(text)
            && let Ok(fields) = json_obj(&root_j, "waveform")
            && let Some(Json::Str(id)) = fields.iter().find(|(k, _)| k == "asset_id").map(|(_, v)| v)
            && id == &asset.asset_id
            && let Some(Json::Array(items)) = fields.iter().find(|(k, _)| k == "peaks").map(|(_, v)| v)
        {
            let mut peaks = Vec::with_capacity(items.len());
            let mut valid = items.len() == 128;
            for item in items {
                match item {
                    Json::Uint(n) if *n <= 1000 => peaks.push(*n as u16),
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if valid {
                let content_hash = blake3_hex(&bytes);
                return Ok((target, peaks, content_hash, bytes.len() as u64));
            }
        }
    }
    let decode_duration_ms = asset.duration_ms.min(120_000);
    let args = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-nostdin".to_string(),
        "-threads".to_string(),
        "2".to_string(),
        "-i".to_string(),
        input.to_string_lossy().into_owned(),
        "-t".to_string(),
        format!("{:.3}", decode_duration_ms as f64 / 1000.0),
        "-vn".to_string(),
        "-ac".to_string(),
        "1".to_string(),
        "-ar".to_string(),
        "8000".to_string(),
        "-f".to_string(),
        "s16le".to_string(),
        "pipe:1".to_string(),
    ];
    let out = run_bounded(
        "ffmpeg",
        &args,
        Duration::from_millis(60_000),
        MAX_CAPTURE_BYTES,
    )?;
    if !out.success {
        return Err(CreativeError::new(
            "TOOL_ERROR",
            format!("ffmpeg waveform failed: {}", stderr_excerpt(&out.stderr)),
        ));
    }
    let sample_bytes = out.stdout.len() - (out.stdout.len() % 2);
    if sample_bytes < 2 {
        return Err(CreativeError::new(
            "TOOL_ERROR",
            "waveform decode produced no PCM samples",
        ));
    }
    let samples = sample_bytes / 2;
    let mut peaks = vec![0u16; 128];
    for i in 0..samples {
        let sample = i16::from_le_bytes([out.stdout[2 * i], out.stdout[2 * i + 1]]) as i32;
        let amp = sample.unsigned_abs().min(32768) as u32;
        let peak = (amp * 1000 / 32768).min(1000) as u16;
        let bin = (i * 128 / samples).min(127);
        if peak > peaks[bin] {
            peaks[bin] = peak;
        }
    }
    let json = Json::Object(vec![
        ("asset_id".into(), Json::Str(asset.asset_id.clone())),
        (
            "peaks".into(),
            Json::Array(peaks.iter().map(|p| Json::Uint(u64::from(*p))).collect()),
        ),
    ])
    .stringify();
    replace_private_file(&target, json.as_bytes())?;
    let size = json.len() as u64;
    let hash = blake3_hex(json.as_bytes());
    Ok((target, peaks, hash, size))
}

pub fn media_derive(
    workspace_root: &Path,
    asset_id: &str,
    kind: &str,
) -> Result<MediaDerived, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    let asset = load_asset_meta(&root, asset_id)?;
    let input = media_blob_path(&root, &asset)?;
    if !input.is_file() {
        return Err(CreativeError::new("INTEGRITY_ERROR", "media blob missing"));
    }
    match kind {
        "thumbnail" => {
            if !asset.has_video {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "thumbnail requested for audio-only asset",
                ));
            }
            let target = derived_target(&root, &asset.asset_id, "thumb.jpg")?;
            if !target.is_file() {
                let dir = creative_dir(&root, Some("derived"))?;
                let temp = dir.join(format!(
                    ".thumb-{}-{}.jpg",
                    std::process::id(),
                    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                let seek_ms = asset.duration_ms.min(100);
                let args = vec![
                    "-hide_banner".to_string(),
                    "-loglevel".to_string(),
                    "error".to_string(),
                    "-nostdin".to_string(),
                    "-threads".to_string(),
                    "2".to_string(),
                    "-ss".to_string(),
                    format!("{:.3}", seek_ms as f64 / 1000.0),
                    "-i".to_string(),
                    input.to_string_lossy().into_owned(),
                    "-frames:v".to_string(),
                    "1".to_string(),
                    "-vf".to_string(),
                    "scale=320:-2".to_string(),
                    "-q:v".to_string(),
                    "5".to_string(),
                    "-threads".to_string(),
                    "2".to_string(),
                    "-y".to_string(),
                    temp.to_string_lossy().into_owned(),
                ];
                let out = run_bounded(
                    "ffmpeg",
                    &args,
                    Duration::from_millis(30_000),
                    MAX_CAPTURE_BYTES,
                )?;
                if !out.success {
                    let _ = fs::remove_file(&temp);
                    return Err(CreativeError::new(
                        "TOOL_ERROR",
                        format!("ffmpeg thumbnail failed: {}", stderr_excerpt(&out.stderr)),
                    ));
                }
                let md = fs::symlink_metadata(&temp)
                    .map_err(|e| CreativeError::new("TOOL_ERROR", format!("thumbnail missing: {e}")))?;
                if !md.file_type().is_file() || md.len() == 0 {
                    let _ = fs::remove_file(&temp);
                    return Err(CreativeError::new(
                        "TOOL_ERROR",
                        "ffmpeg produced empty thumbnail",
                    ));
                }
                if target.is_file() {
                    let _ = fs::remove_file(&target);
                }
                fs::rename(&temp, &target)
                    .map_err(|e| CreativeError::new("IO_ERROR", format!("publish thumbnail: {e}")))?;
            }
            let md = fs::symlink_metadata(&target)
                .map_err(|e| CreativeError::new("IO_ERROR", format!("stat thumbnail: {e}")))?;
            let hash = blake3_file_hex(&target)?;
            Ok(MediaDerived {
                asset_id: asset.asset_id,
                kind: "thumbnail".into(),
                path: target.to_string_lossy().into_owned(),
                rel_path: target
                    .strip_prefix(&root)
                    .unwrap_or(&target)
                    .to_string_lossy()
                    .into_owned(),
                content_hash: hash,
                size_bytes: md.len(),
                peaks: Vec::new(),
            })
        }
        "waveform" => {
            if !asset.has_audio {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "waveform requested for silent asset",
                ));
            }
            let (target, peaks, hash, size) = derived_waveform(&root, &asset, &input)?;
            Ok(MediaDerived {
                asset_id: asset.asset_id,
                kind: "waveform".into(),
                path: target.to_string_lossy().into_owned(),
                rel_path: target
                    .strip_prefix(&root)
                    .unwrap_or(&target)
                    .to_string_lossy()
                    .into_owned(),
                content_hash: hash,
                size_bytes: size,
                peaks,
            })
        }
        "proxy" => {
            if !asset.has_video {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "proxy requested for audio-only asset",
                ));
            }
            let target = derived_target(&root, &asset.asset_id, "proxy.mp4")?;
            if !target.is_file() {
                let dir = creative_dir(&root, Some("derived"))?;
                let temp = dir.join(format!(
                    ".proxy-{}-{}.mp4",
                    std::process::id(),
                    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                let args = vec![
                    "-hide_banner".to_string(),
                    "-loglevel".to_string(),
                    "error".to_string(),
                    "-nostdin".to_string(),
                    "-threads".to_string(),
                    "2".to_string(),
                    "-i".to_string(),
                    input.to_string_lossy().into_owned(),
                    "-vf".to_string(),
                    "scale='min(640,iw)':-2".to_string(),
                    "-c:v".to_string(),
                    "libx264".to_string(),
                    "-preset".to_string(),
                    "ultrafast".to_string(),
                    "-crf".to_string(),
                    "30".to_string(),
                    "-pix_fmt".to_string(),
                    "yuv420p".to_string(),
                    "-c:a".to_string(),
                    "aac".to_string(),
                    "-b:a".to_string(),
                    "96k".to_string(),
                    "-movflags".to_string(),
                    "+faststart".to_string(),
                    "-threads".to_string(),
                    "2".to_string(),
                    "-y".to_string(),
                    temp.to_string_lossy().into_owned(),
                ];
                let out = run_bounded(
                    "ffmpeg",
                    &args,
                    Duration::from_millis(120_000),
                    MAX_CAPTURE_BYTES,
                )?;
                if !out.success {
                    let _ = fs::remove_file(&temp);
                    return Err(CreativeError::new(
                        "TOOL_ERROR",
                        format!("ffmpeg proxy failed: {}", stderr_excerpt(&out.stderr)),
                    ));
                }
                if !temp.is_file() {
                    return Err(CreativeError::new("TOOL_ERROR", "ffmpeg proxy produced no file"));
                }
                if target.is_file() {
                    let _ = fs::remove_file(&target);
                }
                fs::rename(&temp, &target)
                    .map_err(|e| CreativeError::new("IO_ERROR", format!("publish proxy: {e}")))?;
            }
            let md = fs::symlink_metadata(&target)
                .map_err(|e| CreativeError::new("IO_ERROR", format!("stat proxy: {e}")))?;
            if md.len() == 0 {
                return Err(CreativeError::new("TOOL_ERROR", "proxy is empty"));
            }
            Ok(MediaDerived {
                asset_id: asset.asset_id,
                kind: "proxy".into(),
                path: target.to_string_lossy().into_owned(),
                rel_path: target
                    .strip_prefix(&root)
                    .unwrap_or(&target)
                    .to_string_lossy()
                    .into_owned(),
                content_hash: blake3_file_hex(&target)?,
                size_bytes: md.len(),
                peaks: Vec::new(),
            })
        }
        _ => Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "unknown derived media kind (expected thumbnail|waveform|proxy)",
        )),
    }
}

// ============================================================================
// Project CRUD and deterministic edit operations
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectSummary {
    pub project_id: String,
    pub name: String,
    pub snapshot_hash: String,
    pub seq: u64,
    pub updated_epoch_ms: u64,
    pub duration_ms: u64,
    pub track_count: u32,
    pub clip_count: u32,
}

pub fn create_project(
    workspace_root: &Path,
    name: &str,
    canvas_width: u32,
    canvas_height: u32,
    fps_num: u32,
    fps_den: u32,
    sample_rate: u32,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_ledger(&root)?;
    validate_required_name(name, "name")?;
    let ts = timestamp_ms()?;
    let mut chosen: Option<String> = None;
    for attempt in 0u64..16 {
        let seed = format!(
            "{name}:{ts}:{}:{}:{attempt}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let hex = blake3_hex(seed.as_bytes());
        let id = format!("proj-{}", &hex[..12]);
        if !ledger.projects.contains_key(&id) {
            chosen = Some(id);
            break;
        }
    }
    let project_id = chosen.ok_or_else(|| CreativeError::new("IO_ERROR", "unable to allocate project id"))?;
    let manifest = ProjectManifest {
        format_version: PROJECT_FORMAT_VERSION,
        project_id,
        name: name.to_string(),
        created_epoch_ms: ts,
        updated_epoch_ms: ts,
        canvas_width,
        canvas_height,
        fps_num,
        fps_den,
        sample_rate,
        tracks: Vec::new(),
        markers: Vec::new(),
        captions: Vec::new(),
    };
    manifest.validate()?;
    commit_project_snapshot(&root, &manifest)
}

pub fn save_project(
    workspace_root: &Path,
    manifest: &ProjectManifest,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    let mut manifest = manifest.clone();
    manifest.validate()?;
    validate_project_assets(&manifest, &root)?;
    let ts = timestamp_ms()?;
    let next_updated = ts.max(manifest.updated_epoch_ms.saturating_add(1));
    manifest.updated_epoch_ms = next_updated.max(manifest.created_epoch_ms);
    manifest.validate()?;
    commit_project_snapshot(&root, &manifest)
}

pub fn load_project(
    workspace_root: &Path,
    project_id: &str,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    load_project_snapshot(&root, project_id)
}

pub fn list_projects(workspace_root: &Path) -> Result<Vec<ProjectSummary>, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_ledger(&root)?;
    let mut out = Vec::with_capacity(ledger.projects.len());
    for project_id in ledger.projects.keys() {
        let (manifest, hash, seq) = load_project_snapshot(&root, project_id)?;
        out.push(ProjectSummary {
            project_id: manifest.project_id.clone(),
            name: manifest.name.clone(),
            snapshot_hash: hash,
            seq,
            updated_epoch_ms: manifest.updated_epoch_ms,
            duration_ms: manifest.duration_ms(),
            track_count: manifest.tracks.len() as u32,
            clip_count: manifest.tracks.iter().map(|t| t.clips.len() as u32).sum(),
        });
    }
    Ok(out)
}

fn check_allowed(
    fields: &[(String, Json)],
    allowed: &[&str],
    ctx: &str,
) -> Result<(), CreativeError> {
    for (k, _) in fields {
        if !allowed.contains(&k.as_str()) {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("{ctx}: unknown field `{k}`"),
            ));
        }
    }
    Ok(())
}

fn opt_field<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn opt_str<'a>(
    fields: &'a [(String, Json)],
    key: &str,
    ctx: &str,
) -> Result<Option<&'a str>, CreativeError> {
    match opt_field(fields, key) {
        None => Ok(None),
        Some(v) => Ok(Some(j_str(v, &format!("{ctx}.{key}"))?)),
    }
}

fn opt_u32(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> Result<Option<u32>, CreativeError> {
    match opt_field(fields, key) {
        None => Ok(None),
        Some(v) => Ok(Some(j_u32(v, &format!("{ctx}.{key}"))?)),
    }
}

fn opt_bool(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> Result<Option<bool>, CreativeError> {
    match opt_field(fields, key) {
        None => Ok(None),
        Some(v) => Ok(Some(j_bool(v, &format!("{ctx}.{key}"))?)),
    }
}

fn next_numbered_id<'a>(
    existing: impl Iterator<Item = &'a str>,
    prefix: &str,
) -> Result<String, CreativeError> {
    let mut max = 0u64;
    for id_str in existing {
        if let Some(rest) = id_str.strip_prefix(prefix)
            && let Ok(n) = rest.parse::<u64>()
            && n > max
        {
            max = n;
        }
    }
    let next = max.checked_add(1).ok_or_else(|| CreativeError::new("LIMIT_EXCEEDED", "id space exhausted"))?;
    Ok(format!("{prefix}{next:04}"))
}

fn sort_track_clips(track: &mut Track) {
    track.clips.sort_by(|a, b| {
        a.timeline_start_ms
            .cmp(&b.timeline_start_ms)
            .then_with(|| a.clip_id.cmp(&b.clip_id))
    });
}

fn find_track_index(project: &ProjectManifest, track_id: &str) -> Result<usize, CreativeError> {
    project
        .tracks
        .iter()
        .position(|t| t.track_id == track_id)
        .ok_or_else(|| CreativeError::new("NOT_FOUND", format!("unknown track `{track_id}`")))
}

fn find_clip_indices(
    project: &ProjectManifest,
    clip_id: &str,
) -> Result<(usize, usize), CreativeError> {
    for (ti, track) in project.tracks.iter().enumerate() {
        if let Some(ci) = track.clips.iter().position(|c| c.clip_id == clip_id) {
            return Ok((ti, ci));
        }
    }
    Err(CreativeError::new(
        "NOT_FOUND",
        format!("unknown clip `{clip_id}`"),
    ))
}

pub fn apply_project_edit(
    workspace_root: &Path,
    project_id: &str,
    op_json: &str,
) -> Result<(ProjectManifest, String, u64), CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let (mut project, _hash, _seq) = load_project_snapshot(&root, project_id)?;
    let parsed = parse_json(op_json)?;
    let fields = json_obj(&parsed, "edit")?;
    let op = j_str(
        field(fields, "op", "edit")?,
        "edit.op",
    )?
    .to_owned();
    validate_required_name(&op, "edit.op")?;
    match op.as_str() {
        "add_track" => {
            check_allowed(fields, &["op", "kind", "name"], "edit")?;
            let kind = TrackKind::parse(j_str(field(fields, "kind", "edit")?, "edit.kind")?)?;
            let name = j_str(field(fields, "name", "edit")?, "edit.name")?.to_owned();
            validate_required_name(&name, "edit.name")?;
            if project.tracks.len() >= MAX_TRACKS {
                return Err(CreativeError::new(
                    "LIMIT_EXCEEDED",
                    format!("track limit reached ({MAX_TRACKS})"),
                ));
            }
            let track_id = next_numbered_id(
                project
                    .tracks
                    .iter()
                    .map(|t| t.track_id.as_str()),
                "trk-",
            )?;
            project.tracks.push(Track {
                track_id,
                kind,
                name,
                muted: false,
                locked: false,
                clips: Vec::new(),
            });
        }
        "remove_track" => {
            check_allowed(fields, &["op", "track_id"], "edit")?;
            let track_id = j_str(field(fields, "track_id", "edit")?, "edit.track_id")?;
            let ti = find_track_index(&project, track_id)?;
            if !project.tracks[ti].clips.is_empty() {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "cannot remove a track that still contains clips",
                ));
            }
            project.tracks.remove(ti);
        }
        "rename_track" => {
            check_allowed(fields, &["op", "track_id", "name"], "edit")?;
            let track_id = j_str(field(fields, "track_id", "edit")?, "edit.track_id")?;
            let name = j_str(field(fields, "name", "edit")?, "edit.name")?.to_owned();
            validate_required_name(&name, "edit.name")?;
            let ti = find_track_index(&project, track_id)?;
            project.tracks[ti].name = name;
        }
        "set_track_muted" => {
            check_allowed(fields, &["op", "track_id", "muted"], "edit")?;
            let track_id = j_str(field(fields, "track_id", "edit")?, "edit.track_id")?;
            let muted = j_bool(field(fields, "muted", "edit")?, "edit.muted")?;
            let ti = find_track_index(&project, track_id)?;
            project.tracks[ti].muted = muted;
        }
        "set_track_locked" => {
            check_allowed(fields, &["op", "track_id", "locked"], "edit")?;
            let track_id = j_str(field(fields, "track_id", "edit")?, "edit.track_id")?;
            let locked = j_bool(field(fields, "locked", "edit")?, "edit.locked")?;
            let ti = find_track_index(&project, track_id)?;
            project.tracks[ti].locked = locked;
        }
        "add_clip" => {
            check_allowed(
                fields,
                &[
                    "op",
                    "track_id",
                    "asset_id",
                    "timeline_start_ms",
                    "source_in_ms",
                    "source_out_ms",
                    "label",
                    "fade_in_ms",
                    "fade_out_ms",
                    "opacity_pct",
                    "volume_pct",
                    "filter",
                    "brightness",
                    "contrast",
                    "saturation",
                    "gamma_pct",
                    "hue_deg",
                    "temperature",
                    "eq_low_db",
                    "eq_mid_db",
                    "eq_high_db",
                    "compressor",
                    "transition",
                    "transition_ms",
                ],
                "edit",
            )?;
            let track_id = j_str(field(fields, "track_id", "edit")?, "edit.track_id")?.to_owned();
            let asset_id = j_str(field(fields, "asset_id", "edit")?, "edit.asset_id")?.to_owned();
            let ti = find_track_index(&project, &track_id)?;
            if project.tracks[ti].locked {
                return Err(CreativeError::new(
                    "POLICY_BLOCKED",
                    "track is locked",
                ));
            }
            let asset = load_asset_meta(&root, &asset_id)?;
            let start = j_u64(
                field(fields, "timeline_start_ms", "edit")?,
                "edit.timeline_start_ms",
            )?;
            let source_in = j_u64(field(fields, "source_in_ms", "edit")?, "edit.source_in_ms")?;
            let source_out = j_u64(field(fields, "source_out_ms", "edit")?, "edit.source_out_ms")?;
            let label = match opt_str(fields, "label", "edit")? {
                Some(l) => l.to_owned(),
                None => asset.original_name.chars().take(MAX_NAME_BYTES).collect(),
            };
            let filter = match opt_str(fields, "filter", "edit")? {
                Some(f) => ClipFilter::parse(f)?,
                None => ClipFilter::None,
            };
            let clip = Clip {
                clip_id: next_numbered_id(
                    project
                        .tracks
                        .iter()
                        .flat_map(|t| t.clips.iter().map(|c| c.clip_id.as_str())),
                    "clip-",
                )?,
                asset_id,
                label,
                timeline_start_ms: start,
                source_in_ms: source_in,
                source_out_ms: source_out,
                fade_in_ms: opt_u32(fields, "fade_in_ms", "edit")?.unwrap_or(0),
                fade_out_ms: opt_u32(fields, "fade_out_ms", "edit")?.unwrap_or(0),
                opacity_pct: opt_u32(fields, "opacity_pct", "edit")?.unwrap_or(100),
                volume_pct: opt_u32(fields, "volume_pct", "edit")?.unwrap_or(100),
                filter,
                brightness: opt_i32(fields, "brightness", "edit")?.unwrap_or(0),
                contrast: opt_u32(fields, "contrast", "edit")?.unwrap_or(100),
                saturation: opt_u32(fields, "saturation", "edit")?.unwrap_or(100),
                gamma_pct: opt_u32(fields, "gamma_pct", "edit")?.unwrap_or(100),
                hue_deg: opt_i32(fields, "hue_deg", "edit")?.unwrap_or(0),
                temperature: opt_i32(fields, "temperature", "edit")?.unwrap_or(0),
                eq_low_db: opt_i32(fields, "eq_low_db", "edit")?.unwrap_or(0),
                eq_mid_db: opt_i32(fields, "eq_mid_db", "edit")?.unwrap_or(0),
                eq_high_db: opt_i32(fields, "eq_high_db", "edit")?.unwrap_or(0),
                compressor: opt_bool(fields, "compressor", "edit")?.unwrap_or(false),
                transition: match opt_str(fields, "transition", "edit")? {
                    Some(v) => ClipTransition::parse(v)?,
                    None => ClipTransition::None,
                },
                transition_ms: opt_u32(fields, "transition_ms", "edit")?.unwrap_or(0),
            };
            clip.validate(project.tracks[ti].kind, "edit.add_clip")?;
            project.tracks[ti].clips.push(clip);
            sort_track_clips(&mut project.tracks[ti]);
        }
        "trim_clip" => {
            check_allowed(
                fields,
                &["op", "clip_id", "source_in_ms", "source_out_ms", "timeline_start_ms"],
                "edit",
            )?;
            let clip_id = j_str(field(fields, "clip_id", "edit")?, "edit.clip_id")?;
            let source_in = j_u64(field(fields, "source_in_ms", "edit")?, "edit.source_in_ms")?;
            let source_out = j_u64(field(fields, "source_out_ms", "edit")?, "edit.source_out_ms")?;
            let new_start = match opt_field(fields, "timeline_start_ms") {
                Some(v) => Some(j_u64(v, "edit.timeline_start_ms")?),
                None => None,
            };
            let (ti, ci) = find_clip_indices(&project, clip_id)?;
            if project.tracks[ti].locked {
                return Err(CreativeError::new("POLICY_BLOCKED", "track is locked"));
            }
            let kind = project.tracks[ti].kind;
            {
                let clip = &mut project.tracks[ti].clips[ci];
                clip.source_in_ms = source_in;
                clip.source_out_ms = source_out;
                if let Some(start) = new_start {
                    clip.timeline_start_ms = start;
                }
                let dur = clip.source_duration_ms();
                if u64::from(clip.fade_in_ms) > dur {
                    clip.fade_in_ms = dur.min(u64::from(u32::MAX)) as u32;
                }
                if u64::from(clip.fade_out_ms) > dur {
                    clip.fade_out_ms = dur.min(u64::from(u32::MAX)) as u32;
                }
                if u64::from(clip.fade_in_ms) + u64::from(clip.fade_out_ms) > dur {
                    clip.fade_out_ms = 0;
                    clip.fade_in_ms = dur.min(u64::from(clip.fade_in_ms)) as u32;
                }
                clip.validate(kind, "edit.trim_clip")?;
            }
            sort_track_clips(&mut project.tracks[ti]);
        }
        "move_clip" => {
            check_allowed(
                fields,
                &["op", "clip_id", "timeline_start_ms", "track_id"],
                "edit",
            )?;
            let clip_id = j_str(field(fields, "clip_id", "edit")?, "edit.clip_id")?.to_owned();
            let new_start = j_u64(
                field(fields, "timeline_start_ms", "edit")?,
                "edit.timeline_start_ms",
            )?;
            let (src_ti, ci) = find_clip_indices(&project, &clip_id)?;
            let dst_ti = match opt_str(fields, "track_id", "edit")? {
                Some(t) if t != project.tracks[src_ti].track_id => find_track_index(&project, t)?,
                _ => src_ti,
            };
            if project.tracks[src_ti].locked || project.tracks[dst_ti].locked {
                return Err(CreativeError::new("POLICY_BLOCKED", "track is locked"));
            }
            let mut clip = project.tracks[src_ti].clips[ci].clone();
            clip.timeline_start_ms = new_start;
            if dst_ti != src_ti {
                if project.tracks[dst_ti].kind == TrackKind::Audio && clip.filter != ClipFilter::None {
                    return Err(CreativeError::new(
                        "INVALID_ARGUMENT",
                        "cannot move a filtered video clip onto an audio track",
                    ));
                }
                project.tracks[src_ti].clips.remove(ci);
                project.tracks[dst_ti].clips.push(clip);
                sort_track_clips(&mut project.tracks[dst_ti]);
            } else {
                project.tracks[src_ti].clips[ci] = clip;
                sort_track_clips(&mut project.tracks[src_ti]);
            }
        }
        "split_clip" => {
            check_allowed(fields, &["op", "clip_id", "at_ms"], "edit")?;
            let clip_id = j_str(field(fields, "clip_id", "edit")?, "edit.clip_id")?.to_owned();
            let at_ms = j_u64(field(fields, "at_ms", "edit")?, "edit.at_ms")?;
            let (ti, ci) = find_clip_indices(&project, &clip_id)?;
            if project.tracks[ti].locked {
                return Err(CreativeError::new("POLICY_BLOCKED", "track is locked"));
            }
            let original = project.tracks[ti].clips[ci].clone();
            let end_ms = original.timeline_end_ms();
            if at_ms <= original.timeline_start_ms || at_ms >= end_ms {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    "split point must lie strictly inside the clip",
                ));
            }
            let left_ms = at_ms - original.timeline_start_ms;
            let right_ms = end_ms - at_ms;
            if left_ms < MIN_CLIP_MS || right_ms < MIN_CLIP_MS {
                return Err(CreativeError::new(
                    "INVALID_ARGUMENT",
                    format!("both split halves must be at least {MIN_CLIP_MS} ms"),
                ));
            }
            let split_source = original.source_in_ms + left_ms;
            let new_clip_id = {
                let ids: Vec<&str> = project
                    .tracks
                    .iter()
                    .flat_map(|t| t.clips.iter().map(|c| c.clip_id.as_str()))
                    .collect();
                next_numbered_id(ids.into_iter(), "clip-")?
            };
            let kind = project.tracks[ti].kind;
            let mut left = original.clone();
            left.source_out_ms = split_source;
            left.fade_out_ms = 0;
            if u64::from(left.fade_in_ms) > left_ms {
                left.fade_in_ms = left_ms as u32;
            }
            left.validate(kind, "edit.split_clip.left")?;
            let mut right = original;
            right.clip_id = new_clip_id;
            right.timeline_start_ms = at_ms;
            right.source_in_ms = split_source;
            right.fade_in_ms = 0;
            if u64::from(right.fade_out_ms) > right_ms {
                right.fade_out_ms = right_ms as u32;
            }
            right.validate(kind, "edit.split_clip.right")?;
            project.tracks[ti].clips[ci] = left;
            project.tracks[ti].clips.push(right);
            sort_track_clips(&mut project.tracks[ti]);
        }
        "delete_clip" => {
            check_allowed(fields, &["op", "clip_id", "ripple"], "edit")?;
            let clip_id = j_str(field(fields, "clip_id", "edit")?, "edit.clip_id")?.to_owned();
            let ripple = opt_bool(fields, "ripple", "edit")?.unwrap_or(false);
            let (ti, ci) = find_clip_indices(&project, &clip_id)?;
            if project.tracks[ti].locked {
                return Err(CreativeError::new("POLICY_BLOCKED", "track is locked"));
            }
            let removed = project.tracks[ti].clips.remove(ci);
            if ripple {
                let dur = removed.source_duration_ms();
                let end = removed.timeline_end_ms();
                for clip in &mut project.tracks[ti].clips {
                    if clip.timeline_start_ms >= end {
                        clip.timeline_start_ms = clip
                            .timeline_start_ms
                            .checked_sub(dur)
                            .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", "ripple underflow"))?;
                    }
                }
            }
            sort_track_clips(&mut project.tracks[ti]);
        }
        "set_clip" => {
            check_allowed(
                fields,
                &[
                    "op",
                    "clip_id",
                    "label",
                    "fade_in_ms",
                    "fade_out_ms",
                    "opacity_pct",
                    "volume_pct",
                    "filter",
                    "brightness",
                    "contrast",
                    "saturation",
                    "gamma_pct",
                    "hue_deg",
                    "temperature",
                    "eq_low_db",
                    "eq_mid_db",
                    "eq_high_db",
                    "compressor",
                    "transition",
                    "transition_ms",
                ],
                "edit",
            )?;
            let clip_id = j_str(field(fields, "clip_id", "edit")?, "edit.clip_id")?.to_owned();
            let (ti, ci) = find_clip_indices(&project, &clip_id)?;
            if project.tracks[ti].locked {
                return Err(CreativeError::new("POLICY_BLOCKED", "track is locked"));
            }
            let kind = project.tracks[ti].kind;
            let clip = &mut project.tracks[ti].clips[ci];
            if let Some(label) = opt_str(fields, "label", "edit")? {
                clip.label = label.to_owned();
            }
            if let Some(v) = opt_u32(fields, "fade_in_ms", "edit")? {
                clip.fade_in_ms = v;
            }
            if let Some(v) = opt_u32(fields, "fade_out_ms", "edit")? {
                clip.fade_out_ms = v;
            }
            if let Some(v) = opt_u32(fields, "opacity_pct", "edit")? {
                clip.opacity_pct = v;
            }
            if let Some(v) = opt_u32(fields, "volume_pct", "edit")? {
                clip.volume_pct = v;
            }
            if let Some(f) = opt_str(fields, "filter", "edit")? {
                clip.filter = ClipFilter::parse(f)?;
            }
            if let Some(v) = opt_i32(fields, "brightness", "edit")? {
                clip.brightness = v;
            }
            if let Some(v) = opt_u32(fields, "contrast", "edit")? {
                clip.contrast = v;
            }
            if let Some(v) = opt_u32(fields, "saturation", "edit")? {
                clip.saturation = v;
            }
            if let Some(v) = opt_u32(fields, "gamma_pct", "edit")? {
                clip.gamma_pct = v;
            }
            if let Some(v) = opt_i32(fields, "hue_deg", "edit")? {
                clip.hue_deg = v;
            }
            if let Some(v) = opt_i32(fields, "temperature", "edit")? {
                clip.temperature = v;
            }
            if let Some(v) = opt_i32(fields, "eq_low_db", "edit")? {
                clip.eq_low_db = v;
            }
            if let Some(v) = opt_i32(fields, "eq_mid_db", "edit")? {
                clip.eq_mid_db = v;
            }
            if let Some(v) = opt_i32(fields, "eq_high_db", "edit")? {
                clip.eq_high_db = v;
            }
            if let Some(v) = opt_bool(fields, "compressor", "edit")? {
                clip.compressor = v;
            }
            if let Some(v) = opt_str(fields, "transition", "edit")? {
                clip.transition = ClipTransition::parse(v)?;
            }
            if let Some(v) = opt_u32(fields, "transition_ms", "edit")? {
                clip.transition_ms = v;
            }
            clip.validate(kind, "edit.set_clip")?;
        }
        "rename_project" => {
            check_allowed(fields, &["op", "name"], "edit")?;
            let name = j_str(field(fields, "name", "edit")?, "edit.name")?.to_owned();
            validate_required_name(&name, "edit.name")?;
            project.name = name;
        }
        "add_marker" => {
            check_allowed(fields, &["op", "time_ms", "label"], "edit")?;
            let time_ms = j_u64(field(fields, "time_ms", "edit")?, "edit.time_ms")?;
            let label = j_str(field(fields, "label", "edit")?, "edit.label")?.to_owned();
            validate_required_name(&label, "edit.label")?;
            if project.markers.len() >= MAX_MARKERS {
                return Err(CreativeError::new("LIMIT_EXCEEDED", "marker limit reached"));
            }
            project.markers.push(Marker { time_ms, label });
            project.markers.sort_by_key(|m| m.time_ms);
        }
        "remove_marker" => {
            check_allowed(fields, &["op", "time_ms", "label"], "edit")?;
            let time_ms = j_u64(field(fields, "time_ms", "edit")?, "edit.time_ms")?;
            let label = opt_str(fields, "label", "edit")?;
            let before = project.markers.len();
            project.markers.retain(|m| {
                !(m.time_ms == time_ms && label.is_none_or(|l| l == m.label))
            });
            if project.markers.len() == before {
                return Err(CreativeError::new("NOT_FOUND", "marker not found"));
            }
        }
        "add_caption" => {
            check_allowed(
                fields,
                &["op", "caption_id", "start_ms", "end_ms", "text"],
                "edit",
            )?;
            let start_ms = j_u64(field(fields, "start_ms", "edit")?, "edit.start_ms")?;
            let end_ms = j_u64(field(fields, "end_ms", "edit")?, "edit.end_ms")?;
            let text = j_str(field(fields, "text", "edit")?, "edit.text")?.to_owned();
            if project.captions.len() >= 512 {
                return Err(CreativeError::new("LIMIT_EXCEEDED", "caption limit reached (512)"));
            }
            let caption_id = match opt_str(fields, "caption_id", "edit")? {
                Some(v) => v.to_owned(),
                None => next_numbered_id(
                    project.captions.iter().map(|c| c.caption_id.as_str()),
                    "cap-",
                )?,
            };
            let caption = Caption { caption_id, start_ms, end_ms, text };
            // Validate in-place ordering without mutating on failure.
            let mut probe = project.clone();
            probe.captions.push(caption.clone());
            probe.captions.sort_by_key(|c| c.start_ms);
            probe.validate()?;
            project.captions = probe.captions;
        }
        "set_caption" => {
            check_allowed(
                fields,
                &["op", "caption_id", "start_ms", "end_ms", "text"],
                "edit",
            )?;
            let caption_id = j_str(field(fields, "caption_id", "edit")?, "edit.caption_id")?;
            let idx = project
                .captions
                .iter()
                .position(|c| c.caption_id == caption_id)
                .ok_or_else(|| CreativeError::new("NOT_FOUND", format!("unknown caption `{caption_id}`")))?;
            let mut probe = project.clone();
            if let Some(v) = opt_field(fields, "start_ms") {
                probe.captions[idx].start_ms = j_u64(v, "edit.start_ms")?;
            }
            if let Some(v) = opt_field(fields, "end_ms") {
                probe.captions[idx].end_ms = j_u64(v, "edit.end_ms")?;
            }
            if let Some(v) = opt_str(fields, "text", "edit")? {
                probe.captions[idx].text = v.to_owned();
            }
            probe.captions.sort_by_key(|c| c.start_ms);
            probe.validate()?;
            project.captions = probe.captions;
        }
        "remove_caption" => {
            check_allowed(fields, &["op", "caption_id"], "edit")?;
            let caption_id = j_str(field(fields, "caption_id", "edit")?, "edit.caption_id")?;
            let before = project.captions.len();
            project.captions.retain(|c| c.caption_id != caption_id);
            if project.captions.len() == before {
                return Err(CreativeError::new("NOT_FOUND", format!("unknown caption `{caption_id}`")));
            }
        }
        other => {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("unknown creative project edit op `{other}`"),
            ));
        }
    }
    project.validate()?;
    validate_project_assets(&project, &root)?;
    let ts = timestamp_ms()?;
    project.updated_epoch_ms = ts
        .max(project.updated_epoch_ms.saturating_add(1))
        .max(project.created_epoch_ms);
    project.validate()?;
    commit_project_snapshot(&root, &project)
}

// ============================================================================
// Image transforms (ImageMagick)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageResult {
    pub output_path: String,
    pub rel_path: String,
    pub content_hash: String,
    pub size_bytes: u64,
    pub effect: String,
}

pub(crate) fn validate_output_filename(
    name: &str,
    allowed_exts: &[&str],
    ctx: &str,
) -> Result<String, CreativeError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with('.')
        || name.chars().any(|c| c.is_control())
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx}: unsafe output filename"),
        ));
    }
    let path = Path::new(name);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", format!("{ctx}: missing file extension")))?;
    if !allowed_exts.contains(&ext.as_str()) {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx}: extension `.`{ext} not allowed"),
        ));
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", format!("{ctx}: empty filename stem")))?;
    if stem.len() > 100
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("{ctx}: filename stem may contain only ASCII letters, digits, `_`, `-`, `.`"),
        ));
    }
    Ok(name.to_string())
}

fn validate_regular_source(path: &Path, allowed_exts: &[&str], max_bytes: u64) -> Result<(PathBuf, String), CreativeError> {
    let text = path.to_string_lossy();
    if path_denylisted(&text) {
        return Err(CreativeError::new(
            "POLICY_BLOCKED",
            "source path is denylisted (secret/credential path)",
        ));
    }
    // Reject symlinks at the caller-provided path before resolution.
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "symlink sources are rejected",
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| CreativeError::new("INVALID_ARGUMENT", format!("invalid source path: {e}")))?;
    let md = fs::symlink_metadata(&canonical)
        .map_err(|e| CreativeError::new("INVALID_ARGUMENT", format!("stat source: {e}")))?;
    if !md.file_type().is_file() || md.file_type().is_symlink() {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "source must be a regular file",
        ));
    }
    if md.len() == 0 || md.len() > max_bytes {
        return Err(CreativeError::new(
            "LIMIT_EXCEEDED",
            format!("source file must be between 1 byte and {max_bytes} bytes"),
        ));
    }
    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| CreativeError::new("INVALID_ARGUMENT", "source has no extension"))?;
    if !allowed_exts.contains(&ext.as_str()) {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("source extension `.`{ext} not allowed"),
        ));
    }
    Ok((canonical, ext))
}

pub fn apply_image_effect(
    workspace_root: &Path,
    source_path: &Path,
    output_name: &str,
    effect: &str,
    target_width: Option<u32>,
    target_height: Option<u32>,
) -> Result<ImageResult, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    let output_name = validate_output_filename(
        output_name,
        &["png", "jpg", "jpeg", "webp", "avif", "tiff"],
        "output_name",
    )?;
    let (source, _source_ext) = validate_regular_source(
        source_path,
        &["png", "jpg", "jpeg", "webp", "avif", "tiff", "bmp", "gif"],
        256 * 1024 * 1024,
    )?;
    let mut args: Vec<String> = vec![source.to_string_lossy().into_owned()];
    match effect {
        "none" => {}
        "grayscale" => args.extend(["-colorspace".into(), "Gray".into()]),
        "sepia" => args.extend(["-sepia-tone".into(), "80%".into()]),
        "invert" => args.push("-negate".into()),
        "auto_level" => args.push("-auto-level".into()),
        "blur" => args.extend(["-blur".into(), "0x4".into()]),
        "sharpen" => args.extend(["-sharpen".into(), "0x1".into()]),
        "rotate_90" => args.extend(["-rotate".into(), "90".into()]),
        "rotate_180" => args.extend(["-rotate".into(), "180".into()]),
        "rotate_270" => args.extend(["-rotate".into(), "270".into()]),
        "flip_h" => args.push("-flop".into()),
        "flip_v" => args.push("-flip".into()),
        other => {
            return Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("unknown image effect `{other}`"),
            ));
        }
    }
    if let Some(w) = target_width
        && !(16..=8192).contains(&w)
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "target_width must be in 16..=8192",
        ));
    }
    if let Some(h) = target_height
        && !(16..=8192).contains(&h)
    {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "target_height must be in 16..=8192",
        ));
    }
    match (target_width, target_height) {
        (Some(w), Some(h)) => args.extend(["-resize".into(), format!("{w}x{h}")]),
        (Some(w), None) => args.extend(["-resize".into(), format!("{w}x")]),
        (None, Some(h)) => args.extend(["-resize".into(), format!("x{h}")]),
        (None, None) => {}
    }
    let images_dir = creative_dir(&root, Some("images"))?;
    let ext = Path::new(&output_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("png");
    let temp = images_dir.join(format!(
        ".img-{}-{}.{ext}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    args.push(temp.to_string_lossy().into_owned());
    let out = run_bounded(
        "convert",
        &args,
        Duration::from_millis(30_000),
        MAX_CAPTURE_BYTES,
    )?;
    if !out.success {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new(
            "TOOL_ERROR",
            format!("ImageMagick convert failed: {}", stderr_excerpt(&out.stderr)),
        ));
    }
    let md = match fs::symlink_metadata(&temp) {
        Ok(md) => md,
        Err(e) => return Err(CreativeError::new("TOOL_ERROR", format!("image output missing: {e}"))),
    };
    if !md.file_type().is_file() || md.len() == 0 || md.len() > 1024 * 1024 * 1024 {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("TOOL_ERROR", "image output invalid or empty"));
    }
    let target = images_dir.join(&output_name);
    if let Ok(existing) = fs::symlink_metadata(&target)
        && (!existing.file_type().is_file() || existing.file_type().is_symlink())
    {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "existing image output path is not a regular file",
        ));
    }
    if let Err(e) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("IO_ERROR", format!("publish image output: {e}")));
    }
    let content_hash = blake3_file_hex(&target)?;
    let size_bytes = fs::symlink_metadata(&target)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("stat image output: {e}")))?
        .len();
    Ok(ImageResult {
        output_path: target.to_string_lossy().into_owned(),
        rel_path: target
            .strip_prefix(&root)
            .unwrap_or(&target)
            .to_string_lossy()
            .into_owned(),
        content_hash,
        size_bytes,
        effect: effect.to_string(),
    })
}

// ============================================================================
// Audio processing (FFmpeg audio suite)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AudioProcessParams {
    pub trim_start_ms: u64,
    pub trim_end_ms: Option<u64>,
    pub fade_in_ms: u32,
    pub fade_out_ms: u32,
    pub normalize: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioResult {
    pub output_path: String,
    pub rel_path: String,
    pub content_hash: String,
    pub size_bytes: u64,
    pub duration_ms: u64,
}

fn secs3(ms: u64) -> String {
    format!("{:.3}", ms as f64 / 1000.0)
}

pub fn process_audio(
    workspace_root: &Path,
    asset_id: &str,
    output_name: &str,
    params: &AudioProcessParams,
) -> Result<AudioResult, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    let output_name = validate_output_filename(output_name, &["wav", "flac", "mp3"], "output_name")?;
    let asset = load_asset_meta(&root, asset_id)?;
    if !asset.has_audio {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "audio processing requires an asset with an audio stream",
        ));
    }
    let input = media_blob_path(&root, &asset)?;
    if !input.is_file() {
        return Err(CreativeError::new("INTEGRITY_ERROR", "media blob missing"));
    }
    let trim_end = params.trim_end_ms.unwrap_or(asset.duration_ms);
    if params.trim_start_ms >= trim_end || trim_end > asset.duration_ms {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "trim range must satisfy start < end <= asset duration",
        ));
    }
    let duration_ms = trim_end - params.trim_start_ms;
    if duration_ms < MIN_CLIP_MS {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            format!("trimmed audio must be at least {MIN_CLIP_MS} ms"),
        ));
    }
    if u64::from(params.fade_in_ms) + u64::from(params.fade_out_ms) > duration_ms {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "fade_in_ms + fade_out_ms exceeds processed audio duration",
        ));
    }
    let mut chain = format!(
        "atrim=start={}:end={},asetpts=PTS-STARTPTS",
        secs3(params.trim_start_ms),
        secs3(trim_end)
    );
    if params.fade_in_ms > 0 {
        chain.push_str(&format!(
            ",afade=t=in:st=0:d={}",
            secs3(u64::from(params.fade_in_ms))
        ));
    }
    if params.fade_out_ms > 0 {
        let start_ms = duration_ms - u64::from(params.fade_out_ms);
        chain.push_str(&format!(
            ",afade=t=out:st={}:d={}",
            secs3(start_ms),
            secs3(u64::from(params.fade_out_ms))
        ));
    }
    if params.normalize {
        chain.push_str(",loudnorm=I=-16:TP=-1.5:LRA=11");
    }
    let audio_dir = creative_dir(&root, Some("audio"))?;
    let ext = Path::new(&output_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("wav")
        .to_ascii_lowercase();
    let temp = audio_dir.join(format!(
        ".audio-{}-{}.{ext}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-nostdin".into(),
        "-threads".into(),
        "2".into(),
        "-i".into(),
        input.to_string_lossy().into_owned(),
        "-vn".into(),
        "-af".into(),
        chain,
        "-ar".into(),
        "48000".into(),
        "-ac".into(),
        "2".into(),
    ];
    if ext == "mp3" {
        args.extend(["-c:a".into(), "libmp3lame".into(), "-b:a".into(), "192k".into()]);
    }
    args.extend([
        "-threads".into(),
        "2".into(),
        "-y".into(),
        temp.to_string_lossy().into_owned(),
    ]);
    let out = run_bounded(
        "ffmpeg",
        &args,
        Duration::from_millis(RENDER_TIMEOUT_MS),
        MAX_CAPTURE_BYTES,
    )?;
    if !out.success {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new(
            "TOOL_ERROR",
            format!("ffmpeg audio process failed: {}", stderr_excerpt(&out.stderr)),
        ));
    }
    let md = match fs::symlink_metadata(&temp) {
        Ok(md) => md,
        Err(e) => return Err(CreativeError::new("TOOL_ERROR", format!("audio output missing: {e}"))),
    };
    if !md.file_type().is_file() || md.len() == 0 || md.len() > 1024 * 1024 * 1024 {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("TOOL_ERROR", "audio output invalid or empty"));
    }
    let target = audio_dir.join(&output_name);
    if let Ok(existing) = fs::symlink_metadata(&target)
        && (!existing.file_type().is_file() || existing.file_type().is_symlink())
    {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "existing audio output path is not a regular file",
        ));
    }
    if let Err(e) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("IO_ERROR", format!("publish audio output: {e}")));
    }
    let content_hash = blake3_file_hex(&target)?;
    let probed = probe_media_with_ffprobe(&target)?;
    if !probed.has_audio || probed.duration_ms == 0 {
        return Err(CreativeError::new(
            "TOOL_ERROR",
            "processed audio output failed ffprobe verification",
        ));
    }
    let size_bytes = fs::symlink_metadata(&target)
        .map_err(|e| CreativeError::new("IO_ERROR", format!("stat audio output: {e}")))?
        .len();
    Ok(AudioResult {
        output_path: target.to_string_lossy().into_owned(),
        rel_path: target
            .strip_prefix(&root)
            .unwrap_or(&target)
            .to_string_lossy()
            .into_owned(),
        content_hash,
        size_bytes,
        duration_ms: probed.duration_ms,
    })
}

// ============================================================================
// Timeline render and sealed render receipts
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderPreset {
    Preview,
    Balanced,
    High,
}

impl RenderPreset {
    pub fn parse(s: &str) -> Result<Self, CreativeError> {
        match s {
            "preview" => Ok(Self::Preview),
            "balanced" => Ok(Self::Balanced),
            "high" => Ok(Self::High),
            other => Err(CreativeError::new(
                "INVALID_ARGUMENT",
                format!("unknown render preset `{other}` (expected preview|balanced|high)"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Balanced => "balanced",
            Self::High => "high",
        }
    }

    fn x264_preset(self) -> &'static str {
        match self {
            Self::Preview => "ultrafast",
            Self::Balanced => "veryfast",
            Self::High => "medium",
        }
    }

    fn crf(self) -> &'static str {
        match self {
            Self::Preview => "30",
            Self::Balanced => "24",
            Self::High => "20",
        }
    }

    fn audio_bitrate(self) -> &'static str {
        match self {
            Self::Preview => "96k",
            Self::Balanced => "128k",
            Self::High => "192k",
        }
    }

    fn max_dimension(self) -> Option<u32> {
        match self {
            Self::Preview => Some(640),
            Self::Balanced => Some(1280),
            Self::High => None,
        }
    }
}

fn even_dim(dim: u32) -> u32 {
    let clamped = dim.clamp(MIN_CANVAS, MAX_CANVAS);
    if clamped % 2 == 0 {
        clamped
    } else {
        (clamped + 1).min(MAX_CANVAS & !1)
    }
}

fn preset_dimensions(project: &ProjectManifest, preset: RenderPreset) -> (u32, u32) {
    let w = project.canvas_width;
    let h = project.canvas_height;
    let Some(max_dim) = preset.max_dimension() else {
        return (even_dim(w), even_dim(h));
    };
    if w <= max_dim && h <= max_dim {
        return (even_dim(w), even_dim(h));
    }
    if w >= h {
        let nw = max_dim;
        let nh = ((u64::from(h) * u64::from(nw) + u64::from(w) / 2) / u64::from(w)) as u32;
        (even_dim(nw), even_dim(nh.max(MIN_CANVAS)))
    } else {
        let nh = max_dim;
        let nw = ((u64::from(w) * u64::from(nh) + u64::from(h) / 2) / u64::from(h)) as u32;
        (even_dim(nw.max(MIN_CANVAS)), even_dim(nh))
    }
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn srt_timestamp(ms: u64) -> String {
    let h = ms / 3_600_000;
    let m = (ms % 3_600_000) / 60_000;
    let s = (ms % 60_000) / 1000;
    let milli = ms % 1000;
    format!("{h:02}:{m:02}:{s:02},{milli:03}")
}

fn escape_ffmpeg_filter_value(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        if matches!(ch, '\\' | '\'' | ':' | ',' | '[' | ']' | ';') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

fn build_render_filtergraph(
    project: &ProjectManifest,
    asset_inputs: &BTreeMap<String, usize>,
    render_w: u32,
    render_h: u32,
    duration_ms: u64,
    caption_filter: Option<&str>,
) -> Result<String, CreativeError> {
    let dur = secs3(duration_ms);
    let sr = project.sample_rate;
    let fps = format!("{}/{}", project.fps_num, project.fps_den);
    let mut graph = String::new();
    graph.push_str(&format!(
        "[0:v]format=rgba,trim=duration={dur},setpts=PTS-STARTPTS[basev];"
    ));
    graph.push_str(&format!(
        "[1:a]aresample={sr},aformat=channel_layouts=stereo,atrim=duration={dur},asetpts=PTS-STARTPTS[basea];"
    ));
    let mut vcur = "basev".to_string();
    for (ti, track) in project.tracks.iter().enumerate() {
        if track.kind != TrackKind::Video || track.muted {
            continue;
        }
        for (ci, clip) in track.clips.iter().enumerate() {
            let Some(&input_idx) = asset_inputs.get(&clip.asset_id) else {
                return Err(CreativeError::new(
                    "INTEGRITY_ERROR",
                    "render input map missing asset",
                ));
            };
            let clip_dur_ms = clip.source_duration_ms();
            let tail_ms = duration_ms.saturating_sub(clip.timeline_end_ms());
            let mut chain = format!(
                "[{input_idx}:v]trim=start={}:end={},setpts=PTS-STARTPTS,scale={render_w}:{render_h}:force_original_aspect_ratio=decrease,pad={render_w}:{render_h}:(ow-iw)/2:(oh-ih)/2:color=black,fps={fps},format=rgba",
                secs3(clip.source_in_ms),
                secs3(clip.source_out_ms)
            );
            if let Some(filter) = clip.filter.ffmpeg_filter() {
                chain.push(',');
                chain.push_str(filter);
            }
            if clip.brightness != 0
                || clip.contrast != 100
                || clip.saturation != 100
                || clip.gamma_pct != 100
            {
                chain.push_str(&format!(
                    ",eq=brightness={:.3}:contrast={:.3}:saturation={:.3}:gamma={:.3}",
                    clip.brightness as f64 / 100.0,
                    clip.contrast as f64 / 100.0,
                    clip.saturation as f64 / 100.0,
                    clip.gamma_pct as f64 / 100.0
                ));
            }
            if clip.hue_deg != 0 {
                chain.push_str(&format!(",hue=h={}", clip.hue_deg));
            }
            if clip.temperature != 0 {
                let t = clip.temperature as f64 / 100.0;
                chain.push_str(&format!(
                    ",colorbalance=rs={:.3}:gs={:.3}:bs={:.3}",
                    t * 0.5,
                    t * 0.15,
                    -t * 0.5
                ));
            }
            if clip.opacity_pct < 100 {
                chain.push_str(&format!(
                    ",colorchannelmixer=aa={:.3}",
                    clip.opacity_pct as f64 / 100.0
                ));
            }
            let fade_in_ms = if clip.transition == ClipTransition::Fade {
                clip.fade_in_ms.max(clip.transition_ms)
            } else {
                clip.fade_in_ms
            };
            if fade_in_ms > 0 {
                chain.push_str(&format!(
                    ",fade=t=in:st=0:d={}:alpha=1",
                    secs3(u64::from(fade_in_ms))
                ));
            }
            if clip.fade_out_ms > 0 {
                let st_ms = clip_dur_ms - u64::from(clip.fade_out_ms);
                chain.push_str(&format!(
                    ",fade=t=out:st={}:d={}:alpha=1",
                    secs3(st_ms),
                    secs3(u64::from(clip.fade_out_ms))
                ));
            }
            if clip.timeline_start_ms > 0 {
                chain.push_str(&format!(
                    ",tpad=start_duration={}:start_mode=add:color=black@0,setpts=PTS-STARTPTS",
                    secs3(clip.timeline_start_ms)
                ));
            }
            if tail_ms > 0 {
                chain.push_str(&format!(
                    ",tpad=stop_duration={}:stop_mode=add:color=black@0",
                    secs3(tail_ms)
                ));
            }
            let clip_label = format!("vc{ti}_{ci}");
            chain.push_str(&format!("[{clip_label}];"));
            graph.push_str(&chain);
            let next = format!("vx{ti}_{ci}");
            let start_s = secs3(clip.timeline_start_ms);
            let tr_s = secs3(u64::from(clip.transition_ms));
            let (ox, oy) = if clip.transition_ms > 0 {
                match clip.transition {
                    ClipTransition::SlideLeft => (
                        format!("if(lt(t,{start_s}+{tr_s}),-w*(1-(t-{start_s})/{tr_s}),0)"),
                        "0".to_string(),
                    ),
                    ClipTransition::SlideRight => (
                        format!("if(lt(t,{start_s}+{tr_s}),w*(1-(t-{start_s})/{tr_s}),0)"),
                        "0".to_string(),
                    ),
                    ClipTransition::SlideUp => (
                        "0".to_string(),
                        format!("if(lt(t,{start_s}+{tr_s}),-h*(1-(t-{start_s})/{tr_s}),0)"),
                    ),
                    ClipTransition::SlideDown => (
                        "0".to_string(),
                        format!("if(lt(t,{start_s}+{tr_s}),h*(1-(t-{start_s})/{tr_s}),0)"),
                    ),
                    ClipTransition::None | ClipTransition::Fade => ("0".to_string(), "0".to_string()),
                }
            } else {
                ("0".to_string(), "0".to_string())
            };
            graph.push_str(&format!(
                "[{vcur}][{clip_label}]overlay=x='{ox}':y='{oy}':format=auto:eof_action=pass:shortest=0[{next}];"
            ));
            vcur = next;
        }
    }
    if let Some(filter) = caption_filter {
        graph.push_str(&format!("[{vcur}]{filter}[vout];"));
    } else {
        graph.push_str(&format!("[{vcur}]null[vout];"));
    }

    let mut audio_labels: Vec<String> = vec!["basea".to_string()];
    for (ti, track) in project.tracks.iter().enumerate() {
        if track.kind != TrackKind::Audio || track.muted {
            continue;
        }
        for (ci, clip) in track.clips.iter().enumerate() {
            let Some(&input_idx) = asset_inputs.get(&clip.asset_id) else {
                return Err(CreativeError::new(
                    "INTEGRITY_ERROR",
                    "render input map missing asset",
                ));
            };
            let clip_dur_ms = clip.source_duration_ms();
            let mut chain = format!(
                "[{input_idx}:a]atrim=start={}:end={},asetpts=PTS-STARTPTS,aresample={sr},aformat=channel_layouts=stereo,volume={:.3}",
                secs3(clip.source_in_ms),
                secs3(clip.source_out_ms),
                clip.volume_pct as f64 / 100.0
            );
            if clip.fade_in_ms > 0 {
                chain.push_str(&format!(
                    ",afade=t=in:st=0:d={}",
                    secs3(u64::from(clip.fade_in_ms))
                ));
            }
            if clip.fade_out_ms > 0 {
                let st_ms = clip_dur_ms - u64::from(clip.fade_out_ms);
                chain.push_str(&format!(
                    ",afade=t=out:st={}:d={}",
                    secs3(st_ms),
                    secs3(u64::from(clip.fade_out_ms))
                ));
            }
            if clip.eq_low_db != 0 {
                chain.push_str(&format!(",equalizer=f=100:t=q:w=1:g={}", clip.eq_low_db));
            }
            if clip.eq_mid_db != 0 {
                chain.push_str(&format!(",equalizer=f=1000:t=q:w=1:g={}", clip.eq_mid_db));
            }
            if clip.eq_high_db != 0 {
                chain.push_str(&format!(",equalizer=f=10000:t=q:w=1:g={}", clip.eq_high_db));
            }
            if clip.compressor {
                chain.push_str(",acompressor=threshold=-18dB:ratio=4:attack=5:release=80");
            }
            if clip.timeline_start_ms > 0 {
                chain.push_str(&format!(
                    ",adelay={0}|{0}",
                    clip.timeline_start_ms
                ));
            }
            let label = format!("ac{ti}_{ci}");
            chain.push_str(&format!("[{label}];"));
            graph.push_str(&chain);
            audio_labels.push(label);
        }
    }
    if audio_labels.len() == 1 {
        graph.push_str("[basea]anull[aout]");
    } else {
        let inputs_concat: String = audio_labels.iter().map(|l| format!("[{l}]")).collect();
        graph.push_str(&format!(
            "{inputs_concat}amix=inputs={}:duration=first:normalize=0:dropout_transition=0,atrim=duration={dur}[aout]",
            audio_labels.len()
        ));
    }
    Ok(graph)
}

pub fn render_project(
    workspace_root: &Path,
    project_id: &str,
    preset_str: &str,
) -> Result<RenderReceipt, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let _ledger = read_ledger(&root)?;
    let preset = RenderPreset::parse(preset_str)?;
    let (project, project_hash, _seq) = load_project_snapshot(&root, project_id)?;
    validate_project_assets(&project, &root)?;
    let duration_ms = project.duration_ms();
    if duration_ms == 0 {
        return Err(CreativeError::new(
            "INVALID_ARGUMENT",
            "cannot render an empty timeline (no clips)",
        ));
    }
    if duration_ms > MAX_RENDER_DURATION_MS {
        return Err(CreativeError::new(
            "LIMIT_EXCEEDED",
            format!("render duration exceeds {} minutes", MAX_RENDER_DURATION_MS / 60_000),
        ));
    }
    let (render_w, render_h) = preset_dimensions(&project, preset);
    let mut asset_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    for track in &project.tracks {
        for clip in &track.clips {
            if asset_paths.contains_key(&clip.asset_id) {
                continue;
            }
            let asset = load_asset_meta(&root, &clip.asset_id)?;
            let blob = media_blob_path(&root, &asset)?;
            if !blob.is_file() {
                return Err(CreativeError::new(
                    "INTEGRITY_ERROR",
                    format!("media blob missing for asset {}", clip.asset_id),
                ));
            }
            asset_paths.insert(clip.asset_id.clone(), blob);
        }
    }
    let mut asset_inputs: BTreeMap<String, usize> = BTreeMap::new();
    for (i, asset_id) in asset_paths.keys().enumerate() {
        asset_inputs.insert(asset_id.clone(), 2 + i);
    }
    let renders_dir = creative_dir(&root, Some("renders"))?;
    let _caption_guard = if project.captions.is_empty() {
        None
    } else {
        let path = renders_dir.join(format!(
            ".captions-{}-{}.srt",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut srt = String::new();
        for (i, cap) in project.captions.iter().enumerate() {
            srt.push_str(&format!(
                "{}\n{} --> {}\n{}\n\n",
                i + 1,
                srt_timestamp(cap.start_ms),
                srt_timestamp(cap.end_ms),
                cap.text
            ));
        }
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(PRIVATE_FILE_MODE)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
                .map_err(|e| CreativeError::new("IO_ERROR", format!("create caption temp: {e}")))?;
            f.write_all(srt.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| CreativeError::new("IO_ERROR", format!("write caption temp: {e}")))?;
        }
        Some(TempPathGuard(path))
    };
    let caption_filter = _caption_guard.as_ref().map(|guard| {
        format!(
            "subtitles=filename={}:force_style='FontName=DejaVu Sans,FontSize=18,PrimaryColour=&H00FFFFFF,OutlineColour=&H00000000,Outline=1,Shadow=0'",
            escape_ffmpeg_filter_value(&guard.0.to_string_lossy())
        )
    });
    let graph = build_render_filtergraph(
        &project,
        &asset_inputs,
        render_w,
        render_h,
        duration_ms,
        caption_filter.as_deref(),
    )?;
    let fps_arg = format!("{}/{}", project.fps_num, project.fps_den);
    let dur_secs = secs3(duration_ms);
    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-nostdin".into(),
        "-filter_threads".into(),
        RENDER_THREADS.to_string(),
        "-filter_complex_threads".into(),
        RENDER_THREADS.to_string(),
        "-f".into(),
        "lavfi".into(),
        "-threads".into(),
        RENDER_THREADS.to_string(),
        "-i".into(),
        format!(
            "color=c=black:s={render_w}x{render_h}:r={fps_arg}:d={dur_secs}"
        ),
        "-f".into(),
        "lavfi".into(),
        "-threads".into(),
        RENDER_THREADS.to_string(),
        "-i".into(),
        format!("anullsrc=r={}:cl=stereo", project.sample_rate),
    ];
    for path in asset_paths.values() {
        args.extend([
            "-threads".into(),
            RENDER_THREADS.to_string(),
            "-i".into(),
            path.to_string_lossy().into_owned(),
        ]);
    }
    let temp = renders_dir.join(format!(
        ".render-{}-{}.mp4",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    args.extend([
        "-filter_complex".into(),
        graph,
        "-map".into(),
        "[vout]".into(),
        "-map".into(),
        "[aout]".into(),
        "-c:v".into(),
        "libx264".into(),
        "-preset".into(),
        preset.x264_preset().into(),
        "-crf".into(),
        preset.crf().into(),
        "-pix_fmt".into(),
        "yuv420p".into(),
        "-c:a".into(),
        "aac".into(),
        "-b:a".into(),
        preset.audio_bitrate().into(),
        "-r".into(),
        fps_arg,
        "-t".into(),
        dur_secs,
        "-threads".into(),
        RENDER_THREADS.to_string(),
        "-movflags".into(),
        "+faststart".into(),
        "-y".into(),
        temp.to_string_lossy().into_owned(),
    ]);
    let out = run_bounded(
        "ffmpeg",
        &args,
        Duration::from_millis(RENDER_TIMEOUT_MS),
        MAX_CAPTURE_BYTES,
    )?;
    if !out.success {
        let _ = fs::remove_file(&temp);
        let code = out.status_code.map_or("unknown".to_string(), |c| c.to_string());
        return Err(CreativeError::new(
            "TOOL_ERROR",
            format!(
                "ffmpeg render failed (exit {code}): {}",
                stderr_excerpt(&out.stderr)
            ),
        ));
    }
    let md = match fs::symlink_metadata(&temp) {
        Ok(md) => md,
        Err(e) => {
            let _ = fs::remove_file(&temp);
            return Err(CreativeError::new("TOOL_ERROR", format!("render output missing: {e}")));
        }
    };
    if !md.file_type().is_file() || md.len() == 0 {
        let _ = fs::remove_file(&temp);
        return Err(CreativeError::new("TOOL_ERROR", "ffmpeg render produced empty output"));
    }
    let output_hash = blake3_file_hex(&temp)?;
    let output_rel = format!("renders/{output_hash}.mp4");
    let target = renders_dir.join(format!("{output_hash}.mp4"));
    if let Ok(existing) = fs::symlink_metadata(&target) {
        let uid = unsafe { libc::geteuid() };
        if !existing.file_type().is_file()
            || existing.file_type().is_symlink()
            || existing.uid() != uid
            || existing.mode() & 0o022 != 0
        {
            let _ = fs::remove_file(&temp);
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "existing render path is unsafe",
            ));
        }
        if blake3_file_hex(&target)? != output_hash {
            let _ = fs::remove_file(&temp);
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "existing content-addressed render blob is corrupt",
            ));
        }
        let _ = fs::remove_file(&temp);
    } else {
        fs::set_permissions(&temp, fs::Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(|e| CreativeError::new("IO_ERROR", format!("chmod render: {e}")))?;
        let linked = fs::hard_link(&temp, &target);
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if blake3_file_hex(&target)? != output_hash {
                    return Err(CreativeError::new(
                        "INTEGRITY_ERROR",
                        "concurrent render blob mismatch",
                    ));
                }
            }
            Err(e) => {
                return Err(CreativeError::new(
                    "IO_ERROR",
                    format!("publish render blob: {e}"),
                ));
            }
        }
    }
    let created_epoch_ms = timestamp_ms()?;
    let size_bytes = md.len();
    let owned_fields: Vec<String> = vec![
        project_id.to_string(),
        project_hash.clone(),
        output_hash.clone(),
        output_rel,
        duration_ms.to_string(),
        render_w.to_string(),
        render_h.to_string(),
        project.fps_num.to_string(),
        project.fps_den.to_string(),
        size_bytes.to_string(),
        created_epoch_ms.to_string(),
    ];
    let field_refs: Vec<&str> = owned_fields.iter().map(String::as_str).collect();
    let seq = journal::update::<CreativeLedger, _>(&root, |edit| {
        let (ledger, _anchor) = edit.append("render", &field_refs)?;
        Ok(ledger
            .state
            .renders
            .last()
            .map(|r| r.seq)
            .unwrap_or(0))
    })?;
    let ledger = read_ledger(&root)?;
    ledger
        .renders
        .into_iter()
        .rev()
        .find(|r| r.seq == seq)
        .ok_or_else(|| CreativeError::new("INTEGRITY_ERROR", "render receipt missing after commit"))
}

pub fn list_renders(workspace_root: &Path) -> Result<Vec<RenderReceipt>, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_ledger(&root)?;
    Ok(ledger.renders)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderVerification {
    pub receipt_seq: u64,
    pub path: String,
    pub exists: bool,
    pub hash_matches: bool,
    pub size_matches: bool,
}

pub fn verify_render(
    workspace_root: &Path,
    receipt_seq: u64,
) -> Result<RenderVerification, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger = read_ledger(&root)?;
    let receipt = ledger
        .renders
        .iter()
        .find(|r| r.seq == receipt_seq)
        .ok_or_else(|| CreativeError::new("NOT_FOUND", format!("unknown render receipt {receipt_seq}")))?;
    let path = render_receipt_path(&root, receipt)?;
    let mut exists = false;
    let mut hash_matches = false;
    let mut size_matches = false;
    if let Ok(md) = fs::symlink_metadata(&path) {
        exists = md.file_type().is_file() && !md.file_type().is_symlink();
        size_matches = exists && md.len() == receipt.size_bytes;
        if exists {
            hash_matches = blake3_file_hex(&path)? == receipt.output_hash;
        }
    }
    Ok(RenderVerification {
        receipt_seq: receipt.seq,
        path: path.to_string_lossy().into_owned(),
        exists,
        hash_matches,
        size_matches,
    })
}

fn render_receipt_path(root: &Path, receipt: &RenderReceipt) -> Result<PathBuf, CreativeError> {
    let rel = Path::new(&receipt.output_rel);
    let mut comps = rel.components();
    match (comps.next(), comps.next(), comps.next()) {
        (
            Some(std::path::Component::Normal(first)),
            Some(std::path::Component::Normal(_second)),
            None,
        ) if first == "renders" => {}
        _ => {
            return Err(CreativeError::new(
                "INTEGRITY_ERROR",
                "unsafe render receipt path",
            ));
        }
    }
    let base = root.join(CREATIVE_DIR).join("renders");
    let target = root.join(CREATIVE_DIR).join(rel);
    if target.parent() != Some(base.as_path()) {
        return Err(CreativeError::new(
            "INTEGRITY_ERROR",
            "unsafe render receipt path",
        ));
    }
    Ok(target)
}

pub fn render_receipt_file_path(
    workspace_root: &Path,
    receipt: &RenderReceipt,
) -> Result<PathBuf, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    render_receipt_path(&root, receipt)
}

// ============================================================================
// Suite status / capability probe
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreativeSuiteStatus {
    pub ffmpeg_version: String,
    pub ffprobe_version: String,
    pub imagemagick_version: String,
    pub ffmpeg_available: bool,
    pub ffprobe_available: bool,
    pub imagemagick_available: bool,
    pub ledger_initialized: bool,
    pub project_count: u64,
    pub asset_count: u64,
    pub render_count: u64,
    pub render_presets: Vec<String>,
    pub filters: Vec<String>,
}

fn first_line_trimmed(bytes: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().next().unwrap_or("").trim();
    let mut out: String = line.chars().take(limit).collect();
    if out.is_empty() {
        out = "unknown".to_string();
    }
    out
}

fn tool_version(program: &str, arg: &str) -> (bool, String) {
    match run_bounded(
        program,
        &[arg.to_string()],
        Duration::from_millis(3_000),
        32 * 1024,
    ) {
        Ok(out) if out.success => (true, first_line_trimmed(&out.stdout, 140)),
        _ => (false, String::new()),
    }
}

pub fn suite_status(workspace_root: &Path) -> Result<CreativeSuiteStatus, CreativeError> {
    let root = verify_workspace_root(workspace_root)?;
    let ledger_result = read_ledger(&root);
    let (ledger_initialized, project_count, render_count) = match ledger_result {
        Ok(ledger) => (true, ledger.projects.len() as u64, ledger.renders.len() as u64),
        Err(e)
            if e.code == "INTEGRITY_ERROR"
                && (e.message.contains("uninitialized sealed store")
                    || e.message.contains("explicit provisioning required")) =>
        {
            (false, 0, 0)
        }
        Err(e) => return Err(e),
    };
    let asset_count = if ledger_initialized {
        list_assets_internal(&root)?.len() as u64
    } else {
        0
    };
    let (ffmpeg_available, ffmpeg_version) = tool_version("ffmpeg", "-version");
    let (ffprobe_available, ffprobe_version) = tool_version("ffprobe", "-version");
    let (imagemagick_available, imagemagick_version) = {
        let (ok, ver) = tool_version("magick", "-version");
        if ok {
            (true, ver)
        } else {
            tool_version("convert", "-version")
        }
    };
    Ok(CreativeSuiteStatus {
        ffmpeg_version,
        ffprobe_version,
        imagemagick_version,
        ffmpeg_available,
        ffprobe_available,
        imagemagick_available,
        ledger_initialized,
        project_count,
        asset_count,
        render_count,
        render_presets: vec!["preview".into(), "balanced".into(), "high".into()],
        filters: ClipFilter::ALL.iter().map(|f| f.as_str().to_string()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;

    fn fixture_mp4(root: &Path, name: &str) -> PathBuf {
        let dir = root.join("fixtures");
        fs::create_dir_all(&dir).expect("fixtures dir");
        let out = dir.join(name);
        let args: Vec<String> = vec![
            "-hide_banner".into(),
            "-loglevel".into(),
            "error".into(),
            "-nostdin".into(),
            "-y".into(),
            "-f".into(),
            "lavfi".into(),
            "-i".into(),
            "testsrc2=size=320x180:rate=24:duration=1.2".into(),
            "-f".into(),
            "lavfi".into(),
            "-i".into(),
            "sine=frequency=440:sample_rate=48000:duration=1.2".into(),
            "-c:v".into(),
            "libx264".into(),
            "-preset".into(),
            "ultrafast".into(),
            "-pix_fmt".into(),
            "yuv420p".into(),
            "-c:a".into(),
            "aac".into(),
            "-b:a".into(),
            "96k".into(),
            "-shortest".into(),
            "-threads".into(),
            "2".into(),
            out.to_string_lossy().into_owned(),
        ];
        let out_res = run_bounded(
            "ffmpeg",
            &args,
            Duration::from_millis(30_000),
            MAX_CAPTURE_BYTES,
        )
        .expect("run fixture ffmpeg");
        assert!(
            out_res.success,
            "fixture ffmpeg failed: {}",
            stderr_excerpt(&out_res.stderr)
        );
        out
    }

    fn edit_json(root: &Path, project_id: &str, op: &str) -> Result<(ProjectManifest, String, u64), CreativeError> {
        apply_project_edit(root, project_id, op)
    }

    #[test]
    fn json_strict_manifest_roundtrip_and_validation() {
        let manifest = ProjectManifest {
            format_version: PROJECT_FORMAT_VERSION,
            project_id: "proj-unit-test".into(),
            name: "Unit Project".into(),
            created_epoch_ms: 1_700_000_000_000,
            updated_epoch_ms: 1_700_000_000_000,
            canvas_width: 320,
            canvas_height: 180,
            fps_num: 24,
            fps_den: 1,
            sample_rate: 48_000,
            tracks: Vec::new(),
            markers: vec![],
            captions: vec![],
        };
        manifest.validate().expect("valid manifest");
        let json = manifest.canonical_json();
        let roundtrip = ProjectManifest::from_json_str(&json).expect("roundtrip");
        assert_eq!(roundtrip, manifest);
        assert_eq!(roundtrip.canonical_json(), json);

        let mut bad = manifest.clone();
        bad.canvas_width = 321;
        assert!(bad.validate().is_err());
        bad = manifest.clone();
        bad.fps_den = 0;
        assert!(bad.validate().is_err());
        bad = manifest.clone();
        bad.name = " trailing".into();
        assert!(bad.validate().is_err());
        bad = manifest.clone();
        bad.updated_epoch_ms = bad.created_epoch_ms - 1;
        assert!(bad.validate().is_err());

        assert!(parse_json("{\"a\":1,\"a\":2}").is_err());
        assert!(parse_json("{\"a\":1} trailing").is_err());
        assert!(parse_json("{\"a\":1.5}").is_ok());
        assert!(parse_json("{\"a\":1.}").is_err());
        assert!(parse_json("{\"a\":1e}").is_err());
        assert!(ProjectManifest::from_json_str("{\"unknown\":true}").is_err());

        let with_extra = json.replacen("\"markers\":[]", "\"markers\":[],\"extra\":1", 1);
        assert!(ProjectManifest::from_json_str(&with_extra).is_err());
    }

    #[test]
    fn unprovisioned_store_fails_closed_and_explicit_recovery_works() {
        let root = scratch();
        let err = create_project(&root, "Before Provision", 320, 180, 24, 1, 48_000)
            .expect_err("unprovisioned create must fail");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err}");
        let status = suite_status(&root).expect("status");
        assert!(!status.ledger_initialized);

        initialize_creative_suite_store(&root).expect("explicit provisioning");
        let (project, hash, seq) =
            create_project(&root, "After Provision", 320, 180, 24, 1, 48_000).expect("create");
        assert_eq!(seq, 1);
        assert_eq!(hash.len(), 64);
        assert_eq!(project.name, "After Provision");
        let (loaded, loaded_hash, loaded_seq) = load_project(&root, &project.project_id).expect("load");
        assert_eq!(loaded, project);
        assert_eq!(loaded_hash, hash);
        assert_eq!(loaded_seq, seq);
        let status = suite_status(&root).expect("status after provision");
        assert!(status.ledger_initialized);
        assert_eq!(status.project_count, 1);
        assert!(status.ffmpeg_available && status.ffprobe_available);
        assert!(status.filters.iter().any(|f| f == "grayscale"));

        // Tamper with the authenticated snapshot: runtime must fail closed.
        let snap = root
            .join(CREATIVE_DIR)
            .join("projects")
            .join(&project.project_id)
            .join(format!("{hash}.json"));
        fs::write(&snap, b"{}").expect("tamper snapshot");
        let err = load_project(&root, &project.project_id).expect_err("tampered snapshot");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err}");
    }

    #[test]
    fn media_project_render_image_audio_end_to_end() {
        let root = scratch();
        initialize_creative_suite_store(&root).expect("provision");
        let fixture = fixture_mp4(&root, "source.mp4");

        // Policy: denylisted secret-like names are refused before file I/O.
        let denied = ingest_media(&root, &root.join("fixtures/credentials.mp4"))
            .expect_err("denylisted source");
        assert_eq!(denied.code, "POLICY_BLOCKED", "{denied}");

        let asset = ingest_media(&root, &fixture).expect("ingest media");
        assert_eq!(asset.asset_id.len(), 64);
        assert!(asset.has_video && asset.has_audio);
        assert_eq!((asset.width, asset.height), (320, 180));
        assert!((1_100..=1_500).contains(&asset.duration_ms), "dur={}", asset.duration_ms);
        assert_eq!(asset.original_name, "source.mp4");
        let blob = media_path(&root, &asset.asset_id).expect("media path");
        assert_eq!(blake3_file_hex(&blob).expect("hash blob"), asset.asset_id);
        let again = ingest_media(&root, &fixture).expect("idempotent ingest");
        assert_eq!(again.asset_id, asset.asset_id);
        assert_eq!(list_media(&root).expect("list media").len(), 1);

        let thumb = media_derive(&root, &asset.asset_id, "thumbnail").expect("thumbnail");
        assert!(thumb.size_bytes > 0 && Path::new(&thumb.path).is_file());
        assert_eq!(blake3_file_hex(Path::new(&thumb.path)).expect("thumb hash"), thumb.content_hash);
        let waveform = media_derive(&root, &asset.asset_id, "waveform").expect("waveform");
        assert_eq!(waveform.peaks.len(), 128);
        assert!(waveform.peaks.iter().any(|p| *p > 0), "waveform peaks all zero");
        let proxy = media_derive(&root, &asset.asset_id, "proxy").expect("proxy");
        assert!(proxy.size_bytes > 0 && Path::new(&proxy.path).is_file());
        let proxy_probe = probe_media_with_ffprobe(Path::new(&proxy.path)).expect("probe proxy");
        assert!(proxy_probe.has_video);
        assert!(media_derive(&root, &asset.asset_id, "bogus").is_err());

        let (mut project, _h, _s) =
            create_project(&root, "End to End", 320, 180, 24, 1, 48_000).expect("create project");
        let pid = project.project_id.clone();
        let (p, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"add_track","kind":"video","name":"V1"}"#,
        )
        .expect("add video track");
        project = p;
        assert_eq!(project.tracks[0].track_id, "trk-0001");
        edit_json(
            &root,
            &pid,
            r#"{"op":"add_track","kind":"audio","name":"A1"}"#,
        )
        .expect("add audio track");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":0,"source_in_ms":0,"source_out_ms":800,"filter":"grayscale","fade_in_ms":80,"fade_out_ms":80}}"#,
                asset.asset_id
            ),
        )
        .expect("add video clip");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0002","asset_id":"{}","timeline_start_ms":100,"source_in_ms":0,"source_out_ms":900,"volume_pct":75,"fade_in_ms":50,"fade_out_ms":50}}"#,
                asset.asset_id
            ),
        )
        .expect("add audio clip");
        let (p, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"split_clip","clip_id":"clip-0001","at_ms":400}"#,
        )
        .expect("split clip");
        let video = &p.tracks[0];
        assert_eq!(video.clips.len(), 2);
        assert_eq!(video.clips[0].clip_id, "clip-0001");
        assert_eq!(video.clips[0].source_out_ms, 400);
        assert_eq!(video.clips[1].clip_id, "clip-0003");
        assert_eq!(video.clips[1].timeline_start_ms, 400);
        assert_eq!(video.clips[1].source_in_ms, 400);
        assert_eq!(video.clips[1].source_out_ms, 800);
        edit_json(
            &root,
            &pid,
            r#"{"op":"delete_clip","clip_id":"clip-0003"}"#,
        )
        .expect("delete split right");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":600,"source_in_ms":0,"source_out_ms":400,"filter":"sepia"}}"#,
                asset.asset_id
            ),
        )
        .expect("add second video clip");
        edit_json(
            &root,
            &pid,
            r#"{"op":"move_clip","clip_id":"clip-0003","timeline_start_ms":500}"#,
        )
        .expect("move clip");
        edit_json(
            &root,
            &pid,
            r#"{"op":"set_clip","clip_id":"clip-0001","opacity_pct":85,"fade_out_ms":40,"label":"Lead"}"#,
        )
        .expect("set clip props");
        let (saved, saved_hash, saved_seq) = load_project(&root, &pid).expect("load edited project");
        assert_eq!(saved.duration_ms(), 1000);
        assert_eq!(saved.tracks[0].clips[0].label, "Lead");
        assert_eq!(saved.tracks[0].clips[0].opacity_pct, 85);
        assert_eq!(saved.tracks[0].clips[1].clip_id, "clip-0003");
        assert_eq!(saved.tracks[0].clips[1].timeline_start_ms, 500);
        assert_eq!(saved.tracks[1].clips[0].volume_pct, 75);
        assert_eq!(saved_hash.len(), 64);
        let list = list_projects(&root).expect("list projects");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].clip_count, 3);
        assert_eq!(list[0].seq, saved_seq);

        let receipt = render_project(&root, &pid, "preview").expect("render preview");
        assert_eq!(receipt.receipt_id, format!("render-{:08}", receipt.seq));
        assert_eq!(receipt.project_id, pid);
        assert_eq!(receipt.project_hash, saved_hash);
        assert_eq!(receipt.duration_ms, 1000);
        assert_eq!((receipt.width, receipt.height), (320, 180));
        assert_eq!((receipt.fps_num, receipt.fps_den), (24, 1));
        assert_eq!(receipt.output_rel, format!("renders/{}.mp4", receipt.output_hash));
        let rendered_path = render_receipt_file_path(&root, &receipt).expect("render path");
        assert!(rendered_path.is_file());
        let rendered_md = fs::symlink_metadata(&rendered_path).expect("stat render");
        assert_eq!(rendered_md.len(), receipt.size_bytes);
        assert_eq!(blake3_file_hex(&rendered_path).expect("render hash"), receipt.output_hash);
        let verification = verify_render(&root, receipt.seq).expect("verify render");
        assert!(verification.exists && verification.hash_matches && verification.size_matches);
        let rendered_probe = probe_media_with_ffprobe(&rendered_path).expect("probe render");
        assert!(rendered_probe.has_video && rendered_probe.has_audio);
        assert_eq!((rendered_probe.width, rendered_probe.height), (320, 180));
        assert!((900..=1_150).contains(&rendered_probe.duration_ms), "render dur={}", rendered_probe.duration_ms);
        assert_eq!(list_renders(&root).expect("list renders").len(), 1);

        // Image suite: real ImageMagick transform and dimension check.
        let photo = root.join("fixtures/photo.png");
        let make_photo = run_bounded(
            "convert",
            &[
                "-size".into(),
                "64x32".into(),
                "xc:#4f77dd".into(),
                photo.to_string_lossy().into_owned(),
            ],
            Duration::from_millis(15_000),
            MAX_CAPTURE_BYTES,
        )
        .expect("create source image");
        assert!(make_photo.success, "{}", stderr_excerpt(&make_photo.stderr));
        let image = apply_image_effect(&root, &photo, "gray-edit.png", "grayscale", Some(32), Some(16))
            .expect("image effect");
        let image_path = Path::new(&image.output_path);
        assert!(image_path.is_file());
        assert_eq!(blake3_file_hex(image_path).expect("image hash"), image.content_hash);
        let dims = run_bounded(
            "convert",
            &[
                image_path.to_string_lossy().into_owned(),
                "-format".into(),
                "%wx%h".into(),
                "info:".into(),
            ],
            Duration::from_millis(10_000),
            MAX_CAPTURE_BYTES,
        )
        .expect("identify image");
        assert!(dims.success);
        assert_eq!(String::from_utf8_lossy(&dims.stdout).trim(), "32x16");
        assert!(apply_image_effect(&root, &photo, "../escape.png", "grayscale", None, None).is_err());
        assert!(apply_image_effect(&root, &photo, "bad.png", "nonexistent", None, None).is_err());

        // Audio suite: trim + fades + normalize via FFmpeg.
        let audio = process_audio(
            &root,
            &asset.asset_id,
            "mix.wav",
            &AudioProcessParams {
                trim_start_ms: 100,
                trim_end_ms: Some(900),
                fade_in_ms: 80,
                fade_out_ms: 80,
                normalize: false,
            },
        )
        .expect("audio process");
        assert!(Path::new(&audio.output_path).is_file());
        assert_eq!(blake3_file_hex(Path::new(&audio.output_path)).expect("audio hash"), audio.content_hash);
        assert!((650..=950).contains(&audio.duration_ms), "audio dur={}", audio.duration_ms);
        let normalized = process_audio(
            &root,
            &asset.asset_id,
            "mix-normalized.wav",
            &AudioProcessParams {
                trim_start_ms: 0,
                trim_end_ms: Some(500),
                fade_in_ms: 20,
                fade_out_ms: 20,
                normalize: true,
            },
        )
        .expect("normalized audio");
        assert!(Path::new(&normalized.output_path).is_file());
        assert!(normalized.duration_ms >= 350);

        // Derived render file corruption is detected by the verifier.
        fs::write(&rendered_path, b"corrupt").expect("corrupt render");
        let corrupt = verify_render(&root, receipt.seq).expect("verify corrupted");
        assert!(corrupt.exists);
        assert!(!corrupt.hash_matches || !corrupt.size_matches);

        let status = suite_status(&root).expect("status");
        assert!(status.ledger_initialized);
        assert_eq!(status.project_count, 1);
        assert_eq!(status.asset_count, 1);
        assert_eq!(status.render_count, 1);
        assert!(status.imagemagick_available);
    }

    #[test]
    fn timeline_guardrails_reject_overlap_locks_and_invalid_ops() {
        let root = scratch();
        initialize_creative_suite_store(&root).expect("provision");
        let fixture = fixture_mp4(&root, "guard.mp4");
        let asset = ingest_media(&root, &fixture).expect("ingest");
        let (project, _, _) =
            create_project(&root, "Guards", 320, 180, 24, 1, 48_000).expect("create");
        let pid = project.project_id;
        edit_json(&root, &pid, r#"{"op":"add_track","kind":"video","name":"V1"}"#)
            .expect("add track");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":0,"source_in_ms":0,"source_out_ms":800}}"#,
                asset.asset_id
            ),
        )
        .expect("add clip");

        let overlap = edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":400,"source_in_ms":0,"source_out_ms":200}}"#,
                asset.asset_id
            ),
        )
        .expect_err("overlap must fail");
        assert_eq!(overlap.code, "INVALID_ARGUMENT", "{overlap}");

        edit_json(
            &root,
            &pid,
            r#"{"op":"set_track_locked","track_id":"trk-0001","locked":true}"#,
        )
        .expect("lock track");
        let locked = edit_json(
            &root,
            &pid,
            r#"{"op":"trim_clip","clip_id":"clip-0001","source_in_ms":0,"source_out_ms":400}"#,
        )
        .expect_err("locked track edit");
        assert_eq!(locked.code, "POLICY_BLOCKED", "{locked}");
        edit_json(
            &root,
            &pid,
            r#"{"op":"set_track_locked","track_id":"trk-0001","locked":false}"#,
        )
        .expect("unlock track");

        let tiny_split = edit_json(
            &root,
            &pid,
            r#"{"op":"split_clip","clip_id":"clip-0001","at_ms":20}"#,
        )
        .expect_err("too-small left split");
        assert_eq!(tiny_split.code, "INVALID_ARGUMENT", "{tiny_split}");
        let bad_filter = edit_json(
            &root,
            &pid,
            r#"{"op":"set_clip","clip_id":"clip-0001","filter":"bogus"}"#,
        )
        .expect_err("bad filter");
        assert_eq!(bad_filter.code, "INVALID_ARGUMENT", "{bad_filter}");
        let remove_nonempty = edit_json(
            &root,
            &pid,
            r#"{"op":"remove_track","track_id":"trk-0001"}"#,
        )
        .expect_err("remove non-empty track");
        assert_eq!(remove_nonempty.code, "INVALID_ARGUMENT");
        let unknown_op = edit_json(&root, &pid, r#"{"op":"explode"}"#).expect_err("unknown op");
        assert_eq!(unknown_op.code, "INVALID_ARGUMENT");
        let empty_render = render_project(&root, &pid, "ultra").expect_err("bad preset");
        assert_eq!(empty_render.code, "INVALID_ARGUMENT");

        // Ripple delete removes the clip and shifts later clips.
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":1000,"source_in_ms":0,"source_out_ms":300}}"#,
                asset.asset_id
            ),
        )
        .expect("second clip");
        let (rippled, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"delete_clip","clip_id":"clip-0001","ripple":true}"#,
        )
        .expect("ripple delete");
        assert_eq!(rippled.tracks[0].clips.len(), 1);
        assert_eq!(rippled.tracks[0].clips[0].timeline_start_ms, 200);
        assert_eq!(rippled.tracks[0].clips[0].source_out_ms, 300);
        assert_eq!(rippled.duration_ms(), 500);
    }

    #[test]
    fn full_scale_grade_transition_captions_markers_and_audio_dsp() {
        let root = scratch();
        initialize_creative_suite_store(&root).expect("provision");
        let fixture = fixture_mp4(&root, "full.mp4");
        let asset = ingest_media(&root, &fixture).expect("ingest");
        let (project, _, _) =
            create_project(&root, "Full Scale", 320, 180, 24, 1, 48_000).expect("create");
        let pid = project.project_id;
        edit_json(&root, &pid, r#"{"op":"add_track","kind":"video","name":"V1"}"#).expect("vtrack");
        edit_json(&root, &pid, r#"{"op":"add_track","kind":"audio","name":"A1"}"#).expect("atrack");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0001","asset_id":"{}","timeline_start_ms":0,"source_in_ms":0,"source_out_ms":800,"filter":"cinematic","brightness":10,"contrast":115,"saturation":120,"gamma_pct":105,"hue_deg":12,"temperature":20,"transition":"slide_left","transition_ms":150}}"#,
                asset.asset_id
            ),
        )
        .expect("add graded video clip");
        edit_json(
            &root,
            &pid,
            &format!(
                r#"{{"op":"add_clip","track_id":"trk-0002","asset_id":"{}","timeline_start_ms":0,"source_in_ms":0,"source_out_ms":800,"volume_pct":90,"fade_in_ms":50,"fade_out_ms":50,"eq_low_db":3,"eq_mid_db":-2,"eq_high_db":2,"compressor":true}}"#,
                asset.asset_id
            ),
        )
        .expect("add processed audio clip");
        edit_json(&root, &pid, r#"{"op":"add_marker","time_ms":200,"label":"Beat"}"#)
            .expect("add marker");
        edit_json(
            &root,
            &pid,
            r#"{"op":"add_caption","start_ms":100,"end_ms":700,"text":"Frontier Caption Test"}"#,
        )
        .expect("add caption");
        let (edited, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"set_clip","clip_id":"clip-0001","filter":"high_contrast","brightness":-5,"contrast":90,"saturation":80,"gamma_pct":95,"hue_deg":-10,"temperature":-15,"transition":"fade","transition_ms":100}"#,
        )
        .expect("update grade and transition");
        let vclip = &edited.tracks[0].clips[0];
        assert_eq!(vclip.brightness, -5);
        assert_eq!(vclip.transition, ClipTransition::Fade);
        assert_eq!(edited.markers.len(), 1);
        assert_eq!(edited.captions.len(), 1);
        assert_eq!(edited.captions[0].text, "Frontier Caption Test");
        let (trimmed, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"trim_clip","clip_id":"clip-0001","timeline_start_ms":50,"source_in_ms":50,"source_out_ms":650}"#,
        )
        .expect("left trim + start move");
        assert_eq!(trimmed.tracks[0].clips[0].timeline_start_ms, 50);
        assert_eq!(trimmed.tracks[0].clips[0].source_in_ms, 50);
        let (slide_again, _, _) = edit_json(
            &root,
            &pid,
            r#"{"op":"set_clip","clip_id":"clip-0001","transition":"slide_left","transition_ms":150}"#,
        )
        .expect("slide transition");
        assert_eq!(slide_again.tracks[0].clips[0].transition, ClipTransition::SlideLeft);
        let receipt = render_project(&root, &pid, "preview").expect("render graded + captioned");
        let rendered = render_receipt_file_path(&root, &receipt).expect("render path");
        let probe = probe_media_with_ffprobe(&rendered).expect("probe render");
        assert!(probe.has_video && probe.has_audio);
        let verified = verify_render(&root, receipt.seq).expect("verify render");
        assert!(verified.exists && verified.hash_matches && verified.size_matches);
        edit_json(
            &root,
            &pid,
            r#"{"op":"set_caption","caption_id":"cap-0001","text":"Updated Frontier Caption"}"#,
        )
        .expect("update caption");
        edit_json(&root, &pid, r#"{"op":"remove_marker","time_ms":200}"#).expect("remove marker");
        edit_json(&root, &pid, r#"{"op":"remove_caption","caption_id":"cap-0001"}"#)
            .expect("remove caption");
        let (final_manifest, _, _) = load_project(&root, &pid).expect("load final");
        assert!(final_manifest.markers.is_empty());
        assert!(final_manifest.captions.is_empty());
    }

}
