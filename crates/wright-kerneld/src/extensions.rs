//! Signed, permission-declared extension registry and confined runner.
//!
//! Extensions live under `<workspace>/.wright/extensions/<id>/` (or an
//! explicit extension directory when used from tests). Every extension ships:
//!
//! - `manifest.json` — schema `wright-extension-manifest-v1`, flat metadata,
//!   declared permissions, entry kind and BLAKE3 entry hash;
//! - the entry script/executable (relative path inside the extension dir);
//! - `manifest.pem` — publisher ML-DSA-65 public key;
//! - `manifest.sig` — ML-DSA-65 signature over
//!   `wright-extension-manifest-v1` canonical manifest digest
//!   (the same domain-root envelope format produced by
//!   `wright-kerneld pq-sign --domain wright-extension-manifest-v1`).
//!
//! Unsigned, tampered or unparseable extensions are refused. A valid
//! signature proves integrity, not publisher identity: execution additionally
//! requires the publisher fingerprint in the operator trust store
//! (`WRIGHT_EXTENSION_TRUSTED_PUBLISHERS`, `<workspace>/.wright/extensions/trusted_publishers`,
//! or `$XDG_DATA_HOME/wright-sde/extension-publishers.txt`). Removing or
//! disabling an extension never modifies workspace files.

use crate::pq::RECEIPT_ALG;
use crate::pq_trust::PqTrustAuthority;
use crate::vcs::blake3_hex;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

pub const EXTENSION_SCHEMA: &str = "wright-extension-manifest-v1";
pub const EXTENSION_API_VERSION: u64 = 1;
pub const EXTENSION_SIGN_DOMAIN: &str = "wright-extension-manifest-v1";
pub const EXTENSION_MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const EXTENSION_MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const EXTENSION_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const EXTENSION_DEFAULT_TIMEOUT_MS: u64 = 5_000;
pub const EXTENSION_MAX_TIMEOUT_MS: u64 = 30_000;
const EXTENSION_PERMISSIONS: &[&str] = &["command", "viewer", "importer", "exporter"];
const EXTENSION_ENTRY_KINDS: &[&str] = &["command", "viewer", "importer", "exporter"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionManifest {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u64,
    pub description: String,
    pub publisher: String,
    pub permissions: Vec<String>,
    pub entry_kind: String,
    pub entry_exec: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionInfo {
    pub manifest: Option<ExtensionManifest>,
    pub id: String,
    pub status: String,
    pub trusted: bool,
    pub disabled: bool,
    pub fingerprint: String,
    pub error: String,
    pub entry_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionRunResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub duration_ms: u64,
}

#[cfg(test)]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn reject_symlink_or_nonfile(path: &Path, what: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{what} unavailable: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{what} must be a regular non-symlink file"));
    }
    Ok(())
}

fn parse_manifest_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let after = &json[pos + needle.len()..];
    let colon = after.find(':')?;
    let value = after[colon + 1..].trim_start();
    if !value.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = value[1..].chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some(other) => out.push(other),
                None => return None,
            }
        } else if ch == '\n' || ch == '\r' {
            return None;
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_manifest_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let after = &json[pos + needle.len()..];
    let colon = after.find(':')?;
    let value = after[colon + 1..].trim_start();
    let digits: String = value.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn parse_manifest_permissions(json: &str) -> Vec<String> {
    let Some(pos) = json.find("\"permissions\"") else {
        return Vec::new();
    };
    let after = &json[pos + "\"permissions\"".len()..];
    let Some(colon) = after.find(':') else {
        return Vec::new();
    };
    let value = after[colon + 1..].trim_start();
    if !value.starts_with('[') {
        return Vec::new();
    }
    let Some(end) = value.find(']') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let inner = &value[1..end];
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut item = String::new();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '"' {
                closed = true;
                break;
            }
            if c == '\\' {
                if let Some(next) = chars.next() {
                    item.push(next);
                }
            } else {
                item.push(c);
            }
        }
        if closed && !item.is_empty() {
            out.push(item);
        }
    }
    out
}

fn valid_extension_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_relative_exec(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.len() > 256 {
        return false;
    }
    let path = Path::new(rel);
    path.components().all(|c| matches!(c, Component::Normal(_)))
}

fn canonical_manifest_bytes(
    schema: &str,
    id: &str,
    name: &str,
    version: &str,
    api_version: u64,
    description: &str,
    publisher: &str,
    permissions: &[String],
    entry_kind: &str,
    entry_exec: &str,
    entry_hash: &str,
) -> Vec<u8> {
    format!(
        "{schema}\n{id}\n{name}\n{version}\n{api_version}\n{description}\n{publisher}\n{}\n{entry_kind}\n{entry_exec}\n{entry_hash}\n",
        permissions.join(",")
    )
    .into_bytes()
}

pub fn parse_manifest(json: &str) -> Result<ExtensionManifest, String> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("manifest must be a JSON object".into());
    }
    let schema = parse_manifest_string(json, "schema").ok_or("missing schema")?;
    let id = parse_manifest_string(json, "id").ok_or("missing id")?;
    let name = parse_manifest_string(json, "name").ok_or("missing name")?;
    let version = parse_manifest_string(json, "version").ok_or("missing version")?;
    let api_version = parse_manifest_u64(json, "api_version").ok_or("missing api_version")?;
    let description = parse_manifest_string(json, "description").ok_or("missing description")?;
    let publisher = parse_manifest_string(json, "publisher").ok_or("missing publisher")?;
    let permissions = parse_manifest_permissions(json);
    let entry_kind = parse_manifest_string(json, "entry_kind").ok_or("missing entry_kind")?;
    let entry_exec = parse_manifest_string(json, "entry_exec").ok_or("missing entry_exec")?;
    let entry_hash = parse_manifest_string(json, "entry_hash").ok_or("missing entry_hash")?;
    if schema != EXTENSION_SCHEMA {
        return Err(format!("unsupported extension schema '{schema}'"));
    }
    if api_version != EXTENSION_API_VERSION {
        return Err(format!(
            "unsupported extension api_version {api_version} (expected {EXTENSION_API_VERSION})"
        ));
    }
    if !valid_extension_id(&id) {
        return Err("invalid extension id".into());
    }
    if name.is_empty() || name.len() > 128 {
        return Err("extension name must be 1..=128 bytes".into());
    }
    if version.is_empty() || version.len() > 32 {
        return Err("extension version must be 1..=32 bytes".into());
    }
    if description.len() > 512 || publisher.is_empty() || publisher.len() > 128 {
        return Err("extension description/publisher invalid".into());
    }
    if permissions.is_empty() {
        return Err("extension must declare at least one permission".into());
    }
    let mut seen = BTreeSet::new();
    for p in &permissions {
        if !EXTENSION_PERMISSIONS.contains(&p.as_str()) {
            return Err(format!("unsupported extension permission '{p}'"));
        }
        if !seen.insert(p.clone()) {
            return Err(format!("duplicate extension permission '{p}'"));
        }
    }
    if !EXTENSION_ENTRY_KINDS.contains(&entry_kind.as_str()) {
        return Err(format!("unsupported extension entry_kind '{entry_kind}'"));
    }
    if !permissions.iter().any(|p| p == &entry_kind) {
        return Err("entry_kind must be declared in permissions".into());
    }
    if !valid_relative_exec(&entry_exec) {
        return Err("entry_exec must be a relative path inside the extension directory".into());
    }
    if entry_hash.len() != 64 || !entry_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("entry_hash must be 64 hex characters".into());
    }
    Ok(ExtensionManifest {
        schema,
        id,
        name,
        version,
        api_version,
        description,
        publisher,
        permissions,
        entry_kind,
        entry_exec,
        entry_hash: entry_hash.to_ascii_lowercase(),
    })
}

pub fn manifest_canonical_bytes(manifest: &ExtensionManifest) -> Vec<u8> {
    canonical_manifest_bytes(
        &manifest.schema,
        &manifest.id,
        &manifest.name,
        &manifest.version,
        manifest.api_version,
        &manifest.description,
        &manifest.publisher,
        &manifest.permissions,
        &manifest.entry_kind,
        &manifest.entry_exec,
        &manifest.entry_hash,
    )
}

pub fn manifest_root_hex(manifest: &ExtensionManifest) -> String {
    blake3_hex(&manifest_canonical_bytes(manifest))
}

pub fn trusted_publisher_fingerprints(workspace_root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(raw) = std::env::var("WRIGHT_EXTENSION_TRUSTED_PUBLISHERS") {
        for part in raw.split(':').filter(|s| !s.trim().is_empty()) {
            out.insert(part.trim().to_ascii_lowercase());
        }
    }
    let mut files = vec![workspace_root
        .join(".wright/extensions/trusted_publishers")];
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        files.push(PathBuf::from(xdg.trim()).join("wright-sde/extension-publishers.txt"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        files.push(PathBuf::from(home.trim()).join(".local/share/wright-sde/extension-publishers.txt"));
    }
    for file in files {
        let Ok(meta) = fs::symlink_metadata(&file) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.insert(line.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Verify one extension directory. Never follows symlinks for manifest,
/// entry, public key or signature files.
pub fn verify_extension_dir(
    ext_dir: &Path,
    workspace_root: &Path,
    trusted: &BTreeSet<String>,
) -> ExtensionInfo {
    let dir_name = ext_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let mut info = ExtensionInfo {
        manifest: None,
        id: dir_name.clone(),
        status: "invalid".into(),
        trusted: false,
        disabled: false,
        fingerprint: String::new(),
        error: String::new(),
        entry_path: PathBuf::new(),
    };
    if let Ok(meta) = fs::symlink_metadata(ext_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        info.error = "extension directory is a symlink or not a directory".into();
        return info;
    }
    let manifest_path = ext_dir.join("manifest.json");
    if let Err(e) = reject_symlink_or_nonfile(&manifest_path, "manifest.json") {
        info.status = "unsigned".into();
        info.error = e;
        return info;
    }
    let meta = match fs::symlink_metadata(&manifest_path) {
        Ok(m) => m,
        Err(e) => {
            info.error = format!("manifest stat failed: {e}");
            return info;
        }
    };
    if meta.len() == 0 || meta.len() > EXTENSION_MAX_MANIFEST_BYTES {
        info.error = "manifest size out of bounds".into();
        return info;
    }
    let json = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(e) => {
            info.error = format!("manifest read failed: {e}");
            return info;
        }
    };
    let manifest = match parse_manifest(&json) {
        Ok(m) => m,
        Err(e) => {
            info.error = e;
            return info;
        }
    };
    if manifest.id != dir_name {
        info.error = format!(
            "manifest id '{}' does not match directory '{}'",
            manifest.id, dir_name
        );
        return info;
    }
    info.id = manifest.id.clone();
    info.disabled = fs::symlink_metadata(ext_dir.join(".disabled")).is_ok();
    // Entry file integrity and confinement.
    let entry_path = ext_dir.join(&manifest.entry_exec);
    if let Err(e) = reject_symlink_or_nonfile(&entry_path, "extension entry") {
        info.error = e;
        return info;
    }
    let entry_meta = match fs::symlink_metadata(&entry_path) {
        Ok(m) => m,
        Err(e) => {
            info.error = format!("entry stat failed: {e}");
            return info;
        }
    };
    if entry_meta.len() == 0 || entry_meta.len() > EXTENSION_MAX_ENTRY_BYTES {
        info.error = "extension entry size out of bounds".into();
        return info;
    }
    if (entry_meta.permissions().mode() & 0o111) == 0 {
        info.error = "extension entry is not executable".into();
        return info;
    }
    let canon_dir = match fs::canonicalize(ext_dir) {
        Ok(p) => p,
        Err(e) => {
            info.error = format!("cannot canonicalize extension directory: {e}");
            return info;
        }
    };
    let canon_entry = match fs::canonicalize(&entry_path) {
        Ok(p) => p,
        Err(e) => {
            info.error = format!("cannot canonicalize extension entry: {e}");
            return info;
        }
    };
    if !canon_entry.starts_with(&canon_dir) {
        info.error = "extension entry escapes extension directory".into();
        return info;
    }
    let entry_bytes = match fs::read(&canon_entry) {
        Ok(b) => b,
        Err(e) => {
            info.error = format!("entry read failed: {e}");
            return info;
        }
    };
    let actual_hash = blake3_hex(&entry_bytes);
    if actual_hash != manifest.entry_hash {
        info.error = format!(
            "entry hash mismatch (manifest={}, actual={actual_hash})",
            manifest.entry_hash
        );
        info.manifest = Some(manifest);
        return info;
    }
    // Signature verification over the canonical manifest digest.
    let pem_path = ext_dir.join("manifest.pem");
    let sig_path = ext_dir.join("manifest.sig");
    if let Err(e) = reject_symlink_or_nonfile(&pem_path, "manifest.pem")
        .and_then(|_| reject_symlink_or_nonfile(&sig_path, "manifest.sig"))
    {
        info.manifest = Some(manifest);
        info.status = "unsigned".into();
        info.error = e;
        return info;
    }
    let pem = match fs::read_to_string(&pem_path) {
        Ok(s) if s.len() <= 16 * 1024 && !s.trim().is_empty() => s,
        _ => {
            info.manifest = Some(manifest);
            info.status = "unsigned".into();
            info.error = "invalid manifest.pem".into();
            return info;
        }
    };
    let sig = match fs::read_to_string(&sig_path) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            info.manifest = Some(manifest);
            info.status = "unsigned".into();
            info.error = format!("manifest.sig read failed: {e}");
            return info;
        }
    };
    if sig.len() != 6618 || !sig.bytes().all(|b| b.is_ascii_hexdigit()) {
        info.manifest = Some(manifest);
        info.status = "invalid_signature".into();
        info.error = "manifest.sig must be 6618 hex chars (ML-DSA-65 signature)".into();
        return info;
    }
    let root_hex = manifest_root_hex(&manifest);
    if let Err(e) = PqTrustAuthority::verify_receipt(
        &pem,
        RECEIPT_ALG,
        EXTENSION_SIGN_DOMAIN,
        &root_hex,
        &sig,
    ) {
        info.manifest = Some(manifest);
        info.status = "invalid_signature".into();
        info.error = format!("ML-DSA-65 signature verification failed: {e}");
        return info;
    }
    let fingerprint = blake3_hex(pem.as_bytes()).to_ascii_lowercase();
    info.fingerprint = fingerprint.clone();
    let is_trusted = trusted.contains(&fingerprint);
    info.trusted = is_trusted;
    info.entry_path = canon_entry;
    info.manifest = Some(manifest);
    if info.disabled {
        info.status = "disabled".into();
        info.error = "extension is disabled (.disabled marker present)".into();
    } else if is_trusted {
        info.status = "verified".into();
    } else {
        info.status = "untrusted_publisher".into();
        info.error = "publisher fingerprint is not in the operator trust store".into();
    }
    let _ = workspace_root;
    info
}

pub fn extensions_root(workspace_root: &Path) -> PathBuf {
    workspace_root.join(".wright/extensions")
}

pub fn discover_extensions(workspace_root: &Path) -> Vec<ExtensionInfo> {
    let trusted = trusted_publisher_fingerprints(workspace_root);
    let root = extensions_root(workspace_root);
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(&root) else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') || name == "trusted_publishers" {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        out.push(verify_extension_dir(&path, workspace_root, &trusted));
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn verify_extension(
    workspace_root: &Path,
    extension_id: &str,
) -> Result<ExtensionInfo, String> {
    if !valid_extension_id(extension_id) {
        return Err("INVALID_ARGUMENT: invalid extension id".into());
    }
    let trusted = trusted_publisher_fingerprints(workspace_root);
    let dir = extensions_root(workspace_root).join(extension_id);
    let info = verify_extension_dir(&dir, workspace_root, &trusted);
    if info.manifest.is_none() && info.error.starts_with("manifest.json") {
        return Err(format!("EXTENSION_NOT_FOUND: {}", info.error));
    }
    Ok(info)
}

fn read_capped<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = (cap - out.len()).min(n);
                out.extend_from_slice(&buf[..take]);
                if out.len() >= cap {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    out
}

fn kill_group(pid: u32) {
    // SAFETY: sends SIGKILL only to the dedicated extension child process group.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

pub fn run_extension(
    workspace_root: &Path,
    extension_id: &str,
    args: &[String],
    timeout_ms: u64,
) -> Result<ExtensionRunResult, String> {
    if args.len() > 32 || args.iter().any(|a| a.len() > 1024 || a.contains('\0')) {
        return Err("INVALID_ARGUMENT: extension args exceed bounds".into());
    }
    let info = verify_extension(workspace_root, extension_id)?;
    let Some(manifest) = info.manifest.as_ref() else {
        return Err(format!("EXTENSION_INVALID: {}", info.error));
    };
    match info.status.as_str() {
        "verified" => {}
        "disabled" => return Err("EXTENSION_DISABLED: extension is disabled".into()),
        "unsigned" => return Err(format!("EXTENSION_UNSIGNED: {}", info.error)),
        "invalid_signature" => {
            return Err(format!("EXTENSION_SIGNATURE_INVALID: {}", info.error))
        }
        "untrusted_publisher" => {
            return Err(format!(
                "EXTENSION_UNTRUSTED_PUBLISHER: fingerprint {} is not trusted; add it to trusted_publishers",
                info.fingerprint
            ))
        }
        _ => return Err(format!("EXTENSION_INVALID: {}", info.error)),
    }
    if !manifest.permissions.iter().any(|p| p == &manifest.entry_kind) {
        return Err("EXTENSION_PERMISSION_DENIED: entry kind permission not declared".into());
    }
    let timeout_ms = if timeout_ms == 0 {
        EXTENSION_DEFAULT_TIMEOUT_MS
    } else {
        timeout_ms.min(EXTENSION_MAX_TIMEOUT_MS)
    };
    let started = Instant::now();
    let mut cmd = Command::new(&info.entry_path);
    cmd.args(args)
        .current_dir(workspace_root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("WRIGHT_WORKSPACE_ROOT", workspace_root.to_string_lossy().as_ref())
        .env("WRIGHT_EXTENSION_ID", &manifest.id)
        .env(
            "WRIGHT_EXTENSION_DIR",
            info.entry_path
                .parent()
                .unwrap_or(workspace_root)
                .to_string_lossy()
                .as_ref(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        cmd.env("HOME", home.trim());
    }
    // SAFETY: Async-signal-safe `setpgid(0, 0)` places the extension child in
    // its own process group so timeout/teardown reaps the whole tree.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                libc::_exit(125);
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("EXTENSION_SPAWN_FAILED: {e}"))?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = thread::spawn(move || match stdout {
        Some(s) => read_capped(s, EXTENSION_MAX_OUTPUT_BYTES),
        None => Vec::new(),
    });
    let err_thread = thread::spawn(move || match stderr {
        Some(s) => read_capped(s, EXTENSION_MAX_OUTPUT_BYTES),
        None => Vec::new(),
    });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    kill_group(pid);
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                kill_group(pid);
                let _ = child.wait();
                break None;
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let exit_code = status.and_then(|s| s.code()).unwrap_or(if timed_out { -9 } else { -1 });
    if timed_out {
        return Err(format!(
            "EXTENSION_TIMEOUT: extension exceeded {timeout_ms} ms (exit_code={exit_code})"
        ));
    }
    Ok(ExtensionRunResult {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    fn tmp_workspace(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "wright-ext-{tag}-{}-{}-{n}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(root.join(".wright/extensions")).expect("create workspace");
        root
    }

    fn build_signed_extension(
        ws: &Path,
        id: &str,
        auth: &PqTrustAuthority,
    ) -> PathBuf {
        let dir = ws.join(".wright/extensions").join(id);
        fs::create_dir_all(&dir).expect("create ext dir");
        let script = b"#!/bin/sh\nprintf 'ext-hello:%s:%s' \"$1\" \"$WRIGHT_EXTENSION_ID\"\n";
        let entry = dir.join("run.sh");
        fs::write(&entry, script).expect("write entry");
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).expect("chmod entry");
        let entry_hash = blake3_hex(script);
        let mut manifest = ExtensionManifest {
            schema: EXTENSION_SCHEMA.into(),
            id: id.into(),
            name: "Hello Viewer".into(),
            version: "1.0.0".into(),
            api_version: EXTENSION_API_VERSION,
            description: "Sample signed extension adding a viewer and command".into(),
            publisher: "Mallard Company".into(),
            permissions: vec!["command".into(), "viewer".into()],
            entry_kind: "command".into(),
            entry_exec: "run.sh".into(),
            entry_hash,
        };
        let canonical = manifest_canonical_bytes(&manifest);
        let root_hex = blake3_hex(&canonical);
        let sig = auth
            .sign_domain_root(EXTENSION_SIGN_DOMAIN, &root_hex)
            .expect("sign extension manifest");
        let json = format!(
            "{{\n  \"schema\": \"{}\",\n  \"id\": \"{}\",\n  \"name\": \"{}\",\n  \"version\": \"{}\",\n  \"api_version\": {},\n  \"description\": \"{}\",\n  \"publisher\": \"{}\",\n  \"permissions\": [{}],\n  \"entry_kind\": \"{}\",\n  \"entry_exec\": \"{}\",\n  \"entry_hash\": \"{}\"\n}}\n",
            manifest.schema,
            manifest.id,
            manifest.name,
            manifest.version,
            manifest.api_version,
            manifest.description,
            manifest.publisher,
            manifest
                .permissions
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", "),
            manifest.entry_kind,
            manifest.entry_exec,
            manifest.entry_hash
        );
        fs::write(dir.join("manifest.json"), json).expect("write manifest");
        fs::write(dir.join("manifest.pem"), auth.public_pem()).expect("write pem");
        fs::write(dir.join("manifest.sig"), &sig.signature_hex).expect("write sig");
        manifest.entry_hash = manifest_root_hex(&manifest);
        let _ = manifest;
        dir
    }

    #[test]
    fn signed_trusted_extension_runs_and_unsigned_or_tampered_is_refused() {
        let ws = tmp_workspace("signed");
        let auth = PqTrustAuthority::ephemeral().expect("ephemeral PQ authority");
        let dir = build_signed_extension(&ws, "com.mallard.hello-viewer", &auth);

        // Unsigned: no trust entry yet.
        let listed = discover_extensions(&ws);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, "untrusted_publisher");
        let refused = run_extension(&ws, "com.mallard.hello-viewer", &[], 1000)
            .expect_err("untrusted publisher must be refused");
        assert!(refused.starts_with("EXTENSION_UNTRUSTED_PUBLISHER"), "{refused}");

        // Trust the publisher fingerprint explicitly.
        fs::write(
            ws.join(".wright/extensions/trusted_publishers"),
            format!("{}\n", auth.public_fingerprint()),
        )
        .expect("write trust file");
        let listed = discover_extensions(&ws);
        assert_eq!(listed[0].status, "verified", "{:?}", listed[0]);
        assert!(listed[0].trusted);
        let run = run_extension(&ws, "com.mallard.hello-viewer", &["arg1".into()], 1000)
            .expect("trusted extension runs");
        assert_eq!(run.exit_code, 0);
        assert!(run.stdout.contains("ext-hello:arg1:com.mallard.hello-viewer"), "{run:?}");

        // Disabled marker blocks execution without touching workspace files.
        fs::write(ws.join(".wright/extensions/com.mallard.hello-viewer/.disabled"), b"")
            .expect("write disabled marker");
        let listed = discover_extensions(&ws);
        assert_eq!(listed[0].status, "disabled");
        let disabled_err = run_extension(&ws, "com.mallard.hello-viewer", &[], 1000)
            .expect_err("disabled extension refused");
        assert!(disabled_err.starts_with("EXTENSION_DISABLED"), "{disabled_err}");
        let _ = fs::remove_file(ws.join(".wright/extensions/com.mallard.hello-viewer/.disabled"));

        // Tampered entry is rejected by hash verification.
        fs::write(dir.join("run.sh"), b"#!/bin/sh\necho tampered\n").expect("tamper entry");
        let listed = discover_extensions(&ws);
        assert_eq!(listed[0].status, "invalid");
        let tamper_err = run_extension(&ws, "com.mallard.hello-viewer", &[], 1000)
            .expect_err("tampered extension refused");
        assert!(tamper_err.starts_with("EXTENSION_INVALID"), "{tamper_err}");

        // Unsigned directory (no pem/sig) is refused.
        let unsigned = ws.join(".wright/extensions/com.mallard.unsigned");
        fs::create_dir_all(&unsigned).expect("create unsigned ext");
        fs::copy(dir.join("run.sh"), unsigned.join("run.sh")).expect("copy script");
        fs::set_permissions(unsigned.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let hash = blake3_hex(&fs::read(unsigned.join("run.sh")).unwrap());
        fs::write(
            unsigned.join("manifest.json"),
            format!(
                "{{\"schema\":\"{EXTENSION_SCHEMA}\",\"id\":\"com.mallard.unsigned\",\"name\":\"Unsigned\",\"version\":\"0.1.0\",\"api_version\":1,\"description\":\"unsigned sample\",\"publisher\":\"Test\",\"permissions\":[\"command\"],\"entry_kind\":\"command\",\"entry_exec\":\"run.sh\",\"entry_hash\":\"{hash}\"}}"
            ),
        )
        .expect("write unsigned manifest");
        let listed = discover_extensions(&ws);
        let u = listed.iter().find(|e| e.id == "com.mallard.unsigned").expect("listed unsigned");
        assert_eq!(u.status, "unsigned");
        assert!(run_extension(&ws, "com.mallard.unsigned", &[], 1000)
            .expect_err("unsigned refused")
            .starts_with("EXTENSION_UNSIGNED"));

        // Removing extension dir leaves workspace files intact.
        fs::write(ws.join("README.md"), b"workspace content\n").expect("write workspace file");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(fs::read_to_string(ws.join("README.md")).unwrap(), "workspace content\n");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn repo_sample_extension_manifest_and_signature_verify() {
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root")
            .to_path_buf();
        let ext_dir = repo.join("integrations/extensions/com.mallard.hello-viewer");
        let pem = fs::read_to_string(ext_dir.join("manifest.pem")).expect("sample pem");
        let mut trusted = BTreeSet::new();
        trusted.insert(blake3_hex(pem.as_bytes()).to_ascii_lowercase());
        let info = verify_extension_dir(&ext_dir, &repo, &trusted);
        assert_eq!(info.status, "verified", "{info:?}");
        let manifest = info.manifest.expect("manifest");
        assert_eq!(manifest.id, "com.mallard.hello-viewer");
        assert_eq!(manifest.entry_kind, "command");
    }

    #[test]
    fn extension_timeout_kills_process_group() {
        let ws = tmp_workspace("timeout");
        let auth = PqTrustAuthority::ephemeral().expect("ephemeral PQ authority");
        let dir = ws.join(".wright/extensions/com.mallard.sleeper");
        fs::create_dir_all(&dir).expect("create ext");
        let script = b"#!/bin/sh\nsleep 5\n";
        fs::write(dir.join("run.sh"), script).expect("write script");
        fs::set_permissions(dir.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let mut manifest = ExtensionManifest {
            schema: EXTENSION_SCHEMA.into(),
            id: "com.mallard.sleeper".into(),
            name: "Sleeper".into(),
            version: "1.0.0".into(),
            api_version: EXTENSION_API_VERSION,
            description: "timeout probe".into(),
            publisher: "Mallard Company".into(),
            permissions: vec!["command".into()],
            entry_kind: "command".into(),
            entry_exec: "run.sh".into(),
            entry_hash: blake3_hex(script),
        };
        let root_hex = blake3_hex(&manifest_canonical_bytes(&manifest));
        let sig = auth.sign_domain_root(EXTENSION_SIGN_DOMAIN, &root_hex).unwrap();
        fs::write(
            dir.join("manifest.json"),
            format!(
                "{{\"schema\":\"{EXTENSION_SCHEMA}\",\"id\":\"com.mallard.sleeper\",\"name\":\"Sleeper\",\"version\":\"1.0.0\",\"api_version\":1,\"description\":\"timeout probe\",\"publisher\":\"Mallard Company\",\"permissions\":[\"command\"],\"entry_kind\":\"command\",\"entry_exec\":\"run.sh\",\"entry_hash\":\"{}\"}}",
                manifest.entry_hash
            ),
        )
        .unwrap();
        fs::write(dir.join("manifest.pem"), auth.public_pem()).unwrap();
        fs::write(dir.join("manifest.sig"), sig.signature_hex).unwrap();
        fs::write(
            ws.join(".wright/extensions/trusted_publishers"),
            format!("{}\n", auth.public_fingerprint()),
        )
        .unwrap();
        manifest.entry_hash.clear();
        let err = run_extension(&ws, "com.mallard.sleeper", &[], 120).expect_err("must timeout");
        assert!(err.starts_with("EXTENSION_TIMEOUT"), "{err}");
        let _ = fs::remove_dir_all(&ws);
    }
}
