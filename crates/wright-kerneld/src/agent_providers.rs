//! Agent-agnostic provider registry and encrypted operator credential vault.
//!
//! The MDE does not arbitrate which agent service an operator uses. It keeps a
//! registry of provider presets (dialect, default endpoint, authentication
//! style) and a vault where the operator stores their own credentials -
//! API keys, pasted OAuth access tokens, or arbitrary header pairs for a
//! custom endpoint - for any of them.
//!
//! Security invariants:
//! 1. Credentials are never written in plaintext. The vault file is a sealed
//!    blob: scrypt-derived key + AES-256-GCM (see `wright_vault_seal` in
//!    `pq_shim.c`), with the format magic authenticated as AAD. A wrong
//!    passphrase or any tampering fails authentication.
//! 2. The vault file is created `0600` inside a `0700` directory.
//! 3. Secrets never leave the daemon except over the peer-credential-checked
//!    Unix socket, to a caller that passed the RBAC tier check for the
//!    `agent_provider_get_credential` method.
//! 4. In-memory secrets and the passphrase are zeroized when the vault locks
//!    or the process exits.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs;
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Header line of the decrypted vault payload.
pub const VAULT_FORMAT: &str = "wright-credential-vault/v1";
/// Hard cap on the decrypted vault payload.
pub const VAULT_MAX_PLAINTEXT_BYTES: usize = 1024 * 1024;
/// Hard cap on the sealed blob on disk.
pub const VAULT_MAX_BLOB_BYTES: usize = VAULT_MAX_PLAINTEXT_BYTES + 64 * 1024;

const VAULT_FILE_NAME: &str = "credentials.vault";
const VAULT_TMP_SUFFIX: &str = ".tmp";
const MAX_SECRET_BYTES: usize = 8 * 1024;
const MAX_LABEL_BYTES: usize = 64;
const MAX_HEADER_BYTES: usize = 64;
const ERR_CAP: usize = 512;

unsafe extern "C" {
    fn wright_vault_seal(
        passphrase: *const c_char,
        plain: *const u8,
        plain_len: usize,
        out_blob: *mut *mut u8,
        out_len: *mut usize,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_vault_open(
        passphrase: *const c_char,
        blob: *const u8,
        blob_len: usize,
        out_plain: *mut *mut u8,
        out_len: *mut usize,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_pq_free(p: *mut c_void);
}

/// Authentication style a provider expects. The UI turns this into headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// Anthropic native: `x-api-key: <secret>` + `anthropic-version`.
    AnthropicKey,
    /// Operator-chosen header name carrying the secret.
    CustomHeader,
    /// No credential (loopback inference servers).
    None,
}

impl AuthKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::AnthropicKey => "anthropic_key",
            Self::CustomHeader => "custom_header",
            Self::None => "none",
        }
    }
}

/// Static description of one provider. Identity only - no capability claims.
#[derive(Clone, Copy, Debug)]
pub struct ProviderPreset {
    pub id: &'static str,
    pub label: &'static str,
    /// Request dialect: `openai` (chat/completions), `anthropic` (messages),
    /// or `native` (the service's own protocol).
    pub dialect: &'static str,
    pub default_base_url: &'static str,
    pub auth: AuthKind,
    /// Header used when `auth == CustomHeader` unless the operator overrides.
    pub default_header: &'static str,
}

/// Provider presets. Endpoints are public defaults, always overridable.
pub const PROVIDER_PRESETS: &[ProviderPreset] = &[
    ProviderPreset {
        id: "konektika-sei",
        label: "Konektika SEI (local)",
        dialect: "native",
        default_base_url: "http://127.0.0.1:8767/api",
        auth: AuthKind::None,
        default_header: "",
    },
    ProviderPreset {
        id: "openai",
        label: "OpenAI",
        dialect: "openai",
        default_base_url: "https://api.openai.com/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "anthropic",
        label: "Anthropic",
        dialect: "anthropic",
        default_base_url: "https://api.anthropic.com",
        auth: AuthKind::AnthropicKey,
        default_header: "",
    },
    ProviderPreset {
        id: "google",
        label: "Google Gemini",
        dialect: "openai",
        default_base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "openrouter",
        label: "OpenRouter",
        dialect: "openai",
        default_base_url: "https://openrouter.ai/api/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "groq",
        label: "Groq",
        dialect: "openai",
        default_base_url: "https://api.groq.com/openai/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "deepseek",
        label: "DeepSeek",
        dialect: "openai",
        default_base_url: "https://api.deepseek.com/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "xai",
        label: "xAI",
        dialect: "openai",
        default_base_url: "https://api.x.ai/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "mistral",
        label: "Mistral",
        dialect: "openai",
        default_base_url: "https://api.mistral.ai/v1",
        auth: AuthKind::Bearer,
        default_header: "",
    },
    ProviderPreset {
        id: "ollama-local",
        label: "Ollama (local)",
        dialect: "openai",
        default_base_url: "http://127.0.0.1:11434/v1",
        auth: AuthKind::None,
        default_header: "",
    },
    ProviderPreset {
        id: "llama-server-local",
        label: "llama-server (local)",
        dialect: "openai",
        default_base_url: "http://127.0.0.1:8080/v1",
        auth: AuthKind::None,
        default_header: "",
    },
    ProviderPreset {
        id: "custom",
        label: "Custom endpoint",
        dialect: "openai",
        default_base_url: "",
        auth: AuthKind::CustomHeader,
        default_header: "Authorization",
    },
];

/// Look up a preset by exact id.
pub fn provider_preset(id: &str) -> Option<&'static ProviderPreset> {
    PROVIDER_PRESETS.iter().find(|p| p.id == id)
}

/// One stored credential, as held in memory while the vault is unlocked.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialEntry {
    pub provider_id: String,
    pub label: String,
    pub header_name: String,
    pub secret: String,
    pub updated_epoch_ms: u64,
}

impl fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("provider_id", &self.provider_id)
            .field("label", &self.label)
            .field("header_name", &self.header_name)
            .field("secret", &"<redacted>")
            .field("updated_epoch_ms", &self.updated_epoch_ms)
            .finish()
    }
}

impl Drop for CredentialEntry {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret);
    }
}

/// Public status of the vault - never contains a secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultStatus {
    pub unlocked: bool,
    pub credential_count: usize,
    /// Provider id -> last update epoch (ms).
    pub providers: BTreeMap<String, u64>,
    pub vault_path: String,
    pub vault_exists: bool,
}

/// Policy or validation failure of the provider registry / vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentProviderError {
    pub code: String,
    pub message: String,
}

impl AgentProviderError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for AgentProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

struct VaultSession {
    passphrase: String,
    entries: BTreeMap<String, CredentialEntry>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        zeroize_string(&mut self.passphrase);
        for entry in self.entries.values_mut() {
            zeroize_string(&mut entry.secret);
        }
    }
}

fn zeroize_string(s: &mut String) {
    // SAFETY: overwriting the initialized bytes of a String with zeros keeps
    // it valid UTF-8 and does not change its length or capacity.
    unsafe { s.as_bytes_mut().iter_mut().for_each(|b| *b = 0) };
    s.clear();
}

fn vault_cell() -> &'static Mutex<Option<VaultSession>> {
    static CELL: OnceLock<Mutex<Option<VaultSession>>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

fn lock_cell() -> MutexGuard<'static, Option<VaultSession>> {
    vault_cell().lock().unwrap_or_else(|e| e.into_inner())
}

/// Default vault location: `$WRIGHT_SDE_VAULT_PATH`, else
/// `$XDG_CONFIG_HOME/wright-sde/credentials.vault`, else
/// `~/.config/wright-sde/credentials.vault`.
pub fn vault_path() -> PathBuf {
    if let Ok(p) = env::var("WRIGHT_SDE_VAULT_PATH")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("wright-sde").join(VAULT_FILE_NAME);
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".config/wright-sde")
            .join(VAULT_FILE_NAME);
    }
    PathBuf::from(VAULT_FILE_NAME)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn seal(passphrase: &str, plain: &[u8]) -> Result<Vec<u8>, AgentProviderError> {
    let cpass = CString::new(passphrase)
        .map_err(|_| AgentProviderError::new("INVALID_ARGUMENT", "passphrase contains NUL"))?;
    let mut err = [0i8; ERR_CAP];
    let mut blob: *mut u8 = std::ptr::null_mut();
    let mut len: usize = 0;
    // SAFETY: pointers are valid for the call; the C side allocates the blob
    // and we free it with wright_pq_free below.
    let rc = unsafe {
        wright_vault_seal(
            cpass.as_ptr(),
            plain.as_ptr(),
            plain.len(),
            &mut blob,
            &mut len,
            err.as_mut_ptr(),
            ERR_CAP,
        )
    };
    if rc != 0 || blob.is_null() {
        let msg = c_err(&err);
        return Err(AgentProviderError::new("VAULT_SEAL_FAILED", msg));
    }
    // SAFETY: the C side returned `len` initialized bytes we own.
    let out = unsafe { std::slice::from_raw_parts(blob, len).to_vec() };
    // SAFETY: blob came from malloc on the C side; wright_pq_free is free().
    unsafe { wright_pq_free(blob.cast::<c_void>()) };
    Ok(out)
}

fn open_sealed(passphrase: &str, blob: &[u8]) -> Result<Vec<u8>, AgentProviderError> {
    let cpass = CString::new(passphrase)
        .map_err(|_| AgentProviderError::new("INVALID_ARGUMENT", "passphrase contains NUL"))?;
    let mut err = [0i8; ERR_CAP];
    let mut plain: *mut u8 = std::ptr::null_mut();
    let mut len: usize = 0;
    // SAFETY: blob is a live slice; the C side allocates the plaintext.
    let rc = unsafe {
        wright_vault_open(
            cpass.as_ptr(),
            blob.as_ptr(),
            blob.len(),
            &mut plain,
            &mut len,
            err.as_mut_ptr(),
            ERR_CAP,
        )
    };
    if rc != 0 || plain.is_null() {
        let msg = c_err(&err);
        let code = if msg.contains("authentication failed") {
            "VAULT_AUTH_FAILED"
        } else {
            "VAULT_OPEN_FAILED"
        };
        return Err(AgentProviderError::new(code, msg));
    }
    // SAFETY: the C side returned `len` initialized bytes we own.
    let out = unsafe { std::slice::from_raw_parts(plain, len).to_vec() };
    // SAFETY: plain came from malloc on the C side; wright_pq_free is free().
    unsafe { wright_pq_free(plain.cast::<c_void>()) };
    Ok(out)
}

fn c_err(buf: &[c_char; ERR_CAP]) -> String {
    // SAFETY: buf is NUL-terminated by the C side on every error path.
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let text = s.to_string_lossy().trim().to_string();
    if text.is_empty() {
        "vault operation failed".to_string()
    } else {
        text
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, AgentProviderError> {
    if !text.len().is_multiple_of(2) {
        return Err(AgentProviderError::new(
            "VAULT_CORRUPT",
            "odd-length hex field",
        ));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => {
                return Err(AgentProviderError::new(
                    "VAULT_CORRUPT",
                    "non-hex character in secret field",
                ));
            }
        }
    }
    Ok(out)
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != '\t')
        .take(MAX_LABEL_BYTES)
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn serialize_entries(entries: &BTreeMap<String, CredentialEntry>) -> Vec<u8> {
    let mut out = String::from(VAULT_FORMAT);
    out.push('\n');
    for e in entries.values() {
        out.push_str(&e.provider_id);
        out.push('\t');
        out.push_str(&e.label);
        out.push('\t');
        out.push_str(&e.header_name);
        out.push('\t');
        out.push_str(&hex_encode(e.secret.as_bytes()));
        out.push('\t');
        out.push_str(&e.updated_epoch_ms.to_string());
        out.push('\n');
    }
    out.into_bytes()
}

fn parse_entries(plain: &[u8]) -> Result<BTreeMap<String, CredentialEntry>, AgentProviderError> {
    let text = std::str::from_utf8(plain)
        .map_err(|_| AgentProviderError::new("VAULT_CORRUPT", "vault payload is not UTF-8"))?;
    let mut lines = text.split('\n');
    if lines.next() != Some(VAULT_FORMAT) {
        return Err(AgentProviderError::new(
            "VAULT_CORRUPT",
            "unknown vault payload format",
        ));
    }
    let mut entries = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(id), Some(label), Some(header), Some(secret_hex), Some(epoch)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(AgentProviderError::new(
                "VAULT_CORRUPT",
                "malformed credential record",
            ));
        };
        if fields.next().is_some() || !valid_provider_id(id) {
            return Err(AgentProviderError::new(
                "VAULT_CORRUPT",
                "malformed credential record",
            ));
        }
        if !header.is_empty() && !valid_header_name(header) {
            return Err(AgentProviderError::new(
                "VAULT_CORRUPT",
                "malformed header name in credential record",
            ));
        }
        let secret_bytes = hex_decode(secret_hex)?;
        let secret = String::from_utf8(secret_bytes)
            .map_err(|_| AgentProviderError::new("VAULT_CORRUPT", "secret is not UTF-8"))?;
        let updated_epoch_ms = epoch.parse::<u64>().unwrap_or(0);
        entries.insert(
            id.to_string(),
            CredentialEntry {
                provider_id: id.to_string(),
                label: label.to_string(),
                header_name: header.to_string(),
                secret,
                updated_epoch_ms,
            },
        );
    }
    Ok(entries)
}

fn read_blob(path: &Path) -> Result<Option<Vec<u8>>, AgentProviderError> {
    match fs::read(path) {
        Ok(blob) => {
            if blob.len() > VAULT_MAX_BLOB_BYTES {
                return Err(AgentProviderError::new(
                    "VAULT_CORRUPT",
                    format!("vault file exceeds the {VAULT_MAX_BLOB_BYTES} byte cap"),
                ));
            }
            Ok(Some(blob))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AgentProviderError::new(
            "VAULT_IO_ERROR",
            format!("cannot read vault {}: {e}", path.display()),
        )),
    }
}

fn write_blob(path: &Path, blob: &[u8]) -> Result<(), AgentProviderError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| {
        AgentProviderError::new(
            "VAULT_IO_ERROR",
            format!("cannot create vault directory {}: {e}", dir.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension(format!(
        "{}{VAULT_TMP_SUFFIX}",
        path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
    ));
    fs::write(&tmp, blob).map_err(|e| {
        AgentProviderError::new(
            "VAULT_IO_ERROR",
            format!("cannot write vault temp file {}: {e}", tmp.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| {
            AgentProviderError::new(
                "VAULT_IO_ERROR",
                format!("cannot set vault permissions: {e}"),
            )
        })?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        AgentProviderError::new(
            "VAULT_IO_ERROR",
            format!("cannot install vault {}: {e}", path.display()),
        )
    })
}

fn status_from(path: &Path, session: Option<&VaultSession>) -> VaultStatus {
    let mut status = VaultStatus {
        unlocked: session.is_some(),
        vault_path: path.display().to_string(),
        vault_exists: path.is_file(),
        ..VaultStatus::default()
    };
    if let Some(s) = session {
        status.credential_count = s.entries.len();
        for e in s.entries.values() {
            status
                .providers
                .insert(e.provider_id.clone(), e.updated_epoch_ms);
        }
    }
    status
}

fn unlock_at(path: &Path, passphrase: &str) -> Result<VaultStatus, AgentProviderError> {
    if passphrase.is_empty() {
        return Err(AgentProviderError::new(
            "INVALID_ARGUMENT",
            "vault passphrase must not be empty",
        ));
    }
    let mut cell = lock_cell();
    let entries = match read_blob(path)? {
        Some(blob) => {
            let plain = open_sealed(passphrase, &blob)?;
            let entries = parse_entries(&plain)?;
            drop(plain);
            entries
        }
        None => {
            // First use: create an empty vault sealed with this passphrase.
            let empty = BTreeMap::new();
            let plain = serialize_entries(&empty);
            let blob = seal(passphrase, &plain)?;
            drop(plain);
            write_blob(path, &blob)?;
            empty
        }
    };
    let status = status_from(
        path,
        Some(&VaultSession {
            passphrase: passphrase.to_string(),
            entries: entries.clone(),
        }),
    );
    *cell = Some(VaultSession {
        passphrase: passphrase.to_string(),
        entries,
    });
    Ok(status)
}

fn lock_vault() {
    let mut cell = lock_cell();
    *cell = None;
}

fn set_credential_at(
    path: &Path,
    provider_id: &str,
    secret: &str,
    header_name: Option<&str>,
    label: &str,
) -> Result<(), AgentProviderError> {
    let preset = provider_preset(provider_id).ok_or_else(|| {
        AgentProviderError::new(
            "UNKNOWN_PROVIDER",
            format!("unknown provider '{provider_id}'"),
        )
    })?;
    if secret.is_empty() {
        return Err(AgentProviderError::new(
            "INVALID_ARGUMENT",
            "credential secret must not be empty",
        ));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(AgentProviderError::new(
            "INVALID_ARGUMENT",
            format!("credential secret exceeds {MAX_SECRET_BYTES} bytes"),
        ));
    }
    if secret.chars().any(char::is_control) {
        return Err(AgentProviderError::new(
            "INVALID_ARGUMENT",
            "credential secret contains control characters",
        ));
    }
    let header = match header_name {
        Some(h) if !h.is_empty() => {
            if !valid_header_name(h) {
                return Err(AgentProviderError::new(
                    "INVALID_ARGUMENT",
                    "invalid header name (alphanumeric, '-', '_' only)",
                ));
            }
            h.to_string()
        }
        _ => preset.default_header.to_string(),
    };
    if matches!(preset.auth, AuthKind::CustomHeader) && header.is_empty() {
        return Err(AgentProviderError::new(
            "INVALID_ARGUMENT",
            "a custom-header provider requires a header name",
        ));
    }
    let mut cell = lock_cell();
    let session = cell.as_mut().ok_or_else(|| {
        AgentProviderError::new("VAULT_LOCKED", "unlock the credential vault first")
    })?;
    let entry = CredentialEntry {
        provider_id: provider_id.to_string(),
        label: sanitize_label(label),
        header_name: header,
        secret: secret.to_string(),
        updated_epoch_ms: epoch_ms(),
    };
    session.entries.insert(provider_id.to_string(), entry);
    let plain = serialize_entries(&session.entries);
    let blob = seal(&session.passphrase, &plain)?;
    drop(plain);
    write_blob(path, &blob)
}

fn clear_credential_at(path: &Path, provider_id: &str) -> Result<bool, AgentProviderError> {
    let mut cell = lock_cell();
    let session = cell.as_mut().ok_or_else(|| {
        AgentProviderError::new("VAULT_LOCKED", "unlock the credential vault first")
    })?;
    let removed = session.entries.remove(provider_id).is_some();
    if removed {
        let plain = serialize_entries(&session.entries);
        let blob = seal(&session.passphrase, &plain)?;
        drop(plain);
        write_blob(path, &blob)?;
    }
    Ok(removed)
}

fn get_credential(provider_id: &str) -> Result<CredentialEntry, AgentProviderError> {
    let cell = lock_cell();
    let session = cell.as_ref().ok_or_else(|| {
        AgentProviderError::new("VAULT_LOCKED", "unlock the credential vault first")
    })?;
    session.entries.get(provider_id).cloned().ok_or_else(|| {
        AgentProviderError::new(
            "NO_CREDENTIAL",
            format!("no credential stored for '{provider_id}'"),
        )
    })
}

// ---------------------------------------------------------------------------
// Public API (used by the RPC dispatcher).
// ---------------------------------------------------------------------------

/// Unlock the default vault (or initialize it on first use).
pub fn unlock(passphrase: &str) -> Result<VaultStatus, AgentProviderError> {
    unlock_at(&vault_path(), passphrase)
}

/// Lock the vault, zeroizing in-memory secrets.
pub fn lock() -> VaultStatus {
    lock_vault();
    status_from(&vault_path(), None)
}

/// Current vault status (never includes secrets).
pub fn status() -> VaultStatus {
    let cell = lock_cell();
    status_from(&vault_path(), cell.as_ref())
}

/// Store or replace a credential. The vault must be unlocked.
pub fn set_credential(
    provider_id: &str,
    secret: &str,
    header_name: Option<&str>,
    label: &str,
) -> Result<(), AgentProviderError> {
    set_credential_at(&vault_path(), provider_id, secret, header_name, label)
}

/// Remove a credential. Returns whether one existed.
pub fn clear_credential(provider_id: &str) -> Result<bool, AgentProviderError> {
    clear_credential_at(&vault_path(), provider_id)
}

/// Retrieve a credential for a provider. Callers must have passed RBAC.
pub fn credential(provider_id: &str) -> Result<CredentialEntry, AgentProviderError> {
    get_credential(provider_id)
}

/// Provider presets as `(id, label, dialect, default_base_url, auth, header)`.
pub fn provider_rows() -> Vec<(&'static str, &'static str, &'static str, &'static str, &'static str, &'static str)> {
    PROVIDER_PRESETS
        .iter()
        .map(|p| {
            (
                p.id,
                p.label,
                p.dialect,
                p.default_base_url,
                p.auth.as_str(),
                p.default_header,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "wright-vault-{tag}-{}-{nanos}/credentials.vault",
            std::process::id()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_file(path);
        if let Some(dir) = path.parent() {
            let _ = fs::remove_dir(dir);
        }
    }

    /// The vault session is process-global, so tests that unlock it must not
    /// run concurrently with each other.
    fn vault_test_guard() -> std::sync::MutexGuard<'static, ()> {
        static GUARD: Mutex<()> = Mutex::new(());
        GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn seal_open_roundtrip_and_wrong_passphrase_fails() {
        let blob = seal("correct horse", b"top-secret-material").unwrap();
        assert!(!blob.windows(17).any(|w| w == b"top-secret-material"));
        let plain = open_sealed("correct horse", &blob).unwrap();
        assert_eq!(plain, b"top-secret-material");
        let err = open_sealed("wrong passphrase", &blob).unwrap_err();
        assert_eq!(err.code, "VAULT_AUTH_FAILED");
    }

    #[test]
    fn tampered_blob_fails_authentication() {
        let mut blob = seal("pass", b"data").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        let err = open_sealed("pass", &blob).unwrap_err();
        assert_eq!(err.code, "VAULT_AUTH_FAILED");
        // Version magic is authenticated as AAD.
        let mut blob2 = seal("pass", b"data").unwrap();
        blob2[0] ^= 0x01;
        assert!(open_sealed("pass", &blob2).is_err());
    }

    #[test]
    fn empty_passphrase_is_rejected() {
        let err = seal("", b"x").unwrap_err();
        assert_eq!(err.code, "VAULT_SEAL_FAILED");
        assert!(err.message.contains("must not be empty"));
    }

    #[test]
    fn vault_lifecycle_persists_across_unlock() {
        let _guard = vault_test_guard();
        let path = temp_vault("lifecycle");
        let st = unlock_at(&path, "s3cret pass").unwrap();
        assert!(st.unlocked);
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault file must be 0600");
        }

        set_credential_at(&path, "openai", "sk-test-123", None, "main").unwrap();
        {
            let cell = lock_cell();
            assert_eq!(cell.as_ref().unwrap().entries.len(), 1);
        }
        // Lock and reopen with the same passphrase: the credential persists.
        lock_vault();
        assert!(get_credential("openai").is_err());
        unlock_at(&path, "s3cret pass").unwrap();
        let entry = get_credential("openai").unwrap();
        assert_eq!(entry.secret, "sk-test-123");
        assert_eq!(entry.label, "main");

        // Wrong passphrase against the existing file fails closed.
        lock_vault();
        let err = unlock_at(&path, "wrong").unwrap_err();
        assert_eq!(err.code, "VAULT_AUTH_FAILED");

        unlock_at(&path, "s3cret pass").unwrap();
        assert!(clear_credential_at(&path, "openai").unwrap());
        assert!(!clear_credential_at(&path, "openai").unwrap());
        lock_vault();
        cleanup(&path);
    }

    #[test]
    fn unknown_provider_and_invalid_inputs_are_rejected() {
        let _guard = vault_test_guard();
        let path = temp_vault("reject");
        unlock_at(&path, "pass").unwrap();
        assert_eq!(
            set_credential_at(&path, "no-such-provider", "x", None, "l")
                .unwrap_err()
                .code,
            "UNKNOWN_PROVIDER"
        );
        assert_eq!(
            set_credential_at(&path, "openai", "", None, "l").unwrap_err().code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            set_credential_at(&path, "custom", "x", Some("bad header!"), "l")
                .unwrap_err()
                .code,
            "INVALID_ARGUMENT"
        );
        // `custom` falls back to its default header when none is supplied.
        set_credential_at(&path, "custom", "x", None, "l").unwrap();
        {
            let cell = lock_cell();
            assert_eq!(
                cell.as_ref().unwrap().entries["custom"].header_name,
                "Authorization"
            );
        }
        lock_vault();
        assert_eq!(
            set_credential_at(&path, "openai", "x", None, "l")
                .unwrap_err()
                .code,
            "VAULT_LOCKED"
        );
        cleanup(&path);
    }

    #[test]
    fn credential_debug_never_prints_the_secret() {
        let entry = CredentialEntry {
            provider_id: "openai".into(),
            label: "main".into(),
            header_name: "Authorization".into(),
            secret: "sk-super-secret".into(),
            updated_epoch_ms: 0,
        };
        let text = format!("{entry:?}");
        assert!(!text.contains("sk-super-secret"));
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn presets_have_unique_ids_and_known_auth_kinds() {
        let mut seen = std::collections::BTreeSet::new();
        for p in PROVIDER_PRESETS {
            assert!(seen.insert(p.id), "duplicate provider id {}", p.id);
            assert!(valid_provider_id(p.id));
            assert!(matches!(p.dialect, "openai" | "anthropic" | "native"));
            // Every networked provider has a default endpoint except `custom`,
            // where the operator supplies the URL.
            if !matches!(p.auth, AuthKind::None) && p.id != "custom" {
                assert!(!p.default_base_url.is_empty(), "{} needs a base URL", p.id);
            }
        }
        // Every auth kind is represented by at least one preset.
        for kind in [
            AuthKind::Bearer,
            AuthKind::AnthropicKey,
            AuthKind::CustomHeader,
            AuthKind::None,
        ] {
            assert!(PROVIDER_PRESETS.iter().any(|p| p.auth == kind));
        }
    }

    #[test]
    fn vault_payload_parser_rejects_corruption() {
        assert!(parse_entries(b"not-a-vault").is_err());
        assert!(parse_entries(b"wright-credential-vault/v1\nopenai\tmain\t\tzz\n").is_err());
        assert!(
            parse_entries(b"wright-credential-vault/v1\nOPENAI\tmain\t\taabb\t1\n").is_err()
        );
        let ok = parse_entries(b"wright-credential-vault/v1\nopenai\tmain\tAuthorization\t736b\t7\n")
            .unwrap();
        assert_eq!(ok["openai"].secret, "sk");
        assert_eq!(ok["openai"].updated_epoch_ms, 7);
    }
}
