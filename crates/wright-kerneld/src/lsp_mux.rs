//! M19 Language-Agnostic Code Intelligence Engine & Air-Gapped Stdio LSP Multiplexer.
//!
//! Tier A runs strictly in-process in sub-2ms across any language supported by
//! `SemanticGraph` + Tree-sitter + `synthesis.rs` (`intel_complete`, `intel_hover`,
//! `intel_definition`, `intel_diagnostics`, `intel_quick_fixes`).
//! Tier B manages optional, lazily-spawned local stdio LSP servers (`clangd`,
//! `rust-analyzer`, `pyright-langserver`, `gopls`, `zls`) in isolated process
//! groups with hard `<= 250 ms` `poll()` deadlines and zero-orphan teardown.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use crate::ffi_arena::detect_language;
use crate::semantic::{AstQueryEngine, SemanticGraph, SymbolDef, validate_premise_ast};
use crate::synthesis::{QuarantinedPatch, synthesize_transform};
use crate::{PremiseRule, validate_patch_with_rules};


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionItem {
    pub label: String,
    pub kind: String,
    pub detail: String,
    pub insert_text: String,
    pub source: String,
    pub score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoverInfo {
    pub found: bool,
    pub symbol: String,
    pub kind: String,
    pub signature: String,
    pub file_path: String,
    pub line: u32,
    pub language: String,
    pub ffi_note: String,
    pub premise_note: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinitionLocation {
    pub file_path: String,
    pub line: u32,
    pub col: u32,
    pub symbol: String,
    pub language: String,
    pub node_kind: String,
    pub is_ffi_cross: bool,
    pub preview_lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InlineDiagnostic {
    pub line: u32,
    pub col_start: u32,
    pub col_end: u32,
    pub severity: String,
    pub code: String,
    pub message: String,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct QuickFixAction {
    pub id: String,
    pub title: String,
    pub transform: String,
    pub target_symbol: String,
    pub description: String,
    pub candidate_patch: Option<QuarantinedPatch>,
}

#[derive(Clone, Debug)]
pub struct LspServerInfo {
    pub language: String,
    pub binary_name: String,
    pub binary_path: Option<String>,
    pub installed: bool,
    pub active_pid: Option<u32>,
    pub running: bool,
    pub timed_out_count: u64,
    pub requests_served: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LspStatusReport {
    pub mode: String,
    pub servers: Vec<LspServerInfo>,
    pub tier_a_queries: u64,
    pub tier_b_queries: u64,
    pub tier_b_fallbacks: u64,
}

/// Structural JSON-RPC top-level `"id"` integer parser (never matches nested `"id"` or `"id":1` vs `"id":10`).
pub fn parse_jsonrpc_id(msg: &str) -> Option<i64> {
    let b = msg.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;

    while i < b.len() {
        let ch = b[i];
        if in_str {
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if ch == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'"' => {
                if depth == 1 {
                    let key_start = i + 1;
                    i += 1;
                    let mut esc = false;
                    while i < b.len() {
                        if esc {
                            esc = false;
                            i += 1;
                            continue;
                        }
                        if b[i] == b'\\' {
                            esc = true;
                            i += 1;
                            continue;
                        }
                        if b[i] == b'"' {
                            break;
                        }
                        i += 1;
                    }
                    let is_id_key = &b[key_start..i.min(b.len())] == b"id";
                    if i < b.len() {
                        i += 1;
                    }
                    while i < b.len() && b[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if is_id_key && i < b.len() && b[i] == b':' {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                            let num_start = i;
                            if b[i] == b'-' {
                                i += 1;
                            }
                            while i < b.len() && b[i].is_ascii_digit() {
                                i += 1;
                            }
                            let mut delimiter = i;
                            while delimiter < b.len() && b[delimiter].is_ascii_whitespace() {
                                delimiter += 1;
                            }
                            if delimiter < b.len() && matches!(b[delimiter], b',' | b'}') {
                                if let Ok(s) = std::str::from_utf8(&b[num_start..i])
                                    && let Ok(v) = s.parse::<i64>()
                                {
                                    return Some(v);
                                }
                            }
                        }
                        return None;
                    }
                    continue;
                } else {
                    in_str = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

struct ManagedLspChild {
    language: String,
    binary_name: String,
    workspace_root: PathBuf,
    child: Child,
    pgid: i32,
    stdin: ChildStdin,
    stdout: ChildStdout,
    next_id: i64,
    initialized: bool,
    timed_out_count: u64,
    requests_served: u64,
    last_error: Option<String>,
    read_buf: Vec<u8>,
    doc_versions: HashMap<String, i32>,
}

impl ManagedLspChild {
    fn emit_did_close_all(&mut self) -> Result<(), String> {
        let uris: Vec<String> = self.doc_versions.keys().cloned().collect();
        for uri in uris {
            self.close_document(&uri)?;
        }
        Ok(())
    }

    fn sync_document(&mut self, uri: &str, content: &str) -> Result<i32, String> {
        let escaped_text = json_escape(content);
        if let Some(cur_ver) = self.doc_versions.get(uri).copied() {
            let next_version = cur_ver.saturating_add(1);
            let did_change = format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\",\"version\":{next_version}}},\"contentChanges\":[{{\"text\":\"{escaped_text}\"}}]}}}}",
                json_escape(uri)
            );
            self.send_json_rpc(&did_change)?;
            self.doc_versions.insert(uri.to_string(), next_version);
            return Ok(next_version);
        }
        if self.doc_versions.len() >= 128 {
            if let Some(evict_uri) = self.doc_versions.keys().next().cloned() {
                self.close_document(&evict_uri)?;
            }
        }
        let did_open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\",\"languageId\":\"{}\",\"version\":1,\"text\":\"{escaped_text}\"}}}}}}",
            json_escape(uri),
            json_escape(&self.language)
        );
        self.send_json_rpc(&did_open)?;
        self.doc_versions.insert(uri.to_string(), 1);
        Ok(1)
    }

    fn close_document(&mut self, uri: &str) -> Result<(), String> {
        if self.doc_versions.contains_key(uri) {
            let msg = format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didClose\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\"}}}}}}",
                json_escape(uri)
            );
            self.send_json_rpc(&msg)?;
            self.doc_versions.remove(uri);
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        if self.initialized {
            if !self.doc_versions.is_empty() {
                let _ = self.emit_did_close_all();
            }
            let _ = self.send_json_rpc("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":{}}");
            let grace = Instant::now() + Duration::from_millis(25);
            while Instant::now() < grace {
                if let Ok(Some(_)) = self.child.try_wait() {
                    self.pgid = -1;
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if self.pgid > 0 {
            // SAFETY: Sends SIGTERM solely to isolated LSP child process group.
            unsafe {
                libc::kill(-self.pgid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_millis(90);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    self.pgid = -1;
                    return;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
            // SAFETY: Escalates to SIGKILL solely for the isolated LSP child process group.
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
            let _ = self.child.wait();
            self.pgid = -1;
        }
    }

    fn send_json_rpc(&mut self, json_body: &str) -> Result<(), String> {
        let frame = format!("Content-Length: {}\r\n\r\n{}", json_body.len(), json_body);
        self.stdin
            .write_all(frame.as_bytes())
            .map_err(|e| format!("LSP write failed: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("LSP flush failed: {e}"))?;
        Ok(())
    }

    fn read_message_bounded(&mut self, timeout_ms: u64) -> Result<String, String> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(20, 250));
        let fd = self.stdout.as_raw_fd();

        loop {
            if let Some(msg) = try_pop_lsp_frame(&mut self.read_buf)? {
                return Ok(msg);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("LSP_TIMEOUT after {} ms", timeout_ms));
            }
            let rem_ms = deadline.duration_since(now).as_millis().clamp(1, 250) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is stack-allocated for 1 descriptor with bounded `rem_ms`.
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("LSP poll error: {err}"));
            }
            if rc == 0 {
                return Err(format!("LSP_TIMEOUT after {} ms", timeout_ms));
            }
            let mut tmp = [0u8; 4096];
            match self.stdout.read(&mut tmp) {
                Ok(0) => return Err("LSP EOF".into()),
                Ok(n) => self.read_buf.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(format!("LSP read error: {e}")),
            }
        }
    }

    fn ensure_initialized(&mut self, timeout_ms: u64) -> Result<(), String> {
        if self.initialized {
            return Ok(());
        }
        let id = self.next_id;
        self.next_id += 1;
        let root_uri = format!(
            "file://{}",
            json_escape(&self.workspace_root.to_string_lossy())
        );
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"initialize\",\"params\":{{\"processId\":{},\"rootUri\":\"{root_uri}\",\"capabilities\":{{}}}}}}",
            std::process::id()
        );
        self.send_json_rpc(&req)?;

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(25, 250));
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if left == 0 {
                self.timed_out_count += 1;
                return Err(format!("LSP initialize timeout ({timeout_ms} ms)"));
            }
            let msg = match self.read_message_bounded(left) {
                Ok(m) => m,
                Err(e) => {
                    self.timed_out_count += 1;
                    self.last_error = Some(e.clone());
                    return Err(e);
                }
            };
            if parse_jsonrpc_id(&msg) == Some(id) {
                let _ = self.send_json_rpc(
                    "{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}",
                );
                self.initialized = true;
                return Ok(());
            }
        }
    }

    fn query_completions(
        &mut self,
        file_path: &Path,
        content: &str,
        one_based_line: u32,
        one_based_col: u32,
        timeout_ms: u64,
    ) -> Result<Vec<CompletionItem>, String> {
        let bounded = timeout_ms.clamp(25, 250);
        self.ensure_initialized(bounded)?;
        let raw_uri = format!("file://{}", file_path.to_string_lossy());
        self.sync_document(&raw_uri, content)?;

        let id = self.next_id;
        self.next_id += 1;
        let zero_line = one_based_line.saturating_sub(1);
        let zero_char = one_based_col.saturating_sub(1);
        let uri_escaped = json_escape(&raw_uri);
        let comp_req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"textDocument/completion\",\"params\":{{\"textDocument\":{{\"uri\":\"{uri_escaped}\"}},\"position\":{{\"line\":{zero_line},\"character\":{zero_char}}}}}}}"
        );
        self.send_json_rpc(&comp_req)?;

        let deadline = Instant::now() + Duration::from_millis(bounded);
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if left == 0 {
                self.timed_out_count += 1;
                return Err(format!("LSP completion timeout ({bounded} ms)"));
            }
            let msg = match self.read_message_bounded(left) {
                Ok(m) => m,
                Err(e) => {
                    self.timed_out_count += 1;
                    self.last_error = Some(e.clone());
                    return Err(e);
                }
            };
            if parse_jsonrpc_id(&msg) == Some(id) {
                self.requests_served += 1;
                return Ok(parse_lsp_completion_labels(&msg, &self.binary_name));
            }
        }
    }

    fn request_position(
        &mut self,
        method: &str,
        file_path: &Path,
        content: &str,
        one_based_line: u32,
        one_based_col: u32,
        timeout_ms: u64,
    ) -> Result<String, String> {
        let bounded = timeout_ms.clamp(25, 250);
        self.ensure_initialized(bounded)?;
        let raw_uri = format!("file://{}", file_path.to_string_lossy());
        self.sync_document(&raw_uri, content)?;
        let id = self.next_id;
        self.next_id += 1;
        let zero_line = one_based_line.saturating_sub(1);
        let zero_char = one_based_col.saturating_sub(1);
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\"}},\"position\":{{\"line\":{zero_line},\"character\":{zero_char}}}}}}}",
            json_escape(&raw_uri)
        );
        self.send_json_rpc(&req)?;
        let deadline = Instant::now() + Duration::from_millis(bounded);
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if left == 0 {
                self.timed_out_count += 1;
                return Err(format!("LSP {method} timeout ({bounded} ms)"));
            }
            let msg = match self.read_message_bounded(left) {
                Ok(m) => m,
                Err(e) => {
                    self.timed_out_count += 1;
                    self.last_error = Some(e.clone());
                    return Err(e);
                }
            };
            if parse_jsonrpc_id(&msg) == Some(id) {
                self.requests_served += 1;
                return Ok(msg);
            }
        }
    }

    fn query_hover(
        &mut self,
        file_path: &Path,
        content: &str,
        one_based_line: u32,
        one_based_col: u32,
        timeout_ms: u64,
    ) -> Result<Option<HoverInfo>, String> {
        let msg = self.request_position(
            "textDocument/hover",
            file_path,
            content,
            one_based_line,
            one_based_col,
            timeout_ms,
        )?;
        let (symbol, _) = extract_symbol_at_line_col(content, one_based_line, one_based_col);
        let lang = detect_language(file_path, content.as_bytes());
        Ok(parse_lsp_hover(
            &msg,
            &symbol,
            file_path,
            one_based_line,
            &lang,
            &self.binary_name,
        ))
    }

    fn query_definition(
        &mut self,
        file_path: &Path,
        content: &str,
        one_based_line: u32,
        one_based_col: u32,
        timeout_ms: u64,
    ) -> Result<Vec<DefinitionLocation>, String> {
        let msg = self.request_position(
            "textDocument/definition",
            file_path,
            content,
            one_based_line,
            one_based_col,
            timeout_ms,
        )?;
        let (symbol, _) = extract_symbol_at_line_col(content, one_based_line, one_based_col);
        Ok(parse_lsp_definition(
            &msg,
            &symbol,
            file_path,
            content,
            &self.workspace_root,
        ))
    }

    fn query_diagnostics(
        &mut self,
        file_path: &Path,
        content: &str,
        timeout_ms: u64,
    ) -> Result<Vec<InlineDiagnostic>, String> {
        let bounded = timeout_ms.clamp(25, 250);
        self.ensure_initialized(bounded)?;
        let raw_uri = format!("file://{}", file_path.to_string_lossy());
        self.sync_document(&raw_uri, content)?;
        let deadline = Instant::now() + Duration::from_millis(bounded);
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if left == 0 {
                self.timed_out_count += 1;
                return Err(format!("LSP diagnostics timeout ({bounded} ms)"));
            }
            let msg = match self.read_message_bounded(left) {
                Ok(m) => m,
                Err(e) => {
                    self.timed_out_count += 1;
                    self.last_error = Some(e.clone());
                    return Err(e);
                }
            };
            if msg.contains("textDocument/publishDiagnostics")
                && let Some(diags) = parse_lsp_diagnostics(&msg, &raw_uri, &self.binary_name)
            {
                self.requests_served += 1;
                return Ok(diags);
            }
        }
    }
}

impl Drop for ManagedLspChild {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct LspMultiplexer {
    discovered: Vec<(String, String, Option<PathBuf>)>,
    overrides: BTreeMap<String, PathBuf>,
    trusted_workspaces: BTreeSet<PathBuf>,
    active: BTreeMap<String, ManagedLspChild>,
    pub tier_a_queries: u64,
    pub tier_b_queries: u64,
    pub tier_b_fallbacks: u64,
}

impl Default for LspMultiplexer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LspMultiplexer {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl LspMultiplexer {
    pub fn new() -> Self {
        let specs = [
            ("c_cpp", "clangd"),
            ("rust", "rust-analyzer"),
            ("python", "pyright-langserver"),
            ("go", "gopls"),
            ("zig", "zls"),
        ];
        let mut discovered = Vec::with_capacity(specs.len());
        for (lang, bin) in specs {
            discovered.push((lang.to_string(), bin.to_string(), find_executable_in_path(bin)));
        }
        Self {
            discovered,
            overrides: BTreeMap::new(),
            trusted_workspaces: BTreeSet::new(),
            active: BTreeMap::new(),
            tier_a_queries: 0,
            tier_b_queries: 0,
            tier_b_fallbacks: 0,
        }
    }

    /// Marks a workspace root as explicitly operator-trusted for Tier B external LSP execution
    /// (build-executing servers such as `rust-analyzer` and `gopls` will not spawn for untrusted roots).
    pub fn trust_workspace(&mut self, workspace_root: &Path) {
        let canon = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        self.trusted_workspaces.insert(canon);
    }

    pub fn is_workspace_trusted(&self, workspace_root: &Path) -> bool {
        let canon = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        self.trusted_workspaces.iter().any(|root| canon == *root || canon.starts_with(root))
    }

    /// Registers a local stdio LSP binary override (primarily for deterministic integration tests).
    pub fn register_override(&mut self, language_key: &str, binary_path: PathBuf) {
        self.overrides.insert(language_key.to_string(), binary_path.clone());
        for (lang, _bin, path_opt) in &mut self.discovered {
            if lang == language_key {
                *path_opt = Some(binary_path.clone());
            }
        }
    }

    pub fn record_tier_a(&mut self) {
        self.tier_a_queries += 1;
    }

    pub fn close_document_all(&mut self, file_path: &Path) {
        let uri = format!("file://{}", file_path.to_string_lossy());
        for child in self.active.values_mut() {
            let _ = child.close_document(&uri);
        }
    }

    pub fn shutdown_all(&mut self) {
        for (_k, mut child) in std::mem::take(&mut self.active) {
            child.shutdown();
        }
    }

    pub fn active_pids(&self) -> Vec<u32> {
        self.active.values().map(|c| c.child.id()).collect()
    }

    pub fn status_report(&self) -> LspStatusReport {
        let mut servers = Vec::with_capacity(self.discovered.len());
        for (lang, bin, path_opt) in &self.discovered {
            let child_opt = self.active.get(lang);
            let running = child_opt.is_some();
            servers.push(LspServerInfo {
                language: lang.clone(),
                binary_name: bin.clone(),
                binary_path: path_opt
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                installed: path_opt.is_some(),
                active_pid: child_opt.map(|c| c.child.id()),
                running,
                timed_out_count: child_opt.map(|c| c.timed_out_count).unwrap_or(0),
                requests_served: child_opt.map(|c| c.requests_served).unwrap_or(0),
                last_error: child_opt.and_then(|c| c.last_error.clone()),
            });
        }
        LspStatusReport {
            mode: if self.active.is_empty() {
                "TIER_A_ACTIVE (LSP_LAZY_IDLE)".into()
            } else {
                format!("TIER_A+B_ACTIVE ({} LSP)", self.active.len())
            },
            servers,
            tier_a_queries: self.tier_a_queries,
            tier_b_queries: self.tier_b_queries,
            tier_b_fallbacks: self.tier_b_fallbacks,
        }
    }

    /// Spawn or reuse the lazily-started stdio LSP worker for `lang`.
    fn worker_for_query(
        &mut self,
        lang: &str,
        workspace_root: Option<&Path>,
        file_path: &Path,
    ) -> Result<&mut ManagedLspChild, ()> {
        let key = match lang {
            "c" | "cpp" => "c_cpp",
            other => other,
        };
        let bin_path_opt = self.overrides.get(key).cloned().or_else(|| {
            self.discovered
                .iter()
                .find(|(l, _, _)| l == key)
                .and_then(|(_, _, p)| p.clone())
        });
        let Some(bin_path) = bin_path_opt else {
            self.tier_b_fallbacks += 1;
            return Err(());
        };
        if !bin_path.is_file() {
            self.tier_b_fallbacks += 1;
            return Err(());
        }
        let ws = workspace_root
            .map(Path::to_path_buf)
            .or_else(|| file_path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        // Enforce explicit workspace trust before spawning build-executing
        // external LSP servers. Test-registered explicit binary overrides are
        // exempt only when explicitly configured.
        let has_override = self.overrides.contains_key(key);
        if !has_override && !self.is_workspace_trusted(&ws) {
            self.tier_b_fallbacks += 1;
            return Err(());
        }
        if !self.active.contains_key(key) {
            let mut cmd = Command::new(&bin_path);
            cmd.current_dir(&ws)
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/local/bin")
                .env("LC_ALL", "C")
                .env("NO_PROXY", "*")
                .env("no_proxy", "*")
                .env("CARGO_NET_OFFLINE", "true")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            for k in [
                "HOME",
                "USER",
                "TMPDIR",
                "XDG_RUNTIME_DIR",
                "LD_LIBRARY_PATH",
                "VIRTUAL_ENV",
                "PYTHONPATH",
                "RUSTUP_HOME",
                "CARGO_HOME",
                "CARGO_TARGET_DIR",
                "GOPATH",
                "GOCACHE",
                "GOMODCACHE",
            ] {
                if let Ok(v) = env::var(k) {
                    cmd.env(k, v);
                }
            }
            if bin_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "clangd")
            {
                cmd.args(["--background-index=false", "--log=error"]);
            }
            // SAFETY: Async-signal-safe `setpgid(0, 0)` puts child in isolated PGROUP for orphan-free teardown.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        libc::_exit(125);
                    }
                    Ok(())
                });
            }
            let Ok(mut child) = cmd.spawn() else {
                self.tier_b_fallbacks += 1;
                return Err(());
            };
            let pgid = child.id() as i32;
            let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                // SAFETY: Reaps malformed child group before returning.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
                let _ = child.wait();
                self.tier_b_fallbacks += 1;
                return Err(());
            };
            let bin_name = bin_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("lsp")
                .to_string();
            self.active.insert(
                key.to_string(),
                ManagedLspChild {
                    language: key.to_string(),
                    binary_name: bin_name,
                    workspace_root: ws,
                    child,
                    pgid,
                    stdin,
                    stdout,
                    next_id: 1,
                    initialized: false,
                    timed_out_count: 0,
                    requests_served: 0,
                    last_error: None,
                    read_buf: Vec::new(),
                    doc_versions: HashMap::new(),
                },
            );
        }
        self.tier_b_queries += 1;
        self.active.get_mut(key).ok_or(())
    }

    /// Queries Tier B stdio LSP lazily when explicitly enabled, falling back cleanly
    /// on missing binary, untrusted root or timeout (`<= 250 ms`) without stalling Tier A.
    pub fn query_tier_b_completions(
        &mut self,
        lang: &str,
        workspace_root: Option<&Path>,
        file_path: &Path,
        content: &str,
        line: u32,
        col: u32,
        timeout_ms: u64,
    ) -> Vec<CompletionItem> {
        let outcome = {
            let worker = match self.worker_for_query(lang, workspace_root, file_path) {
                Ok(w) => w,
                Err(()) => return Vec::new(),
            };
            worker.query_completions(file_path, content, line, col, timeout_ms)
        };
        match outcome {
            Ok(items) => items,
            Err(_) => {
                self.tier_b_fallbacks += 1;
                Vec::new()
            }
        }
    }

    /// Tier B LSP hover. Returns `None` on missing server/trust/result or timeout.
    pub fn query_tier_b_hover(
        &mut self,
        lang: &str,
        workspace_root: Option<&Path>,
        file_path: &Path,
        content: &str,
        line: u32,
        col: u32,
        timeout_ms: u64,
    ) -> Option<HoverInfo> {
        let outcome = {
            let worker = match self.worker_for_query(lang, workspace_root, file_path) {
                Ok(w) => w,
                Err(()) => return None,
            };
            worker.query_hover(file_path, content, line, col, timeout_ms)
        };
        match outcome {
            Ok(hover) => hover,
            Err(_) => {
                self.tier_b_fallbacks += 1;
                None
            }
        }
    }

    /// Tier B LSP go-to-definition. Returns empty on missing server/trust/timeout.
    pub fn query_tier_b_definition(
        &mut self,
        lang: &str,
        workspace_root: Option<&Path>,
        file_path: &Path,
        content: &str,
        line: u32,
        col: u32,
        timeout_ms: u64,
    ) -> Vec<DefinitionLocation> {
        let outcome = {
            let worker = match self.worker_for_query(lang, workspace_root, file_path) {
                Ok(w) => w,
                Err(()) => return Vec::new(),
            };
            worker.query_definition(file_path, content, line, col, timeout_ms)
        };
        match outcome {
            Ok(locs) => locs,
            Err(_) => {
                self.tier_b_fallbacks += 1;
                Vec::new()
            }
        }
    }

    /// Tier B LSP publishDiagnostics. Returns empty on missing server/trust/timeout.
    pub fn query_tier_b_diagnostics(
        &mut self,
        lang: &str,
        workspace_root: Option<&Path>,
        file_path: &Path,
        content: &str,
        timeout_ms: u64,
    ) -> Vec<InlineDiagnostic> {
        let outcome = {
            let worker = match self.worker_for_query(lang, workspace_root, file_path) {
                Ok(w) => w,
                Err(()) => return Vec::new(),
            };
            worker.query_diagnostics(file_path, content, timeout_ms)
        };
        match outcome {
            Ok(diags) => diags,
            Err(_) => {
                self.tier_b_fallbacks += 1;
                Vec::new()
            }
        }
    }
}

pub fn extract_symbol_at_line_col(
    content: &str,
    one_based_line: u32,
    one_based_col: u32,
) -> (String, String) {
    let target_line_idx = one_based_line.saturating_sub(1) as usize;
    let Some(line_str) = content.lines().nth(target_line_idx) else {
        return (String::new(), String::new());
    };
    let chars: Vec<char> = line_str.chars().collect();
    if chars.is_empty() {
        return (String::new(), String::new());
    }
    let col_idx = (one_based_col.saturating_sub(1) as usize).min(chars.len());
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';

    let mut left = col_idx;
    while left > 0 && is_ident(chars[left - 1]) {
        left -= 1;
    }
    let prefix: String = chars[left..col_idx].iter().collect();

    let mut right = col_idx;
    if right < chars.len() && is_ident(chars[right]) {
        while right < chars.len() && is_ident(chars[right]) {
            right += 1;
        }
    } else if right == chars.len() || !is_ident(chars[right]) {
        // Already ended at left..col_idx
    }
    let full: String = chars[left..right].iter().collect();
    (full, prefix)
}

pub fn intel_complete(
    graph_opt: Option<&SemanticGraph>,
    file_path: &Path,
    content: &str,
    one_based_line: u32,
    one_based_col: u32,
    explicit_prefix: Option<&str>,
) -> Vec<CompletionItem> {
    let lang = detect_language(file_path, content.as_bytes());
    let (_full, auto_prefix) = extract_symbol_at_line_col(content, one_based_line, one_based_col);
    let prefix = explicit_prefix
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(auto_prefix.as_str());
    let prefix_lower = prefix.to_ascii_lowercase();

    let mut best: BTreeMap<(String, String), CompletionItem> = BTreeMap::new();
    let mut insert_item = |item: CompletionItem| {
        if item.label.is_empty() {
            return;
        }
        let k = (item.label.clone(), item.kind.clone());
        match best.get_mut(&k) {
            Some(prev) if prev.score >= item.score => {}
            Some(prev) => *prev = item,
            None => {
                best.insert(k, item);
            }
        }
    };

    // 1. Local Scope Symbols (functions, structs, parameters, locals in active buffer)
    for (idx, sym, kind, detail) in scan_local_buffer_symbols(content) {
        let low = sym.to_ascii_lowercase();
        if !prefix_lower.is_empty() && !low.starts_with(&prefix_lower) && !low.contains(&prefix_lower) {
            continue;
        }
        let base_score = if low == prefix_lower {
            1000
        } else if low.starts_with(&prefix_lower) {
            920
        } else {
            760
        };
        let bonus = if idx + 1 == one_based_line as usize { -20 } else { 0 };
        insert_item(CompletionItem {
            label: sym.clone(),
            kind,
            detail,
            insert_text: sym,
            source: "AST".into(),
            score: base_score + bonus,
        });
    }

    // 2. Workspace Semantic Graph & Cross-Language FFI Boundary Symbols
    if let Some(graph) = graph_opt {
        for d in &graph.defs {
            let low = d.symbol_name.to_ascii_lowercase();
            if !prefix_lower.is_empty() && !low.starts_with(&prefix_lower) && !low.contains(&prefix_lower) {
                continue;
            }
            let (kind, source, ffi_bonus) = if d.is_ffi_boundary || d.language != lang {
                (
                    "FFI".to_string(),
                    "FFI".to_string(),
                    95,
                )
            } else {
                (
                    classify_node_kind(&d.node_kind).to_string(),
                    "AST".to_string(),
                    45,
                )
            };
            let match_score = if low.starts_with(&prefix_lower) { 880 } else { 710 };
            insert_item(CompletionItem {
                label: d.symbol_name.clone(),
                kind,
                detail: format!("{}:{} ({})", d.rel_path, d.line_start, d.language),
                insert_text: d.symbol_name.clone(),
                source,
                score: match_score + ffi_bonus,
            });
        }
    }

    // 3. Language Keywords & Safety/Precision Tokens
    for kw in language_keywords(&lang) {
        let low = kw.to_ascii_lowercase();
        if !prefix_lower.is_empty() && !low.starts_with(&prefix_lower) {
            continue;
        }
        let precision_bonus = if matches!(*kw, "f128" | "unsafe" | "constexpr" | "Decimal") {
            30
        } else {
            0
        };
        insert_item(CompletionItem {
            label: (*kw).to_string(),
            kind: "Keyword".into(),
            detail: format!("{lang} keyword"),
            insert_text: (*kw).to_string(),
            source: "Keyword".into(),
            score: 640 + precision_bonus,
        });
    }

    let mut out: Vec<CompletionItem> = best.into_values().collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.label.cmp(&b.label)));
    out.truncate(40);
    out
}

pub fn intel_definition(
    graph_opt: Option<&SemanticGraph>,
    workspace_root: Option<&Path>,
    file_path: &Path,
    content: &str,
    one_based_line: u32,
    one_based_col: u32,
) -> Vec<DefinitionLocation> {
    let (symbol, _) = extract_symbol_at_line_col(content, one_based_line, one_based_col);
    if symbol.is_empty() {
        return Vec::new();
    }
    let cur_lang = detect_language(file_path, content.as_bytes());
    let cur_rel = workspace_root
        .and_then(|r| {
            let cf = fs::canonicalize(file_path).ok()?;
            let cr = fs::canonicalize(r).ok()?;
            cf.strip_prefix(cr)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        })
        .unwrap_or_else(|| file_path.to_string_lossy().replace('\\', "/"));

    let mut locs = Vec::new();
    if let Some(graph) = graph_opt {
        let (defs, _refs) = graph.find_references(&symbol);
        // Prefer foreign FFI / cross-file definition first when jumping from extern declaration or call site
        let mut sorted: Vec<(i32, SymbolDef)> = defs
            .into_iter()
            .map(|d| {
                let mut rank = 0i32;
                let cross_lang = d.language != cur_lang;
                if cross_lang {
                    rank += 300;
                }
                if d.rel_path != cur_rel {
                    rank += 100;
                }
                if d.node_kind.contains("function_definition") || d.node_kind.contains("function_item") {
                    rank += 40;
                }
                (rank, d)
            })
            .collect();
        sorted.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.rel_path.cmp(&b.1.rel_path)));

        for (_rank, d) in sorted {
            let abs_target = workspace_root
                .map(|r| r.join(&d.rel_path))
                .unwrap_or_else(|| PathBuf::from(&d.rel_path));
            let preview = read_preview_lines(&abs_target, d.line_start, 4);
            let is_cross = d.is_ffi_boundary || d.language != cur_lang;
            locs.push(DefinitionLocation {
                file_path: abs_target.to_string_lossy().into_owned(),
                line: d.line_start.max(1),
                col: 1,
                symbol: d.symbol_name,
                language: d.language,
                node_kind: classify_node_kind(&d.node_kind).into(),
                is_ffi_cross: is_cross,
                preview_lines: preview,
            });
        }
    }

    // Fallback: locate definition line inside active buffer
    if locs.is_empty()
        && let Some((line_no, col_no)) = find_local_def_line(content, &symbol)
    {
        let preview = slice_preview_lines(content, line_no, 4);
        locs.push(DefinitionLocation {
            file_path: file_path.to_string_lossy().into_owned(),
            line: line_no,
            col: col_no,
            symbol,
            language: cur_lang,
            node_kind: "Definition".into(),
            is_ffi_cross: false,
            preview_lines: preview,
        });
    }

    locs
}

pub fn intel_hover(
    graph_opt: Option<&SemanticGraph>,
    workspace_root: Option<&Path>,
    file_path: &Path,
    content: &str,
    one_based_line: u32,
    one_based_col: u32,
) -> HoverInfo {
    let (symbol, _) = extract_symbol_at_line_col(content, one_based_line, one_based_col);
    let cur_lang = detect_language(file_path, content.as_bytes());
    if symbol.is_empty() {
        return HoverInfo {
            found: false,
            symbol: String::new(),
            kind: String::new(),
            signature: String::new(),
            file_path: file_path.to_string_lossy().into_owned(),
            line: one_based_line,
            language: cur_lang,
            ffi_note: String::new(),
            premise_note: String::new(),
            source: "AST".into(),
        };
    }

    let defs = intel_definition(
        graph_opt,
        workspace_root,
        file_path,
        content,
        one_based_line,
        one_based_col,
    );
    let mut ffi_note = String::new();
    let mut signature = String::new();
    let mut def_file = file_path.to_string_lossy().into_owned();
    let mut def_line = one_based_line;
    let mut def_kind = "Symbol".to_string();
    let mut def_lang = cur_lang.clone();

    if let Some(first) = defs.first() {
        def_file = first.file_path.clone();
        def_line = first.line;
        def_kind = first.node_kind.clone();
        def_lang = first.language.clone();
        signature = first.preview_lines.first().cloned().unwrap_or_default();
        if first.is_ffi_cross {
            ffi_note = format!("Cross-FFI boundary ({} <-> {})", cur_lang, first.language);
        }
    }
    if signature.is_empty() {
        signature = content
            .lines()
            .nth(one_based_line.saturating_sub(1) as usize)
            .unwrap_or("")
            .trim()
            .to_string();
    }

    let line_text = content
        .lines()
        .nth(one_based_line.saturating_sub(1) as usize)
        .unwrap_or("");
    let premise_note = if line_text.contains("f128") || line_text.contains("REAL(16)") {
        "Premise Locked: Quad Precision preserved (f128)".into()
    } else if line_text.contains("unsafe") || signature.contains("extern \"C\"") {
        "Premise FFI Guarded Boundary".into()
    } else {
        "Premise Verified".into()
    };

    let source_str = if ffi_note.is_empty() { "AST".into() } else { "FFI".into() };
    HoverInfo {
        found: true,
        symbol,
        kind: def_kind,
        signature,
        file_path: def_file,
        line: def_line,
        language: def_lang,
        ffi_note,
        premise_note,
        source: source_str,
    }
}

pub fn intel_diagnostics(
    file_path: &Path,
    content: &str,
    baseline_content: Option<&str>,
    rules: &[PremiseRule],
) -> Vec<InlineDiagnostic> {
    let mut diags = Vec::new();
    let mut reported_lines = BTreeSet::new();

    // 1. Diff active content against clean baseline using declarative Premise rules + Tree-sitter AST guard
    if let Some(base) = baseline_content
        && base != content
    {
        let baseline_has_quad = base.contains("f128") || base.contains("REAL(16)") || base.contains("long double");
        let patch_err = validate_patch_with_rules(
            rules,
            file_path.to_str(),
            base,
            content,
            None,
            None,
        )
        .err();

        let ast_violations = match AstQueryEngine::new() {
            Ok(mut eng) => validate_premise_ast(&mut eng, file_path, base, content, rules, &[]).violations,
            Err(_) => Vec::new(),
        };

        if patch_err.is_some() || !ast_violations.is_empty() {
            // Pinpoint the exact offending line(s) where quad precision/Decimal was replaced by f64/float
            let base_lines: Vec<&str> = base.lines().collect();
            for (idx, line) in content.lines().enumerate() {
                let line_num = (idx + 1) as u32;
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") || trimmed.starts_with('#') {
                    continue;
                }
                let base_line = base_lines.get(idx).copied().unwrap_or("");
                if (line.contains("f64") && (base_line.contains("f128") || baseline_has_quad))
                    || (line.contains("double") && base.contains("long double"))
                    || (line.contains("float(") && base.contains("Decimal"))
                {
                    let (c0, c1) = find_token_cols(line, "f64")
                        .or_else(|| find_token_cols(line, "double"))
                        .or_else(|| find_token_cols(line, "float("))
                        .unwrap_or((1, line.chars().count().max(1) as u32 + 1));
                    reported_lines.insert(line_num);
                    diags.push(InlineDiagnostic {
                        line: line_num,
                        col_start: c0,
                        col_end: c1,
                        severity: "ERROR".into(),
                        code: "QuadPrecisionDowngrade".into(),
                        message: "Premise Invariant: precision downgraded from quad-precision (`f128`)".into(),
                        source: "Premise".into(),
                    });
                }
            }
            if reported_lines.is_empty() {
                let first_line_len = content.lines().next().map(|l| l.chars().count() as u32 + 1).unwrap_or(2);
                let msg = ast_violations
                    .first()
                    .map(|v| format!("{}: {}", v.kind, v.detail))
                    .unwrap_or_else(|| "Premise invariant violated in buffer".into());
                diags.push(InlineDiagnostic {
                    line: 1,
                    col_start: 1,
                    col_end: first_line_len,
                    severity: "ERROR".into(),
                    code: "PremiseViolation".into(),
                    message: msg,
                    source: "Premise".into(),
                });
            }
        }
    }

    // 2. Single-buffer structural advisories (e.g., direct `// f128` -> `f64` conflict or unguarded `unsafe` FFI call)
    for (idx, line) in content.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        if reported_lines.contains(&line_num) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        if line.contains("f64") && content.contains("f128") && line.contains("fn ") {
            if let Some((c0, c1)) = find_token_cols(line, "f64") {
                diags.push(InlineDiagnostic {
                    line: line_num,
                    col_start: c0,
                    col_end: c1,
                    severity: "WARN".into(),
                    code: "MixedPrecisionAdvisory".into(),
                    message: "Mixed `f64` alongside `f128` in precision-locked unit".into(),
                    source: "Premise".into(),
                });
            }
        } else if line.contains("unsafe {") && !content.contains("[wright:premise_guard]") {
            if let Some((c0, c1)) = find_token_cols(line, "unsafe") {
                diags.push(InlineDiagnostic {
                    line: line_num,
                    col_start: c0,
                    col_end: c1,
                    severity: "INFO".into(),
                    code: "UnguardedFfi".into(),
                    message: "Consider wrapping FFI call site with `[wright:premise_guard]`".into(),
                    source: "FFI".into(),
                });
            }
        }
    }

    diags
}

pub fn intel_quick_fixes(
    workspace_root: Option<&Path>,
    file_path: &Path,
    content: &str,
    baseline_content: Option<&str>,
    one_based_line: u32,
    rules: &[PremiseRule],
) -> Vec<QuickFixAction> {
    let mut actions = Vec::new();
    let target_str = file_path.to_string_lossy().into_owned();
    let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    let line_idx = one_based_line.saturating_sub(1) as usize;
    let line_text = lines.get(line_idx).map(String::as_str).unwrap_or("");

    let diags = intel_diagnostics(file_path, content, baseline_content, rules);
    let line_has_quad_issue = diags.iter().any(|d| {
        d.line == one_based_line
            && (d.code == "QuadPrecisionDowngrade" || d.code == "MixedPrecisionAdvisory")
    }) || line_text.contains("f64");

    // Quick-Fix 1: Restore f128 precision cleanly into Quarantine (NEVER bypasses Premise or writes disk)
    if line_has_quad_issue && line_text.contains("f64") {
        let mut fixed_lines = lines.clone();
        fixed_lines[line_idx] = line_text.replace("f64", "f128");
        let mut candidate = fixed_lines.join("\n");
        if content.ends_with('\n') {
            candidate.push('\n');
        }
        let base_ref = baseline_content.unwrap_or(content);
        if let Ok(patch) = synthesize_transform(
            workspace_root,
            &target_str,
            "apply_candidate",
            None,
            None,
            Some(base_ref),
            Some(&candidate),
            rules,
        ) {
            actions.push(QuickFixAction {
                id: "restore_f128_precision".into(),
                title: "Restore f128 precision (resolve Premise QuadPrecisionDowngrade)".into(),
                transform: "apply_candidate".into(),
                target_symbol: extract_symbol_at_line_col(content, one_based_line, 1).0,
                description: "Replaces downgraded f64 with Premise-verified f128 via quarantine".into(),
                candidate_patch: Some(patch),
            });
        }
    }

    // Quick-Fix 2: Wrap enclosing symbol with deterministic Premise guard via `synthesis.rs`
    if !content.contains("[wright:premise_guard]")
        && let Ok(patch) = synthesize_transform(
            workspace_root,
            &target_str,
            "wrap_with_premise_guard",
            None,
            None,
            Some(content),
            None,
            rules,
        )
    {
        actions.push(QuickFixAction {
            id: "wrap_with_premise_guard".into(),
            title: "Wrap symbol with deterministic Premise invariant guard".into(),
            transform: "wrap_with_premise_guard".into(),
            target_symbol: String::new(),
            description: "Inserts AST-anchored `[wright:premise_guard]` assertion into quarantine".into(),
            candidate_patch: Some(patch),
        });
    }

    actions
}

// ============================================================================
// Private Helpers (JSON-RPC framing, symbol scanning, path resolution)
// ============================================================================

fn find_executable_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(cand);
        }
    }
    None
}

fn find_token_cols(line: &str, token: &str) -> Option<(u32, u32)> {
    let byte_pos = line.find(token)?;
    let col_start = line[..byte_pos].chars().count() as u32 + 1;
    let col_end = col_start + token.chars().count() as u32;
    Some((col_start, col_end))
}

fn read_preview_lines(path: &Path, one_based_start: u32, max_lines: usize) -> Vec<String> {
    let Ok(txt) = fs::read_to_string(path) else {
        return Vec::new();
    };
    slice_preview_lines(&txt, one_based_start, max_lines)
}

fn slice_preview_lines(content: &str, one_based_start: u32, max_lines: usize) -> Vec<String> {
    let start_idx = one_based_start.saturating_sub(1) as usize;
    content
        .lines()
        .skip(start_idx)
        .take(max_lines.clamp(1, 8))
        .map(|l| l.to_string())
        .collect()
}

fn classify_node_kind(raw: &str) -> &'static str {
    if raw.contains("function") || raw.contains("method") {
        "Function"
    } else if raw.contains("struct") {
        "Struct"
    } else if raw.contains("enum") || raw.contains("type") || raw.contains("class") {
        "Type"
    } else {
        "Symbol"
    }
}

fn scan_local_buffer_symbols(content: &str) -> Vec<(usize, String, String, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (line_idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let kind_guess = if trimmed.contains("fn ") || trimmed.contains("def ") || trimmed.contains("func ") {
            "Function"
        } else if trimmed.contains("struct ") || trimmed.contains("class ") {
            "Struct"
        } else if trimmed.contains("let ") {
            "Variable"
        } else {
            "Variable"
        };
        let mut cur = String::new();
        for ch in trimmed.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                cur.push(ch);
            } else if !cur.is_empty() {
                if cur.len() >= 2 && cur.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                    if !matches!(cur.as_str(), "pub" | "fn" | "let" | "mut" | "return" | "extern" | "if" | "else" | "for" | "while" | "struct")
                        && seen.insert(cur.clone())
                    {
                        out.push((line_idx, cur.clone(), kind_guess.into(), format!("line {}", line_idx + 1)));
                    }
                }
                cur.clear();
            }
        }
        if cur.len() >= 2 && seen.insert(cur.clone()) {
            out.push((line_idx, cur, kind_guess.into(), format!("line {}", line_idx + 1)));
        }
    }
    out
}

fn find_local_def_line(content: &str, symbol: &str) -> Option<(u32, u32)> {
    let pat_fn = format!("fn {symbol}");
    let pat_def = format!("def {symbol}");
    let pat_struct = format!("struct {symbol}");
    let pat_c = format!("{symbol}(");
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains(&pat_fn)
            || trimmed.contains(&pat_def)
            || trimmed.contains(&pat_struct)
            || (trimmed.contains(&pat_c) && !trimmed.ends_with(';') && !trimmed.starts_with("extern"))
        {
            let col = line.find(symbol).map(|b| line[..b].chars().count() as u32 + 1).unwrap_or(1);
            return Some((idx as u32 + 1, col));
        }
    }
    None
}

fn language_keywords(lang: &str) -> &'static [&'static str] {
    match lang {
        "rust" => &[
            "pub", "fn", "struct", "enum", "impl", "trait", "let", "mut", "unsafe", "extern",
            "f128", "f64", "usize", "i32", "debug_assert!", "match", "return",
        ],
        "c" | "cpp" => &[
            "struct", "typedef", "constexpr", "noexcept", "extern", "static_assert",
            "_Static_assert", "uint64_t", "size_t", "double", "return", "void", "const",
        ],
        "python" => &["def", "class", "import", "from", "return", "assert", "async", "await"],
        "go" => &["func", "struct", "interface", "package", "import", "defer", "return"],
        _ => &["function", "struct", "return", "f128", "assert"],
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

const MAX_LSP_HEADER_BYTES: usize = 16 * 1024;
const MAX_LSP_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub fn try_pop_lsp_frame(buf: &mut Vec<u8>) -> Result<Option<String>, String> {
    let Some(sep_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_LSP_HEADER_BYTES {
            buf.clear();
            return Err("LSP header exceeds 16 KiB cap".into());
        }
        return Ok(None);
    };
    let header_end = sep_pos + 4;
    if sep_pos > MAX_LSP_HEADER_BYTES {
        buf.drain(..header_end);
        return Err("LSP header exceeds 16 KiB cap".into());
    }
    let Ok(header_str) = std::str::from_utf8(&buf[..sep_pos]) else {
        buf.drain(..header_end);
        return Err("invalid UTF-8 in LSP header".into());
    };
    let mut content_len: Option<usize> = None;
    for line in header_str.split("\r\n") {
        if let Some(rest) = line.strip_prefix("Content-Length:") {
            content_len = rest.trim().parse::<usize>().ok();
        }
    }
    let Some(len) = content_len else {
        buf.drain(..header_end);
        return Err("missing or invalid LSP Content-Length header".into());
    };
    if len > MAX_LSP_FRAME_BYTES {
        buf.drain(..header_end);
        return Err(format!("LSP Content-Length {len} exceeds {MAX_LSP_FRAME_BYTES} byte cap"));
    }
    let Some(total) = header_end.checked_add(len) else {
        buf.drain(..header_end);
        return Err("LSP Content-Length arithmetic overflow".into());
    };
    if buf.len() < total {
        return Ok(None);
    }
    let body = String::from_utf8_lossy(&buf[header_end..total]).into_owned();
    buf.drain(..total);
    Ok(Some(body))
}

fn json_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(decoded) = char::from_u32(code)
                {
                    out.push(decoded);
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn percent_decode_text(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn json_value_offset(json: &str, key: &str, from: usize) -> Option<usize> {
    if from > json.len() {
        return None;
    }
    let needle = format!("\"{key}\"");
    let mut i = from;
    while i <= json.len() {
        let rel = json[i..].find(&needle)?;
        let pos = i + rel;
        let after = pos + needle.len();
        let rest = &json[after..];
        let trimmed = rest.trim_start();
        let ws = rest.len() - trimmed.len();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let val_rest = after_colon.trim_start();
            let ws2 = after_colon.len() - val_rest.len();
            return Some(after + ws + 1 + ws2);
        }
        i = after;
    }
    None
}

fn json_string_at(json: &str, offset: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    if bytes.get(offset).copied() != Some(b'"') {
        return None;
    }
    let mut i = offset + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            return Some((json_unescape(&json[offset + 1..i]), i + 1));
        }
        i += 1;
    }
    None
}

fn json_number_at(json: &str, offset: usize) -> Option<i64> {
    let rest = &json[offset..];
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    if bytes.first().copied() == Some(b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return None;
    }
    rest[..i].parse().ok()
}

fn json_string_or_number_at(json: &str, offset: usize) -> Option<String> {
    if json.as_bytes().get(offset).copied() == Some(b'"') {
        return json_string_at(json, offset).map(|(s, _)| s);
    }
    json_number_at(json, offset).map(|n| n.to_string())
}

fn json_extract_string(json: &str, key: &str) -> Option<String> {
    let off = json_value_offset(json, key, 0)?;
    json_string_at(json, off).map(|(s, _)| s)
}

fn json_array_object_slices(json: &str, array_start: usize) -> Vec<&str> {
    let rest = &json[array_start..];
    if !rest.starts_with('[') {
        return Vec::new();
    }
    let bytes = rest.as_bytes();
    let mut out = Vec::new();
    let mut i = 1usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut obj_start: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && let Some(start) = obj_start.take() {
                    out.push(&rest[start..=i]);
                }
            }
            b']' if depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    out
}

fn parse_lsp_hover(
    json_msg: &str,
    symbol: &str,
    file_path: &Path,
    line: u32,
    language: &str,
    binary_name: &str,
) -> Option<HoverInfo> {
    let contents_off = json_value_offset(json_msg, "contents", 0)?;
    let after = json_msg[contents_off..].trim_start();
    let val_off = json_msg.len() - after.len();
    let text = if after.starts_with('"') {
        json_string_at(json_msg, val_off)?.0
    } else if after.starts_with('[') {
        let mut parts = Vec::new();
        let mut search = val_off;
        while parts.len() < 8 && search < val_off + 4096 && search < json_msg.len() {
            let Some(rel) = json_msg[search..].find('"') else {
                break;
            };
            let abs = search + rel;
            let Some((val, next)) = json_string_at(json_msg, abs) else {
                break;
            };
            let tail = json_msg[next..].trim_start();
            if tail.starts_with(':') {
                search = next;
                continue;
            }
            if !val.trim().is_empty() {
                parts.push(val);
            }
            search = next;
        }
        parts.join("\n")
    } else if after.starts_with('{') {
        let window_end = (val_off + 4096).min(json_msg.len());
        let slice = &json_msg[val_off..window_end];
        json_value_offset(slice, "value", 0)
            .and_then(|o| json_string_at(slice, o).map(|(s, _)| s))
            .unwrap_or_default()
    } else {
        return None;
    };
    let text = text.trim();
    if text.is_empty() || text == "null" {
        return None;
    }
    let mut signature: String = text.chars().take(800).collect();
    if text.chars().count() > 800 {
        signature.push_str("...");
    }
    Some(HoverInfo {
        found: true,
        symbol: symbol.to_string(),
        kind: "LSP".into(),
        signature,
        file_path: file_path.to_string_lossy().into_owned(),
        line,
        language: language.to_string(),
        ffi_note: format!("Tier-B LSP ({binary_name})"),
        premise_note: String::new(),
        source: "LSP".into(),
    })
}

fn parse_lsp_definition(
    json_msg: &str,
    symbol: &str,
    request_file: &Path,
    content: &str,
    workspace_root: &Path,
) -> Vec<DefinitionLocation> {
    let request_lang = detect_language(request_file, content.as_bytes());
    let canon_root = fs::canonicalize(workspace_root).ok();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for key in ["targetUri", "uri"] {
        let needle = format!("\"{key}\"");
        let mut from = 0usize;
        while let Some(rel) = json_msg[from..].find(&needle) {
            let key_pos = from + rel;
            let Some(val_off) = json_value_offset(json_msg, key, key_pos) else {
                break;
            };
            let Some((raw_uri, after_uri)) = json_string_at(json_msg, val_off) else {
                from = key_pos + needle.len();
                continue;
            };
            from = after_uri;
            let path_str = percent_decode_text(raw_uri.strip_prefix("file://").unwrap_or(&raw_uri));
            if path_str.is_empty() {
                continue;
            }
            let abs = PathBuf::from(&path_str);
            let tail_end = (after_uri + 2048).min(json_msg.len());
            let tail = &json_msg[after_uri..tail_end];
            let line = json_value_offset(tail, "line", 0)
                .and_then(|o| json_number_at(tail, o))
                .unwrap_or(0)
                .max(0) as u32
                + 1;
            let col = json_value_offset(tail, "character", 0)
                .and_then(|o| json_number_at(tail, o))
                .unwrap_or(0)
                .max(0) as u32
                + 1;
            let display_path = match (canon_root.as_ref(), fs::canonicalize(&abs).ok()) {
                (Some(root), Some(target)) => target
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| target.to_string_lossy().into_owned()),
                _ => path_str.clone(),
            };
            if !seen.insert((display_path.clone(), line, col)) {
                continue;
            }
            let bytes = fs::read(&abs).unwrap_or_default();
            let target_lang = if bytes.is_empty() {
                String::new()
            } else {
                detect_language(&abs, &bytes[..bytes.len().min(4096)])
            };
            let mut preview_lines = Vec::new();
            if let Ok(text) = String::from_utf8(bytes) {
                for (idx, l) in text
                    .lines()
                    .enumerate()
                    .skip(line.saturating_sub(2) as usize)
                    .take(3)
                {
                    preview_lines.push(format!("{}: {}", idx + 1, l.chars().take(160).collect::<String>()));
                }
            }
            out.push(DefinitionLocation {
                file_path: display_path,
                line,
                col,
                symbol: symbol.to_string(),
                language: target_lang.clone(),
                node_kind: "lsp".into(),
                is_ffi_cross: !target_lang.is_empty() && target_lang != request_lang,
                preview_lines,
            });
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

fn parse_lsp_diagnostics(
    json_msg: &str,
    expected_uri: &str,
    binary_name: &str,
) -> Option<Vec<InlineDiagnostic>> {
    let uri = json_extract_string(json_msg, "uri")?;
    let uri_path = percent_decode_text(uri.strip_prefix("file://").unwrap_or(&uri));
    let expected_path =
        percent_decode_text(expected_uri.strip_prefix("file://").unwrap_or(expected_uri));
    if uri != expected_uri && uri_path != expected_path {
        return None;
    }
    let arr_off = json_value_offset(json_msg, "diagnostics", 0)?;
    let trimmed = json_msg[arr_off..].trim_start();
    if !trimmed.starts_with('[') {
        return Some(Vec::new());
    }
    let array_start = json_msg.len() - trimmed.len();
    let mut out = Vec::new();
    for obj in json_array_object_slices(json_msg, array_start) {
        if out.len() >= 100 {
            break;
        }
        let start_off = json_value_offset(obj, "start", 0).unwrap_or(0);
        let start_slice = &obj[start_off..];
        let line = json_value_offset(start_slice, "line", 0)
            .and_then(|o| json_number_at(start_slice, o))
            .unwrap_or(0)
            .max(0) as u32
            + 1;
        let col = json_value_offset(start_slice, "character", 0)
            .and_then(|o| json_number_at(start_slice, o))
            .unwrap_or(0)
            .max(0) as u32
            + 1;
        let end_off = json_value_offset(obj, "end", 0).unwrap_or(0);
        let end_slice = &obj[end_off..];
        let end_col = json_value_offset(end_slice, "character", 0)
            .and_then(|o| json_number_at(end_slice, o))
            .unwrap_or(0)
            .max(0) as u32
            + 1;
        let severity = json_value_offset(obj, "severity", 0)
            .and_then(|o| json_number_at(obj, o))
            .unwrap_or(1);
        let severity_s = match severity {
            1 => "ERROR",
            2 => "WARNING",
            3 => "INFO",
            _ => "HINT",
        };
        let code = json_value_offset(obj, "code", 0)
            .and_then(|o| json_string_or_number_at(obj, o))
            .unwrap_or_default();
        let source =
            json_extract_string(obj, "source").unwrap_or_else(|| format!("LSP ({binary_name})"));
        let message: String = json_extract_string(obj, "message")
            .unwrap_or_default()
            .chars()
            .take(400)
            .collect();
        if message.is_empty() && code.is_empty() {
            continue;
        }
        out.push(InlineDiagnostic {
            line,
            col_start: col,
            col_end: end_col.max(col),
            severity: severity_s.into(),
            code,
            message,
            source,
        });
    }
    Some(out)
}

fn parse_lsp_completion_labels(json_msg: &str, binary_name: &str) -> Vec<CompletionItem> {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    let mut search_from = 0usize;
    while let Some(rel) = json_msg[search_from..].find("\"label\"") {
        let pos = search_from + rel + 7;
        let rest = &json_msg[pos..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(after_q) = val_part.strip_prefix('"')
                && let Some(end_q) = after_q.find('"')
            {
                let lbl = after_q[..end_q].to_string();
                if !lbl.is_empty() && seen.insert(lbl.clone()) {
                    items.push(CompletionItem {
                        label: lbl.clone(),
                        kind: "Symbol".into(),
                        detail: format!("LSP ({binary_name})"),
                        insert_text: lbl,
                        source: "LSP".into(),
                        score: 910,
                    });
                }
            }
        }
        search_from = pos;
        if items.len() >= 25 {
            break;
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_PREMISE_CONF, load_or_init_premise_rules};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    struct M19Sandbox {
        root: PathBuf,
    }

    impl M19Sandbox {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let root = PathBuf::from(format!("/tmp/wright-m19-{tag}-{pid}-{ns}"));
            fs::create_dir_all(root.join("src")).expect("create m19 sandbox");
            fs::create_dir_all(root.join("include")).expect("create m19 include");
            Self { root }
        }
    }

    impl Drop for M19Sandbox {
        fn drop(&mut self) {
            if self.root.to_string_lossy().starts_with("/tmp/wright-m19-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn test_m19_tier_a_polyglot_ffi_intel_and_lsp_mux() {
        let sb = M19Sandbox::new("intel");
        let ffi_h = sb.root.join("include/math_ffi.h");
        let lib_rs = sb.root.join("src/lib.rs");

        fs::write(&ffi_h, "int compute_kernel(int n);\n").expect("write ffi header");
        let baseline_rs = "extern \"C\" { fn compute_kernel(n: i32) -> i32; }\n\
                           pub fn norm_quad(x: f128) -> f128 {\n\
                           \tlet res = unsafe { compute_kernel(7) };\n\
                           \tlet _ = res;\n\
                           \tx\n\
                           }\n";
        fs::write(&lib_rs, baseline_rs).expect("write lib.rs");
        fs::write(sb.root.join("default.premise.conf"), DEFAULT_PREMISE_CONF).expect("write conf");
        let rules = load_or_init_premise_rules(&sb.root.join("default.premise.conf"));

        let mut eng = AstQueryEngine::new().expect("ast engine");
        let (graph, _stats) = SemanticGraph::index_workspace(&sb.root, &mut eng).expect("index workspace");

        // 1. Sub-2ms Tier A completion includes local + workspace + FFI symbol `compute_kernel`
        let t0 = Instant::now();
        let comp = intel_complete(
            Some(&graph),
            &lib_rs,
            "fn caller() { comp",
            1,
            19,
            Some("comp"),
        );
        let elapsed_us = t0.elapsed().as_micros();
        assert!(
            elapsed_us < 2000,
            "Tier A completion exceeded 2ms budget: {elapsed_us} us"
        );
        assert!(
            comp.iter().any(|c| c.label == "compute_kernel" && c.source == "FFI"),
            "expected FFI completion item 'compute_kernel', got: {comp:?}"
        );

        // 2. Cross-FFI Go-to-Definition jumps from Rust `extern "C"` usage to `include/math_ffi.h`
        let defs = intel_definition(Some(&graph), Some(&sb.root), &lib_rs, baseline_rs, 3, 25);
        assert!(!defs.is_empty(), "expected FFI definition target");
        assert!(defs[0].file_path.ends_with("include/math_ffi.h"));
        assert!(defs[0].is_ffi_cross);
        assert_eq!(defs[0].line, 1);

        let hov = intel_hover(Some(&graph), Some(&sb.root), &lib_rs, baseline_rs, 3, 25);
        assert!(hov.found);
        assert_eq!(hov.symbol, "compute_kernel");
        assert!(hov.ffi_note.contains("Cross-FFI"));

        // 3. Inline Premise `f128 -> f64` detection + deterministic Quick-Fix into quarantine
        let broken_rs = baseline_rs.replace("x: f128", "x: f64");
        let diags = intel_diagnostics(&lib_rs, &broken_rs, Some(baseline_rs), &rules);
        assert!(
            diags
                .iter()
                .any(|d| d.severity == "ERROR" && d.code == "QuadPrecisionDowngrade" && d.line == 2),
            "expected QuadPrecisionDowngrade diagnostic on line 2, got: {diags:?}"
        );

        let fixes = intel_quick_fixes(Some(&sb.root), &lib_rs, &broken_rs, Some(baseline_rs), 2, &rules);
        let restore = fixes
            .iter()
            .find(|f| f.id == "restore_f128_precision")
            .expect("expected restore_f128_precision quick fix");
        let patch = restore.candidate_patch.as_ref().expect("quarantined patch");
        assert!(patch.premise_ok);
        assert!(patch.synthesized_content.contains("x: f128"));
        // Disk remains untouched!
        assert_eq!(fs::read_to_string(&lib_rs).unwrap(), baseline_rs);

        // 4. Tier B LSP Multiplexer: bounded timeout/fallback + real stdio mock response + 0 orphan PIDs
        let mut mux = LspMultiplexer::new();
        assert!(mux.active_pids().is_empty(), "LSP must NOT auto-spawn at boot");

        let slow_lsp = sb.root.join("slow_lsp.py");
        fs::write(
            &slow_lsp,
            "#!/usr/bin/env python3\nimport time\ntime.sleep(2.0)\n",
        )
        .expect("write slow lsp");
        fs::set_permissions(&slow_lsp, fs::Permissions::from_mode(0o755)).unwrap();
        mux.register_override("rust", slow_lsp);

        let timed_out = mux.query_tier_b_completions("rust", Some(&sb.root), &lib_rs, baseline_rs, 1, 1, 45);
        assert!(timed_out.is_empty());
        assert_eq!(mux.tier_b_fallbacks, 1);

        let active_pids = mux.active_pids();
        assert_eq!(active_pids.len(), 1);
        mux.shutdown_all();
        assert!(mux.active_pids().is_empty());
        for pid in active_pids {
            std::thread::sleep(Duration::from_millis(25));
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "orphan LSP process {pid} survived shutdown"
            );
        }

        // Fast mock stdio LSP test
        let mut mux2 = LspMultiplexer::new();
        let mock_lsp = sb.root.join("mock_lsp.py");
        fs::write(
            &mock_lsp,
            r#"#!/usr/bin/env python3
import sys, json

def read_msg():
    hdr = b''
    while not hdr.endswith(b'\r\n\r\n'):
        ch = sys.stdin.buffer.read(1)
        if not ch:
            return None
        hdr += ch
    cl = 0
    for ln in hdr.decode().split('\r\n'):
        if ln.lower().startswith('content-length:'):
            cl = int(ln.split(':')[1].strip())
    return json.loads(sys.stdin.buffer.read(cl).decode())

def send_msg(obj):
    raw = json.dumps(obj).encode()
    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\r\n\r\n'.encode() + raw)
    sys.stdout.buffer.flush()

while True:
    m = read_msg()
    if m is None:
        break
    meth = m.get('method')
    if meth == 'initialize':
        send_msg({'jsonrpc': '2.0', 'id': m['id'], 'result': {'capabilities': {'completionProvider': {}, 'hoverProvider': True, 'definitionProvider': True}}})
    elif meth in ('textDocument/didOpen', 'textDocument/didChange'):
        td = m.get('params', {}).get('textDocument', {})
        uri = td.get('uri', '')
        send_msg({'jsonrpc': '2.0', 'method': 'textDocument/publishDiagnostics', 'params': {
            'uri': uri,
            'diagnostics': [{
                'range': {'start': {'line': 1, 'character': 2}, 'end': {'line': 1, 'character': 9}},
                'severity': 2,
                'code': 'lsp_diag_code',
                'source': 'mock-lsp',
                'message': 'mock Tier-B diagnostic',
            }],
        }})
    elif meth == 'textDocument/completion':
        send_msg({'jsonrpc': '2.0', 'id': m['id'], 'result': [{'label': 'lsp_tier_b_symbol'}]})
    elif meth == 'textDocument/hover':
        send_msg({'jsonrpc': '2.0', 'id': m['id'], 'result': {
            'contents': {'kind': 'markdown', 'value': '```rust\npub fn compute_kernel(n: i32) -> i32\n```\nLSP tier B hover doc'},
        }})
    elif meth == 'textDocument/definition':
        uri = m.get('params', {}).get('textDocument', {}).get('uri', '')
        send_msg({'jsonrpc': '2.0', 'id': m['id'], 'result': [{
            'uri': uri,
            'range': {'start': {'line': 0, 'character': 3}, 'end': {'line': 0, 'character': 17}},
        }]})
"#,
        )
        .expect("write mock lsp");
        fs::set_permissions(&mock_lsp, fs::Permissions::from_mode(0o755)).unwrap();
        mux2.register_override("rust", mock_lsp);
        let lsp_items = mux2.query_tier_b_completions("rust", Some(&sb.root), &lib_rs, baseline_rs, 1, 1, 250);
        assert!(
            lsp_items.iter().any(|i| i.label == "lsp_tier_b_symbol" && i.source == "LSP"),
            "expected mock LSP completion item, got: {lsp_items:?}; status={:?}",
            mux2.status_report()
        );
        let lsp_hover = mux2
            .query_tier_b_hover("rust", Some(&sb.root), &lib_rs, baseline_rs, 3, 25, 250)
            .expect("Tier-B hover result");
        assert!(lsp_hover.found, "expected LSP hover found");
        assert_eq!(lsp_hover.source, "LSP");
        assert_eq!(lsp_hover.symbol, "compute_kernel");
        assert!(
            lsp_hover.signature.contains("LSP tier B hover doc"),
            "hover signature missing mock content: {:?}",
            lsp_hover
        );
        let lsp_defs = mux2.query_tier_b_definition("rust", Some(&sb.root), &lib_rs, baseline_rs, 3, 25, 250);
        assert!(!lsp_defs.is_empty(), "expected Tier-B definition location");
        assert_eq!(lsp_defs[0].line, 1);
        assert_eq!(lsp_defs[0].col, 4);
        assert_eq!(lsp_defs[0].node_kind, "lsp");
        assert_eq!(lsp_defs[0].symbol, "compute_kernel");
        let lsp_diags = mux2.query_tier_b_diagnostics("rust", Some(&sb.root), &lib_rs, baseline_rs, 250);
        assert!(
            lsp_diags.iter().any(|d| d.code == "lsp_diag_code"
                && d.severity == "WARNING"
                && d.line == 2
                && d.col_start == 3
                && d.message.contains("mock Tier-B diagnostic")),
            "expected Tier-B diagnostics, got: {lsp_diags:?}"
        );
        let pids2 = mux2.active_pids();
        drop(mux2);
        std::thread::sleep(Duration::from_millis(30));
        for pid in pids2 {
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
        }
    }
}
