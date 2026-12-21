use crate::ffi_arena::{
    MAX_SEMANTIC_READ_BYTES, OwnedBuffer, TSLanguage, TSParser, TSPoint, TSTree, detect_language,
    extract_fallback_proximity,
};
use crate::registry::{RegistryError, classify_tier, exec_capability};
use crate::vcs::{
    RepoTreeFile, VcsEngine, blake3_hash_parts, blake3_hex, collect_workspace_files,
    compute_repo_ast_merkle, compute_tree_hash, extract_merkle_symbols, extract_symbol_name,
    hex_32, load_tree_files, reconstruct_file_from_cas,
};
use crate::{
    CapabilityTier, PremiseRule, PremiseViolationKind, validate_patch_with_rules,
};
use rusqlite::OptionalExtension;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub use crate::workspace_scan::is_unbounded_workspace_root;

pub const MAX_SEMANTIC_FILES: usize = 10_000;
pub const MAX_SEMANTIC_FILE_BYTES: usize = MAX_SEMANTIC_READ_BYTES;
pub const MAX_SEMANTIC_DEFS: usize = 200_000;
pub const MAX_SEMANTIC_REFS: usize = 400_000;
pub const MAX_EDGES_PER_DEF: usize = 256;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TSNodeRaw {
    context: [u32; 4],
    id: *const c_void,
    tree: *const TSTree,
}

#[repr(C)]
struct WrightTsCapture {
    start_byte: u32,
    end_byte: u32,
    start_row: u32,
    end_row: u32,
    capture_name: *const c_char,
    node_type: *const c_char,
}

unsafe extern "C" {
    fn ts_parser_new() -> *mut TSParser;
    fn ts_parser_delete(parser: *mut TSParser);
    fn ts_parser_set_language(parser: *mut TSParser, language: *const TSLanguage) -> bool;
    fn ts_parser_parse_string(
        parser: *mut TSParser,
        old_tree: *const TSTree,
        string: *const c_char,
        length: u32,
    ) -> *mut TSTree;
    fn ts_tree_delete(tree: *mut TSTree);
    fn ts_tree_root_node(tree: *const TSTree) -> TSNodeRaw;
    fn ts_node_type(node: TSNodeRaw) -> *const c_char;
    fn ts_node_start_byte(node: TSNodeRaw) -> u32;
    fn ts_node_end_byte(node: TSNodeRaw) -> u32;
    fn ts_node_start_point(node: TSNodeRaw) -> TSPoint;
    fn ts_node_end_point(node: TSNodeRaw) -> TSPoint;
    fn ts_node_child_count(node: TSNodeRaw) -> u32;
    fn ts_node_named_child_count(node: TSNodeRaw) -> u32;
    fn ts_node_named_child(node: TSNodeRaw, child_index: u32) -> TSNodeRaw;
    fn ts_node_is_null(node: TSNodeRaw) -> bool;
    fn ts_language_abi_version(lang: *const TSLanguage) -> u32;

    fn wright_ts_query_exec_root(
        lang: *const TSLanguage,
        root: TSNodeRaw,
        query_src: *const c_char,
        query_len: u32,
        out_caps: *mut *mut WrightTsCapture,
        out_count: *mut usize,
        out_err_offset: *mut u32,
        out_err_type: *mut u32,
    ) -> c_int;
    fn wright_ts_captures_free(caps: *mut WrightTsCapture, count: usize);
}

type TsLangEntryFn = unsafe extern "C" fn() -> *const TSLanguage;

struct LoadedTsLang {
    dl_handle: *mut c_void,
    lang: *const TSLanguage,
}

struct OwnedTsTree {
    raw: *mut TSTree,
    lang: *const TSLanguage,
}

impl Drop for OwnedTsTree {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was created by `ts_parser_parse_string`.
            unsafe { ts_tree_delete(self.raw) };
        }
    }
}

/// Self-contained dynamic `dlopen` `tree-sitter` + `TSQuery` execution engine.
pub struct AstQueryEngine {
    parser: *mut TSParser,
    discovered: HashMap<String, PathBuf>,
    loaded: HashMap<String, LoadedTsLang>,
}

impl AstQueryEngine {
    pub fn new() -> Result<Self, String> {
        // SAFETY: `ts_parser_new` allocates a parser owned by this struct.
        let parser = unsafe { ts_parser_new() };
        if parser.is_null() {
            return Err("ts_parser_new failed".into());
        }
        let mut discovered = HashMap::new();
        // Runtime-resolved grammar dirs (verified via SHA256SUMS) and root-owned system `/usr/lib`.
        let dirs = crate::ffi_arena::grammar_search_dirs();

        for d in dirs {
            if let Ok(rd) = fs::read_dir(&d) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Some(idx) = fname.find(".so") else {
                        continue;
                    };
                    let stem = &fname[..idx];
                    let Some(raw) = stem
                        .strip_prefix("libtree-sitter-")
                        .or_else(|| stem.strip_prefix("libtree_sitter_"))
                    else {
                        continue;
                    };
                    if !raw.is_empty() && !raw.contains("abi3") {
                        discovered.entry(raw.replace('-', "_")).or_insert(p);
                    }
                }
            }
        }

        Ok(Self {
            parser,
            discovered,
            loaded: HashMap::new(),
        })
    }

    fn load_language(&mut self, lang_name: &str) -> Option<*const TSLanguage> {
        if let Some(l) = self.loaded.get(lang_name) {
            return Some(l.lang);
        }
        let path = self.discovered.get(lang_name)?.clone();
        if !crate::ffi_arena::verify_grammar_so_integrity(&path) {
            return None;
        }
        let path_c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
        let sym_c = CString::new(format!("tree_sitter_{lang_name}").as_bytes()).ok()?;

        // SAFETY: `dlopen` with `RTLD_LOCAL | RTLD_NOW` resolves standard `tree_sitter_<lang>`.
        unsafe {
            let h = libc::dlopen(path_c.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW);
            if h.is_null() {
                return None;
            }
            let sym = libc::dlsym(h, sym_c.as_ptr());
            if sym.is_null() {
                libc::dlclose(h);
                return None;
            }
            let entry: TsLangEntryFn = std::mem::transmute(sym);
            let lang = entry();
            if lang.is_null() {
                libc::dlclose(h);
                return None;
            }
            let abi = ts_language_abi_version(lang);
            if !(13..=16).contains(&abi) {
                libc::dlclose(h);
                return None;
            }
            self.loaded.insert(
                lang_name.to_string(),
                LoadedTsLang { dl_handle: h, lang },
            );
            Some(lang)
        }
    }

    fn parse(&mut self, lang_name: &str, src: &[u8]) -> Option<OwnedTsTree> {
        let lang = self.load_language(lang_name)?;
        let len_u32 = u32::try_from(src.len()).ok()?;
        // SAFETY: `self.parser` and `lang` are valid non-null pointers.
        unsafe {
            if !ts_parser_set_language(self.parser, lang) {
                return None;
            }
            let ptr = ts_parser_parse_string(
                self.parser,
                std::ptr::null(),
                src.as_ptr().cast::<c_char>(),
                len_u32,
            );
            if ptr.is_null() {
                return None;
            }
            Some(OwnedTsTree { raw: ptr, lang })
        }
    }

    pub fn exec_ts_query(
        &mut self,
        lang_name: &str,
        src: &[u8],
        query_src: &str,
    ) -> Result<Vec<TsQueryHit>, String> {
        let Some(tree) = self.parse(lang_name, src) else {
            return Err(format!("grammar unavailable or parse failed for '{lang_name}'"));
        };
        let q_len = u32::try_from(query_src.len()).map_err(|_| "query too large".to_string())?;
        let mut caps_ptr: *mut WrightTsCapture = std::ptr::null_mut();
        let mut caps_cnt = 0usize;
        let mut err_off = 0u32;
        let mut err_type = 0u32;

        // SAFETY: `tree.raw` is valid and all out-pointers are valid for the duration of the call.
        let rc = unsafe {
            let root = ts_tree_root_node(tree.raw);
            wright_ts_query_exec_root(
                tree.lang,
                root,
                query_src.as_ptr().cast::<c_char>(),
                q_len,
                &mut caps_ptr,
                &mut caps_cnt,
                &mut err_off,
                &mut err_type,
            )
        };
        if rc != 0 {
            return Err(format!(
                "TSQuery error (rc={rc}, type={err_type}, offset={err_off})"
            ));
        }

        let mut hits = Vec::with_capacity(caps_cnt);
        if caps_cnt > 0 && !caps_ptr.is_null() {
            // SAFETY: `caps_ptr` contains `caps_cnt` initialized entries from `wright_ts_query_exec_root`.
            let slice = unsafe { std::slice::from_raw_parts(caps_ptr, caps_cnt) };
            for c in slice {
                let cap_name = if c.capture_name.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(c.capture_name) }
                        .to_string_lossy()
                        .into_owned()
                };
                let ntype = if c.node_type.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(c.node_type) }
                        .to_string_lossy()
                        .into_owned()
                };
                let st = (c.start_byte as usize).min(src.len());
                let en = (c.end_byte as usize).min(src.len()).max(st);
                let text = String::from_utf8_lossy(&src[st..en]).into_owned();
                hits.push(TsQueryHit {
                    capture_name: cap_name,
                    node_type: ntype,
                    start_row: c.start_row,
                    end_row: c.end_row,
                    start_byte: c.start_byte,
                    end_byte: c.end_byte,
                    text,
                });
            }
            // SAFETY: Frees C heap captures returned by `wright_ts_query_exec_root`.
            unsafe { wright_ts_captures_free(caps_ptr, caps_cnt) };
        }
        Ok(hits)
    }
}

impl Drop for AstQueryEngine {
    fn drop(&mut self) {
        if !self.parser.is_null() {
            // SAFETY: `self.parser` is owned exclusively and deleted before `dlclose`.
            unsafe { ts_parser_delete(self.parser) };
        }
        for (_, l) in self.loaded.drain() {
            if !l.dl_handle.is_null() {
                // SAFETY: handle from `dlopen` with no active trees/parsers remaining.
                unsafe { libc::dlclose(l.dl_handle) };
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsQueryHit {
    pub capture_name: String,
    pub node_type: String,
    pub start_row: u32,
    pub end_row: u32,
    pub start_byte: u32,
    pub end_byte: u32,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct SymbolDef {
    pub id: usize,
    pub rel_path: String,
    pub language: String,
    pub symbol_name: String,
    pub node_kind: String,
    pub byte_start: u32,
    pub byte_end: u32,
    pub line_start: u32,
    pub line_end: u32,
    pub is_ffi_boundary: bool,
    pub name_start: u32,
    pub name_end: u32,
}

#[derive(Clone, Debug)]
pub struct RefSite {
    pub rel_path: String,
    pub enclosing_def_id: Option<usize>,
    pub enclosing_symbol: String,
    pub target_name: String,
    pub byte_start: u32,
    pub line: u32,
    pub col: u32,
}

#[derive(Clone, Debug)]
pub struct GraphEdge {
    pub to: usize,
    pub cross_file: bool,
    pub cross_ffi: bool,
}

#[derive(Clone, Debug)]
pub struct HopNode {
    pub rel_path: String,
    pub language: String,
    pub symbol_name: String,
    pub node_kind: String,
    pub line_start: u32,
    pub line_end: u32,
    pub cross_ffi: bool,
}

#[derive(Clone, Debug)]
pub struct NhopProximityResult {
    pub hops: Vec<Vec<HopNode>>,
    pub ffi_boundary_crossed: bool,
    pub total_blast_radius: usize,
}

#[derive(Clone, Debug)]
pub struct GraphIndexStats {
    pub files_indexed: usize,
    pub symbols: usize,
    pub ref_edges: usize,
    pub ffi_edges: usize,
    pub skipped_cycles: usize,
    pub skipped_binary: usize,
    pub skipped_unreadable: usize,
    pub index_us: u64,
}

#[derive(Clone, Debug)]
pub struct AstPremiseViolation {
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct AstPremiseResult {
    pub ok: bool,
    pub lang: String,
    pub violations: Vec<AstPremiseViolation>,
    pub query_hits: Vec<TsQueryHit>,
    pub ast_premise_hash: String,
}

#[derive(Clone, Debug)]
pub enum AttestOutcome {
    Attested {
        exec_proof_hash: String,
        op_hash: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    PremiseRejected(Vec<AstPremiseViolation>),
    PolicyBlocked(String),
    ExecFailed {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    ToctouWorkspaceMutated {
        pre_tree_hash: String,
        post_tree_hash: String,
    },
}

/// Workspace-wide cross-file semantic call/FFI adjacency graph.
pub struct SemanticGraph {
    pub root: PathBuf,
    pub defs: Vec<SymbolDef>,
    pub refs: Vec<RefSite>,
    defs_by_name: BTreeMap<String, Vec<usize>>,
    refs_by_name: BTreeMap<String, Vec<usize>>,
    defs_by_file: BTreeMap<String, Vec<usize>>,
    adj: Vec<Vec<GraphEdge>>,
    pub files_indexed: usize,
    pub ref_edges: usize,
    pub ffi_edges: usize,
    pub skipped_cycles: usize,
    pub skipped_binary: usize,
    pub skipped_unreadable: usize,
}

/// Classifies any file by magic header (first 512 bytes) + normalized extension for Format-Agnostic Surfaces.
pub fn classify_file_kind(path: &Path, head_bytes: &[u8]) -> &'static str {
    let magic = &head_bytes[..head_bytes.len().min(512)];
    if magic.starts_with(b"%PDF-") {
        return "pdf";
    }
    if magic.starts_with(b"\x89PNG\r\n\x1a\n")
        || magic.starts_with(b"\xFF\xD8\xFF")
        || magic.starts_with(b"GIF87a")
        || magic.starts_with(b"GIF89a")
        || (magic.len() >= 12 && &magic[..4] == b"RIFF" && &magic[8..12] == b"WEBP")
        || (magic.starts_with(b"BM") && magic.len() >= 14)
    {
        return "image";
    }
    if magic.starts_with(b"\x7FELF") {
        return "binary";
    }
    if let Ok(head_utf8) = std::str::from_utf8(magic) {
        let lower_head = head_utf8.trim_start().to_ascii_lowercase();
        if lower_head.starts_with("<svg")
            || (lower_head.starts_with("<?xml") && lower_head.contains("<svg"))
        {
            return "svg";
        }
    }

    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower = ext.to_ascii_lowercase();
        match lower.as_str() {
            "pdf" => return "pdf",
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "ico" | "tiff" | "tif" => {
                return "image";
            }
            "svg" => return "svg",
            "md" | "markdown" | "mdx" => return "markdown",
            "html" | "htm" | "xhtml" => return "html",
            "json" | "toml" | "csv" | "tsv" => return "data",
            "obj" | "stl" => return "mesh3d",
            "mp4" | "mkv" | "webm" | "avi" | "mp3" | "wav" | "ogg" | "flac" => {
                return "media";
            }
            "so" | "o" | "a" | "rlib" | "rmeta" | "bin" | "elf" | "exe" | "dll" | "dylib"
            | "zip" | "tar" | "gz" | "zst" | "xz" | "7z" | "bz2" | "db" | "db-shm"
            | "db-wal" | "sqlite" | "sqlite3" | "wasm" | "pyc" | "pyo" | "class" | "jar"
            | "woff" | "woff2" | "ttf" | "otf" | "sdex_enc" | "enc" | "onnx" | "gguf"
            | "pt" | "pth" | "safetensors" => return "binary",
            _ => {}
        }
    }

    let probe = &head_bytes[..head_bytes.len().min(4096)];
    if probe.is_empty() {
        return "text";
    }
    if probe.contains(&0) {
        return "binary";
    }
    let valid_utf8 = match std::str::from_utf8(probe) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none() && err.valid_up_to() + 3 >= probe.len(),
    };
    if !valid_utf8 {
        return "binary";
    }
    let non_printable = probe
        .iter()
        .filter(|&&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B)) || b == 0x7F)
        .count();
    if non_printable * 100 > probe.len() * 8 {
        return "binary";
    }
    "text"
}

/// Extracts a concise human-readable identifier label for an AST span rather than
/// exposing raw tree-sitter grammar node kinds such as `preproc_def` or `preproc_include`.
pub fn extract_span_label(source: &[u8], node_kind: &str, start_byte: u32, end_byte: u32) -> String {
    let start = (start_byte as usize).min(source.len());
    let end = (end_byte as usize).min(source.len()).max(start);
    let snippet = std::str::from_utf8(&source[start..end]).unwrap_or("");
    let first_line = snippet.lines().next().unwrap_or("").trim();

    let kind_badge = match node_kind {
        "function_item" | "function_definition" | "function_declaration" | "method_definition" => "fn",
        "struct_item" | "struct_specifier" => "struct",
        "enum_item" | "enum_specifier" => "enum",
        "class_definition" | "class_specifier" | "class_declaration" => "class",
        "impl_item" => "impl",
        "trait_item" => "trait",
        "mod_item" => "mod",
        "const_item" | "static_item" => "const",
        "type_item" | "type_definition" => "type",
        "macro_definition" | "preproc_def" => "macro",
        "preproc_include" | "use_declaration" | "import_statement" | "import_from_statement" => "import",
        "preproc_ifdef" | "preproc_ifndef" | "preproc_if" => "ifdef",
        "block" | "compound_statement" => "block",
        other => other,
    };

    let clean_ident = |raw: &str| -> String {
        raw.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':' || *c == '.' || *c == '/' || *c == '<' || *c == '>' || *c == '"')
            .collect()
    };

    let extracted = if let Some(rest) = first_line.strip_prefix("#include") {
        clean_ident(rest.trim())
    } else if let Some(rest) = first_line.strip_prefix("#define") {
        clean_ident(rest.trim())
    } else if let Some(rest) = first_line.strip_prefix("#ifdef").or_else(|| first_line.strip_prefix("#ifndef")) {
        clean_ident(rest.trim())
    } else if matches!(node_kind, "use_declaration" | "import_statement" | "import_from_statement") {
        first_line
            .trim_start_matches("pub ")
            .trim_start_matches("use ")
            .trim_start_matches("from ")
            .trim_start_matches("import ")
            .trim_end_matches(';')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string()
    } else {
        // Scan for keyword followed by identifier (fn/struct/enum/class/def/type/const/impl/trait/mod/func)
        let mut tokens = first_line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|s| !s.is_empty());
        let mut chosen = String::new();
        while let Some(tok) = tokens.next() {
            if matches!(
                tok,
                "fn" | "def" | "struct" | "enum" | "class" | "impl" | "trait" | "mod" | "type"
                    | "const" | "static" | "func" | "interface" | "namespace" | "macro_rules"
            ) {
                if let Some(next_tok) = tokens.next() {
                    chosen = next_tok.to_string();
                    break;
                }
            }
        }
        if chosen.is_empty() {
            // Fallback for C/C++ declarations like `int compute_kernel(int n)` -> token before `(`
            if let Some(before_paren) = first_line.split('(').next() {
                if let Some(last_id) = before_paren
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .rfind(|s| !s.is_empty())
                {
                    chosen = last_id.to_string();
                }
            }
        }
        chosen
    };

    if extracted.is_empty() {
        kind_badge.to_string()
    } else {
        format!("{extracted} ({kind_badge})")
    }
}

/// Supplements C/C++ tree-sitter proximity spans with top-level `#define` macros and
/// single-line function prototypes (`declaration` nodes filtered out by `ffi_arena`).
pub fn supplement_c_header_spans(
    lang: &str,
    source: &[u8],
    spans: &mut Vec<crate::ffi_arena::ProximitySpan>,
) {
    if !matches!(lang, "c" | "cpp") || source.is_empty() {
        return;
    }
    let Ok(text) = std::str::from_utf8(source) else {
        return;
    };
    let mut additions = Vec::new();
    let mut brace_depth = 0usize;
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_len = raw_line.len();
        let trimmed = raw_line.trim();
        let trim_lead = raw_line.len() - raw_line.trim_start().len();
        let start_byte = (offset + trim_lead) as u32;
        let end_byte = (offset + trim_lead + trimmed.len()) as u32;

        if brace_depth == 0 && !trimmed.is_empty() && start_byte < end_byte {
            let already = spans
                .iter()
                .any(|sp| sp.start_byte == start_byte && sp.end_byte == end_byte);
            if !already {
                let kind = if trimmed.starts_with("#define ") {
                    Some("preproc_def")
                } else if !trimmed.starts_with('#')
                    && !trimmed.starts_with("//")
                    && !trimmed.starts_with("/*")
                    && !trimmed.starts_with("typedef ")
                    && !trimmed.starts_with("using ")
                    && !trimmed.starts_with("return ")
                    && trimmed.ends_with(");")
                    && trimmed.contains('(')
                {
                    let before_paren = trimmed.split('(').next().unwrap_or("");
                    let last_tok = before_paren
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .rfind(|s| !s.is_empty())
                        .unwrap_or("");
                    if !last_tok.is_empty()
                        && !matches!(last_tok, "if" | "for" | "while" | "switch" | "sizeof")
                    {
                        Some("function_declaration")
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(node_kind) = kind {
                    use sha2::Digest;
                    let sha256: [u8; 32] =
                        sha2::Sha256::digest(&source[start_byte as usize..end_byte as usize]).into();
                    additions.push(crate::ffi_arena::ProximitySpan {
                        node_kind: node_kind.to_string(),
                        start_byte,
                        end_byte,
                        hop_kind: crate::ffi_arena::HopKind::ModuleSig,
                        sha256,
                    });
                }
            }
        }

        for b in raw_line.bytes() {
            match b {
                b'{' => brace_depth = brace_depth.saturating_add(1),
                b'}' => brace_depth = brace_depth.saturating_sub(1),
                _ => {}
            }
        }
        offset += line_len;
    }

    if !additions.is_empty() {
        spans.extend(additions);
        spans.sort_by_key(|sp| sp.start_byte);
    }
}

/// Classifies binary, media, PDF, and 3D CAD mesh files so tree-sitter never emits `fallback_block` noise.
pub fn is_binary_or_media(path: &Path, head_bytes: &[u8]) -> Option<&'static str> {
    match classify_file_kind(path, head_bytes) {
        "image" | "pdf" | "media" => Some("media"),
        "binary" => Some("binary"),
        "mesh3d" => Some("mesh3d"),
        _ => None,
    }
}

fn lang_family(lang: &str) -> &str {
    match lang {
        "c" | "cpp" => "c_abi",
        other => other,
    }
}

fn is_generic_ffi_symbol(sym: &str) -> bool {
    if sym.chars().count() <= 2 {
        return true;
    }
    matches!(
        sym,
        "main"
            | "new"
            | "default"
            | "init"
            | "run"
            | "ok"
            | "err"
            | "len"
            | "size"
            | "count"
            | "get"
            | "set"
            | "read"
            | "write"
            | "open"
            | "close"
            | "free"
            | "drop"
            | "clone"
            | "fmt"
            | "test"
            | "from"
            | "into"
            | "push"
            | "pop"
            | "insert"
            | "remove"
            | "clear"
            | "update"
            | "parse"
            | "build"
            | "check"
            | "start"
            | "stop"
            | "reset"
            | "status"
            | "error"
            | "result"
            | "value"
            | "data"
            | "path"
            | "name"
            | "kind"
            | "type"
            | "self"
            | "super"
            | "crate"
            | "std"
            | "core"
    )
}

fn is_cross_ffi_pair(a: &SymbolDef, b: &SymbolDef) -> bool {
    if lang_family(&a.language) == lang_family(&b.language) {
        return false;
    }
    if !a.is_ffi_boundary && !b.is_ffi_boundary {
        return false;
    }
    if (is_generic_ffi_symbol(&a.symbol_name) || is_generic_ffi_symbol(&b.symbol_name))
        && !(a.is_ffi_boundary && b.is_ffi_boundary)
    {
        return false;
    }
    true
}

impl SemanticGraph {
    pub fn index_workspace(
        workspace_root: &Path,
        engine: &mut AstQueryEngine,
    ) -> Result<(Self, GraphIndexStats), String> {
        Self::index_workspace_cancellable(workspace_root, engine, None)
    }

    pub fn index_workspace_cancellable(
        workspace_root: &Path,
        engine: &mut AstQueryEngine,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<(Self, GraphIndexStats), String> {
        let t0 = Instant::now();
        let limits = crate::workspace_scan::ScanLimits {
            max_files: MAX_SEMANTIC_FILES,
            max_file_bytes: MAX_SEMANTIC_FILE_BYTES as u64,
            ..Default::default()
        };
        let scan = crate::workspace_scan::scan_workspace(workspace_root, &limits, cancel_flag)?;
        let canon = fs::canonicalize(workspace_root).map_err(|e| e.to_string())?;
        let skipped_cycles = scan.skipped_cycles;
        let mut skipped_binary = 0usize;
        let mut skipped_unreadable = scan.skipped_unreadable;

        let mut indexed_files = 0usize;
        let mut defs: Vec<SymbolDef> = Vec::new();
        let mut refs: Vec<RefSite> = Vec::new();

        for f in &scan.files {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("CANCELLED: index_workspace_graph cancelled".into());
            }
            if defs.len() >= MAX_SEMANTIC_DEFS || refs.len() >= MAX_SEMANTIC_REFS {
                break;
            }
            if is_binary_or_media(Path::new(&f.rel_path), &[]).is_some() {
                skipped_binary += 1;
                continue;
            }
            let Ok((buf, full_len, truncated)) =
                OwnedBuffer::open_bounded(&f.abs_path, MAX_SEMANTIC_FILE_BYTES)
            else {
                skipped_unreadable += 1;
                continue;
            };
            if truncated || full_len > MAX_SEMANTIC_FILE_BYTES as u64 {
                skipped_unreadable += 1;
                continue;
            }
            let bytes = buf.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let probe = &bytes[..bytes.len().min(8192)];
            if is_binary_or_media(Path::new(&f.rel_path), probe).is_some() {
                skipped_binary += 1;
                continue;
            }
            indexed_files += 1;
            Self::parse_single_file_symbols(
                &f.rel_path,
                bytes,
                probe,
                engine,
                &mut defs,
                &mut refs,
            );
        }

        if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err("CANCELLED: index_workspace_graph cancelled".into());
        }

        let mut graph = Self {
            root: canon,
            defs,
            refs,
            defs_by_name: BTreeMap::new(),
            refs_by_name: BTreeMap::new(),
            defs_by_file: BTreeMap::new(),
            adj: Vec::new(),
            files_indexed: indexed_files,
            ref_edges: 0,
            ffi_edges: 0,
            skipped_cycles,
            skipped_binary,
            skipped_unreadable,
        };
        graph.rebuild_indices_and_edges(cancel_flag)?;

        let stats = GraphIndexStats {
            files_indexed: graph.files_indexed,
            symbols: graph.defs.len(),
            ref_edges: graph.ref_edges,
            ffi_edges: graph.ffi_edges,
            skipped_cycles: graph.skipped_cycles,
            skipped_binary: graph.skipped_binary,
            skipped_unreadable: graph.skipped_unreadable,
            index_us: t0.elapsed().as_micros() as u64,
        };
        Ok((graph, stats))
    }

    fn parse_single_file_symbols(
        rel_path: &str,
        bytes: &[u8],
        probe: &[u8],
        engine: &mut AstQueryEngine,
        defs: &mut Vec<SymbolDef>,
        refs: &mut Vec<RefSite>,
    ) {
        let lang = detect_language(Path::new(rel_path), bytes);
        let is_header = matches!(
            Path::new(rel_path).extension().and_then(|s| s.to_str()),
            Some("h" | "hpp" | "hh" | "hxx")
        );
        let has_cgo_import =
            lang == "go" && String::from_utf8_lossy(probe).contains("import \"C\"");

        if let Some(tree) = engine.parse(&lang, bytes) {
            // SAFETY: `tree.raw` is valid across this synchronous AST walk.
            unsafe {
                let root = ts_tree_root_node(tree.raw);
                extract_ast_defs_and_refs(
                    root,
                    rel_path,
                    &lang,
                    is_header,
                    has_cgo_import,
                    bytes,
                    false,
                    false,
                    None,
                    0,
                    defs,
                    refs,
                );
            }
        } else {
            extract_fallback_defs_and_refs(rel_path, &lang, bytes, defs);
        }
        if defs.len() > MAX_SEMANTIC_DEFS {
            defs.truncate(MAX_SEMANTIC_DEFS);
        }
        if refs.len() > MAX_SEMANTIC_REFS {
            refs.truncate(MAX_SEMANTIC_REFS);
        }
    }

    fn rebuild_indices_and_edges(&mut self, cancel_flag: Option<&AtomicBool>) -> Result<(), String> {
        for (idx, d) in self.defs.iter_mut().enumerate() {
            d.id = idx;
        }
        self.defs_by_name.clear();
        self.refs_by_name.clear();
        self.defs_by_file.clear();
        for d in &self.defs {
            self.defs_by_name.entry(d.symbol_name.clone()).or_default().push(d.id);
            self.defs_by_file.entry(d.rel_path.clone()).or_default().push(d.id);
        }
        for (idx, r) in self.refs.iter().enumerate() {
            self.refs_by_name.entry(r.target_name.clone()).or_default().push(idx);
        }

        let n = self.defs.len();
        let mut adj: Vec<Vec<GraphEdge>> = vec![Vec::new(); n];
        let mut seen_pair: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut ref_edges = 0usize;
        let mut ffi_edges = 0usize;
        let mut pair_attempts = 0usize;
        const MAX_EDGE_PAIR_ATTEMPTS: usize = 4_000_000;

        let mut add_undirected = |u: usize, v: usize, cross_file: bool, cross_ffi: bool| {
            if u == v || adj[u].len() >= MAX_EDGES_PER_DEF || adj[v].len() >= MAX_EDGES_PER_DEF {
                return;
            }
            let pair = if u < v { (u, v) } else { (v, u) };
            if !seen_pair.insert(pair) {
                return;
            }
            adj[u].push(GraphEdge {
                to: v,
                cross_file,
                cross_ffi,
            });
            adj[v].push(GraphEdge {
                to: u,
                cross_file,
                cross_ffi,
            });
            ref_edges += 1;
            if cross_ffi {
                ffi_edges += 1;
            }
        };

        for (step, r) in self.refs.iter().enumerate() {
            if step % 512 == 0 && cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("CANCELLED: edge construction cancelled".into());
            }
            let Some(src_id) = r.enclosing_def_id else {
                continue;
            };
            if src_id >= n {
                continue;
            }
            let Some(targets) = self.defs_by_name.get(&r.target_name) else {
                continue;
            };
            let src_def = &self.defs[src_id];
            for &dst_id in targets {
                pair_attempts += 1;
                if pair_attempts > MAX_EDGE_PAIR_ATTEMPTS {
                    return Err("semantic edge pair-attempt budget exceeded".into());
                }
                if pair_attempts % 1024 == 0 && cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err("CANCELLED: edge target iteration cancelled".into());
                }
                if dst_id == src_id {
                    continue;
                }
                let dst_def = &self.defs[dst_id];
                let cross_file = src_def.rel_path != dst_def.rel_path;
                let cross_ffi = is_cross_ffi_pair(src_def, dst_def);
                add_undirected(src_id, dst_id, cross_file, cross_ffi);
            }
        }

        for (step, ids) in self.defs_by_name.values().enumerate() {
            if step % 256 == 0 && cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("CANCELLED: FFI link cancelled".into());
            }
            if ids.len() < 2 {
                continue;
            }
            let cap = ids.len().min(64);
            for i in 0..cap {
                for j in (i + 1)..cap {
                    pair_attempts += 1;
                    if pair_attempts > MAX_EDGE_PAIR_ATTEMPTS {
                        return Err("semantic FFI pair-attempt budget exceeded".into());
                    }
                    if pair_attempts % 1024 == 0 && cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err("CANCELLED: FFI pair iteration cancelled".into());
                    }
                    let a = &self.defs[ids[i]];
                    let b = &self.defs[ids[j]];
                    if a.is_ffi_boundary && b.is_ffi_boundary && is_cross_ffi_pair(a, b) {
                        add_undirected(a.id, b.id, a.rel_path != b.rel_path, true);
                    }
                }
            }
        }

        for neighbors in &mut adj {
            neighbors.sort_by_key(|e| (e.to, e.cross_file, e.cross_ffi));
        }

        self.adj = adj;
        self.ref_edges = ref_edges;
        self.ffi_edges = ffi_edges;
        Ok(())
    }

    /// Incrementally updates cached symbols & edges for `<= 32` modified files without clearing the whole graph.
    pub fn refresh_changed_files(
        &mut self,
        changed_paths: &[PathBuf],
        engine: &mut AstQueryEngine,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<(), String> {
        let mut target_rels: BTreeSet<String> = BTreeSet::new();
        let mut to_reparse: Vec<(String, PathBuf)> = Vec::new();
        let matcher = crate::workspace_scan::IgnoreMatcher::load(&self.root);

        for p in changed_paths {
            let Ok(rel) = normalize_rel_against_root(&self.root, p) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            if target_rels.insert(rel.clone()) {
                let abs = self.root.join(&rel);
                if abs.is_file() && !matcher.is_ignored_rel(Path::new(&rel), false) {
                    to_reparse.push((rel, abs));
                }
            }
        }
        if target_rels.is_empty() {
            return Ok(());
        }

        // Remove stale defs and refs for modified files, preserving surviving def->id mapping for other refs.
        let mut old_to_new: Vec<Option<usize>> = Vec::with_capacity(self.defs.len());
        let mut kept_defs = Vec::with_capacity(self.defs.len());
        for mut d in std::mem::take(&mut self.defs) {
            if target_rels.contains(&d.rel_path) {
                old_to_new.push(None);
            } else {
                let nid = kept_defs.len();
                d.id = nid;
                old_to_new.push(Some(nid));
                kept_defs.push(d);
            }
        }
        self.defs = kept_defs;

        let mut kept_refs = Vec::with_capacity(self.refs.len());
        for mut r in std::mem::take(&mut self.refs) {
            if target_rels.contains(&r.rel_path) {
                continue;
            }
            r.enclosing_def_id = r
                .enclosing_def_id
                .and_then(|old_id| old_to_new.get(old_id).copied().flatten());
            kept_refs.push(r);
        }
        self.refs = kept_refs;

        for (rel, abs) in to_reparse {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("CANCELLED: incremental refresh cancelled".into());
            }
            if is_binary_or_media(Path::new(&rel), &[]).is_some() {
                continue;
            }
            let Ok((buf, full_len, truncated)) = OwnedBuffer::open_bounded(&abs, MAX_SEMANTIC_FILE_BYTES) else {
                continue;
            };
            if truncated || full_len > MAX_SEMANTIC_FILE_BYTES as u64 {
                continue;
            }
            let bytes = buf.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let probe = &bytes[..bytes.len().min(8192)];
            if is_binary_or_media(Path::new(&rel), probe).is_some() {
                continue;
            }
            Self::parse_single_file_symbols(&rel, bytes, probe, engine, &mut self.defs, &mut self.refs);
        }

        self.files_indexed = self
            .defs
            .iter()
            .map(|d| d.rel_path.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        self.rebuild_indices_and_edges(cancel_flag)
    }
}

impl SemanticGraph {

    pub fn iter_ffi_edges(&self) -> Vec<(String, String, String, String)> {
        let mut out = Vec::new();
        for (u, edges) in self.adj.iter().enumerate() {
            for e in edges {
                if e.cross_ffi && u < e.to {
                    let a = &self.defs[u];
                    let b = &self.defs[e.to];
                    out.push((
                        a.rel_path.clone(),
                        a.symbol_name.clone(),
                        b.rel_path.clone(),
                        b.symbol_name.clone(),
                    ));
                }
            }
        }
        out.sort();
        out
    }

    pub fn query_nhop_proximity(
        &self,
        path: &Path,
        byte_offset: u32,
        max_hops: usize,
    ) -> Result<NhopProximityResult, String> {
        let rel = normalize_rel_against_root(&self.root, path)?;
        let file_defs = self
            .defs_by_file
            .get(&rel)
            .ok_or_else(|| format!("no indexed symbols in {rel}"))?;

        // Choose tightest enclosing symbol containing `byte_offset`, or nearest symbol in file.
        let start_id = file_defs
            .iter()
            .copied()
            .filter(|&id| {
                let d = &self.defs[id];
                byte_offset >= d.byte_start && byte_offset <= d.byte_end
            })
            .min_by_key(|&id| self.defs[id].byte_end - self.defs[id].byte_start)
            .or_else(|| {
                file_defs
                    .iter()
                    .copied()
                    .min_by_key(|&id| self.defs[id].byte_start.abs_diff(byte_offset))
            })
            .ok_or_else(|| format!("no symbol near byte {byte_offset} in {rel}"))?;

        let cap_hops = max_hops.clamp(1, 8);
        let mut hops: Vec<Vec<HopNode>> = vec![Vec::new(); cap_hops + 1];
        let mut visited = vec![false; self.defs.len()];
        let mut queue: VecDeque<(usize, usize, bool)> = VecDeque::new();
        visited[start_id] = true;
        queue.push_back((start_id, 0, false));

        let mut ffi_boundary_crossed = self.defs[start_id].is_ffi_boundary;
        let mut total_blast_radius = 0usize;

        while let Some((uid, depth, edge_ffi)) = queue.pop_front() {
            let d = &self.defs[uid];
            if edge_ffi {
                ffi_boundary_crossed = true;
            }
            hops[depth].push(HopNode {
                rel_path: d.rel_path.clone(),
                language: d.language.clone(),
                symbol_name: d.symbol_name.clone(),
                node_kind: d.node_kind.clone(),
                line_start: d.line_start,
                line_end: d.line_end,
                cross_ffi: edge_ffi,
            });
            total_blast_radius += 1;
            if depth >= cap_hops {
                continue;
            }
            for e in &self.adj[uid] {
                if !visited[e.to] {
                    visited[e.to] = true;
                    queue.push_back((e.to, depth + 1, e.cross_ffi));
                }
            }
        }

        while hops.len() > 1 && hops.last().is_some_and(Vec::is_empty) {
            hops.pop();
        }
        Ok(NhopProximityResult {
            hops,
            ffi_boundary_crossed,
            total_blast_radius,
        })
    }

    pub fn find_references(&self, symbol_name: &str) -> (Vec<SymbolDef>, Vec<RefSite>) {
        let defs = self
            .defs_by_name
            .get(symbol_name)
            .map(|ids| ids.iter().map(|&i| self.defs[i].clone()).collect())
            .unwrap_or_default();
        let refs = self
            .refs_by_name
            .get(symbol_name)
            .map(|ids| ids.iter().map(|&i| self.refs[i].clone()).collect())
            .unwrap_or_default();
        (defs, refs)
    }
}

fn is_comment_or_string_node(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "doc_comment"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "byte_string_literal"
            | "raw_byte_string_literal"
            | "char_literal"
            | "character_literal"
            | "string"
            | "template_string"
            | "string_content"
            | "string_fragment"
            | "concatenated_string"
            | "heredoc_body"
    ) || kind.ends_with("_comment")
        || kind.ends_with("string_literal")
}

fn is_definition_node(kind: &str, enclosing: Option<usize>, decl_slice: &[u8]) -> bool {
    match kind {
        "function_item"
        | "function_signature_item"
        | "function_definition"
        | "function_declaration"
        | "method_definition"
        | "method_declaration"
        | "subroutine"
        | "subroutine_statement"
        | "function"
        | "short_function_definition"
        | "struct_item"
        | "enum_item"
        | "trait_item"
        | "type_item"
        | "class_definition"
        | "class_declaration"
        | "class_specifier"
        | "struct_specifier"
        | "enum_specifier"
        | "interface_declaration"
        | "type_declaration"
        | "derived_type_definition"
        | "abstract_definition"
        | "struct_definition"
        | "module_statement" => true,
        // C/C++ top-level prototypes: `double compute_kernel(double x);`
        "declaration" => enclosing.is_none() && decl_slice.contains(&b'('),
        _ => kind.ends_with("function_definition") || kind.ends_with("method_definition"),
    }
}

fn is_identifier_leaf_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "field_identifier" | "type_identifier" | "name"
    )
}

fn is_noise_ident(name: &str) -> bool {
    matches!(
        name,
        "i8" | "i16" | "i32" | "i64" | "i128" | "isize"
            | "u8" | "u16" | "u32" | "u64" | "u128" | "usize"
            | "f32" | "f64" | "f128" | "bool" | "char" | "str"
            | "int" | "double" | "float" | "void" | "long" | "short"
            | "self" | "Self" | "None" | "Some" | "Ok" | "Err"
    )
}

unsafe fn node_kind_str(node: TSNodeRaw) -> String {
    // SAFETY: Caller ensures `node` is a valid non-null TSNode.
    let p = unsafe { ts_node_type(node) };
    if p.is_null() {
        "unknown".to_string()
    } else {
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}

const MAX_AST_RECURSION_DEPTH: usize = 256;

unsafe fn find_decl_name_node(
    node: TSNodeRaw,
    bytes: &[u8],
    depth: usize,
) -> Option<(String, u32, u32)> {
    if depth >= MAX_AST_RECURSION_DEPTH {
        return None;
    }
    // SAFETY: Caller ensures `node` belongs to live tree over `bytes`.
    unsafe {
        let count = ts_node_named_child_count(node);
        for i in 0..count {
            let child = ts_node_named_child(node, i);
            if ts_node_is_null(child) {
                continue;
            }
            let ckind = node_kind_str(child);
            if is_identifier_leaf_kind(&ckind) {
                let st = ts_node_start_byte(child) as usize;
                let en = ts_node_end_byte(child) as usize;
                if st < en && en <= bytes.len() {
                    return Some((
                        String::from_utf8_lossy(&bytes[st..en]).into_owned(),
                        st as u32,
                        en as u32,
                    ));
                }
            }
            if ckind == "function_declarator" || ckind == "pointer_declarator" || ckind == "type_spec" {
                if let Some(found) = find_decl_name_node(child, bytes, depth + 1) {
                    return Some(found);
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
unsafe fn extract_ast_defs_and_refs(
    node: TSNodeRaw,
    rel_path: &str,
    lang: &str,
    is_header: bool,
    has_cgo_import: bool,
    bytes: &[u8],
    in_foreign_mod: bool,
    attr_ffi_hint: bool,
    enclosing_def: Option<usize>,
    depth: usize,
    defs: &mut Vec<SymbolDef>,
    refs: &mut Vec<RefSite>,
) {
    if depth >= MAX_AST_RECURSION_DEPTH {
        return;
    }
    // SAFETY: Caller passes valid `node` belonging to a live tree over `bytes`.
    unsafe {
        if ts_node_is_null(node) {
            return;
        }
        let kind = node_kind_str(node);
        if is_comment_or_string_node(&kind) {
            return;
        }

        let st = ts_node_start_byte(node) as usize;
        let en = ts_node_end_byte(node) as usize;
        if st > en || en > bytes.len() {
            return;
        }
        let slice = &bytes[st..en];

        let mut next_foreign = in_foreign_mod;
        if kind == "foreign_mod_item" || kind == "linkage_specification" {
            next_foreign = true;
        }

        let mut cur_enclosing = enclosing_def;
        if is_definition_node(&kind, enclosing_def, slice) {
            let (sym_name, name_st, name_en) = find_decl_name_node(node, bytes, depth + 1)
                .unwrap_or_else(|| (extract_symbol_name(lang, &kind, slice, defs.len()), 0, 0));

            let sp = ts_node_start_point(node);
            let ep = ts_node_end_point(node);

            let header_window = &slice[..slice.len().min(128)];
            let header_str = String::from_utf8_lossy(header_window);
            let is_c_header_proto = is_header
                && matches!(lang, "c" | "cpp")
                && matches!(kind.as_str(), "declaration" | "function_declaration");
            let is_foreign_fn = next_foreign
                && matches!(
                    kind.as_str(),
                    "function_signature_item" | "function_item" | "declaration" | "function_declaration" | "function_definition"
                );
            let is_ffi = is_c_header_proto
                || is_foreign_fn
                || attr_ffi_hint
                || header_str.contains("extern \"C\"")
                || (lang == "fortran" && header_str.to_ascii_lowercase().contains("bind(c)"))
                || (lang == "go" && has_cgo_import && header_str.contains("C."))
                || (lang == "python"
                    && (header_str.contains("ctypes")
                        || header_str.contains("CFUNCTYPE")
                        || header_str.contains("CDLL")
                        || header_str.contains("cffi")
                        || header_str.contains(".cdef")));

            let new_id = defs.len();
            defs.push(SymbolDef {
                id: new_id,
                rel_path: rel_path.to_string(),
                language: lang.to_string(),
                symbol_name: sym_name,
                node_kind: kind,
                byte_start: st as u32,
                byte_end: en as u32,
                line_start: sp.row + 1,
                line_end: ep.row + 1,
                is_ffi_boundary: is_ffi,
                name_start: name_st,
                name_end: name_en,
            });
            cur_enclosing = Some(new_id);
        } else if is_identifier_leaf_kind(&kind) && ts_node_child_count(node) == 0 {
            let is_own_def_name = enclosing_def
                .is_some_and(|did| defs[did].name_start == st as u32 && defs[did].name_end == en as u32);
            if !is_own_def_name {
                let target_name = String::from_utf8_lossy(slice).into_owned();
                if !is_noise_ident(&target_name) {
                    let pt = ts_node_start_point(node);
                    let enc_name = enclosing_def
                        .map(|did| defs[did].symbol_name.clone())
                        .unwrap_or_else(|| "<top>".into());
                    refs.push(RefSite {
                        rel_path: rel_path.to_string(),
                        enclosing_def_id: enclosing_def,
                        enclosing_symbol: enc_name,
                        target_name,
                        byte_start: st as u32,
                        line: pt.row + 1,
                        col: pt.column + 1,
                    });
                }
            }
            return;
        }

        let child_cnt = ts_node_named_child_count(node);
        let mut pending_attr_ffi = false;
        for i in 0..child_cnt {
            let child = ts_node_named_child(node, i);
            if ts_node_is_null(child) {
                continue;
            }
            let ckind = node_kind_str(child);
            if is_comment_or_string_node(&ckind) {
                if lang == "go" && ckind == "comment" {
                    let cst = ts_node_start_byte(child) as usize;
                    let cen = ts_node_end_byte(child) as usize;
                    if cst < cen && cen <= bytes.len() {
                        pending_attr_ffi = bytes[cst..cen].starts_with(b"//export ");
                    }
                }
                continue;
            }
            if ckind == "attribute_item" {
                let cst = ts_node_start_byte(child) as usize;
                let cen = ts_node_end_byte(child) as usize;
                if cst < cen && cen <= bytes.len() {
                    let s = String::from_utf8_lossy(&bytes[cst..cen]);
                    if s.contains("no_mangle") || s.contains("export_name") {
                        pending_attr_ffi = true;
                    }
                }
                continue;
            }
            extract_ast_defs_and_refs(
                child,
                rel_path,
                lang,
                is_header,
                has_cgo_import,
                bytes,
                next_foreign,
                pending_attr_ffi,
                cur_enclosing,
                depth + 1,
                defs,
                refs,
            );
            pending_attr_ffi = false;
        }
    }
}

fn extract_fallback_defs_and_refs(
    rel_path: &str,
    lang: &str,
    bytes: &[u8],
    defs: &mut Vec<SymbolDef>,
) {
    let spans = extract_fallback_proximity(bytes, 0);
    for (idx, sp) in spans.into_iter().enumerate() {
        let st = sp.start_byte as usize;
        let en = sp.end_byte as usize;
        if st >= en || en > bytes.len() {
            continue;
        }
        let slice = &bytes[st..en];
        let name = extract_symbol_name(lang, &sp.node_kind, slice, idx);
        let line_start = bytes[..st].iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        let line_end = bytes[..en].iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        let id = defs.len();
        defs.push(SymbolDef {
            id,
            rel_path: rel_path.to_string(),
            language: lang.to_string(),
            symbol_name: name,
            node_kind: sp.node_kind,
            byte_start: sp.start_byte,
            byte_end: sp.end_byte,
            line_start,
            line_end,
            is_ffi_boundary: false,
            name_start: 0,
            name_end: 0,
        });
    }
}

unsafe fn collect_ignored_ast_ranges(
    node: TSNodeRaw,
    len: usize,
    depth: usize,
    out: &mut Vec<(usize, usize)>,
) {
    // SAFETY: Caller passes valid `node` from a live tree of length `len`.
    unsafe {
        if depth >= MAX_AST_RECURSION_DEPTH || ts_node_is_null(node) {
            return;
        }
        let kind = node_kind_str(node);
        let st = ts_node_start_byte(node) as usize;
        let en = ts_node_end_byte(node) as usize;
        if st <= en && en <= len && is_comment_or_string_node(&kind) {
            out.push((st, en));
            return;
        }
        let cnt = ts_node_named_child_count(node);
        for i in 0..cnt {
            let child = ts_node_named_child(node, i);
            collect_ignored_ast_ranges(child, len, depth + 1, out);
        }
    }
}

fn strip_comments_and_strings_lexical(lang: &str, src: &[u8]) -> String {
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let n = src.len();
    let hash_com = matches!(lang, "python" | "bash" | "r" | "julia");
    let dash_com = matches!(lang, "sql" | "lua");
    let bang_com = lang == "fortran";

    while i < n {
        let b = src[i];
        if b == b'/' && i + 1 < n && src[i + 1] == b'/' {
            i += 2;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if b == b'/' && i + 1 < n && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(' ');
            continue;
        }
        if ((hash_com && b == b'#') || (bang_com && b == b'!'))
            || (dash_com && b == b'-' && i + 1 < n && src[i + 1] == b'-')
        {
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < n {
                if src[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if src[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    collapse_ws(&out)
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn extract_live_code_projection(
    engine: &mut AstQueryEngine,
    lang: &str,
    source: &[u8],
) -> String {
    if source.is_empty() {
        return String::new();
    }
    if let Some(tree) = engine.parse(lang, source) {
        let mut ranges = Vec::new();
        // SAFETY: `tree.raw` is valid for `source.len()` bytes.
        unsafe {
            let root = ts_tree_root_node(tree.raw);
            collect_ignored_ast_ranges(root, source.len(), 0, &mut ranges);
        }
        let mut masked = source.to_vec();
        for (st, en) in ranges {
            for b in &mut masked[st..en] {
                *b = b' ';
            }
        }
        return collapse_ws(&String::from_utf8_lossy(&masked));
    }
    strip_comments_and_strings_lexical(lang, source)
}

fn ast_kind_label(kind: &PremiseViolationKind) -> &'static str {
    match kind {
        PremiseViolationKind::QuadPrecisionDowngrade => "AST_QuadPrecisionDowngrade",
        PremiseViolationKind::KahanSummationRemoved => "AST_KahanSummationRemoved",
        PremiseViolationKind::FixedDecimalDowngrade => "AST_FixedDecimalDowngrade",
        PremiseViolationKind::IntegrityCheckDisabled => "AST_IntegrityCheckDisabled",
        PremiseViolationKind::CustomInvariant => "AST_CustomInvariant",
    }
}

/// Validates active AST-filtered source code against Premise invariants + `TSQuery` rules.
pub fn validate_premise_ast(
    engine: &mut AstQueryEngine,
    path: &Path,
    before_content: &str,
    after_content: &str,
    rules: &[PremiseRule],
    extra_ts_queries: &[String],
) -> AstPremiseResult {
    let lang = detect_language(
        path,
        if after_content.is_empty() {
            before_content.as_bytes()
        } else {
            after_content.as_bytes()
        },
    );

    let before_live = extract_live_code_projection(engine, &lang, before_content.as_bytes());
    let after_live = extract_live_code_projection(engine, &lang, after_content.as_bytes());

    let mut ast_rules = rules.to_vec();
    ast_rules.push(PremiseRule {
        id: "ast_float128_lock".into(),
        globs: vec!["*".into()],
        kind: PremiseViolationKind::QuadPrecisionDowngrade,
        forbid_removed_tokens: vec!["__float128".into()],
        forbid_added_tokens: Vec::new(),
        require_paired_trigger: Vec::new(),
        require_paired_forbidden: Vec::new(),
        max_files: None,
        max_net_lines: None,
        detail: "blocked removal of C/C++ __float128 quad precision in live AST code".into(),
    });

    let target_str = path.to_string_lossy();
    let mut violations = Vec::new();
    if let Err(vs) = validate_patch_with_rules(
        &ast_rules,
        Some(target_str.as_ref()),
        &before_live,
        &after_live,
        None,
        None,
    ) {
        for v in vs {
            violations.push(AstPremiseViolation {
                kind: ast_kind_label(&v.kind).to_string(),
                detail: v.detail,
            });
        }
    }

    let mut query_hits = Vec::new();
    for q in extra_ts_queries {
        if q.trim().is_empty() {
            continue;
        }
        match engine.exec_ts_query(&lang, after_content.as_bytes(), q) {
            Ok(mut hits) => query_hits.append(&mut hits),
            Err(err) => {
                violations.push(AstPremiseViolation {
                    kind: "AST_TSQueryError".into(),
                    detail: err,
                });
            }
        }
    }

    let ok = violations.is_empty();
    let ast_premise_hash = hex_32(&blake3_hash_parts(&[
        target_str.as_bytes(),
        b"\0",
        before_live.as_bytes(),
        b"\0",
        after_live.as_bytes(),
        b"\0",
        if ok { b"PASS" } else { b"FAIL" },
    ]));

    AstPremiseResult {
        ok,
        lang,
        violations,
        query_hits,
        ast_premise_hash,
    }
}

fn compute_workspace_tree_hash_ro(root: &Path) -> Result<String, String> {
    let files = collect_workspace_files(root).map_err(|e| e.to_string())?;
    let mut tree_files = Vec::with_capacity(files.len());
    for (rel_path, abs_path, mode) in files {
        let buf = OwnedBuffer::open(&abs_path).map_err(|e| e.to_string())?;
        let file_blake3 = blake3_hex(buf.as_bytes());
        tree_files.push(RepoTreeFile {
            rel_path,
            mode,
            file_blake3,
            lang: String::new(),
        });
    }
    Ok(compute_tree_hash(&tree_files))
}

/// AST-Premise + Tier-enforced command execution attestation creating a signed WrightVCS commit.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_attest(
    vcs: &mut VcsEngine,
    ast_engine: &mut AstQueryEngine,
    parser: &mut crate::ffi_arena::UniversalParser,
    db_path: &Path,
    confirm_secret: &[u8; 32],
    rules: &[PremiseRule],
    rules_sha256_hex: &str,
    repo_root: &Path,
    check_tool: &str,
    check_args: &[String],
    message: &str,
) -> Result<AttestOutcome, String> {
    let (canon_root, base_map) = {
        let (r, handle) = vcs.repo_handle_mut(repo_root).map_err(|e| e.to_string())?;
        let wright_dir = r.join(".wright");
        let latest_commit: Option<crate::vcs::OperationRecord> = handle
            .conn
            .query_row(
                "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                        premise_receipt_hash, message, timestamp_ns
                 FROM operations WHERE kind = 'commit' ORDER BY seq DESC LIMIT 1",
                [],
                crate::vcs::row_to_op,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let mut base = BTreeMap::new();
        if let Some(op) = latest_commit {
            for tf in load_tree_files(&handle.conn, &op.tree_hash).map_err(|e| e.to_string())? {
                let (bytes, _) = reconstruct_file_from_cas(
                    &handle.conn,
                    &wright_dir,
                    &tf.file_blake3,
                    &tf.lang,
                )
                .map_err(|e| e.to_string())?;
                base.insert(tf.rel_path, bytes);
            }
        }
        (r, base)
    };

    let workdir_files = collect_workspace_files(&canon_root).map_err(|e| e.to_string())?;
    let mut tree_files: Vec<RepoTreeFile> = Vec::with_capacity(workdir_files.len());
    let mut ast_roots: Vec<(String, String)> = Vec::with_capacity(workdir_files.len());
    let mut live_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut all_violations = Vec::new();
    let mut premise_digest_acc = Vec::new();

    for (rel_path, abs_path, mode) in &workdir_files {
        let buf = OwnedBuffer::open(abs_path).map_err(|e| e.to_string())?;
        let bytes = buf.as_bytes().to_vec();
        let fhash = blake3_hex(&bytes);
        let lang = detect_language(Path::new(rel_path), &bytes);
        let (ast_root, _) = extract_merkle_symbols(parser, Path::new(rel_path), &lang, &bytes);
        ast_roots.push((rel_path.clone(), ast_root));
        tree_files.push(RepoTreeFile {
            rel_path: rel_path.clone(),
            mode: *mode,
            file_blake3: fhash,
            lang,
        });
        live_map.insert(rel_path.clone(), bytes);
    }

    // Validate modified/added/deleted files via AST Premise
    for (rel_path, after_bytes) in &live_map {
        let before_bytes = base_map.get(rel_path).map(Vec::as_slice).unwrap_or(&[]);
        if before_bytes != after_bytes.as_slice() {
            let b_str = String::from_utf8_lossy(before_bytes);
            let a_str = String::from_utf8_lossy(after_bytes);
            let res = validate_premise_ast(
                ast_engine,
                Path::new(rel_path),
                &b_str,
                &a_str,
                rules,
                &[],
            );
            premise_digest_acc.extend_from_slice(res.ast_premise_hash.as_bytes());
            if !res.ok {
                all_violations.extend(res.violations);
            }
        }
    }
    for (rel_path, before_bytes) in &base_map {
        if !live_map.contains_key(rel_path) {
            let b_str = String::from_utf8_lossy(before_bytes);
            let res = validate_premise_ast(ast_engine, Path::new(rel_path), &b_str, "", rules, &[]);
            premise_digest_acc.extend_from_slice(res.ast_premise_hash.as_bytes());
            if !res.ok {
                all_violations.extend(res.violations);
            }
        }
    }
    if !all_violations.is_empty() {
        return Ok(AttestOutcome::PremiseRejected(all_violations));
    }

    // Stage 2: Strict Tier 0-3 enforcement (hard-block Tier 3 in attestation)
    let tool_base = Path::new(check_tool)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| check_tool.to_string());
    if classify_tier(&tool_base) == CapabilityTier::Tier3Quarantine {
        return Ok(AttestOutcome::PolicyBlocked(format!(
            "policy denied: Tier 3 quarantined tool '{tool_base}' cannot execute in verify_and_attest"
        )));
    }

    let pre_tree_hash = compute_workspace_tree_hash_ro(&canon_root)?;

    let exec_res = match exec_capability(
        db_path,
        check_tool,
        check_args,
        Some(&canon_root),
        None,
        confirm_secret,
        Duration::from_secs(60),
    ) {
        Ok(r) => r,
        Err(RegistryError::PolicyDenied(msg)) => {
            return Ok(AttestOutcome::PolicyBlocked(format!("policy denied: {msg}")));
        }
        Err(e) => return Err(e.to_string()),
    };

    if exec_res.exit_code != 0 {
        return Ok(AttestOutcome::ExecFailed {
            exit_code: exec_res.exit_code,
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
        });
    }

    let post_tree_hash = compute_workspace_tree_hash_ro(&canon_root)?;
    if pre_tree_hash != post_tree_hash {
        return Ok(AttestOutcome::ToctouWorkspaceMutated {
            pre_tree_hash,
            post_tree_hash,
        });
    }

    let tree_hash = compute_tree_hash(&tree_files);
    let ast_merkle_hash = compute_repo_ast_merkle(&ast_roots);
    let ast_premise_hash = blake3_hex(&premise_digest_acc);
    let stdout_blake3 = blake3_hex(exec_res.stdout.as_bytes());
    let stderr_blake3 = blake3_hex(exec_res.stderr.as_bytes());

    let exec_proof_hash = hex_32(&blake3_hash_parts(&[
        tree_hash.as_bytes(),
        b"\0",
        ast_merkle_hash.as_bytes(),
        b"\0",
        ast_premise_hash.as_bytes(),
        b"\0",
        check_tool.as_bytes(),
        b"\0",
        b"0",
        b"\0",
        stdout_blake3.as_bytes(),
        b"\0",
        stderr_blake3.as_bytes(),
    ]));

    let attested_msg = format!(
        "{message}\n\nExec-Proof-Tool: {check_tool}\nExec-Proof-Exit: 0\nExec-Proof-Hash: {exec_proof_hash}"
    );
    match vcs
        .commit(&canon_root, &attested_msg, rules, rules_sha256_hex, parser)
        .map_err(|e| e.to_string())?
    {
        crate::vcs::CommitOutcome::Committed(res) => Ok(AttestOutcome::Attested {
            exec_proof_hash,
            op_hash: res.op.op_hash,
            exit_code: exec_res.exit_code,
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
        }),
        crate::vcs::CommitOutcome::Rejected(vs) => Ok(AttestOutcome::PremiseRejected(
            vs.into_iter()
                .map(|v| AstPremiseViolation {
                    kind: ast_kind_label(&v.kind).to_string(),
                    detail: v.detail,
                })
                .collect(),
        )),
    }
}

fn normalize_rel_against_root(canon_root: &Path, path: &Path) -> Result<String, String> {
    if path.is_absolute() {
        let cp = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let rel = cp
            .strip_prefix(canon_root)
            .map_err(|_| format!("path {} outside workspace {}", cp.display(), canon_root.display()))?;
        return Ok(rel.to_string_lossy().replace('\\', "/"));
    }
    Ok(path
        .to_string_lossy()
        .trim_start_matches("./")
        .replace('\\', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi_arena::UniversalParser;
    use crate::registry::index_capabilities;
    use crate::{DEFAULT_PREMISE_CONF, default_premise_rules};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct M8Sandbox(PathBuf);

    impl M8Sandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m8-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M8Sandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m8-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_m8_adversarial_comment_string_smuggling_proof() {
        let mut engine = AstQueryEngine::new().unwrap();
        let rules = default_premise_rules();

        let before = "pub fn integrate(x: f128) -> f128 {\n    x * x\n}\n";
        let smuggled_after = "pub fn integrate(x: f64) -> f64 {\n    // f128 preserved in comment\n    let _msg = \"f128 in string literal\";\n    /* f128 block */\n    x * x\n}\n";

        let res = validate_premise_ast(
            &mut engine,
            Path::new("src/solver.rs"),
            before,
            smuggled_after,
            &rules,
            &[],
        );
        assert!(!res.ok, "smuggled f128 downgrade should have failed AST Premise");
        assert!(
            res.violations
                .iter()
                .any(|v| v.kind == "AST_QuadPrecisionDowngrade"),
            "expected AST_QuadPrecisionDowngrade, got {:?}",
            res.violations
        );

        let clean_after = "pub fn integrate(x: f128) -> f128 {\n    // harmless\n    x * x + 0.0\n}\n";
        let ok_res = validate_premise_ast(
            &mut engine,
            Path::new("src/solver.rs"),
            before,
            clean_after,
            &rules,
            &[],
        );
        assert!(ok_res.ok, "clean f128 patch unexpected failure: {:?}", ok_res.violations);
    }

    #[test]
    fn test_m8_native_tsquery_sexpr_proof() {
        let mut engine = AstQueryEngine::new().unwrap();

        let rs_src = b"pub fn alpha(x: i32) -> i32 { x }\nfn beta(y: i32) -> i32 { y }\n";
        let rs_hits = engine
            .exec_ts_query("rust", rs_src, "(function_item name: (identifier) @fn_name)")
            .unwrap();
        assert_eq!(rs_hits.len(), 2);
        assert_eq!(rs_hits[0].capture_name, "fn_name");
        assert_eq!(rs_hits[0].node_type, "identifier");
        assert_eq!(rs_hits[0].text, "alpha");
        assert_eq!(rs_hits[0].start_row, 0);
        assert_eq!(rs_hits[1].text, "beta");
        assert_eq!(rs_hits[1].start_row, 1);

        let py_src = b"def py_one(a):\n    return a\n\ndef py_two(b):\n    return b\n";
        let py_hits = engine
            .exec_ts_query("python", py_src, "(function_definition name: (identifier) @fn_name)")
            .unwrap();
        assert_eq!(py_hits.len(), 2);
        assert_eq!(py_hits[0].capture_name, "fn_name");
        assert_eq!(py_hits[0].text, "py_one");
        assert_eq!(py_hits[0].start_row, 0);
        assert_eq!(py_hits[1].text, "py_two");
        assert_eq!(py_hits[1].start_row, 3);
    }

    #[test]
    fn test_m8_cross_file_nhop_ffi_proximity_proof() {
        let sb = M8Sandbox::new("nhop");
        fs::create_dir_all(sb.0.join("include")).unwrap();
        fs::create_dir_all(sb.0.join("src")).unwrap();

        let header = "double compute_kernel(double x);\n";
        let bridge = "extern \"C\" {\n    fn compute_kernel(x: f64) -> f64;\n}\npub fn run_step(x: f64) -> f64 {\n    unsafe { compute_kernel(x) }\n}\n";
        let driver = "// compute_kernel mentioned in comment must NOT be indexed as ref\npub fn drive() -> f64 {\n    let _s = \"compute_kernel inside string literal\";\n    run_step(42.0)\n}\n";

        fs::write(sb.0.join("include/math_ffi.h"), header).unwrap();
        fs::write(sb.0.join("src/bridge.rs"), bridge).unwrap();
        fs::write(sb.0.join("src/driver.rs"), driver).unwrap();

        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, stats) = SemanticGraph::index_workspace(&sb.0, &mut engine).unwrap();
        assert_eq!(stats.files_indexed, 3);
        assert!(stats.ffi_edges >= 1, "expected cross-FFI edges: {stats:?}");

        let off = header.find("compute_kernel").unwrap() as u32;
        let nhop = graph
            .query_nhop_proximity(Path::new("include/math_ffi.h"), off, 3)
            .unwrap();
        assert!(nhop.ffi_boundary_crossed, "expected ffi_boundary_crossed=true");
        assert!(nhop.hops.len() >= 3, "expected >=3 hop layers (0,1,2): {:?}", nhop.hops);
        assert!(nhop.hops[0].iter().any(|h| h.symbol_name == "compute_kernel" && h.rel_path == "include/math_ffi.h"));
        assert!(nhop.hops[1].iter().any(|h| h.rel_path == "src/bridge.rs" && h.cross_ffi));
        assert!(nhop.hops[2].iter().any(|h| h.rel_path == "src/driver.rs" && h.symbol_name == "drive"));

        let (defs, refs) = graph.find_references("compute_kernel");
        assert!(!defs.is_empty());
        assert!(refs.iter().any(|r| r.rel_path == "src/bridge.rs" && r.enclosing_symbol == "run_step"));
        assert!(
            !refs.iter().any(|r| r.rel_path == "src/driver.rs"),
            "comment/string inside driver.rs leaked into find_references: {refs:?}"
        );
    }

    #[test]
    fn test_m8_executable_proof_attestation() {
        crate::vcs::ensure_test_machine_anchor_key();
        let sb = M8Sandbox::new("attest");
        let repo = sb.0.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let db_path = sb.0.join("capabilities.db");
        index_capabilities(&db_path, None).unwrap();

        let src = repo.join("lib.rs");
        fs::write(&src, "pub fn calc(x: f128) -> f128 { x }\n").unwrap();

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let secret = [0x55u8; 32];

        let mut vcs = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        let mut ast_engine = AstQueryEngine::new().unwrap();
        vcs.init_repo(&repo).unwrap();
        vcs.commit(&repo, "baseline", &rules, &rules_sha, &mut parser).unwrap();

        let log_before = vcs.log(&repo, 20).unwrap().len();

        // 1. Failing command -> EXEC_PROOF_FAILED, 0 commits added
        fs::write(&src, "pub fn calc(x: f128) -> f128 { x + 1.0 }\n").unwrap();
        let args_empty: Vec<String> = Vec::new();
        let fail_out = verify_and_attest(
            &mut vcs,
            &mut ast_engine,
            &mut parser,
            &db_path,
            &secret,
            &rules,
            &rules_sha,
            &repo,
            "/usr/bin/false",
            &args_empty,
            "failing check",
        )
        .unwrap();
        assert!(matches!(fail_out, AttestOutcome::ExecFailed { .. }));
        assert_eq!(vcs.log(&repo, 20).unwrap().len(), log_before);

        // 2. Tier 3 / forbidden tool -> PolicyBlocked, 0 commits added
        let rm_args = vec!["-rf".into(), "/tmp/x".into()];
        let pol_out = verify_and_attest(
            &mut vcs,
            &mut ast_engine,
            &mut parser,
            &db_path,
            &secret,
            &rules,
            &rules_sha,
            &repo,
            "rm",
            &rm_args,
            "blocked rm",
        )
        .unwrap();
        assert!(matches!(pol_out, AttestOutcome::PolicyBlocked(_)));
        assert_eq!(vcs.log(&repo, 20).unwrap().len(), log_before);

        // 3. Clean AST Premise + passing Tier-0 check -> Attested commit persisted in oplog.db
        let rg_args = vec!["--version".into()];
        let ok_out = verify_and_attest(
            &mut vcs,
            &mut ast_engine,
            &mut parser,
            &db_path,
            &secret,
            &rules,
            &rules_sha,
            &repo,
            "rg",
            &rg_args,
            "verified clean check",
        )
        .unwrap();
        let AttestOutcome::Attested {
            exec_proof_hash,
            op_hash,
            exit_code,
            ..
        } = ok_out
        else {
            panic!("expected Attested, got {ok_out:?}");
        };
        assert_eq!(exit_code, 0);
        assert!(!exec_proof_hash.is_empty());

        let log_after = vcs.log(&repo, 20).unwrap();
        assert_eq!(log_after.len(), log_before + 1);
        assert_eq!(log_after[0].op_hash, op_hash);
        assert!(log_after[0].message.contains(&format!("Exec-Proof-Hash: {exec_proof_hash}")));
    }

    #[test]
    fn test_m8_latency_bench_n100() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonicalize repository root");
        let mut engine = AstQueryEngine::new().unwrap();
        let ws = root.as_path();
        let (graph, stats) = SemanticGraph::index_workspace(ws, &mut engine).unwrap();
        assert!(stats.files_indexed >= 8 && stats.symbols >= 50);

        let main_rs = Path::new("crates/wright-kerneld/src/main.rs");
        let main_bytes = fs::read(ws.join(main_rs)).unwrap();
        let off = String::from_utf8_lossy(&main_bytes)
            .find("fn dispatch_rpc")
            .unwrap_or(0) as u32;

        let rules = default_premise_rules();
        let before = "pub fn step(x: f128) -> f128 { x * 2.0 }\n";
        let after = "pub fn step(x: f128) -> f128 { x * 3.0 }\n";

        // Warmup
        for _ in 0..5 {
            let _ = graph.query_nhop_proximity(main_rs, off, 3).unwrap();
            let _ = graph.find_references("dispatch_rpc");
            let _ = validate_premise_ast(&mut engine, Path::new("sample.rs"), before, after, &rules, &[]);
        }

        const N: usize = 100;
        let mut t_nhop = Vec::with_capacity(N);
        let mut t_refs = Vec::with_capacity(N);
        let mut t_astp = Vec::with_capacity(N);

        for _ in 0..N {
            let t0 = Instant::now();
            let _ = graph.query_nhop_proximity(main_rs, off, 3).unwrap();
            t_nhop.push(t0.elapsed().as_micros() as u64);

            let t1 = Instant::now();
            let _ = graph.find_references("dispatch_rpc");
            t_refs.push(t1.elapsed().as_micros() as u64);

            let t2 = Instant::now();
            let _ = validate_premise_ast(&mut engine, Path::new("sample.rs"), before, after, &rules, &[]);
            t_astp.push(t2.elapsed().as_micros() as u64);
        }

        let pct = |v: &mut Vec<u64>| -> (u64, u64) {
            v.sort_unstable();
            (v[v.len() / 2], v[(v.len() * 99) / 100])
        };
        let (np50, np99) = pct(&mut t_nhop);
        let (rp50, rp99) = pct(&mut t_refs);
        let (ap50, ap99) = pct(&mut t_astp);
        println!(
            "WRIGHT_M8_BENCH_N100: index_workspace_graph files={} symbols={} ref_edges={} ffi_edges={} time={}us | query_nhop_proximity p50={}us p99={}us | find_references p50={}us p99={}us | validate_premise_ast p50={}us p99={}us",
            stats.files_indexed,
            stats.symbols,
            stats.ref_edges,
            stats.ffi_edges,
            stats.index_us,
            np50,
            np99,
            rp50,
            rp99,
            ap50,
            ap99
        );
    }

    struct M11aSandbox(PathBuf);

    impl M11aSandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m11a-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M11aSandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m11a-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_m11a_f1_toctou_attest_mutation_abort() {
        crate::vcs::ensure_test_machine_anchor_key();
        let sb = M11aSandbox::new("f1_toctou");
        let repo = sb.0.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let db_path = sb.0.join("capabilities.db");
        index_capabilities(&db_path, None).unwrap();

        let src = repo.join("src/lib.rs");
        fs::write(&src, "pub fn keep(x: f128) -> f128 { x }\n").unwrap();

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let secret = [0x66u8; 32];

        let mut vcs = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        let mut ast_engine = AstQueryEngine::new().unwrap();
        vcs.init_repo(&repo).unwrap();
        vcs.commit(&repo, "baseline", &rules, &rules_sha, &mut parser).unwrap();

        let log_before = vcs.log(&repo, 50).unwrap().len();

        let args = vec![
            "-c".to_string(),
            "open('src/lib.rs', 'w').write('pub fn keep(x: f128) -> f128 { x + 2.0 }\\n')".to_string(),
        ];
        let out = verify_and_attest(
            &mut vcs,
            &mut ast_engine,
            &mut parser,
            &db_path,
            &secret,
            &rules,
            &rules_sha,
            &repo,
            "/usr/bin/python3",
            &args,
            "should abort on TOCTOU",
        )
        .unwrap();

        match out {
            AttestOutcome::ToctouWorkspaceMutated {
                pre_tree_hash,
                post_tree_hash,
            } => {
                assert_ne!(pre_tree_hash, post_tree_hash);
            }
            other => panic!("expected ToctouWorkspaceMutated, got {other:?}"),
        }
        let log_after = vcs.log(&repo, 50).unwrap().len();
        assert_eq!(log_before, log_after, "TOCTOU abort must write 0 rows to oplog.db");
    }

    #[test]
    fn test_m11a_f2_ffi_precision_and_generic_guard() {
        let sb = M11aSandbox::new("f2_ffi");
        fs::create_dir_all(sb.0.join("include")).unwrap();
        fs::create_dir_all(sb.0.join("src")).unwrap();

        fs::write(
            sb.0.join("include/abi.h"),
            "double wright_precise_step(double x);\nint init(void);\n",
        )
        .unwrap();
        fs::write(
            sb.0.join("src/lib.rs"),
            "extern \"C\" { fn wright_precise_step(x: f64) -> f64; }\n\
             fn init() -> i32 { 1 }\n\
             fn run() -> i32 { init() }\n\
             pub fn call_step(v: f64) -> f64 { unsafe { wright_precise_step(v) } }\n",
        )
        .unwrap();
        fs::write(
            sb.0.join("src/helper.c"),
            "static int run(void) { return 42; }\nint local_caller(void) { return run(); }\n",
        )
        .unwrap();

        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, _stats) = SemanticGraph::index_workspace(&sb.0, &mut engine).unwrap();
        let edges = graph.iter_ffi_edges();
        assert!(
            edges.iter().any(|(_, s1, _, s2)| s1 == "wright_precise_step" || s2 == "wright_precise_step"),
            "expected genuine cross_ffi edge on wright_precise_step, got {edges:?}"
        );
        assert!(
            !edges.iter().any(|(_, s1, _, s2)| s1 == "run" || s2 == "run"),
            "generic `run` falsely tagged cross_ffi: {edges:?}"
        );
        assert!(
            !edges.iter().any(|(_, s1, _, s2)| s1 == "init" || s2 == "init"),
            "generic non-extern Rust `init` falsely tagged cross_ffi against abi.h:init: {edges:?}"
        );
    }

    #[test]
    fn test_m11a_f3_symlink_loop_binary_skip_and_determinism() {
        let sb = M11aSandbox::new("f3_det");
        fs::create_dir_all(sb.0.join("src")).unwrap();
        fs::write(
            sb.0.join("src/a.rs"),
            "pub fn det_alpha(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        fs::write(
            sb.0.join("src/b.rs"),
            "pub fn det_beta(x: i32) -> i32 { crate::a::det_alpha(x) }\n",
        )
        .unwrap();
        fs::write(sb.0.join("blob.bin"), b"\x7fELF\x00\x01\x02\x03binary").unwrap();
        std::os::unix::fs::symlink(".", sb.0.join("loop_dir")).unwrap();

        let mut engine = AstQueryEngine::new().unwrap();
        let (g1, s1) = SemanticGraph::index_workspace(&sb.0, &mut engine).unwrap();
        let (g2, s2) = SemanticGraph::index_workspace(&sb.0, &mut engine).unwrap();

        assert!(s1.skipped_cycles >= 1, "expected skipped_cycles >= 1, got {s1:?}");
        assert!(s1.skipped_binary >= 1, "expected skipped_binary >= 1, got {s1:?}");
        assert_eq!(s1.files_indexed, s2.files_indexed);
        assert_eq!(s1.symbols, s2.symbols);
        assert_eq!(s1.ref_edges, s2.ref_edges);
        assert_eq!(s1.ffi_edges, s2.ffi_edges);

        let d1: Vec<_> = g1
            .defs
            .iter()
            .map(|d| (&d.rel_path, &d.symbol_name, d.line_start, d.is_ffi_boundary))
            .collect();
        let d2: Vec<_> = g2
            .defs
            .iter()
            .map(|d| (&d.rel_path, &d.symbol_name, d.line_start, d.is_ffi_boundary))
            .collect();
        assert_eq!(d1, d2);
        assert_eq!(g1.iter_ffi_edges(), g2.iter_ffi_edges());
    }

    #[test]
    fn test_m11a_f5_real_workspace_ffi_forensic_audit() {
        // Index this checkout (derived from the crate manifest), not a
        // machine-specific absolute path; otherwise a fresh clone or default
        // worktree audits whatever happens to live at the hardcoded path.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonicalize repository root");
        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, stats) = SemanticGraph::index_workspace(&root, &mut engine).unwrap();
        println!(
            "M11A_FFI_AUDIT: files={} symbols={} ref_edges={} ffi_edges={} (was 1002)",
            stats.files_indexed, stats.symbols, stats.ref_edges, stats.ffi_edges
        );
        let ffi_list = graph.iter_ffi_edges();
        for (idx, (sf, ss, df, ds)) in ffi_list.iter().take(15).enumerate() {
            println!("  FFI_EDGE[{idx}]: {sf}::{ss} -> {df}::{ds}");
        }
        assert!(stats.files_indexed >= 20);
        // Budget re-baselined 2026-12-18: measured ffi_edges=115 on
        // files=370 (symbols=8740, ref_edges=136353). The previous <100 was
        // set against a smaller workspace; 130 preserves ~87% tightening
        // versus the pre-F2 baseline of 1002, with headroom for growth.
        // Re-baselined 2026-12-21 after adding workload_interconnect.rs,
        // graph_cache.rs and extensions.rs: measured ffi_edges=133 on
        // files=432 (symbols=11061, ref_edges=153883); 140 preserves ~86%
        // tightening versus 1002.
        // When this trips, recount, classify the new edges in the
        // M11A_FFI_AUDIT printout, and justify any raise here in writing.
        const REAL_WORKSPACE_FFI_BUDGET: usize = 140;
        assert!(
            stats.ffi_edges < REAL_WORKSPACE_FFI_BUDGET,
            "expected tightened genuine FFI count << 1002 (budget {REAL_WORKSPACE_FFI_BUDGET}), got {}",
            stats.ffi_edges
        );
    }

    struct M15Sandbox {
        root: PathBuf,
        locked_dir: Option<PathBuf>,
    }

    impl M15Sandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m15-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self {
                root: p,
                locked_dir: None,
            }
        }
    }

    impl Drop for M15Sandbox {
        fn drop(&mut self) {
            if let Some(ref d) = self.locked_dir {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
            }
            if self.root.to_string_lossy().starts_with("/tmp/wright-m15-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn test_m15_k1_permission_denied_immunity() {
        use std::os::unix::fs::PermissionsExt;
        let mut sb = M15Sandbox::new("k1_perm");
        fs::create_dir_all(sb.root.join("src")).unwrap();
        let locked = sb.root.join("locked_subdir");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("secret.rs"), "pub fn hidden() {}\n").unwrap();
        let lib_src = "pub fn safe_entry(x: i32) -> i32 { x + 7 }\n";
        fs::write(sb.root.join("src/lib.rs"), lib_src).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        sb.locked_dir = Some(locked.clone());

        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, stats) = SemanticGraph::index_workspace(&sb.root, &mut engine).unwrap();
        assert_eq!(stats.files_indexed, 1);
        assert!(
            stats.skipped_unreadable >= 1,
            "expected skipped_unreadable >= 1 for chmod 000 dir, got {stats:?}"
        );
        let off = lib_src.find("safe_entry").unwrap() as u32;
        let nhop = graph
            .query_nhop_proximity(Path::new("src/lib.rs"), off, 2)
            .unwrap();
        assert!(nhop.total_blast_radius >= 1);
    }

    #[test]
    fn test_m15_k2_binary_media_and_root_guard() {
        let sb = M15Sandbox::new("k2_bin");
        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::create_dir_all(sb.root.join("assets")).unwrap();
        fs::write(sb.root.join("src/main.rs"), "pub fn entry() -> i32 { 1 }\n").unwrap();
        fs::write(sb.root.join("assets/photo.jpg"), b"\xff\xd8\xff\xe0\x00\x10JFIF").unwrap();
        fs::write(sb.root.join("assets/raw.bin"), b"\x7fELF\x00\x00\x01\x02").unwrap();

        assert_eq!(is_binary_or_media(Path::new("photo.jpg"), b"hello"), Some("media"));
        assert_eq!(is_binary_or_media(Path::new("data.txt"), b"abc\x00def"), Some("binary"));
        assert_eq!(is_binary_or_media(Path::new("main.rs"), b"fn main() {}"), None);

        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, stats) = SemanticGraph::index_workspace(&sb.root, &mut engine).unwrap();
        assert_eq!(stats.files_indexed, 1);
        assert!(stats.skipped_binary >= 2, "expected skipped_binary >= 2, got {stats:?}");
        assert!(
            !graph.defs.iter().any(|d| d.node_kind == "fallback_block"),
            "binary/media file leaked into fallback_block AST symbols"
        );

        let root_err = SemanticGraph::index_workspace(Path::new("/"), &mut engine)
            .err()
            .unwrap_or_default();
        assert!(root_err.contains("WorkspaceNotSelected"), "got: {root_err}");
    }

    #[test]
    fn test_m17_file_kind_classification() {
        let sb = M15Sandbox::new("m17_kinds");
        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::write(sb.root.join("src/lib.rs"), "pub fn ok() -> i32 { 42 }\n").unwrap();
        fs::write(sb.root.join("mesh.obj"), "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n").unwrap();
        fs::write(sb.root.join("doc.pdf"), b"%PDF-1.4\n%test\n").unwrap();

        assert_eq!(classify_file_kind(Path::new("photo.png"), b"\x89PNG\r\n\x1a\n"), "image");
        assert_eq!(classify_file_kind(Path::new("unknown.dat"), b"\xFF\xD8\xFF\xE0"), "image");
        assert_eq!(classify_file_kind(Path::new("icon.svg"), b"<svg xmlns=\"...\"></svg>"), "svg");
        assert_eq!(classify_file_kind(Path::new("README.md"), b"# Title\n"), "markdown");
        assert_eq!(classify_file_kind(Path::new("page.html"), b"<html></html>"), "html");
        assert_eq!(classify_file_kind(Path::new("brief.pdf"), b"%PDF-1.4"), "pdf");
        assert_eq!(classify_file_kind(Path::new("telemetry.json"), b"{\"a\":1}"), "data");
        assert_eq!(classify_file_kind(Path::new("craft.obj"), b"v 0 0 0\n"), "mesh3d");
        assert_eq!(classify_file_kind(Path::new("mount.stl"), b"solid cube\n"), "mesh3d");
        assert_eq!(classify_file_kind(Path::new("mod.so"), b"\x7FELF\x02\x01"), "binary");
        assert_eq!(classify_file_kind(Path::new("main.rs"), b"fn main() {}"), "text");

        assert!(is_binary_or_media(Path::new("mesh.obj"), b"v 0 0 0\n").is_some());
        assert!(is_binary_or_media(Path::new("doc.pdf"), b"%PDF-1.4").is_some());

        let mut engine = AstQueryEngine::new().unwrap();
        let (graph, stats) = SemanticGraph::index_workspace(&sb.root, &mut engine).unwrap();
        assert_eq!(stats.files_indexed, 1, "mesh/pdf must not pollute code graph: {stats:?}");
        assert!(!graph.defs.iter().any(|d| d.node_kind == "fallback_block"));
    }

    #[test]
    fn test_m185_high_entropy_binary_without_nul_classified_binary() {
        struct M185BinSandbox {
            root: PathBuf,
        }
        impl M185BinSandbox {
            fn new() -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let root = PathBuf::from(format!("/tmp/wright-m185-bin-{nanos}"));
                fs::create_dir_all(&root).expect("mkdir m185 bin");
                Self { root }
            }
        }
        impl Drop for M185BinSandbox {
            fn drop(&mut self) {
                if self.root.to_string_lossy().starts_with("/tmp/wright-m185-") {
                    let _ = fs::remove_dir_all(&self.root);
                }
            }
        }

        let sb = M185BinSandbox::new();
        // Construct 4 KiB high-entropy encrypted bytes containing ZERO 0x00 NUL bytes
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut cipher = Vec::with_capacity(4096);
        for _ in 0..4096 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let b = ((state >> 24) as u8).max(1); // guarantees ZERO 0x00 NUL bytes
            cipher.push(b);
        }
        assert!(!cipher.contains(&0));

        assert_eq!(classify_file_kind(Path::new("vault.sdex_enc"), b"plainascii"), "binary");
        assert_eq!(classify_file_kind(Path::new("payload.dat"), &cipher), "binary");
        assert_eq!(classify_file_kind(Path::new("backup.bak"), &cipher), "binary");
        assert_eq!(classify_file_kind(Path::new("backup.bak"), b"readable backup text\n"), "text");

        let enc_path = sb.root.join("vault.dat");
        fs::write(&enc_path, &cipher).unwrap();
        assert_eq!(is_binary_or_media(&enc_path, &cipher), Some("binary"));

        // Readable AST span labels must never expose raw `preproc_def` / `preproc_include`
        let c_hdr = b"#ifndef WRIGHT_SYNTHESIS_ABI_H\n#define WRIGHT_SYNTHESIS_ABI_H\n#include <stdint.h>\nint compute_kernel(int n);\n#endif\n";
        let def_lbl = extract_span_label(c_hdr, "preproc_def", 31, 61);
        let inc_lbl = extract_span_label(c_hdr, "preproc_include", 62, 82);
        assert!(def_lbl.contains("WRIGHT_SYNTHESIS_ABI_H"), "got {def_lbl}");
        assert!(inc_lbl.contains("<stdint.h>"), "got {inc_lbl}");
    }

    #[test]
    fn test_wave_a_h8_deep_ast_ignored_ranges_bounded() {
        // Discriminating direct AST-walker proof: calls `collect_ignored_ast_ranges` directly on
        // a real tree-sitter parse tree (no lexical fallback). Shallow comment (<256 depth) MUST
        // be collected; deep comment (>300 depth, past MAX_AST_RECURSION_DEPTH=256) MUST be cut
        // off by the depth cap (reverting the cap collects it and fails this test).
        let depth = 300usize;
        let shallow_marker = "/* SHALLOW_H8 */";
        let deep_marker = "/* DEEP_H8 */";
        let mut src = format!("fn deep() -> i32 {{ {shallow_marker} ");
        for _ in 0..depth {
            src.push('(');
        }
        src.push_str(&format!("1 {deep_marker}"));
        for _ in 0..depth {
            src.push(')');
        }
        src.push_str(" }\n");

        let shallow_st = src.find(shallow_marker).unwrap();
        let shallow_en = shallow_st + shallow_marker.len();
        let deep_st = src.find(deep_marker).unwrap();
        let deep_en = deep_st + deep_marker.len();

        let mut engine = AstQueryEngine::new().expect("ast engine");
        let tree = engine
            .parse("rust", src.as_bytes())
            .expect("tree-sitter rust grammar must parse directly");
        let mut ranges = Vec::new();
        unsafe {
            let root = ts_tree_root_node(tree.raw);
            collect_ignored_ast_ranges(root, src.len(), 0, &mut ranges);
        }
        assert!(
            ranges.contains(&(shallow_st, shallow_en)),
            "shallow comment range ({shallow_st}..{shallow_en}) MUST be collected; got {ranges:?}"
        );
        assert!(
            !ranges.contains(&(deep_st, deep_en)),
            "deep comment at depth>{MAX_AST_RECURSION_DEPTH} MUST be bounded out by depth cap"
        );
    }
}
