//! 10-Actor Swarm Merkle-AST WrightVCS Overlays & N-Way Structural Auto-Merge (M23 v2.3.0).
//!
//! Provides ephemeral, zero-copy, content-addressed per-actor overlays backed by FastCDC +
//! BLAKE3 + Zstd CAS (`.wright/cas`) and SQLite WAL (`.wright/swarm_overlays.db`) with strict
//! workspace confinement, non-overridable secret denylists, UniversalParser tree-sitter N-way
//! Merkle-AST structural merging, Premise AST verification, and structured SemanticConflictTickets.

use crate::ffi_arena::{
    OwnedBuffer, UniversalParser, atomic_write_synced, detect_language, extract_fallback_proximity,
};
use crate::resource_lease::{ExecutionLane, ResourceLeaseManager};
use crate::semantic::{AstQueryEngine, validate_premise_ast};
use crate::vcs::{
    CommitOutcome, VcsEngine, blake3_hash_parts, blake3_hex, extract_symbol_name, hex_32,
    load_cas_blob_chunks, normalize_token_stream, store_cas_blob_chunks,
};
use crate::wire::MsgValue;
use crate::workspace_scan::{
    is_hard_excluded_dir_name, is_hard_excluded_file_name, is_hard_excluded_rel,
    is_unbounded_workspace_root, resolve_confined_existing_or_target,
};
use crate::wright_bus::{BusTopic, WrightBus};
use crate::{PremiseRule, validate_patch_with_rules};
use rusqlite::{Connection, OpenFlags, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SWARM_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const SWARM_MERGE_TIMEOUT_MS: u64 = 15_000;

static OVERLAY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OverlayState {
    Open,
    Merged,
    Discarded,
}

impl OverlayState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Merged => "MERGED",
            Self::Discarded => "DISCARDED",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OverlayFileEntry {
    pub rel_path: String,
    pub blake3_hash: String,
    pub byte_len: u64,
    pub premise_ok: bool,
    pub chunks: Vec<(String, u64)>,
}

#[derive(Clone, Debug)]
pub struct ActorOverlay {
    pub overlay_id: String,
    pub workspace_root: String,
    pub actor_id: String,
    pub base_op_hash: String,
    pub base_files: BTreeMap<String, Vec<u8>>,
    pub modified_files: BTreeMap<String, OverlayFileEntry>,
    pub state: OverlayState,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct OverlaySummary {
    pub overlay_id: String,
    pub workspace_root: String,
    pub actor_id: String,
    pub base_op_hash: String,
    pub touched_files: usize,
    pub state: OverlayState,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct SemanticConflictTicket {
    pub file: String,
    pub symbol_name: String,
    pub conflicting_actors: Vec<String>,
    pub reason: String,
    pub base_hash: String,
    pub actor_hashes: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct SwarmMergedFile {
    pub rel_path: String,
    pub base_bytes: Vec<u8>,
    pub merged_bytes: Vec<u8>,
    pub blake3_hash: String,
    pub ast_merkle_root: String,
    pub auto_merged_symbols: usize,
}

#[derive(Clone, Debug)]
pub struct SwarmMergePlan {
    pub workspace_root: PathBuf,
    pub overlay_ids: Vec<String>,
    pub contributing_actors: Vec<String>,
    pub merged_files: Vec<SwarmMergedFile>,
    pub ast_merkle_root: String,
    pub total_auto_merged_symbols: usize,
    pub dry_run: bool,
}

#[derive(Clone, Debug)]
pub struct QuorumAppliedMerge {
    pub transaction_id: String,
    pub op_hash: String,
    pub ast_merkle_root: String,
    pub written_rel_paths: Vec<String>,
    pub contributing_actors: Vec<String>,
    pub auto_merged_symbols: usize,
}

#[derive(Clone, Debug)]
pub struct SwarmError {
    pub code: String,
    pub message: String,
    pub conflicts: Vec<SemanticConflictTicket>,
}

impl SwarmError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            conflicts: Vec::new(),
        }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self::new("POLICY_BLOCKED", msg)
    }

    pub fn conflict(msg: impl Into<String>, conflicts: Vec<SemanticConflictTicket>) -> Self {
        Self {
            code: "SEMANTIC_CONFLICT".to_string(),
            message: msg.into(),
            conflicts,
        }
    }
}

impl fmt::Display for SwarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SwarmError {}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn check_overlay_rel_path(canon_root: &Path, raw_rel: &str) -> Result<(String, PathBuf), SwarmError> {
    if raw_rel.trim().is_empty() || raw_rel.contains('\0') {
        return Err(SwarmError::policy("invalid or empty overlay relative path"));
    }
    let p = Path::new(raw_rel);
    if p.is_absolute() {
        return Err(SwarmError::policy(format!(
            "absolute path rejected in overlay: '{raw_rel}'"
        )));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SwarmError::policy(format!(
                    "workspace escape rejected in overlay: '{raw_rel}'"
                )));
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".git" || s == ".wright" || is_hard_excluded_dir_name(&s) || is_hard_excluded_file_name(&s) {
                    return Err(SwarmError::policy(format!(
                        "secret or internal metadata path blocked in overlay: '{raw_rel}'"
                    )));
                }
            }
            Component::CurDir => {}
        }
    }
    let (clean_rel, abs_path) = resolve_confined_existing_or_target(canon_root, raw_rel)
        .map_err(|e| SwarmError::policy(format!("workspace confinement blocked '{raw_rel}': {e}")))?;
    if is_hard_excluded_rel(Path::new(&clean_rel), false) {
        return Err(SwarmError::policy(format!(
            "secret denylist blocked '{clean_rel}'"
        )));
    }
    for seg in Path::new(&clean_rel).components() {
        if let Component::Normal(s) = seg {
            let name = s.to_string_lossy();
            if name == ".git" || name == ".wright" || is_hard_excluded_dir_name(&name) || is_hard_excluded_file_name(&name) {
                return Err(SwarmError::policy(format!(
                    "secret or internal path blocked: '{clean_rel}'"
                )));
            }
        }
    }
    Ok((clean_rel, abs_path))
}

fn open_overlay_db(canon_root: &Path) -> Result<Connection, SwarmError> {
    let wright_dir = canon_root.join(".wright");
    fs::create_dir_all(&wright_dir)
        .map_err(|e| SwarmError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
    let _ = fs::set_permissions(&wright_dir, fs::Permissions::from_mode(0o700));
    let db_path = wright_dir.join("swarm_overlays.db");
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .map_err(|e| SwarmError::new("IO_ERROR", format!("open swarm_overlays.db failed: {e}")))?;
    let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
    let _ = conn.busy_timeout(Duration::from_millis(2000));
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS swarm_overlays (
             overlay_id TEXT PRIMARY KEY,
             workspace_root TEXT NOT NULL,
             actor_id TEXT NOT NULL,
             base_op_hash TEXT NOT NULL,
             state TEXT NOT NULL,
             created_epoch_ms INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS swarm_overlay_files (
             overlay_id TEXT NOT NULL,
             rel_path TEXT NOT NULL,
             blake3_hash TEXT NOT NULL,
             byte_len INTEGER NOT NULL,
             premise_ok INTEGER NOT NULL,
             chunks_spec TEXT NOT NULL DEFAULT '',
             base_blake3 TEXT NOT NULL DEFAULT '',
             base_chunks_spec TEXT NOT NULL DEFAULT '',
             PRIMARY KEY (overlay_id, rel_path)
         );",
    )
    .map_err(|e| SwarmError::new("IO_ERROR", format!("init swarm_overlays.db failed: {e}")))?;
    let _ = conn.execute("ALTER TABLE swarm_overlay_files ADD COLUMN chunks_spec TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE swarm_overlay_files ADD COLUMN base_blake3 TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE swarm_overlay_files ADD COLUMN base_chunks_spec TEXT NOT NULL DEFAULT ''", []);
    Ok(conn)
}

fn encode_chunks_spec(chunks: &[(String, u64)]) -> String {
    chunks
        .iter()
        .map(|(h, l)| format!("{h}:{l}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn decode_chunks_spec(raw: &str) -> Vec<(String, u64)> {
    raw.split(';')
        .filter_map(|part| {
            let (h, l) = part.split_once(':')?;
            let len = l.parse::<u64>().ok()?;
            Some((h.to_string(), len))
        })
        .collect()
}

fn read_current_vcs_head_hash(canon_root: &Path) -> Option<String> {
    let db_path = canon_root.join(".wright").join("oplog.db");
    if !db_path.is_file() {
        return None;
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    conn.query_row(
        "SELECT op_hash FROM operations ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

fn persist_overlay_row(canon_root: &Path, ov: &ActorOverlay) {
    if !canon_root.is_dir() {
        return;
    }
    if let Ok(conn) = open_overlay_db(canon_root) {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO swarm_overlays
             (overlay_id, workspace_root, actor_id, base_op_hash, state, created_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ov.overlay_id,
                ov.workspace_root,
                ov.actor_id,
                ov.base_op_hash,
                ov.state.as_str(),
                ov.created_epoch_ms as i64,
            ],
        );
    }
}

fn persist_overlay_file_row(
    canon_root: &Path,
    overlay_id: &str,
    entry: &OverlayFileEntry,
    base_hash: &str,
    base_chunks: &[(String, u64)],
) {
    if !canon_root.is_dir() {
        return;
    }
    if let Ok(conn) = open_overlay_db(canon_root) {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO swarm_overlay_files
             (overlay_id, rel_path, blake3_hash, byte_len, premise_ok, chunks_spec, base_blake3, base_chunks_spec)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                overlay_id,
                entry.rel_path,
                entry.blake3_hash,
                entry.byte_len as i64,
                i64::from(entry.premise_ok),
                encode_chunks_spec(&entry.chunks),
                base_hash,
                encode_chunks_spec(base_chunks),
            ],
        );
    }
}

fn load_persisted_overlays(canon_root: &Path) -> Result<Vec<ActorOverlay>, SwarmError> {
    let db_path = canon_root.join(".wright").join("swarm_overlays.db");
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let conn = open_overlay_db(canon_root)?;
    let wright_dir = canon_root.join(".wright");
    let mut stmt = conn
        .prepare(
            "SELECT overlay_id, workspace_root, actor_id, base_op_hash, state, created_epoch_ms
             FROM swarm_overlays",
        )
        .map_err(|e| SwarmError::new("IO_ERROR", format!("prepare swarm_overlays select failed: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let st_s: String = r.get(4)?;
            let state = match st_s.as_str() {
                "MERGED" => OverlayState::Merged,
                "DISCARDED" => OverlayState::Discarded,
                _ => OverlayState::Open,
            };
            Ok(ActorOverlay {
                overlay_id: r.get(0)?,
                workspace_root: r.get(1)?,
                actor_id: r.get(2)?,
                base_op_hash: r.get(3)?,
                base_files: BTreeMap::new(),
                modified_files: BTreeMap::new(),
                state,
                created_epoch_ms: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })
        .map_err(|e| SwarmError::new("IO_ERROR", format!("query swarm_overlays failed: {e}")))?;

    let mut out = Vec::new();
    for row in rows {
        let mut ov = row.map_err(|e| SwarmError::new("IO_ERROR", format!("read overlay row failed: {e}")))?;
        let mut fstmt = conn
            .prepare(
                "SELECT rel_path, blake3_hash, byte_len, premise_ok, chunks_spec, base_blake3, base_chunks_spec
                 FROM swarm_overlay_files WHERE overlay_id = ?1",
            )
            .map_err(|e| SwarmError::new("IO_ERROR", format!("prepare overlay files select failed: {e}")))?;
        let frows = fstmt
            .query_map(params![ov.overlay_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| SwarmError::new("IO_ERROR", format!("query overlay files failed: {e}")))?;
        for fr in frows {
            let (rel, b3, byte_len, premise_ok, chunks_raw, base_b3, base_chunks_raw) =
                fr.map_err(|e| SwarmError::new("IO_ERROR", format!("read overlay file failed: {e}")))?;
            let chunks = decode_chunks_spec(&chunks_raw);
            let base_chunks = decode_chunks_spec(&base_chunks_raw);
            let base_bytes = if !base_b3.is_empty() && !base_chunks.is_empty() {
                load_cas_blob_chunks(&wright_dir, &base_b3, &base_chunks).unwrap_or_default()
            } else {
                Vec::new()
            };
            ov.base_files.insert(rel.clone(), base_bytes);
            ov.modified_files.insert(
                rel.clone(),
                OverlayFileEntry {
                    rel_path: rel,
                    blake3_hash: b3,
                    byte_len,
                    premise_ok,
                    chunks,
                },
            );
        }
        out.push(ov);
    }
    Ok(out)
}

#[derive(Clone)]
struct AstUnit {
    key: (String, String, usize),
    node_kind: String,
    symbol_name: String,
    raw_bytes: Vec<u8>,
    interstitial_after: Vec<u8>,
    canonical_blake3: String,
}

struct AstSegmented {
    preamble: Vec<u8>,
    units: Vec<AstUnit>,
    epilogue: Vec<u8>,
}

fn segment_ast_preserving_interstitials(
    parser: &mut UniversalParser,
    lang: &str,
    source: &[u8],
) -> AstSegmented {
    let raw_spans = match parser.parse_tree(lang, source, None) {
        Ok(Some(tree)) => {
            let s = UniversalParser::extract_proximity_from_tree(&tree, source, 0);
            if s.is_empty() {
                extract_fallback_proximity(source, 0)
            } else {
                s
            }
        }
        _ => extract_fallback_proximity(source, 0),
    };

    let mut ordered: Vec<(u32, u32, String)> = raw_spans
        .into_iter()
        .filter(|s| s.start_byte < s.end_byte && (s.end_byte as usize) <= source.len())
        .map(|s| (s.start_byte, s.end_byte, s.node_kind))
        .collect();
    ordered.sort_by_key(|(st, en, _)| (*st, std::cmp::Reverse(*en)));

    let mut disjoint = Vec::with_capacity(ordered.len());
    let mut cursor = 0u32;
    for (st, en, kind) in ordered {
        if st >= cursor {
            disjoint.push((st, en, kind));
            cursor = en;
        }
    }

    if disjoint.is_empty() {
        return AstSegmented {
            preamble: source.to_vec(),
            units: Vec::new(),
            epilogue: Vec::new(),
        };
    }

    let first_start = disjoint[0].0 as usize;
    let last_end = disjoint.last().expect("nonempty").1 as usize;
    let mut occ_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut units = Vec::with_capacity(disjoint.len());

    for idx in 0..disjoint.len() {
        let (st, en, ref node_kind) = disjoint[idx];
        let slice = &source[st as usize..en as usize];
        let interstitial_after = if idx + 1 < disjoint.len() {
            let next_st = disjoint[idx + 1].0 as usize;
            source[en as usize..next_st].to_vec()
        } else {
            Vec::new()
        };
        let symbol_name = extract_symbol_name(lang, node_kind, slice, idx);
        let occ = occ_counts
            .entry((node_kind.clone(), symbol_name.clone()))
            .or_insert(0);
        let occ_idx = *occ;
        *occ += 1;

        let tokens = normalize_token_stream(lang, slice);
        let canonical_blake3 = hex_32(&blake3_hash_parts(&[
            node_kind.as_bytes(),
            b"\0",
            symbol_name.as_bytes(),
            b"\0",
            &tokens,
        ]));
        units.push(AstUnit {
            key: (node_kind.clone(), symbol_name.clone(), occ_idx),
            node_kind: node_kind.clone(),
            symbol_name,
            raw_bytes: slice.to_vec(),
            interstitial_after,
            canonical_blake3,
        });
    }

    AstSegmented {
        preamble: source[..first_start].to_vec(),
        units,
        epilogue: source[last_end..].to_vec(),
    }
}

fn reconcile_nway_boundary(
    lang: &str,
    rel_path: &str,
    boundary_name: &str,
    base_slice: &[u8],
    actor_slices: &[(String, &[u8])],
) -> Result<Vec<u8>, SemanticConflictTicket> {
    let base_tok = normalize_token_stream(lang, base_slice);
    let base_hash = blake3_hex(&base_tok);
    let mut distinct_changes: BTreeMap<String, (Vec<u8>, Vec<String>)> = BTreeMap::new();
    let mut actor_hashes: BTreeMap<String, String> = BTreeMap::new();

    for (actor_id, slice) in actor_slices {
        let tok = normalize_token_stream(lang, slice);
        if tok == base_tok {
            continue;
        }
        let h = blake3_hex(&tok);
        actor_hashes.insert(actor_id.clone(), h.clone());
        distinct_changes
            .entry(h)
            .and_modify(|(_, actors)| actors.push(actor_id.clone()))
            .or_insert_with(|| (slice.to_vec(), vec![actor_id.clone()]));
    }

    if distinct_changes.is_empty() {
        return Ok(base_slice.to_vec());
    }
    if distinct_changes.len() == 1 {
        let (_, (winner, _)) = distinct_changes.into_iter().next().expect("single");
        return Ok(winner);
    }
    let mut conflicting_actors: Vec<String> = actor_hashes.keys().cloned().collect();
    conflicting_actors.sort();
    Err(SemanticConflictTicket {
        file: rel_path.to_string(),
        symbol_name: boundary_name.to_string(),
        conflicting_actors,
        reason: "OVERLAPPING_AST_SYMBOL_EDIT".to_string(),
        base_hash,
        actor_hashes,
    })
}

fn merge_nway_single_file(
    parser: &mut UniversalParser,
    rel_path: &str,
    base_bytes: &[u8],
    actor_versions: &[(String, Vec<u8>)], // canonically sorted by (overlay_id, actor_id)
) -> Result<(Vec<u8>, String, usize), Vec<SemanticConflictTicket>> {
    if actor_versions.len() == 1 {
        let content = &actor_versions[0].1;
        let lang = detect_language(Path::new(rel_path), content);
        let seg = segment_ast_preserving_interstitials(parser, &lang, content);
        let root_hash = compute_units_merkle(&seg.units, content);
        return Ok((content.clone(), root_hash, seg.units.len()));
    }

    let lang = detect_language(Path::new(rel_path), base_bytes);
    let base_seg = segment_ast_preserving_interstitials(parser, &lang, base_bytes);
    let actor_segs: Vec<(String, AstSegmented)> = actor_versions
        .iter()
        .map(|(actor, bytes)| {
            (
                actor.clone(),
                segment_ast_preserving_interstitials(parser, &lang, bytes),
            )
        })
        .collect();

    let mut conflicts = Vec::new();
    let pre_inputs: Vec<(String, &[u8])> = actor_segs
        .iter()
        .map(|(a, s)| (a.clone(), s.preamble.as_slice()))
        .collect();
    let merged_pre = match reconcile_nway_boundary(&lang, rel_path, "<preamble>", &base_seg.preamble, &pre_inputs) {
        Ok(v) => v,
        Err(c) => {
            conflicts.push(c);
            base_seg.preamble.clone()
        }
    };
    let epi_inputs: Vec<(String, &[u8])> = actor_segs
        .iter()
        .map(|(a, s)| (a.clone(), s.epilogue.as_slice()))
        .collect();
    let merged_epi = match reconcile_nway_boundary(&lang, rel_path, "<epilogue>", &base_seg.epilogue, &epi_inputs) {
        Ok(v) => v,
        Err(c) => {
            conflicts.push(c);
            base_seg.epilogue.clone()
        }
    };

    // Index each actor's units by (node_kind, symbol_name, occ_idx)
    let actor_maps: Vec<(&str, HashMap<&(String, String, usize), &AstUnit>)> = actor_segs
        .iter()
        .map(|(actor, seg)| {
            let mut m = HashMap::with_capacity(seg.units.len());
            for u in &seg.units {
                m.insert(&u.key, u);
            }
            (actor.as_str(), m)
        })
        .collect();

    let mut base_keys: BTreeSet<(String, String, usize)> = BTreeSet::new();
    let mut merged_units: Vec<AstUnit> = Vec::with_capacity(base_seg.units.len());
    let mut auto_merged = 0usize;

    for b_unit in &base_seg.units {
        base_keys.insert(b_unit.key.clone());
        let mut distinct_changes: BTreeMap<String, (Option<Vec<u8>>, Vec<String>)> = BTreeMap::new();
        let mut actor_hashes: BTreeMap<String, String> = BTreeMap::new();

        for (actor_id, amap) in &actor_maps {
            match amap.get(&b_unit.key) {
                Some(a_unit) if a_unit.canonical_blake3 == b_unit.canonical_blake3 => {}
                Some(a_unit) => {
                    actor_hashes.insert((*actor_id).to_string(), a_unit.canonical_blake3.clone());
                    distinct_changes
                        .entry(a_unit.canonical_blake3.clone())
                        .and_modify(|(_, actors)| actors.push((*actor_id).to_string()))
                        .or_insert_with(|| (Some(a_unit.raw_bytes.clone()), vec![(*actor_id).to_string()]));
                }
                None => {
                    let del_hash = "DELETED".to_string();
                    actor_hashes.insert((*actor_id).to_string(), del_hash.clone());
                    distinct_changes
                        .entry(del_hash)
                        .and_modify(|(_, actors)| actors.push((*actor_id).to_string()))
                        .or_insert_with(|| (None, vec![(*actor_id).to_string()]));
                }
            }
        }

        if distinct_changes.is_empty() {
            merged_units.push(b_unit.clone());
        } else if distinct_changes.len() == 1 {
            let (new_hash, (maybe_bytes, _)) = distinct_changes.into_iter().next().expect("single");
            auto_merged += 1;
            if let Some(new_raw) = maybe_bytes {
                merged_units.push(AstUnit {
                    key: b_unit.key.clone(),
                    node_kind: b_unit.node_kind.clone(),
                    symbol_name: b_unit.symbol_name.clone(),
                    raw_bytes: new_raw,
                    interstitial_after: b_unit.interstitial_after.clone(),
                    canonical_blake3: new_hash,
                });
            }
        } else {
            let mut conflicting_actors: Vec<String> = actor_hashes.keys().cloned().collect();
            conflicting_actors.sort();
            conflicts.push(SemanticConflictTicket {
                file: rel_path.to_string(),
                symbol_name: b_unit.symbol_name.clone(),
                conflicting_actors,
                reason: "OVERLAPPING_AST_SYMBOL_EDIT".to_string(),
                base_hash: b_unit.canonical_blake3.clone(),
                actor_hashes,
            });
        }
    }

    // Collect newly added symbols absent in base, grouped canonically by (symbol_name, node_kind, occ)
    let mut added_by_key: BTreeMap<(String, String, usize), Vec<(String, &AstUnit)>> = BTreeMap::new();
    for (actor_id, seg) in &actor_segs {
        for u in &seg.units {
            if !base_keys.contains(&u.key) {
                let canon_key = (u.symbol_name.clone(), u.node_kind.clone(), u.key.2);
                added_by_key
                    .entry(canon_key)
                    .or_default()
                    .push((actor_id.clone(), u));
            }
        }
    }

    let mut merged_added: Vec<AstUnit> = Vec::new();
    for ((sym_name, _, _), contribs) in added_by_key {
        let mut distinct: BTreeMap<String, (&AstUnit, Vec<String>)> = BTreeMap::new();
        let mut actor_hashes: BTreeMap<String, String> = BTreeMap::new();
        for (actor_id, u) in contribs {
            actor_hashes.insert(actor_id.clone(), u.canonical_blake3.clone());
            distinct
                .entry(u.canonical_blake3.clone())
                .and_modify(|(_, actors)| actors.push(actor_id.clone()))
                .or_insert_with(|| (u, vec![actor_id]));
        }
        if distinct.len() == 1 {
            let (_, (winner, _)) = distinct.into_iter().next().expect("single");
            merged_added.push(winner.clone());
            auto_merged += 1;
        } else {
            let mut conflicting_actors: Vec<String> = actor_hashes.keys().cloned().collect();
            conflicting_actors.sort();
            conflicts.push(SemanticConflictTicket {
                file: rel_path.to_string(),
                symbol_name: sym_name,
                conflicting_actors,
                reason: "OVERLAPPING_AST_SYMBOL_EDIT".to_string(),
                base_hash: "ABSENT_IN_BASE".to_string(),
                actor_hashes,
            });
        }
    }

    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    // Reconstruct merged bytes preserving formatting and interstitials
    let mut out = Vec::with_capacity(base_bytes.len() + 512);
    out.extend_from_slice(&merged_pre);
    for (idx, u) in merged_units.iter().enumerate() {
        out.extend_from_slice(&u.raw_bytes);
        if idx + 1 < merged_units.len() {
            if u.interstitial_after.is_empty() {
                out.extend_from_slice(b"\n\n");
            } else {
                out.extend_from_slice(&u.interstitial_after);
            }
        }
    }
    for u in &merged_added {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        if !out.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(&u.raw_bytes);
    }
    out.extend_from_slice(&merged_epi);

    // Re-parse merged output to ensure structural integrity and compute final AST Merkle root
    let merged_seg = segment_ast_preserving_interstitials(parser, &lang, &out);
    if !merged_units.is_empty() && merged_seg.units.is_empty() {
        return Err(vec![SemanticConflictTicket {
            file: rel_path.to_string(),
            symbol_name: "<syntax>".to_string(),
            conflicting_actors: actor_versions.iter().map(|(a, _)| a.clone()).collect(),
            reason: "MERGED_SYNTAX_ERROR".to_string(),
            base_hash: blake3_hex(base_bytes),
            actor_hashes: BTreeMap::new(),
        }]);
    }
    let root_hash = compute_units_merkle(&merged_seg.units, &out);
    Ok((out, root_hash, auto_merged))
}

fn compute_units_merkle(units: &[AstUnit], fallback_bytes: &[u8]) -> String {
    if units.is_empty() {
        return blake3_hex(fallback_bytes);
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(units.len() * 2);
    for u in units {
        parts.push(u.symbol_name.as_bytes());
        parts.push(u.canonical_blake3.as_bytes());
    }
    hex_32(&blake3_hash_parts(&parts))
}

pub struct SwarmVcsManager {
    bus: Arc<WrightBus>,
    leases: Arc<ResourceLeaseManager>,
    premise_rules: Vec<PremiseRule>,
    overlays: Mutex<BTreeMap<String, ActorOverlay>>,
    lock_poison_recoveries: AtomicU64,
}

impl SwarmVcsManager {
    pub fn new(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        premise_rules: Vec<PremiseRule>,
    ) -> Arc<Self> {
        Arc::new(Self {
            bus,
            leases,
            premise_rules,
            overlays: Mutex::new(BTreeMap::new()),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    fn lock_overlays(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, ActorOverlay>> {
        self.overlays.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Hydrates persisted overlays from `<workspace>/.wright/swarm_overlays.db` into memory (idempotent).
    pub fn load_workspace(&self, workspace_root: &Path) -> Result<usize, SwarmError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| SwarmError::policy(format!("invalid workspace root: {e}")))?;
        let loaded = load_persisted_overlays(&canon_root)?;
        let count = loaded.len();
        let mut guard = self.lock_overlays();
        for ov in loaded {
            if let Some(num_str) = ov.overlay_id.strip_prefix("ovl_")
                && let Ok(n) = num_str.parse::<u64>()
            {
                let _ = OVERLAY_SEQ.fetch_max(n.saturating_add(1), Ordering::AcqRel);
            }
            guard.entry(ov.overlay_id.clone()).or_insert(ov);
        }
        Ok(count)
    }

    pub fn open_overlay(
        &self,
        workspace_root: &Path,
        actor_id: &str,
        base_op_hash: Option<&str>,
    ) -> Result<ActorOverlay, SwarmError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| SwarmError::policy(format!("invalid workspace root: {e}")))?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(SwarmError::policy("unbounded or non-directory workspace root rejected"));
        }
        let seq = OVERLAY_SEQ.fetch_add(1, Ordering::AcqRel);
        let overlay_id = format!("ovl_{seq}");
        let resolved_base = base_op_hash
            .filter(|s| !s.is_empty() && *s != "HEAD")
            .map(str::to_string)
            .or_else(|| read_current_vcs_head_hash(&canon_root))
            .unwrap_or_else(|| "HEAD".to_string());
        let ov = ActorOverlay {
            overlay_id: overlay_id.clone(),
            workspace_root: canon_root.to_string_lossy().into_owned(),
            actor_id: actor_id.to_string(),
            base_op_hash: resolved_base,
            base_files: BTreeMap::new(),
            modified_files: BTreeMap::new(),
            state: OverlayState::Open,
            created_epoch_ms: epoch_ms(),
        };
        persist_overlay_row(&canon_root, &ov);
        self.lock_overlays().insert(overlay_id.clone(), ov.clone());
        let _ = self.bus.publish(
            BusTopic::SwarmOverlayEvent,
            actor_id,
            format!("opened overlay {overlay_id}"),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("open".into())),
                (MsgValue::Str("overlay_id".into()), MsgValue::Str(overlay_id)),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(actor_id.to_string())),
            ]),
        );
        Ok(ov)
    }

    pub fn put_file(
        &self,
        overlay_id: &str,
        raw_rel_path: &str,
        content: &str,
    ) -> Result<OverlayFileEntry, SwarmError> {
        if content.len() > SWARM_MAX_FILE_BYTES {
            return Err(SwarmError::policy(format!(
                "overlay file exceeds {} byte cap",
                SWARM_MAX_FILE_BYTES
            )));
        }
        let (canon_root, actor_id, existing_base) = {
            let guard = self.lock_overlays();
            let ov = guard
                .get(overlay_id)
                .ok_or_else(|| SwarmError::new("NOT_FOUND", format!("overlay not found: {overlay_id}")))?;
            if ov.state != OverlayState::Open {
                return Err(SwarmError::policy(format!(
                    "overlay '{overlay_id}' is not OPEN (state={})",
                    ov.state.as_str()
                )));
            }
            let root = PathBuf::from(&ov.workspace_root);
            let has_base = ov.base_files.get(raw_rel_path).cloned();
            (root, ov.actor_id.clone(), has_base)
        };

        let (clean_rel, abs_path) = check_overlay_rel_path(&canon_root, raw_rel_path)?;

        // Lazily capture base snapshot bytes from canonical disk on first touch (0 bytes for untouched files).
        let base_bytes = if let Some(b) = existing_base {
            b
        } else if abs_path.is_file() {
            match OwnedBuffer::open_bounded(&abs_path, SWARM_MAX_FILE_BYTES) {
                Ok((buf, _, truncated)) if !truncated => buf.as_bytes().to_vec(),
                Ok(_) => {
                    return Err(SwarmError::policy(format!(
                        "base file exceeds {} byte cap: '{clean_rel}'",
                        SWARM_MAX_FILE_BYTES
                    )));
                }
                Err(e) => return Err(SwarmError::new("IO_ERROR", e.to_string())),
            }
        } else {
            Vec::new()
        };

        // Store both candidate and base content in WrightVCS CAS so SQLite hydration works across restarts!
        let cas_dir = canon_root.join(".wright").join("cas");
        let (file_hash, chunks) = store_cas_blob_chunks(&cas_dir, content.as_bytes())
            .map_err(|e| SwarmError::new("IO_ERROR", format!("CAS store failed: {e}")))?;
        let (base_hash, base_chunks) = if !base_bytes.is_empty() {
            store_cas_blob_chunks(&cas_dir, &base_bytes)
                .map_err(|e| SwarmError::new("IO_ERROR", format!("CAS base store failed: {e}")))?
        } else {
            (String::new(), Vec::new())
        };

        // Check Premise AST metadata early so callers get immediate feedback (also re-verified at merge gate)
        let before_str = String::from_utf8_lossy(&base_bytes);
        let rule_ok = validate_patch_with_rules(
            &self.premise_rules,
            Some(&clean_rel),
            &before_str,
            content,
            Some(1),
            None,
        )
        .is_ok();
        let ast_ok = match AstQueryEngine::new() {
            Ok(mut eng) => validate_premise_ast(
                &mut eng,
                Path::new(&clean_rel),
                &before_str,
                content,
                &self.premise_rules,
                &[],
            )
            .ok,
            Err(_) => rule_ok,
        };
        let premise_ok = rule_ok && ast_ok;

        let entry = OverlayFileEntry {
            rel_path: clean_rel.clone(),
            blake3_hash: file_hash,
            byte_len: content.len() as u64,
            premise_ok,
            chunks,
        };

        {
            let mut guard = self.lock_overlays();
            let ov = guard
                .get_mut(overlay_id)
                .ok_or_else(|| SwarmError::new("NOT_FOUND", format!("overlay not found: {overlay_id}")))?;
            if ov.state != OverlayState::Open {
                return Err(SwarmError::policy(format!(
                    "overlay '{overlay_id}' changed state before put committed"
                )));
            }
            ov.base_files.entry(clean_rel.clone()).or_insert(base_bytes);
            ov.modified_files.insert(clean_rel.clone(), entry.clone());
        }
        persist_overlay_file_row(&canon_root, overlay_id, &entry, &base_hash, &base_chunks);
        let _ = self.bus.publish(
            BusTopic::SwarmOverlayEvent,
            &actor_id,
            format!("staged {clean_rel} in {overlay_id} (premise_ok={premise_ok})"),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("put".into())),
                (MsgValue::Str("overlay_id".into()), MsgValue::Str(overlay_id.to_string())),
                (MsgValue::Str("rel_path".into()), MsgValue::Str(clean_rel)),
                (MsgValue::Str("premise_ok".into()), MsgValue::Bool(premise_ok)),
            ]),
        );
        Ok(entry)
    }

    pub fn list_overlays(&self, workspace_root: Option<&Path>) -> Vec<OverlaySummary> {
        if let Some(ws) = workspace_root
            && ws.is_dir()
        {
            let _ = self.load_workspace(ws);
        }
        let filter_root = workspace_root
            .and_then(|p| fs::canonicalize(p).ok())
            .map(|p| p.to_string_lossy().into_owned());
        let guard = self.lock_overlays();
        guard
            .values()
            .filter(|ov| {
                filter_root
                    .as_ref()
                    .is_none_or(|fr| ov.workspace_root == *fr)
            })
            .map(|ov| OverlaySummary {
                overlay_id: ov.overlay_id.clone(),
                workspace_root: ov.workspace_root.clone(),
                actor_id: ov.actor_id.clone(),
                base_op_hash: ov.base_op_hash.clone(),
                touched_files: ov.modified_files.len(),
                state: ov.state,
                created_epoch_ms: ov.created_epoch_ms,
            })
            .collect()
    }

    pub fn overlay_owner(&self, overlay_id: &str) -> Option<String> {
        self.lock_overlays()
            .get(overlay_id)
            .map(|ov| ov.actor_id.clone())
    }

    pub fn discard_overlay(&self, overlay_id: &str, caller_actor: &str) -> Result<bool, SwarmError> {
        let (canon_root, ov_clone) = {
            let mut guard = self.lock_overlays();
            let ov = guard
                .get_mut(overlay_id)
                .ok_or_else(|| SwarmError::new("NOT_FOUND", format!("overlay not found: {overlay_id}")))?;
            ov.state = OverlayState::Discarded;
            ov.modified_files.clear();
            ov.base_files.clear();
            (PathBuf::from(&ov.workspace_root), ov.clone())
        };
        persist_overlay_row(&canon_root, &ov_clone);
        let _ = self.bus.publish(
            BusTopic::SwarmOverlayEvent,
            caller_actor,
            format!("discarded overlay {overlay_id}"),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("discard".into())),
                (MsgValue::Str("overlay_id".into()), MsgValue::Str(overlay_id.to_string())),
            ]),
        );
        Ok(true)
    }

    pub fn mark_merged(&self, overlay_ids: &[String]) {
        let mut to_persist = Vec::new();
        {
            let mut guard = self.lock_overlays();
            for oid in overlay_ids {
                if let Some(ov) = guard.get_mut(oid) {
                    ov.state = OverlayState::Merged;
                    to_persist.push((PathBuf::from(&ov.workspace_root), ov.clone()));
                }
            }
        }
        for (root, ov) in to_persist {
            persist_overlay_row(&root, &ov);
        }
    }

    /// Computes a deterministic, order-invariant N-way Merkle-AST merge plan across `overlay_ids`,
    /// gated by a `SwarmOverlay` hardware lease, tree-sitter structural verification, and full
    /// Premise AST validation. Never touches canonical disk files.
    pub fn plan_merge_nway(
        &self,
        workspace_root: &Path,
        overlay_ids: &[String],
        apply: bool,
        caller_actor: &str,
        parser: &mut UniversalParser,
        ast_engine: &mut AstQueryEngine,
    ) -> Result<SwarmMergePlan, SwarmError> {
        if overlay_ids.is_empty() {
            return Err(SwarmError::new("INVALID_ARG", "overlay_ids must not be empty"));
        }
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| SwarmError::policy(format!("invalid workspace root: {e}")))?;
        let _ = self.load_workspace(&canon_root);
        let canon_str = canon_root.to_string_lossy().into_owned();
        let current_head = read_current_vcs_head_hash(&canon_root);

        // Acquire bare-metal SwarmOverlay hardware lease + monotonic deadline.
        let lease = self
            .leases
            .acquire(
                caller_actor,
                ExecutionLane::SwarmOverlay,
                1,
                32 * 1024 * 1024,
                16 * 1024 * 1024,
                SWARM_MERGE_TIMEOUT_MS,
            )
            .map_err(|e| SwarmError::new(e.code, e.message))?;

        // Snapshot overlays and sort canonically by (overlay_id, actor_id) for strict order invariance.
        let mut selected: Vec<ActorOverlay> = {
            let guard = self.lock_overlays();
            let mut seen = BTreeSet::new();
            let mut list = Vec::with_capacity(overlay_ids.len());
            for oid in overlay_ids {
                if !seen.insert(oid.clone()) {
                    continue;
                }
                let ov = guard
                    .get(oid)
                    .ok_or_else(|| SwarmError::new("NOT_FOUND", format!("overlay not found: {oid}")))?;
                if ov.workspace_root != canon_str {
                    return Err(SwarmError::policy(format!(
                        "overlay '{oid}' belongs to a different workspace"
                    )));
                }
                if ov.state != OverlayState::Open {
                    return Err(SwarmError::policy(format!(
                        "overlay '{oid}' is not OPEN (state={})",
                        ov.state.as_str()
                    )));
                }
                // Bind merge base strictly to `base_op_hash`: reject stale overlays when HEAD moved
                // so an old overlay can never silently revert another actor's committed change.
                if let Some(ref head_hash) = current_head
                    && !ov.base_op_hash.is_empty()
                    && ov.base_op_hash != "HEAD"
                    && ov.base_op_hash != *head_hash
                {
                    return Err(SwarmError::new(
                        "STALE_OVERLAY_BASE",
                        format!(
                            "overlay '{oid}' base_op_hash '{}' is stale (current HEAD is '{head_hash}'); reopen overlay on current HEAD",
                            ov.base_op_hash
                        ),
                    ));
                }
                list.push(ov.clone());
            }
            list
        };
        selected.sort_by(|a, b| a.overlay_id.cmp(&b.overlay_id).then_with(|| a.actor_id.cmp(&b.actor_id)));

        let sorted_ids: Vec<String> = selected.iter().map(|o| o.overlay_id.clone()).collect();
        let mut actors_set: BTreeSet<String> = BTreeSet::new();
        for o in &selected {
            actors_set.insert(o.actor_id.clone());
        }
        let contributing_actors: Vec<String> = actors_set.into_iter().collect();

        // Partition touched files across all N overlays
        let mut per_file: BTreeMap<String, (Vec<u8>, Vec<(String, Vec<u8>)>)> = BTreeMap::new();
        let wright_dir = canon_root.join(".wright");

        for ov in &selected {
            lease.check_deadline().map_err(|e| SwarmError::new(e.code, e.message))?;
            for (rel_path, entry) in &ov.modified_files {
                let bytes = load_cas_blob_chunks(&wright_dir, &entry.blake3_hash, &entry.chunks)
                    .map_err(|e| SwarmError::new("IO_ERROR", format!("CAS read failed for '{rel_path}': {e}")))?;
                let base = ov.base_files.get(rel_path).cloned().unwrap_or_default();
                let slot = per_file
                    .entry(rel_path.clone())
                    .or_insert_with(|| (base, Vec::new()));
                slot.1.push((ov.actor_id.clone(), bytes));
            }
        }

        let mut all_conflicts: Vec<SemanticConflictTicket> = Vec::new();
        let mut merged_files: Vec<SwarmMergedFile> = Vec::with_capacity(per_file.len());
        let mut total_auto_merged = 0usize;

        for (rel_path, (base_bytes, versions)) in per_file {
            lease.check_deadline().map_err(|e| SwarmError::new(e.code, e.message))?;
            match merge_nway_single_file(parser, &rel_path, &base_bytes, &versions) {
                Ok((merged_bytes, file_ast_root, auto_cnt)) => {
                    // Universal Premise Rule + AST Gate on merged candidate vs base!
                    let before_str = String::from_utf8_lossy(&base_bytes);
                    let after_str = String::from_utf8_lossy(&merged_bytes);
                    let mut premise_violations: Vec<(String, String)> = Vec::new();
                    if let Err(vs) = validate_patch_with_rules(
                        &self.premise_rules,
                        Some(&rel_path),
                        &before_str,
                        &after_str,
                        Some(1),
                        None,
                    ) {
                        for v in vs {
                            premise_violations.push((format!("{:?}", v.kind), v.detail));
                        }
                    }
                    let ast_res = validate_premise_ast(
                        ast_engine,
                        Path::new(&rel_path),
                        &before_str,
                        &after_str,
                        &self.premise_rules,
                        &[],
                    );
                    if !ast_res.ok {
                        for v in ast_res.violations {
                            let k = format!("{:?}", v.kind);
                            if !premise_violations.iter().any(|(ek, ed)| ek == &k && ed == &v.detail) {
                                premise_violations.push((k, v.detail));
                            }
                        }
                    }

                    if !premise_violations.is_empty() {
                        let actors: Vec<String> = versions.iter().map(|(a, _)| a.clone()).collect();
                        let mut actor_hashes = BTreeMap::new();
                        for (a, b) in &versions {
                            actor_hashes.insert(a.clone(), blake3_hex(b));
                        }
                        for (kind, detail) in premise_violations {
                            all_conflicts.push(SemanticConflictTicket {
                                file: rel_path.clone(),
                                symbol_name: format!("{kind}: {detail}"),
                                conflicting_actors: actors.clone(),
                                reason: "PREMISE_BLOCKED".to_string(),
                                base_hash: blake3_hex(&base_bytes),
                                actor_hashes: actor_hashes.clone(),
                            });
                        }
                        continue;
                    }

                    total_auto_merged += auto_cnt;
                    let b3 = blake3_hex(&merged_bytes);
                    merged_files.push(SwarmMergedFile {
                        rel_path,
                        base_bytes,
                        merged_bytes,
                        blake3_hash: b3,
                        ast_merkle_root: file_ast_root,
                        auto_merged_symbols: auto_cnt,
                    });
                }
                Err(file_conflicts) => {
                    all_conflicts.extend(file_conflicts);
                }
            }
        }

        if !all_conflicts.is_empty() {
            let reason_summary = all_conflicts
                .iter()
                .map(|c| format!("{}::{} ({})", c.file, c.symbol_name, c.reason))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = self.bus.publish(
                BusTopic::SwarmOverlayEvent,
                caller_actor,
                format!(
                    "merge halted ({} conflict(s)): {}",
                    all_conflicts.len(),
                    reason_summary
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("conflict".into())),
                    (MsgValue::Str("conflicts".into()), MsgValue::Uint(all_conflicts.len() as u64)),
                ]),
            );
            return Err(SwarmError::conflict(
                format!("N-way merge halted with {} conflict(s)", all_conflicts.len()),
                all_conflicts,
            ));
        }

        // Compute deterministic repo-level AST Merkle root across all merged files
        let mut root_parts: Vec<&[u8]> = Vec::with_capacity(merged_files.len() * 3);
        for mf in &merged_files {
            root_parts.push(mf.rel_path.as_bytes());
            root_parts.push(mf.blake3_hash.as_bytes());
            root_parts.push(mf.ast_merkle_root.as_bytes());
        }
        let ast_merkle_root = hex_32(&blake3_hash_parts(&root_parts));

        if !apply {
            let _ = self.bus.publish(
                BusTopic::SwarmOverlayEvent,
                caller_actor,
                format!(
                    "dry-run merged {} overlay(s) across {} file(s) (ast_root={})",
                    sorted_ids.len(),
                    merged_files.len(),
                    &ast_merkle_root[..12]
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("dry_run_merge".into())),
                    (MsgValue::Str("overlay_count".into()), MsgValue::Uint(sorted_ids.len() as u64)),
                    (MsgValue::Str("ast_merkle_root".into()), MsgValue::Str(ast_merkle_root.clone())),
                ]),
            );
        }

        Ok(SwarmMergePlan {
            workspace_root: canon_root,
            overlay_ids: sorted_ids,
            contributing_actors,
            merged_files,
            ast_merkle_root,
            total_auto_merged_symbols: total_auto_merged,
            dry_run: !apply,
        })
    }

    /// Discards all currently OPEN overlays owned by `actor_id` inside `workspace_root`.
    /// Used by `SwarmPipeline` runaway/poisoned worker containment so poisoned edits can
    /// never reach `MergeQuorum` or canonical disk.
    pub fn discard_open_overlays_for_actor(
        &self,
        workspace_root: &Path,
        actor_id: &str,
        caller_actor: &str,
    ) -> Vec<String> {
        let canon_str = fs::canonicalize(workspace_root)
            .unwrap_or_else(|_| workspace_root.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let target_ids: Vec<String> = {
            let guard = self.lock_overlays();
            guard
                .values()
                .filter(|ov| {
                    ov.state == OverlayState::Open
                        && ov.actor_id == actor_id
                        && ov.workspace_root == canon_str
                })
                .map(|ov| ov.overlay_id.clone())
                .collect()
        };
        let mut discarded = Vec::with_capacity(target_ids.len());
        for oid in target_ids {
            if self.discard_overlay(&oid, caller_actor).is_ok() {
                discarded.push(oid);
            }
        }
        discarded
    }

    /// Runs native Ring 0 Premise AST verification across all staged files in `overlay_ids`
    /// (optionally filtered to `filter_rel_paths`). Never writes to canonical disk.
    pub fn verify_overlays_premise(
        &self,
        workspace_root: &Path,
        overlay_ids: &[String],
        filter_rel_paths: Option<&[String]>,
    ) -> Result<usize, SwarmError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| SwarmError::policy(format!("invalid workspace root: {e}")))?;
        let _ = self.load_workspace(&canon_root);
        let canon_str = canon_root.to_string_lossy().into_owned();
        let wright_dir = canon_root.join(".wright");
        let mut ast_eng = AstQueryEngine::new()
            .map_err(|e| SwarmError::new("IO_ERROR", format!("init AstQueryEngine failed: {e}")))?;

        let selected: Vec<ActorOverlay> = {
            let guard = self.lock_overlays();
            let mut list = Vec::new();
            for oid in overlay_ids {
                if let Some(ov) = guard.get(oid)
                    && ov.state == OverlayState::Open
                    && ov.workspace_root == canon_str
                {
                    list.push(ov.clone());
                }
            }
            list
        };

        let mut checked = 0usize;
        for ov in &selected {
            for (rel, entry) in &ov.modified_files {
                if let Some(filter) = filter_rel_paths
                    && !filter.is_empty()
                    && !filter.iter().any(|f| f == rel)
                {
                    continue;
                }
                let bytes = load_cas_blob_chunks(&wright_dir, &entry.blake3_hash, &entry.chunks)
                    .map_err(|e| {
                        SwarmError::new("IO_ERROR", format!("CAS read failed for '{rel}': {e}"))
                    })?;
                let base_bytes = ov.base_files.get(rel).cloned().unwrap_or_default();
                let before_str = String::from_utf8_lossy(&base_bytes);
                let after_str = String::from_utf8_lossy(&bytes);

                if let Err(vs) = validate_patch_with_rules(
                    &self.premise_rules,
                    Some(rel),
                    &before_str,
                    &after_str,
                    Some(1),
                    None,
                ) {
                    let detail = vs
                        .into_iter()
                        .map(|v| format!("{:?}: {}", v.kind, v.detail))
                        .collect::<Vec<_>>()
                        .join("; ");
                    return Err(SwarmError::new(
                        "PREMISE_BLOCKED",
                        format!("overlay '{}' file '{}' failed Premise rule check: {detail}", ov.overlay_id, rel),
                    ));
                }
                let ast_res = validate_premise_ast(
                    &mut ast_eng,
                    Path::new(rel),
                    &before_str,
                    &after_str,
                    &self.premise_rules,
                    &[],
                );
                if !ast_res.ok {
                    let detail = ast_res
                        .violations
                        .into_iter()
                        .map(|v| format!("{:?}: {}", v.kind, v.detail))
                        .collect::<Vec<_>>()
                        .join("; ");
                    return Err(SwarmError::new(
                        "PREMISE_BLOCKED",
                        format!("overlay '{}' file '{}' failed Premise AST check: {detail}", ov.overlay_id, rel),
                    ));
                }
                checked += 1;
            }
        }
        Ok(checked)
    }

    /// Quorum proposal pre-flight dry-run: executes full N-way Merkle-AST merge + Premise AST
    /// validation without mutating a single disk byte. Distinguishes `PREMISE_BLOCKED` cleanly
    /// from `SEMANTIC_CONFLICT`.
    pub fn dry_run_merge_for_quorum(
        &self,
        workspace_root: &Path,
        overlay_ids: &[String],
        caller_actor: &str,
    ) -> Result<SwarmMergePlan, SwarmError> {
        let mut parser = UniversalParser::new()
            .map_err(|e| SwarmError::new("IO_ERROR", format!("init UniversalParser failed: {e}")))?;
        let mut ast_eng = AstQueryEngine::new()
            .map_err(|e| SwarmError::new("IO_ERROR", format!("init AstQueryEngine failed: {e}")))?;
        match self.plan_merge_nway(
            workspace_root,
            overlay_ids,
            false,
            caller_actor,
            &mut parser,
            &mut ast_eng,
        ) {
            Ok(plan) => Ok(plan),
            Err(mut e) => {
                if e.conflicts.iter().any(|c| c.reason == "PREMISE_BLOCKED") {
                    e.code = "PREMISE_BLOCKED".to_string();
                }
                Err(e)
            }
        }
    }

    /// Cryptographically bound Quorum commit: re-computes the full N-way Merkle-AST merge plan,
    /// rejects TOCTOU drift (`QUORUM_PAYLOAD_DRIFT`) with 0 disk bytes mutated if `ast_merkle_root`
    /// differs from `expected_payload_blake3`, applies atomically with pre-image backup rollback,
    /// records a signed WrightVCS commit carrying all quorum signers, and marks overlays MERGED.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_quorum_verified_merge(
        &self,
        workspace_root: &Path,
        overlay_ids: &[String],
        expected_payload_blake3: &str,
        proposal_id: &str,
        commit_message: &str,
        quorum_signers: &[String],
        caller_actor: &str,
        premise_sha256_hex: &str,
    ) -> Result<QuorumAppliedMerge, SwarmError> {
        let mut parser = UniversalParser::new()
            .map_err(|e| SwarmError::new("IO_ERROR", format!("init UniversalParser failed: {e}")))?;
        let mut ast_eng = AstQueryEngine::new()
            .map_err(|e| SwarmError::new("IO_ERROR", format!("init AstQueryEngine failed: {e}")))?;
        let plan = match self.plan_merge_nway(
            workspace_root,
            overlay_ids,
            true,
            caller_actor,
            &mut parser,
            &mut ast_eng,
        ) {
            Ok(p) => p,
            Err(mut e) => {
                if e.conflicts.iter().any(|c| c.reason == "PREMISE_BLOCKED") {
                    e.code = "PREMISE_BLOCKED".to_string();
                }
                return Err(e);
            }
        };

        if plan.ast_merkle_root != expected_payload_blake3 {
            return Err(SwarmError::new(
                "QUORUM_PAYLOAD_DRIFT",
                format!(
                    "TOCTOU payload mismatch on proposal '{proposal_id}': expected {expected_payload_blake3}, recomputed {}",
                    plan.ast_merkle_root
                ),
            ));
        }

        let canon_root = plan.workspace_root.clone();
        let now_ms = epoch_ms();
        let seq = OVERLAY_SEQ.fetch_add(1, Ordering::AcqRel);
        let tx_id = format!("quorum_tx_{now_ms}_{seq}");

        let mut staged: Vec<(String, PathBuf, bool, Vec<u8>, Vec<u8>)> =
            Vec::with_capacity(plan.merged_files.len());
        for mf in &plan.merged_files {
            let (clean_rel, abs_path) = check_overlay_rel_path(&canon_root, &mf.rel_path)?;
            let existed = abs_path.exists();
            let before_bytes = if existed {
                match OwnedBuffer::open_bounded(&abs_path, SWARM_MAX_FILE_BYTES) {
                    Ok((b, _, false)) => b.as_bytes().to_vec(),
                    Ok(_) => {
                        return Err(SwarmError::policy(format!(
                            "target exceeds {} byte cap: '{clean_rel}'",
                            SWARM_MAX_FILE_BYTES
                        )));
                    }
                    Err(e) => return Err(SwarmError::new("IO_ERROR", e.to_string())),
                }
            } else {
                Vec::new()
            };
            staged.push((clean_rel, abs_path, existed, before_bytes, mf.merged_bytes.clone()));
        }

        let rollback_staged = |written_count: usize,
                               items: &[(String, PathBuf, bool, Vec<u8>, Vec<u8>)]| {
            for (_, abs_path, existed, before_bytes, _) in items.iter().take(written_count).rev() {
                if *existed {
                    let _ = atomic_write_synced(abs_path, before_bytes, None);
                } else {
                    let _ = fs::remove_file(abs_path);
                }
                if let Some(p) = abs_path.parent() {
                    let _ = fsync_dir_swarm(p);
                }
            }
        };

        let mut written = 0usize;
        for (_, abs_path, _, _, new_bytes) in &staged {
            if let Some(parent) = abs_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                rollback_staged(written, &staged);
                return Err(SwarmError::new("IO_ERROR", format!("create parent failed: {e}")));
            }
            if let Err(e) = atomic_write_synced(abs_path, new_bytes, None) {
                rollback_staged(written, &staged);
                return Err(SwarmError::new(
                    "IO_ERROR",
                    format!("quorum atomic write failed (rolled back): {e}"),
                ));
            }
            written += 1;
            if let Some(parent) = abs_path.parent()
                && let Err(e) = fsync_dir_swarm(parent)
            {
                rollback_staged(written, &staged);
                return Err(SwarmError::new(
                    "IO_ERROR",
                    format!("quorum parent fsync failed (rolled back): {e}"),
                ));
            }
        }

        let mut vcs = VcsEngine::new();
        if !canon_root.join(".wright").join("oplog.db").exists()
            && let Err(e) = vcs.init_repo(&canon_root)
        {
            rollback_staged(written, &staged);
            return Err(SwarmError::new(
                "IO_ERROR",
                format!("quorum vcs init failed (rolled back): {e}"),
            ));
        }

        let signers_csv = quorum_signers.join(",");
        let provenance_msg = format!(
            "{commit_message} [quorum={proposal_id} signers={signers_csv} actors={} overlays={} ast_merkle_root={} premise={}]",
            plan.contributing_actors.join(","),
            plan.overlay_ids.join(","),
            &plan.ast_merkle_root[..plan.ast_merkle_root.len().min(16)],
            &premise_sha256_hex[..premise_sha256_hex.len().min(16)]
        );
        let op_hash = match vcs.commit(
            &canon_root,
            &provenance_msg,
            &self.premise_rules,
            premise_sha256_hex,
            &mut parser,
        ) {
            Ok(CommitOutcome::Committed(res)) => res.op.op_hash,
            Ok(CommitOutcome::Rejected(vs)) => {
                rollback_staged(written, &staged);
                let detail = vs
                    .into_iter()
                    .map(|v| format!("{:?}: {}", v.kind, v.detail))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(SwarmError::new(
                    "PREMISE_BLOCKED",
                    format!("quorum vcs commit rejected (rolled back): {detail}"),
                ));
            }
            Err(e) => {
                rollback_staged(written, &staged);
                return Err(SwarmError::new(
                    "IO_ERROR",
                    format!("quorum vcs commit failed (rolled back): {e}"),
                ));
            }
        };

        self.mark_merged(&plan.overlay_ids);
        let _ = self.bus.publish(
            BusTopic::SwarmOverlayEvent,
            caller_actor,
            format!(
                "quorum-committed {} overlay(s) via {proposal_id} (signers={signers_csv}, op={})",
                plan.overlay_ids.len(),
                &op_hash[..op_hash.len().min(12)]
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("quorum_commit".into())),
                (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                (MsgValue::Str("op_hash".into()), MsgValue::Str(op_hash.clone())),
                (
                    MsgValue::Str("ast_merkle_root".into()),
                    MsgValue::Str(plan.ast_merkle_root.clone()),
                ),
            ]),
        );

        let written_rel_paths = staged.into_iter().map(|(rel, _, _, _, _)| rel).collect();
        Ok(QuorumAppliedMerge {
            transaction_id: tx_id,
            op_hash,
            ast_merkle_root: plan.ast_merkle_root,
            written_rel_paths,
            contributing_actors: plan.contributing_actors,
            auto_merged_symbols: plan.total_auto_merged_symbols,
        })
    }
}

fn fsync_dir_swarm(dir: &Path) -> std::io::Result<()> {
    let f = fs::File::open(dir)?;
    f.sync_all()
}
