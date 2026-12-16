//! Sovereign Merkle Workspace Continuum & Time-Travel State Engine (OSS v5.0).
//!
//! An Operational Super System must never lose operator cognitive state across crashes,
//! experiments or layout evolutions. This module maintains an append-only, BLAKE3
//! Merkle-chained checkpoint log of the complete sovereign workspace state.
//!
//! # Integrity model
//!
//! Every checkpoint commits to two nested digests:
//!
//! - `state_hash = BLAKE3("wright-oss-continuum-state-v1" || canonical_state)`
//! - `checkpoint_hash = BLAKE3("wright-oss-continuum-link-v1" || seq || parent_hash || state_hash)`
//!
//! `canonical_state` is a field-tagged, length-framed encoding (`key=<byte-len>:<value>\n`
//! for text and `key=<decimal>\n` for numbers), so distinct snapshots can never collide by
//! shifting bytes across a field boundary. Because each link commits to its parent's
//! `checkpoint_hash`, the log is a Merkle chain: mutating any state field, sequence number,
//! parent link or digest breaks verification at the first inconsistent checkpoint and
//! invalidates every later checkpoint through the broken parent link.
//!
//! # Non-destructive time travel
//!
//! [`rollback_to_seq`] never truncates history. It verifies the chain first (fail-closed),
//! clones the target checkpoint's state and appends a new forward checkpoint, so the full
//! immutable history remains auditable while the operator's cognitive state is restored
//! exactly. The rollback justification is validated for operational hygiene but is
//! deliberately not persisted into the checkpoint, keeping the restored snapshot bit-exact.
//!
//! # Persistence
//!
//! [`save_continuum_jsonl`] and [`load_continuum_jsonl`] implement a deterministic
//! zero-dependency JSON-lines format with atomic persistence: a sibling `.tmp` file is
//! written, `fsync`ed, `rename`d over the destination and the parent directory is
//! `fsync`ed. Loading parses strictly and verifies the Merkle chain before returning any
//! data. Text fields reject control characters and newlines during validation, so one
//! checkpoint is always exactly one unambiguous line.
//!
//! # Boundaries
//!
//! The caller supplies an isolated workspace directory. This module performs no network
//! I/O and never touches live Konektika SEI state, the SaaS.Dex tree or any credential
//! store.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::vcs::blake3_hex;

/// Domain separator of the canonical workspace-state digest.
pub const STATE_HASH_DOMAIN: &str = "wright-oss-continuum-state-v1";
/// Domain separator of the Merkle link digest.
pub const CHECKPOINT_HASH_DOMAIN: &str = "wright-oss-continuum-link-v1";
/// Domain separator of the checkpoint-diff digest.
pub const DIFF_HASH_DOMAIN: &str = "wright-oss-continuum-diff-v1";
/// Parent hash of the genesis checkpoint: sixty-four ASCII zeros.
pub const GENESIS_PARENT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Lowest accepted `layout_center_pct` value.
pub const LAYOUT_CENTER_MIN: u8 = 20;
/// Highest accepted `layout_center_pct` value.
pub const LAYOUT_CENTER_MAX: u8 = 85;
/// Upper sanity bound (bytes) for one persisted text field.
pub const MAX_TEXT_FIELD_BYTES: usize = 4096;
/// Hex length of a BLAKE3 digest.
pub const HASH_HEX_LEN: usize = 64;
/// Canonical TENSA postures accepted by the continuum.
pub const VALID_TENSA_POSTURES: [&str; 4] = ["NOMINAL", "GUARDED", "ELEVATED", "CRITICAL"];
/// Literal `active_maia_program_blake3` value meaning "no MAIA program is active".
pub const NO_MAIA_PROGRAM: &str = "none";

/// Monotonic discriminator keeping concurrent temporary files distinct.
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Complete sovereign workspace state captured by one checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuumStateSnapshot {
    /// Active cognitive context (for example `SystemsEngineering`, `SecurityAudit`,
    /// `SovereignSynthesis`).
    pub active_context: String,
    /// Horizontal layout center in percent; must stay inside `20..=85`.
    pub layout_center_pct: u8,
    /// Active fleet slot: `0` = Slot A, `1` = Slot B.
    pub active_fleet_slot: u8,
    /// BLAKE3 hex digest of the active MAIA program, or `none`.
    pub active_maia_program_blake3: String,
    /// Konektika SEI developmental stage number at capture time.
    pub konektika_stage_num: u32,
    /// Konektika SEI connection count at capture time.
    pub konektika_connections: u64,
    /// TENSA defensive posture: `NOMINAL`, `GUARDED`, `ELEVATED` or `CRITICAL`.
    pub tensa_posture: String,
    /// Last natural-language-shell intent observed from the operator.
    pub last_nls_intent: String,
    /// Operator label describing this snapshot.
    pub label: String,
}

/// One sealed link of the append-only BLAKE3 Merkle checkpoint chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuumCheckpoint {
    /// 1-based strictly monotonic sequence number.
    pub seq: u64,
    /// Previous `checkpoint_hash` (genesis zeros for the first link).
    pub parent_hash: String,
    /// Capture timestamp in milliseconds since the Unix epoch.
    pub epoch_ms: u64,
    /// Digest of the canonical state snapshot.
    pub state_hash: String,
    /// Merkle link digest committing to `seq`, `parent_hash` and `state_hash`.
    pub checkpoint_hash: String,
    /// The complete workspace state captured by this checkpoint.
    pub state: ContinuumStateSnapshot,
}

/// One changed field between two checkpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDelta {
    /// Name of the changed [`ContinuumStateSnapshot`] field.
    pub field: String,
    /// Field value in the earlier checkpoint.
    pub before: String,
    /// Field value in the later checkpoint.
    pub after: String,
}

/// Deterministic field-level diff between two checkpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuumDiff {
    /// Sequence number of the earlier checkpoint.
    pub from_seq: u64,
    /// Sequence number of the later checkpoint.
    pub to_seq: u64,
    /// Changed fields in fixed snapshot-field order.
    pub changed_fields: Vec<FieldDelta>,
    /// Length-framed BLAKE3 digest committing to the complete diff content.
    pub diff_blake3: String,
}

/// Outcome of verifying one continuum chain end to end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuumChainVerification {
    /// True only when every checkpoint is authentic and contiguous from genesis.
    pub valid: bool,
    /// Number of checkpoints examined.
    pub total_checkpoints: usize,
    /// Expected 1-based sequence number of the first inconsistent checkpoint.
    pub first_broken_seq: Option<u64>,
    /// Recorded `checkpoint_hash` of the head (genesis zeros for an empty chain).
    pub head_hash: String,
    /// Human-readable verification detail (`ok`-style reason when valid).
    pub reason: String,
}

/// Fail-closed error type of the continuum engine.
#[derive(Debug)]
pub enum ContinuumError {
    /// `layout_center_pct` outside the sovereign `20..=85` window.
    LayoutCenterOutOfBounds(u8),
    /// `active_fleet_slot` is not `0` (Slot A) or `1` (Slot B).
    InvalidFleetSlot(u8),
    /// `tensa_posture` is not one of the four canonical postures.
    InvalidTensaPosture(String),
    /// `active_maia_program_blake3` is neither `none` nor 64 lowercase hex characters.
    InvalidMaiaProgram(String),
    /// A required text field is empty.
    EmptyField(&'static str),
    /// A text field contains a control character (including newlines).
    ControlCharacter(&'static str),
    /// A text field exceeds [`MAX_TEXT_FIELD_BYTES`].
    FieldTooLong { field: &'static str, len: usize },
    /// The Merkle chain failed verification; the operation is refused.
    ChainInvalid { seq: u64, reason: String },
    /// Rollback target sequence number is not present in the chain.
    UnknownSeq(u64),
    /// Rollback justification is empty.
    EmptyReason,
    /// Rollback justification contains a control character.
    ReasonControlCharacter,
    /// Sequence number would overflow `u64`.
    SequenceOverflow,
    /// Filesystem failure.
    Io(std::io::Error),
    /// JSON-lines parse failure with the 1-based offending line number.
    JsonLine { line: usize, message: String },
    /// Destination path has no usable file name.
    InvalidPath,
}

impl fmt::Display for ContinuumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LayoutCenterOutOfBounds(value) => write!(
                f,
                "layout_center_pct {value} is outside {LAYOUT_CENTER_MIN}..={LAYOUT_CENTER_MAX}"
            ),
            Self::InvalidFleetSlot(value) => {
                write!(
                    f,
                    "active_fleet_slot {value} is not 0 (Slot A) or 1 (Slot B)"
                )
            }
            Self::InvalidTensaPosture(value) => {
                write!(f, "tensa_posture `{value}` is not a canonical posture")
            }
            Self::InvalidMaiaProgram(value) => write!(
                f,
                "active_maia_program_blake3 `{value}` is neither `{NO_MAIA_PROGRAM}` nor 64 lowercase hex"
            ),
            Self::EmptyField(field) => write!(f, "text field `{field}` must not be empty"),
            Self::ControlCharacter(field) => {
                write!(f, "text field `{field}` contains a control character")
            }
            Self::FieldTooLong { field, len } => write!(
                f,
                "text field `{field}` is {len} bytes, exceeding {MAX_TEXT_FIELD_BYTES}"
            ),
            Self::ChainInvalid { seq, reason } => {
                write!(f, "continuum chain invalid at seq {seq}: {reason}")
            }
            Self::UnknownSeq(seq) => write!(f, "continuum has no checkpoint with seq {seq}"),
            Self::EmptyReason => write!(f, "rollback justification must not be empty"),
            Self::ReasonControlCharacter => {
                write!(f, "rollback justification contains a control character")
            }
            Self::SequenceOverflow => write!(f, "checkpoint sequence number overflowed u64"),
            Self::Io(err) => write!(f, "continuum I/O failure: {err}"),
            Self::JsonLine { line, message } => {
                write!(f, "continuum JSONL parse failure on line {line}: {message}")
            }
            Self::InvalidPath => write!(f, "continuum destination path has no file name"),
        }
    }
}

impl std::error::Error for ContinuumError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Validates one snapshot before it may enter the continuum.
///
/// Enforces the `20..=85` layout window, fleet slots `0`/`1`, the four canonical TENSA
/// postures, the MAIA program digest shape, non-empty `active_context`/`label` and rejects
/// control characters (including newlines) in every text field so line-delimited
/// persistence stays unambiguous.
pub fn validate_snapshot(state: &ContinuumStateSnapshot) -> Result<(), ContinuumError> {
    if !(LAYOUT_CENTER_MIN..=LAYOUT_CENTER_MAX).contains(&state.layout_center_pct) {
        return Err(ContinuumError::LayoutCenterOutOfBounds(
            state.layout_center_pct,
        ));
    }
    if state.active_fleet_slot > 1 {
        return Err(ContinuumError::InvalidFleetSlot(state.active_fleet_slot));
    }
    if !VALID_TENSA_POSTURES.contains(&state.tensa_posture.as_str()) {
        return Err(ContinuumError::InvalidTensaPosture(
            state.tensa_posture.clone(),
        ));
    }
    validate_maia_program(&state.active_maia_program_blake3)?;
    validate_required_text("active_context", &state.active_context)?;
    validate_required_text("label", &state.label)?;
    validate_optional_text("last_nls_intent", &state.last_nls_intent)?;
    Ok(())
}

fn validate_required_text(field: &'static str, value: &str) -> Result<(), ContinuumError> {
    if value.is_empty() {
        return Err(ContinuumError::EmptyField(field));
    }
    validate_optional_text(field, value)
}

fn validate_optional_text(field: &'static str, value: &str) -> Result<(), ContinuumError> {
    if value.is_empty() {
        return Ok(());
    }
    if value.chars().any(char::is_control) {
        return Err(ContinuumError::ControlCharacter(field));
    }
    if value.len() > MAX_TEXT_FIELD_BYTES {
        return Err(ContinuumError::FieldTooLong {
            field,
            len: value.len(),
        });
    }
    Ok(())
}

fn validate_maia_program(value: &str) -> Result<(), ContinuumError> {
    if value == NO_MAIA_PROGRAM || is_lower_hex_digest(value) {
        return Ok(());
    }
    Err(ContinuumError::InvalidMaiaProgram(value.to_string()))
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == HASH_HEX_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Field-tagged, length-framed canonical encoding of one snapshot.
///
/// Text is written as `key=<byte-len>:<value>\n` and numbers as `key=<decimal>\n`, in the
/// fixed declaration order of [`ContinuumStateSnapshot`]. Two distinct snapshots can never
/// share an encoding.
fn canonical_state(state: &ContinuumStateSnapshot) -> String {
    let mut out = String::with_capacity(256);
    push_text_field(&mut out, "active_context", &state.active_context);
    push_num_field(
        &mut out,
        "layout_center_pct",
        u64::from(state.layout_center_pct),
    );
    push_num_field(
        &mut out,
        "active_fleet_slot",
        u64::from(state.active_fleet_slot),
    );
    push_text_field(
        &mut out,
        "active_maia_program_blake3",
        &state.active_maia_program_blake3,
    );
    push_num_field(
        &mut out,
        "konektika_stage_num",
        u64::from(state.konektika_stage_num),
    );
    push_num_field(
        &mut out,
        "konektika_connections",
        state.konektika_connections,
    );
    push_text_field(&mut out, "tensa_posture", &state.tensa_posture);
    push_text_field(&mut out, "last_nls_intent", &state.last_nls_intent);
    push_text_field(&mut out, "label", &state.label);
    out
}

fn push_text_field(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
    out.push('\n');
}

fn push_num_field(out: &mut String, key: &str, value: u64) {
    out.push_str(key);
    out.push('=');
    out.push_str(&value.to_string());
    out.push('\n');
}

fn state_hash_of(state: &ContinuumStateSnapshot) -> String {
    let mut preimage = String::with_capacity(STATE_HASH_DOMAIN.len() + 256);
    preimage.push_str(STATE_HASH_DOMAIN);
    preimage.push_str(&canonical_state(state));
    blake3_hex(preimage.as_bytes())
}

fn checkpoint_hash_of(seq: u64, parent_hash: &str, state_hash: &str) -> String {
    let preimage = format!("{CHECKPOINT_HASH_DOMAIN}{seq}{parent_hash}{state_hash}");
    blake3_hex(preimage.as_bytes())
}

/// Appends one validated checkpoint, sealing it against the current head.
///
/// The append itself is O(1): it trusts the in-memory chain and uses the last link as the
/// parent. Persistence, loading and rollback are the fail-closed verification boundaries.
pub fn append_checkpoint(
    chain: &mut Vec<ContinuumCheckpoint>,
    state: ContinuumStateSnapshot,
    epoch_ms: u64,
) -> Result<ContinuumCheckpoint, ContinuumError> {
    validate_snapshot(&state)?;
    let (seq, parent_hash) = match chain.last() {
        Some(last) => (
            last.seq
                .checked_add(1)
                .ok_or(ContinuumError::SequenceOverflow)?,
            last.checkpoint_hash.clone(),
        ),
        None => (1, GENESIS_PARENT_HASH.to_string()),
    };
    let state_hash = state_hash_of(&state);
    let checkpoint_hash = checkpoint_hash_of(seq, &parent_hash, &state_hash);
    let checkpoint = ContinuumCheckpoint {
        seq,
        parent_hash,
        epoch_ms,
        state_hash,
        checkpoint_hash,
        state,
    };
    chain.push(checkpoint.clone());
    Ok(checkpoint)
}

/// Verifies the complete Merkle chain: strict `seq == idx + 1`, parent chaining,
/// `state_hash` recomputation and `checkpoint_hash` recomputation.
pub fn verify_continuum_chain(chain: &[ContinuumCheckpoint]) -> ContinuumChainVerification {
    let mut parent_hash = GENESIS_PARENT_HASH.to_string();
    for (index, checkpoint) in chain.iter().enumerate() {
        let expected_seq = match u64::try_from(index) {
            Ok(position) => position.saturating_add(1),
            Err(_) => u64::MAX,
        };
        if checkpoint.seq != expected_seq {
            return broken_verification(
                chain.len(),
                expected_seq,
                checkpoint.checkpoint_hash.clone(),
                format!("recorded seq {} != expected {expected_seq}", checkpoint.seq),
            );
        }
        if checkpoint.parent_hash != parent_hash {
            return broken_verification(
                chain.len(),
                expected_seq,
                checkpoint.checkpoint_hash.clone(),
                "parent_hash does not chain to the previous checkpoint_hash".to_string(),
            );
        }
        let recomputed_state_hash = state_hash_of(&checkpoint.state);
        if checkpoint.state_hash != recomputed_state_hash {
            return broken_verification(
                chain.len(),
                expected_seq,
                checkpoint.checkpoint_hash.clone(),
                "state_hash does not match the canonical state".to_string(),
            );
        }
        let recomputed_checkpoint_hash = checkpoint_hash_of(
            checkpoint.seq,
            &checkpoint.parent_hash,
            &checkpoint.state_hash,
        );
        if checkpoint.checkpoint_hash != recomputed_checkpoint_hash {
            return broken_verification(
                chain.len(),
                expected_seq,
                checkpoint.checkpoint_hash.clone(),
                "checkpoint_hash does not match the Merkle link preimage".to_string(),
            );
        }
        parent_hash = checkpoint.checkpoint_hash.clone();
    }
    ContinuumChainVerification {
        valid: true,
        total_checkpoints: chain.len(),
        first_broken_seq: None,
        head_hash: parent_hash,
        reason: if chain.is_empty() {
            "empty continuum".to_string()
        } else {
            "ok".to_string()
        },
    }
}

fn broken_verification(
    total_checkpoints: usize,
    seq: u64,
    head_hash: String,
    reason: String,
) -> ContinuumChainVerification {
    ContinuumChainVerification {
        valid: false,
        total_checkpoints,
        first_broken_seq: Some(seq),
        head_hash,
        reason: format!("checkpoint {seq}: {reason}"),
    }
}

/// Computes the deterministic field-level diff between two checkpoints.
///
/// `from_seq`/`to_seq` mirror the arguments as given; `changed_fields` follows the fixed
/// declaration order of [`ContinuumStateSnapshot`]; `diff_blake3` commits to the sequence
/// numbers and every delta with length framing.
pub fn diff_checkpoints(a: &ContinuumCheckpoint, b: &ContinuumCheckpoint) -> ContinuumDiff {
    let mut changed_fields: Vec<FieldDelta> = Vec::new();
    push_delta(
        &mut changed_fields,
        "active_context",
        &a.state.active_context,
        &b.state.active_context,
    );
    push_delta(
        &mut changed_fields,
        "layout_center_pct",
        &a.state.layout_center_pct.to_string(),
        &b.state.layout_center_pct.to_string(),
    );
    push_delta(
        &mut changed_fields,
        "active_fleet_slot",
        &a.state.active_fleet_slot.to_string(),
        &b.state.active_fleet_slot.to_string(),
    );
    push_delta(
        &mut changed_fields,
        "active_maia_program_blake3",
        &a.state.active_maia_program_blake3,
        &b.state.active_maia_program_blake3,
    );
    push_delta(
        &mut changed_fields,
        "konektika_stage_num",
        &a.state.konektika_stage_num.to_string(),
        &b.state.konektika_stage_num.to_string(),
    );
    push_delta(
        &mut changed_fields,
        "konektika_connections",
        &a.state.konektika_connections.to_string(),
        &b.state.konektika_connections.to_string(),
    );
    push_delta(
        &mut changed_fields,
        "tensa_posture",
        &a.state.tensa_posture,
        &b.state.tensa_posture,
    );
    push_delta(
        &mut changed_fields,
        "last_nls_intent",
        &a.state.last_nls_intent,
        &b.state.last_nls_intent,
    );
    push_delta(&mut changed_fields, "label", &a.state.label, &b.state.label);

    let diff_blake3 = diff_hash(a.seq, b.seq, &changed_fields);
    ContinuumDiff {
        from_seq: a.seq,
        to_seq: b.seq,
        changed_fields,
        diff_blake3,
    }
}

fn push_delta(deltas: &mut Vec<FieldDelta>, field: &str, before: &str, after: &str) {
    if before != after {
        deltas.push(FieldDelta {
            field: field.to_string(),
            before: before.to_string(),
            after: after.to_string(),
        });
    }
}

fn diff_hash(from_seq: u64, to_seq: u64, deltas: &[FieldDelta]) -> String {
    let mut canonical = String::with_capacity(128 + deltas.len() * 48);
    canonical.push_str(DIFF_HASH_DOMAIN);
    canonical.push('\n');
    push_num_field(&mut canonical, "from_seq", from_seq);
    push_num_field(&mut canonical, "to_seq", to_seq);
    for delta in deltas {
        push_text_field(&mut canonical, "before_field", &delta.field);
        push_text_field(&mut canonical, "before", &delta.before);
        push_text_field(&mut canonical, "after", &delta.after);
    }
    blake3_hex(canonical.as_bytes())
}

/// Non-destructive time travel: appends a new checkpoint carrying the exact state of
/// `target_seq`.
///
/// The chain is verified first and any inconsistency is refused fail-closed; the target
/// must exist and the justification must be non-empty without control characters. Full
/// immutable history is preserved: nothing is truncated or rewritten.
pub fn rollback_to_seq(
    chain: &mut Vec<ContinuumCheckpoint>,
    target_seq: u64,
    epoch_ms: u64,
    reason: &str,
) -> Result<ContinuumCheckpoint, ContinuumError> {
    let verification = verify_continuum_chain(chain);
    if !verification.valid {
        return Err(ContinuumError::ChainInvalid {
            seq: verification.first_broken_seq.unwrap_or(0),
            reason: verification.reason,
        });
    }
    if reason.trim().is_empty() {
        return Err(ContinuumError::EmptyReason);
    }
    if reason.chars().any(char::is_control) {
        return Err(ContinuumError::ReasonControlCharacter);
    }
    if reason.len() > MAX_TEXT_FIELD_BYTES {
        return Err(ContinuumError::FieldTooLong {
            field: "rollback_reason",
            len: reason.len(),
        });
    }
    let target_state = chain
        .iter()
        .find(|checkpoint| checkpoint.seq == target_seq)
        .map(|checkpoint| checkpoint.state.clone())
        .ok_or(ContinuumError::UnknownSeq(target_seq))?;
    append_checkpoint(chain, target_state, epoch_ms)
}

/// Verifies the chain cryptographically and semantically, mapping failures to
/// [`ContinuumError::ChainInvalid`].
fn ensure_chain_is_authentic(
    chain: &[ContinuumCheckpoint],
) -> Result<ContinuumChainVerification, ContinuumError> {
    let verification = verify_continuum_chain(chain);
    if !verification.valid {
        return Err(ContinuumError::ChainInvalid {
            seq: verification.first_broken_seq.unwrap_or(0),
            reason: verification.reason,
        });
    }
    for checkpoint in chain {
        validate_snapshot(&checkpoint.state).map_err(|err| ContinuumError::ChainInvalid {
            seq: checkpoint.seq,
            reason: format!("semantically invalid state: {err}"),
        })?;
    }
    Ok(verification)
}

/// Atomically persists the chain as deterministic JSON lines inside the caller-supplied
/// isolated workspace directory.
///
/// The chain is verified before anything is written. The destination is replaced via a
/// sibling temporary file, `fsync`, `rename` and a final parent-directory `fsync`. Returns
/// the head `checkpoint_hash` (genesis zeros for an empty chain).
pub fn save_continuum_jsonl(
    path: &Path,
    chain: &[ContinuumCheckpoint],
) -> Result<String, ContinuumError> {
    let verification = ensure_chain_is_authentic(chain)?;
    let mut payload = String::with_capacity(chain.len() * 512);
    for checkpoint in chain {
        payload.push_str(&serialize_checkpoint(checkpoint));
        payload.push('\n');
    }
    write_atomic(path, payload.as_bytes())?;
    Ok(verification.head_hash)
}

/// Loads and authenticates a JSON-lines continuum from disk.
///
/// Every line must parse into exactly one well-formed checkpoint; blank lines, duplicate or
/// unknown fields, trailing content and out-of-range numbers are rejected. The Merkle chain
/// is verified (and every snapshot re-validated) before any checkpoint is returned.
pub fn load_continuum_jsonl(path: &Path) -> Result<Vec<ContinuumCheckpoint>, ContinuumError> {
    let text = fs::read_to_string(path).map_err(ContinuumError::Io)?;
    let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_no = index.saturating_add(1);
        if line.trim().is_empty() {
            return Err(ContinuumError::JsonLine {
                line: line_no,
                message: "blank line is not a checkpoint".to_string(),
            });
        }
        let value = parse_json_line(line).map_err(|message| ContinuumError::JsonLine {
            line: line_no,
            message,
        })?;
        let checkpoint =
            checkpoint_from_json(&value).map_err(|message| ContinuumError::JsonLine {
                line: line_no,
                message,
            })?;
        chain.push(checkpoint);
    }
    ensure_chain_is_authentic(&chain)?;
    Ok(chain)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ContinuumError> {
    let file_name = path
        .file_name()
        .ok_or(ContinuumError::InvalidPath)?
        .to_os_string();
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(ContinuumError::Io)?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = OsString::from(".");
    tmp_name.push(&file_name);
    tmp_name.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(ContinuumError::Io(err));
    }
    Ok(())
}

fn serialize_checkpoint(checkpoint: &ContinuumCheckpoint) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"seq\":");
    out.push_str(&checkpoint.seq.to_string());
    out.push_str(",\"parent_hash\":");
    push_json_string(&mut out, &checkpoint.parent_hash);
    out.push_str(",\"epoch_ms\":");
    out.push_str(&checkpoint.epoch_ms.to_string());
    out.push_str(",\"state_hash\":");
    push_json_string(&mut out, &checkpoint.state_hash);
    out.push_str(",\"checkpoint_hash\":");
    push_json_string(&mut out, &checkpoint.checkpoint_hash);
    out.push_str(",\"state\":");
    push_json_state(&mut out, &checkpoint.state);
    out.push('}');
    out
}

fn push_json_state(out: &mut String, state: &ContinuumStateSnapshot) {
    out.push_str("{\"active_context\":");
    push_json_string(out, &state.active_context);
    out.push_str(",\"layout_center_pct\":");
    out.push_str(&state.layout_center_pct.to_string());
    out.push_str(",\"active_fleet_slot\":");
    out.push_str(&state.active_fleet_slot.to_string());
    out.push_str(",\"active_maia_program_blake3\":");
    push_json_string(out, &state.active_maia_program_blake3);
    out.push_str(",\"konektika_stage_num\":");
    out.push_str(&state.konektika_stage_num.to_string());
    out.push_str(",\"konektika_connections\":");
    out.push_str(&state.konektika_connections.to_string());
    out.push_str(",\"tensa_posture\":");
    push_json_string(out, &state.tensa_posture);
    out.push_str(",\"last_nls_intent\":");
    push_json_string(out, &state.last_nls_intent);
    out.push_str(",\"label\":");
    push_json_string(out, &state.label);
    out.push('}');
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

/// Minimal JSON value: objects, strings and unsigned integers only.
#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonValue {
    Text(String),
    Number(u64),
    Object(Vec<(String, JsonValue)>),
}

struct JsonCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        match self.bump() {
            Some(actual) if actual == expected => Ok(()),
            Some(actual) => Err(format!(
                "expected `{}`, found `{}` at column {}",
                expected as char, actual as char, self.pos
            )),
            None => Err(format!(
                "expected `{}`, found end of line",
                expected as char
            )),
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => Ok(JsonValue::Object(self.parse_object()?)),
            Some(b'"') => Ok(JsonValue::Text(self.parse_string()?)),
            Some(byte) if byte.is_ascii_digit() => Ok(JsonValue::Number(self.parse_number()?)),
            Some(byte) => Err(format!(
                "unexpected byte `{}` at column {}",
                byte as char,
                self.pos + 1
            )),
            None => Err("unexpected end of line".to_string()),
        }
    }

    fn parse_object(&mut self) -> Result<Vec<(String, JsonValue)>, String> {
        self.expect(b'{')?;
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(fields);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if fields.iter().any(|(existing, _)| existing == &key) {
                return Err(format!("duplicate field `{key}`"));
            }
            self.skip_ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(fields),
                Some(other) => {
                    return Err(format!(
                        "expected `,` or `}}`, found `{}` at column {}",
                        other as char, self.pos
                    ));
                }
                None => return Err("unterminated object".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("unterminated string".to_string()),
                Some(b'"') => return Ok(out),
                Some(b'\\') => {
                    let escape = self.bump().ok_or("truncated escape")?;
                    match escape {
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
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let low = self.read_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("invalid low surrogate".to_string());
                                }
                                0x1_0000
                                    + ((u32::from(unit) - 0xd800) << 10)
                                    + (u32::from(low) - 0xdc00)
                            } else if (0xdc00..=0xdfff).contains(&unit) {
                                return Err("lone low surrogate".to_string());
                            } else {
                                u32::from(unit)
                            };
                            out.push(
                                char::from_u32(code)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?,
                            );
                        }
                        other => {
                            return Err(format!("invalid escape `\\{}`", other as char));
                        }
                    }
                }
                Some(byte) if byte < 0x20 => {
                    return Err("raw control character inside string".to_string());
                }
                Some(_) => {
                    let start = self.pos - 1;
                    let ch = self
                        .src
                        .get(start..)
                        .and_then(|rest| rest.chars().next())
                        .ok_or_else(|| "invalid UTF-8 inside string".to_string())?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self.bump().ok_or("truncated `\\u` escape")?;
            let digit = (byte as char)
                .to_digit(16)
                .ok_or_else(|| "non-hex digit in `\\u` escape".to_string())?;
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.pos += 1;
        }
        let digits = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| "invalid number slice".to_string())?;
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(format!("leading zero in number `{digits}`"));
        }
        digits
            .parse::<u64>()
            .map_err(|_| format!("number `{digits}` does not fit u64"))
    }
}

fn parse_json_line(line: &str) -> Result<JsonValue, String> {
    let mut cursor = JsonCursor::new(line);
    let value = cursor.parse_value()?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(format!("trailing content at column {}", cursor.pos + 1));
    }
    Ok(value)
}

const CHECKPOINT_FIELDS: [&str; 6] = [
    "seq",
    "parent_hash",
    "epoch_ms",
    "state_hash",
    "checkpoint_hash",
    "state",
];
const STATE_FIELDS: [&str; 9] = [
    "active_context",
    "layout_center_pct",
    "active_fleet_slot",
    "active_maia_program_blake3",
    "konektika_stage_num",
    "konektika_connections",
    "tensa_posture",
    "last_nls_intent",
    "label",
];

fn checkpoint_from_json(value: &JsonValue) -> Result<ContinuumCheckpoint, String> {
    let fields = json_object(value, "checkpoint")?;
    require_exact_fields(fields, &CHECKPOINT_FIELDS, "checkpoint")?;
    Ok(ContinuumCheckpoint {
        seq: json_u64(json_field(fields, "seq")?, "checkpoint.seq")?,
        parent_hash: json_text(json_field(fields, "parent_hash")?, "checkpoint.parent_hash")?
            .to_string(),
        epoch_ms: json_u64(json_field(fields, "epoch_ms")?, "checkpoint.epoch_ms")?,
        state_hash: json_text(json_field(fields, "state_hash")?, "checkpoint.state_hash")?
            .to_string(),
        checkpoint_hash: json_text(
            json_field(fields, "checkpoint_hash")?,
            "checkpoint.checkpoint_hash",
        )?
        .to_string(),
        state: state_from_json(json_field(fields, "state")?)?,
    })
}

fn state_from_json(value: &JsonValue) -> Result<ContinuumStateSnapshot, String> {
    let fields = json_object(value, "checkpoint.state")?;
    require_exact_fields(fields, &STATE_FIELDS, "checkpoint.state")?;
    Ok(ContinuumStateSnapshot {
        active_context: json_text(
            json_field(fields, "active_context")?,
            "checkpoint.state.active_context",
        )?
        .to_string(),
        layout_center_pct: json_u8(
            json_field(fields, "layout_center_pct")?,
            "checkpoint.state.layout_center_pct",
        )?,
        active_fleet_slot: json_u8(
            json_field(fields, "active_fleet_slot")?,
            "checkpoint.state.active_fleet_slot",
        )?,
        active_maia_program_blake3: json_text(
            json_field(fields, "active_maia_program_blake3")?,
            "checkpoint.state.active_maia_program_blake3",
        )?
        .to_string(),
        konektika_stage_num: json_u32(
            json_field(fields, "konektika_stage_num")?,
            "checkpoint.state.konektika_stage_num",
        )?,
        konektika_connections: json_u64(
            json_field(fields, "konektika_connections")?,
            "checkpoint.state.konektika_connections",
        )?,
        tensa_posture: json_text(
            json_field(fields, "tensa_posture")?,
            "checkpoint.state.tensa_posture",
        )?
        .to_string(),
        last_nls_intent: json_text(
            json_field(fields, "last_nls_intent")?,
            "checkpoint.state.last_nls_intent",
        )?
        .to_string(),
        label: json_text(json_field(fields, "label")?, "checkpoint.state.label")?.to_string(),
    })
}

fn json_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a [(String, JsonValue)], String> {
    match value {
        JsonValue::Object(fields) => Ok(fields),
        _ => Err(format!("{context} must be a JSON object")),
    }
}

fn json_field<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Result<&'a JsonValue, String> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| format!("missing field `{key}`"))
}

fn json_text<'a>(value: &'a JsonValue, context: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Text(text) => Ok(text),
        _ => Err(format!("{context} must be a string")),
    }
}

fn json_u64(value: &JsonValue, context: &str) -> Result<u64, String> {
    match value {
        JsonValue::Number(number) => Ok(*number),
        _ => Err(format!("{context} must be an unsigned integer")),
    }
}

fn json_u32(value: &JsonValue, context: &str) -> Result<u32, String> {
    let number = json_u64(value, context)?;
    u32::try_from(number).map_err(|_| format!("{context} does not fit u32"))
}

fn json_u8(value: &JsonValue, context: &str) -> Result<u8, String> {
    let number = json_u64(value, context)?;
    u8::try_from(number).map_err(|_| format!("{context} does not fit u8"))
}

fn require_exact_fields(
    fields: &[(String, JsonValue)],
    expected: &[&str],
    context: &str,
) -> Result<(), String> {
    if fields.len() != expected.len() {
        return Err(format!(
            "{context} has {} fields, expected {}",
            fields.len(),
            expected.len()
        ));
    }
    for key in expected {
        if !fields.iter().any(|(name, _)| name == key) {
            return Err(format!("{context} is missing field `{key}`"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn sample_state(label: &str) -> ContinuumStateSnapshot {
        ContinuumStateSnapshot {
            active_context: "SystemsEngineering".to_string(),
            layout_center_pct: 50,
            active_fleet_slot: 0,
            active_maia_program_blake3: NO_MAIA_PROGRAM.to_string(),
            konektika_stage_num: 7,
            konektika_connections: 42,
            tensa_posture: "NOMINAL".to_string(),
            last_nls_intent: "inspect the continuum".to_string(),
            label: label.to_string(),
        }
    }

    fn build_chain(len: usize) -> Vec<ContinuumCheckpoint> {
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        for index in 0..len {
            let mut state = sample_state(&format!("checkpoint-{index}"));
            state.layout_center_pct = LAYOUT_CENTER_MIN + (index as u8 % 60);
            state.konektika_connections = 100 + index as u64;
            append_checkpoint(&mut chain, state, 1_000 + index as u64)
                .expect("valid checkpoint must append");
        }
        chain
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wright-oss-continuum-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir must be creatable");
        dir
    }

    fn cleanup(dir: &Path, file: &Path) {
        let _ = fs::remove_file(file);
        let _ = fs::remove_dir(dir);
    }

    #[test]
    fn genesis_parent_hash_is_sixty_four_zeros() {
        assert_eq!(GENESIS_PARENT_HASH.len(), HASH_HEX_LEN);
        assert!(GENESIS_PARENT_HASH.bytes().all(|byte| byte == b'0'));
    }

    #[test]
    fn genesis_checkpoint_chains_to_zero_parent() {
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        let state = sample_state("genesis");
        let checkpoint = append_checkpoint(&mut chain, state.clone(), 123).expect("append");
        assert_eq!(checkpoint.seq, 1);
        assert_eq!(checkpoint.parent_hash, GENESIS_PARENT_HASH);
        assert_eq!(checkpoint.state_hash, state_hash_of(&state));
        assert_eq!(
            checkpoint.checkpoint_hash,
            checkpoint_hash_of(1, GENESIS_PARENT_HASH, &checkpoint.state_hash)
        );
        let verification = verify_continuum_chain(&chain);
        assert!(verification.valid);
        assert_eq!(verification.first_broken_seq, None);
        assert_eq!(verification.head_hash, checkpoint.checkpoint_hash);
    }

    #[test]
    fn multi_checkpoint_chain_verifies() {
        let chain = build_chain(5);
        let verification = verify_continuum_chain(&chain);
        assert!(verification.valid);
        assert_eq!(verification.total_checkpoints, 5);
        assert_eq!(verification.first_broken_seq, None);
        assert_eq!(
            verification.head_hash,
            chain.last().expect("non-empty chain").checkpoint_hash
        );
        for (index, checkpoint) in chain.iter().enumerate() {
            assert_eq!(checkpoint.seq, index as u64 + 1);
        }
    }

    #[test]
    fn empty_chain_is_vacuously_valid() {
        let verification = verify_continuum_chain(&[]);
        assert!(verification.valid);
        assert_eq!(verification.total_checkpoints, 0);
        assert_eq!(verification.head_hash, GENESIS_PARENT_HASH);
        assert_eq!(verification.first_broken_seq, None);
        assert_eq!(verification.reason, "empty continuum");
    }

    #[test]
    fn tampered_state_field_breaks_at_exact_checkpoint() {
        let mut chain = build_chain(5);
        chain[2].state.label.push_str("-tampered");
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(3));
        assert!(verification.reason.contains("state_hash"));
    }

    #[test]
    fn tampered_parent_hash_breaks_at_exact_checkpoint() {
        let mut chain = build_chain(5);
        chain[3].parent_hash = "f".repeat(HASH_HEX_LEN);
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(4));
        assert!(verification.reason.contains("parent_hash"));
    }

    #[test]
    fn tampered_seq_breaks_at_exact_checkpoint() {
        let mut chain = build_chain(5);
        chain[1].seq = 99;
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(2));
        assert!(verification.reason.contains("seq"));
    }

    #[test]
    fn tampered_state_hash_breaks_at_exact_checkpoint() {
        let mut chain = build_chain(3);
        chain[0].state_hash = "a".repeat(HASH_HEX_LEN);
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(1));
    }

    #[test]
    fn tampered_checkpoint_hash_breaks_at_exact_checkpoint() {
        let mut chain = build_chain(4);
        chain[2].checkpoint_hash = "b".repeat(HASH_HEX_LEN);
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(3));
        assert!(verification.reason.contains("checkpoint_hash"));
    }

    #[test]
    fn deleted_checkpoint_breaks_chain() {
        let mut chain = build_chain(5);
        chain.remove(2);
        let verification = verify_continuum_chain(&chain);
        assert!(!verification.valid);
        assert_eq!(verification.first_broken_seq, Some(3));
    }

    #[test]
    fn diff_reports_exact_field_deltas() {
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        let base = sample_state("base");
        let first = append_checkpoint(&mut chain, base.clone(), 1).expect("append first");
        let mut changed = base;
        changed.layout_center_pct = 80;
        changed.tensa_posture = "ELEVATED".to_string();
        changed.last_nls_intent = "stabilize".to_string();
        let second = append_checkpoint(&mut chain, changed, 2).expect("append second");

        let diff = diff_checkpoints(&first, &second);
        assert_eq!(diff.from_seq, 1);
        assert_eq!(diff.to_seq, 2);
        assert_eq!(
            diff.changed_fields,
            vec![
                FieldDelta {
                    field: "layout_center_pct".to_string(),
                    before: "50".to_string(),
                    after: "80".to_string(),
                },
                FieldDelta {
                    field: "tensa_posture".to_string(),
                    before: "NOMINAL".to_string(),
                    after: "ELEVATED".to_string(),
                },
                FieldDelta {
                    field: "last_nls_intent".to_string(),
                    before: "inspect the continuum".to_string(),
                    after: "stabilize".to_string(),
                },
            ]
        );
        assert_eq!(diff.diff_blake3.len(), HASH_HEX_LEN);
    }

    #[test]
    fn diff_identical_checkpoints_has_no_fields() {
        let chain = build_chain(2);
        let diff = diff_checkpoints(&chain[0], &chain[0]);
        assert!(diff.changed_fields.is_empty());
        assert_eq!(diff.from_seq, diff.to_seq);
        assert_eq!(diff.diff_blake3.len(), HASH_HEX_LEN);
    }

    #[test]
    fn diff_blake3_is_deterministic_and_direction_sensitive() {
        let chain = build_chain(2);
        let forward = diff_checkpoints(&chain[0], &chain[1]);
        let again = diff_checkpoints(&chain[0], &chain[1]);
        let reverse = diff_checkpoints(&chain[1], &chain[0]);
        assert_eq!(forward, again);
        assert_ne!(forward.diff_blake3, reverse.diff_blake3);
    }

    #[test]
    fn rollback_restores_exact_state_and_preserves_history() {
        let mut chain = build_chain(4);
        let original = chain.clone();
        let restored =
            rollback_to_seq(&mut chain, 2, 9_000, "operator context restore").expect("rollback");
        assert_eq!(chain.len(), 5);
        assert_eq!(restored.seq, 5);
        assert_eq!(restored.state, original[1].state);
        assert_eq!(&chain[..4], &original[..]);
        assert_eq!(restored.parent_hash, original[3].checkpoint_hash);
        let verification = verify_continuum_chain(&chain);
        assert!(verification.valid);
        assert_eq!(verification.total_checkpoints, 5);

        let second = rollback_to_seq(&mut chain, 1, 9_001, "full rewind").expect("second rollback");
        assert_eq!(second.seq, 6);
        assert_eq!(second.state, original[0].state);
        assert!(verify_continuum_chain(&chain).valid);
    }

    #[test]
    fn rollback_on_tampered_chain_fails_closed() {
        let mut chain = build_chain(3);
        chain[1].state.label.push_str("-tampered");
        let snapshot = chain.clone();
        let result = rollback_to_seq(&mut chain, 1, 5, "restore");
        match result {
            Err(ContinuumError::ChainInvalid { seq, .. }) => assert_eq!(seq, 2),
            other => panic!("expected ChainInvalid, got {other:?}"),
        }
        assert_eq!(chain, snapshot);
    }

    #[test]
    fn rollback_unknown_seq_fails() {
        let mut chain = build_chain(3);
        let result = rollback_to_seq(&mut chain, 99, 5, "restore");
        assert!(matches!(result, Err(ContinuumError::UnknownSeq(99))));
        assert_eq!(chain.len(), 3);
    }

    #[test]
    fn rollback_rejects_empty_or_control_reason() {
        let mut chain = build_chain(2);
        let result = rollback_to_seq(&mut chain, 1, 5, "   ");
        assert!(matches!(result, Err(ContinuumError::EmptyReason)));
        let result = rollback_to_seq(&mut chain, 1, 5, "line\nbreak");
        assert!(matches!(
            result,
            Err(ContinuumError::ReasonControlCharacter)
        ));
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn validate_accepts_boundary_values() {
        let mut state = sample_state("bounds");
        for layout in [LAYOUT_CENTER_MIN, LAYOUT_CENTER_MAX] {
            state.layout_center_pct = layout;
            for slot in [0u8, 1u8] {
                state.active_fleet_slot = slot;
                for posture in VALID_TENSA_POSTURES {
                    state.tensa_posture = posture.to_string();
                    validate_snapshot(&state).expect("boundary values must validate");
                }
            }
        }
        state.active_maia_program_blake3 = "c".repeat(HASH_HEX_LEN);
        validate_snapshot(&state).expect("full digest must validate");
    }

    #[test]
    fn validate_rejects_layout_out_of_bounds() {
        let mut state = sample_state("layout");
        state.layout_center_pct = LAYOUT_CENTER_MIN - 1;
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::LayoutCenterOutOfBounds(19))
        ));
        state.layout_center_pct = LAYOUT_CENTER_MAX + 1;
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::LayoutCenterOutOfBounds(86))
        ));
    }

    #[test]
    fn validate_rejects_invalid_fleet_slot() {
        let mut state = sample_state("slot");
        state.active_fleet_slot = 2;
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::InvalidFleetSlot(2))
        ));
    }

    #[test]
    fn validate_rejects_invalid_posture() {
        let mut state = sample_state("posture");
        state.tensa_posture = "COMPROMISED".to_string();
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::InvalidTensaPosture(_))
        ));
        state.tensa_posture = String::new();
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::InvalidTensaPosture(_))
        ));
    }

    #[test]
    fn validate_rejects_empty_context_and_label() {
        let mut state = sample_state("empty");
        state.active_context = String::new();
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::EmptyField("active_context"))
        ));
        let mut state = sample_state("empty");
        state.label = String::new();
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::EmptyField("label"))
        ));
    }

    #[test]
    fn validate_rejects_control_characters() {
        for poisoned in ["line\nbreak", "tab\there", "carriage\rreturn", "del\u{7f}"] {
            let mut state = sample_state("control");
            state.label = poisoned.to_string();
            assert!(matches!(
                validate_snapshot(&state),
                Err(ContinuumError::ControlCharacter("label"))
            ));
        }
        let mut state = sample_state("control");
        state.last_nls_intent = "intent\ninjection".to_string();
        assert!(matches!(
            validate_snapshot(&state),
            Err(ContinuumError::ControlCharacter("last_nls_intent"))
        ));
    }

    #[test]
    fn validate_rejects_invalid_maia_program() {
        for poisoned in [
            String::new(),
            "A".repeat(HASH_HEX_LEN),
            "a".repeat(HASH_HEX_LEN - 1),
            "a".repeat(HASH_HEX_LEN + 1),
            "z".repeat(HASH_HEX_LEN),
        ] {
            let mut state = sample_state("maia");
            state.active_maia_program_blake3 = poisoned;
            assert!(matches!(
                validate_snapshot(&state),
                Err(ContinuumError::InvalidMaiaProgram(_))
            ));
        }
    }

    #[test]
    fn append_rejects_invalid_snapshot() {
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        let mut state = sample_state("invalid");
        state.layout_center_pct = 10;
        let result = append_checkpoint(&mut chain, state, 0);
        assert!(matches!(
            result,
            Err(ContinuumError::LayoutCenterOutOfBounds(10))
        ));
        assert!(chain.is_empty());
    }

    #[test]
    fn append_tracks_monotonic_sequence_and_parent_links() {
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        for index in 0..4 {
            let checkpoint = append_checkpoint(
                &mut chain,
                sample_state(&format!("link-{index}")),
                index as u64,
            )
            .expect("append");
            assert_eq!(checkpoint.seq, index as u64 + 1);
            if index > 0 {
                assert_eq!(checkpoint.parent_hash, chain[index - 1].checkpoint_hash);
            }
        }
    }

    #[test]
    fn atomic_roundtrip_preserves_chain() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("continuum.jsonl");
        let chain = build_chain(4);
        let head = save_continuum_jsonl(&path, &chain).expect("save");
        assert_eq!(head, verify_continuum_chain(&chain).head_hash);
        let loaded = load_continuum_jsonl(&path).expect("load");
        assert_eq!(loaded, chain);
        let raw = fs::read_to_string(&path).expect("read back");
        assert!(raw.ends_with('\n'));
        assert_eq!(raw.lines().count(), chain.len());
        cleanup(&dir, &path);
    }

    #[test]
    fn save_is_deterministic() {
        let dir = temp_dir("deterministic");
        let first_path = dir.join("first.jsonl");
        let second_path = dir.join("second.jsonl");
        let chain = build_chain(3);
        save_continuum_jsonl(&first_path, &chain).expect("first save");
        save_continuum_jsonl(&second_path, &chain).expect("second save");
        let first = fs::read(&first_path).expect("read first");
        let second = fs::read(&second_path).expect("read second");
        assert_eq!(first, second);
        cleanup(&dir, &first_path);
        let _ = fs::remove_file(&second_path);
    }

    #[test]
    fn load_rejects_corrupted_state_field() {
        let dir = temp_dir("corrupt-state");
        let path = dir.join("continuum.jsonl");
        let chain = build_chain(2);
        save_continuum_jsonl(&path, &chain).expect("save");
        let raw = fs::read_to_string(&path).expect("read");
        let corrupted = raw.replace("SystemsEngineering", "SystemsEngineerinX");
        assert_ne!(raw, corrupted);
        fs::write(&path, corrupted).expect("write corrupted");
        let result = load_continuum_jsonl(&path);
        assert!(matches!(result, Err(ContinuumError::ChainInvalid { .. })));
        cleanup(&dir, &path);
    }

    #[test]
    fn load_rejects_malformed_json_line() {
        let dir = temp_dir("malformed");
        let path = dir.join("continuum.jsonl");
        let chain = build_chain(2);
        save_continuum_jsonl(&path, &chain).expect("save");
        let raw = fs::read_to_string(&path).expect("read");
        let truncated = raw[..raw.len() - 8].to_string();
        fs::write(&path, truncated).expect("write truncated");
        let result = load_continuum_jsonl(&path);
        assert!(matches!(
            result,
            Err(ContinuumError::JsonLine { line: 2, .. })
        ));
        cleanup(&dir, &path);
    }

    #[test]
    fn load_rejects_blank_line() {
        let dir = temp_dir("blank");
        let path = dir.join("continuum.jsonl");
        let chain = build_chain(2);
        save_continuum_jsonl(&path, &chain).expect("save");
        let mut raw = fs::read_to_string(&path).expect("read");
        raw.push('\n');
        fs::write(&path, raw).expect("write blank line");
        let result = load_continuum_jsonl(&path);
        assert!(matches!(
            result,
            Err(ContinuumError::JsonLine { line: 3, .. })
        ));
        cleanup(&dir, &path);
    }

    #[test]
    fn save_refuses_tampered_chain_and_writes_nothing() {
        let dir = temp_dir("refuse");
        let path = dir.join("continuum.jsonl");
        let mut chain = build_chain(2);
        chain[0].state.label = "tampered".to_string();
        let result = save_continuum_jsonl(&path, &chain);
        assert!(matches!(result, Err(ContinuumError::ChainInvalid { .. })));
        assert!(!path.exists());
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn json_escaping_roundtrips_special_text() {
        let dir = temp_dir("escaping");
        let path = dir.join("continuum.jsonl");
        let mut chain: Vec<ContinuumCheckpoint> = Vec::new();
        let mut state = sample_state("quoted \"label\" with \\ backslash and \u{2713}");
        state.active_context = "SovereignSynthesis".to_string();
        append_checkpoint(&mut chain, state, 7).expect("append");
        save_continuum_jsonl(&path, &chain).expect("save");
        let loaded = load_continuum_jsonl(&path).expect("load");
        assert_eq!(loaded, chain);
        cleanup(&dir, &path);
    }

    #[test]
    fn canonical_state_length_frames_every_field() {
        let mut state = sample_state("x");
        state.active_context = "ab".to_string();
        state.last_nls_intent = String::new();
        let canonical = canonical_state(&state);
        assert!(canonical.contains("active_context=2:ab\n"));
        assert!(canonical.contains("last_nls_intent=0:\n"));
        assert!(canonical.contains("layout_center_pct=50\n"));

        let mut shifted = state.clone();
        shifted.active_context = "a".to_string();
        shifted.last_nls_intent = "b".to_string();
        assert_ne!(canonical_state(&state), canonical_state(&shifted));
    }

    #[test]
    fn state_hash_commits_to_every_field() {
        let base = sample_state("base");
        let base_hash = state_hash_of(&base);
        let mut variants: Vec<ContinuumStateSnapshot> = Vec::new();
        let mut variant = base.clone();
        variant.active_context = "SecurityAudit".to_string();
        variants.push(variant);
        let mut variant = base.clone();
        variant.layout_center_pct = 51;
        variants.push(variant);
        let mut variant = base.clone();
        variant.active_fleet_slot = 1;
        variants.push(variant);
        let mut variant = base.clone();
        variant.active_maia_program_blake3 = "d".repeat(HASH_HEX_LEN);
        variants.push(variant);
        let mut variant = base.clone();
        variant.konektika_stage_num = 8;
        variants.push(variant);
        let mut variant = base.clone();
        variant.konektika_connections = 43;
        variants.push(variant);
        let mut variant = base.clone();
        variant.tensa_posture = "GUARDED".to_string();
        variants.push(variant);
        let mut variant = base.clone();
        variant.last_nls_intent = "different".to_string();
        variants.push(variant);
        let mut variant = base.clone();
        variant.label = "different".to_string();
        variants.push(variant);
        for variant in variants {
            assert_ne!(state_hash_of(&variant), base_hash);
        }
    }

    #[test]
    fn json_parser_decodes_unicode_escapes() {
        let parsed = parse_json_line("\"\\ud83d\\ude00\"").expect("surrogate pair");
        assert_eq!(parsed, JsonValue::Text("\u{1f600}".to_string()));
        assert!(parse_json_line("\"\\ud83d\"").is_err());
        assert!(parse_json_line("\"\\ude00\"").is_err());
    }

    #[test]
    fn json_parser_rejects_non_canonical_input() {
        assert!(parse_json_line("{} trailing").is_err());
        assert!(parse_json_line("[1]").is_err());
        assert!(parse_json_line("{\"a\":1,\"a\":2}").is_err());
        assert!(parse_json_line("01").is_err());
        assert!(parse_json_line("18446744073709551616").is_err());
        assert!(parse_json_line("{\"a\":-1}").is_err());
    }

    #[test]
    fn checkpoint_json_rejects_unknown_and_missing_fields() {
        let chain = build_chain(1);
        let line = serialize_checkpoint(&chain[0]);
        let parsed = parse_json_line(&line).expect("parse");
        let unknown = line.replace("\"seq\":1", "\"seq\":1,\"extra\":0");
        let unknown_value = parse_json_line(&unknown).expect("parse unknown");
        assert!(checkpoint_from_json(&unknown_value).is_err());
        assert!(checkpoint_from_json(&parsed).is_ok());
        let missing = line.replace("\"epoch_ms\":1000,", "");
        let missing_value = parse_json_line(&missing).expect("parse missing");
        assert!(checkpoint_from_json(&missing_value).is_err());
    }
}
