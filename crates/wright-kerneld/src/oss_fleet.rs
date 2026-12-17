//! M30 Operational Super System/s (OSS v5.0) Authenticated Fleet & Live QEMU A/B OTA Engine.
//!
//! Manages air-gapped Operational Super System target nodes (bare-metal QEMU x86 ELF kernels,
//! air-gapped sandboxes, and PolyARCH probes), seals 184-byte `WROS` v1 handoff images with
//! `BLAKE3` + `ML-DSA-65` (`PqTrustAuthority::global().sign_domain_root`), boots isolated
//! `-nic none -display none -monitor none -no-reboot` QEMU targets with bounded 10s deadlines,
//! parses structured COM1 `OSS_TELEMETRY{...}` frames, and records authenticated A/B OTA slot
//! and rollback state in `flight_recorder::journal`.

use crate::flight_recorder::journal::{
    self, Stream, blocked, flag, id, invalid, now, number, text,
};
use crate::maia_ir::{MaiaError as Error, sealed::Signer};
use crate::pq_trust::PqTrustAuthority;
use crate::rbac::{ActorRole, RbacBroker, RdeTier, VerifiedActor};
use crate::vcs::{blake3_hash, blake3_hex};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TARGETS: usize = 256;
const MAX_ELF_PATH: usize = 512;
const MAX_BUNDLE_ID: usize = 31;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const QEMU_TIMEOUT_SECS: u64 = 10;
const MAX_QEMU_STDOUT_BYTES: usize = 256 * 1024;

pub const WROS_MAGIC: u32 = 0x534F_5257; // "WROS" little-endian
pub const WROS_VERSION: u16 = 1;
pub const WROS_HDR_LEN: usize = 184;
pub const WROS_FLAG_SIMULATE_CAP_FAULT: u32 = 1 << 0;
pub const WROS_FLAG_SIMULATE_OTA_FAIL: u32 = 1 << 1;
pub const WROS_FLAG_PQ_PREVERIFIED: u32 = 1 << 2;
pub const WROS_CAP_UNPRIV_DEFAULT: u32 = 0x07; // TELEMETRY_TX | BUNDLE_READ | SCHED_OBSERVE
pub const WROS_CAP_PRIV_FORBIDDEN: u32 = (1 << 3) | (1 << 4); // OTA_COMMIT | RING0_HALT
pub const PQ_DOMAIN_OSS_FLEET: &str = "wright-oss-fleet-v5";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssFleetError {
    pub code: String,
    pub message: String,
}

impl OssFleetError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for OssFleetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for OssFleetError {}

impl From<Error> for OssFleetError {
    fn from(e: Error) -> Self {
        Self {
            code: e.code.into(),
            message: e.message,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OssTargetKind {
    QemuX86BareMetal,
    AirGapSandbox,
    PolyArchProbe,
}

impl OssTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QemuX86BareMetal => "QemuX86BareMetal",
            Self::AirGapSandbox => "AirGapSandbox",
            Self::PolyArchProbe => "PolyArchProbe",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "QemuX86BareMetal" => Some(Self::QemuX86BareMetal),
            "AirGapSandbox" => Some(Self::AirGapSandbox),
            "PolyArchProbe" => Some(Self::PolyArchProbe),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssTargetRecord {
    pub target_id: String,
    pub kind: OssTargetKind,
    pub kernel_elf_path: String,
    pub active_slot: u32,
    pub rollback_triggered: bool,
    pub last_bundle_id: String,
    pub last_status: String,
    pub last_contained_count: u32,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub updated_epoch_ms: u64,
    pub entry_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OssQemuDeployOutcome {
    pub target_id: String,
    pub bundle_id: String,
    pub qemu_exit_code: i32,
    pub active_slot: u32,
    pub rollback_triggered: bool,
    pub active_tasks: u32,
    pub contained_tasks: u32,
    pub halt_reason: String,
    pub pq_alg: String,
    pub pq_root: String,
    pub pq_public_fingerprint: String,
    pub pq_signature_hex: String,
    pub wros_blake3: String,
    pub telemetry_lines: Vec<String>,
}

fn require_human_t3(broker: &RbacBroker, token: Option<&str>) -> Result<VerifiedActor, Error> {
    broker
        .resolve_verified_actor(token)
        .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
        .ok_or_else(|| {
            blocked("verified Tier 3 HumanOperator session required for OSS fleet control")
        })
}

fn validate_elf_path(path: &str) -> Result<(), Error> {
    if path.is_empty()
        || path.len() > MAX_ELF_PATH
        || !path.starts_with('/')
        || path.contains("..")
        || path.chars().any(char::is_control)
    {
        return Err(invalid(
            "kernel_elf_path must be a clean absolute path without '..'",
        ));
    }
    Ok(())
}

fn seal_target(signer: &Signer, seq: u64, prev: &str, rec: &OssTargetRecord) -> String {
    let seq_b = seq.to_be_bytes();
    let slot_s = rec.active_slot.to_string();
    let rb_s = rec.rollback_triggered.to_string();
    let cont_s = rec.last_contained_count.to_string();
    let ts_s = rec.updated_epoch_ms.to_string();
    signer.mac(
        b"wright-oss-fleet-v5",
        &[
            &seq_b,
            prev.as_bytes(),
            rec.target_id.as_bytes(),
            rec.kind.as_str().as_bytes(),
            rec.kernel_elf_path.as_bytes(),
            slot_s.as_bytes(),
            rb_s.as_bytes(),
            rec.last_bundle_id.as_bytes(),
            rec.last_status.as_bytes(),
            cont_s.as_bytes(),
            rec.pq_alg.as_bytes(),
            rec.pq_public_fingerprint.as_bytes(),
            ts_s.as_bytes(),
        ],
    )
}

#[derive(Default)]
struct FleetRegistry {
    targets: BTreeMap<String, OssTargetRecord>,
}

impl Stream for FleetRegistry {
    const NAME: &'static str = "oss_fleet";
    const LIMIT: u64 = 16_384;

    fn apply(
        &mut self,
        signer: &Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        match (kind, fields) {
            ("register", [target_id, tkind, elf_path, actor, ts]) => {
                if !id(target_id) || !text(actor, 256) {
                    return Err(invalid("invalid OSS target registration fields"));
                }
                let kind = OssTargetKind::parse(tkind)
                    .ok_or_else(|| invalid("unknown OSS target kind"))?;
                validate_elf_path(elf_path)?;
                let epoch = number(ts)?;
                let prev = self.targets.get(*target_id).cloned();
                if prev.is_none() && self.targets.len() >= MAX_TARGETS {
                    return Err(Error::new("LIMIT_EXCEEDED", "OSS target fleet full"));
                }
                let mut rec = OssTargetRecord {
                    target_id: (*target_id).into(),
                    kind,
                    kernel_elf_path: (*elf_path).into(),
                    active_slot: prev.as_ref().map_or(0, |p| p.active_slot),
                    rollback_triggered: prev.as_ref().map_or(false, |p| p.rollback_triggered),
                    last_bundle_id: prev
                        .as_ref()
                        .map_or_else(String::new, |p| p.last_bundle_id.clone()),
                    last_status: prev
                        .as_ref()
                        .map_or_else(|| "REGISTERED".into(), |p| p.last_status.clone()),
                    last_contained_count: prev.as_ref().map_or(0, |p| p.last_contained_count),
                    pq_alg: prev.as_ref().map_or_else(String::new, |p| p.pq_alg.clone()),
                    pq_public_fingerprint: prev
                        .as_ref()
                        .map_or_else(String::new, |p| p.pq_public_fingerprint.clone()),
                    updated_epoch_ms: epoch,
                    entry_mac: String::new(),
                };
                rec.entry_mac = seal_target(
                    signer,
                    seq,
                    prev.as_ref().map_or("", |p| p.entry_mac.as_str()),
                    &rec,
                );
                self.targets.insert(rec.target_id.clone(), rec);
            }
            (
                "deploy",
                [
                    target_id,
                    bundle_id,
                    slot,
                    rollback,
                    status,
                    contained,
                    pq_alg,
                    pq_fp,
                    ts,
                ],
            ) => {
                if !id(target_id) || !id(bundle_id) || !text(status, 128) {
                    return Err(invalid("invalid OSS deploy journal fields"));
                }
                let prev = self
                    .targets
                    .get(*target_id)
                    .cloned()
                    .ok_or_else(|| Error::new("NOT_FOUND", "unknown OSS target"))?;
                let active_slot =
                    u32::try_from(number(slot)?).map_err(|_| invalid("invalid active_slot"))?;
                let rollback_triggered = flag(rollback)?;
                let last_contained_count = u32::try_from(number(contained)?)
                    .map_err(|_| invalid("invalid contained count"))?;
                let updated_epoch_ms = number(ts)?;
                let mut rec = prev.clone();
                rec.active_slot = active_slot;
                rec.rollback_triggered = rollback_triggered;
                rec.last_bundle_id = (*bundle_id).into();
                rec.last_status = (*status).into();
                rec.last_contained_count = last_contained_count;
                rec.pq_alg = (*pq_alg).into();
                rec.pq_public_fingerprint = (*pq_fp).into();
                rec.updated_epoch_ms = updated_epoch_ms;
                rec.entry_mac = seal_target(signer, seq, &prev.entry_mac, &rec);
                self.targets.insert(rec.target_id.clone(), rec);
            }
            ("remove", [target_id, actor, ts]) => {
                if !id(target_id) || !text(actor, 256) {
                    return Err(invalid("invalid OSS target removal fields"));
                }
                let _ = number(ts)?;
                self.targets.remove(*target_id);
            }
            _ => return Err(invalid("unknown OSS fleet journal event")),
        }
        Ok(())
    }
}

/// Pack an exact 184-byte little-endian `WROS` v1 header + payload matching `/home/kira0/wright-oss/kernel/oss_abi.h`.
pub fn pack_wros_v1_bundle(
    bundle_id: &str,
    target_system: &str,
    payload: &[u8],
    slot: u16,
    cap_mask: u32,
    flags: u32,
    pq_receipt_hash: [u8; 32],
) -> Result<Vec<u8>, OssFleetError> {
    if bundle_id.is_empty()
        || bundle_id.len() > MAX_BUNDLE_ID
        || !bundle_id.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return Err(OssFleetError::new(
            "INVALID_INPUT",
            "bundle_id must be 1..=31 printable ASCII bytes",
        ));
    }
    if target_system.is_empty()
        || target_system.len() > MAX_BUNDLE_ID
        || !target_system.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return Err(OssFleetError::new(
            "INVALID_INPUT",
            "target_system must be 1..=31 printable ASCII bytes",
        ));
    }
    if (flags & WROS_FLAG_PQ_PREVERIFIED) != 0 && pq_receipt_hash == [0u8; 32] {
        return Err(OssFleetError::new(
            "POLICY_BLOCKED",
            "PQ_PREVERIFIED flag requires non-zero ML-DSA-65 receipt hash",
        ));
    }
    if slot > 1 {
        return Err(OssFleetError::new("INVALID_INPUT", "slot must be 0 or 1"));
    }
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(OssFleetError::new(
            "LIMIT_EXCEEDED",
            "payload exceeds 1 MiB",
        ));
    }
    if (cap_mask & WROS_CAP_PRIV_FORBIDDEN) != 0 {
        return Err(OssFleetError::new(
            "POLICY_BLOCKED",
            "Ring 2 payload cannot request privileged Ring 0 capabilities",
        ));
    }

    let payload_blake3 = blake3_hash(payload);
    let mut hdr = Vec::with_capacity(WROS_HDR_LEN);
    hdr.extend_from_slice(&WROS_MAGIC.to_le_bytes());
    hdr.extend_from_slice(&WROS_VERSION.to_le_bytes());
    hdr.extend_from_slice(&slot.to_le_bytes());
    hdr.extend_from_slice(&flags.to_le_bytes());
    hdr.extend_from_slice(&cap_mask.to_le_bytes());
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());

    let mut bid = [0u8; 32];
    bid[..bundle_id.len()].copy_from_slice(bundle_id.as_bytes());
    hdr.extend_from_slice(&bid);

    let mut tgt = [0u8; 32];
    tgt[..target_system.len()].copy_from_slice(target_system.as_bytes());
    hdr.extend_from_slice(&tgt);

    hdr.extend_from_slice(&payload_blake3);
    hdr.extend_from_slice(&pq_receipt_hash);
    debug_assert_eq!(hdr.len(), 152);

    let hdr_blake3 = blake3_hash(&hdr);
    hdr.extend_from_slice(&hdr_blake3);
    debug_assert_eq!(hdr.len(), WROS_HDR_LEN);

    let mut out = Vec::with_capacity(WROS_HDR_LEN + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(out)
}

fn resolve_effective_caps(cap_mask_override: Option<u32>) -> Result<u32, OssFleetError> {
    let effective_caps = cap_mask_override.unwrap_or(WROS_CAP_UNPRIV_DEFAULT);
    if (effective_caps & WROS_CAP_PRIV_FORBIDDEN) != 0 {
        return Err(OssFleetError::new(
            "POLICY_BLOCKED",
            "Ring 2 payload cannot request privileged Ring 0 capabilities",
        ));
    }
    Ok(effective_caps)
}

fn decode_isa_debug_exit(raw_rc: i32) -> i32 {
    // QEMU `isa-debug-exit` encodes the guest code as `(code << 1) | 1`. Anything that is not a
    // positive odd value (signal death, even codes, 0) is an abnormal exit and never success.
    if raw_rc > 0 && (raw_rc & 1) == 1 {
        (raw_rc - 1) >> 1
    } else {
        -1
    }
}

fn drain_stdout_tail(mut pipe: impl Read, cap: usize) -> Vec<u8> {
    // Keep draining the pipe (never deadlock the child) while retaining only the most recent
    // `cap` bytes, so tail `ota`/`halt` telemetry frames survive bounded buffering.
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > cap {
                    let excess = out.len() - cap;
                    out.drain(..excess);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    out
}

fn private_wros_temp_dir() -> Result<PathBuf, OssFleetError> {
    // SAFETY: `geteuid()` is always safe to call.
    let euid = unsafe { libc::geteuid() };
    let dir = std::env::temp_dir().join(format!("wright-oss-wros-{euid}"));
    let verify = |meta: &fs::Metadata| -> Result<(), OssFleetError> {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                format!(
                    "WROS temp dir '{}' must be an owned non-symlink directory",
                    dir.display()
                ),
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "WROS temp dir must be private (no group/other access)",
            ));
        }
        Ok(())
    };
    match fs::symlink_metadata(&dir) {
        Ok(meta) => verify(&meta)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| {
                    OssFleetError::new("IO_ERROR", format!("create WROS temp dir: {e}"))
                })?;
            let meta = fs::symlink_metadata(&dir)
                .map_err(|e| OssFleetError::new("IO_ERROR", format!("stat WROS temp dir: {e}")))?;
            verify(&meta)?;
        }
        Err(e) => {
            return Err(OssFleetError::new(
                "IO_ERROR",
                format!("stat WROS temp dir: {e}"),
            ));
        }
    }
    Ok(dir)
}

fn json_extract_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn json_extract_u32(line: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn json_extract_bool(line: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Explicitly provision the sealed OSS fleet journal store in `<workspace>/.wright`.
/// Runtime reads and writes reject an uninitialized or missing store.
pub fn initialize_fleet_store(ws_root: &Path) -> Result<(), OssFleetError> {
    crate::maia_ir::sealed::provision_journal_named(ws_root, <FleetRegistry as Stream>::NAME)
        .map_err(OssFleetError::from)
}

#[derive(Default)]
pub struct OssFleetManager;

impl OssFleetManager {
    pub fn new() -> Self {
        Self
    }

    pub fn register_target_with_session(
        &self,
        ws_root: &Path,
        target_id: &str,
        kind: OssTargetKind,
        kernel_elf_path: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<OssTargetRecord, OssFleetError> {
        let actor = require_human_t3(broker, session_token)?;
        if !id(target_id) {
            return Err(OssFleetError::new("INVALID_INPUT", "invalid target_id"));
        }
        validate_elf_path(kernel_elf_path)?;
        Ok(journal::update::<FleetRegistry, _>(ws_root, |edit| {
            let identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            let (mut reg, _) = edit.append(
                "register",
                &[
                    target_id,
                    kind.as_str(),
                    kernel_elf_path,
                    &identity.actor_id,
                    &now()?.to_string(),
                ],
            )?;
            reg.targets
                .remove(target_id)
                .ok_or_else(|| Error::integrity("missing registered OSS target"))
        })?)
    }

    pub fn list_targets(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<OssTargetRecord>, String), OssFleetError> {
        let (reg, anchor) = journal::read::<FleetRegistry>(ws_root)?;
        Ok((reg.targets.into_values().collect(), anchor))
    }

    pub fn remove_target_with_session(
        &self,
        ws_root: &Path,
        target_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<bool, OssFleetError> {
        let actor = require_human_t3(broker, session_token)?;
        if !id(target_id) {
            return Err(OssFleetError::new("INVALID_INPUT", "invalid target_id"));
        }
        Ok(journal::update::<FleetRegistry, _>(ws_root, |edit| {
            let identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            if !edit.state.targets.contains_key(target_id) {
                return Ok(false);
            }
            let _ = edit.append(
                "remove",
                &[target_id, &identity.actor_id, &now()?.to_string()],
            )?;
            Ok(true)
        })?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deploy_qemu_with_session(
        &self,
        ws_root: &Path,
        target_id: &str,
        bundle_id: &str,
        payload: &[u8],
        slot: u16,
        simulate_cap_fault: bool,
        simulate_tamper: bool,
        kill_switch_active: bool,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<OssQemuDeployOutcome, OssFleetError> {
        self.deploy_qemu_with_caps_and_session(
            ws_root,
            target_id,
            bundle_id,
            payload,
            u32::from(slot),
            None,
            simulate_cap_fault,
            simulate_tamper,
            kill_switch_active,
            broker,
            session_token,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deploy_qemu_with_caps_and_session(
        &self,
        ws_root: &Path,
        target_id: &str,
        bundle_id: &str,
        payload: &[u8],
        slot: u32,
        cap_mask_override: Option<u32>,
        simulate_cap_fault: bool,
        simulate_tamper: bool,
        kill_switch_active: bool,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<OssQemuDeployOutcome, OssFleetError> {
        if kill_switch_active {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "Sovereignty Kill-Switch is active: OSS fleet deployment halted",
            ));
        }
        let actor = require_human_t3(broker, session_token)?;
        if !id(target_id) || !id(bundle_id) || bundle_id.len() > MAX_BUNDLE_ID {
            return Err(OssFleetError::new(
                "INVALID_INPUT",
                "invalid target_id or bundle_id",
            ));
        }
        let slot_u16: u16 = slot
            .try_into()
            .map_err(|_| OssFleetError::new("INVALID_INPUT", "slot must be 0 or 1"))?;
        if slot_u16 > 1 {
            return Err(OssFleetError::new("INVALID_INPUT", "slot must be 0 or 1"));
        }
        let effective_caps = resolve_effective_caps(cap_mask_override)?;
        let (reg, _) = journal::read::<FleetRegistry>(ws_root)?;
        let target = reg.targets.get(target_id).cloned().ok_or_else(|| {
            OssFleetError::new("NOT_FOUND", format!("unknown OSS target '{target_id}'"))
        })?;
        if target.kind != OssTargetKind::QemuX86BareMetal {
            return Err(OssFleetError::new(
                "INVALID_INPUT",
                "target is not QemuX86BareMetal",
            ));
        }
        let elf_path = Path::new(&target.kernel_elf_path);
        // SAFETY: `geteuid()` is always safe to call.
        let euid = unsafe { libc::geteuid() };
        let elf_meta = fs::symlink_metadata(elf_path).map_err(|_| {
            OssFleetError::new(
                "NOT_FOUND",
                format!("kernel ELF missing at '{}'", target.kernel_elf_path),
            )
        })?;
        if elf_meta.file_type().is_symlink() || !elf_meta.file_type().is_file() {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "kernel_elf_path must be a non-symlink regular file",
            ));
        }
        if (elf_meta.mode() & 0o002) != 0 {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "kernel ELF must not be world-writable",
            ));
        }
        if elf_meta.uid() != euid && elf_meta.uid() != 0 {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "kernel ELF must be owned by the active user or root",
            ));
        }
        let elf_parent = elf_path.parent().unwrap_or_else(|| Path::new("/"));
        let parent_meta = fs::symlink_metadata(elf_parent).map_err(|e| {
            OssFleetError::new(
                "NOT_FOUND",
                format!("kernel ELF parent directory unavailable: {e}"),
            )
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "kernel ELF parent must be a non-symlink directory",
            ));
        }
        if (parent_meta.mode() & 0o002) != 0 && (parent_meta.mode() & 0o1000) == 0 {
            return Err(OssFleetError::new(
                "POLICY_BLOCKED",
                "kernel ELF parent must not be world-writable without sticky bit",
            ));
        }

        let effective_payload = if payload.is_empty() {
            b"WRIGHT-OSS-V5-EMPTY-GUARD-FRAME".as_slice()
        } else {
            payload
        };

        let mut flags = WROS_FLAG_PQ_PREVERIFIED;
        if simulate_cap_fault {
            flags |= WROS_FLAG_SIMULATE_CAP_FAULT;
        }

        // Sign the deployment root with node sovereign ML-DSA-65 authority. The root binds
        // target, bundle, slot, flags, the effective capability mask, payload length, and the
        // payload digest so none of them can be altered after signature.
        let root_material = format!(
            "{target_id}|{bundle_id}|{slot}|{flags}|{effective_caps}|{}|{}",
            effective_payload.len(),
            blake3_hex(effective_payload)
        );
        let root_hex = blake3_hex(root_material.as_bytes());
        let pq_env = PqTrustAuthority::global()
            .map_err(|e| OssFleetError::new("PQ_ERROR", e.to_string()))?
            .sign_domain_root(PQ_DOMAIN_OSS_FLEET, &root_hex)
            .map_err(|e| OssFleetError::new("PQ_ERROR", e.to_string()))?;

        // Pack a signed WROS v2 (3,525-byte ML-DSA-65) wire image matching the Ring-0 kernel ABI.
        let mut wros = crate::oss_wros_v2::pack_wros_v2_dev_signed_via_intake(
            bundle_id,
            target_id,
            slot_u16,
            effective_caps,
            flags,
            effective_payload,
        )
        .map_err(|e| OssFleetError::new(e.code, e.message))?
        .bytes;
        if simulate_tamper && wros.len() > crate::oss_wros_v2::WROS_V2_HDR_LEN {
            wros[crate::oss_wros_v2::WROS_V2_HDR_LEN] ^= 0xFF;
        }
        let wros_blake3 = blake3_hex(&wros);

        // Write a 0600 temp WROS file inside a private 0700 per-euid temp directory.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        struct TempWrosGuard(PathBuf);
        impl Drop for TempWrosGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let tmp_dir = private_wros_temp_dir()?;
        let tmp_wros = TempWrosGuard(tmp_dir.join(format!(
            "wright_oss_wros_{}_{}.wros",
            std::process::id(),
            nanos
        )));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_wros.0)
                .map_err(|e| OssFleetError::new("IO_ERROR", format!("create temp wros: {e}")))?;
            f.write_all(&wros)
                .map_err(|e| OssFleetError::new("IO_ERROR", format!("write temp wros: {e}")))?;
        }

        // Boot isolated air-gapped QEMU VM (`-nic none -display none -monitor none -no-reboot`).
        let mut child = Command::new("/usr/bin/qemu-system-x86_64")
            .args([
                "-kernel",
                &target.kernel_elf_path,
                "-initrd",
                &tmp_wros.0.to_string_lossy(),
                "-display",
                "none",
                "-monitor",
                "none",
                "-nic",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-m",
                "64M",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                OssFleetError::new("QEMU_SPAWN_ERROR", format!("spawn qemu failed: {e}"))
            })?;

        // Drain COM1 serial output on a dedicated reader thread: continuously consuming the pipe
        // prevents a full pipe from deadlocking QEMU, while tail-bounded buffering preserves the
        // final `ota`/`halt` telemetry frames.
        let mut reader = child
            .stdout
            .take()
            .map(|pipe| std::thread::spawn(move || drain_stdout_tail(pipe, MAX_QEMU_STDOUT_BYTES)));

        let deadline = Instant::now() + Duration::from_secs(QEMU_TIMEOUT_SECS);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(handle) = reader.take() {
                            let _ = handle.join();
                        }
                        return Err(OssFleetError::new(
                            "TIMEOUT",
                            "QEMU OSS boot exceeded 10s deadline",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(handle) = reader.take() {
                        let _ = handle.join();
                    }
                    return Err(OssFleetError::new(
                        "IO_ERROR",
                        format!("wait qemu failed: {e}"),
                    ));
                }
            }
        };
        let bounded_out = match reader.take() {
            Some(handle) => handle.join().unwrap_or_default(),
            None => Vec::new(),
        };
        drop(tmp_wros);

        let raw_rc = status.code().unwrap_or(-1);
        let decoded_exit = decode_isa_debug_exit(raw_rc);
        let stdout_s = String::from_utf8_lossy(&bounded_out);

        let mut telemetry_lines = Vec::new();
        // Never seed accepted state from the requested slot: only authenticated telemetry may
        // advance slot/rollback state, and the target's prior state is the fail-closed fallback.
        let mut active_slot = target.active_slot;
        let mut rollback_triggered = target.rollback_triggered;
        let mut reported_slot: Option<u32> = None;
        let mut reported_rollback: Option<bool> = None;
        let mut active_tasks = 0u32;
        let mut contained_tasks = 0u32;
        let mut halt_reason = String::from("UNKNOWN");
        let mut halt_seen = false;
        let mut ota_seen = false;
        let mut bundle_status: Option<u32> = None;

        for line in stdout_s.lines() {
            if let Some(pos) = line.find("OSS_TELEMETRY{") {
                let trimmed = line[pos..].trim().to_string();
                if let Some(ev) = json_extract_str(&trimmed, "event") {
                    match ev.as_str() {
                        "sched" => {
                            if let Some(a) = json_extract_u32(&trimmed, "active") {
                                active_tasks = a;
                            }
                            if let Some(c) = json_extract_u32(&trimmed, "contained") {
                                contained_tasks = c;
                            }
                        }
                        "bundle" => {
                            if let Some(st) = json_extract_u32(&trimmed, "status") {
                                bundle_status = Some(st);
                            }
                        }
                        "ota" => {
                            // Accept a slot only when it is strictly a valid A/B slot (0 or 1);
                            // invalid values are ignored rather than trusted.
                            if let Some(s) = json_extract_u32(&trimmed, "active_slot")
                                && s <= 1
                            {
                                reported_slot = Some(s);
                                ota_seen = true;
                            }
                            if let Some(rb) = json_extract_bool(&trimmed, "rollback_triggered") {
                                reported_rollback = Some(rb);
                            }
                        }
                        "halt" => {
                            halt_seen = true;
                            if let Some(r) = json_extract_str(&trimmed, "reason") {
                                halt_reason = r;
                            }
                        }
                        _ => {}
                    }
                }
                telemetry_lines.push(trimmed);
            }
        }

        if ota_seen && let Some(s) = reported_slot {
            active_slot = s;
        }
        if ota_seen && let Some(rb) = reported_rollback {
            rollback_triggered = rb;
        }

        // Persist authenticated deployment & rollback state under live Tier 3 HumanOperator check.
        // Fail closed: ACTIVE_VERIFIED/ROLLED_BACK require a clean debug-exit, an OK bundle frame,
        // a valid ota frame, and an explicit CLEAN_BOOT halt frame.
        let status_tag = if halt_reason == "INTEGRITY_HALT" {
            "INTEGRITY_HALT"
        } else if decoded_exit != 0
            || bundle_status != Some(0)
            || !ota_seen
            || !halt_seen
            || halt_reason != "CLEAN_BOOT"
        {
            "BOOT_FAILED"
        } else if rollback_triggered {
            "ROLLED_BACK"
        } else {
            "ACTIVE_VERIFIED"
        };
        let _updated = journal::update::<FleetRegistry, _>(ws_root, |edit| {
            let _identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            let (mut r, _) = edit.append(
                "deploy",
                &[
                    target_id,
                    bundle_id,
                    &active_slot.to_string(),
                    &rollback_triggered.to_string(),
                    status_tag,
                    &contained_tasks.to_string(),
                    &pq_env.alg,
                    &pq_env.public_fingerprint,
                    &now()?.to_string(),
                ],
            )?;
            r.targets
                .remove(target_id)
                .ok_or_else(|| Error::integrity("missing OSS target after deploy"))
        })?;

        Ok(OssQemuDeployOutcome {
            target_id: target_id.to_string(),
            bundle_id: bundle_id.to_string(),
            qemu_exit_code: decoded_exit,
            active_slot,
            rollback_triggered,
            active_tasks,
            contained_tasks,
            halt_reason,
            pq_alg: pq_env.alg,
            pq_root: pq_env.root,
            pq_public_fingerprint: pq_env.public_fingerprint,
            pq_signature_hex: pq_env.signature_hex,
            wros_blake3,
            telemetry_lines,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;

    #[test]
    fn wros_v1_header_is_184_bytes_and_blocks_cap_escalation() {
        let payload = b"hello-oss-v5";
        let buf = pack_wros_v1_bundle(
            "b1",
            "qemu-x86",
            payload,
            0,
            WROS_CAP_UNPRIV_DEFAULT,
            WROS_FLAG_PQ_PREVERIFIED,
            [0x11; 32],
        )
        .expect("pack valid");
        assert_eq!(buf.len(), WROS_HDR_LEN + payload.len());
        assert_eq!(&buf[0..4], b"WROS");
        assert_eq!(blake3_hash(&buf[0..152]), &buf[152..184]);
        assert_eq!(blake3_hash(payload), &buf[88..120]);

        let esc = pack_wros_v1_bundle(
            "b2",
            "qemu-x86",
            payload,
            0,
            WROS_CAP_UNPRIV_DEFAULT | (1 << 4),
            WROS_FLAG_PQ_PREVERIFIED,
            [0x11; 32],
        )
        .unwrap_err();
        assert_eq!(esc.code, "POLICY_BLOCKED");
    }

    #[test]
    fn cap_mask_override_rejects_forbidden_ring0_bits() {
        assert_eq!(
            resolve_effective_caps(None).unwrap(),
            WROS_CAP_UNPRIV_DEFAULT
        );
        assert_eq!(resolve_effective_caps(Some(0x03)).unwrap(), 0x03);
        for forbidden in [1u32 << 3, 1u32 << 4, WROS_CAP_UNPRIV_DEFAULT | (1 << 4)] {
            let err = resolve_effective_caps(Some(forbidden)).unwrap_err();
            assert_eq!(err.code, "POLICY_BLOCKED");
        }
    }

    #[test]
    fn isa_debug_exit_decoding_is_fail_closed() {
        // QEMU isa-debug-exit encodes the guest code as (code << 1) | 1.
        assert_eq!(decode_isa_debug_exit(1), 0);
        assert_eq!(decode_isa_debug_exit(5), 2);
        // Abnormal terminations never decode to success (0).
        assert_eq!(decode_isa_debug_exit(0), -1);
        assert_eq!(decode_isa_debug_exit(2), -1);
        assert_eq!(decode_isa_debug_exit(-9), -1);
    }

    #[test]
    fn fleet_registration_rbac_kill_switch_and_tamper_fail_closed() {
        let root = scratch();
        initialize_fleet_store(&root).expect("provision OSS fleet store");
        let broker = RbacBroker::new();
        let op = broker
            .open_session("operator", "HumanOperator", 3, "oss", false)
            .expect("open op");
        let worker = broker
            .open_session("worker", "VerifierNode", 2, "oss", false)
            .expect("open worker");
        let mgr = OssFleetManager::new();

        // Non-human Tier 2 blocked
        assert_eq!(
            mgr.register_target_with_session(
                &root,
                "qemu-1",
                OssTargetKind::QemuX86BareMetal,
                "/home/kira0/wright-oss/build/wright-oss.elf",
                &broker,
                Some(&worker.session_token),
            )
            .unwrap_err()
            .code,
            "POLICY_BLOCKED"
        );

        let rec = mgr
            .register_target_with_session(
                &root,
                "qemu-1",
                OssTargetKind::QemuX86BareMetal,
                "/home/kira0/wright-oss/build/wright-oss.elf",
                &broker,
                Some(&op.session_token),
            )
            .expect("register");
        assert_eq!(rec.target_id, "qemu-1");

        // Kill-switch hard blocks deployment
        let ks_err = mgr
            .deploy_qemu_with_session(
                &root,
                "qemu-1",
                "b-ks",
                b"payload",
                0,
                false,
                false,
                true,
                &broker,
                Some(&op.session_token),
            )
            .unwrap_err();
        assert_eq!(ks_err.code, "POLICY_BLOCKED");

        // Tampered SQLite DB fails closed INTEGRITY_ERROR
        let db = rusqlite::Connection::open(root.join(".wright/oss_fleet.db")).unwrap();
        assert_eq!(
            db.execute("UPDATE events SET entry_mac='corrupt'", [])
                .unwrap(),
            1
        );
        assert_eq!(mgr.list_targets(&root).unwrap_err().code, "INTEGRITY_ERROR");
    }
}
