//! M28 compliance proofs. Rule additions, operator decisions and certificates
//! are ordered by the same exclusive transaction. Replay evaluates the exact
//! rule set and sovereignty state that existed at issuance.
//!
//! Ring 0: use `MdePolicyManager::for_session(&shared.rbac, session_token)`
//! for switch mutations. An actor name by itself grants no authority.

use crate::flight_recorder::journal::{self, Stream, blocked, flag, id, invalid, now, number, text};
use crate::maia_ir::{MaiaError as Error, sealed::{self, Signer}};
use crate::modalities::DomainModality;
use crate::rbac::{ActorRole, RbacBroker, RdeTier};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

journal::engine_error!(MdePolicyError);

/// Erase-evident tombstone kept outside `.wright/mde_policy.*` so moving or
/// deleting the policy journal cannot silently reset an armed kill-switch.
/// It is bound to the persistent provisioning marker and exact policy state MAC.
const SOVEREIGNTY_LATCH_FILE: &str = ".wright-sovereignty.latch";
const SOVEREIGNTY_LATCH_MAGIC: &str = "wright-sovereignty-latch-v2";
/// Explicit provisioning marker kept outside `.wright` so deleting the sealed
/// store cannot turn an initialized workspace back into empty genesis state.
const POLICY_INIT_MARKER_FILE: &str = ".wright-mde-policy.initialized";
const POLICY_INIT_MARKER_MAGIC: &str = "wright-mde-policy-init-v1";
const PRIVATE_AUX_MAX_BYTES: u64 = 256;
static LATCH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
std::thread_local! {
    static INJECT_LATCH_WRITE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static INJECT_LATCH_CLEAR_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SovereigntyLatch {
    state_mac: String,
    marker_anchor: String,
}

fn latch_path(root: &Path) -> PathBuf {
    root.join(SOVEREIGNTY_LATCH_FILE)
}

fn safe_aux_meta(meta: &fs::Metadata) -> bool {
    // SAFETY: geteuid takes no arguments and has no failure mode.
    let euid = unsafe { libc::geteuid() };
    !meta.file_type().is_symlink()
        && meta.is_file()
        && meta.uid() == euid
        && meta.nlink() == 1
        && meta.mode() & 0o7777 == 0o600
        && meta.len() <= PRIVATE_AUX_MAX_BYTES
}

fn read_aux_file(ws_root: &Path, file_name: &str) -> Result<Option<String>, Error> {
    let root = fs::canonicalize(ws_root)
        .map_err(|e| Error::integrity(format!("invalid workspace root for {file_name}: {e}")))?;
    let path = root.join(file_name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::integrity(format!("{file_name} unreadable: {e}"))),
    };
    if !safe_aux_meta(&meta) {
        return Err(Error::integrity(format!("unsafe {file_name} file")));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| Error::integrity(format!("cannot open {file_name}")))?;
    let fd_meta = file
        .metadata()
        .map_err(|_| Error::integrity(format!("cannot stat {file_name}")))?;
    let euid = unsafe { libc::geteuid() };
    if !fd_meta.is_file()
        || fd_meta.uid() != euid
        || fd_meta.nlink() != 1
        || fd_meta.mode() & 0o7777 != 0o600
        || fd_meta.len() > PRIVATE_AUX_MAX_BYTES
        || (fd_meta.dev(), fd_meta.ino()) != (meta.dev(), meta.ino())
    {
        return Err(Error::integrity(format!(
            "{file_name} changed during verification"
        )));
    }
    let mut text = String::new();
    file.take(PRIVATE_AUX_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| Error::integrity(format!("{file_name} is not readable UTF-8")))?;
    if text.len() as u64 > PRIVATE_AUX_MAX_BYTES {
        return Err(Error::integrity(format!("{file_name} is oversized")));
    }
    Ok(Some(text))
}

fn write_aux_file(ws_root: &Path, file_name: &str, text: &str) -> Result<(), Error> {
    let root = fs::canonicalize(ws_root)
        .map_err(|e| Error::integrity(format!("invalid workspace root for {file_name}: {e}")))?;
    let path = root.join(file_name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !safe_aux_meta(&meta) => {
            return Err(Error::integrity(format!(
                "unsafe existing {file_name} path"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(Error::integrity(format!("{file_name} unreadable: {e}"))),
    }
    let mut last_err = None;
    for _ in 0..8 {
        let nonce = LATCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = root.join(format!(
            ".wright-aux.tmp.{}.{}",
            std::process::id(),
            nonce
        ));
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(Error::integrity(format!(
                    "cannot create {file_name} temp file: {e}"
                )));
            }
        };
        let write_res = (|| -> std::io::Result<()> {
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            fs::rename(&tmp, &path)?;
            let dir = fs::File::open(&root)?;
            dir.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(Error::integrity(format!(
                "cannot persist {file_name}: {e}"
            )));
        }
        return Ok(());
    }
    Err(Error::integrity(format!(
        "cannot allocate {file_name} temp file: {:?}",
        last_err
    )))
}

fn read_init_marker(ws_root: &Path) -> Result<Option<String>, Error> {
    let Some(text) = read_aux_file(ws_root, POLICY_INIT_MARKER_FILE)? else {
        return Ok(None);
    };
    let mut lines = text.lines();
    if lines.next() != Some(POLICY_INIT_MARKER_MAGIC) {
        return Err(Error::integrity(
            "malformed mde policy initialization marker",
        ));
    }
    let Some(anchor) = lines.next().filter(|anchor| journal::digest(*anchor)) else {
        return Err(Error::integrity(
            "malformed mde policy initialization marker",
        ));
    };
    if lines.next().is_some() {
        return Err(Error::integrity(
            "malformed mde policy initialization marker",
        ));
    }
    Ok(Some(anchor.to_owned()))
}

fn parse_latch(text: &str) -> Option<SovereigntyLatch> {
    let mut lines = text.lines();
    if lines.next() != Some(SOVEREIGNTY_LATCH_MAGIC) {
        return None;
    }
    let state_mac = lines.next()?;
    let marker_anchor = lines.next()?;
    if !journal::digest(state_mac)
        || !journal::digest(marker_anchor)
        || lines.next().is_some()
    {
        return None;
    }
    Some(SovereigntyLatch {
        state_mac: state_mac.to_owned(),
        marker_anchor: marker_anchor.to_owned(),
    })
}

fn read_latch(ws_root: &Path) -> Result<Option<SovereigntyLatch>, Error> {
    let Some(text) = read_aux_file(ws_root, SOVEREIGNTY_LATCH_FILE)? else {
        return Ok(None);
    };
    parse_latch(&text)
        .map(Some)
        .ok_or_else(|| Error::integrity("malformed sovereignty kill-switch latch"))
}

fn write_latch(
    ws_root: &Path,
    state: &SovereigntyState,
    marker_anchor: &str,
) -> Result<(), Error> {
    if !journal::digest(&state.state_mac) || !journal::digest(marker_anchor) {
        return Err(Error::integrity(
            "cannot persist latch with invalid sovereignty MAC or binding",
        ));
    }
    let root = fs::canonicalize(ws_root)
        .map_err(|e| Error::integrity(format!("invalid workspace root for kill-switch latch: {e}")))?;
    let marker = read_init_marker(&root)?
        .ok_or_else(|| Error::integrity("cannot persist latch without initialization marker"))?;
    if !sealed::matches_mac(&marker, marker_anchor) {
        return Err(Error::integrity(
            "kill-switch latch does not match initialization marker",
        ));
    }
    #[cfg(test)]
    if INJECT_LATCH_WRITE_FAILURE.with(|flag| flag.replace(false)) {
        return Err(Error::integrity(
            "injected kill-switch latch write failure",
        ));
    }
    let text = format!(
        "{SOVEREIGNTY_LATCH_MAGIC}\n{}\n{}\n",
        state.state_mac, marker_anchor
    );
    write_aux_file(&root, SOVEREIGNTY_LATCH_FILE, &text)
}

fn clear_latch(ws_root: &Path) -> Result<(), Error> {
    let root = fs::canonicalize(ws_root)
        .map_err(|e| Error::integrity(format!("invalid workspace root for kill-switch latch: {e}")))?;
    #[cfg(test)]
    if INJECT_LATCH_CLEAR_FAILURE.with(|flag| flag.replace(false)) {
        return Err(Error::integrity(
            "injected kill-switch latch clear failure",
        ));
    }
    let path = latch_path(&root);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !safe_aux_meta(&meta) {
                return Err(Error::integrity(
                    "unsafe sovereignty kill-switch latch path on disarm",
                ));
            }
            fs::remove_file(&path)
                .map_err(|e| Error::integrity(format!("cannot clear kill-switch latch: {e}")))?;
            let dir = fs::File::open(&root)
                .map_err(|e| Error::integrity(format!("cannot open workspace root: {e}")))?;
            dir.sync_all()
                .map_err(|e| Error::integrity(format!("cannot sync workspace root: {e}")))?;
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::integrity(format!("kill-switch latch unreadable: {e}"))),
    }
}

fn store_artifacts_exist(root: &Path) -> Result<bool, MdePolicyError> {
    let wright = root.join(".wright");
    for name in [
        "mde_policy.db",
        "mde_policy.anchor",
        "mde_policy.lock",
        "mde_policy.initialized",
    ] {
        match fs::symlink_metadata(wright.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::integrity(format!(
                    "cannot inspect mde policy store: {e}"
                ))
                .into());
            }
        }
    }
    Ok(false)
}

fn require_store_present(root: &Path) -> Result<(), Error> {
    let wright = root.join(".wright");
    for name in [
        "mde_policy.db",
        "mde_policy.anchor",
        "mde_policy.lock",
        "mde_policy.initialized",
    ] {
        match fs::symlink_metadata(wright.join(name)) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(Error::integrity(
                    "initialized mde policy store is missing its sealed database, anchor, lock or journal marker",
                ));
            }
            Err(e) => {
                return Err(Error::integrity(format!(
                    "cannot inspect mde policy store: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn initialize_policy_store_impl(ws_root: &Path) -> Result<(), MdePolicyError> {
    let root = fs::canonicalize(ws_root)
        .map_err(|e| Error::integrity(format!("invalid workspace root: {e}")))?;
    if read_init_marker(&root)?.is_some() {
        require_store_present(&root)?;
        let _ = journal::read::<Policy>(&root)?;
        return Ok(());
    }
    if store_artifacts_exist(&root)? {
        return Err(Error::integrity(
            "refusing to adopt uninitialized mde policy store without provisioning marker",
        )
        .into());
    }
    sealed::provision_journal_named(&root, <Policy as Stream>::NAME)?;
    journal::update::<Policy, _>(&root, |_| Ok(()))?;
    let (_policy, anchor) = journal::read::<Policy>(&root)?;
    let text = format!("{POLICY_INIT_MARKER_MAGIC}\n{anchor}\n");
    write_aux_file(&root, POLICY_INIT_MARKER_FILE, &text)?;
    Ok(())
}

/// Explicit provisioning for a brand-new workspace policy store. Runtime reads
/// and mutations never create genesis state for an uninitialized workspace.
pub fn initialize_policy_store(ws_root: &Path) -> Result<(), MdePolicyError> {
    initialize_policy_store_impl(ws_root)
}

#[derive(Clone, Debug, PartialEq)]
pub struct CompliancePolicyRule {
    pub rule_id: String,
    pub framework: String,
    pub domain_modality: String,
    pub requirement: String,
    pub severity: String,
    pub requires_human_signoff: bool,
    pub requires_airgap: bool,
    pub max_unresolved_maia: usize,
    pub min_resilience_score: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ComplianceEvaluationInput {
    pub subject_id: String,
    pub modality: String,
    pub airgap_active: bool,
    pub human_signoff_present: bool,
    pub unresolved_maia_violations: usize,
    pub twin_resilience_score: f64,
    pub federated_quorum_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComplianceCertificate {
    pub cert_id: String,
    pub subject_id: String,
    pub framework: String,
    pub passed: bool,
    pub failed_rules: Vec<String>,
    pub sovereignty_kill_switch_tripped: bool,
    pub issued_epoch_ms: u64,
    pub certificate_mac: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SovereigntyState {
    pub kill_switch_active: bool,
    pub tripped_by: String,
    pub reason: String,
    pub epoch_ms: u64,
    pub state_mac: String,
}

#[derive(Default)]
struct Policy {
    rules: BTreeMap<String, CompliancePolicyRule>,
    rule_head: String,
    switch: SovereigntyState,
    /// Authenticated armed switch state MACs observed in this journal chain.
    /// Used to verify that a daemon-local armed latch belongs to this store
    /// before allowing a verified disarm to clear it.
    armed_switch_macs: Vec<String>,
    cert_ids: BTreeSet<String>,
    certificates: Vec<ComplianceCertificate>,
}

fn modality(s: &str) -> Result<&'static str, Error> {
    DomainModality::parse(s).map(DomainModality::as_str)
        .ok_or_else(|| invalid("unknown domain modality"))
}

fn score(bits: &str) -> Result<f64, Error> {
    let value = f64::from_bits(number(bits)?);
    if !(0.0..=100.0).contains(&value) {
        return Err(invalid("resilience must be a finite percentage"));
    }
    Ok(value)
}

fn count(s: &str) -> Result<usize, Error> {
    usize::try_from(number(s)?).map_err(|_| invalid("invalid violation count"))
}

fn framed(fields: &[&str]) -> Vec<u8> {
    sealed::frame(&fields.iter().map(|s| s.as_bytes()).collect::<Vec<_>>())
}

impl Policy {
    fn register(&mut self, signer: &Signer, fields: &[&str]) -> Result<(), Error> {
        let &[key, framework, domain, requirement, severity, human, airgap, max, min] = fields else {
            return Err(invalid("malformed rule"));
        };
        if !id(key) || !text(framework, 96) || !text(requirement, 1024) || !text(severity, 32)
            || self.rules.len() >= 256 {
            return Err(invalid("invalid or oversized policy"));
        }
        if self.rules.contains_key(key) {
            return Err(blocked("cannot replace an existing rule"));
        }
        let rule = CompliancePolicyRule {
            rule_id:key.into(), framework:framework.into(),
            domain_modality:if domain == "*" { "*".into() } else { modality(domain)?.into() },
            requirement:requirement.into(), severity:severity.into(),
            requires_human_signoff:flag(human)?, requires_airgap:flag(airgap)?,
            max_unresolved_maia:count(max)?, min_resilience_score:score(min)?,
        };
        self.rule_head = signer.mac(b"wright-policy-rules-v1", &[self.rule_head.as_bytes(), &framed(fields)]);
        self.rules.insert(key.into(), rule);
        Ok(())
    }

    fn certify(&mut self, signer:&Signer, fields:&[&str]) -> Result<(),Error> {
        let &[key, framework, subject, domain, gap, human, violations, resilience, quorum, epoch] = fields else {
            return Err(invalid("malformed evaluation"));
        };
        if !id(key) || !id(subject) || !text(framework,96) {
            return Err(invalid("invalid certificate identity"));
        }
        if !self.cert_ids.insert(key.into()) {
            return Err(blocked("certificate ID already issued"));
        }
        let domain = modality(domain)?;
        let gap = flag(gap)?;
        let human = flag(human)?;
        let violations = count(violations)?;
        let resilience = score(resilience)?;
        let mut failures = Vec::new();
        let mut matched = false;
        for rule in self.rules.values().filter(|r| r.framework == framework
            && (r.domain_modality == "*" || r.domain_modality == domain)) {
            matched = true;
            if (rule.requires_human_signoff && !human) || (rule.requires_airgap && !gap)
                || violations > rule.max_unresolved_maia || resilience < rule.min_resilience_score {
                failures.push(rule.rule_id.clone());
            }
        }
        // Reserved names cannot collide with registered rule IDs. An empty
        // framework or an unverified quorum cannot generate a positive proof.
        if !matched { failures.push("@no-applicable-rule".into()); }
        if !flag(quorum)? { failures.push("@federated-quorum".into()); }
        let tripped = self.switch.kill_switch_active;
        let passed = !tripped && failures.is_empty();
        let failed = sealed::frame(&failures.iter().map(|s| s.as_bytes()).collect::<Vec<_>>());
        let certificate_mac = signer.mac(b"wright-compliance-certificate-v1", &[
            self.rule_head.as_bytes(), self.switch.state_mac.as_bytes(), &framed(fields),
            &[u8::from(passed)], &[u8::from(tripped)], &failed,
        ]);
        self.certificates.push(ComplianceCertificate {
            cert_id:key.into(),subject_id:subject.into(),framework:framework.into(),passed,
            failed_rules:failures,sovereignty_kill_switch_tripped:tripped,
            issued_epoch_ms:number(epoch)?,certificate_mac,
        });
        Ok(())
    }
}

impl Stream for Policy {
    const NAME: &'static str = "mde_policy";
    const LIMIT: u64 = 4096;

    fn apply(&mut self, signer:&Signer, seq:u64, kind:&str, fields:&[&str]) -> Result<(),Error> {
        // Leave capacity for a human halt even at the ordinary event limit.
        if seq == Self::LIMIT && !(kind == "switch" && fields.first() == Some(&"true")) {
            return Err(Error::new("LIMIT_EXCEEDED","final policy slot reserved for emergency halt"));
        }
        match kind {
            "rule" => self.register(signer, fields),
            "evaluate" => self.certify(signer, fields),
            "switch" => {
                let &[active, actor, authority, fingerprint, reason, time] = fields else {
                    return Err(invalid("malformed sovereignty event"));
                };
                if !text(actor,128) || !id(authority) || !journal::digest(fingerprint) || !text(reason,512) {
                    return Err(invalid("invalid sovereignty audit fields"));
                }
                let kill_switch_active = flag(active)?;
                let epoch_ms = number(time)?;
                let state_mac = signer.mac(b"wright-sovereignty-v1", &[
                    self.switch.state_mac.as_bytes(), &seq.to_be_bytes(), &framed(fields),
                ]);
                self.switch = SovereigntyState {
                    kill_switch_active, tripped_by:actor.into(), reason:reason.into(),
                    epoch_ms, state_mac:state_mac.clone(),
                };
                if kill_switch_active {
                    self.armed_switch_macs.push(state_mac);
                }
                Ok(())
            }
            _ => Err(invalid("unknown policy event")),
        }
    }
}

#[derive(Default)]
pub struct MdePolicyManager {
    operator: Option<(Weak<RbacBroker>, String, String)>,
    /// Canonical workspace roots observed armed during this daemon lifetime.
    armed_latches: Mutex<HashMap<PathBuf, SovereigntyState>>,
}

impl MdePolicyManager {
    pub fn new() -> Self { Self::default() }

    pub fn has_armed_latch(&self) -> bool {
        !self.lock_latches().is_empty()
    }

    fn lock_latches(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, SovereigntyState>> {
        self.armed_latches.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_policy(
        &self,
        ws_root: &Path,
    ) -> Result<(Policy, String, String), MdePolicyError> {
        let key = fs::canonicalize(ws_root)
            .map_err(|e| Error::integrity(format!("invalid workspace root: {e}")))?;
        let marker_anchor = read_init_marker(&key)?.ok_or_else(|| {
            Error::integrity("mde policy store is not initialized or its provisioning marker is missing")
        })?;
        require_store_present(&key)?;
        let (policy, anchor) = journal::read::<Policy>(&key)?;
        let latch = read_latch(&key)?;
        let switch_recorded = !policy.switch.tripped_by.is_empty()
            || !policy.switch.reason.is_empty()
            || policy.switch.epoch_ms != 0;
        match &latch {
            Some(latch) => {
                if !switch_recorded {
                    return Err(Error::integrity(
                        "sovereignty kill-switch latch present but policy store is missing or reset",
                    )
                    .into());
                }
                if !policy.switch.kill_switch_active {
                    return Err(Error::integrity(
                        "sovereignty kill-switch latch conflicts with disarmed policy store",
                    )
                    .into());
                }
                if !sealed::matches_mac(&latch.state_mac, &policy.switch.state_mac) {
                    return Err(Error::integrity(
                        "sovereignty kill-switch latch conflicts with policy store state MAC",
                    )
                    .into());
                }
                if !sealed::matches_mac(&latch.marker_anchor, &marker_anchor) {
                    return Err(Error::integrity(
                        "sovereignty kill-switch latch is bound to a different initialization marker",
                    )
                    .into());
                }
            }
            None => {
                if policy.switch.kill_switch_active {
                    return Err(Error::integrity(
                        "armed sovereignty kill-switch is missing its persisted latch",
                    )
                    .into());
                }
            }
        }
        let mut latches = self.lock_latches();
        if let Some(existing) = latches.get(&key) {
            if !switch_recorded {
                return Err(Error::integrity(
                    "sovereignty kill-switch latch present in daemon but policy store is missing or reset",
                )
                .into());
            }
            // The daemon-local armed latch may only be advanced or cleared
            // when the authenticated journal chain contains the exact armed
            // state that this daemon observed. A rolled-back store or latch
            // deletion must fail closed without clearing or overwriting it.
            let lineage_verified = policy
                .armed_switch_macs
                .iter()
                .any(|mac| sealed::matches_mac(mac, &existing.state_mac));
            if !lineage_verified {
                return Err(Error::integrity(
                    "sovereignty kill-switch daemon latch conflicts with policy store history",
                )
                .into());
            }
            if policy.switch.kill_switch_active {
                if !sealed::matches_mac(&existing.state_mac, &policy.switch.state_mac) {
                    latches.insert(key.clone(), policy.switch.clone());
                }
            } else {
                // Verified arm -> disarm lineage; the journal itself confirms
                // the daemon latch was atomically released.
                latches.remove(&key);
            }
        } else if policy.switch.kill_switch_active {
            latches.insert(key.clone(), policy.switch.clone());
        }
        Ok((policy, anchor, marker_anchor))
    }

    /// Explicit provisioning helper for tests and first-time workspace setup.
    /// Existing initialized stores are verified, never reset.
    pub fn initialize_store(&self, ws_root: &Path) -> Result<(), MdePolicyError> {
        initialize_policy_store(ws_root)
    }

    /// Bind a single RPC to its verified operator without retaining a bearer
    /// token. Revocation is checked again under the workspace write lock.
    pub fn for_session(rbac:&Arc<RbacBroker>, session_token:Option<&str>) -> Result<Self,MdePolicyError> {
        let actor = rbac.resolve_verified_actor(session_token)
            .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
            .ok_or_else(|| blocked("verified Tier 3 HumanOperator required"))?;
        Ok(Self {
            operator: Some((Arc::downgrade(rbac), actor.session_id, actor.key_fingerprint)),
            armed_latches: Mutex::new(HashMap::new()),
        })
    }

    pub fn register_rule(&self, ws_root:&Path, rule:CompliancePolicyRule) -> Result<CompliancePolicyRule,MdePolicyError> {
        let _ = self.read_policy(ws_root)?;
        Ok(journal::update::<Policy,_>(ws_root, |edit| {
            let (mut policy,_) = edit.append("rule",&[
                &rule.rule_id,&rule.framework,&rule.domain_modality,&rule.requirement,&rule.severity,
                &rule.requires_human_signoff.to_string(),&rule.requires_airgap.to_string(),
                &rule.max_unresolved_maia.to_string(),&rule.min_resilience_score.to_bits().to_string(),
            ])?;
            policy.rules.remove(&rule.rule_id).ok_or_else(|| Error::integrity("missing registered rule"))
        })?)
    }

    /// The caller supplies Ring 0 evidence, never the verdict. Negative
    /// decisions are durable, including attempts while the switch is active.
    pub fn evaluate_and_certify(&self, ws_root:&Path, cert_id:&str, framework:&str, input:ComplianceEvaluationInput)
        -> Result<ComplianceCertificate,MdePolicyError> {
        let _ = self.read_policy(ws_root)?;
        Ok(journal::update::<Policy,_>(ws_root, |edit| {
            let (mut policy,_) = edit.append("evaluate",&[
                cert_id,framework,&input.subject_id,&input.modality,&input.airgap_active.to_string(),
                &input.human_signoff_present.to_string(),&input.unresolved_maia_violations.to_string(),
                &input.twin_resilience_score.to_bits().to_string(),&input.federated_quorum_verified.to_string(),
                &now()?.to_string(),
            ])?;
            policy.certificates.pop().ok_or_else(|| Error::integrity("missing certificate"))
        })?)
    }

    pub fn set_sovereignty_kill_switch(&self, ws_root:&Path, active:bool, human_actor_id:&str, reason:&str)
        -> Result<SovereigntyState,MdePolicyError> {
        let deny = || blocked("live Tier 3 HumanOperator session required");
        let (broker,sid,fp) = self.operator.as_ref().ok_or_else(deny)?;
        let broker = broker.upgrade().ok_or_else(deny)?;
        let key = fs::canonicalize(ws_root)
            .map_err(|e| Error::integrity(format!("invalid workspace root: {e}")))?;
        // Fail closed before any write: a missing/reset store or latch conflict
        // must never be turned into a fresh genesis disarm event.
        let (before_policy, _, marker_anchor) = self.read_policy(&key)?;
        let before_state_mac = before_policy.switch.state_mac.clone();
        let state = journal::update::<Policy,_>(&key, |edit| {
            let identity = broker.resolve_verified_session_identity(sid)
                .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit
                    && a.actor_id == human_actor_id).ok_or_else(deny)?;
            let (policy,_) = edit.append("switch",&[
                &active.to_string(),&identity.actor_id,&identity.root_authority_id,fp,reason,&now()?.to_string(),
            ])?;
            if policy.switch.kill_switch_active {
                write_latch(&key, &policy.switch, &marker_anchor)?;
            } else {
                clear_latch(&key)?;
            }
            Ok(policy.switch)
        })?;
        // Only a committed journal transition may update daemon-local latch
        // state, and only when no newer armed state has already been recorded.
        let mut latches = self.lock_latches();
        if state.kill_switch_active {
            let keep_newer = latches.get(&key).is_some_and(|existing| {
                !sealed::matches_mac(&existing.state_mac, &before_state_mac)
                    && !sealed::matches_mac(&existing.state_mac, &state.state_mac)
            });
            if !keep_newer {
                latches.insert(key, state.clone());
            }
        } else if latches
            .get(&key)
            .is_some_and(|existing| sealed::matches_mac(&existing.state_mac, &before_state_mac))
        {
            latches.remove(&key);
        }
        Ok(state)
    }

    pub fn sovereignty_status(&self, ws_root:&Path) -> Result<SovereigntyState,MdePolicyError> {
        let (policy,anchor,_) = self.read_policy(ws_root)?;
        let mut state = policy.switch;
        if state.state_mac.is_empty() { state.state_mac = anchor; }
        Ok(state)
    }

    pub fn list_certificates(&self,ws_root:&Path)
        -> Result<(Vec<CompliancePolicyRule>,Vec<ComplianceCertificate>,String),MdePolicyError> {
        let (policy,anchor,_) = self.read_policy(ws_root)?;
        Ok((policy.rules.into_values().collect(),policy.certificates,anchor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fs;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn write_private_bytes(path: &Path, bytes: &[u8]) -> Test {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        Ok(())
    }

    fn write_private(path: &Path, text: &str) -> Test {
        write_private_bytes(path, text.as_bytes())
    }

    fn rule() -> CompliancePolicyRule {
        CompliancePolicyRule {
            rule_id:"review".into(), framework:"DO-178C".into(),
            domain_modality:"AerospaceCad".into(),requirement:"Independent release review".into(),
            severity:"CRITICAL".into(),requires_human_signoff:true,requires_airgap:true,
            max_unresolved_maia:1,min_resilience_score:80.0,
        }
    }

    fn evidence() -> ComplianceEvaluationInput {
        ComplianceEvaluationInput {
            subject_id:"release-1".into(),modality:"AerospaceCad".into(),
            airgap_active:true,human_signoff_present:true,unresolved_maia_violations:1,
            twin_resilience_score:80.0,federated_quorum_verified:true,
        }
    }

    #[test]
    fn thresholds_are_inclusive_but_each_missing_proof_denies() -> Test {
        let root=sealed::scratch();
        let m=MdePolicyManager::new();
        m.initialize_store(&root)?;
        let no_rules=m.evaluate_and_certify(&root,"empty","DO-178C",evidence())?;
        assert!(!no_rules.passed);
        assert_eq!(no_rules.failed_rules,["@no-applicable-rule"]);
        m.register_rule(&root,rule())?;
        let good=m.evaluate_and_certify(&root,"ok","DO-178C",evidence())?;
        assert!(good.passed && good.failed_rules.is_empty());
        for i in 0..6 {
            let mut input=evidence();
            let reason=match i {
                0=>{input.human_signoff_present=false;"review"}
                1=>{input.airgap_active=false;"review"}
                2=>{input.unresolved_maia_violations=2;"review"}
                3=>{input.twin_resilience_score=80.0_f64.next_down();"review"}
                4=>{input.federated_quorum_verified=false;"@federated-quorum"}
                _=>{input.modality="GovScif".into();"@no-applicable-rule"}
            };
            let denied=m.evaluate_and_certify(&root,&format!("negative-{i}"),"DO-178C",input)?;
            assert!(!denied.passed);
            assert_eq!(denied.failed_rules,[reason]);
            assert_ne!(denied.certificate_mac,good.certificate_mac);
        }
        let certs=MdePolicyManager::new().list_certificates(&root)?.1;
        assert_eq!(certs[0],no_rules);
        assert_eq!(certs[1],good);
        Ok(())
    }

    #[test]
    fn nonfinite_inputs_redefinitions_and_duplicate_issuance_are_atomic() -> Test {
        let root=sealed::scratch();
        let m=MdePolicyManager::new();
        m.initialize_store(&root)?;
        m.register_rule(&root,rule())?;
        m.evaluate_and_certify(&root,"one","DO-178C",evidence())?;
        let before=m.list_certificates(&root)?;
        for value in [f64::NAN,f64::INFINITY,f64::NEG_INFINITY,-1.0,100.1] {
            assert!(m.register_rule(&root,CompliancePolicyRule {
                rule_id:"bad".into(),min_resilience_score:value,..rule()
            }).is_err());
            assert!(m.evaluate_and_certify(&root,"invalid","DO-178C",ComplianceEvaluationInput {
                twin_resilience_score:value,..evidence()
            }).is_err());
        }
        assert!(m.register_rule(&root,CompliancePolicyRule{requires_airgap:false,..rule()}).is_err());
        assert!(m.evaluate_and_certify(&root,"one","DO-178C",evidence()).is_err());
        assert_eq!(before,m.list_certificates(&root)?);
        Ok(())
    }

    #[test]
    fn only_live_tier_three_human_can_halt_or_release() -> Test {
        let root=sealed::scratch();
        let m=MdePolicyManager::new();
        m.initialize_store(&root)?;
        let broker=Arc::new(RbacBroker::new());
        let actor=broker.open_session("operator","HumanOperator",3,"review",false)?;
        let verifier=broker.open_session("operator","VerifierNode",2,"test",false)?;
        let junior=broker.open_session("operator","HumanOperator",2,"test",false)?;
        assert!(MdePolicyManager::for_session(&broker,None).is_err());
        for session in [&verifier,&junior] {
            assert!(MdePolicyManager::for_session(&broker,Some(&session.session_token)).is_err());
        }
        let human=MdePolicyManager::for_session(&broker,Some(&actor.session_token))?;
        assert!(human.set_sovereignty_kill_switch(&root,true,"forged","drill").is_err());
        assert!(human.set_sovereignty_kill_switch(&root,true,"operator","  ").is_err());
        m.register_rule(&root,rule())?;
        let active=human.set_sovereignty_kill_switch(&root,true,"operator","pause release")?;
        assert!(active.kill_switch_active);
        assert_eq!(active,MdePolicyManager::new().sovereignty_status(&root)?);
        assert!(m.set_sovereignty_kill_switch(&root,false,"operator","forged").is_err());
        assert!(broker.revoke_session(&actor.session_id).0);
        assert!(human.set_sovereignty_kill_switch(&root,false,"operator","revoked").is_err());
        let denied=m.evaluate_and_certify(&root,"halted","DO-178C",evidence())?;
        assert!(denied.sovereignty_kill_switch_tripped && !denied.passed);
        let session=broker.open_session("relief","HumanOperator",3,"review",false)?;
        let relief=MdePolicyManager::for_session(&broker,Some(&session.session_token))?;
        let cleared=relief.set_sovereignty_kill_switch(&root,false,"relief","review completed")?;
        assert_ne!(active.state_mac,cleared.state_mac);
        assert!(m.evaluate_and_certify(&root,"released","DO-178C",evidence())?.passed);
        assert_eq!(m.list_certificates(&root)?.1[0],denied);
        Ok(())
    }

    #[test]
    fn erased_halt_and_missing_database_never_rearm() -> Test {
        let root=sealed::scratch();
        let broker=Arc::new(RbacBroker::new());
        let actor=broker.open_session("operator","HumanOperator",3,"drill",false)?;
        let m=MdePolicyManager::for_session(&broker,Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.register_rule(&root,rule())?;
        m.set_sovereignty_kill_switch(&root,true,"operator","pause")?;
        let path=root.join(".wright/mde_policy.db");
        assert_eq!(Connection::open(&path)?.execute("DELETE FROM events WHERE kind='switch'",[])?,1);
        assert_eq!(m.sovereignty_status(&root).expect_err("erased halt").code,"INTEGRITY_ERROR");
        assert_eq!(m.evaluate_and_certify(&root,"new","DO-178C",evidence()).expect_err("tampered").code,"INTEGRITY_ERROR");
        fs::rename(&path,path.with_extension("detached"))?;
        assert_eq!(m.list_certificates(&root).expect_err("orphan").code,"INTEGRITY_ERROR");
        assert_eq!(m.set_sovereignty_kill_switch(&root,false,"operator","release").expect_err("reset").code,"INTEGRITY_ERROR");
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn armed_latch_survives_policy_store_move_and_blocks_fresh_genesis() -> Test {
        let root = sealed::scratch();
        let fresh = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.register_rule(&root, rule())?;
        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        assert!(armed.kill_switch_active);
        assert!(m.has_armed_latch());

        // A fresh, never-initialized workspace fails closed; explicit init yields disarmed state.
        assert_eq!(
            m.sovereignty_status(&fresh)
                .expect_err("uninitialized workspace fail closed")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&fresh)
                .expect_err("uninitialized workspace fail closed")
                .code,
            "INTEGRITY_ERROR"
        );
        m.initialize_store(&fresh)?;
        assert!(!m.sovereignty_status(&fresh)?.kill_switch_active);
        assert!(!MdePolicyManager::new().sovereignty_status(&fresh)?.kill_switch_active);

        // Probe attack: move every .wright/mde_policy.* file away.
        let wright = root.join(".wright");
        let moved = root.join("saved_policy");
        fs::create_dir(&moved)?;
        let mut moved_count = 0usize;
        for entry in fs::read_dir(&wright)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("mde_policy.") {
                fs::rename(entry.path(), moved.join(&name))?;
                moved_count += 1;
            }
        }
        assert!(moved_count >= 3, "expected policy files moved, got {moved_count}");

        assert_eq!(
            m.sovereignty_status(&root).expect_err("same-manager latch").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("persisted tombstone across restart")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.set_sovereignty_kill_switch(&root, false, "operator", "reset")
                .expect_err("missing store cannot be recreated as disarm")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(
            !root.join(".wright/mde_policy.db").exists(),
            "failed disarm must not create a fresh genesis policy store"
        );

        // Moving the whole .wright directory still leaves the root tombstone.
        fs::rename(&wright, root.join("saved_wright"))?;
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("tombstone outlives .wright move")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright").exists());
        Ok(())
    }

    #[test]
    fn unsafe_latch_symlink_is_rejected_without_following() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);
        let target = root.join("outside_latch_target");
        let target_text = format!(
            "{SOVEREIGNTY_LATCH_MAGIC}\n{}\n{}\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        fs::write(&target, &target_text)?;
        fs::remove_file(&latch)?;
        std::os::unix::fs::symlink(&target, &latch)?;

        assert_eq!(
            m.sovereignty_status(&root).expect_err("symlink latch rejected").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.set_sovereignty_kill_switch(&root, false, "operator", "tamper")
                .expect_err("disarm never follows latch symlink")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read_to_string(&target)?, target_text);
        Ok(())
    }

    #[test]
    fn uninitialized_missing_store_and_marker_fail_closed() -> Test {
        let root = sealed::scratch();
        let m = MdePolicyManager::new();
        assert_eq!(
            m.sovereignty_status(&root).expect_err("uninitialized").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.list_certificates(&root).expect_err("uninitialized").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.register_rule(&root, rule()).expect_err("uninitialized write").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.evaluate_and_certify(&root, "x", "DO-178C", evidence())
                .expect_err("uninitialized evaluate")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright/mde_policy.db").exists());
        assert!(!root.join(POLICY_INIT_MARKER_FILE).exists());

        m.initialize_store(&root)?;
        let marker = root.join(POLICY_INIT_MARKER_FILE);
        assert!(marker.exists());
        let status = m.sovereignty_status(&root)?;
        assert!(!status.kill_switch_active);
        assert!(m.list_certificates(&root)?.0.is_empty());

        let marker_bytes = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        assert_eq!(
            m.sovereignty_status(&root).expect_err("marker missing").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.register_rule(&root, rule()).expect_err("marker missing write").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.initialize_store(&root)
                .expect_err("cannot adopt or reset store without marker")
                .code,
            "INTEGRITY_ERROR"
        );
        write_private_bytes(&marker, &marker_bytes)?;
        assert_eq!(m.sovereignty_status(&root)?, status);

        let db = root.join(".wright/mde_policy.db");
        let db_bytes = fs::read(&db)?;
        fs::remove_file(&db)?;
        assert_eq!(
            m.sovereignty_status(&root).expect_err("db missing").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.register_rule(&root, rule()).expect_err("db missing write").code,
            "INTEGRITY_ERROR"
        );
        assert!(!db.exists());
        write_private_bytes(&db, &db_bytes)?;
        assert_eq!(m.sovereignty_status(&root)?, status);

        fs::rename(root.join(".wright"), root.join("saved_wright"))?;
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("store removed")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.register_rule(&root, rule()).expect_err("no runtime genesis").code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright/mde_policy.db").exists());
        Ok(())
    }

    #[test]
    fn latch_deletion_fails_closed_without_migration_or_genesis_write() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.register_rule(&root, rule())?;
        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        assert!(armed.kill_switch_active);
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);
        assert!(latch.exists());
        fs::remove_file(&latch)?;

        assert_eq!(
            m.sovereignty_status(&root).expect_err("missing latch").code,
            "INTEGRITY_ERROR"
        );
        assert!(!latch.exists(), "read must not recreate a deleted latch");
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("missing latch after restart")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.evaluate_and_certify(&root, "x", "DO-178C", evidence())
                .expect_err("missing latch evaluate")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.set_sovereignty_kill_switch(&root, false, "operator", "reset")
                .expect_err("disarm blocked by missing latch")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!latch.exists());

        fs::remove_file(root.join(POLICY_INIT_MARKER_FILE))?;
        fs::rename(root.join(".wright"), root.join("saved_wright"))?;
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("erased latch, marker and store")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.register_rule(&root, rule()).expect_err("no genesis").code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright/mde_policy.db").exists());
        Ok(())
    }

    #[test]
    fn latch_write_failure_aborts_arm_and_disarm_failure_keeps_armed() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;

        INJECT_LATCH_WRITE_FAILURE.with(|flag| flag.set(true));
        let err = m
            .set_sovereignty_kill_switch(&root, true, "operator", "inject")
            .expect_err("latch write failure must fail arm");
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert!(!root.join(SOVEREIGNTY_LATCH_FILE).exists());
        assert!(!m.sovereignty_status(&root)?.kill_switch_active);

        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        assert!(armed.kill_switch_active);
        assert!(root.join(SOVEREIGNTY_LATCH_FILE).exists());

        INJECT_LATCH_CLEAR_FAILURE.with(|flag| flag.set(true));
        let err = m
            .set_sovereignty_kill_switch(&root, false, "operator", "inject")
            .expect_err("latch clear failure must abort disarm");
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert_eq!(m.sovereignty_status(&root)?, armed);
        assert!(root.join(SOVEREIGNTY_LATCH_FILE).exists());

        let cleared = m.set_sovereignty_kill_switch(&root, false, "operator", "review")?;
        assert!(!cleared.kill_switch_active);
        assert!(!root.join(SOVEREIGNTY_LATCH_FILE).exists());
        Ok(())
    }

    #[test]
    fn latch_conflict_and_marker_binding_mismatch_fail_closed() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.register_rule(&root, rule())?;
        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);
        let good = fs::read_to_string(&latch)?;
        let marker_anchor = fs::read_to_string(root.join(POLICY_INIT_MARKER_FILE))?
            .lines()
            .nth(1)
            .expect("marker anchor")
            .to_owned();
        assert_eq!(good.lines().nth(1), Some(armed.state_mac.as_str()));
        assert_eq!(good.lines().nth(2), Some(marker_anchor.as_str()));

        let other_state = if armed.state_mac == "0".repeat(64) {
            "1".repeat(64)
        } else {
            "0".repeat(64)
        };
        write_private(
            &latch,
            &format!("{SOVEREIGNTY_LATCH_MAGIC}\n{other_state}\n{marker_anchor}\n"),
        )?;
        assert_eq!(
            m.sovereignty_status(&root)
                .expect_err("latch state conflict")
                .code,
            "INTEGRITY_ERROR"
        );

        let wrong_marker = if marker_anchor == "0".repeat(64) {
            "1".repeat(64)
        } else {
            "0".repeat(64)
        };
        write_private(
            &latch,
            &format!(
                "{SOVEREIGNTY_LATCH_MAGIC}\n{}\n{wrong_marker}\n",
                armed.state_mac
            ),
        )?;
        assert_eq!(
            m.sovereignty_status(&root)
                .expect_err("latch binding conflict")
                .code,
            "INTEGRITY_ERROR"
        );

        write_private(&latch, &good)?;
        let cleared = m.set_sovereignty_kill_switch(&root, false, "operator", "review")?;
        assert!(!cleared.kill_switch_active);
        assert!(!latch.exists());

        write_private(
            &latch,
            &format!(
                "{SOVEREIGNTY_LATCH_MAGIC}\n{}\n{marker_anchor}\n",
                cleared.state_mac
            ),
        )?;
        assert_eq!(
            m.sovereignty_status(&root)
                .expect_err("latch conflicts with disarmed store")
                .code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }

    #[test]
    fn disarm_clears_latch_and_rearm_rebinds_then_survives_restart() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);

        let first = m.set_sovereignty_kill_switch(&root, true, "operator", "first halt")?;
        assert!(first.kill_switch_active);
        let first_latch = fs::read_to_string(&latch)?;
        let parsed = parse_latch(&first_latch).expect("first latch format");
        assert_eq!(parsed.state_mac, first.state_mac);

        let cleared = m.set_sovereignty_kill_switch(&root, false, "operator", "first release")?;
        assert!(!cleared.kill_switch_active);
        assert!(!latch.exists());
        assert!(!m.has_armed_latch());
        assert!(
            !MdePolicyManager::new()
                .sovereignty_status(&root)?
                .kill_switch_active
        );

        let second = m.set_sovereignty_kill_switch(&root, true, "operator", "second halt")?;
        assert!(second.kill_switch_active);
        assert_ne!(first.state_mac, second.state_mac);
        let second_latch = fs::read_to_string(&latch)?;
        assert_ne!(first_latch, second_latch);
        assert_eq!(
            parse_latch(&second_latch)
                .expect("second latch format")
                .state_mac,
            second.state_mac
        );
        assert_eq!(MdePolicyManager::new().sovereignty_status(&root)?, second);
        assert!(
            MdePolicyManager::new()
                .sovereignty_status(&root)?
                .kill_switch_active
        );

        let third = m.set_sovereignty_kill_switch(&root, false, "operator", "second release")?;
        assert!(!third.kill_switch_active);
        assert!(!latch.exists());
        assert!(
            !MdePolicyManager::new()
                .sovereignty_status(&root)?
                .kill_switch_active
        );
        Ok(())
    }

    #[test]
    fn rollback_to_disarmed_store_preserves_in_memory_armed_latch() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        m.register_rule(&root, rule())?;

        let first = m.set_sovereignty_kill_switch(&root, true, "operator", "first halt")?;
        assert!(first.kill_switch_active);
        let disarmed = m.set_sovereignty_kill_switch(&root, false, "operator", "first release")?;
        assert!(!disarmed.kill_switch_active);
        let db = root.join(".wright/mde_policy.db");
        let anchor = root.join(".wright/mde_policy.anchor");
        let db_snapshot = fs::read(&db)?;
        let anchor_snapshot = fs::read(&anchor)?;

        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "second halt")?;
        assert!(armed.kill_switch_active);
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);
        assert!(latch.exists());
        let key = fs::canonicalize(&root)?;
        let expected = m.lock_latches().clone();
        assert_eq!(expected.get(&key), Some(&armed));

        // Attacker deletes the latch and rolls the sealed store back to an
        // older disarmed snapshot that still carries a switch record.
        fs::remove_file(&latch)?;
        write_private_bytes(&db, &db_snapshot)?;
        write_private_bytes(&anchor, &anchor_snapshot)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = root.join(format!(".wright/mde_policy.db{suffix}"));
            if sidecar.exists() {
                fs::remove_file(sidecar)?;
            }
        }

        assert_eq!(
            m.sovereignty_status(&root)
                .expect_err("rolled-back disarmed store")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            *m.lock_latches(),
            expected,
            "verified read failure must not clear or mutate the daemon latch"
        );
        assert!(m.has_armed_latch());
        assert_eq!(
            m.evaluate_and_certify(&root, "after-rollback", "DO-178C", evidence())
                .expect_err("rolled-back evaluation")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(*m.lock_latches(), expected);
        assert_eq!(
            m.set_sovereignty_kill_switch(&root, false, "operator", "forged disarm")
                .expect_err("rolled-back disarm")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(*m.lock_latches(), expected);
        assert!(m.has_armed_latch());
        assert!(!latch.exists(), "failed paths must not recreate the latch");
        Ok(())
    }

    #[test]
    fn failed_disarm_keeps_daemon_and_persisted_latch_across_restart() -> Test {
        let root = sealed::scratch();
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        let latch = root.join(SOVEREIGNTY_LATCH_FILE);
        let latch_bytes = fs::read(&latch)?;
        let key = fs::canonicalize(&root)?;
        let expected = m.lock_latches().clone();
        assert_eq!(expected.get(&key), Some(&armed));

        INJECT_LATCH_CLEAR_FAILURE.with(|flag| flag.set(true));
        let err = m
            .set_sovereignty_kill_switch(&root, false, "operator", "inject")
            .expect_err("latch clear failure must abort disarm");
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert_eq!(
            *m.lock_latches(),
            expected,
            "failed disarm must preserve the in-memory armed latch"
        );
        assert!(m.has_armed_latch());
        assert_eq!(fs::read(&latch)?, latch_bytes);
        assert_eq!(
            MdePolicyManager::new().sovereignty_status(&root)?,
            armed,
            "restart must still observe the armed kill-switch"
        );
        assert!(latch.exists());

        let cleared = m.set_sovereignty_kill_switch(&root, false, "operator", "review")?;
        assert!(!cleared.kill_switch_active);
        assert!(!m.has_armed_latch());
        assert!(!latch.exists());
        Ok(())
    }

    #[test]
    fn failed_transaction_commit_preserves_daemon_latch_and_restarts_fail_closed() -> Test {
        let broker = Arc::new(RbacBroker::new());
        let actor = broker.open_session("operator", "HumanOperator", 3, "drill", false)?;

        // Failed disarm commit: latch clear ran in the closure, but the journal
        // transaction rolled back. The daemon latch must stay armed and any
        // subsequent read/restart must fail closed on the store/latch conflict.
        let root = sealed::scratch();
        let m = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m.initialize_store(&root)?;
        let armed = m.set_sovereignty_kill_switch(&root, true, "operator", "pause")?;
        let key = fs::canonicalize(&root)?;
        let expected = m.lock_latches().clone();
        assert_eq!(expected.get(&key), Some(&armed));
        sealed::fail_next_commit();
        let err = m
            .set_sovereignty_kill_switch(&root, false, "operator", "inject commit")
            .expect_err("forced disarm commit failure");
        assert_eq!(err.code, "IO_ERROR");
        assert_eq!(
            *m.lock_latches(),
            expected,
            "failed disarm rollback must preserve the in-memory armed latch"
        );
        assert!(m.has_armed_latch());
        assert_eq!(
            m.sovereignty_status(&root)
                .expect_err("same manager after failed disarm commit")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(m.lock_latches().get(&key).cloned(), Some(armed.clone()));
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root)
                .expect_err("restart after failed disarm commit")
                .code,
            "INTEGRITY_ERROR"
        );

        // Failed arm commit while already armed: latch write ran in the
        // closure, then commit rolled back. The daemon latch must retain the
        // previously committed armed state and restart must fail closed.
        let root2 = sealed::scratch();
        let m2 = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m2.initialize_store(&root2)?;
        let first = m2.set_sovereignty_kill_switch(&root2, true, "operator", "first halt")?;
        let key2 = fs::canonicalize(&root2)?;
        let expected2 = m2.lock_latches().clone();
        assert_eq!(expected2.get(&key2), Some(&first));
        sealed::fail_next_commit();
        let err = m2
            .set_sovereignty_kill_switch(&root2, true, "operator", "inject commit")
            .expect_err("forced arm commit failure");
        assert_eq!(err.code, "IO_ERROR");
        assert_eq!(
            *m2.lock_latches(),
            expected2,
            "failed arm rollback must not mutate the in-memory armed latch"
        );
        assert!(m2.has_armed_latch());
        assert_eq!(m2.lock_latches().get(&key2).cloned(), Some(first.clone()));
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root2)
                .expect_err("restart after failed arm commit")
                .code,
            "INTEGRITY_ERROR"
        );

        // Failed arm commit from disarmed state: persisted latch exists while
        // the store rolled back disarmed. Daemon latch state is untouched and
        // restart fails closed.
        let root3 = sealed::scratch();
        let m3 = MdePolicyManager::for_session(&broker, Some(&actor.session_token))?;
        m3.initialize_store(&root3)?;
        assert!(m3.lock_latches().is_empty());
        sealed::fail_next_commit();
        let err = m3
            .set_sovereignty_kill_switch(&root3, true, "operator", "inject commit")
            .expect_err("forced initial arm commit failure");
        assert_eq!(err.code, "IO_ERROR");
        assert!(m3.lock_latches().is_empty());
        assert!(root3.join(SOVEREIGNTY_LATCH_FILE).exists());
        assert_eq!(
            MdePolicyManager::new()
                .sovereignty_status(&root3)
                .expect_err("restart after failed initial arm commit")
                .code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }
}
