//! Ring 0 Atomic Transactional Surface Registry & Deterministic Resource Reaper (M22 v2.2.0).
//!
//! Tracks every live UI surface (EditorTab, TerminalPanel, DebuggerPanel, GitPanel, SearchPanel,
//! RdePanel, CiCdPanel, SurfaceViewer, AuxWindow) along with its kernel-owned OS resources
//! (`job_id`, `debug_session_id`, `rde_session_id`, `lsp_uri`) so Atomic Close and Atomic
//! Force-Kill deterministically reap process groups, close descriptors, revoke sessions, and
//! emit LSP `didClose` notifications with zero leaks and zero orphan OS processes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::debugger::DebuggerManager;
use crate::lsp_mux::LspMultiplexer;
use crate::rbac::{POLICY_BLOCKED, RbacBroker, RdeTier};
use crate::supervisor::JobSupervisor;
use crate::wire::MsgValue;
use crate::wright_bus::{BusTopic, WrightBus};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SurfaceKind {
    EditorTab,
    TerminalPanel,
    DebuggerPanel,
    GitPanel,
    SearchPanel,
    RdePanel,
    CiCdPanel,
    SurfaceViewer,
    AuxWindow,
}

impl SurfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EditorTab => "EditorTab",
            Self::TerminalPanel => "TerminalPanel",
            Self::DebuggerPanel => "DebuggerPanel",
            Self::GitPanel => "GitPanel",
            Self::SearchPanel => "SearchPanel",
            Self::RdePanel => "RdePanel",
            Self::CiCdPanel => "CiCdPanel",
            Self::SurfaceViewer => "SurfaceViewer",
            Self::AuxWindow => "AuxWindow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "EditorTab" => Some(Self::EditorTab),
            "TerminalPanel" => Some(Self::TerminalPanel),
            "DebuggerPanel" => Some(Self::DebuggerPanel),
            "GitPanel" => Some(Self::GitPanel),
            "SearchPanel" => Some(Self::SearchPanel),
            "RdePanel" => Some(Self::RdePanel),
            "CiCdPanel" => Some(Self::CiCdPanel),
            "SurfaceViewer" => Some(Self::SurfaceViewer),
            "AuxWindow" => Some(Self::AuxWindow),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SurfaceState {
    Staging,
    Active,
    Closing,
    Closed,
    Killed,
}

impl SurfaceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "STAGING",
            Self::Active => "ACTIVE",
            Self::Closing => "CLOSING",
            Self::Closed => "CLOSED",
            Self::Killed => "KILLED",
        }
    }

    pub fn is_live(self) -> bool {
        matches!(self, Self::Staging | Self::Active | Self::Closing)
    }
}

/// Authenticated caller identity used for surface ownership decisions.
///
/// Construct this only from the RBAC broker's verified session record (the kernel-side
/// `SharedKernelContext::caller_identity`); never populate it from a client-supplied actor
/// string. `session_id` and `root_authority_id` are the authenticated peer identity that
/// binds a surface to its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceCaller {
    pub session_id: String,
    pub actor_id: String,
    pub root_authority_id: String,
    pub tier: RdeTier,
}

impl SurfaceCaller {
    pub fn new(
        session_id: impl Into<String>,
        actor_id: impl Into<String>,
        root_authority_id: impl Into<String>,
        tier: RdeTier,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            actor_id: actor_id.into(),
            root_authority_id: root_authority_id.into(),
            tier,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        !self.session_id.is_empty()
    }

    pub fn is_privileged(&self) -> bool {
        self.tier.at_least(RdeTier::Tier3Commit)
    }
}

#[derive(Clone, Debug)]
pub struct SurfaceRecord {
    pub surface_id: String,
    pub kind: SurfaceKind,
    pub window_id: String,
    pub title: String,
    pub owner_actor: String,
    pub owner_session_id: String,
    pub owner_root_authority_id: String,
    pub workspace_root: Option<String>,
    pub file_path: Option<String>,
    pub lsp_uri: Option<String>,
    pub job_id: Option<u64>,
    pub debug_session_id: Option<String>,
    pub rde_session_id: Option<String>,
    pub state: SurfaceState,
    pub opened_epoch_ms: u64,
}

impl SurfaceRecord {
    /// True when `caller` is this surface's owning session or shares its root authority
    /// lineage. A `Tier3Commit` caller bypasses ownership via [`SurfaceCaller::is_privileged`].
    pub fn is_owned_by(&self, caller: &SurfaceCaller) -> bool {
        (!caller.session_id.is_empty() && self.owner_session_id == caller.session_id)
            || (!caller.root_authority_id.is_empty()
                && self.owner_root_authority_id == caller.root_authority_id)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SurfaceOpenSpec {
    pub kind: Option<SurfaceKind>,
    pub window_id: String,
    pub title: String,
    pub owner_actor: String,
    pub owner_session_id: String,
    pub owner_root_authority_id: String,
    pub workspace_root: Option<String>,
    pub file_path: Option<String>,
    pub lsp_uri: Option<String>,
    pub job_id: Option<u64>,
    pub debug_session_id: Option<String>,
    pub rde_session_id: Option<String>,
    pub staging: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SurfaceResourcePatch {
    pub title: Option<String>,
    pub workspace_root: Option<String>,
    pub file_path: Option<String>,
    pub lsp_uri: Option<String>,
    pub job_id: Option<u64>,
    pub debug_session_id: Option<String>,
    pub rde_session_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceReapReport {
    pub surface_id: String,
    pub final_state: SurfaceState,
    pub reaped_jobs: u64,
    pub reaped_debug: u64,
    pub reaped_sessions: u64,
    pub lsp_closed: bool,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn path_from_lsp_or_file(lsp_uri: Option<&str>, file_path: Option<&str>) -> Option<String> {
    if let Some(p) = file_path
        && !p.is_empty()
    {
        return Some(p.to_string());
    }
    if let Some(uri) = lsp_uri {
        if let Some(rest) = uri.strip_prefix("file://")
            && !rest.is_empty()
        {
            return Some(rest.to_string());
        }
        if !uri.is_empty() {
            return Some(uri.to_string());
        }
    }
    None
}

pub struct SurfaceRegistry {
    records: Mutex<HashMap<String, SurfaceRecord>>,
    bus: Mutex<Option<Arc<WrightBus>>>,
    next_seq: AtomicU64,
    lock_poison_recoveries: AtomicU64,
}

impl Default for SurfaceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceRegistry {
    pub fn new() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
            bus: Mutex::new(None),
            next_seq: AtomicU64::new(1),
            lock_poison_recoveries: AtomicU64::new(0),
        }
    }

    pub fn set_bus(&self, bus: Arc<WrightBus>) {
        let mut guard = self.bus.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        });
        *guard = Some(bus);
    }

    fn bus_clone(&self) -> Option<Arc<WrightBus>> {
        self.bus
            .lock()
            .unwrap_or_else(|e| {
                self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
                e.into_inner()
            })
            .clone()
    }

    fn lock_records(&self) -> std::sync::MutexGuard<'_, HashMap<String, SurfaceRecord>> {
        self.records.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Confused-deputy gate: a caller may mutate a surface only when it owns the record
    /// (same session, or same root authority lineage) or explicitly holds `Tier3Commit`.
    fn authorize_surface_owner(
        &self,
        surface_id: &str,
        caller: &SurfaceCaller,
        method: &str,
    ) -> Result<(), String> {
        let map = self.lock_records();
        let rec = map
            .get(surface_id)
            .ok_or_else(|| format!("surface not found: {surface_id}"))?;
        if caller.is_privileged() || rec.is_owned_by(caller) {
            return Ok(());
        }
        Err(format!(
            "{POLICY_BLOCKED}: actor '{}' ({}) cannot operate '{method}' on surface {surface_id} owned by another authority (requires ownership or Tier3Commit)",
            caller.actor_id,
            caller.tier.as_str()
        ))
    }

    pub fn open_surface(&self, spec: SurfaceOpenSpec) -> Result<SurfaceRecord, String> {
        let kind = spec
            .kind
            .ok_or_else(|| "invalid or missing surface kind".to_string())?;
        if spec.owner_session_id.is_empty() {
            return Err("surface_open requires an authenticated owner session".to_string());
        }
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel);
        let surface_id = format!("surf_{seq}");
        let lsp_uri = spec.lsp_uri.or_else(|| {
            spec.file_path
                .as_ref()
                .filter(|p| !p.is_empty())
                .map(|p| format!("file://{p}"))
        });
        let rec = SurfaceRecord {
            surface_id: surface_id.clone(),
            kind,
            window_id: if spec.window_id.is_empty() {
                "win_primary".to_string()
            } else {
                spec.window_id
            },
            title: if spec.title.is_empty() {
                kind.as_str().to_string()
            } else {
                spec.title
            },
            owner_actor: if spec.owner_actor.is_empty() {
                "local-operator".to_string()
            } else {
                spec.owner_actor
            },
            owner_session_id: spec.owner_session_id,
            owner_root_authority_id: spec.owner_root_authority_id,
            workspace_root: spec.workspace_root,
            file_path: spec.file_path,
            lsp_uri,
            job_id: spec.job_id,
            debug_session_id: spec.debug_session_id,
            rde_session_id: spec.rde_session_id,
            state: if spec.staging {
                SurfaceState::Staging
            } else {
                SurfaceState::Active
            },
            opened_epoch_ms: epoch_ms(),
        };
        {
            let mut map = self.lock_records();
            map.insert(surface_id, rec.clone());
        }
        if let Some(bus) = self.bus_clone() {
            bus.publish(
                BusTopic::SurfaceEvent,
                &rec.owner_actor,
                format!(
                    "SurfaceOpened {} ({}) {}",
                    rec.surface_id,
                    rec.kind.as_str(),
                    rec.title
                ),
                MsgValue::Map(vec![
                    (
                        MsgValue::Str("event".into()),
                        MsgValue::Str("SurfaceOpened".into()),
                    ),
                    (
                        MsgValue::Str("surface_id".into()),
                        MsgValue::Str(rec.surface_id.clone()),
                    ),
                    (
                        MsgValue::Str("kind".into()),
                        MsgValue::Str(rec.kind.as_str().into()),
                    ),
                    (
                        MsgValue::Str("title".into()),
                        MsgValue::Str(rec.title.clone()),
                    ),
                    (
                        MsgValue::Str("window_id".into()),
                        MsgValue::Str(rec.window_id.clone()),
                    ),
                    (
                        MsgValue::Str("state".into()),
                        MsgValue::Str(rec.state.as_str().into()),
                    ),
                ]),
            );
        }
        Ok(rec)
    }

    pub fn commit_surface(&self, surface_id: &str) -> Result<SurfaceRecord, String> {
        let mut map = self.lock_records();
        let rec = map
            .get_mut(surface_id)
            .ok_or_else(|| format!("surface not found: {surface_id}"))?;
        if rec.state == SurfaceState::Staging || rec.state == SurfaceState::Active {
            rec.state = SurfaceState::Active;
            Ok(rec.clone())
        } else {
            Err(format!(
                "surface {surface_id} cannot commit from state {}",
                rec.state.as_str()
            ))
        }
    }

    pub fn bind_resource(
        &self,
        surface_id: &str,
        patch: SurfaceResourcePatch,
        caller: &SurfaceCaller,
    ) -> Result<SurfaceRecord, String> {
        self.authorize_surface_owner(surface_id, caller, "surface_bind_resource")?;
        let mut map = self.lock_records();
        let rec = map
            .get_mut(surface_id)
            .ok_or_else(|| format!("surface not found: {surface_id}"))?;
        if !rec.state.is_live() {
            return Err(format!(
                "cannot bind resource to terminated surface {surface_id} ({})",
                rec.state.as_str()
            ));
        }
        if let Some(title) = patch.title
            && !title.is_empty()
        {
            rec.title = title;
        }
        if let Some(ws) = patch.workspace_root {
            rec.workspace_root = if ws.is_empty() { None } else { Some(ws) };
        }
        if let Some(fp) = patch.file_path {
            if fp.is_empty() {
                rec.file_path = None;
            } else {
                rec.lsp_uri = Some(format!("file://{fp}"));
                rec.file_path = Some(fp);
            }
        }
        if let Some(uri) = patch.lsp_uri {
            rec.lsp_uri = if uri.is_empty() { None } else { Some(uri) };
        }
        if let Some(jid) = patch.job_id {
            rec.job_id = if jid == 0 { None } else { Some(jid) };
        }
        if let Some(dsid) = patch.debug_session_id {
            rec.debug_session_id = if dsid.is_empty() { None } else { Some(dsid) };
        }
        if let Some(rsid) = patch.rde_session_id {
            rec.rde_session_id = if rsid.is_empty() { None } else { Some(rsid) };
        }
        Ok(rec.clone())
    }

    pub fn get(&self, surface_id: &str) -> Option<SurfaceRecord> {
        self.lock_records().get(surface_id).cloned()
    }

    pub fn list_surfaces(&self, include_closed: bool) -> Vec<SurfaceRecord> {
        let map = self.lock_records();
        let mut out: Vec<SurfaceRecord> = map
            .values()
            .filter(|r| include_closed || r.state.is_live())
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.opened_epoch_ms
                .cmp(&b.opened_epoch_ms)
                .then_with(|| a.surface_id.cmp(&b.surface_id))
        });
        out
    }

    pub fn live_ids_for_window(&self, window_id: &str) -> Vec<String> {
        let map = self.lock_records();
        let mut ids: Vec<String> = map
            .values()
            .filter(|r| r.state.is_live() && r.window_id == window_id)
            .map(|r| r.surface_id.clone())
            .collect();
        ids.sort();
        ids
    }

    pub fn all_live_ids(&self) -> Vec<String> {
        let map = self.lock_records();
        let mut ids: Vec<String> = map
            .values()
            .filter(|r| r.state.is_live())
            .map(|r| r.surface_id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Transitions a live surface into `CLOSING` and returns a snapshot of its owned OS resources.
    pub fn begin_close(&self, surface_id: &str) -> Result<SurfaceRecord, String> {
        let mut map = self.lock_records();
        let rec = map
            .get_mut(surface_id)
            .ok_or_else(|| format!("surface not found: {surface_id}"))?;
        if matches!(rec.state, SurfaceState::Closed | SurfaceState::Killed) {
            return Ok(rec.clone());
        }
        rec.state = SurfaceState::Closing;
        Ok(rec.clone())
    }

    pub fn finish_close(&self, surface_id: &str, killed: bool) -> Option<SurfaceRecord> {
        let mut map = self.lock_records();
        let rec = map.get_mut(surface_id)?;
        rec.state = if killed {
            SurfaceState::Killed
        } else {
            SurfaceState::Closed
        };
        rec.job_id = None;
        rec.debug_session_id = None;
        rec.rde_session_id = None;
        Some(rec.clone())
    }

    /// Kernel-internal teardown entrypoint used by daemon shutdown, where ownership is
    /// established by the kernel itself. RPC callers must use
    /// [`Self::close_or_kill_authorized`].
    #[allow(clippy::too_many_arguments)]
    pub fn close_or_kill<F>(
        &self,
        surface_id: &str,
        force_kill: bool,
        supervisor: &JobSupervisor,
        debugger: &DebuggerManager,
        rbac: &RbacBroker,
        lsp_mux: &Mutex<LspMultiplexer>,
        release_shm_slot: F,
    ) -> Result<SurfaceReapReport, String>
    where
        F: FnMut(u16),
    {
        self.close_or_kill_inner(
            surface_id,
            force_kill,
            None,
            supervisor,
            debugger,
            rbac,
            lsp_mux,
            release_shm_slot,
        )
    }

    /// Owner-or-`Tier3Commit` teardown for RPC callers (`surface_close` / `surface_kill`).
    /// A foreign caller is denied before any session is revoked, listener stopped, or SHM
    /// slot released.
    #[allow(clippy::too_many_arguments)]
    pub fn close_or_kill_authorized<F>(
        &self,
        surface_id: &str,
        force_kill: bool,
        caller: &SurfaceCaller,
        supervisor: &JobSupervisor,
        debugger: &DebuggerManager,
        rbac: &RbacBroker,
        lsp_mux: &Mutex<LspMultiplexer>,
        release_shm_slot: F,
    ) -> Result<SurfaceReapReport, String>
    where
        F: FnMut(u16),
    {
        self.close_or_kill_inner(
            surface_id,
            force_kill,
            Some(caller),
            supervisor,
            debugger,
            rbac,
            lsp_mux,
            release_shm_slot,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn close_or_kill_inner<F>(
        &self,
        surface_id: &str,
        force_kill: bool,
        caller: Option<&SurfaceCaller>,
        supervisor: &JobSupervisor,
        debugger: &DebuggerManager,
        rbac: &RbacBroker,
        lsp_mux: &Mutex<LspMultiplexer>,
        mut release_shm_slot: F,
    ) -> Result<SurfaceReapReport, String>
    where
        F: FnMut(u16),
    {
        if let Some(c) = caller {
            let method = if force_kill {
                "surface_kill"
            } else {
                "surface_close"
            };
            self.authorize_surface_owner(surface_id, c, method)?;
        }
        let snap = self.begin_close(surface_id)?;
        if matches!(snap.state, SurfaceState::Closed | SurfaceState::Killed) {
            return Ok(SurfaceReapReport {
                surface_id: snap.surface_id,
                final_state: snap.state,
                reaped_jobs: 0,
                reaped_debug: 0,
                reaped_sessions: 0,
                lsp_closed: false,
            });
        }

        let mut reaped_jobs = 0u64;
        let mut reaped_debug = 0u64;
        let mut reaped_sessions = 0u64;
        let mut lsp_closed = false;

        if let Some(jid) = snap.job_id {
            let res = if force_kill {
                supervisor.force_kill_job_immediate(jid)
            } else {
                supervisor.cancel_job(jid, false)
            };
            if res.is_ok() {
                reaped_jobs += 1;
            }
        }

        if let Some(ref dsid) = snap.debug_session_id
            && debugger.debug_stop(dsid).is_ok()
        {
            reaped_debug += 1;
        }

        if let Some(ref rsid) = snap.rde_session_id {
            let (changed, slot_opt) = if force_kill {
                rbac.revoke_session(rsid)
            } else {
                rbac.close_session_for_teardown(rsid)
            };
            if let Some(slot_id) = slot_opt {
                release_shm_slot(slot_id);
            }
            if changed {
                reaped_sessions += 1;
            }
        }

        if let Some(doc_path) =
            path_from_lsp_or_file(snap.lsp_uri.as_deref(), snap.file_path.as_deref())
        {
            let mut mux = lsp_mux.lock().unwrap_or_else(|e| e.into_inner());
            mux.close_document_all(Path::new(&doc_path));
            lsp_closed = true;
        }

        let final_state = if force_kill {
            SurfaceState::Killed
        } else {
            SurfaceState::Closed
        };
        let _ = self.finish_close(surface_id, force_kill);

        if let Some(bus) = self.bus_clone() {
            let ev_name = if force_kill {
                "SurfaceKilled"
            } else {
                "SurfaceClosed"
            };
            bus.publish(
                BusTopic::SurfaceEvent,
                &snap.owner_actor,
                format!(
                    "{ev_name} {} ({}) jobs={reaped_jobs} debug={reaped_debug} sessions={reaped_sessions}",
                    snap.surface_id,
                    snap.kind.as_str()
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("event".into()), MsgValue::Str(ev_name.into())),
                    (MsgValue::Str("surface_id".into()), MsgValue::Str(snap.surface_id.clone())),
                    (MsgValue::Str("kind".into()), MsgValue::Str(snap.kind.as_str().into())),
                    (MsgValue::Str("final_state".into()), MsgValue::Str(final_state.as_str().into())),
                    (MsgValue::Str("reaped_jobs".into()), MsgValue::Uint(reaped_jobs)),
                    (MsgValue::Str("reaped_debug".into()), MsgValue::Uint(reaped_debug)),
                    (MsgValue::Str("reaped_sessions".into()), MsgValue::Uint(reaped_sessions)),
                    (MsgValue::Str("lsp_closed".into()), MsgValue::Bool(lsp_closed)),
                ]),
            );
        }

        Ok(SurfaceReapReport {
            surface_id: snap.surface_id,
            final_state,
            reaped_jobs,
            reaped_debug,
            reaped_sessions,
            lsp_closed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller_for(s: &crate::rbac::ActorSession) -> SurfaceCaller {
        SurfaceCaller::new(
            s.session_id.clone(),
            s.actor_id.clone(),
            s.root_authority_id.clone(),
            s.tier,
        )
    }

    fn open_owned(
        reg: &SurfaceRegistry,
        owner: &SurfaceCaller,
        rde_session_id: Option<String>,
    ) -> String {
        reg.open_surface(SurfaceOpenSpec {
            kind: Some(SurfaceKind::TerminalPanel),
            title: "h10-victim-surface".to_string(),
            owner_actor: owner.actor_id.clone(),
            owner_session_id: owner.session_id.clone(),
            owner_root_authority_id: owner.root_authority_id.clone(),
            rde_session_id,
            ..Default::default()
        })
        .expect("open owned surface")
        .surface_id
    }

    #[allow(clippy::too_many_arguments)]
    fn close_as(
        reg: &SurfaceRegistry,
        sid: &str,
        force: bool,
        caller: &SurfaceCaller,
        sup: &JobSupervisor,
        dbg: &DebuggerManager,
        rbac: &RbacBroker,
        lsp: &Mutex<LspMultiplexer>,
        released: &mut Vec<u16>,
    ) -> Result<SurfaceReapReport, String> {
        reg.close_or_kill_authorized(sid, force, caller, sup, dbg, rbac, lsp, |slot| {
            released.push(slot)
        })
    }

    fn session_by_id(rbac: &RbacBroker, sid: &str) -> crate::rbac::ActorSession {
        rbac.list_sessions()
            .into_iter()
            .find(|s| s.session_id == sid)
            .expect("session still recorded")
    }

    /// H10 regression: a Tier 2 caller must not bind to, close, or release resources of a
    /// surface owned by a different Tier 2 principal, and the victim session + SHM slot must
    /// survive the attempt. Fails immediately if the ownership gate is reverted.
    #[test]
    fn test_h10_confused_deputy_denied_and_victim_session_slot_survive() {
        let reg = SurfaceRegistry::new();
        crate::vcs::ensure_test_machine_anchor_key();
        let rbac = RbacBroker::new();
        assert_eq!(rbac.init_error(), None);
        assert_eq!(rbac.audit_persistence_error(), None);
        let sup = JobSupervisor::new(
            std::env::temp_dir().join(format!("wright-h10-surfaces-{}.db", std::process::id())),
            [9u8; 32],
        )
        .expect("job supervisor");
        let dbg = DebuggerManager::new();
        let lsp = Mutex::new(LspMultiplexer::new());

        // Two Tier 2 sessions from independent principals (distinct root authorities).
        let victim = rbac
            .open_session("victim", "VerifierNode", 2, "h10-victim", false)
            .expect("victim session");
        let attacker = rbac
            .open_session("attacker", "VerifierNode", 2, "h10-attacker", false)
            .expect("attacker session");
        assert_ne!(victim.root_authority_id, attacker.root_authority_id);
        rbac.set_shm_slot(&victim.session_id, Some(3));

        let victim_caller = caller_for(&victim);
        let attacker_caller = caller_for(&attacker);
        let sid = open_owned(&reg, &victim_caller, Some(victim.session_id.clone()));

        // 1. Foreign bind_resource is denied and leaves the record untouched.
        let bind = reg.bind_resource(
            &sid,
            SurfaceResourcePatch {
                title: Some("hijacked".into()),
                ..Default::default()
            },
            &attacker_caller,
        );
        assert!(bind.is_err(), "foreign bind must be denied");
        assert!(bind.unwrap_err().contains(POLICY_BLOCKED));
        assert_eq!(reg.get(&sid).expect("surface").title, "h10-victim-surface");

        // 2. Foreign non-force close is denied; no SHM slot is released.
        let mut released = Vec::new();
        let close = close_as(
            &reg,
            &sid,
            false,
            &attacker_caller,
            &sup,
            &dbg,
            &rbac,
            &lsp,
            &mut released,
        );
        assert!(close.is_err(), "foreign close must be denied");
        assert!(close.unwrap_err().contains(POLICY_BLOCKED));
        assert!(
            released.is_empty(),
            "denied close must not release the victim slot"
        );

        // 3. Victim session and slot remain alive; the surface is still ACTIVE.
        let victim_now = session_by_id(&rbac, &victim.session_id);
        assert!(!victim_now.revoked, "victim session must remain alive");
        assert_eq!(
            victim_now.shm_slot,
            Some(3),
            "victim SHM slot must remain bound"
        );
        assert_eq!(reg.get(&sid).expect("surface").state, SurfaceState::Active);
        assert!(!session_by_id(&rbac, &attacker.session_id).revoked);

        // 4. Foreign force-kill is denied as well.
        let mut released_kill = Vec::new();
        let kill = close_as(
            &reg,
            &sid,
            true,
            &attacker_caller,
            &sup,
            &dbg,
            &rbac,
            &lsp,
            &mut released_kill,
        );
        assert!(kill.is_err(), "foreign force-kill must be denied");
        assert!(released_kill.is_empty());
        assert!(!session_by_id(&rbac, &victim.session_id).revoked);

        // 5. The owner may bind to its own surface.
        let owner_bind = reg
            .bind_resource(
                &sid,
                SurfaceResourcePatch {
                    title: Some("owner-updated".into()),
                    ..Default::default()
                },
                &victim_caller,
            )
            .expect("owner bind");
        assert_eq!(owner_bind.title, "owner-updated");

        // 6. The owner may close its own surface: exactly its session is reaped and slot 3
        //    is released through the reaper callback.
        let mut released_owner = Vec::new();
        let rep = close_as(
            &reg,
            &sid,
            false,
            &victim_caller,
            &sup,
            &dbg,
            &rbac,
            &lsp,
            &mut released_owner,
        )
        .expect("owner close");
        assert_eq!(rep.reaped_sessions, 1);
        assert_eq!(released_owner, vec![3]);
        assert!(session_by_id(&rbac, &victim.session_id).revoked);

        sup.shutdown_all();
    }

    /// Explicit `Tier3Commit` authority remains a deliberate override across principals.
    #[test]
    fn test_h10_tier3_commit_may_teardown_foreign_surface() {
        let reg = SurfaceRegistry::new();
        crate::vcs::ensure_test_machine_anchor_key();
        let rbac = RbacBroker::new();
        assert_eq!(rbac.init_error(), None);
        assert_eq!(rbac.audit_persistence_error(), None);
        let sup = JobSupervisor::new(
            std::env::temp_dir().join(format!("wright-h10-admin-{}.db", std::process::id())),
            [7u8; 32],
        )
        .expect("job supervisor");
        let dbg = DebuggerManager::new();
        let lsp = Mutex::new(LspMultiplexer::new());

        let victim = rbac
            .open_session("victim", "VerifierNode", 2, "h10-victim-t3", false)
            .expect("victim session");
        let admin = rbac
            .open_session("admin", "HumanOperator", 3, "h10-admin", false)
            .expect("admin session");
        rbac.set_shm_slot(&victim.session_id, Some(5));

        let victim_caller = caller_for(&victim);
        let admin_caller = caller_for(&admin);
        assert_ne!(victim.root_authority_id, admin.root_authority_id);
        let sid = open_owned(&reg, &victim_caller, Some(victim.session_id.clone()));

        let mut released = Vec::new();
        let rep = close_as(
            &reg,
            &sid,
            true,
            &admin_caller,
            &sup,
            &dbg,
            &rbac,
            &lsp,
            &mut released,
        )
        .expect("Tier3Commit teardown");
        assert_eq!(rep.final_state, SurfaceState::Killed);
        assert_eq!(rep.reaped_sessions, 1);
        assert_eq!(released, vec![5]);
        assert!(session_by_id(&rbac, &victim.session_id).revoked);

        sup.shutdown_all();
    }
}
