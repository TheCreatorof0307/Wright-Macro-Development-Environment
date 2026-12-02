//! Ring 0 Atomic Transactional Surface Registry & Deterministic Resource Reaper (M22 v2.2.0).
//!
//! Tracks every live UI surface (EditorTab, TerminalPanel, DebuggerPanel, GitPanel, SearchPanel,
//! RdePanel, CiCdPanel, SurfaceViewer, AuxWindow) along with its kernel-owned OS resources
//! (`job_id`, `debug_session_id`, `rde_session_id`, `lsp_uri`) so Atomic Close and Atomic
//! Force-Kill deterministically reap process groups, close descriptors, revoke sessions, and
//! emit LSP `didClose` notifications with zero leaks and zero orphan OS processes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::debugger::DebuggerManager;
use crate::lsp_mux::LspMultiplexer;
use crate::rbac::RbacBroker;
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

#[derive(Clone, Debug)]
pub struct SurfaceRecord {
    pub surface_id: String,
    pub kind: SurfaceKind,
    pub window_id: String,
    pub title: String,
    pub owner_actor: String,
    pub workspace_root: Option<String>,
    pub file_path: Option<String>,
    pub lsp_uri: Option<String>,
    pub job_id: Option<u64>,
    pub debug_session_id: Option<String>,
    pub rde_session_id: Option<String>,
    pub state: SurfaceState,
    pub opened_epoch_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SurfaceOpenSpec {
    pub kind: Option<SurfaceKind>,
    pub window_id: String,
    pub title: String,
    pub owner_actor: String,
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

    pub fn open_surface(&self, spec: SurfaceOpenSpec) -> Result<SurfaceRecord, String> {
        let kind = spec
            .kind
            .ok_or_else(|| "invalid or missing surface kind".to_string())?;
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
                format!("SurfaceOpened {} ({}) {}", rec.surface_id, rec.kind.as_str(), rec.title),
                MsgValue::Map(vec![
                    (MsgValue::Str("event".into()), MsgValue::Str("SurfaceOpened".into())),
                    (MsgValue::Str("surface_id".into()), MsgValue::Str(rec.surface_id.clone())),
                    (MsgValue::Str("kind".into()), MsgValue::Str(rec.kind.as_str().into())),
                    (MsgValue::Str("title".into()), MsgValue::Str(rec.title.clone())),
                    (MsgValue::Str("window_id".into()), MsgValue::Str(rec.window_id.clone())),
                    (MsgValue::Str("state".into()), MsgValue::Str(rec.state.as_str().into())),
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
    ) -> Result<SurfaceRecord, String> {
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

    /// Executes full deterministic resource reaping across `JobSupervisor`, `DebuggerManager`,
    /// `RbacBroker`, and `LspMultiplexer`.
    pub fn close_or_kill<F>(
        &self,
        surface_id: &str,
        force_kill: bool,
        supervisor: &JobSupervisor,
        debugger: &DebuggerManager,
        rbac: &RbacBroker,
        lsp_mux: &Mutex<LspMultiplexer>,
        mut release_shm_slot: F,
    ) -> Result<SurfaceReapReport, String>
    where
        F: FnMut(u16),
    {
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
                match rbac.close_session_authorized(rsid, None) {
                    Ok(pair) => pair,
                    Err(_) => (false, None),
                }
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
            let ev_name = if force_kill { "SurfaceKilled" } else { "SurfaceClosed" };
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
