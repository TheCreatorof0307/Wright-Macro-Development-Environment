//! M26 offline-first, transport-independent delta journal. State A can queue
//! local work but cannot apply network traffic. State B is an admission gate,
//! not permission to open sockets. Only roots and canonical counters cross it.

use crate::flight_recorder::journal::{self, Stream, blocked, digest, flag, id, invalid, now, number};
use crate::maia_ir::{MaiaError as Error, sealed::{self, Signer}};
use crate::vcs::{blake3_hex, hex_32};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

journal::engine_error!(SyncError);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyncState {
    #[default]
    AirGappedStateA,
    PeeredMeshStateB,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeltaKind {
    MerkleAstDelta,
    PolicyDelta,
    ModelWeightDelta,
    ProvenanceReceipt,
}

macro_rules! wire_names {
    ($ty:ident, $($variant:ident),+) => {
        impl $ty {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => stringify!($variant),)+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $(stringify!($variant) => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

wire_names!(SyncState, AirGappedStateA, PeeredMeshStateB);
wire_names!(DeltaKind, MerkleAstDelta, PolicyDelta, ModelWeightDelta, ProvenanceReceipt);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDeltaEnvelope {
    pub delta_id: String,
    pub peer_id: String,
    pub kind: DeltaKind,
    pub base_root_blake3: String,
    pub target_root_blake3: String,
    pub summary_json: String,
    pub contains_raw_source: bool,
    pub created_epoch_ms: u64,
    pub delta_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPeerRecord {
    pub peer_id: String,
    pub org_id: String,
    pub key_fingerprint: String,
    pub allowed_kinds: Vec<DeltaKind>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncStatusSnapshot {
    pub state: SyncState,
    pub peer_count: usize,
    pub outbox_pending: usize,
    pub inbox_applied: usize,
    pub rejected_raw_leaks: u64,
    pub anchor_mac: String,
}

// Deliberately a strict subset of JSON, not a denylist of suspicious strings.
// No arbitrary keys, string values, escapes, nested structures, duplicate
// fields or opaque blobs. Canonicalization also strips ordering/whitespace.
fn summary(json: &str) -> Option<String> {
    if json.len() > 512 || !json.is_ascii() {
        return None;
    }
    fn trim(s: &str) -> &str {
        s.trim_matches([' ', '\r', '\n', '\t'])
    }
    let body = trim(trim(json).strip_prefix('{')?.strip_suffix('}')?);
    if body.is_empty() {
        return Some("{}".into());
    }
    let mut counters = BTreeMap::new();
    for entry in body.split(',') {
        let (key, value) = entry.split_once(':')?;
        let key = trim(key).strip_prefix('"')?.strip_suffix('"')?;
        if !matches!(key, "nodes" | "edges" | "files" | "changes" | "changed" | "added"
            | "removed" | "updated" | "deleted" | "ops" | "count" | "rules" | "weights"
            | "receipts" | "version" | "bytes" | "nodes_changed" | "edges_changed"
            | "changed_nodes" | "changed_edges" | "steps" | "updates" | "parameters") {
            return None;
        }
        let n = u32::try_from(number(trim(value)).ok()?).ok()?;
        if counters.insert(key, n).is_some() || counters.len() > 12 {
            return None;
        }
    }
    let fields = counters.into_iter().map(|(k, n)| format!("\"{k}\":{n}")).collect::<Vec<_>>();
    Some(format!("{{{}}}", fields.join(",")))
}

#[derive(Default)]
struct Mesh {
    state: SyncState,
    peers: BTreeMap<String, SyncPeerRecord>,
    outbox: Vec<SignedDeltaEnvelope>,
    inbox: Vec<SignedDeltaEnvelope>,
    applied: BTreeSet<String>,
    heads: BTreeMap<(bool, String, DeltaKind), String>,
    rejected: u64,
}

impl Mesh {
    fn status(&self, anchor_mac: String) -> SyncStatusSnapshot {
        SyncStatusSnapshot {
            state:self.state, peer_count:self.peers.len(),
            outbox_pending:self.outbox.iter().filter(|e| !self.applied.contains(&e.delta_id)).count(),
            inbox_applied:self.inbox.len(), rejected_raw_leaks:self.rejected, anchor_mac,
        }
    }

    fn peer(&self, peer_id: &str, kind: DeltaKind) -> Result<&SyncPeerRecord, Error> {
        self.peers.get(peer_id).filter(|p| !p.revoked && p.allowed_kinds.contains(&kind))
            .ok_or_else(|| blocked("unknown or revoked peer, or unauthorized delta kind"))
    }

    fn enroll(&mut self, peer: SyncPeerRecord) -> Result<(), Error> {
        if !id(&peer.peer_id) || !id(&peer.org_id) || !digest(&peer.key_fingerprint)
            || (!peer.revoked && peer.allowed_kinds.is_empty())
            || peer.allowed_kinds.len() != peer.allowed_kinds.iter().collect::<BTreeSet<_>>().len() {
            return Err(invalid("invalid peer, fingerprint or allowed kinds"));
        }
        if let Some(old) = self.peers.get(&peer.peer_id) {
            if old.revoked || old.org_id != peer.org_id || old.key_fingerprint != peer.key_fingerprint {
                return Err(blocked("peer cannot be resurrected or rebound"));
            }
        } else if self.peers.len() >= 256 || self.peers.values().any(|p| p.key_fingerprint == peer.key_fingerprint) {
            return Err(blocked("peer limit reached or fingerprint already enrolled"));
        }
        self.peers.insert(peer.peer_id.clone(), peer);
        Ok(())
    }
}

impl Stream for Mesh {
    const NAME: &'static str = "sync_mesh";
    const LIMIT: u64 = 8192;

    fn apply(&mut self, _: &Signer, _: u64, action:&str, fields:&[&str]) -> Result<(),Error> {
        match (action, fields) {
            ("state", &[name]) => self.state = SyncState::parse(name).ok_or_else(|| invalid("invalid sync state"))?,
            ("reject", &[]) => self.rejected += 1,
            ("peer", [peer,org,fp,revoked,kinds @ ..]) => {
                self.enroll(SyncPeerRecord {
                    peer_id:(*peer).into(), org_id:(*org).into(), key_fingerprint:(*fp).into(),
                    revoked:flag(revoked)?,
                    allowed_kinds:kinds.iter().map(|k| DeltaKind::parse(k).ok_or_else(|| invalid("unknown kind")))
                        .collect::<Result<_,_>>()?,
                })?;
            }
            ("out" | "in", &[key,peer,kind,base,target,json,time,mac]) => {
                let kind = DeltaKind::parse(kind).ok_or_else(|| invalid("invalid delta kind"))?;
                self.peer(peer,kind)?;
                if !digest(key) || !digest(mac) || !digest(base) || !digest(target) || summary(json).as_deref()!=Some(json) {
                    return Err(blocked("noncanonical envelope"));
                }
                let env = SignedDeltaEnvelope {
                    delta_id:key.into(), peer_id:peer.into(),kind,base_root_blake3:base.into(),
                    target_root_blake3:target.into(),summary_json:json.into(),contains_raw_source:false,
                    created_epoch_ms:number(time)?,delta_mac:mac.into(),
                };
                let inbound = action == "in";
                let stream = (inbound, peer.to_owned(),kind);
                if inbound && (self.state != SyncState::PeeredMeshStateB || !self.applied.insert(key.into())) {
                    return Err(blocked("air gap or repeated delta"));
                }
                if self.heads.get(&stream).is_some_and(|head| head != base) {
                    return Err(Error::new("SYNC_CONFLICT","base root differs from the current branch head"));
                }
                self.heads.insert(stream,target.into());
                if !inbound {
                    self.outbox.push(env);
                } else {
                    self.inbox.push(env);
                }
            }
            _ => return Err(invalid("invalid mesh event")),
        }
        Ok(())
    }
}

/// Explicitly provision the sealed delta-journal mesh store in `<root>/.wright`.
/// Runtime reads and writes never create this store implicitly.
pub fn initialize_sync_mesh_store(root: &Path) -> Result<(), SyncError> {
    sealed::provision_journal_named(root, Mesh::NAME).map_err(SyncError::from)
}

impl SignedDeltaEnvelope {
    fn record(&self, edit: journal::Edit<'_,Mesh>, action:&str) -> Result<(),Error> {
        edit.append(action, &[&self.delta_id, &self.peer_id, self.kind.as_str(),
            &self.base_root_blake3, &self.target_root_blake3, &self.summary_json,
            &self.created_epoch_ms.to_string(), &self.delta_mac])?;
        Ok(())
    }
}

/// Fingerprints are public identifiers, never MAC keys. With no transport
/// key the seal is machine/workspace-local. Paired endpoints can provision
/// the same high-entropy channel key in memory, outside the workspace.
#[derive(Default)]
pub struct SyncMeshManager {
    channels: BTreeMap<String, [u8;32]>,
}

unsafe extern "C" {
    fn wright_blake3_keyed_hash_parts(key:*const u8,parts:*const *const u8,lens:*const usize,
        count:usize,out:*mut u8,out_len:usize);
}

impl SyncMeshManager {
    pub fn new() -> Self { Self::default() }

    /// Pin a pre-provisioned channel under its BLAKE3 fingerprint. Only the
    /// fingerprint belongs in `SyncPeerRecord`; do not send keys over RPC.
    pub fn with_channel_key(mut self, key:[u8;32]) -> Result<Self,SyncError> {
        if key == [0;32] || self.channels.len() >= 256 {
            return Err(invalid("invalid channel key or channel limit reached").into());
        }
        self.channels.insert(blake3_hex(&key),key);
        Ok(self)
    }

    fn mac(&self, signer:&Signer, peer:&SyncPeerRecord, env:&SignedDeltaEnvelope) -> Result<String,Error> {
        let fields = sealed::frame(&[
            peer.org_id.as_bytes(),peer.key_fingerprint.as_bytes(), env.delta_id.as_bytes(),
            env.peer_id.as_bytes(),env.kind.as_str().as_bytes(),env.base_root_blake3.as_bytes(),
            env.target_root_blake3.as_bytes(),env.summary_json.as_bytes(),
            &[u8::from(env.contains_raw_source)], &env.created_epoch_ms.to_be_bytes(),
        ]);
        let Some(key) = self.channels.get(&peer.key_fingerprint) else {
            if !self.channels.is_empty() {
                return Err(blocked("no provisioned key for this channel"));
            }
            return Ok(signer.mac(b"wright-mesh-local-v1",&[&fields]));
        };
        let wire = sealed::frame(&[b"wright-mesh-channel-v1",&fields]);
        let mut out = [0;32];
        // SAFETY: build.rs's keyed shim reads one live framed slice, a
        // 32-byte key and the matching length; writes only the fixed output.
        unsafe {
            wright_blake3_keyed_hash_parts(key.as_ptr(),&wire.as_ptr(),&wire.len(),1,out.as_mut_ptr(),out.len());
        }
        Ok(hex_32(&out))
    }

    pub fn status(&self,ws_root:&Path) -> Result<SyncStatusSnapshot,SyncError> {
        let (mesh,anchor) = journal::read::<Mesh>(ws_root)?;
        Ok(mesh.status(anchor))
    }

    pub fn set_state(&self,ws_root:&Path,state:SyncState) -> Result<SyncStatusSnapshot,SyncError> {
        Ok(journal::update::<Mesh,_>(ws_root,|edit| {
            let (mesh,anchor) = edit.append("state",&[state.as_str()])?;
            Ok(mesh.status(anchor))
        })?)
    }

    pub fn register_peer(&self,ws_root:&Path,peer:SyncPeerRecord) -> Result<SyncPeerRecord,SyncError> {
        if peer.allowed_kinds.len()>4 { return Err(invalid("too many delta kinds").into()); }
        Ok(journal::update::<Mesh,_>(ws_root,|edit| {
            let revoked = peer.revoked.to_string();
            let mut fields = vec![peer.peer_id.as_str(),&peer.org_id,&peer.key_fingerprint,&revoked];
            fields.extend(peer.allowed_kinds.iter().map(|k| k.as_str()));
            edit.append("peer",&fields)?;
            Ok(peer)
        })?)
    }

    // Return the refusal only AFTER the counter commits. Never persist the
    // rejected bytes, even to the WAL, diagnostics, or an audit message.
    fn reject(&self,root:&Path) -> Result<SignedDeltaEnvelope,SyncError> {
        journal::update::<Mesh,_>(root,|edit| edit.append("reject",&[]).map(|_| ()))?;
        Err(blocked("only digest deltas and approved aggregate counters may leave the workspace").into())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn queue_outbox_delta(&self,ws_root:&Path,peer_id:&str,kind:DeltaKind,base_root:&str,
        target_root:&str,summary_json:&str,contains_raw_source:bool) -> Result<SignedDeltaEnvelope,SyncError> {
        if contains_raw_source || !digest(base_root) || !digest(target_root) || !id(peer_id) {
            return self.reject(ws_root);
        }
        let Some(summary_json) = summary(summary_json) else { return self.reject(ws_root) };
        Ok(journal::update::<Mesh,_>(ws_root, |edit| {
            let peer=edit.state.peer(peer_id,kind)?;
            let created_epoch_ms=now()?;
            let delta_id=edit.signer.mac(b"wright-mesh-id-v1",&[
                peer_id.as_bytes(), kind.as_str().as_bytes(),base_root.as_bytes(),target_root.as_bytes(),
                summary_json.as_bytes(), &created_epoch_ms.to_be_bytes(), &(edit.state.outbox.len() as u64).to_be_bytes(),
            ]);
            let mut env=SignedDeltaEnvelope {
                delta_id,peer_id:peer_id.into(),kind,base_root_blake3:base_root.into(),target_root_blake3:target_root.into(),
                summary_json,contains_raw_source:false,created_epoch_ms,delta_mac:String::new(),
            };
            env.delta_mac=self.mac(edit.signer,peer,&env)?;
            env.record(edit,"out")?;
            Ok(env)
        })?)
    }

    pub fn ingest_peer_delta(&self,ws_root:&Path,env:SignedDeltaEnvelope) -> Result<SignedDeltaEnvelope,SyncError> {
        if env.contains_raw_source || summary(&env.summary_json).as_deref()!=Some(env.summary_json.as_str())
            || !digest(&env.base_root_blake3) || !digest(&env.target_root_blake3) {
            return self.reject(ws_root);
        }
        Ok(journal::update::<Mesh,_>(ws_root,|edit| {
            if edit.state.state != SyncState::PeeredMeshStateB {
                return Err(blocked("cannot ingest in air-gapped state A"));
            }
            if !id(&env.peer_id) || !digest(&env.delta_id) || !digest(&env.delta_mac) {
                return Err(blocked("invalid delta identity or signature"));
            }
            let peer = edit.state.peer(&env.peer_id,env.kind)?;
            if !sealed::matches_mac(&env.delta_mac,&self.mac(edit.signer,peer,&env)?) {
                return Err(Error::integrity("delta authentication failed"));
            }
            env.record(edit,"in")?;
            Ok(env)
        })?)
    }

    /// Local audit history, in enqueue and apply order respectively.
    pub fn list_deltas(&self,ws_root:&Path) -> Result<(Vec<SignedDeltaEnvelope>,Vec<SignedDeltaEnvelope>),SyncError> {
        let (mesh,_) = journal::read::<Mesh>(ws_root)?;
        Ok((mesh.outbox,mesh.inbox))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DeltaKind::{MerkleAstDelta, ModelWeightDelta, PolicyDelta, ProvenanceReceipt};
    use SyncState::{AirGappedStateA, PeeredMeshStateB};
    use std::fs;

    fn peer() -> SyncPeerRecord {
        SyncPeerRecord {
            peer_id:"pair-1".into(),org_id:"factory".into(),key_fingerprint:blake3_hex(&[7;32]),
            allowed_kinds:vec![MerkleAstDelta,PolicyDelta],revoked:false,
        }
    }

    fn queue(m:&SyncMeshManager,root:&Path,from:u8,to:u8) -> Result<SignedDeltaEnvelope,SyncError> {
        m.queue_outbox_delta(root,"pair-1",MerkleAstDelta,&blake3_hex(&[from]),&blake3_hex(&[to]),
            r#"{ "nodes": 7, "edges": 1 }"#,false)
    }

    #[test]
    fn mesh_airgap_reconnect_conflict_and_replay() -> Result<(),SyncError> {
        let root = sealed::scratch();
        initialize_sync_mesh_store(&root)?;
        let m = SyncMeshManager::new();
        for state in [AirGappedStateA,PeeredMeshStateB] {
            assert_eq!(SyncState::parse(state.as_str()),Some(state));
        }
        for kind in [MerkleAstDelta,PolicyDelta,ModelWeightDelta,ProvenanceReceipt] {
            assert_eq!(DeltaKind::parse(kind.as_str()),Some(kind));
        }
        assert_eq!(DeltaKind::parse("Raw"),None);
        assert_eq!(m.status(&root)?.state,AirGappedStateA);
        m.register_peer(&root,peer())?;
        let env=queue(&m,&root,0,1)?;
        assert_eq!(env.summary_json,r#"{"edges":1,"nodes":7}"#);
        assert_eq!(m.ingest_peer_delta(&root,env.clone()).expect_err("offline").code,"POLICY_BLOCKED");
        assert_eq!(queue(&m,&root,0,2).expect_err("fork").code,"SYNC_CONFLICT");
        let online=m.set_state(&root,PeeredMeshStateB)?;
        assert_eq!(online.outbox_pending,1);
        assert_eq!(online,m.status(&root)?);
        assert_eq!(m.ingest_peer_delta(&root,env.clone())?,env);
        assert!(m.ingest_peer_delta(&root,env.clone()).is_err());
        let second=queue(&m,&root,1,2)?;
        m.ingest_peer_delta(&root,second.clone())?;
        let history=vec![env,second];
        assert_eq!(SyncMeshManager::new().list_deltas(&root)?,(history.clone(),history));
        let offline=m.set_state(&root,AirGappedStateA)?;
        assert_eq!((offline.inbox_applied,offline.outbox_pending),(2,0));
        Ok(())
    }

    #[test]
    fn rejected_raw_bytes_never_enter_history() -> Result<(),SyncError> {
        let root=sealed::scratch();
        initialize_sync_mesh_store(&root)?;
        let m=SyncMeshManager::new();
        m.register_peer(&root,peer())?;
        let forbidden = [
            (true,"{}"),(false,r#"{"source":"fn raw_marker(){}"}"#),
            (false,r#"{"nodes":"cmF3X21hcmtlcg=="}"#),(false,r#"{"files":[1]}"#),
            (false,r#"{"\u006eodes":1}"#),(false,r#"{"nodes":1,"nodes":2}"#),
            (false,r#"{"files":01}"#),(false,r#"{"nodes":1}raw_marker"#),
        ];
        for (raw,json) in forbidden {
            let error=m.queue_outbox_delta(&root,"pair-1",MerkleAstDelta,&"a".repeat(64),&"b".repeat(64),json,raw)
                .expect_err("raw or malformed input");
            assert_eq!(error.code,"POLICY_BLOCKED");
            assert!(!error.message.contains("raw_marker"));
        }
        assert_eq!(SyncMeshManager::new().status(&root)?.rejected_raw_leaks,forbidden.len() as u64);
        assert_eq!(m.list_deltas(&root)?,(vec![],vec![]));
        let data=fs::read(root.join(".wright/sync_mesh.db")).expect("read scratch database");
        assert!(!data.windows(10).any(|w|w==b"raw_marker"));
        Ok(())
    }

    #[test]
    fn mesh_channel_authentication_and_peer_revocation() -> Result<(),SyncError> {
        let a=sealed::scratch();
        let b=sealed::scratch();
        initialize_sync_mesh_store(&a)?;
        initialize_sync_mesh_store(&b)?;
        let source=SyncMeshManager::new().with_channel_key([7;32])?;
        let sink=SyncMeshManager::new().with_channel_key([7;32])?;
        source.register_peer(&a,peer())?;
        let env=queue(&source,&a,1,2)?;
        sink.set_state(&b,PeeredMeshStateB)?;
        assert!(sink.ingest_peer_delta(&b,env.clone()).is_err());
        sink.register_peer(&b,peer())?;
        let wrong=SyncMeshManager::new().with_channel_key([8;32])?;
        assert!(wrong.ingest_peer_delta(&b,env.clone()).is_err());
        assert!(SyncMeshManager::new().ingest_peer_delta(&b,env.clone()).is_err());
        for i in 0..8 {
            let mut bad=env.clone();
            match i {
                0=>bad.kind=PolicyDelta,
                1=>bad.created_epoch_ms+=1,
                2=>bad.target_root_blake3=blake3_hex(b"new"),
                3=>bad.delta_mac=blake3_hex(b"unkeyed"),
                4=>bad.summary_json="{}".into(),
                5=>bad.kind=ModelWeightDelta,
                6=>bad.delta_id=blake3_hex(b"replay"),
                _=>bad.contains_raw_source=true,
            }
            assert!(sink.ingest_peer_delta(&b,bad).is_err());
        }
        assert_eq!(sink.status(&b)?.inbox_applied,0);
        assert_eq!(sink.ingest_peer_delta(&b,env.clone())?,env);
        let second=queue(&source,&a,2,3)?;
        sink.register_peer(&b,SyncPeerRecord{revoked:true,..peer()})?;
        assert!(sink.ingest_peer_delta(&b,second).is_err());
        assert!(sink.register_peer(&b,peer()).is_err());
        Ok(())
    }

    #[test]
    fn mesh_tampering_and_orphan_anchor_block_reads_and_writes() -> Result<(),Box<dyn std::error::Error>> {
        let root=sealed::scratch();
        initialize_sync_mesh_store(&root)?;
        let m=SyncMeshManager::new();
        m.register_peer(&root,peer())?;
        m.set_state(&root,PeeredMeshStateB)?;
        let db_path=root.join(".wright/sync_mesh.db");
        let db=rusqlite::Connection::open(&db_path)?;
        assert_eq!(db.execute("DELETE FROM events WHERE seq=2",[])?,1);
        drop(db);
        assert_eq!(m.status(&root).expect_err("truncated").code,"INTEGRITY_ERROR");
        assert_eq!(queue(&m,&root,0,1).expect_err("cannot reseal").code,"INTEGRITY_ERROR");
        fs::rename(&db_path,root.join(".wright/sync_mesh.detached"))?;
        assert_eq!(m.list_deltas(&root).expect_err("missing DB").code,"INTEGRITY_ERROR");
        assert_eq!(m.set_state(&root,AirGappedStateA).expect_err("orphan").code,"INTEGRITY_ERROR");
        assert!(!db_path.exists());
        Ok(())
    }
}
