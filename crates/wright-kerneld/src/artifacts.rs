//! M29: workspace-bound, signed artifact heads. Reviews are revisions too.
use crate::flight_recorder::journal::{blocked, id, now, text};
use crate::maia_ir::{
    MaiaError,
    sealed::{self, Signer, Snapshot},
};
use crate::pq_trust::{PqTrustAuthority, PqTrustError};
use crate::rbac::{ActorRole, RbacBroker, RdeTier};
use crate::vcs::blake3_hex;
use rusqlite::{Connection, params};
use std::{collections::BTreeMap, fmt, path::Path};

const DOMAIN: &str = "wright-artifact-plane-v1";
const MAX_BYTES: usize = 256 * 1024;
const MAX_HEADS: usize = 512;
// Each SQLite row must fit sealed's 16 KiB value/record limit, including headers.
const CHUNK: usize = 12 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactError {
    pub code: String,
    pub message: String,
}
impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for ArtifactError {}
impl From<MaiaError> for ArtifactError {
    fn from(e: MaiaError) -> Self {
        Self {
            code: e.code.into(),
            message: e.message,
        }
    }
}
macro_rules! wire_enum {
    ($name:ident { $($case:ident => $wire:literal),+ }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($case),+ }
        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $(Self::$case => $wire),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                $(if s.eq_ignore_ascii_case($wire) || s.eq_ignore_ascii_case(stringify!($case)) {
                    return Some(Self::$case);
                })+
                None
            }
        }
    };
}
wire_enum!(ArtifactKind {
    Plan => "PLAN", TaskChecklist => "TASK_CHECKLIST", Walkthrough => "WALKTHROUGH",
    Review => "REVIEW", AuditReceipt => "AUDIT_RECEIPT", ArchitectureSpec => "ARCHITECTURE_SPEC"
});
wire_enum!(ArtifactApprovalState {
    Draft => "DRAFT", AwaitingReview => "AWAITING_REVIEW",
    Approved => "APPROVED", Rejected => "REJECTED"
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactSummary {
    pub artifact_id: String,
    pub kind: ArtifactKind,
    pub title: String,
    pub session_id: String,
    pub run_id: String,
    pub revision: u64,
    pub approval_state: ArtifactApprovalState,
    pub reviewed_by: String,
    pub content_blake3: String,
    pub revision_mac: String,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub updated_epoch_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub summary: ArtifactSummary,
    pub content_md: String,
    pub review_note: String,
    pub pq_domain: String,
    pub pq_root: String,
    pub pq_signature_hex: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerificationReport {
    pub artifact_id: String,
    pub revision: u64,
    pub verified: bool,
    pub mac_valid: bool,
    pub pq_valid: bool,
    pub content_blake3: String,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
}
fn pq_error(e: PqTrustError) -> MaiaError {
    MaiaError::new(e.code, e.message)
}
fn invalid(msg: &'static str) -> MaiaError {
    MaiaError::new("INVALID_INPUT", msg)
}
fn corrupt() -> MaiaError {
    MaiaError::integrity("invalid artifact revision or signature")
}
fn missing() -> MaiaError {
    MaiaError::new("NOT_FOUND", "artifact not found")
}
fn reviewer(broker: &RbacBroker, token: Option<&str>) -> Result<String, MaiaError> {
    broker
        .resolve_verified_actor(token)
        .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
        .map(|a| a.actor_id)
        .ok_or_else(|| blocked("live Tier3Commit HumanOperator required"))
}
impl ArtifactRecord {
    fn mac(&self, signer: &Signer) -> String {
        let s = &self.summary;
        signer.mac(
            b"wright-artifact-revision-v1",
            &[
                s.artifact_id.as_bytes(),
                s.kind.as_str().as_bytes(),
                s.title.as_bytes(),
                s.session_id.as_bytes(),
                s.run_id.as_bytes(),
                &s.revision.to_be_bytes(),
                s.approval_state.as_str().as_bytes(),
                s.reviewed_by.as_bytes(),
                self.review_note.as_bytes(),
                s.content_blake3.as_bytes(),
                &s.updated_epoch_ms.to_be_bytes(),
                s.pq_public_fingerprint.as_bytes(),
            ],
        )
    }
    fn digest(&self) -> String {
        blake3_hex(&sealed::frame(&[
            DOMAIN.as_bytes(),
            self.summary.revision_mac.as_bytes(),
        ]))
    }
    fn verify(&self, signer: &Signer) -> Result<(), MaiaError> {
        let s = &self.summary;
        if s.revision == 0
            || !id(&s.artifact_id)
            || self.content_md.len() > MAX_BYTES
            || !sealed::matches_mac(&s.content_blake3, &blake3_hex(self.content_md.as_bytes()))
            || !sealed::matches_mac(&s.revision_mac, &self.mac(signer))
            || self.pq_domain != DOMAIN
            || !sealed::matches_mac(&self.pq_root, &self.digest())
        {
            return Err(corrupt());
        }
        let auth = PqTrustAuthority::global().map_err(pq_error)?;
        if s.pq_public_fingerprint != auth.public_fingerprint() {
            return Err(corrupt());
        }
        PqTrustAuthority::verify_receipt(
            auth.public_pem(),
            &s.pq_alg,
            DOMAIN,
            &self.pq_root,
            &self.pq_signature_hex,
        )
        .map_err(|_| corrupt())
    }
    fn save(mut self, db: &Connection, signer: &Signer) -> Result<Self, MaiaError> {
        let auth = PqTrustAuthority::global().map_err(pq_error)?;
        self.summary.updated_epoch_ms = now()?;
        self.summary.pq_public_fingerprint = auth.public_fingerprint();
        self.summary.revision_mac = self.mac(signer);
        let receipt = auth
            .sign_domain_root(DOMAIN, &self.digest())
            .map_err(pq_error)?;
        self.summary.pq_alg = receipt.alg;
        self.pq_domain = receipt.domain;
        self.pq_root = receipt.root;
        self.pq_signature_hex = receipt.signature_hex;
        let s = &self.summary;
        db.execute(
            "DELETE FROM artifact_chunks WHERE artifact_id=?1",
            [&s.artifact_id],
        )?;
        db.execute(
            "DELETE FROM artifacts WHERE artifact_id=?1",
            [&s.artifact_id],
        )?;
        db.execute(
            "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                s.artifact_id,
                s.kind.as_str(),
                s.title,
                s.session_id,
                s.run_id,
                s.revision,
                s.approval_state.as_str(),
                s.reviewed_by,
                s.content_blake3,
                s.revision_mac,
                s.pq_alg,
                s.pq_public_fingerprint,
                s.updated_epoch_ms,
                self.review_note,
                self.pq_domain,
                self.pq_root
            ],
        )?;
        // Part zero stores the detached signature separately from the bounded metadata row.
        let mut insert = db.prepare("INSERT INTO artifact_chunks VALUES(?,?,?)")?;
        insert.execute(params![s.artifact_id, 0, self.pq_signature_hex.as_bytes()])?;
        for (idx, part) in self.content_md.as_bytes().chunks(CHUNK).enumerate() {
            insert.execute(params![s.artifact_id, idx + 1, part])?;
        }
        // sealed::update reloads and verifies the complete post-image before publishing.
        Ok(self)
    }
}

#[derive(Default)]
struct Heads(BTreeMap<String, ArtifactRecord>);
impl Snapshot for Heads {
    const NAME: &'static str = "artifacts";
    const SCHEMA: &'static [&'static str] = &[
        "CREATE TABLE artifacts(artifact_id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,session_id TEXT NOT NULL,run_id TEXT NOT NULL,revision INTEGER NOT NULL,approval_state TEXT NOT NULL,reviewed_by TEXT NOT NULL,content_blake3 TEXT NOT NULL,revision_mac TEXT NOT NULL,pq_alg TEXT NOT NULL,pq_public_fingerprint TEXT NOT NULL,updated_epoch_ms INTEGER NOT NULL,review_note TEXT NOT NULL,pq_domain TEXT NOT NULL,pq_root TEXT NOT NULL) STRICT, WITHOUT ROWID",
        "CREATE TABLE artifact_chunks(artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),part INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(artifact_id,part)) STRICT, WITHOUT ROWID",
    ];
    fn load(db: &Connection, signer: &Signer) -> Result<Self, MaiaError> {
        let mut heads = Self::default();
        let mut query = db.prepare("SELECT * FROM artifacts ORDER BY artifact_id LIMIT ?")?;
        let mut rows = query.query([MAX_HEADS + 1])?;
        let mut chunks = db.prepare(
            "SELECT artifact_id,part,data FROM artifact_chunks ORDER BY artifact_id,part",
        )?;
        let mut parts = chunks.query([])?;
        let mut next = parts.next()?;
        while let Some(r) = rows.next()? {
            if heads.0.len() >= MAX_HEADS {
                return Err(corrupt());
            }
            let artifact_id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            let state: String = r.get(6)?;
            let summary = ArtifactSummary {
                artifact_id: artifact_id.clone(),
                kind: ArtifactKind::parse(&kind).ok_or_else(corrupt)?,
                title: r.get(2)?,
                session_id: r.get(3)?,
                run_id: r.get(4)?,
                revision: r.get(5)?,
                approval_state: ArtifactApprovalState::parse(&state).ok_or_else(corrupt)?,
                reviewed_by: r.get(7)?,
                content_blake3: r.get(8)?,
                revision_mac: r.get(9)?,
                pq_alg: r.get(10)?,
                pq_public_fingerprint: r.get(11)?,
                updated_epoch_ms: r.get(12)?,
            };
            if summary.kind.as_str() != kind || summary.approval_state.as_str() != state {
                return Err(corrupt());
            }
            let mut bytes = Vec::new();
            let mut signature = String::new();
            let mut index = 0usize;
            while let Some(part) = next {
                if part.get::<_, String>(0)? != artifact_id {
                    break;
                }
                let data: Vec<u8> = part.get(2)?;
                if part.get::<_, usize>(1)? != index || data.is_empty() || data.len() > CHUNK {
                    return Err(corrupt());
                }
                if index == 0 {
                    signature = String::from_utf8(data).map_err(|_| corrupt())?;
                } else {
                    if bytes.len() != (index - 1) * CHUNK || bytes.len() + data.len() > MAX_BYTES {
                        return Err(corrupt());
                    }
                    bytes.extend_from_slice(&data);
                }
                index += 1;
                next = parts.next()?;
            }
            let record = ArtifactRecord {
                summary,
                content_md: String::from_utf8(bytes).map_err(|_| corrupt())?,
                review_note: r.get(13)?,
                pq_domain: r.get(14)?,
                pq_root: r.get(15)?,
                pq_signature_hex: signature,
            };
            record.verify(signer)?;
            heads.0.insert(artifact_id, record);
        }
        if next.is_some() {
            return Err(corrupt());
        }
        Ok(heads)
    }
    fn anchor(&self, signer: &Signer) -> String {
        let mut chain = signer.mac(
            b"wright-artifact-heads-v1",
            &[&(self.0.len() as u64).to_be_bytes()],
        );
        for record in self.0.values() {
            chain = signer.mac(
                b"wright-artifact-link-v1",
                &[
                    chain.as_bytes(),
                    record.summary.revision_mac.as_bytes(),
                    record.pq_signature_hex.as_bytes(),
                ],
            );
        }
        chain
    }
}

#[derive(Default)]
pub struct ArtifactManager;
impl ArtifactManager {
    pub fn new() -> Self {
        Self
    }
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        kind: ArtifactKind,
        title: &str,
        session_id: &str,
        run_id: &str,
        content_md: &str,
        request_review: bool,
    ) -> Result<ArtifactRecord, ArtifactError> {
        if !id(artifact_id)
            || !text(title, 512)
            || [session_id, run_id].iter().any(|v| !v.is_empty() && !id(v))
            || content_md.len() > MAX_BYTES
        {
            return Err(invalid("invalid artifact metadata or content above 256 KiB").into());
        }
        Ok(sealed::update::<Heads, _>(ws_root, |db, signer, heads| {
            let previous = heads.0.get(artifact_id);
            if previous.is_none() && heads.0.len() >= MAX_HEADS {
                return Err(MaiaError::new("LIMIT_EXCEEDED", "512 artifact limit"));
            }
            let revision = previous.map_or(0, |r| r.summary.revision) + 1;
            let summary = ArtifactSummary {
                artifact_id: artifact_id.into(),
                kind,
                title: title.into(),
                session_id: session_id.into(),
                run_id: run_id.into(),
                revision,
                approval_state: if request_review {
                    ArtifactApprovalState::AwaitingReview
                } else {
                    ArtifactApprovalState::Draft
                },
                reviewed_by: String::new(),
                content_blake3: blake3_hex(content_md.as_bytes()),
                revision_mac: String::new(),
                pq_alg: String::new(),
                pq_public_fingerprint: String::new(),
                updated_epoch_ms: 0,
            };
            ArtifactRecord {
                summary,
                content_md: content_md.into(),
                review_note: String::new(),
                pq_domain: String::new(),
                pq_root: String::new(),
                pq_signature_hex: String::new(),
            }
            .save(db, signer)
        })?)
    }
    pub fn get_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
    ) -> Result<ArtifactRecord, ArtifactError> {
        Ok(sealed::read::<Heads>(ws_root)?
            .0
            .0
            .remove(artifact_id)
            .ok_or_else(missing)?)
    }
    pub fn delete_artifact_with_session(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<bool, ArtifactError> {
        if !id(artifact_id) {
            return Err(invalid("invalid artifact_id").into());
        }
        let actor = broker
            .resolve_verified_actor(session_token)
            .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
            .ok_or_else(|| blocked("verified Tier 3 HumanOperator required to delete artifacts"))?;
        Ok(sealed::update::<Heads, _>(ws_root, |db, _signer, heads| {
            let _live = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            if !heads.0.contains_key(artifact_id) {
                return Ok(false);
            }
            db.execute(
                "DELETE FROM artifact_chunks WHERE artifact_id=?1",
                params![artifact_id],
            )?;
            let rows = db.execute(
                "DELETE FROM artifacts WHERE artifact_id=?1",
                params![artifact_id],
            )?;
            Ok(rows > 0)
        })?)
    }
    pub fn list_artifacts(
        &self,
        ws_root: &Path,
        kind_filter: Option<ArtifactKind>,
        state_filter: Option<ArtifactApprovalState>,
    ) -> Result<(Vec<ArtifactSummary>, String), ArtifactError> {
        let (heads, anchor) = sealed::read::<Heads>(ws_root)?;
        Ok((
            heads
                .0
                .into_values()
                .map(|r| r.summary)
                .filter(|s| {
                    kind_filter.is_none_or(|k| k == s.kind)
                        && state_filter.is_none_or(|v| v == s.approval_state)
                })
                .collect(),
            anchor,
        ))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn review_artifact_with_session(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        expected_rev: u64,
        approve: bool,
        note: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ArtifactRecord, ArtifactError> {
        reviewer(broker, session_token)?;
        if note.len() > 4096 {
            return Err(invalid("review note exceeds 4096 bytes").into());
        }
        Ok(sealed::update::<Heads, _>(ws_root, |db, signer, heads| {
            let actor = reviewer(broker, session_token)?;
            let mut r = heads.0.get(artifact_id).ok_or_else(missing)?.clone();
            if r.summary.revision != expected_rev {
                return Err(MaiaError::new("CONFLICT", "artifact revision changed"));
            }
            r.summary.revision += 1;
            r.summary.reviewed_by = actor;
            r.summary.approval_state = if approve {
                ArtifactApprovalState::Approved
            } else {
                ArtifactApprovalState::Rejected
            };
            r.review_note = note.into();
            r.save(db, signer)
        })?)
    }
    pub fn verify_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
    ) -> Result<ArtifactVerificationReport, ArtifactError> {
        // Heads::load verifies content, MAC and pinned PQ receipt; no report on failure.
        let s = self.get_artifact(ws_root, artifact_id)?.summary;
        Ok(ArtifactVerificationReport {
            artifact_id: s.artifact_id,
            revision: s.revision,
            verified: true,
            mac_valid: true,
            pq_valid: true,
            content_blake3: s.content_blake3,
            pq_alg: s.pq_alg,
            pq_public_fingerprint: s.pq_public_fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    type Test = Result<(), Box<dyn std::error::Error>>;
    fn put(root: &Path, md: &str, review: bool) -> Result<ArtifactRecord, ArtifactError> {
        ArtifactManager.upsert_artifact(root, "a", ArtifactKind::Plan, "Plan", "s", "r", md, review)
    }
    #[test]
    fn signed_reviews_are_versioned_and_require_live_humans() -> Test {
        let root = sealed::scratch();
        let broker = RbacBroker::new();
        let first = put(&root, "first", true)?;
        assert_eq!(first.summary.revision, 1);
        let review = |rev, ok, token: Option<&str>| {
            ArtifactManager
                .review_artifact_with_session(&root, "a", rev, ok, "reviewed", &broker, token)
        };
        for role in ["HumanOperator", "VerifierNode"] {
            let low = broker.open_session("junior", role, 2, "test", false)?;
            assert_eq!(
                review(1, true, Some(&low.session_token)).unwrap_err().code,
                "POLICY_BLOCKED"
            );
        }
        let op = broker.open_session("reviewer", "HumanOperator", 3, "test", false)?;
        let t = Some(op.session_token.as_str());
        let approved = review(1, true, t)?;
        assert_eq!(approved.summary.revision, 2);
        assert_eq!(
            approved.summary.approval_state,
            ArtifactApprovalState::Approved
        );
        assert_ne!(approved.pq_root, first.pq_root);
        assert_eq!(review(1, false, t).unwrap_err().code, "CONFLICT");
        let draft = put(&root, "next", false)?;
        assert_eq!(draft.summary.approval_state, ArtifactApprovalState::Draft);
        assert!(draft.summary.reviewed_by.is_empty() && draft.review_note.is_empty());
        assert_eq!(put(&root, "third", true)?.summary.revision, 4);
        assert_eq!(
            review(4, false, t)?.summary.approval_state,
            ArtifactApprovalState::Rejected
        );
        assert_eq!(
            put(&root, "fourth", true)?.summary.approval_state,
            ArtifactApprovalState::AwaitingReview
        );
        assert!(broker.revoke_session(&op.session_id).0);
        assert_eq!(review(6, true, t).unwrap_err().code, "POLICY_BLOCKED");
        Ok(())
    }
    #[test]
    fn chunk_boundary_utf8_and_tamper() -> Test {
        for part in [0, 1] {
            let root = sealed::scratch();
            let md = "x".repeat(CHUNK - 1) + "é" + &"y".repeat(MAX_BYTES - CHUNK - 1);
            assert!(put(&root, &(md.clone() + "!"), false).is_err());
            let saved = put(&root, &md, false)?;
            assert_eq!(ArtifactManager.get_artifact(&root, "a")?, saved);
            let report = ArtifactManager.verify_artifact(&root, "a")?;
            assert!(report.verified && report.mac_valid && report.pq_valid);
            assert_eq!(report.pq_alg, "ML-DSA-65");
            let db = Connection::open(root.join(".wright/artifacts.db"))?;
            assert_eq!(
                db.execute(
                    "UPDATE artifact_chunks SET data=zeroblob(length(data)) WHERE part=?",
                    [part]
                )?,
                1
            );
            drop(db);
            assert_eq!(
                ArtifactManager
                    .verify_artifact(&root, "a")
                    .unwrap_err()
                    .code,
                "INTEGRITY_ERROR"
            );
        }
        Ok(())
    }
    #[test]
    fn missing_store_components_and_transplant_fail_closed() -> Test {
        let source = sealed::scratch();
        let dest = sealed::scratch();
        put(&source, "source", false)?;
        put(&dest, "dest", false)?;
        for name in [".wright/artifacts.db", ".wright/artifacts.anchor"] {
            fs::copy(source.join(name), dest.join(name))?;
        }
        let check = |root: &Path| {
            assert_eq!(
                ArtifactManager
                    .list_artifacts(root, None, None)
                    .unwrap_err()
                    .code,
                "INTEGRITY_ERROR"
            )
        };
        check(&dest);
        fs::rename(source.join(".wright/artifacts.db"), source.join("saved.db"))?;
        check(&source);
        assert_eq!(
            put(&source, "replacement", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        fs::rename(
            dest.join(".wright/artifacts.anchor"),
            dest.join("saved.anchor"),
        )?;
        check(&dest);
        Ok(())
    }
}
