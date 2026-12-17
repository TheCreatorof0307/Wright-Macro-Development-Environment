//! M28 append-only SBOM provenance. The eligible organizations are frozen at
//! proposal time. Only verified parents may be referenced, so insertion order
//! is also a topological ordering for suspension and veto propagation.

use crate::flight_recorder::journal::{
    self, Stream, blocked, digest, flag, id, invalid, now, number, text,
};
use crate::maia_ir::{
    MaiaError as Error,
    sealed::{self, Signer},
};
use crate::rbac::{ActorRole, RbacBroker, RdeTier};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

journal::engine_error!(MdeFederationError);
const MAX_ORGS: usize = 64;
const MAX_PARENTS: usize = 16;
const MAX_RECORDS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederatedOrg {
    pub org_id: String,
    pub display_name: String,
    pub trust_domain: String,
    pub key_fingerprint: String,
    pub max_tier: u8,
    pub suspended: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossOrgAttestation {
    pub org_id: String,
    pub signer_actor_id: String,
    pub signer_fingerprint: String,
    pub verdict: String,
    pub note: String,
    pub epoch_ms: u64,
    pub attestation_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederatedProvenanceRecord {
    pub record_id: String,
    pub artifact_name: String,
    pub sbom_blake3: String,
    pub parent_record_ids: Vec<String>,
    pub origin_org_id: String,
    pub required_org_quorum: u8,
    pub attestations: Vec<CrossOrgAttestation>,
    pub state: String,
    pub contains_raw_data: bool,
    pub record_mac: String,
}

struct Proposal {
    record: FederatedProvenanceRecord,
    eligible: BTreeSet<String>,
    authorities: BTreeSet<String>,
    proposal_mac: String,
}

impl Proposal {
    fn refresh(
        &mut self,
        signer: &Signer,
        orgs: &BTreeMap<String, FederatedOrg>,
        parents_valid: bool,
    ) {
        let r = &mut self.record;
        let mut votes = Vec::new();
        let mut veto = false;
        for a in &r.attestations {
            if a.verdict == "REJECT" {
                // Suspension may withdraw a positive vote, never erase a veto.
                veto = true;
            } else if orgs.get(&a.org_id).is_some_and(|o| !o.suspended) {
                votes.push(a.attestation_mac.as_bytes());
            }
        }
        let state = if veto {
            "VETOED"
        } else if !parents_valid || !orgs.get(&r.origin_org_id).is_some_and(|o| !o.suspended) {
            "SUSPENDED"
        } else if votes.len() >= usize::from(r.required_org_quorum) {
            "VERIFIED"
        } else {
            "PENDING"
        };
        let tail = r
            .attestations
            .last()
            .map_or("", |a| a.attestation_mac.as_str());
        r.record_mac = signer.mac(
            b"wright-fed-record-v1",
            &[
                self.proposal_mac.as_bytes(),
                tail.as_bytes(),
                state.as_bytes(),
                &sealed::frame(&votes),
            ],
        );
        r.state = state.into();
    }
}

#[derive(Default)]
struct Federation {
    orgs: BTreeMap<String, FederatedOrg>,
    proposals: BTreeMap<String, Proposal>,
    order: Vec<String>,
}

impl Federation {
    fn active(&self, org: &str) -> Result<&FederatedOrg, Error> {
        self.orgs
            .get(org)
            .filter(|o| !o.suspended && o.max_tier >= 1)
            .ok_or_else(|| blocked("unknown, suspended or observe-only organization"))
    }

    fn enroll(&mut self, fields: &[&str]) -> Result<(), Error> {
        let &[org, name, domain, fp, tier, suspended] = fields else {
            return Err(invalid("incomplete organization"));
        };
        let tier = number(tier)?;
        if !id(org) || !text(name, 128) || !id(domain) || !digest(fp) || tier > 3 {
            return Err(invalid(
                "invalid organization identity, fingerprint or tier",
            ));
        }
        if self.orgs.len() >= MAX_ORGS
            || self
                .orgs
                .values()
                .any(|o| o.org_id.eq_ignore_ascii_case(org) || o.key_fingerprint == fp)
        {
            return Err(blocked(
                "organization limit, duplicate identity or key reuse",
            ));
        }
        self.orgs.insert(
            org.into(),
            FederatedOrg {
                org_id: org.into(),
                display_name: name.into(),
                trust_domain: domain.into(),
                key_fingerprint: fp.into(),
                max_tier: tier as u8,
                suspended: flag(suspended)?,
            },
        );
        Ok(())
    }

    fn refresh_from(&mut self, signer: &Signer, first: usize) -> Result<(), Error> {
        for key in self.order.iter().skip(first) {
            let proposal = self
                .proposals
                .get(key)
                .ok_or_else(|| Error::integrity("unknown record"))?;
            let valid = proposal.record.parent_record_ids.iter().all(|p| {
                self.proposals
                    .get(p)
                    .is_some_and(|parent| parent.record.state == "VERIFIED")
            });
            self.proposals
                .get_mut(key)
                .ok_or_else(|| Error::integrity("unknown record"))?
                .refresh(signer, &self.orgs, valid);
        }
        Ok(())
    }

    fn propose(&mut self, signer: &Signer, fields: &[&str]) -> Result<(), Error> {
        let [record, artifact, sbom, origin, quorum, parents @ ..] = fields else {
            return Err(invalid("incomplete provenance record"));
        };
        self.active(origin)?;
        if !id(record)
            || !id(artifact)
            || !digest(sbom)
            || parents.len() > MAX_PARENTS
            || parents.iter().collect::<BTreeSet<_>>().len() != parents.len()
        {
            return Err(invalid(
                "invalid provenance identity, artifact, SBOM digest or parent set",
            ));
        }
        if self.proposals.len() >= MAX_RECORDS || self.proposals.contains_key(*record) {
            return Err(blocked("record limit or reused record ID"));
        }
        let quorum = number(quorum)?;
        let eligible: BTreeSet<String> = self
            .orgs
            .values()
            .filter(|o| !o.suspended && o.max_tier >= 1)
            .map(|o| o.org_id.clone())
            .collect();
        if quorum == 0 || quorum > eligible.len() as u64 {
            return Err(invalid(
                "quorum must be between one and the active roster size",
            ));
        }
        let mut parent_proofs = Vec::new();
        for p in parents {
            let verified = self
                .proposals
                .get(*p)
                .filter(|p| p.record.state == "VERIFIED")
                .ok_or_else(|| blocked("only existing verified parents are eligible"))?;
            parent_proofs.push(verified.record.record_mac.as_bytes());
        }
        let mut roster = Vec::new();
        for o in self.orgs.values().filter(|o| eligible.contains(&o.org_id)) {
            roster.extend(sealed::frame(&[
                o.org_id.as_bytes(),
                o.trust_domain.as_bytes(),
                o.key_fingerprint.as_bytes(),
                &[o.max_tier],
            ]));
        }
        let proposal_mac = signer.mac(
            b"wright-fed-proposal-v1",
            &[
                record.as_bytes(),
                artifact.as_bytes(),
                sbom.as_bytes(),
                origin.as_bytes(),
                &[quorum as u8],
                &[0],
                &sealed::frame(&parent_proofs),
                &roster,
            ],
        );
        let mut proposal = Proposal {
            eligible,
            proposal_mac,
            authorities: BTreeSet::new(),
            record: FederatedProvenanceRecord {
                record_id: (*record).into(),
                artifact_name: (*artifact).into(),
                sbom_blake3: (*sbom).into(),
                parent_record_ids: parents.iter().map(|s| (*s).to_owned()).collect(),
                origin_org_id: (*origin).into(),
                required_org_quorum: quorum as u8,
                attestations: Vec::new(),
                state: String::new(),
                contains_raw_data: false,
                record_mac: String::new(),
            },
        };
        proposal.refresh(signer, &self.orgs, true);
        self.order.push((*record).to_owned());
        self.proposals.insert((*record).to_owned(), proposal);
        Ok(())
    }

    fn attest(&mut self, signer: &Signer, fields: &[&str]) -> Result<(), Error> {
        let &[record, org, actor, fp, authority, approve, note, epoch] = fields else {
            return Err(invalid("incomplete attestation"));
        };
        let approve = flag(approve)?;
        if !id(actor)
            || !id(authority)
            || (!note.is_empty() && !text(note, 512))
            || !sealed::matches_mac(fp, &self.active(org)?.key_fingerprint)
        {
            return Err(blocked("invalid or unbound organization signer"));
        }
        let p = self
            .proposals
            .get_mut(record)
            .ok_or_else(|| Error::new("NOT_FOUND", "unknown provenance record"))?;
        let r = &mut p.record;
        if !p.eligible.contains(org)
            || matches!(r.state.as_str(), "VETOED" | "SUSPENDED")
            || r.attestations.iter().any(|a| {
                a.org_id == org || a.signer_fingerprint == fp || a.signer_actor_id == actor
            })
            || !p.authorities.insert(authority.into())
        {
            return Err(blocked(
                "ineligible, duplicate or non-independent attestation",
            ));
        }
        let verdict = if approve { "APPROVE" } else { "REJECT" };
        let epoch_ms = number(epoch)?;
        let previous = r
            .attestations
            .last()
            .map_or("", |a| a.attestation_mac.as_str());
        let attestation_mac = signer.mac(
            b"wright-fed-attestation-v1",
            &[
                p.proposal_mac.as_bytes(),
                previous.as_bytes(),
                org.as_bytes(),
                actor.as_bytes(),
                fp.as_bytes(),
                authority.as_bytes(),
                verdict.as_bytes(),
                note.as_bytes(),
                &epoch_ms.to_be_bytes(),
            ],
        );
        r.attestations.push(CrossOrgAttestation {
            org_id: org.into(),
            signer_actor_id: actor.into(),
            signer_fingerprint: fp.into(),
            verdict: verdict.into(),
            note: note.into(),
            epoch_ms,
            attestation_mac,
        });
        let was_verified = r.state == "VERIFIED";
        p.refresh(signer, &self.orgs, true);
        if was_verified != (p.record.state == "VERIFIED") {
            let pos = self
                .order
                .iter()
                .position(|k| k == record)
                .ok_or_else(|| Error::integrity("missing topological entry"))?;
            self.refresh_from(signer, pos + 1)?;
        }
        Ok(())
    }
}

impl Stream for Federation {
    const NAME: &'static str = "mde_federation";
    const LIMIT: u64 = 8192;

    fn apply(&mut self, signer: &Signer, _: u64, kind: &str, fields: &[&str]) -> Result<(), Error> {
        match (kind, fields) {
            ("enroll", _) => self.enroll(fields),
            ("suspend", &[org, reason]) if text(reason, 512) => {
                let member = self
                    .orgs
                    .get_mut(org)
                    .filter(|o| !o.suspended)
                    .ok_or_else(|| blocked("unknown or already suspended organization"))?;
                member.suspended = true;
                self.refresh_from(signer, 0)
            }
            ("propose", _) => self.propose(signer, fields),
            ("attest", _) => self.attest(signer, fields),
            _ => Err(invalid("invalid federation event")),
        }
    }
}

#[derive(Default)]
pub struct MdeFederationManager;

impl MdeFederationManager {
    pub fn new() -> Self {
        Self
    }

    pub fn enroll_org(
        &self,
        ws_root: &Path,
        org: FederatedOrg,
    ) -> Result<FederatedOrg, MdeFederationError> {
        journal::update::<Federation, _>(ws_root, |edit| {
            edit.append(
                "enroll",
                &[
                    &org.org_id,
                    &org.display_name,
                    &org.trust_domain,
                    &org.key_fingerprint,
                    &org.max_tier.to_string(),
                    &org.suspended.to_string(),
                ],
            )?;
            Ok(())
        })?;
        Ok(org)
    }

    pub fn suspend_org(
        &self,
        ws_root: &Path,
        org_id: &str,
        reason: &str,
    ) -> Result<FederatedOrg, MdeFederationError> {
        Ok(journal::update::<Federation, _>(ws_root, |edit| {
            let (mut state, _) = edit.append("suspend", &[org_id, reason])?;
            state
                .orgs
                .remove(org_id)
                .ok_or_else(|| Error::integrity("missing suspended organization"))
        })?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose_provenance(
        &self,
        ws_root: &Path,
        record_id: &str,
        artifact_name: &str,
        sbom_blake3: &str,
        parent_record_ids: Vec<String>,
        origin_org_id: &str,
        required_org_quorum: u8,
        contains_raw_data: bool,
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        if contains_raw_data {
            return Err(blocked("raw artifacts cannot enter provenance").into());
        }
        if parent_record_ids.len() > MAX_PARENTS {
            return Err(invalid("too many parents").into());
        }
        let quorum = required_org_quorum.to_string();
        let mut fields = vec![
            record_id,
            artifact_name,
            sbom_blake3,
            origin_org_id,
            &quorum,
        ];
        fields.extend(parent_record_ids.iter().map(String::as_str));
        Self::write_record(ws_root, record_id, "propose", &fields)
    }

    fn write_record(
        root: &Path,
        record: &str,
        event: &str,
        fields: &[&str],
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        Ok(journal::update::<Federation, _>(root, |edit| {
            let (mut state, _) = edit.append(event, fields)?;
            state
                .proposals
                .remove(record)
                .map(|p| p.record)
                .ok_or_else(|| Error::integrity("missing provenance record"))
        })?)
    }

    /// Local Ring 0 interface. `signer_actor_id` and `signer_fingerprint`
    /// must be broker-resolved, never taken from the request body. RPCs should
    /// use `attest_with_session` to also bind delegated sessions to one root.
    #[allow(clippy::too_many_arguments)]
    pub fn attest_provenance(
        &self,
        ws_root: &Path,
        record_id: &str,
        org_id: &str,
        signer_actor_id: &str,
        signer_fingerprint: &str,
        approve: bool,
        note: &str,
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        Self::write_record(
            ws_root,
            record_id,
            "attest",
            &[
                record_id,
                org_id,
                signer_actor_id,
                signer_fingerprint,
                signer_actor_id,
                &approve.to_string(),
                note,
                &now()?.to_string(),
            ],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn attest_with_session(
        &self,
        ws_root: &Path,
        record_id: &str,
        org_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
        approve: bool,
        note: &str,
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        Ok(journal::update::<Federation, _>(ws_root, |edit| {
            let actor = broker
                .resolve_verified_actor(session_token)
                .filter(|a| {
                    a.tier.at_least(RdeTier::Tier1Propose)
                        && matches!(a.role, ActorRole::VerifierNode | ActorRole::HumanOperator)
                })
                .ok_or_else(|| blocked("verified organization session required"))?;
            let (mut state, _) = edit.append(
                "attest",
                &[
                    record_id,
                    org_id,
                    &actor.actor_id,
                    &actor.key_fingerprint,
                    &actor.root_authority_id,
                    &approve.to_string(),
                    note,
                    &now()?.to_string(),
                ],
            )?;
            state
                .proposals
                .remove(record_id)
                .map(|p| p.record)
                .ok_or_else(|| Error::integrity("missing attested record"))
        })?)
    }

    pub fn list_federation(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<FederatedOrg>, Vec<FederatedProvenanceRecord>, String), MdeFederationError>
    {
        let (mut state, anchor) = journal::read::<Federation>(ws_root)?;
        let mut records = Vec::with_capacity(state.order.len());
        for key in state.order {
            let p = state
                .proposals
                .remove(&key)
                .ok_or_else(|| Error::integrity("missing record"))?;
            records.push(p.record);
        }
        Ok((state.orgs.into_values().collect(), records, anchor))
    }
}

/// Explicitly provision the sealed federation journal store in
/// `<workspace>/.wright`. Runtime reads and writes fail closed until this is
/// invoked during workspace initialization or an explicit recovery command.
pub fn initialize_federation_store(workspace_root: &Path) -> Result<(), MdeFederationError> {
    sealed::provision_journal_named(workspace_root, <Federation as Stream>::NAME)
        .map_err(MdeFederationError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vcs::blake3_hex;
    use rusqlite::Connection;
    use std::fs;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn org(key: &str) -> FederatedOrg {
        FederatedOrg {
            org_id: key.into(),
            display_name: format!("Organization {key}"),
            trust_domain: format!("{key}.example"),
            key_fingerprint: blake3_hex(key.as_bytes()),
            max_tier: 2,
            suspended: false,
        }
    }

    fn propose(
        root: &Path,
        key: &str,
        parents: &[&str],
        quorum: u8,
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        MdeFederationManager::new().propose_provenance(
            root,
            key,
            "release.bin",
            &blake3_hex(key.as_bytes()),
            parents.iter().map(|p| (*p).to_owned()).collect(),
            "a",
            quorum,
            false,
        )
    }

    fn vote(
        root: &Path,
        record: &str,
        organization: &str,
        yes: bool,
    ) -> Result<FederatedProvenanceRecord, MdeFederationError> {
        MdeFederationManager::new().attest_provenance(
            root,
            record,
            organization,
            &format!("verifier-{organization}"),
            &org(organization).key_fingerprint,
            yes,
            "SBOM review",
        )
    }

    #[test]
    fn quorum_binds_the_roster_fingerprint_and_parent_proofs() -> Test {
        let root = sealed::scratch();
        initialize_federation_store(&root).expect("provision federation store");
        let m = MdeFederationManager::new();
        for key in ["a", "b", "c"] {
            m.enroll_org(&root, org(key))?;
        }
        let proposed = propose(&root, "assembly", &[], 2)?;
        assert_eq!(proposed.state, "PENDING");
        m.enroll_org(&root, org("late"))?;
        assert!(vote(&root, "assembly", "late", true).is_err());
        let first = vote(&root, "assembly", "a", true)?;
        assert_eq!(first.state, "PENDING");
        let before = m.list_federation(&root)?;
        assert!(vote(&root, "assembly", "a", true).is_err());
        assert!(
            m.attest_provenance(
                &root,
                "assembly",
                "b",
                "verifier-a",
                &org("b").key_fingerprint,
                true,
                ""
            )
            .is_err()
        );
        assert!(
            m.attest_provenance(
                &root,
                "assembly",
                "b",
                "verifier-b",
                &org("a").key_fingerprint,
                true,
                ""
            )
            .is_err()
        );
        assert!(propose(&root, "child", &["assembly"], 1).is_err());
        assert_eq!(m.list_federation(&root)?, before);
        let second = vote(&root, "assembly", "b", true)?;
        assert_eq!(second.state, "VERIFIED");
        assert_ne!(first.record_mac, second.record_mac);
        assert_eq!(second.attestations.len(), 2);
        assert_eq!(second.attestations[0], first.attestations[0]);
        propose(&root, "child", &["assembly"], 1)?;
        assert_eq!(vote(&root, "child", "a", true)?.state, "VERIFIED");
        let veto = vote(&root, "assembly", "c", false)?;
        assert_eq!(veto.state, "VETOED");
        assert!(vote(&root, "assembly", "late", true).is_err());
        m.suspend_org(&root, "c", "expired charter")?;
        let (_, records, _) = MdeFederationManager::new().list_federation(&root)?;
        assert_eq!(records[0].state, "VETOED");
        assert_eq!(records[1].state, "SUSPENDED");
        Ok(())
    }

    #[test]
    fn suspension_withdraws_positive_votes_and_disables_origin() -> Test {
        let root = sealed::scratch();
        initialize_federation_store(&root).expect("provision federation store");
        let m = MdeFederationManager::new();
        for key in ["a", "b", "c"] {
            m.enroll_org(&root, org(key))?;
        }
        propose(&root, "release", &[], 2)?;
        vote(&root, "release", "a", true)?;
        let approved = vote(&root, "release", "b", true)?;
        assert_eq!(approved.state, "VERIFIED");
        assert!(m.suspend_org(&root, "b", "key retired")?.suspended);
        let reduced = m.list_federation(&root)?.1;
        assert_eq!(reduced[0].state, "PENDING");
        assert_ne!(reduced[0].record_mac, approved.record_mac);
        assert_eq!(reduced[0].attestations, approved.attestations);
        assert!(m.enroll_org(&root, org("b")).is_err());
        assert!(vote(&root, "release", "b", true).is_err());
        assert_eq!(vote(&root, "release", "c", true)?.state, "VERIFIED");
        m.suspend_org(&root, "a", "origin retired")?;
        assert_eq!(m.list_federation(&root)?.1[0].state, "SUSPENDED");
        assert!(propose(&root, "new", &[], 1).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_votes_reject_shared_authority_and_revocation() -> Test {
        let root = sealed::scratch();
        initialize_federation_store(&root).expect("provision federation store");
        let m = MdeFederationManager::new();
        let broker = RbacBroker::new();
        let token = broker.bootstrap_operator_token();
        let a = broker.open_session_authorized(
            Some(&token),
            "alice",
            "VerifierNode",
            2,
            "audit",
            false,
        )?;
        let b = broker.open_session_authorized(
            Some(&token),
            "bob",
            "VerifierNode",
            2,
            "audit",
            false,
        )?;
        let c = broker.open_session("carol", "VerifierNode", 2, "audit", false)?;
        for (key, session) in [("a", &a), ("b", &b), ("c", &c)] {
            m.enroll_org(
                &root,
                FederatedOrg {
                    key_fingerprint: session.key_fingerprint.clone(),
                    ..org(key)
                },
            )?;
        }
        propose(&root, "release", &[], 2)?;
        let cast = |org: &str, token: Option<&str>| {
            m.attest_with_session(&root, "release", org, &broker, token, true, "")
        };
        assert!(cast("a", None).is_err());
        assert!(cast("a", Some(&b.session_token)).is_err());
        assert_eq!(cast("a", Some(&a.session_token))?.state, "PENDING");
        assert!(cast("b", Some(&b.session_token)).is_err());
        assert!(cast("b", Some(&c.session_token)).is_err());
        assert_eq!(cast("c", Some(&c.session_token))?.state, "VERIFIED");
        assert!(broker.revoke_session(&c.session_id).0);
        propose(&root, "next", &[], 1)?;
        assert!(
            m.attest_with_session(&root, "next", "c", &broker, Some(&c.session_token), true, "")
                .is_err()
        );
        assert_eq!(m.list_federation(&root)?.1[0].attestations.len(), 2);
        Ok(())
    }

    #[test]
    fn invalid_sbom_quorum_and_lineage_leave_no_record() -> Test {
        let root = sealed::scratch();
        initialize_federation_store(&root).expect("provision federation store");
        let m = MdeFederationManager::new();
        m.enroll_org(&root, org("a"))?;
        assert!(
            m.enroll_org(
                &root,
                FederatedOrg {
                    key_fingerprint: org("a").key_fingerprint,
                    ..org("b")
                }
            )
            .is_err()
        );
        let before = m.list_federation(&root)?;
        assert!(propose(&root, "r", &["r"], 1).is_err());
        assert!(propose(&root, "r", &["missing"], 1).is_err());
        assert!(propose(&root, "r", &[], 0).is_err());
        assert!(propose(&root, "r", &[], 2).is_err());
        assert!(
            m.propose_provenance(&root, "r", "artifact", "raw-data", vec![], "a", 1, false)
                .is_err()
        );
        assert_eq!(
            m.propose_provenance(
                &root,
                "r",
                "artifact",
                &"a".repeat(64),
                vec![],
                "a",
                1,
                true
            )
            .expect_err("raw payload")
            .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(m.list_federation(&root)?, before);
        Ok(())
    }

    #[test]
    fn federation_rejects_erased_veto_and_orphan_anchor() -> Test {
        let root = sealed::scratch();
        initialize_federation_store(&root).expect("provision federation store");
        let m = MdeFederationManager::new();
        m.enroll_org(&root, org("a"))?;
        propose(&root, "r", &[], 1)?;
        assert_eq!(vote(&root, "r", "a", false)?.state, "VETOED");
        let path = root.join(".wright/mde_federation.db");
        assert_eq!(
            Connection::open(&path)?.execute("DELETE FROM events WHERE kind='attest'", [])?,
            1
        );
        assert_eq!(
            m.list_federation(&root).expect_err("lost veto").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            vote(&root, "r", "a", true)
                .expect_err("no relaundering")
                .code,
            "INTEGRITY_ERROR"
        );
        fs::rename(&path, path.with_extension("saved"))?;
        assert_eq!(
            m.list_federation(&root).expect_err("orphan").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.enroll_org(&root, org("b")).expect_err("missing DB").code,
            "INTEGRITY_ERROR"
        );
        assert!(!path.exists());
        Ok(())
    }
}
