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
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Weak};

journal::engine_error!(MdePolicyError);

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
                let state_mac = signer.mac(b"wright-sovereignty-v1", &[
                    self.switch.state_mac.as_bytes(), &seq.to_be_bytes(), &framed(fields),
                ]);
                self.switch = SovereigntyState {
                    kill_switch_active:flag(active)?, tripped_by:actor.into(), reason:reason.into(),
                    epoch_ms:number(time)?,state_mac,
                };
                Ok(())
            }
            _ => Err(invalid("unknown policy event")),
        }
    }
}

#[derive(Default)]
pub struct MdePolicyManager {
    operator: Option<(Weak<RbacBroker>, String, String)>,
}

impl MdePolicyManager {
    pub fn new() -> Self { Self::default() }

    /// Bind a single RPC to its verified operator without retaining a bearer
    /// token. Revocation is checked again under the workspace write lock.
    pub fn for_session(rbac:&Arc<RbacBroker>, session_token:Option<&str>) -> Result<Self,MdePolicyError> {
        let actor = rbac.resolve_verified_actor(session_token)
            .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
            .ok_or_else(|| blocked("verified Tier 3 HumanOperator required"))?;
        Ok(Self { operator:Some((Arc::downgrade(rbac),actor.session_id,actor.key_fingerprint)) })
    }

    pub fn register_rule(&self, ws_root:&Path, rule:CompliancePolicyRule) -> Result<CompliancePolicyRule,MdePolicyError> {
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
        Ok(journal::update::<Policy,_>(ws_root, |edit| {
            let identity = broker.resolve_verified_session_identity(sid)
                .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit
                    && a.actor_id == human_actor_id).ok_or_else(deny)?;
            let (policy,_) = edit.append("switch",&[
                &active.to_string(),&identity.actor_id,&identity.root_authority_id,fp,reason,&now()?.to_string(),
            ])?;
            Ok(policy.switch)
        })?)
    }

    pub fn sovereignty_status(&self, ws_root:&Path) -> Result<SovereigntyState,MdePolicyError> {
        let (policy,anchor) = journal::read::<Policy>(ws_root)?;
        let mut state = policy.switch;
        if state.state_mac.is_empty() { state.state_mac = anchor; }
        Ok(state)
    }

    pub fn list_certificates(&self,ws_root:&Path)
        -> Result<(Vec<CompliancePolicyRule>,Vec<ComplianceCertificate>,String),MdePolicyError> {
        let (policy,anchor) = journal::read::<Policy>(ws_root)?;
        Ok((policy.rules.into_values().collect(),policy.certificates,anchor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fs;

    type Test = Result<(), Box<dyn std::error::Error>>;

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
}
