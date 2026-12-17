//! Domain packs are immutable. A switch appends an authenticated selection;
//! it never tears down sessions or replaces the workspace's baseline rules.

use super::maia_ir::{MaiaError as StoreError, sealed};
use crate::{PremiseRule, PremiseViolationKind};
use rusqlite::{Connection, params};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DomainModality {
    SystemsFirmware,
    AerospaceCad,
    FinancialQuant,
    MedicalCompliance,
    GovScif,
    ManufacturingIot,
    DataScience,
}

impl DomainModality {
    pub fn all() -> &'static [Self] {
        &[
            Self::SystemsFirmware,
            Self::AerospaceCad,
            Self::FinancialQuant,
            Self::MedicalCompliance,
            Self::GovScif,
            Self::ManufacturingIot,
            Self::DataScience,
        ]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemsFirmware => "SystemsFirmware",
            Self::AerospaceCad => "AerospaceCad",
            Self::FinancialQuant => "FinancialQuant",
            Self::MedicalCompliance => "MedicalCompliance",
            Self::GovScif => "GovScif",
            Self::ManufacturingIot => "ManufacturingIot",
            Self::DataScience => "DataScience",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        Self::all().iter().copied().find(|m| {
            let alias = match m {
                Self::SystemsFirmware => "systems_firmware",
                Self::AerospaceCad => "aerospace_cad",
                Self::FinancialQuant => "financial_quant",
                Self::MedicalCompliance => "medical_compliance",
                Self::GovScif => "gov_scif",
                Self::ManufacturingIot => "manufacturing_iot",
                Self::DataScience => "data_science",
            };
            s.eq_ignore_ascii_case(m.as_str()) || s.eq_ignore_ascii_case(alias)
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModalityProfile {
    pub modality: DomainModality,
    pub display_name: String,
    pub description: String,
    pub premise_rules: Vec<PremiseRule>,
    pub compliance_tags: Vec<String>,
    pub recommended_surfaces: Vec<String>,
    pub max_thermal_c: f64,
    pub require_human_quorum: bool,
    pub require_airgap: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModalitySwitchRecord {
    pub seq: u64,
    pub from_modality: DomainModality,
    pub to_modality: DomainModality,
    pub actor_id: String,
    pub reason: String,
    pub epoch_ms: u64,
    pub preserved_session_count: usize,
    pub entry_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModalityError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ModalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ModalityError {}

impl From<StoreError> for ModalityError {
    fn from(e: StoreError) -> Self {
        Self {
            code: e.code,
            message: e.message,
        }
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}

fn retain(id: &str, kind: PremiseViolationKind, tokens: &[&str], detail: &str) -> PremiseRule {
    PremiseRule {
        id: format!("modality.{id}"),
        globs: strings(&["*"]),
        kind,
        forbid_removed_tokens: strings(tokens),
        forbid_added_tokens: Vec::new(),
        require_paired_trigger: Vec::new(),
        require_paired_forbidden: Vec::new(),
        max_files: None,
        max_net_lines: None,
        detail: detail.into(),
    }
}

fn compensated_sum() -> PremiseRule {
    retain(
        "compensated_sum",
        PremiseViolationKind::KahanSummationRemoved,
        &["kahan", "compensated_sum"],
        "retain compensated accumulation",
    )
}

const INITIAL: DomainModality = DomainModality::SystemsFirmware;
const MAX_SWITCHES: usize = 4096;

#[derive(Default)]
struct History(Vec<ModalitySwitchRecord>);

impl History {
    fn active(&self) -> DomainModality {
        self.0.last().map_or(INITIAL, |r| r.to_modality)
    }

    fn head(&self) -> &str {
        self.0.last().map_or("", |r| r.entry_mac.as_str())
    }
}

fn valid_audit_fields(actor: &str, reason: &str, sessions: usize) -> bool {
    actor.len() <= 256
        && !actor.is_empty()
        && actor.trim() == actor
        && !actor.chars().any(char::is_control)
        && reason.len() <= 1024
        && !reason.trim().is_empty()
        && !reason.chars().any(char::is_control)
        && i64::try_from(sessions).is_ok()
}

impl ModalitySwitchRecord {
    fn mac(&self, signer: &sealed::Signer, previous: &str) -> String {
        signer.mac(
            b"wright-modality-switch-v1",
            &[
                previous.as_bytes(),
                &self.seq.to_be_bytes(),
                self.from_modality.as_str().as_bytes(),
                self.to_modality.as_str().as_bytes(),
                self.actor_id.as_bytes(),
                self.reason.as_bytes(),
                &self.epoch_ms.to_be_bytes(),
                &(self.preserved_session_count as u64).to_be_bytes(),
            ],
        )
    }
}

impl sealed::Snapshot for History {
    const NAME: &'static str = "modality";
    const SCHEMA: &'static [&'static str] = &["CREATE TABLE modality_switches(
            seq INTEGER PRIMARY KEY, from_modality TEXT NOT NULL, to_modality TEXT NOT NULL,
            actor_id TEXT NOT NULL, reason TEXT NOT NULL, epoch_ms INTEGER NOT NULL,
            preserved_session_count INTEGER NOT NULL, entry_mac TEXT NOT NULL
        ) STRICT, WITHOUT ROWID"];

    fn load(db: &Connection, signer: &sealed::Signer) -> Result<Self, StoreError> {
        let mut log = Self::default();
        let mut stmt = db.prepare(
            "SELECT seq, from_modality, to_modality, actor_id, reason, epoch_ms,
             preserved_session_count, entry_mac FROM modality_switches ORDER BY seq LIMIT ?1",
        )?;
        let mut rows = stmt.query([MAX_SWITCHES + 1])?;
        while let Some(row) = rows.next()? {
            if log.0.len() >= MAX_SWITCHES {
                return Err(StoreError::integrity("modality history exceeds its bound"));
            }
            let from: String = row.get(1)?;
            let to: String = row.get(2)?;
            let entry = ModalitySwitchRecord {
                seq: row.get(0)?,
                from_modality: log.active(),
                to_modality: DomainModality::parse(&to)
                    .ok_or_else(|| StoreError::integrity("unknown stored modality"))?,
                actor_id: row.get(3)?,
                reason: row.get(4)?,
                epoch_ms: row.get(5)?,
                preserved_session_count: row.get(6)?,
                entry_mac: row.get(7)?,
            };
            if entry.seq != log.0.len() as u64 + 1
                || from != entry.from_modality.as_str()
                || to != entry.to_modality.as_str()
                || !valid_audit_fields(
                    &entry.actor_id,
                    &entry.reason,
                    entry.preserved_session_count,
                )
                || !sealed::matches_mac(&entry.entry_mac, &entry.mac(signer, log.head()))
            {
                return Err(StoreError::integrity(
                    "modality switch chain verification failed",
                ));
            }
            log.0.push(entry);
        }
        Ok(log)
    }

    fn anchor(&self, signer: &sealed::Signer) -> String {
        signer.mac(
            b"wright-modality-anchor-v1",
            &[
                &(self.0.len() as u64).to_be_bytes(),
                self.active().as_str().as_bytes(),
                self.head().as_bytes(),
            ],
        )
    }
}

/// Explicitly provision the sealed modality-history store in `<ws_root>/.wright`.
/// Runtime reads and writes fail closed until this is invoked during workspace
/// initialization or explicit recovery.
pub fn initialize_modality_store(ws_root: &Path) -> Result<(), ModalityError> {
    sealed::provision::<History>(ws_root).map_err(ModalityError::from)
}

#[derive(Default)]
pub struct ModalityManager;

impl ModalityManager {
    pub fn new() -> Self {
        Self
    }

    pub fn list_profiles() -> Vec<ModalityProfile> {
        DomainModality::all()
            .iter()
            .copied()
            .map(Self::profile_for)
            .collect()
    }

    pub fn profile_for(m: DomainModality) -> ModalityProfile {
        use DomainModality::*;
        use PremiseViolationKind::*;
        // Tags select review concerns; they do not constitute certification.
        let (name, description, rules, tags, surfaces, thermal, quorum) = match m {
            SystemsFirmware => (
                "Systems & Firmware",
                "Preserve ABI layout and firmware verification checks.",
                vec![retain(
                    "firmware_layout",
                    IntegrityCheckDisabled,
                    &[
                        "#[repr(C)]",
                        "static_assert",
                        "_Static_assert",
                        "verify_signature",
                    ],
                    "retain ABI layout and signature checks",
                )],
                strings(&["MISRA", "CERT-C"]),
                strings(&["Code", "Binary", "Data"]),
                85.0,
                true,
            ),
            AerospaceCad => (
                "Aerospace CAD",
                "Preserve geometric precision, model tolerances and unit contracts.",
                vec![
                    retain(
                        "cad_precision",
                        QuadPrecisionDowngrade,
                        &["REAL(16)", "f128", "__float128", "long double"],
                        "retain high-precision geometry",
                    ),
                    retain(
                        "cad_tolerance",
                        CustomInvariant,
                        &["tolerance_abs", "check_units"],
                        "retain geometric tolerance and unit checks",
                    ),
                    compensated_sum(),
                ],
                strings(&["DO-178C", "AS9100"]),
                strings(&["Mesh3D", "Svg", "Code", "Data"]),
                82.0,
                true,
            ),
            FinancialQuant => (
                "Financial Quant",
                "Preserve exact accounting values and ledger integrity.",
                vec![
                    retain(
                        "financial_decimal",
                        FixedDecimalDowngrade,
                        &["Decimal", "fixed_point"],
                        "retain fixed-point financial arithmetic",
                    ),
                    retain(
                        "financial_chain",
                        IntegrityCheckDisabled,
                        &["verify_hash_chain", "assert_balanced"],
                        "retain ledger reconciliation checks",
                    ),
                ],
                strings(&["IFRS", "SOX"]),
                strings(&["Data", "Code", "Pdf"]),
                84.0,
                true,
            ),
            MedicalCompliance => (
                "Medical Compliance",
                "Protect de-identification, consent and traceability checks.",
                vec![retain(
                    "medical_privacy",
                    IntegrityCheckDisabled,
                    &["deidentify", "redact_phi", "verify_consent", "audit_access"],
                    "retain patient privacy and access auditing",
                )],
                strings(&["IEC-62304", "HIPAA"]),
                strings(&["Code", "Data", "Pdf", "Image"]),
                82.0,
                true,
            ),
            GovScif => {
                let mut airgap = retain(
                    "scif_airgap",
                    IntegrityCheckDisabled,
                    &[
                        "seccomp",
                        "verify_clearance",
                        "verify_signature",
                        "audit_access",
                    ],
                    "retain isolation and clearance checks; block new network clients",
                );
                airgap.forbid_added_tokens = strings(&[
                    "TcpStream::connect(",
                    "UdpSocket::bind(",
                    "socket.create_connection(",
                    "curl_easy_perform(",
                ]);
                (
                    "Government SCIF",
                    "Require isolated execution, access checks and human review.",
                    vec![airgap],
                    strings(&["NIST-800-53", "SCIF"]),
                    strings(&["Code", "Binary", "Markdown"]),
                    80.0,
                    true,
                )
            }
            ManufacturingIot => (
                "Manufacturing & IoT",
                "Preserve calibration, interlocks and bounded device operations.",
                vec![retain(
                    "industrial_interlocks",
                    IntegrityCheckDisabled,
                    &[
                        "check_interlock",
                        "verify_calibration",
                        "watchdog",
                        "emergency_stop",
                    ],
                    "retain device safety and calibration checks",
                )],
                strings(&["IEC-62443", "IEC-61508"]),
                strings(&["Data", "Mesh3D", "Code"]),
                83.0,
                true,
            ),
            DataScience => (
                "Data Science",
                "Maintain reproducible experiments and stable numerical reductions.",
                vec![
                    compensated_sum(),
                    retain(
                        "reproducibility",
                        CustomInvariant,
                        &[
                            "random_state",
                            "manual_seed",
                            "set_seed",
                            "verify_dataset_hash",
                        ],
                        "retain reproducibility controls and dataset validation",
                    ),
                ],
                strings(&["FAIR", "Reproducibility"]),
                strings(&["Data", "Code", "Markdown", "Image"]),
                85.0,
                false,
            ),
        };
        ModalityProfile {
            modality: m,
            display_name: name.into(),
            description: description.into(),
            premise_rules: rules,
            compliance_tags: tags,
            recommended_surfaces: surfaces,
            max_thermal_c: thermal,
            require_human_quorum: quorum,
            require_airgap: true,
        }
    }

    pub fn active_profile(&self, ws_root: &Path) -> Result<ModalityProfile, ModalityError> {
        let (log, _) = sealed::read::<History>(ws_root)?;
        Ok(Self::profile_for(log.active()))
    }

    /// The RPC boundary supplies the verified session's actor and the broker's
    /// live count. Neither audit field confers authority or changes a session.
    pub fn switch_modality(
        &self,
        ws_root: &Path,
        target: DomainModality,
        actor_id: &str,
        reason: &str,
        preserved_session_count: usize,
    ) -> Result<(ModalityProfile, ModalitySwitchRecord), ModalityError> {
        if !valid_audit_fields(actor_id, reason, preserved_session_count) {
            return Err(ModalityError {
                code: "INVALID_SWITCH",
                message: "expected a bounded actor, reason and session count".into(),
            });
        }
        let entry = sealed::update::<History, _>(ws_root, |db, signer, log| {
            if log.0.len() >= MAX_SWITCHES {
                return Err(StoreError::new(
                    "LIMIT_EXCEEDED",
                    "modality audit history is full",
                ));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| StoreError::new("CLOCK_ERROR", "system clock predates epoch"))?;
            let mut entry = ModalitySwitchRecord {
                seq: log.0.len() as u64 + 1,
                from_modality: log.active(),
                to_modality: target,
                actor_id: actor_id.into(),
                reason: reason.into(),
                epoch_ms: u64::try_from(now.as_millis())
                    .map_err(|_| StoreError::new("CLOCK_ERROR", "invalid epoch milliseconds"))?,
                preserved_session_count,
                entry_mac: String::new(),
            };
            entry.entry_mac = entry.mac(signer, log.head());
            db.execute(
                "INSERT INTO modality_switches(seq, from_modality, to_modality, actor_id, reason,
                 epoch_ms, preserved_session_count, entry_mac) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    entry.seq,
                    entry.from_modality.as_str(),
                    entry.to_modality.as_str(),
                    entry.actor_id,
                    entry.reason,
                    entry.epoch_ms,
                    entry.preserved_session_count,
                    entry.entry_mac
                ],
            )?;
            Ok(entry)
        })?;
        Ok((Self::profile_for(target), entry))
    }

    pub fn history(&self, ws_root: &Path) -> Result<Vec<ModalitySwitchRecord>, ModalityError> {
        let (History(records), _) = sealed::read::<History>(ws_root)?;
        Ok(records)
    }

    pub fn effective_premise_rules(
        &self,
        ws_root: &Path,
        base_rules: &[PremiseRule],
    ) -> Result<Vec<PremiseRule>, ModalityError> {
        let mut rules = base_rules.to_vec();
        // A matching id does not imply equivalent restrictions. Preserve both.
        rules.extend(self.active_profile(ws_root)?.premise_rules);
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DomainModality::*;
    use sealed::scratch;
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn seven_profiles_add_without_shadowing() -> TestResult {
        let profiles = ModalityManager::list_profiles();
        let mut names = BTreeSet::new();
        for profile in &profiles {
            let m = profile.modality;
            assert!(names.insert(m.as_str()));
            assert_eq!(DomainModality::parse(m.as_str()), Some(m));
            assert!(profile.require_airgap);
            assert!(profile.max_thermal_c > 0.0 && profile.max_thermal_c <= 88.0);
            assert!(
                !profile.compliance_tags.is_empty() && !profile.recommended_surfaces.is_empty()
            );
            assert!(
                profile
                    .premise_rules
                    .iter()
                    .any(|r| !r.forbid_removed_tokens.is_empty())
            );
        }
        assert_eq!(names.len(), 7);
        assert_eq!(
            DomainModality::parse("financial_quant"),
            Some(FinancialQuant)
        );
        assert_eq!(DomainModality::parse("unregistered"), None);
        let gov = ModalityManager::profile_for(GovScif);
        assert!(gov.require_human_quorum);
        assert!(
            gov.premise_rules
                .iter()
                .any(|r| !r.forbid_added_tokens.is_empty())
        );
        let financial = ModalityManager::profile_for(FinancialQuant);
        let mut collision = financial.premise_rules[0].clone();
        collision.forbid_removed_tokens = strings(&["verify_base"]);
        collision.max_files = Some(1);
        collision.max_net_lines = Some(5);
        let base = [collision, compensated_sum()];
        let manager = ModalityManager::new();
        let root = scratch();
        initialize_modality_store(&root)?;
        manager.switch_modality(&root, FinancialQuant, "principal-1", "review ledger", 3)?;
        let effective = manager.effective_premise_rules(&root, &base)?;
        assert_eq!(&effective[..base.len()], &base);
        assert_eq!(&effective[base.len()..], financial.premise_rules.as_slice());
        assert!(
            effective[base.len()]
                .forbid_removed_tokens
                .iter()
                .any(|token| token == "Decimal")
        );
        manager.switch_modality(&root, AerospaceCad, "principal-1", "inspect model", 3)?;
        let next = manager.effective_premise_rules(&root, &base)?;
        assert_eq!(&next[..base.len()], &base);
        assert!(
            next[base.len()..]
                .iter()
                .any(|r| r.kind == PremiseViolationKind::QuadPrecisionDowngrade)
        );
        assert!(!next[base.len()..].contains(&financial.premise_rules[0]));
        Ok(())
    }

    #[test]
    fn switch_lineage_survives_reopen() -> TestResult {
        let root = scratch();
        initialize_modality_store(&root)?;
        let manager = ModalityManager::new();
        let anchor_path = root.join(".wright/modality.anchor");
        let anchor_before = fs::read(&anchor_path)?;
        assert_eq!(manager.active_profile(&root)?.modality, SystemsFirmware);
        assert!(manager.history(&root)?.is_empty());
        assert_eq!(fs::read(&anchor_path)?, anchor_before);
        let mut previous = SystemsFirmware;
        let mut expected = Vec::new();
        for (i, next) in [
            AerospaceCad,
            FinancialQuant,
            MedicalCompliance,
            GovScif,
            ManufacturingIot,
            DataScience,
            SystemsFirmware,
        ]
        .into_iter()
        .enumerate()
        {
            let (profile, entry) =
                manager.switch_modality(&root, next, "principal-2", "live switch", i)?;
            assert_eq!(profile.modality, next);
            assert_eq!((entry.from_modality, entry.to_modality), (previous, next));
            assert_eq!(entry.seq, i as u64 + 1);
            assert_eq!(entry.preserved_session_count, i);
            assert_eq!(entry.entry_mac.len(), 64);
            assert_eq!(ModalityManager::new().active_profile(&root)?, profile);
            expected.push(entry);
            previous = next;
        }
        assert_eq!(ModalityManager::new().history(&root)?, expected);
        let dir = root.join(".wright");
        for name in ["modality.db", "modality.anchor", "modality.lock"] {
            assert_eq!(
                dir.join(name).metadata()?.permissions().mode() & 0o777,
                0o600
            );
        }
        Ok(())
    }

    #[test]
    fn switch_chain_authenticates_interior_and_tail() -> TestResult {
        let manager = ModalityManager::new();
        for change in [
            "UPDATE modality_switches SET actor_id='ab',reason='c' WHERE seq=1",
            "UPDATE modality_switches SET epoch_ms=epoch_ms+1 WHERE seq=1",
            "UPDATE modality_switches SET preserved_session_count=0 WHERE seq=1",
            "UPDATE modality_switches SET from_modality='DataScience' WHERE seq=1",
            "UPDATE modality_switches SET entry_mac=lower(hex(zeroblob(32))) WHERE seq=1",
            "DELETE FROM modality_switches WHERE seq=2",
        ] {
            let root = scratch();
            initialize_modality_store(&root)?;
            // "a" + "bc" and "ab" + "c" collide without length framing.
            manager.switch_modality(&root, GovScif, "a", "bc", 5)?;
            manager.switch_modality(&root, FinancialQuant, "principal-3", "review", 5)?;
            let path = root.join(".wright/modality.anchor");
            let original = fs::read(&path)?;
            let db = Connection::open(root.join(".wright/modality.db"))?;
            assert_eq!(db.execute(change, [])?, 1);
            drop(db);
            assert_eq!(
                manager.active_profile(&root).expect_err(change).code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                manager.history(&root).expect_err(change).code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                manager
                    .effective_premise_rules(&root, &[])
                    .expect_err(change)
                    .code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                manager
                    .switch_modality(&root, DataScience, "b", "review", 5)
                    .expect_err(change)
                    .code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(fs::read(&path)?, original);
        }
        Ok(())
    }

    #[test]
    fn missing_database_and_foreign_anchor_fail_closed() -> TestResult {
        let manager = ModalityManager::new();
        let root = scratch();
        let other = scratch();
        initialize_modality_store(&root)?;
        initialize_modality_store(&other)?;
        manager.switch_modality(&root, GovScif, "principal-1", "isolate", 1)?;
        let dir = root.join(".wright");
        let copy = other.join(".wright");
        for file in ["modality.db", "modality.anchor", "modality.lock"] {
            fs::copy(dir.join(file), copy.join(file))?;
        }
        assert_eq!(
            manager.history(&other).expect_err("foreign workspace").code,
            "INTEGRITY_ERROR"
        );
        let db = dir.join("modality.db");
        fs::rename(&db, root.join("held"))?;
        assert_eq!(
            manager
                .active_profile(&root)
                .expect_err("default fallback")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .switch_modality(&root, SystemsFirmware, "principal-1", "resume", 1)
                .expect_err("recreation")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!db.exists());
        fs::rename(root.join("held"), &db)?;
        let anchor = dir.join("modality.anchor");
        fs::rename(&anchor, dir.join("held-anchor"))?;
        assert_eq!(
            manager.history(&root).expect_err("missing anchor").code,
            "INTEGRITY_ERROR"
        );
        symlink(dir.join("held-anchor"), &anchor)?;
        assert_eq!(
            manager.history(&root).expect_err("linked anchor").code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }

    #[test]
    fn invalid_audit_fields_leave_no_history() -> TestResult {
        let manager = ModalityManager::new();
        let root = scratch();
        initialize_modality_store(&root)?;
        let anchor_path = root.join(".wright/modality.anchor");
        let anchor_before = fs::read(&anchor_path)?;
        let long = "x".repeat(1025);
        for (actor, reason, count) in [
            ("", "test", 1),
            ("untrusted\nid", "test", 1),
            ("a", " ", 1),
            ("a", "bad\0reason", 1),
            ("a", long.as_str(), 1),
            ("a", "test", usize::MAX),
        ] {
            assert_eq!(
                manager
                    .switch_modality(&root, GovScif, actor, reason, count)
                    .expect_err("invalid audit data")
                    .code,
                "INVALID_SWITCH"
            );
        }
        assert!(manager.history(&root)?.is_empty());
        assert_eq!(fs::read(&anchor_path)?, anchor_before);
        Ok(())
    }

    #[test]
    fn simultaneous_switches_serialize() -> TestResult {
        let root = scratch();
        initialize_modality_store(&root)?;
        let state_dir = crate::vcs::ensure_test_machine_anchor_key();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for target in [FinancialQuant, DataScience] {
                let (root, start, state_dir) = (&root, &start, &state_dir);
                scope.spawn(move || {
                    let _state_guard =
                        crate::vcs::inherit_test_state_data_dir(state_dir.as_path());
                    start.wait();
                    ModalityManager::new()
                        .switch_modality(root, target, "principal", "concurrent", 2)
                        .expect("serialized switch");
                });
            }
        });
        let entries = ModalityManager::new().history(&root)?;
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].seq, entries[1].seq), (1, 2));
        assert_ne!(entries[0].to_modality, entries[1].to_modality);
        assert_eq!(entries[0].to_modality, entries[1].from_modality);
        Ok(())
    }
}
