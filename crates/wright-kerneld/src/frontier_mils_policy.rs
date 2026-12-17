//! Frontier Compliance Core — MILS lattice MAC, IEC 62443 SL-4, ARINC 653, covert-channel
//! barriers, unidirectional data diodes and RTB cross-domain guard validation.
//!
//! Pure deterministic policy engine aligned with `contracts/mils_policy.h`. It performs
//! validation/decision logic only; hardware-enforced isolation, TPM secure elements and
//! physical data diodes remain hardware-gated and are reported honestly.
//!
//! Standalone test: `rustc --test --edition=2024 -o /tmp/opencode/frontier_mils_policy_test crates/wright-kerneld/src/frontier_mils_policy.rs`

#![allow(dead_code)]

pub const MILS_ABI_VERSION: u32 = 0x0001_0000;
pub const MILS_ABI_MIN_COMPAT: u32 = 0x0001_0000;

// MAC verdict codes matching `WrightMacVerdict`.
pub const MAC_ALLOW: i32 = 0;
pub const MAC_DENY_FAIL_CLOSED: i32 = -1;
pub const MAC_DENY_INVALID_LABEL: i32 = -2;
pub const MAC_DENY_BLP_NO_READ_UP: i32 = -3;
pub const MAC_DENY_BLP_NO_WRITE_DOWN: i32 = -4;
pub const MAC_DENY_BIBA_NO_READ_DOWN: i32 = -5;
pub const MAC_DENY_BIBA_NO_WRITE_UP: i32 = -6;
pub const MAC_DENY_COMPARTMENT: i32 = -7;
pub const MAC_DENY_ACCESS_MODE: i32 = -8;
pub const MAC_DENY_SL4_REQUIRED: i32 = -9;
pub const MAC_DENY_DOWNGRADE_REQUIRED: i32 = -10;

pub const LABEL_FLAG_VALID: u32 = 1 << 0;
pub const LABEL_FLAG_SL4_ELIGIBLE: u32 = 1 << 1;
pub const LABEL_FLAG_DECLASSIFIED: u32 = 1 << 2;

pub const MAC_REQ_REQUIRE_SL4: u32 = 1 << 0;
pub const MAC_REQ_FAIL_CLOSED: u32 = 1 << 1;
pub const MAC_REQ_DENY_DOWNGRADE: u32 = 1 << 2;
pub const MAC_REQ_STRICT_BIBA: u32 = 1 << 3;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SecurityLevel {
    Unclassified = 0,
    Confidential = 1,
    Secret = 2,
    TopSecret = 3,
    TopSecretSci = 4,
}

impl SecurityLevel {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Unclassified,
            1 => Self::Confidential,
            2 => Self::Secret,
            3 => Self::TopSecret,
            4 => Self::TopSecretSci,
            _ => return None,
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
    Append,
    Delete,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LatticeLabel {
    pub level: SecurityLevel,
    pub compartments: u64,
    pub integrity: u8,
    pub flags: u32,
}

impl LatticeLabel {
    pub fn is_valid(&self) -> bool {
        self.integrity <= 7 && (self.flags & LABEL_FLAG_VALID) != 0
    }

    pub fn sl4_eligible(&self) -> bool {
        (self.flags & LABEL_FLAG_SL4_ELIGIBLE) != 0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MacRequest {
    pub subject: LatticeLabel,
    pub object: LatticeLabel,
    pub access: Access,
    pub flags: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MacDecision {
    pub verdict: i32,
    pub allow: bool,
    pub detail: &'static str,
}

impl MacDecision {
    fn allow(detail: &'static str) -> Self {
        Self { verdict: MAC_ALLOW, allow: true, detail }
    }
    fn deny(verdict: i32, detail: &'static str) -> Self {
        Self { verdict, allow: false, detail }
    }
}

/// Mandatory lattice MAC decision (Bell-LaPadula confidentiality + Biba integrity).
/// Fail-closed on invalid labels/modes; compartments must be subset for read and exact/subset
/// checks for write per fail-closed policy.
pub fn evaluate_mac(req: &MacRequest) -> MacDecision {
    (|| -> MacDecision {
    if !req.subject.is_valid() || !req.object.is_valid() {
        return MacDecision::deny(MAC_DENY_INVALID_LABEL, "invalid lattice label");
    }
    if (req.flags & MAC_REQ_REQUIRE_SL4) != 0
        && (!req.subject.sl4_eligible() || !req.object.sl4_eligible())
    {
        return MacDecision::deny(MAC_DENY_SL4_REQUIRED, "IEC 62443 SL-4 label eligibility required");
    }
    let subj_c = req.subject.compartments;
    let obj_c = req.object.compartments;

    match req.access {
        Access::Read => {
            if req.subject.level < req.object.level {
                return MacDecision::deny(MAC_DENY_BLP_NO_READ_UP, "BLP: no read up");
            }
            if (obj_c & !subj_c) != 0 {
                return MacDecision::deny(MAC_DENY_COMPARTMENT, "missing compartment for read");
            }
            if (req.flags & MAC_REQ_STRICT_BIBA) != 0 && req.subject.integrity < req.object.integrity {
                return MacDecision::deny(MAC_DENY_BIBA_NO_READ_DOWN, "Biba: no read down");
            }
            if (req.flags & MAC_REQ_DENY_DOWNGRADE) != 0 && req.subject.level > req.object.level {
                return MacDecision::deny(
                    MAC_DENY_DOWNGRADE_REQUIRED,
                    "implicit downgrade refused without declassification authority",
                );
            }
            MacDecision::allow("read permitted")
        }
        Access::Write | Access::Append | Access::Delete => {
            if req.subject.level > req.object.level {
                return MacDecision::deny(MAC_DENY_BLP_NO_WRITE_DOWN, "BLP: no write down");
            }
            if (subj_c & !obj_c) != 0 {
                return MacDecision::deny(MAC_DENY_COMPARTMENT, "compartment mismatch for write");
            }
            if (req.flags & MAC_REQ_STRICT_BIBA) != 0 && req.subject.integrity > req.object.integrity {
                return MacDecision::deny(MAC_DENY_BIBA_NO_WRITE_UP, "Biba: no write up");
            }
            MacDecision::allow("write permitted")
        }
        Access::Execute => {
            if req.subject.level < req.object.level {
                return MacDecision::deny(MAC_DENY_BLP_NO_READ_UP, "execute requires read clearance");
            }
            if (obj_c & !subj_c) != 0 {
                return MacDecision::deny(MAC_DENY_COMPARTMENT, "missing compartment for execute");
            }
            if (req.flags & MAC_REQ_STRICT_BIBA) != 0 && req.subject.integrity < req.object.integrity {
                return MacDecision::deny(MAC_DENY_BIBA_NO_READ_DOWN, "Biba: untrusted executor");
            }
            MacDecision::allow("execute permitted")
        }
    }
    })()
    .if_fail_closed(req.flags)
}

trait FailClosed {
    fn if_fail_closed(self, flags: u32) -> Self;
}
impl FailClosed for MacDecision {
    fn if_fail_closed(self, flags: u32) -> Self {
        if (flags & MAC_REQ_FAIL_CLOSED) != 0 && !self.allow {
            MacDecision { verdict: MAC_DENY_FAIL_CLOSED, allow: false, detail: self.detail }
        } else {
            self
        }
    }
}

// ---------------------------------------------------------------------------
// IEC 62443 SL-4 zones/conduits
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iec62443Zone {
    pub id: String,
    pub target_sl: u8,
    pub fail_closed: bool,
    pub hardware_gated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iec62443Conduit {
    pub id: String,
    pub from_zone: String,
    pub to_zone: String,
    pub sl_required: u8,
    pub scm_rights_required: bool,
    pub unidirectional_only: bool,
    pub covert_barrier_required: bool,
    pub fail_closed: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PolicyCheck {
    pub ok: bool,
    pub code: i16,
    pub detail: &'static str,
}

impl PolicyCheck {
    const fn ok() -> Self { Self { ok: true, code: 0, detail: "ok" } }
    const fn fail(code: i16, detail: &'static str) -> Self { Self { ok: false, code, detail } }
}

/// Validate an IEC 62443 SL-4 zone/conduit configuration (bounded, exact).
pub fn validate_iec62443(zones: &[Iec62443Zone], conduits: &[Iec62443Conduit]) -> PolicyCheck {
    if zones.len() > 256 || conduits.len() > 1024 {
        return PolicyCheck::fail(-1, "zone/conduit configuration exceeds bounds");
    }
    if zones.is_empty() {
        return PolicyCheck::fail(-2, "at least one zone is required");
    }
    for z in zones {
        if z.id.is_empty() || z.id.len() > 64 {
            return PolicyCheck::fail(-3, "invalid zone id");
        }
        if z.target_sl != 4 {
            return PolicyCheck::fail(-4, "SL-4 target required for all zones");
        }
        if !z.fail_closed {
            return PolicyCheck::fail(-5, "SL-4 zone must be fail-closed");
        }
        if z.hardware_gated {
            // Honest: code-level configuration cannot claim hardware-enforced SL-4.
            return PolicyCheck::fail(-6, "SL-4 zone is hardware-gated and unverified");
        }
    }
    for c in conduits {
        if c.id.is_empty() || c.id.len() > 64 {
            return PolicyCheck::fail(-7, "invalid conduit id");
        }
        if !zones.iter().any(|z| z.id == c.from_zone) || !zones.iter().any(|z| z.id == c.to_zone) {
            return PolicyCheck::fail(-8, "conduit references unknown zone");
        }
        if c.sl_required != 4 || !c.fail_closed {
            return PolicyCheck::fail(-9, "conduit must require SL-4 and fail closed");
        }
        if c.unidirectional_only && !c.covert_barrier_required {
            return PolicyCheck::fail(-10, "unidirectional conduit requires covert-channel barrier");
        }
        if c.covert_barrier_required && !c.scm_rights_required {
            return PolicyCheck::fail(-11, "covert-channel conduit must use scoped SCM_RIGHTS capabilities");
        }
    }
    PolicyCheck::ok()
}

// ---------------------------------------------------------------------------
// ARINC 653 schedule validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArincPartition {
    pub id: String,
    pub period_ms: u32,
    pub budget_ms: u32,
    pub criticality: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArincWindow {
    pub partition_id: String,
    pub offset_ms: u32,
    pub duration_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArincSchedule {
    pub major_frame_ms: u32,
    pub partitions: Vec<ArincPartition>,
    pub windows: Vec<ArincWindow>,
}

/// Validate an ARINC 653 time/space partition schedule.
pub fn validate_arinc653(schedule: &ArincSchedule) -> PolicyCheck {
    if schedule.partitions.is_empty() || schedule.partitions.len() > 16 {
        return PolicyCheck::fail(-20, "partition count must be 1..=16");
    }
    if schedule.windows.is_empty() || schedule.windows.len() > 64 {
        return PolicyCheck::fail(-21, "window count must be 1..=64");
    }
    if schedule.major_frame_ms == 0 || schedule.major_frame_ms > 10_000 {
        return PolicyCheck::fail(-22, "invalid major frame period");
    }
    for p in &schedule.partitions {
        if p.id.is_empty() || p.id.len() > 32 {
            return PolicyCheck::fail(-23, "invalid partition id");
        }
        if p.budget_ms == 0 || p.period_ms == 0 || p.period_ms > schedule.major_frame_ms {
            return PolicyCheck::fail(-24, "invalid partition period/budget");
        }
        if p.budget_ms > p.period_ms {
            return PolicyCheck::fail(-25, "partition budget exceeds period");
        }
    }
    let mut end_times: Vec<(u32, u32)> = Vec::with_capacity(schedule.windows.len());
    for w in &schedule.windows {
        if !schedule.partitions.iter().any(|p| p.id == w.partition_id) {
            return PolicyCheck::fail(-26, "window references unknown partition");
        }
        if w.duration_ms == 0 {
            return PolicyCheck::fail(-27, "zero-length window");
        }
        let end = match w.offset_ms.checked_add(w.duration_ms) {
            Some(e) if e <= schedule.major_frame_ms => e,
            _ => return PolicyCheck::fail(-28, "window exceeds major frame"),
        };
        end_times.push((w.offset_ms, end));
    }
    end_times.sort_unstable();
    for pair in end_times.windows(2) {
        if pair[0].1 > pair[1].0 {
            return PolicyCheck::fail(-29, "overlapping partition windows");
        }
    }
    PolicyCheck::ok()
}

// ---------------------------------------------------------------------------
// Covert-channel barriers, diodes, RTB cross-domain guard
// ---------------------------------------------------------------------------

pub const BARRIER_IBPB: u32 = 1 << 0;
pub const BARRIER_STIBP: u32 = 1 << 1;
pub const BARRIER_VERW: u32 = 1 << 2;
pub const BARRIER_L1D_FLUSH: u32 = 1 << 3;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CovertBarrierRequirement {
    pub required_mask: u32,
    pub enforced_mask: u32,
    pub fail_closed: bool,
}

pub fn validate_covert_barrier(req: &CovertBarrierRequirement) -> PolicyCheck {
    if req.required_mask == 0 {
        return PolicyCheck::fail(-30, "no covert-channel barrier requirement specified");
    }
    if !req.fail_closed {
        return PolicyCheck::fail(-31, "covert-channel barrier must fail closed");
    }
    if (req.enforced_mask & req.required_mask) != req.required_mask {
        return PolicyCheck::fail(-32, "required covert-channel barriers not enforced");
    }
    PolicyCheck::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DiodeDirection {
    None = 0,
    LowToHigh = 1,
    HighToLow = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DiodeState {
    Unverified = 0,
    HardwareGated = 1,
    Verified = 2,
    Revoked = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDiodeDescriptor {
    pub device_path: String,
    pub direction: DiodeDirection,
    pub state: DiodeState,
    pub hardware_enforced: bool,
    pub no_reverse_path: bool,
    pub no_ack_channel: bool,
    pub drop_on_overflow: bool,
    pub no_routing: bool,
    pub fail_closed: bool,
}

pub fn validate_data_diode(d: &DataDiodeDescriptor) -> PolicyCheck {
    if d.device_path.is_empty() || d.device_path.len() > 128 || d.device_path.contains('\0') {
        return PolicyCheck::fail(-40, "invalid diode device path");
    }
    if d.direction == DiodeDirection::None {
        return PolicyCheck::fail(-41, "diode direction must be unidirectional");
    }
    if d.state != DiodeState::Verified {
        return PolicyCheck::fail(-42, "diode is unverified/hardware-gated/revoked");
    }
    if !(d.hardware_enforced
        && d.no_reverse_path
        && d.drop_on_overflow
        && d.no_routing
        && d.fail_closed)
    {
        return PolicyCheck::fail(-43, "diode lacks hardware/one-way/fail-closed guarantees");
    }
    // A one-way diode cannot acknowledge back across the boundary by design.
    if !d.no_ack_channel {
        return PolicyCheck::fail(-44, "diode must not expose an acknowledgement channel");
    }
    PolicyCheck::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RtbVerdict {
    Allow = 0,
    Deny = 1,
    Quarantine = 2,
    FailClosed = 3,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RtbRequest {
    pub source_label: LatticeLabel,
    pub target_label: LatticeLabel,
    pub access: Access,
    pub direction_permitted: bool,
    pub diode_verified: bool,
    pub covert_barrier_ok: bool,
    pub require_operator_ack: bool,
    pub operator_ack: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RtbDecision {
    pub verdict: RtbVerdict,
    pub allow: bool,
    pub code: i32,
    pub detail: &'static str,
}

/// Fail-closed cross-domain transfer guard combining lattice MAC + diode + covert barrier.
pub fn evaluate_rtb(req: &RtbRequest, fail_closed_config: bool) -> RtbDecision {
    if !req.source_label.is_valid() || !req.target_label.is_valid() {
        return RtbDecision { verdict: RtbVerdict::FailClosed, allow: false, code: -3, detail: "invalid label" };
    }
    if !req.direction_permitted || !req.diode_verified {
        return RtbDecision { verdict: RtbVerdict::FailClosed, allow: false, code: -4, detail: "direction/diode not verified" };
    }
    if !req.covert_barrier_ok {
        return RtbDecision { verdict: RtbVerdict::FailClosed, allow: false, code: -5, detail: "covert-channel barrier unmet" };
    }
    if req.require_operator_ack && !req.operator_ack {
        return RtbDecision { verdict: RtbVerdict::Quarantine, allow: false, code: -6, detail: "operator acknowledgement required" };
    }
    let mac = evaluate_mac(&MacRequest {
        subject: req.source_label,
        object: req.target_label,
        access: req.access,
        flags: MAC_REQ_REQUIRE_SL4 | MAC_REQ_FAIL_CLOSED | MAC_REQ_STRICT_BIBA,
    });
    if !mac.allow {
        return if fail_closed_config {
            RtbDecision { verdict: RtbVerdict::FailClosed, allow: false, code: mac.verdict, detail: mac.detail }
        } else {
            RtbDecision { verdict: RtbVerdict::Deny, allow: false, code: mac.verdict, detail: mac.detail }
        };
    }
    RtbDecision { verdict: RtbVerdict::Allow, allow: true, code: 0, detail: "cross-domain transfer permitted" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(level: SecurityLevel, compartments: u64, integrity: u8) -> LatticeLabel {
        LatticeLabel { level, compartments, integrity, flags: LABEL_FLAG_VALID | LABEL_FLAG_SL4_ELIGIBLE }
    }

    #[test]
    fn blp_no_read_up_and_no_write_down() {
        let low = label(SecurityLevel::Confidential, 0, 5);
        let high = label(SecurityLevel::Secret, 0, 5);
        let read_up = evaluate_mac(&MacRequest { subject: low, object: high, access: Access::Read, flags: MAC_REQ_REQUIRE_SL4 });
        assert!(!read_up.allow);
        assert_eq!(read_up.verdict, MAC_DENY_BLP_NO_READ_UP);
        let write_down = evaluate_mac(&MacRequest { subject: high, object: low, access: Access::Write, flags: MAC_REQ_REQUIRE_SL4 });
        assert!(!write_down.allow);
        assert_eq!(write_down.verdict, MAC_DENY_BLP_NO_WRITE_DOWN);
        let read_ok = evaluate_mac(&MacRequest { subject: high, object: low, access: Access::Read, flags: MAC_REQ_REQUIRE_SL4 });
        assert!(read_ok.allow);
        let write_ok = evaluate_mac(&MacRequest { subject: low, object: high, access: Access::Write, flags: MAC_REQ_REQUIRE_SL4 });
        assert!(write_ok.allow);
    }

    #[test]
    fn compartments_integrity_invalid_labels_and_sl4() {
        let a = label(SecurityLevel::Secret, 0b0011, 4);
        let b = label(SecurityLevel::Secret, 0b0001, 4);
        let denied = evaluate_mac(&MacRequest { subject: b, object: a, access: Access::Read, flags: 0 });
        assert_eq!(denied.verdict, MAC_DENY_COMPARTMENT);
        // Biba strict: low integrity subject cannot read high integrity object
        let low_i = LatticeLabel { integrity: 1, ..a };
        let biba = evaluate_mac(&MacRequest { subject: low_i, object: b, access: Access::Read, flags: MAC_REQ_STRICT_BIBA });
        assert_eq!(biba.verdict, MAC_DENY_BIBA_NO_READ_DOWN);
        let mut invalid = b;
        invalid.flags = 0;
        assert_eq!(evaluate_mac(&MacRequest { subject: invalid, object: b, access: Access::Read, flags: 0 }).verdict, MAC_DENY_INVALID_LABEL);
        let not_sl4 = LatticeLabel { flags: LABEL_FLAG_VALID, ..b };
        assert_eq!(
            evaluate_mac(&MacRequest { subject: not_sl4, object: b, access: Access::Read, flags: MAC_REQ_REQUIRE_SL4 }).verdict,
            MAC_DENY_SL4_REQUIRED
        );
    }

    #[test]
    fn downgrade_and_fail_closed_flags() {
        let top = label(SecurityLevel::TopSecret, 0, 5);
        let secret = label(SecurityLevel::Secret, 0, 5);
        let downgrade = evaluate_mac(&MacRequest { subject: top, object: secret, access: Access::Read, flags: MAC_REQ_DENY_DOWNGRADE });
        assert_eq!(downgrade.verdict, MAC_DENY_DOWNGRADE_REQUIRED);
        let fail_closed = evaluate_mac(&MacRequest { subject: top, object: secret, access: Access::Read, flags: MAC_REQ_DENY_DOWNGRADE | MAC_REQ_FAIL_CLOSED });
        assert_eq!(fail_closed.verdict, MAC_DENY_FAIL_CLOSED);
    }

    #[test]
    fn iec62443_sl4_zone_conduit_validation() {
        let zone = |id: &str| Iec62443Zone { id: id.into(), target_sl: 4, fail_closed: true, hardware_gated: false };
        let conduit = |id: &str, from: &str, to: &str| Iec62443Conduit {
            id: id.into(), from_zone: from.into(), to_zone: to.into(), sl_required: 4,
            scm_rights_required: true, unidirectional_only: true, covert_barrier_required: true, fail_closed: true,
        };
        let zones = vec![zone("z1"), zone("z2")];
        let conduits = vec![conduit("c1", "z1", "z2")];
        assert!(validate_iec62443(&zones, &conduits).ok);
        let mut low_sl = zones.clone();
        low_sl[0].target_sl = 3;
        assert!(!validate_iec62443(&low_sl, &conduits).ok);
        let mut hw = zones.clone();
        hw[0].hardware_gated = true;
        assert!(!validate_iec62443(&hw, &conduits).ok);
        let mut no_barrier = conduits.clone();
        no_barrier[0].covert_barrier_required = false;
        assert!(!validate_iec62443(&zones, &no_barrier).ok);
        let unknown = vec![conduit("c2", "z1", "z3")];
        assert!(!validate_iec62443(&zones, &unknown).ok);
    }

    #[test]
    fn arinc653_schedule_bounds_overlap_and_utilization() {
        let partitions = vec![
            ArincPartition { id: "p1".into(), period_ms: 100, budget_ms: 40, criticality: 3 },
            ArincPartition { id: "p2".into(), period_ms: 100, budget_ms: 40, criticality: 1 },
        ];
        let good = ArincSchedule {
            major_frame_ms: 100,
            partitions: partitions.clone(),
            windows: vec![
                ArincWindow { partition_id: "p1".into(), offset_ms: 0, duration_ms: 40 },
                ArincWindow { partition_id: "p2".into(), offset_ms: 40, duration_ms: 40 },
            ],
        };
        assert!(validate_arinc653(&good).ok);
        let mut overlap = good.clone();
        overlap.windows[1].offset_ms = 30;
        assert!(!validate_arinc653(&overlap).ok);
        let mut over = good.clone();
        over.windows[1].duration_ms = 70;
        assert!(!validate_arinc653(&over).ok);
        let bad_budget = ArincSchedule {
            partitions: vec![ArincPartition { id: "p1".into(), period_ms: 100, budget_ms: 101, criticality: 3 }],
            windows: vec![ArincWindow { partition_id: "p1".into(), offset_ms: 0, duration_ms: 50 }],
            major_frame_ms: 100,
        };
        assert!(!validate_arinc653(&bad_budget).ok);
    }

    #[test]
    fn covert_barrier_requires_all_flags_and_nonempty() {
        let ok = CovertBarrierRequirement {
            required_mask: BARRIER_IBPB | BARRIER_STIBP | BARRIER_VERW | BARRIER_L1D_FLUSH,
            enforced_mask: 0xF,
            fail_closed: true,
        };
        assert!(validate_covert_barrier(&ok).ok);
        let partial = CovertBarrierRequirement { enforced_mask: BARRIER_IBPB, ..ok };
        assert!(!validate_covert_barrier(&partial).ok);
        let empty = CovertBarrierRequirement { required_mask: 0, ..ok };
        assert!(!validate_covert_barrier(&empty).ok);
        let open = CovertBarrierRequirement { fail_closed: false, ..ok };
        assert!(!validate_covert_barrier(&open).ok);
    }

    #[test]
    fn data_diode_requires_verified_hardware_unidirectional_no_ack() {
        let good = DataDiodeDescriptor {
            device_path: "/dev/diode0".into(),
            direction: DiodeDirection::LowToHigh,
            state: DiodeState::Verified,
            hardware_enforced: true,
            no_reverse_path: true,
            no_ack_channel: true,
            drop_on_overflow: true,
            no_routing: true,
            fail_closed: true,
        };
        assert!(validate_data_diode(&good).ok);
        // Distinct non-capturing closure types do not unify in an array literal;
        // coerce each mutation to an explicit fn pointer.
        let mutations: [fn(&mut DataDiodeDescriptor); 6] = [
            |d: &mut DataDiodeDescriptor| d.state = DiodeState::HardwareGated,
            |d: &mut DataDiodeDescriptor| d.direction = DiodeDirection::None,
            |d: &mut DataDiodeDescriptor| d.no_ack_channel = false,
            |d: &mut DataDiodeDescriptor| d.hardware_enforced = false,
            |d: &mut DataDiodeDescriptor| d.no_reverse_path = false,
            |d: &mut DataDiodeDescriptor| d.no_routing = false,
        ];
        for mutate in mutations {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(!validate_data_diode(&bad).ok);
        }
    }

    #[test]
    fn rtb_guard_allows_only_complete_proofs_and_fails_closed() {
        let low = label(SecurityLevel::Confidential, 0b1, 5);
        let high = label(SecurityLevel::Secret, 0b1, 5);
        let base = RtbRequest {
            source_label: low, target_label: high, access: Access::Read,
            direction_permitted: true, diode_verified: true, covert_barrier_ok: true,
            require_operator_ack: true, operator_ack: true,
        };
        // Low -> High read denied BLP; fail-closed config reports FailClosed.
        let denied = evaluate_rtb(&base, true);
        assert!(!denied.allow);
        assert_eq!(denied.verdict, RtbVerdict::FailClosed);
        let allowed = evaluate_rtb(&RtbRequest { source_label: high, target_label: low, access: Access::Read, ..base }, true);
        assert!(allowed.allow);
        assert_eq!(allowed.verdict, RtbVerdict::Allow);
        let no_ack = evaluate_rtb(&RtbRequest { operator_ack: false, ..base }, true);
        assert_eq!(no_ack.verdict, RtbVerdict::Quarantine);
        let no_diode = evaluate_rtb(&RtbRequest { diode_verified: false, ..base }, true);
        assert_eq!(no_diode.verdict, RtbVerdict::FailClosed);
        let no_barrier = evaluate_rtb(&RtbRequest { covert_barrier_ok: false, ..base }, true);
        assert_eq!(no_barrier.verdict, RtbVerdict::FailClosed);
    }

    #[test]
    fn level_parse_rejects_out_of_range() {
        assert_eq!(SecurityLevel::from_u8(0), Some(SecurityLevel::Unclassified));
        assert_eq!(SecurityLevel::from_u8(4), Some(SecurityLevel::TopSecretSci));
        assert_eq!(SecurityLevel::from_u8(5), None);
        let mut l = label(SecurityLevel::Secret, 0, 8);
        assert!(!l.is_valid());
        l.integrity = 7;
        assert!(l.is_valid());
    }
}
