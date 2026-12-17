//! MDE Physical, Material & Logistics Digital Twin + Resilience Simulator (M28 v4.0.0).
//!
//! Scales Wright RDE into a Macro Developmental Environment (MDE) digital-twin substrate:
//! models multi-tier physical assemblies, BOM materials, supplier plants, logistics corridors,
//! dimensional tolerance constraints linked to Maia Canonical IR node IDs, and deterministic
//! disruption/shock resilience simulations with Kahan compensated summation on `f64`
//! accumulation loops (zero floating-point drift, bit-exact deterministic replay receipt).
//!
//! Security invariants (H1–H12):
//! - Persistence backed by `crate::maia_ir::sealed` at `<ws>/.wright/mde_twin.db` + external
//!   keyed BLAKE3 anchor (`0600`, pinned-dirfd `O_NOFOLLOW`, `flock`, `SQLITE_OPEN_NOFOLLOW`,
//!   `DEFENSIVE`, `ENABLE_TRIGGER=false`, `trusted_schema=OFF`, schema allowlist, workspace-root-bound
//!   framed MAC, signed two-phase anchor transition, fail-closed on missing DB or missing anchor).
//! - Explicit presence tags for `Option` fields in anchor MAC (no `None`/sentinel collisions).
//! - Per-shock cycle-safe BFS traversal with strict `MDE_TWIN_MAX_NODES`, `MDE_TWIN_MAX_CORRIDORS`,
//!   `MDE_TWIN_MAX_SHOCKS`, and `MDE_TWIN_MAX_HORIZON_DAYS` bounds (zero cycle self-amplification,
//!   zero multi-shock shadowing, finite-only `severity_fraction` & `tolerance_mm`).

use crate::maia_ir::{
    MaiaError,
    sealed::{self, Signer, Snapshot},
};
use crate::vcs::{hex_32, load_or_create_machine_anchor_key};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;

const TWIN_ANCHOR_DOMAIN: &[u8] = b"wright-mde-twin-anchor-v2";
const TWIN_SIM_RECEIPT_DOMAIN: &[u8] = b"wright-mde-twin-sim-v2";
pub const MDE_TWIN_MAX_NODES: usize = 4096;
pub const MDE_TWIN_MAX_CORRIDORS: usize = 2048;
pub const MDE_TWIN_MAX_SHOCKS: usize = 64;
pub const MDE_TWIN_MAX_HORIZON_DAYS: u32 = 3650;
const MDE_TWIN_MAX_TEXT_LEN: usize = 256;

unsafe extern "C" {
    fn wright_blake3_keyed_hash_parts(
        key32: *const u8,
        parts: *const *const u8,
        lens: *const usize,
        count: usize,
        out: *mut u8,
        out_len: usize,
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinError {
    pub code: &'static str,
    pub message: String,
}

impl TwinError {
    fn new(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
        }
    }
}

impl fmt::Display for TwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TwinError {}

impl From<MaiaError> for TwinError {
    fn from(e: MaiaError) -> Self {
        Self {
            code: e.code,
            message: e.message,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TwinNodeKind {
    RawMaterial,
    Supplier,
    Factory,
    Assembly,
    LogisticsHub,
    PublicInfra,
}

impl TwinNodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RawMaterial => "RawMaterial",
            Self::Supplier => "Supplier",
            Self::Factory => "Factory",
            Self::Assembly => "Assembly",
            Self::LogisticsHub => "LogisticsHub",
            Self::PublicInfra => "PublicInfra",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "RawMaterial" => Some(Self::RawMaterial),
            "Supplier" => Some(Self::Supplier),
            "Factory" => Some(Self::Factory),
            "Assembly" => Some(Self::Assembly),
            "LogisticsHub" => Some(Self::LogisticsHub),
            "PublicInfra" => Some(Self::PublicInfra),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TwinNode {
    pub node_id: String,
    pub org_id: String,
    pub kind: TwinNodeKind,
    pub label: String,
    pub maia_node_ref: Option<String>,
    pub capacity_per_day: f64,
    pub inventory_units: f64,
    pub unit_cost_usd: f64,
    pub tolerance_mm: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TwinCorridor {
    pub corridor_id: String,
    pub from_node: String,
    pub to_node: String,
    pub lead_time_days: u32,
    pub throughput_per_day: f64,
    pub bom_ratio: f64,
    pub transport_cost_per_unit: f64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShockKind {
    SupplierOutage,
    CorridorDelay,
    MaterialShortage,
    ToleranceDrift,
    CapacityDrop,
}

impl ShockKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SupplierOutage => "SupplierOutage",
            Self::CorridorDelay => "CorridorDelay",
            Self::MaterialShortage => "MaterialShortage",
            Self::ToleranceDrift => "ToleranceDrift",
            Self::CapacityDrop => "CapacityDrop",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SupplierOutage" => Some(Self::SupplierOutage),
            "CorridorDelay" => Some(Self::CorridorDelay),
            "MaterialShortage" => Some(Self::MaterialShortage),
            "ToleranceDrift" => Some(Self::ToleranceDrift),
            "CapacityDrop" => Some(Self::CapacityDrop),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TwinShockSpec {
    pub target_id: String, // node_id or corridor_id
    pub kind: ShockKind,
    pub severity_fraction: f64, // 0.0..=1.0 finite capacity/availability loss or drift fraction
    pub start_day: u32,
    pub duration_days: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TwinNodeImpact {
    pub node_id: String,
    pub org_id: String,
    pub hop_distance: usize,
    pub deficit_units: f64,
    pub days_stockout: u32,
    pub tolerance_breached: bool,
    pub estimated_cost_impact_usd: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TwinSimulationReport {
    pub scenario_id: String,
    pub horizon_days: u32,
    pub total_nodes: usize,
    pub total_corridors: usize,
    pub impacted_nodes: Vec<TwinNodeImpact>,
    pub total_deficit_units: f64,
    pub total_cost_impact_usd: f64,
    pub min_service_level_pct: f64,
    pub resilience_score: f64, // 0.0..=100.0
    pub tolerance_violations: usize,
    pub simulation_blake3: String,
}

/// Kahan compensated summation helper (zero accumulation drift on f64 loops).
#[derive(Default)]
struct KahanSum {
    sum: f64,
    comp: f64,
}

impl KahanSum {
    fn add(&mut self, value: f64) {
        let y = value - self.comp;
        let t = self.sum + y;
        self.comp = (t - self.sum) - y;
        self.sum = t;
    }

    fn value(&self) -> f64 {
        self.sum
    }
}

fn canon_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0f64.to_bits()
    } else {
        v.to_bits()
    }
}

fn keyed_blake3_framed(key: &[u8; 32], domain: &[u8], fields: &[&[u8]]) -> String {
    let prefix = sealed::frame(&[domain]);
    let payload = sealed::frame(fields);
    let ptrs = [prefix.as_ptr(), payload.as_ptr()];
    let lens = [prefix.len(), payload.len()];
    let mut out = [0u8; 32];
    // SAFETY: `key` is 32 bytes, `ptrs`/`lens` have 2 live framed entries, `out` is 32 bytes.
    unsafe {
        wright_blake3_keyed_hash_parts(
            key.as_ptr(),
            ptrs.as_ptr(),
            lens.as_ptr(),
            ptrs.len(),
            out.as_mut_ptr(),
            out.len(),
        );
    }
    hex_32(&out)
}

fn validate_id(s: &str, name: &str) -> Result<(), TwinError> {
    if s.is_empty()
        || s.len() > 128
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(TwinError::new(
            "INVALID_INPUT",
            format!("invalid {name}: '{s}'"),
        ));
    }
    Ok(())
}

fn validate_text(s: &str, name: &str) -> Result<(), TwinError> {
    if s.is_empty() || s.len() > MDE_TWIN_MAX_TEXT_LEN || s.chars().any(char::is_control) {
        return Err(TwinError::new(
            "INVALID_INPUT",
            format!("invalid {name} (must be 1..={MDE_TWIN_MAX_TEXT_LEN} non-control chars)"),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct TwinStore {
    nodes: Vec<TwinNode>,
    corridors: Vec<TwinCorridor>,
}

impl Snapshot for TwinStore {
    const NAME: &'static str = "mde_twin";
    const SCHEMA: &'static [&'static str] = &[
        "CREATE TABLE twin_nodes(
            node_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
            maia_node_ref TEXT, capacity_per_day REAL NOT NULL, inventory_units REAL NOT NULL,
            unit_cost_usd REAL NOT NULL, tolerance_mm REAL
        ) STRICT, WITHOUT ROWID",
        "CREATE TABLE twin_corridors(
            corridor_id TEXT PRIMARY KEY,
            from_node TEXT NOT NULL REFERENCES twin_nodes(node_id),
            to_node TEXT NOT NULL REFERENCES twin_nodes(node_id),
            lead_time_days INTEGER NOT NULL, throughput_per_day REAL NOT NULL,
            bom_ratio REAL NOT NULL, transport_cost_per_unit REAL NOT NULL
        ) STRICT, WITHOUT ROWID",
    ];

    fn load(db: &Connection, _signer: &Signer) -> Result<Self, MaiaError> {
        let mut store = Self::default();
        {
            let mut st = db.prepare(
                "SELECT node_id, org_id, kind, label, maia_node_ref,
                        capacity_per_day, inventory_units, unit_cost_usd, tolerance_mm
                 FROM twin_nodes ORDER BY node_id ASC LIMIT ?1",
            )?;
            let mut rows = st.query([(MDE_TWIN_MAX_NODES + 1) as i64])?;
            while let Some(r) = rows.next()? {
                if store.nodes.len() >= MDE_TWIN_MAX_NODES {
                    return Err(MaiaError::integrity("mde_twin node limit exceeded"));
                }
                let kind_s: String = r.get(2)?;
                let kind = TwinNodeKind::parse(&kind_s)
                    .ok_or_else(|| MaiaError::integrity(format!("corrupt node kind '{kind_s}'")))?;
                let capacity_per_day: f64 = r.get(5)?;
                let inventory_units: f64 = r.get(6)?;
                let unit_cost_usd: f64 = r.get(7)?;
                let tolerance_mm: Option<f64> = r.get(8)?;
                if !capacity_per_day.is_finite()
                    || capacity_per_day < 0.0
                    || !inventory_units.is_finite()
                    || inventory_units < 0.0
                    || !unit_cost_usd.is_finite()
                    || unit_cost_usd < 0.0
                    || tolerance_mm.is_some_and(|t| !t.is_finite() || t < 0.0)
                {
                    return Err(MaiaError::integrity(
                        "non-finite or negative stored twin node metric",
                    ));
                }
                store.nodes.push(TwinNode {
                    node_id: r.get(0)?,
                    org_id: r.get(1)?,
                    kind,
                    label: r.get(3)?,
                    maia_node_ref: r.get(4)?,
                    capacity_per_day,
                    inventory_units,
                    unit_cost_usd,
                    tolerance_mm,
                });
            }
        }
        {
            let mut st = db.prepare(
                "SELECT corridor_id, from_node, to_node, lead_time_days,
                        throughput_per_day, bom_ratio, transport_cost_per_unit
                 FROM twin_corridors ORDER BY corridor_id ASC LIMIT ?1",
            )?;
            let mut rows = st.query([(MDE_TWIN_MAX_CORRIDORS + 1) as i64])?;
            while let Some(r) = rows.next()? {
                if store.corridors.len() >= MDE_TWIN_MAX_CORRIDORS {
                    return Err(MaiaError::integrity("mde_twin corridor limit exceeded"));
                }
                let lead_raw: i64 = r.get(3)?;
                let lead_time_days = u32::try_from(lead_raw)
                    .map_err(|_| MaiaError::integrity("corrupt corridor lead_time_days"))?;
                let throughput_per_day: f64 = r.get(4)?;
                let bom_ratio: f64 = r.get(5)?;
                let transport_cost_per_unit: f64 = r.get(6)?;
                if !throughput_per_day.is_finite()
                    || throughput_per_day < 0.0
                    || !bom_ratio.is_finite()
                    || bom_ratio <= 0.0
                    || !transport_cost_per_unit.is_finite()
                    || transport_cost_per_unit < 0.0
                {
                    return Err(MaiaError::integrity("corrupt corridor numeric fields"));
                }
                store.corridors.push(TwinCorridor {
                    corridor_id: r.get(0)?,
                    from_node: r.get(1)?,
                    to_node: r.get(2)?,
                    lead_time_days,
                    throughput_per_day,
                    bom_ratio,
                    transport_cost_per_unit,
                });
            }
        }
        Ok(store)
    }

    fn anchor(&self, signer: &Signer) -> String {
        let mut chain = String::from("twin-genesis");
        for n in &self.nodes {
            let has_ref = [u8::from(n.maia_node_ref.is_some())];
            let has_tol = [u8::from(n.tolerance_mm.is_some())];
            let tol_bits = canon_f64_bits(n.tolerance_mm.unwrap_or(0.0)).to_le_bytes();
            chain = signer.mac(
                TWIN_ANCHOR_DOMAIN,
                &[
                    chain.as_bytes(),
                    b"N",
                    n.node_id.as_bytes(),
                    n.org_id.as_bytes(),
                    n.kind.as_str().as_bytes(),
                    n.label.as_bytes(),
                    &has_ref,
                    n.maia_node_ref.as_deref().unwrap_or("").as_bytes(),
                    &canon_f64_bits(n.capacity_per_day).to_le_bytes(),
                    &canon_f64_bits(n.inventory_units).to_le_bytes(),
                    &canon_f64_bits(n.unit_cost_usd).to_le_bytes(),
                    &has_tol,
                    &tol_bits,
                ],
            );
        }
        for c in &self.corridors {
            chain = signer.mac(
                TWIN_ANCHOR_DOMAIN,
                &[
                    chain.as_bytes(),
                    b"C",
                    c.corridor_id.as_bytes(),
                    c.from_node.as_bytes(),
                    c.to_node.as_bytes(),
                    &c.lead_time_days.to_le_bytes(),
                    &canon_f64_bits(c.throughput_per_day).to_le_bytes(),
                    &canon_f64_bits(c.bom_ratio).to_le_bytes(),
                    &canon_f64_bits(c.transport_cost_per_unit).to_le_bytes(),
                ],
            );
        }
        signer.mac(
            TWIN_ANCHOR_DOMAIN,
            &[
                &(self.nodes.len() as u64).to_le_bytes(),
                &(self.corridors.len() as u64).to_le_bytes(),
                chain.as_bytes(),
            ],
        )
    }
}

/// Explicitly provision the sealed digital-twin store in `<ws_root>/.wright`.
/// Runtime reads and writes fail closed until this is invoked during workspace
/// initialization or explicit recovery.
pub fn initialize_twin_store(ws_root: &Path) -> Result<(), TwinError> {
    sealed::provision::<TwinStore>(ws_root).map_err(TwinError::from)
}

#[derive(Default)]
pub struct MdeTwinManager {
    mu: Mutex<()>,
}

impl MdeTwinManager {
    pub fn new() -> Self {
        Self { mu: Mutex::new(()) }
    }

    pub fn upsert_node(&self, ws_root: &Path, node: TwinNode) -> Result<TwinNode, TwinError> {
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        validate_id(&node.node_id, "node_id")?;
        validate_id(&node.org_id, "org_id")?;
        validate_text(&node.label, "label")?;
        if let Some(ref mref) = node.maia_node_ref {
            validate_text(mref, "maia_node_ref")?;
        }
        if !node.capacity_per_day.is_finite()
            || node.capacity_per_day < 0.0
            || !node.inventory_units.is_finite()
            || node.inventory_units < 0.0
            || !node.unit_cost_usd.is_finite()
            || node.unit_cost_usd < 0.0
        {
            return Err(TwinError::new(
                "INVALID_INPUT",
                "capacity, inventory, and unit_cost_usd must be finite non-negative numbers",
            ));
        }
        if let Some(tol) = node.tolerance_mm
            && (!tol.is_finite() || tol < 0.0)
        {
            return Err(TwinError::new(
                "INVALID_INPUT",
                "tolerance_mm must be finite and non-negative",
            ));
        }

        sealed::update::<TwinStore, _>(ws_root, |db, _signer, before| {
            if before.nodes.len() >= MDE_TWIN_MAX_NODES
                && !before.nodes.iter().any(|n| n.node_id == node.node_id)
            {
                return Err(MaiaError::new("POLICY_BLOCKED", "MDE_TWIN_MAX_NODES exceeded"));
            }
            db.execute(
                "INSERT INTO twin_nodes (
                     node_id, org_id, kind, label, maia_node_ref,
                     capacity_per_day, inventory_units, unit_cost_usd, tolerance_mm
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(node_id) DO UPDATE SET
                     org_id=excluded.org_id, kind=excluded.kind, label=excluded.label,
                     maia_node_ref=excluded.maia_node_ref, capacity_per_day=excluded.capacity_per_day,
                     inventory_units=excluded.inventory_units, unit_cost_usd=excluded.unit_cost_usd,
                     tolerance_mm=excluded.tolerance_mm",
                params![
                    node.node_id,
                    node.org_id,
                    node.kind.as_str(),
                    node.label,
                    node.maia_node_ref,
                    node.capacity_per_day,
                    node.inventory_units,
                    node.unit_cost_usd,
                    node.tolerance_mm,
                ],
            )?;
            Ok(node)
        })
        .map_err(TwinError::from)
    }

    pub fn upsert_corridor(
        &self,
        ws_root: &Path,
        corridor: TwinCorridor,
    ) -> Result<TwinCorridor, TwinError> {
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        validate_id(&corridor.corridor_id, "corridor_id")?;
        validate_id(&corridor.from_node, "from_node")?;
        validate_id(&corridor.to_node, "to_node")?;
        if !corridor.throughput_per_day.is_finite()
            || corridor.throughput_per_day < 0.0
            || !corridor.bom_ratio.is_finite()
            || corridor.bom_ratio <= 0.0
            || !corridor.transport_cost_per_unit.is_finite()
            || corridor.transport_cost_per_unit < 0.0
        {
            return Err(TwinError::new(
                "INVALID_INPUT",
                "corridor throughput, bom_ratio, and cost must be finite and valid",
            ));
        }

        sealed::update::<TwinStore, _>(ws_root, |db, _signer, before| {
            if before.corridors.len() >= MDE_TWIN_MAX_CORRIDORS
                && !before
                    .corridors
                    .iter()
                    .any(|c| c.corridor_id == corridor.corridor_id)
            {
                return Err(MaiaError::new(
                    "POLICY_BLOCKED",
                    "MDE_TWIN_MAX_CORRIDORS exceeded",
                ));
            }
            if !before.nodes.iter().any(|n| n.node_id == corridor.from_node)
                || !before.nodes.iter().any(|n| n.node_id == corridor.to_node)
            {
                return Err(MaiaError::new(
                    "NOT_FOUND",
                    "corridor endpoints must reference registered twin nodes",
                ));
            }
            db.execute(
                "INSERT INTO twin_corridors (
                     corridor_id, from_node, to_node, lead_time_days,
                     throughput_per_day, bom_ratio, transport_cost_per_unit
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(corridor_id) DO UPDATE SET
                     from_node=excluded.from_node, to_node=excluded.to_node,
                     lead_time_days=excluded.lead_time_days,
                     throughput_per_day=excluded.throughput_per_day,
                     bom_ratio=excluded.bom_ratio,
                     transport_cost_per_unit=excluded.transport_cost_per_unit",
                params![
                    corridor.corridor_id,
                    corridor.from_node,
                    corridor.to_node,
                    corridor.lead_time_days as i64,
                    corridor.throughput_per_day,
                    corridor.bom_ratio,
                    corridor.transport_cost_per_unit,
                ],
            )?;
            Ok(corridor)
        })
        .map_err(TwinError::from)
    }

    pub fn list_twin(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<TwinNode>, Vec<TwinCorridor>, String), TwinError> {
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let (store, anchor) = sealed::read::<TwinStore>(ws_root)?;
        Ok((store.nodes, store.corridors, anchor))
    }

    /// Runs a deterministic cascading disruption & resilience simulation over the anchored
    /// digital twin graph using Kahan compensated summation for exact `f64` totals and emits
    /// a deterministic keyed BLAKE3 simulation receipt.
    pub fn simulate_resilience(
        &self,
        ws_root: &Path,
        scenario_id: &str,
        horizon_days: u32,
        shocks: &[TwinShockSpec],
    ) -> Result<TwinSimulationReport, TwinError> {
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        validate_id(scenario_id, "scenario_id")?;
        if horizon_days == 0 || horizon_days > MDE_TWIN_MAX_HORIZON_DAYS {
            return Err(TwinError::new(
                "INVALID_INPUT",
                format!("horizon_days must be 1..={MDE_TWIN_MAX_HORIZON_DAYS}"),
            ));
        }
        if shocks.len() > MDE_TWIN_MAX_SHOCKS {
            return Err(TwinError::new(
                "POLICY_BLOCKED",
                format!("shock count exceeds MDE_TWIN_MAX_SHOCKS ({MDE_TWIN_MAX_SHOCKS})"),
            ));
        }
        for sh in shocks {
            if !sh.severity_fraction.is_finite() || !(0.0..=1.0).contains(&sh.severity_fraction) {
                return Err(TwinError::new(
                    "INVALID_INPUT",
                    "shock severity_fraction must be a finite number in 0.0..=1.0",
                ));
            }
        }

        let (store, twin_anchor) = sealed::read::<TwinStore>(ws_root)?;
        let canon = fs::canonicalize(ws_root)
            .map_err(|e| TwinError::new("INVALID_INPUT", format!("invalid workspace: {e}")))?;
        let key = load_or_create_machine_anchor_key()
            .map_err(|e| TwinError::new("IO_ERROR", format!("anchor key: {e}")))?;

        let nodes = &store.nodes;
        let corridors = &store.corridors;
        let node_map: BTreeMap<&str, &TwinNode> =
            nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
        let mut adj: BTreeMap<&str, Vec<&TwinCorridor>> = BTreeMap::new();
        for c in corridors {
            adj.entry(c.from_node.as_str()).or_default().push(c);
        }

        // Per-shock cycle-safe BFS: each shock visits any node at most once (zero cycle
        // self-amplification, zero unbounded queue blowup), while independent or repeated
        // shocks targeting the same node each propagate cleanly downstream and compound via
        // `1 - (1 - a) * (1 - b)`.
        let mut shock_loss_by_node: BTreeMap<String, (usize, f64, u32, bool)> = BTreeMap::new();

        for sh in shocks {
            let sev = sh.severity_fraction;
            let dur = sh
                .duration_days
                .min(horizon_days.saturating_sub(sh.start_day));
            if dur == 0 && sh.kind != ShockKind::ToleranceDrift {
                continue;
            }
            let tol_breach = sh.kind == ShockKind::ToleranceDrift && sev > 0.0;
            let seed: Option<(&str, u32)> = if node_map.contains_key(sh.target_id.as_str()) {
                Some((sh.target_id.as_str(), dur))
            } else {
                corridors
                    .iter()
                    .find(|c| c.corridor_id == sh.target_id)
                    .map(|corr| {
                        (
                            corr.to_node.as_str(),
                            dur.saturating_add(corr.lead_time_days).min(horizon_days),
                        )
                    })
            };
            let Some((start_node, start_dur)) = seed else {
                continue;
            };

            let mut visited: BTreeSet<&str> = BTreeSet::new();
            let mut queue: VecDeque<(&str, usize, f64, u32)> = VecDeque::new();
            visited.insert(start_node);
            queue.push_back((start_node, 0, sev, start_dur));

            while let Some((nid, hop, loss_frac, dur_days)) = queue.pop_front() {
                let entry = shock_loss_by_node
                    .entry(nid.to_string())
                    .or_insert((hop, 0.0, 0, false));
                if hop < entry.0 {
                    entry.0 = hop;
                }
                // Combine independent disruption fractions: 1 - (1-a)(1-b)
                entry.1 = (1.0 - (1.0 - entry.1) * (1.0 - loss_frac)).clamp(0.0, 1.0);
                entry.2 = entry.2.max(dur_days);
                entry.3 |= tol_breach;

                if hop >= 32 {
                    continue;
                }
                if let Some(outs) = adj.get(nid) {
                    for corr in outs {
                        if visited.insert(corr.to_node.as_str()) {
                            let propagated_loss =
                                (loss_frac * corr.bom_ratio.min(1.0)).clamp(0.0, 1.0);
                            let propagated_dur = dur_days
                                .saturating_add(corr.lead_time_days / 2)
                                .min(horizon_days);
                            queue.push_back((
                                corr.to_node.as_str(),
                                hop + 1,
                                propagated_loss,
                                propagated_dur,
                            ));
                        }
                    }
                }
            }
        }

        let mut total_deficit = KahanSum::default();
        let mut total_cost = KahanSum::default();
        let mut total_nominal_demand = KahanSum::default();
        let mut impacted_nodes = Vec::new();
        let mut tolerance_violations = 0usize;
        let mut min_service_pct = 100.0f64;

        for n in nodes {
            let nominal_horizon = n.capacity_per_day * (horizon_days as f64);
            if !nominal_horizon.is_finite() {
                return Err(TwinError::new(
                    "INVALID_INPUT",
                    "nominal horizon demand overflowed f64",
                ));
            }
            total_nominal_demand.add(nominal_horizon);
            if let Some(&(hop, loss_frac, dur_days, tol_breach)) =
                shock_loss_by_node.get(&n.node_id)
            {
                let gross_loss = n.capacity_per_day * loss_frac * (dur_days as f64);
                let net_deficit = (gross_loss - n.inventory_units).max(0.0);
                let daily_loss = n.capacity_per_day * loss_frac;
                let days_stockout = if daily_loss > 0.0 && net_deficit > 0.0 {
                    (net_deficit / daily_loss).ceil() as u32
                } else {
                    0
                };
                let tol_hit = tol_breach && n.tolerance_mm.is_some();
                if tol_hit {
                    tolerance_violations += 1;
                }
                let cost_hit = net_deficit * n.unit_cost_usd;
                if !cost_hit.is_finite() || !net_deficit.is_finite() {
                    return Err(TwinError::new(
                        "INVALID_INPUT",
                        "simulation deficit or cost overflowed f64",
                    ));
                }
                total_deficit.add(net_deficit);
                total_cost.add(cost_hit);
                if nominal_horizon > 0.0 {
                    let svc = ((nominal_horizon - net_deficit) / nominal_horizon * 100.0)
                        .clamp(0.0, 100.0);
                    if svc < min_service_pct {
                        min_service_pct = svc;
                    }
                }
                impacted_nodes.push(TwinNodeImpact {
                    node_id: n.node_id.clone(),
                    org_id: n.org_id.clone(),
                    hop_distance: hop,
                    deficit_units: net_deficit,
                    days_stockout,
                    tolerance_breached: tol_hit,
                    estimated_cost_impact_usd: cost_hit,
                });
            }
        }

        impacted_nodes.sort_by(|a, b| {
            a.hop_distance
                .cmp(&b.hop_distance)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let nom = total_nominal_demand.value();
        let def = total_deficit.value();
        let base_resilience = if nom > 0.0 {
            ((nom - def) / nom * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let penalty = (tolerance_violations as f64 * 15.0).min(base_resilience);
        let resilience_score = (base_resilience - penalty).clamp(0.0, 100.0);

        let mut impact_frames = Vec::with_capacity(impacted_nodes.len());
        for i in &impacted_nodes {
            impact_frames.push(sealed::frame(&[
                i.node_id.as_bytes(),
                i.org_id.as_bytes(),
                &(i.hop_distance as u64).to_le_bytes(),
                &canon_f64_bits(i.deficit_units).to_le_bytes(),
                &i.days_stockout.to_le_bytes(),
                &[u8::from(i.tolerance_breached)],
                &canon_f64_bits(i.estimated_cost_impact_usd).to_le_bytes(),
            ]));
        }
        let impact_refs: Vec<&[u8]> = impact_frames.iter().map(Vec::as_slice).collect();
        let framed_impacts = sealed::frame(&impact_refs);

        // Preserve compounding duplicate shocks in canonical order (sorted Vec, not BTreeSet).
        let mut shock_frames: Vec<Vec<u8>> = shocks
            .iter()
            .map(|s| {
                sealed::frame(&[
                    s.target_id.as_bytes(),
                    s.kind.as_str().as_bytes(),
                    &canon_f64_bits(s.severity_fraction).to_le_bytes(),
                    &s.start_day.to_le_bytes(),
                    &s.duration_days.to_le_bytes(),
                ])
            })
            .collect();
        shock_frames.sort();
        let shock_refs: Vec<&[u8]> = shock_frames.iter().map(Vec::as_slice).collect();
        let framed_shocks = sealed::frame(&shock_refs);

        let simulation_blake3 = keyed_blake3_framed(
            &key,
            TWIN_SIM_RECEIPT_DOMAIN,
            &[
                canon.as_os_str().as_bytes(),
                twin_anchor.as_bytes(),
                scenario_id.as_bytes(),
                &horizon_days.to_le_bytes(),
                &framed_shocks,
                &framed_impacts,
                &canon_f64_bits(def).to_le_bytes(),
                &canon_f64_bits(total_cost.value()).to_le_bytes(),
                &canon_f64_bits(resilience_score).to_le_bytes(),
            ],
        );

        Ok(TwinSimulationReport {
            scenario_id: scenario_id.to_string(),
            horizon_days,
            total_nodes: nodes.len(),
            total_corridors: corridors.len(),
            impacted_nodes,
            total_deficit_units: def,
            total_cost_impact_usd: total_cost.value(),
            min_service_level_pct: min_service_pct,
            resilience_score,
            tolerance_violations,
            simulation_blake3,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample_node(id: &str, cap: f64, inv: f64, cost: f64, tol: Option<f64>) -> TwinNode {
        TwinNode {
            node_id: id.into(),
            org_id: "org-aero".into(),
            kind: TwinNodeKind::Factory,
            label: format!("Node {id}"),
            maia_node_ref: None,
            capacity_per_day: cap,
            inventory_units: inv,
            unit_cost_usd: cost,
            tolerance_mm: tol,
        }
    }

    #[test]
    fn test_m28_digital_twin_cascade_deterministic_replay_tolerance_and_anchor_fail_closed() {
        let ws = sealed::scratch();
        initialize_twin_store(&ws).expect("provision twin store");
        let mgr = MdeTwinManager::new();

        mgr.upsert_node(
            &ws,
            TwinNode {
                node_id: "sup-ti-alloy".into(),
                org_id: "org-metalworks".into(),
                kind: TwinNodeKind::Supplier,
                label: "Ti-6Al-4V Ingot Mill".into(),
                maia_node_ref: Some("cad::spar::alloy".into()),
                capacity_per_day: 100.0,
                inventory_units: 200.0,
                unit_cost_usd: 500.0,
                tolerance_mm: Some(0.05),
            },
        )
        .unwrap();
        mgr.upsert_node(
            &ws,
            TwinNode {
                node_id: "fac-wing-fab".into(),
                org_id: "org-aero-prime".into(),
                kind: TwinNodeKind::Factory,
                label: "Wing Spar CNC Line".into(),
                maia_node_ref: Some("cad::spar::cnc".into()),
                capacity_per_day: 80.0,
                inventory_units: 100.0,
                unit_cost_usd: 2500.0,
                tolerance_mm: Some(0.01),
            },
        )
        .unwrap();
        mgr.upsert_node(
            &ws,
            TwinNode {
                node_id: "asm-airframe".into(),
                org_id: "org-aero-prime".into(),
                kind: TwinNodeKind::Assembly,
                label: "Final Airframe Line".into(),
                maia_node_ref: Some("cad::airframe::top".into()),
                capacity_per_day: 40.0,
                inventory_units: 40.0,
                unit_cost_usd: 10000.0,
                tolerance_mm: Some(0.02),
            },
        )
        .unwrap();

        mgr.upsert_corridor(
            &ws,
            TwinCorridor {
                corridor_id: "corr-ti-to-cnc".into(),
                from_node: "sup-ti-alloy".into(),
                to_node: "fac-wing-fab".into(),
                lead_time_days: 4,
                throughput_per_day: 100.0,
                bom_ratio: 1.0,
                transport_cost_per_unit: 25.0,
            },
        )
        .unwrap();
        mgr.upsert_corridor(
            &ws,
            TwinCorridor {
                corridor_id: "corr-cnc-to-asm".into(),
                from_node: "fac-wing-fab".into(),
                to_node: "asm-airframe".into(),
                lead_time_days: 2,
                throughput_per_day: 80.0,
                bom_ratio: 1.0,
                transport_cost_per_unit: 40.0,
            },
        )
        .unwrap();

        let shocks = vec![
            TwinShockSpec {
                target_id: "sup-ti-alloy".into(),
                kind: ShockKind::SupplierOutage,
                severity_fraction: 1.0,
                start_day: 0,
                duration_days: 10,
            },
            TwinShockSpec {
                target_id: "fac-wing-fab".into(),
                kind: ShockKind::ToleranceDrift,
                severity_fraction: 0.25,
                start_day: 0,
                duration_days: 5,
            },
        ];

        let r1 = mgr
            .simulate_resilience(&ws, "scen-outage-1", 30, &shocks)
            .unwrap();
        let r2 = mgr
            .simulate_resilience(&ws, "scen-outage-1", 30, &shocks)
            .unwrap();
        assert_eq!(
            r1.simulation_blake3, r2.simulation_blake3,
            "deterministic replay bit-exact"
        );
        assert_eq!(
            r1.impacted_nodes.len(),
            3,
            "shock must cascade through all 3 tiers"
        );
        assert!(r1.total_deficit_units > 0.0);
        assert!(r1.total_cost_impact_usd > 0.0);
        assert!(
            r1.tolerance_violations >= 2,
            "tolerance drift cascades to downstream CAD assemblies"
        );
        assert!(r1.resilience_score < 100.0);

        // Missing DB with existing anchor MUST fail closed with INTEGRITY_ERROR.
        fs::remove_file(ws.join(".wright/mde_twin.db")).unwrap();
        let err = mgr.list_twin(&ws).unwrap_err();
        assert_eq!(err.code, "INTEGRITY_ERROR");
    }

    #[test]
    fn test_m28_digital_twin_rejects_nan_and_out_of_range_inputs() {
        let ws = sealed::scratch();
        initialize_twin_store(&ws).expect("provision twin store");
        let mgr = MdeTwinManager::new();
        mgr.upsert_node(&ws, sample_node("n1", 100.0, 0.0, 10.0, Some(0.05)))
            .unwrap();

        for bad_tol in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, -0.001] {
            let err = mgr
                .upsert_node(&ws, sample_node("n-bad-tol", 10.0, 0.0, 1.0, Some(bad_tol)))
                .unwrap_err();
            assert_eq!(err.code, "INVALID_INPUT");
        }

        for bad_sev in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.01] {
            let err = mgr
                .simulate_resilience(
                    &ws,
                    "scen-bad",
                    10,
                    &[TwinShockSpec {
                        target_id: "n1".into(),
                        kind: ShockKind::SupplierOutage,
                        severity_fraction: bad_sev,
                        start_day: 0,
                        duration_days: 5,
                    }],
                )
                .unwrap_err();
            assert_eq!(err.code, "INVALID_INPUT");
        }

        let too_many: Vec<TwinShockSpec> = (0..=MDE_TWIN_MAX_SHOCKS)
            .map(|_| TwinShockSpec {
                target_id: "n1".into(),
                kind: ShockKind::CapacityDrop,
                severity_fraction: 0.1,
                start_day: 0,
                duration_days: 1,
            })
            .collect();
        let cap_err = mgr
            .simulate_resilience(&ws, "scen-cap", 10, &too_many)
            .unwrap_err();
        assert_eq!(cap_err.code, "POLICY_BLOCKED");
    }

    #[test]
    fn test_m28_digital_twin_cycle_non_amplification_multi_shock_and_orphan_anchor() {
        let ws = sealed::scratch();
        initialize_twin_store(&ws).expect("provision twin store");
        let mgr = MdeTwinManager::new();
        mgr.upsert_node(&ws, sample_node("a", 100.0, 0.0, 1.0, Some(0.05)))
            .unwrap();
        mgr.upsert_node(&ws, sample_node("b", 100.0, 0.0, 1.0, Some(0.05)))
            .unwrap();
        mgr.upsert_corridor(
            &ws,
            TwinCorridor {
                corridor_id: "ab".into(),
                from_node: "a".into(),
                to_node: "b".into(),
                lead_time_days: 0,
                throughput_per_day: 100.0,
                bom_ratio: 1.0,
                transport_cost_per_unit: 0.0,
            },
        )
        .unwrap();
        mgr.upsert_corridor(
            &ws,
            TwinCorridor {
                corridor_id: "ba".into(),
                from_node: "b".into(),
                to_node: "a".into(),
                lead_time_days: 0,
                throughput_per_day: 100.0,
                bom_ratio: 1.0,
                transport_cost_per_unit: 0.0,
            },
        )
        .unwrap();

        // Single 50% shock on node 'a' for 10 days MUST NOT self-amplify around cycle a<->b.
        let one_shock = TwinShockSpec {
            target_id: "a".into(),
            kind: ShockKind::CapacityDrop,
            severity_fraction: 0.5,
            start_day: 0,
            duration_days: 10,
        };
        let r_single = mgr
            .simulate_resilience(&ws, "cycle-single", 10, std::slice::from_ref(&one_shock))
            .unwrap();
        let imp_a = r_single
            .impacted_nodes
            .iter()
            .find(|i| i.node_id == "a")
            .unwrap();
        let imp_b = r_single
            .impacted_nodes
            .iter()
            .find(|i| i.node_id == "b")
            .unwrap();
        assert!(
            (imp_a.deficit_units - 500.0).abs() < 1e-9,
            "got {}",
            imp_a.deficit_units
        );
        assert!(
            (imp_b.deficit_units - 500.0).abs() < 1e-9,
            "got {}",
            imp_b.deficit_units
        );

        // Two shocks on the same hop-0 node MUST compound (75% loss) and both propagate to 'b',
        // and duplicate shocks MUST yield a distinct simulation_blake3 from a single shock.
        let r_double = mgr
            .simulate_resilience(&ws, "cycle-single", 10, &[one_shock.clone(), one_shock])
            .unwrap();
        let imp_a2 = r_double
            .impacted_nodes
            .iter()
            .find(|i| i.node_id == "a")
            .unwrap();
        let imp_b2 = r_double
            .impacted_nodes
            .iter()
            .find(|i| i.node_id == "b")
            .unwrap();
        assert!(
            (imp_a2.deficit_units - 750.0).abs() < 1e-9,
            "got {}",
            imp_a2.deficit_units
        );
        assert!(
            (imp_b2.deficit_units - 750.0).abs() < 1e-9,
            "got {}",
            imp_b2.deficit_units
        );
        assert_ne!(r_single.simulation_blake3, r_double.simulation_blake3);

        // Cross-workspace transplant MUST fail closed with INTEGRITY_ERROR.
        let ws_other = sealed::scratch();
        initialize_twin_store(&ws_other).expect("provision destination twin store");
        let dst_dir = ws_other.join(".wright");
        fs::create_dir_all(&dst_dir).unwrap();
        fs::set_permissions(&dst_dir, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["mde_twin.db", "mde_twin.anchor"] {
            let dst = dst_dir.join(name);
            fs::copy(ws.join(".wright").join(name), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            mgr.list_twin(&ws_other).unwrap_err().code,
            "INTEGRITY_ERROR"
        );

        // Deleting external anchor on original workspace MUST fail closed.
        fs::remove_file(ws.join(".wright/mde_twin.anchor")).unwrap();
        assert_eq!(mgr.list_twin(&ws).unwrap_err().code, "INTEGRITY_ERROR");
    }
}
