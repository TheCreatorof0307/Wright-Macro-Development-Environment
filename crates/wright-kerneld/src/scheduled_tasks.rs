//! M29 air-gapped deterministic scheduled tasks and automation registry.
//!
//! Schedules are evaluated on demand against an explicit epoch; nothing in
//! this module starts a polling thread, timer wheel or background wall-clock
//! read. Every mutation is an authenticated journal record protected by the
//! pinned-dirfd, `O_NOFOLLOW`, workspace-bound keyed BLAKE3 MAC store with an
//! orphan-anchor fail-closed check.
//!
//! Trigger specs are canonical text:
//!
//! - `once:<epoch_ms>` fires exactly at the given epoch (UTC).
//! - `every:<seconds>` fires at a fixed interval (1 second to 365 days).
//! - `cron:<min> <hour> <dom> <mon> <dow>` is a five-field UTC cron expression.
//!
//! Cron fields accept `*`, `*/N`, exact integers and comma lists. Ranges are
//! deliberately not accepted. Range bounds are minute 0-59, hour 0-23, day of
//! month 1-31, month 1-12 and day of week 0-6 (Sunday = 0). When both day
//! fields are restricted, the conventional Vixie-cron OR applies; otherwise
//! both must match. All time arithmetic is unsigned epoch milliseconds in UTC,
//! so a replay on another machine computes the same next fire.

use crate::flight_recorder::journal::{
    self, Stream, blocked, flag, id, invalid, now, number, text,
};
use crate::maia_ir::{MaiaError as Error, sealed::Signer};
use crate::rbac::{ActorRole, RbacBroker, RdeTier, VerifiedActor};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

const MAX_TASKS: usize = 4_096;
const MAX_RUNS: u32 = 1_000_000;
const MAX_INTERVAL_SECS: u64 = 31_536_000;
const MAX_LABEL: usize = 256;
const MAX_ACTOR: usize = 512;
const MAX_SPEC: usize = 256;
const MINUTE_MS: u64 = 60_000;
const MINUTES_PER_DAY: u64 = 1_440;
/// Twelve years comfortably covers the worst leap-day gap (eight years) while
/// bounding an impossible expression to a finite, deterministic search.
const MAX_SEARCH_DAYS: i64 = 366 * 12;

/// Authenticated-registry error with an explicit machine code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTaskError {
    pub code: String,
    pub message: String,
}

impl ScheduledTaskError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ScheduledTaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ScheduledTaskError {}

impl From<Error> for ScheduledTaskError {
    fn from(e: Error) -> Self {
        Self {
            code: e.code.into(),
            message: e.message,
        }
    }
}

/// Declarative trigger. Evaluation is pure: the caller supplies the epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleTrigger {
    OneShotEpochMs(u64),
    IntervalSecs(u64),
    Cron5(String),
}

impl ScheduleTrigger {
    /// Parse and validate a canonical trigger spec.
    pub fn parse(spec: &str) -> Result<Self, ScheduledTaskError> {
        Self::parse_inner(spec).map_err(Into::into)
    }

    fn parse_inner(spec: &str) -> Result<Self, Error> {
        if spec.is_empty() || spec.len() > MAX_SPEC || spec.trim() != spec {
            return Err(invalid("invalid trigger spec"));
        }
        let (tag, rest) = spec
            .split_once(':')
            .ok_or_else(|| invalid("trigger spec needs a type prefix"))?;
        match tag {
            "once" => {
                let epoch = canonical_u64(rest)?;
                if epoch == 0 {
                    return Err(invalid("one-shot epoch must be positive"));
                }
                Ok(Self::OneShotEpochMs(epoch))
            }
            "every" => {
                let secs = canonical_u64(rest)?;
                if !(1..=MAX_INTERVAL_SECS).contains(&secs) {
                    return Err(invalid("interval outside 1..=31536000 seconds"));
                }
                Ok(Self::IntervalSecs(secs))
            }
            "cron" => {
                let expr = rest.split_whitespace().collect::<Vec<_>>().join(" ");
                let cron = Cron5Spec::parse(&expr)?;
                // Reject expressions that can never fire before they are stored.
                cron.next_fire_ms(0)?;
                Ok(Self::Cron5(expr))
            }
            _ => Err(invalid("unknown trigger type")),
        }
    }

    /// Canonical text persisted in the journal and returned to callers.
    pub fn as_spec(&self) -> String {
        match self {
            Self::OneShotEpochMs(epoch) => format!("once:{epoch}"),
            Self::IntervalSecs(secs) => format!("every:{secs}"),
            Self::Cron5(expr) => format!("cron:{expr}"),
        }
    }

    /// Deterministic next fire relative to `from_epoch_ms`. Intervals and cron
    /// entries are strictly after it; a one-shot keeps its fixed epoch.
    pub fn next_fire_epoch_ms(&self, from_epoch_ms: u64) -> Result<u64, ScheduledTaskError> {
        self.next_fire_inner(from_epoch_ms).map_err(Into::into)
    }

    fn next_fire_inner(&self, from_epoch_ms: u64) -> Result<u64, Error> {
        match self {
            Self::OneShotEpochMs(epoch) => {
                if *epoch == 0 {
                    return Err(invalid("one-shot epoch must be positive"));
                }
                Ok(*epoch)
            }
            Self::IntervalSecs(secs) => {
                if !(1..=MAX_INTERVAL_SECS).contains(secs) {
                    return Err(invalid("interval outside 1..=31536000 seconds"));
                }
                from_epoch_ms
                    .checked_add(
                        secs.checked_mul(1_000)
                            .ok_or_else(|| invalid("interval overflow"))?,
                    )
                    .ok_or_else(|| invalid("interval overflow"))
            }
            Self::Cron5(expr) => Cron5Spec::parse(expr)?.next_fire_ms(from_epoch_ms),
        }
    }
}

/// Action a due task executes. The registry records intent; it never spawns
/// the work itself, which keeps the scheduler air-gapped and inspectable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScheduledActionKind {
    VerifyPremise,
    MaiaIrVerify,
    EccScrubCheck,
    PolicyPostureAudit,
    ArtifactCheckpoint,
}

impl ScheduledActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifyPremise => "VerifyPremise",
            Self::MaiaIrVerify => "MaiaIrVerify",
            Self::EccScrubCheck => "EccScrubCheck",
            Self::PolicyPostureAudit => "PolicyPostureAudit",
            Self::ArtifactCheckpoint => "ArtifactCheckpoint",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "VerifyPremise" => Some(Self::VerifyPremise),
            "MaiaIrVerify" => Some(Self::MaiaIrVerify),
            "EccScrubCheck" => Some(Self::EccScrubCheck),
            "PolicyPostureAudit" => Some(Self::PolicyPostureAudit),
            "ArtifactCheckpoint" => Some(Self::ArtifactCheckpoint),
            _ => None,
        }
    }
}

/// Authenticated task projection. `entry_mac` chains the record's own history,
/// so a truncated or reordered per-task view cannot pass as current.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTaskRecord {
    pub task_id: String,
    pub label: String,
    pub action: ScheduledActionKind,
    pub trigger_spec: String,
    pub enabled: bool,
    pub max_runs: u32,
    pub run_count: u32,
    pub last_run_epoch_ms: u64,
    pub next_due_epoch_ms: u64,
    pub created_by: String,
    pub entry_mac: String,
}

fn canonical_u64(s: &str) -> Result<u64, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("expected a canonical unsigned decimal"));
    }
    s.parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == s)
        .ok_or_else(|| invalid("expected a canonical unsigned decimal"))
}

fn cron_number(s: &str) -> Result<u64, Error> {
    canonical_u64(s).map_err(|_| invalid("invalid cron number"))
}

fn cron_field(raw: &str, min: u8, max: u8) -> Result<Vec<u8>, Error> {
    if raw.is_empty() {
        return Err(invalid("empty cron field"));
    }
    let span = u64::from(max - min) + 1;
    let mut values = BTreeSet::new();
    for term in raw.split(',') {
        if term.is_empty() {
            return Err(invalid("empty cron list entry"));
        }
        if term == "*" {
            values.extend(min..=max);
        } else if let Some(step) = term.strip_prefix("*/") {
            let step = cron_number(step)?;
            if !(1..=span).contains(&step) {
                return Err(invalid("cron step outside field span"));
            }
            let mut value = u64::from(min);
            while value <= u64::from(max) {
                values.insert(value as u8);
                value += step;
            }
        } else {
            let value = cron_number(term)?;
            if value < u64::from(min) || value > u64::from(max) {
                return Err(invalid("cron value outside field range"));
            }
            values.insert(value as u8);
        }
    }
    Ok(values.into_iter().collect())
}

/// Validated five-field cron expression with sorted membership sets.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cron5Spec {
    minutes: Vec<u8>,
    hours: Vec<u8>,
    days: Vec<u8>,
    months: Vec<u8>,
    weekdays: Vec<u8>,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl Cron5Spec {
    fn parse(expr: &str) -> Result<Self, Error> {
        let fields = expr.split_whitespace().collect::<Vec<_>>();
        let [minutes, hours, days, months, weekdays] = fields.as_slice() else {
            return Err(invalid("cron expression needs exactly five fields"));
        };
        Ok(Self {
            minutes: cron_field(minutes, 0, 59)?,
            hours: cron_field(hours, 0, 23)?,
            days: cron_field(days, 1, 31)?,
            months: cron_field(months, 1, 12)?,
            weekdays: cron_field(weekdays, 0, 6)?,
            dom_wildcard: days.starts_with('*'),
            dow_wildcard: weekdays.starts_with('*'),
        })
    }

    fn day_matches(&self, day_of_month: u8, weekday: u8) -> bool {
        let dom = self.days.binary_search(&day_of_month).is_ok();
        let dow = self.weekdays.binary_search(&weekday).is_ok();
        // Vixie-cron semantics: OR only when both day fields are restricted (non-wildcard syntax).
        if self.dom_wildcard || self.dow_wildcard {
            dom && dow
        } else {
            dom || dow
        }
    }

    fn next_fire_ms(&self, from_ms: u64) -> Result<u64, Error> {
        // Strictly after the supplied instant, aligned to the next minute.
        let start_minute = from_ms
            .checked_div(MINUTE_MS)
            .and_then(|minute| minute.checked_add(1))
            .ok_or_else(|| invalid("schedule out of range"))?;
        let mut day = i64::try_from(start_minute / MINUTES_PER_DAY)
            .map_err(|_| invalid("schedule out of range"))?;
        let mut minute_of_day = (start_minute % MINUTES_PER_DAY) as u32;
        for _ in 0..MAX_SEARCH_DAYS {
            let (_, month, day_of_month) = civil_from_days(day);
            let weekday = weekday_from_days(day);
            if self.months.binary_search(&(month as u8)).is_ok()
                && self.day_matches(day_of_month as u8, weekday)
            {
                while minute_of_day < MINUTES_PER_DAY as u32 {
                    let hour = (minute_of_day / 60) as u8;
                    let minute = (minute_of_day % 60) as u8;
                    if self.hours.binary_search(&hour).is_ok()
                        && self.minutes.binary_search(&minute).is_ok()
                    {
                        let total = u64::try_from(day)
                            .ok()
                            .and_then(|d| d.checked_mul(MINUTES_PER_DAY))
                            .and_then(|d| d.checked_add(u64::from(minute_of_day)))
                            .and_then(|minutes| minutes.checked_mul(MINUTE_MS))
                            .ok_or_else(|| invalid("schedule out of range"))?;
                        return Ok(total);
                    }
                    minute_of_day += 1;
                }
            }
            day += 1;
            minute_of_day = 0;
        }
        Err(invalid("cron expression never fires within the horizon"))
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian civil date (Howard Hinnant's
/// exact integer algorithm; no floating point and no timezone database).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn weekday_from_days(days: i64) -> u8 {
    // 1970-01-01 was a Thursday; Sunday = 0.
    ((days % 7 + 7) % 7 + 4).rem_euclid(7) as u8
}

fn operator(broker: &RbacBroker, token: Option<&str>) -> Result<VerifiedActor, Error> {
    broker
        .resolve_verified_actor(token)
        .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
        .ok_or_else(|| blocked("verified Tier 3 HumanOperator required"))
}

fn seal(
    signer: &Signer,
    seq: u64,
    previous: &str,
    record: &ScheduledTaskRecord,
    epoch_ms: u64,
) -> String {
    let seq = seq.to_be_bytes();
    let enabled = record.enabled.to_string();
    let max_runs = record.max_runs.to_string();
    let run_count = record.run_count.to_string();
    let last_run = record.last_run_epoch_ms.to_string();
    let next_due = record.next_due_epoch_ms.to_string();
    let epoch_ms = epoch_ms.to_string();
    signer.mac(
        b"wright-scheduled-task-v1",
        &[
            &seq,
            previous.as_bytes(),
            record.task_id.as_bytes(),
            record.label.as_bytes(),
            record.action.as_str().as_bytes(),
            record.trigger_spec.as_bytes(),
            enabled.as_bytes(),
            max_runs.as_bytes(),
            run_count.as_bytes(),
            last_run.as_bytes(),
            next_due.as_bytes(),
            record.created_by.as_bytes(),
            epoch_ms.as_bytes(),
        ],
    )
}

/// Replayed registry. The reducer is the single validator for both live
/// mutation and audit replay, so an accepted write is exactly a replayable one.
#[derive(Default)]
struct Registry {
    tasks: BTreeMap<String, ScheduledTaskRecord>,
}

impl Stream for Registry {
    const NAME: &'static str = "scheduled_tasks";
    const LIMIT: u64 = 16_384;

    fn apply(
        &mut self,
        signer: &Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        match (kind, fields) {
            (
                "upsert",
                [
                    task_id,
                    label,
                    action,
                    trigger_spec,
                    enabled,
                    max_runs,
                    actor,
                    ts,
                ],
            ) => {
                if !id(task_id) || !text(label, MAX_LABEL) || !text(actor, MAX_ACTOR) {
                    return Err(invalid("invalid scheduled task fields"));
                }
                let action = ScheduledActionKind::parse(action)
                    .ok_or_else(|| invalid("unknown scheduled action"))?;
                let trigger = ScheduleTrigger::parse_inner(trigger_spec)?;
                let enabled = flag(enabled)?;
                let max_runs =
                    u32::try_from(number(max_runs)?).map_err(|_| invalid("invalid max_runs"))?;
                if !(1..=MAX_RUNS).contains(&max_runs) {
                    return Err(invalid("max_runs outside 1..=1000000"));
                }
                if matches!(&trigger, ScheduleTrigger::OneShotEpochMs(_)) && max_runs != 1 {
                    return Err(invalid("one-shot tasks require max_runs = 1"));
                }
                let epoch_ms = number(ts)?;
                let previous = self.tasks.get(*task_id).cloned();
                if previous.is_none() && self.tasks.len() >= MAX_TASKS {
                    return Err(Error::new("LIMIT_EXCEEDED", "scheduled task registry full"));
                }
                let run_count = previous.as_ref().map_or(0, |p| p.run_count);
                if enabled && run_count >= max_runs {
                    return Err(blocked("scheduled task already exhausted"));
                }
                let last_run_epoch_ms = previous.as_ref().map_or(0, |p| p.last_run_epoch_ms);
                if epoch_ms < last_run_epoch_ms {
                    return Err(invalid("scheduled task time regressed"));
                }
                // Re-anchor when the trigger changes or a disabled task is
                // re-enabled; a label edit must not silently postpone a live
                // interval or a cron fire.
                let next_due_epoch_ms = match &previous {
                    Some(p) if p.trigger_spec == *trigger_spec && (p.enabled || !enabled) => {
                        p.next_due_epoch_ms
                    }
                    _ => trigger.next_fire_inner(epoch_ms)?,
                };
                let created_by = previous
                    .as_ref()
                    .map_or_else(|| (*actor).to_owned(), |p| p.created_by.clone());
                let mut record = ScheduledTaskRecord {
                    task_id: (*task_id).into(),
                    label: (*label).into(),
                    action,
                    trigger_spec: (*trigger_spec).into(),
                    enabled,
                    max_runs,
                    run_count,
                    last_run_epoch_ms,
                    next_due_epoch_ms,
                    created_by,
                    entry_mac: String::new(),
                };
                record.entry_mac = seal(
                    signer,
                    seq,
                    previous.as_ref().map_or("", |p| p.entry_mac.as_str()),
                    &record,
                    epoch_ms,
                );
                self.tasks.insert(record.task_id.clone(), record);
            }
            ("enable", [task_id, enabled, actor, ts]) => {
                if !id(task_id) || !text(actor, MAX_ACTOR) {
                    return Err(invalid("invalid scheduled task fields"));
                }
                let enabled = flag(enabled)?;
                let epoch_ms = number(ts)?;
                let previous = self
                    .tasks
                    .get(*task_id)
                    .cloned()
                    .ok_or_else(|| Error::new("NOT_FOUND", "unknown scheduled task"))?;
                if epoch_ms < previous.last_run_epoch_ms {
                    return Err(invalid("scheduled task time regressed"));
                }
                if enabled && previous.run_count >= previous.max_runs {
                    return Err(blocked("scheduled task already exhausted"));
                }
                let trigger = ScheduleTrigger::parse_inner(&previous.trigger_spec)?;
                let mut record = previous.clone();
                record.enabled = enabled;
                // Re-anchor only on disabled -> enabled transition so repeated
                // enabled=true calls are idempotent and never silently postpone a task.
                record.next_due_epoch_ms = if enabled && !previous.enabled {
                    trigger.next_fire_inner(epoch_ms)?
                } else {
                    previous.next_due_epoch_ms
                };
                record.entry_mac = seal(signer, seq, &previous.entry_mac, &record, epoch_ms);
                self.tasks.insert(record.task_id.clone(), record);
            }
            ("run", [task_id, ts]) => {
                if !id(task_id) {
                    return Err(invalid("invalid scheduled task ID"));
                }
                let epoch_ms = number(ts)?;
                if epoch_ms == 0 {
                    return Err(invalid("invalid run epoch"));
                }
                let previous = self
                    .tasks
                    .get(*task_id)
                    .cloned()
                    .ok_or_else(|| Error::new("NOT_FOUND", "unknown scheduled task"))?;
                if !previous.enabled {
                    return Err(blocked("scheduled task is disabled"));
                }
                if previous.run_count >= previous.max_runs {
                    return Err(blocked("scheduled task exhausted"));
                }
                if epoch_ms < previous.next_due_epoch_ms {
                    return Err(blocked("scheduled task is not due"));
                }
                if epoch_ms < previous.last_run_epoch_ms {
                    return Err(invalid("scheduled task time regressed"));
                }
                let trigger = ScheduleTrigger::parse_inner(&previous.trigger_spec)?;
                let one_shot = matches!(&trigger, ScheduleTrigger::OneShotEpochMs(_));
                let mut record = previous.clone();
                record.run_count += 1;
                record.last_run_epoch_ms = epoch_ms;
                record.next_due_epoch_ms = if one_shot {
                    0
                } else {
                    trigger.next_fire_inner(epoch_ms)?
                };
                if record.run_count >= record.max_runs || one_shot {
                    record.enabled = false;
                }
                record.entry_mac = seal(signer, seq, &previous.entry_mac, &record, epoch_ms);
                self.tasks.insert(record.task_id.clone(), record);
            }
            _ => return Err(invalid("unknown scheduled task event")),
        }
        Ok(())
    }
}

/// Explicitly provision the sealed scheduled-task journal store in
/// `<root>/.wright`. Runtime reads and writes never create this store
/// implicitly.
pub fn initialize_scheduled_tasks_store(root: &Path) -> Result<(), ScheduledTaskError> {
    crate::maia_ir::sealed::provision_journal_named(root, Registry::NAME)
        .map_err(ScheduledTaskError::from)
}

/// Air-gapped deterministic scheduler facade. It owns no threads and no clock;
/// every method either reads the authenticated journal or appends one event.
#[derive(Default)]
pub struct ScheduledTaskManager;

impl ScheduledTaskManager {
    pub fn new() -> Self {
        Self
    }

    /// Create or update a task. Only a live Tier 3 `HumanOperator` session may
    /// mutate the registry; the identity is re-resolved under the write lock.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_task_with_session(
        &self,
        ws_root: &Path,
        task_id: &str,
        label: &str,
        action: ScheduledActionKind,
        trigger_spec: &str,
        enabled: bool,
        max_runs: u32,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ScheduledTaskRecord, ScheduledTaskError> {
        let actor = operator(broker, session_token)?;
        if !id(task_id) {
            return Err(invalid("invalid task ID").into());
        }
        if !text(label, MAX_LABEL) {
            return Err(invalid("invalid task label").into());
        }
        if !(1..=MAX_RUNS).contains(&max_runs) {
            return Err(invalid("max_runs outside 1..=1000000").into());
        }
        let trigger = ScheduleTrigger::parse(trigger_spec)?;
        if matches!(&trigger, ScheduleTrigger::OneShotEpochMs(_)) && max_runs != 1 {
            return Err(invalid("one-shot tasks require max_runs = 1").into());
        }
        let trigger_spec = trigger.as_spec();
        Ok(journal::update::<Registry, _>(ws_root, |edit| {
            let identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            let (mut registry, _) = edit.append(
                "upsert",
                &[
                    task_id,
                    label,
                    action.as_str(),
                    &trigger_spec,
                    &enabled.to_string(),
                    &max_runs.to_string(),
                    &identity.actor_id,
                    &now()?.to_string(),
                ],
            )?;
            registry
                .tasks
                .remove(task_id)
                .ok_or_else(|| Error::integrity("missing scheduled task"))
        })?)
    }

    /// Enable or disable an existing task. Enabling re-anchors the next fire to
    /// the authorization instant so a paused task cannot burst on resume.
    pub fn set_enabled_with_session(
        &self,
        ws_root: &Path,
        task_id: &str,
        enabled: bool,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ScheduledTaskRecord, ScheduledTaskError> {
        let actor = operator(broker, session_token)?;
        if !id(task_id) {
            return Err(invalid("invalid task ID").into());
        }
        Ok(journal::update::<Registry, _>(ws_root, |edit| {
            let identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            if !edit.state.tasks.contains_key(task_id) {
                return Err(Error::new("NOT_FOUND", "unknown scheduled task"));
            }
            let (mut registry, _) = edit.append(
                "enable",
                &[
                    task_id,
                    &enabled.to_string(),
                    &identity.actor_id,
                    &now()?.to_string(),
                ],
            )?;
            registry
                .tasks
                .remove(task_id)
                .ok_or_else(|| Error::integrity("missing scheduled task"))
        })?)
    }

    /// Record one due execution using the trusted kernel wall clock. Requires a live
    /// Tier 2+ verified session (re-resolved under the journal write lock).
    pub fn record_run_execution_with_session(
        &self,
        ws_root: &Path,
        task_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ScheduledTaskRecord, ScheduledTaskError> {
        let actor = broker
            .resolve_verified_actor(session_token)
            .filter(|a| a.tier.level() >= RdeTier::Tier2Execute.level())
            .ok_or_else(|| blocked("verified Tier 2+ scheduler session required"))?;
        if !id(task_id) {
            return Err(invalid("invalid task ID").into());
        }
        Ok(journal::update::<Registry, _>(ws_root, |edit| {
            let _identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.tier.level() >= RdeTier::Tier2Execute.level() && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 2+ scheduler session required"))?;
            let ts = now()?;
            let (mut registry, _) = edit.append("run", &[task_id, &ts.to_string()])?;
            registry
                .tasks
                .remove(task_id)
                .ok_or_else(|| Error::integrity("missing scheduled task"))
        })?)
    }

    /// Deterministic replay execution at an explicit epoch (test-only so production
    /// journals never accept untrusted/synthetic future clocks).
    #[cfg(test)]
    pub fn record_run_execution_at_with_session(
        &self,
        ws_root: &Path,
        task_id: &str,
        now_epoch_ms: u64,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ScheduledTaskRecord, ScheduledTaskError> {
        let actor = operator(broker, session_token)?;
        if !id(task_id) {
            return Err(invalid("invalid task ID").into());
        }
        if now_epoch_ms == 0 {
            return Err(invalid("invalid run epoch").into());
        }
        Ok(journal::update::<Registry, _>(ws_root, |edit| {
            let _identity = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            let (mut registry, _) = edit.append("run", &[task_id, &now_epoch_ms.to_string()])?;
            registry
                .tasks
                .remove(task_id)
                .ok_or_else(|| Error::integrity("missing scheduled task"))
        })?)
    }

    /// All tasks ordered by ID plus the authenticated journal anchor.
    pub fn list_tasks(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<ScheduledTaskRecord>, String), ScheduledTaskError> {
        let (registry, anchor) = journal::read::<Registry>(ws_root)?;
        Ok((registry.tasks.into_values().collect(), anchor))
    }

    /// Enabled, non-exhausted tasks whose next due instant has arrived,
    /// ordered by due time and then task ID. Pure evaluation: no side effects.
    pub fn due_tasks(
        &self,
        ws_root: &Path,
        now_epoch_ms: u64,
    ) -> Result<Vec<ScheduledTaskRecord>, ScheduledTaskError> {
        let (registry, _) = journal::read::<Registry>(ws_root)?;
        let mut due = registry
            .tasks
            .into_values()
            .filter(|task| {
                task.enabled
                    && task.run_count < task.max_runs
                    && task.next_due_epoch_ms <= now_epoch_ms
            })
            .collect::<Vec<_>>();
        due.sort_by(|a, b| {
            (a.next_due_epoch_ms, a.task_id.as_str())
                .cmp(&(b.next_due_epoch_ms, b.task_id.as_str()))
        });
        Ok(due)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::fs;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
        let year = if month <= 2 { year - 1 } else { year };
        let era = if year >= 0 { year } else { year - 399 } / 400;
        let yoe = year - era * 400;
        let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
        let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    #[test]
    fn cron5_validation_and_next_fire_are_deterministic() -> Test {
        let quarter = ScheduleTrigger::parse("cron:*/15 * * * *")?;
        assert_eq!(quarter.next_fire_epoch_ms(0)?, 900_000);
        assert_eq!(
            quarter.next_fire_epoch_ms(0)?,
            quarter.next_fire_epoch_ms(0)?
        );
        let monday = ScheduleTrigger::parse("cron:0 9 * * 1")?;
        assert_eq!(monday.next_fire_epoch_ms(0)?, 378_000_000);
        let leap = ScheduleTrigger::parse("cron:0 0 29 2 *")?;
        let march_2024 = u64::try_from(days_from_civil(2024, 3, 1))? * 86_400_000;
        let leap_2028 = u64::try_from(days_from_civil(2028, 2, 29))? * 86_400_000;
        assert_eq!(leap.next_fire_epoch_ms(march_2024)?, leap_2028);
        let list = ScheduleTrigger::parse("cron:0,30 */2 * * *")?;
        assert_eq!(list.next_fire_epoch_ms(0)?, 1_800_000);
        assert_eq!(
            ScheduleTrigger::parse("cron:0  0 * * *")?.as_spec(),
            "cron:0 0 * * *"
        );
        for bad in [
            "cron:60 * * * *",
            "cron:* 24 * * *",
            "cron:* * 0 * *",
            "cron:* * * 13 *",
            "cron:* * * * 7",
            "cron:*/0 * * * *",
            "cron:1,,2 * * * *",
            "cron:a * * * *",
            "cron:1 2 3 4",
            "cron:0 0 31 2 *",
        ] {
            assert_eq!(
                ScheduleTrigger::parse(bad).unwrap_err().code,
                "INVALID_ARGUMENT",
                "{bad}"
            );
        }
        for kind in [
            ScheduledActionKind::VerifyPremise,
            ScheduledActionKind::MaiaIrVerify,
            ScheduledActionKind::EccScrubCheck,
            ScheduledActionKind::PolicyPostureAudit,
            ScheduledActionKind::ArtifactCheckpoint,
        ] {
            assert_eq!(ScheduledActionKind::parse(kind.as_str()), Some(kind));
        }
        Ok(())
    }

    #[test]
    fn one_shot_and_interval_fire_until_max_runs_auto_disables() -> Test {
        let root = scratch();
        initialize_scheduled_tasks_store(&root)?;
        let broker = RbacBroker::new();
        let op = broker.open_session("operator", "HumanOperator", 3, "scheduler", false)?;
        let token = Some(op.session_token.as_str());
        let manager = ScheduledTaskManager::new();

        let once = manager.upsert_task_with_session(
            &root,
            "release-gate",
            "Release gate",
            ScheduledActionKind::VerifyPremise,
            "once:1000000",
            true,
            1,
            &broker,
            token,
        )?;
        assert_eq!(once.next_due_epoch_ms, 1_000_000);
        assert!(manager.due_tasks(&root, 999_999)?.is_empty());
        assert_eq!(manager.due_tasks(&root, 1_000_000)?.len(), 1);
        let fired =
            manager.record_run_execution_at_with_session(&root, "release-gate", 1_000_000, &broker, token)?;
        assert_eq!(fired.run_count, 1);
        assert!(!fired.enabled);
        assert_eq!(fired.next_due_epoch_ms, 0);
        assert!(manager.due_tasks(&root, u64::MAX)?.is_empty());
        assert_eq!(
            manager
                .record_run_execution_at_with_session(&root, "release-gate", 1_000_001, &broker, token)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        // Unauthenticated run execution must be refused fail-closed.
        assert_eq!(
            manager
                .record_run_execution_with_session(&root, "release-gate", &broker, None)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );

        let scrub = manager.upsert_task_with_session(
            &root,
            "ecc-scrub",
            "ECC scrub",
            ScheduledActionKind::EccScrubCheck,
            "every:60",
            true,
            2,
            &broker,
            token,
        )?;
        let due = scrub.next_due_epoch_ms;
        // Repeated enabled=true must be idempotent and NOT postpone next_due_epoch_ms.
        let idempotent = manager.set_enabled_with_session(&root, "ecc-scrub", true, &broker, token)?;
        assert_eq!(idempotent.next_due_epoch_ms, due);
        // Metadata edit before advancing future synthetic clock preserves run_count and creator.
        let extended = manager.upsert_task_with_session(
            &root,
            "ecc-scrub",
            "ECC scrub v2",
            ScheduledActionKind::EccScrubCheck,
            "every:60",
            true,
            2,
            &broker,
            token,
        )?;
        assert_eq!(extended.run_count, 0);
        assert_eq!(extended.created_by, "operator");
        assert_eq!(
            manager
                .record_run_execution_at_with_session(&root, "ecc-scrub", due - 1, &broker, token)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        let first =
            manager.record_run_execution_at_with_session(&root, "ecc-scrub", due, &broker, token)?;
        assert!(first.enabled && first.run_count == 1);
        assert_eq!(first.next_due_epoch_ms, due + 60_000);
        let second = manager.record_run_execution_at_with_session(
            &root,
            "ecc-scrub",
            due + 60_000,
            &broker,
            token,
        )?;
        assert!(!second.enabled && second.run_count == 2);
        assert!(manager.due_tasks(&root, u64::MAX)?.is_empty());

        let (tasks, anchor) = manager.list_tasks(&root)?;
        assert_eq!(
            tasks
                .iter()
                .map(|task| task.task_id.as_str())
                .collect::<Vec<_>>(),
            ["ecc-scrub", "release-gate"]
        );
        assert_eq!(anchor, manager.list_tasks(&root)?.1);
        Ok(())
    }

    #[test]
    fn non_human_or_low_tier_sessions_are_policy_blocked() -> Test {
        let root = scratch();
        initialize_scheduled_tasks_store(&root)?;
        let broker = RbacBroker::new();
        let manager = ScheduledTaskManager::new();
        let upsert = |token: Option<&str>| {
            manager.upsert_task_with_session(
                &root,
                "audit",
                "Posture audit",
                ScheduledActionKind::PolicyPostureAudit,
                "every:300",
                true,
                5,
                &broker,
                token,
            )
        };
        assert_eq!(upsert(None).unwrap_err().code, "POLICY_BLOCKED");
        for (role, tier) in [("VerifierNode", 2), ("HumanOperator", 2)] {
            let session = broker.open_session("actor", role, tier, "test", false)?;
            assert_eq!(
                upsert(Some(&session.session_token)).unwrap_err().code,
                "POLICY_BLOCKED"
            );
        }
        let op = broker.open_session("operator", "HumanOperator", 3, "scheduler", false)?;
        upsert(Some(&op.session_token))?;
        assert_eq!(
            manager
                .set_enabled_with_session(&root, "audit", false, &broker, None)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert!(broker.revoke_session(&op.session_id).0);
        assert_eq!(
            manager
                .set_enabled_with_session(&root, "audit", false, &broker, Some(&op.session_token))
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        Ok(())
    }

    #[test]
    fn tampered_database_or_orphan_anchor_fails_closed() -> Test {
        let broker = RbacBroker::new();
        let op = broker.open_session("operator", "HumanOperator", 3, "scheduler", false)?;
        let token = Some(op.session_token.as_str());
        let manager = ScheduledTaskManager::new();

        let root = scratch();
        initialize_scheduled_tasks_store(&root)?;
        manager.upsert_task_with_session(
            &root,
            "audit",
            "Posture audit",
            ScheduledActionKind::PolicyPostureAudit,
            "every:300",
            true,
            5,
            &broker,
            token,
        )?;
        let db = rusqlite::Connection::open(root.join(".wright/scheduled_tasks.db"))?;
        assert_eq!(db.execute("UPDATE events SET entry_mac='bad'", [])?, 1);
        assert_eq!(
            manager.list_tasks(&root).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager.due_tasks(&root, u64::MAX).unwrap_err().code,
            "INTEGRITY_ERROR"
        );

        let orphan = scratch();
        initialize_scheduled_tasks_store(&orphan)?;
        manager.upsert_task_with_session(
            &orphan,
            "audit",
            "Posture audit",
            ScheduledActionKind::PolicyPostureAudit,
            "every:300",
            true,
            5,
            &broker,
            token,
        )?;
        fs::rename(
            orphan.join(".wright/scheduled_tasks.db"),
            orphan.join("detached.db"),
        )?;
        assert_eq!(
            manager.list_tasks(&orphan).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .record_run_execution_at_with_session(&orphan, "audit", 1, &broker, token)
                .unwrap_err()
                .code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }

    #[test]
    fn due_tasks_orders_earliest_due_then_id_and_excludes_disabled() -> Test {
        let root = scratch();
        initialize_scheduled_tasks_store(&root)?;
        let broker = RbacBroker::new();
        let op = broker.open_session("operator", "HumanOperator", 3, "scheduler", false)?;
        let token = Some(op.session_token.as_str());
        let manager = ScheduledTaskManager::new();
        let upsert = |id: &str, spec: &str, enabled: bool| -> Result<u64, ScheduledTaskError> {
            manager
                .upsert_task_with_session(
                    &root,
                    id,
                    id,
                    ScheduledActionKind::VerifyPremise,
                    spec,
                    enabled,
                    1,
                    &broker,
                    token,
                )
                .map(|task| task.next_due_epoch_ms)
        };

        assert_eq!(upsert("zeta", "once:2000000", true)?, 2_000_000);
        assert_eq!(upsert("alpha", "once:2000000", true)?, 2_000_000);
        assert_eq!(upsert("mid", "once:1500000", true)?, 1_500_000);
        assert_eq!(upsert("off", "once:1000000", false)?, 1_000_000);
        assert_eq!(upsert("late", "once:5000000", true)?, 5_000_000);

        let ids = |at: u64| -> Vec<String> {
            manager
                .due_tasks(&root, at)
                .unwrap()
                .into_iter()
                .map(|task| task.task_id)
                .collect()
        };

        assert_eq!(ids(999_999), Vec::<String>::new());
        // Inclusive due boundary.
        assert_eq!(ids(1_500_000), ["mid"]);
        // Equal due epochs break ties by task ID, not insertion order (zeta was created first).
        assert_eq!(ids(2_000_000), ["mid", "alpha", "zeta"]);
        // The disabled task stays excluded no matter how far the clock advances.
        assert_eq!(ids(4_999_999), ["mid", "alpha", "zeta"]);
        assert_eq!(ids(5_000_000), ["mid", "alpha", "zeta", "late"]);
        // Selection is deterministic across repeated evaluations.
        assert_eq!(ids(2_000_000), ids(2_000_000));
        // A fired one-shot leaves the due set.
        manager.record_run_execution_at_with_session(&root, "mid", 1_500_000, &broker, token)?;
        assert_eq!(ids(u64::MAX), ["alpha", "zeta", "late"]);
        Ok(())
    }
}
