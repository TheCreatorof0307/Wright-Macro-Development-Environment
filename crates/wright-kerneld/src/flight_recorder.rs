//! M26 deterministic execution journal, checkpointing and standby recovery.
//!
//! Replay reconstructs the ordered bundle of stage receipts, not the programs
//! themselves. Wall clock, workspace, PID and run label are audit metadata, so
//! the same computation can be compared on another standby.

use crate::maia_ir::{
    MaiaError as Error,
    sealed::{self, Signer},
};
use crate::vcs::blake3_hex;
use journal::{Stream, blocked, digest, id, invalid, now, number};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

journal::engine_error!(FlightRecorderError);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightEvent {
    pub seq: u64,
    pub run_id: String,
    pub stage: String,
    pub actor_id: String,
    pub input_blake3: String,
    pub output_blake3: String,
    pub exit_code: i32,
    pub epoch_ms: u64,
    pub prev_chain_mac: String,
    pub entry_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightReplayReport {
    pub run_id: String,
    pub events_replayed: usize,
    pub chain_valid: bool,
    pub reproduced_bundle_blake3: String,
    pub expected_bundle_blake3: Option<String>,
    /// True only when a supplied independent reference matched.
    pub bit_exact_match: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointFailoverRecord {
    pub checkpoint_id: String,
    pub run_id: String,
    pub active_stage: String,
    pub pending_tasks: Vec<String>,
    pub owner_pid: u32,
    pub state: String,
    pub epoch_ms: u64,
    pub checkpoint_mac: String,
}

#[derive(Default)]
struct Run {
    last: Option<FlightEvent>,
    bundle: String,
    checkpoint: Option<CheckpointFailoverRecord>,
}

impl Run {
    fn head(&self) -> &str {
        self.last
            .as_ref()
            .map_or("", |event| event.entry_mac.as_str())
    }

    fn record(&mut self, signer: &Signer, fields: &[&str]) -> Result<(), Error> {
        let &[run, stage, actor, input, output, code, time] = fields else {
            return Err(invalid("invalid event fields"));
        };
        if !id(run) || !id(stage) || !id(actor) || !digest(input) || !digest(output) {
            return Err(invalid("expected run, stage, actor and two BLAKE3 digests"));
        }
        let exit_code: i32 = code.parse().map_err(|_| invalid("invalid exit code"))?;
        let epoch_ms = number(time)?;
        let seq = self.last.as_ref().map_or(1, |event| event.seq + 1);
        let receipt = sealed::frame(&[
            &seq.to_be_bytes(),
            stage.as_bytes(),
            actor.as_bytes(),
            input.as_bytes(),
            output.as_bytes(),
            &exit_code.to_be_bytes(),
        ]);
        let prev_chain_mac = self.head().to_owned();
        let entry_mac = signer.mac(
            b"wright-flight-event-v1",
            &[
                run.as_bytes(),
                prev_chain_mac.as_bytes(),
                &receipt,
                &epoch_ms.to_be_bytes(),
            ],
        );
        self.bundle = blake3_hex(&sealed::frame(&[
            b"wright-flight-bundle-v1",
            self.bundle.as_bytes(),
            &receipt,
        ]));
        self.last = Some(FlightEvent {
            seq,
            run_id: run.into(),
            stage: stage.into(),
            actor_id: actor.into(),
            input_blake3: input.into(),
            output_blake3: output.into(),
            exit_code,
            epoch_ms,
            prev_chain_mac,
            entry_mac,
        });
        // A later stage has committed. Replaying the former pending set would
        // duplicate work, even if the old owner subsequently dies.
        self.checkpoint = None;
        Ok(())
    }
}

impl CheckpointFailoverRecord {
    fn seal(&mut self, signer: &Signer, head: &str, previous: &str) {
        let tasks = sealed::frame(
            &self
                .pending_tasks
                .iter()
                .map(|s| s.as_bytes())
                .collect::<Vec<_>>(),
        );
        self.checkpoint_mac = signer.mac(
            b"wright-flight-checkpoint-v1",
            &[
                self.checkpoint_id.as_bytes(),
                self.run_id.as_bytes(),
                head.as_bytes(),
                self.active_stage.as_bytes(),
                &tasks,
                &self.owner_pid.to_be_bytes(),
                self.state.as_bytes(),
                &self.epoch_ms.to_be_bytes(),
                previous.as_bytes(),
            ],
        );
    }
}

#[derive(Default)]
struct Recorder {
    runs: BTreeMap<String, Run>,
    checkpoint_runs: BTreeMap<String, String>,
}

fn pid(s: &str) -> Result<u32, Error> {
    let n = number(s)?;
    if !(1..=i32::MAX as u64).contains(&n) {
        return Err(invalid("invalid owner PID"));
    }
    Ok(n as u32)
}

impl Recorder {
    fn current(&self, key: &str) -> Result<&CheckpointFailoverRecord, Error> {
        let run = self
            .checkpoint_runs
            .get(key)
            .ok_or_else(|| Error::new("NOT_FOUND", "unknown checkpoint"))?;
        self.runs
            .get(run)
            .and_then(|r| r.checkpoint.as_ref())
            .filter(|cp| cp.checkpoint_id == key)
            .ok_or_else(|| blocked("checkpoint superseded by a newer stage or checkpoint"))
    }
}

impl Stream for Recorder {
    const NAME: &'static str = "flight_recorder";
    const LIMIT: u64 = 16_384;

    fn apply(&mut self, signer: &Signer, _: u64, kind: &str, fields: &[&str]) -> Result<(), Error> {
        match (kind, fields) {
            ("event", [run, ..]) if id(run) => self
                .runs
                .entry((*run).into())
                .or_default()
                .record(signer, fields),
            ("save", [key, run, stage, owner, time, tasks @ ..]) => {
                if !id(key)
                    || !id(run)
                    || !id(stage)
                    || tasks.len() > 256
                    || tasks.iter().any(|task| !id(task))
                    || tasks.iter().collect::<BTreeSet<_>>().len() != tasks.len()
                {
                    return Err(invalid("invalid checkpoint or duplicate pending task"));
                }
                if self.checkpoint_runs.contains_key(*key) {
                    return Err(blocked("checkpoint ID already used"));
                }
                let state = self.runs.entry((*run).into()).or_default();
                let owner_pid = pid(owner)?;
                if state
                    .checkpoint
                    .as_ref()
                    .is_some_and(|cp| cp.owner_pid != owner_pid)
                {
                    return Err(blocked("use failover to change the active owner"));
                }
                let mut cp = CheckpointFailoverRecord {
                    checkpoint_id: (*key).into(),
                    run_id: (*run).into(),
                    active_stage: (*stage).into(),
                    pending_tasks: tasks.iter().map(|s| (*s).to_owned()).collect(),
                    owner_pid,
                    state: "SAVED".into(),
                    epoch_ms: number(time)?,
                    checkpoint_mac: String::new(),
                };
                cp.seal(signer, state.head(), "");
                state.checkpoint = Some(cp);
                self.checkpoint_runs.insert((*key).into(), (*run).into());
                Ok(())
            }
            ("resume", [key, owner, time]) => {
                let mut cp = self.current(key)?.clone();
                let owner_pid = pid(owner)?;
                if cp.state != "SAVED" || cp.owner_pid == owner_pid {
                    return Err(blocked("checkpoint already claimed or unchanged owner"));
                }
                let run = self
                    .runs
                    .get_mut(&cp.run_id)
                    .ok_or_else(|| Error::integrity("orphan checkpoint"))?;
                let previous = std::mem::take(&mut cp.checkpoint_mac);
                cp.owner_pid = owner_pid;
                cp.state = "RESUMED".into();
                cp.epoch_ms = number(time)?;
                cp.seal(signer, run.head(), &previous);
                run.checkpoint = Some(cp);
                Ok(())
            }
            _ => Err(invalid("unknown flight event")),
        }
    }
}

#[derive(Default)]
pub struct FlightRecorderManager;

impl FlightRecorderManager {
    pub fn new() -> Self {
        Self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        ws_root: &Path,
        run_id: &str,
        stage: &str,
        actor_id: &str,
        input_blake3: &str,
        output_blake3: &str,
        exit_code: i32,
    ) -> Result<FlightEvent, FlightRecorderError> {
        Ok(journal::update::<Recorder, _>(ws_root, |edit| {
            let (mut recorder, _) = edit.append(
                "event",
                &[
                    run_id,
                    stage,
                    actor_id,
                    input_blake3,
                    output_blake3,
                    &exit_code.to_string(),
                    &now()?.to_string(),
                ],
            )?;
            recorder
                .runs
                .remove(run_id)
                .and_then(|r| r.last)
                .ok_or_else(|| Error::integrity("event not recorded"))
        })?)
    }

    pub fn replay_run(
        &self,
        ws_root: &Path,
        run_id: &str,
        expected_bundle_blake3: Option<&str>,
    ) -> Result<FlightReplayReport, FlightRecorderError> {
        if !id(run_id) || expected_bundle_blake3.is_some_and(|d| !digest(d)) {
            return Err(invalid("invalid run or reference digest").into());
        }
        let (mut recorder, _) = journal::read::<Recorder>(ws_root)?;
        let run = recorder
            .runs
            .remove(run_id)
            .ok_or_else(|| Error::new("NOT_FOUND", "unknown run"))?;
        let last = run
            .last
            .ok_or_else(|| Error::new("NOT_FOUND", "run has no recorded events"))?;
        Ok(FlightReplayReport {
            run_id: run_id.into(),
            events_replayed: last.seq as usize,
            chain_valid: true,
            bit_exact_match: expected_bundle_blake3
                .is_some_and(|d| sealed::matches_mac(d, &run.bundle)),
            expected_bundle_blake3: expected_bundle_blake3.map(str::to_owned),
            reproduced_bundle_blake3: run.bundle,
        })
    }

    pub fn save_checkpoint(
        &self,
        ws_root: &Path,
        checkpoint_id: &str,
        run_id: &str,
        active_stage: &str,
        pending_tasks: Vec<String>,
        owner_pid: u32,
    ) -> Result<CheckpointFailoverRecord, FlightRecorderError> {
        if pending_tasks.len() > 256 {
            return Err(invalid("too many pending tasks").into());
        }
        Ok(journal::update::<Recorder, _>(ws_root, |edit| {
            let owner = owner_pid.to_string();
            let time = now()?.to_string();
            let mut fields = vec![checkpoint_id, run_id, active_stage, &owner, &time];
            fields.extend(pending_tasks.iter().map(String::as_str));
            let (recorder, _) = edit.append("save", &fields)?;
            recorder.current(checkpoint_id).cloned()
        })?)
    }

    /// Serialize the liveness check with the one-shot claim. A reused live
    /// PID blocks takeover. Only the claiming supervisor can become owner.
    pub fn failover_resume(
        &self,
        ws_root: &Path,
        checkpoint_id: &str,
        new_owner_pid: u32,
    ) -> Result<CheckpointFailoverRecord, FlightRecorderError> {
        Ok(journal::update::<Recorder, _>(ws_root, |edit| {
            if !id(checkpoint_id) {
                return Err(invalid("invalid checkpoint ID"));
            }
            if new_owner_pid != std::process::id() {
                return Err(blocked("standby must claim its own PID"));
            }
            let cp = edit.state.current(checkpoint_id)?;
            if cp.state != "SAVED" || cp.owner_pid == new_owner_pid {
                return Err(blocked("checkpoint already claimed or unchanged owner"));
            }
            // Signal 0 checks existence/permission only; EPERM is *not* evidence of death.
            // SAFETY: validated positive pid_t, no signal delivered and no pointers.
            if unsafe { libc::kill(cp.owner_pid as libc::pid_t, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(blocked("active owner still live or unverifiable"));
            }
            let (recorder, _) = edit.append(
                "resume",
                &[
                    checkpoint_id,
                    &new_owner_pid.to_string(),
                    &now()?.to_string(),
                ],
            )?;
            recorder.current(checkpoint_id).cloned()
        })?)
    }

    pub fn list_runs(&self, ws_root: &Path) -> Result<(Vec<String>, String), FlightRecorderError> {
        let (recorder, anchor) = journal::read::<Recorder>(ws_root)?;
        Ok((recorder.runs.into_keys().collect(), anchor))
    }
}

/// Explicitly provision the sealed flight-recorder journal store in
/// `<workspace>/.wright`. Runtime reads and writes fail closed until this is
/// invoked during workspace initialization or an explicit recovery command.
pub fn initialize_flight_recorder_store(
    workspace_root: &Path,
) -> Result<(), FlightRecorderError> {
    sealed::provision_journal_named(workspace_root, <Recorder as Stream>::NAME)
        .map_err(FlightRecorderError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process;

    fn step(root: &Path, run: &str, stage: &str, code: i32) -> FlightEvent {
        FlightRecorderManager::new()
            .record_event(
                root,
                run,
                stage,
                "builder",
                &blake3_hex(b"input"),
                &blake3_hex(b"output"),
                code,
            )
            .expect("record stage")
    }

    #[test]
    fn interleaved_runs_reproduce_only_their_own_ordered_receipts()
    -> Result<(), FlightRecorderError> {
        let root = sealed::scratch();
        initialize_flight_recorder_store(&root).expect("provision flight recorder store");
        let m = FlightRecorderManager::new();
        let first = step(&root, "a", "compile", 0);
        let other = step(&root, "b", "compile", 0);
        let last = step(&root, "a", "test", -1);
        assert_eq!((first.seq, other.seq, last.seq), (1, 1, 2));
        assert_ne!(first.entry_mac, other.entry_mac);
        assert_eq!(last.prev_chain_mac, first.entry_mac);
        let report = m.replay_run(&root, "a", None)?;
        assert_eq!(report.events_replayed, 2);
        assert!(report.chain_valid && !report.bit_exact_match);
        let reference = Some(report.reproduced_bundle_blake3.as_str());
        assert!(!m.replay_run(&root, "b", reference)?.bit_exact_match);
        step(&root, "b", "test", -1);
        assert!(
            FlightRecorderManager::new()
                .replay_run(&root, "b", reference)?
                .bit_exact_match
        );
        step(&root, "c", "compile", 0);
        step(&root, "c", "test", 0);
        assert!(!m.replay_run(&root, "c", reference)?.bit_exact_match);
        assert_eq!(m.list_runs(&root)?.0, ["a", "b", "c"]);
        assert!(m.replay_run(&root, "missing", None).is_err());
        Ok(())
    }

    #[test]
    fn stale_or_malformed_checkpoints_never_dispatch() -> Result<(), FlightRecorderError> {
        let root = sealed::scratch();
        initialize_flight_recorder_store(&root).expect("provision flight recorder store");
        let m = FlightRecorderManager::new();
        let dead = i32::MAX as u32;
        m.save_checkpoint(&root, "first", "run", "build", vec!["test".into()], dead)?;
        let before = m.list_runs(&root)?;
        assert!(
            m.save_checkpoint(&root, "first", "run", "link", vec![], dead)
                .is_err()
        );
        assert!(
            m.save_checkpoint(
                &root,
                "bad",
                "run",
                "link",
                vec!["x".into(), "x".into()],
                dead
            )
            .is_err()
        );
        assert!(
            m.save_checkpoint(&root, "bad", "run", "link", vec!["x".into(); 257], dead)
                .is_err()
        );
        assert!(
            m.save_checkpoint(&root, "bad", "run", "link", vec![], 0)
                .is_err()
        );
        assert!(
            m.record_event(&root, "run", "stage", "actor", "bad", &"a".repeat(64), 0)
                .is_err()
        );
        assert_eq!(m.list_runs(&root)?, before);
        m.save_checkpoint(&root, "second", "run", "link", vec![], dead)?;
        assert!(m.failover_resume(&root, "first", process::id()).is_err());
        step(&root, "run", "link", 0);
        assert!(m.failover_resume(&root, "second", process::id()).is_err());
        Ok(())
    }

    #[test]
    fn failover_requires_owner_exit_and_exactly_one_standby_claim()
    -> Result<(), FlightRecorderError> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let root = sealed::scratch();
        initialize_flight_recorder_store(&root).expect("provision flight recorder store");
        let m = FlightRecorderManager::new();
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("owner");
        let tasks = vec!["check".to_owned(), "publish".to_owned()];
        let saved = m.save_checkpoint(&root, "cp", "dag", "compile", tasks.clone(), child.id())?;
        let denied = m.failover_resume(&root, "cp", process::id());
        child
            .stdin
            .take()
            .expect("owner pipe")
            .flush()
            .expect("close pipe");
        assert!(child.wait().expect("reap owner").success());
        assert_eq!(denied.expect_err("live owner").code, "POLICY_BLOCKED");
        assert!(m.failover_resume(&root, "cp", 0).is_err());
        let state_dir = crate::vcs::ensure_test_machine_anchor_key();
        let state_dir_ref = state_dir.as_path();
        let root_ref = root.as_path();
        let mut claims = std::thread::scope(|scope| {
            let claim = move || {
                let _state_guard = crate::vcs::inherit_test_state_data_dir(state_dir_ref);
                FlightRecorderManager::new().failover_resume(root_ref, "cp", process::id())
            };
            let one = scope.spawn(claim);
            let two = scope.spawn(claim);
            [
                one.join().expect("standby one"),
                two.join().expect("standby two"),
            ]
        });
        claims.sort_by_key(|v| v.is_err());
        let [winner, loser] = claims;
        let resumed = winner?;
        assert_eq!(loser.expect_err("cannot re-claim").code, "POLICY_BLOCKED");
        assert_eq!(resumed.owner_pid, process::id());
        assert_eq!(resumed.pending_tasks, tasks);
        assert_eq!(resumed.active_stage, "compile");
        assert_eq!(resumed.state, "RESUMED");
        assert_ne!(resumed.checkpoint_mac, saved.checkpoint_mac);
        assert!(
            FlightRecorderManager::new()
                .failover_resume(&root, "cp", process::id())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn journal_rejects_interior_edits_tail_loss_and_missing_database()
    -> Result<(), FlightRecorderError> {
        for mutation in [
            "UPDATE events SET fields=x'00' WHERE seq=1",
            "DELETE FROM events WHERE seq=2",
        ] {
            let root = sealed::scratch();
            initialize_flight_recorder_store(&root).expect("provision flight recorder store");
            step(&root, "run", "compile", 0);
            step(&root, "run", "test", 0);
            let db = Connection::open(root.join(".wright/flight_recorder.db")).expect("test DB");
            assert_eq!(db.execute(mutation, []).expect("mutate journal"), 1);
            drop(db);
            let m = FlightRecorderManager::new();
            assert_eq!(
                m.replay_run(&root, "run", None).expect_err("tamper").code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                m.save_checkpoint(&root, "cp", "run", "link", vec![], 1)
                    .expect_err("cannot launder tampering")
                    .code,
                "INTEGRITY_ERROR"
            );
        }
        let root = sealed::scratch();
        initialize_flight_recorder_store(&root).expect("provision flight recorder store");
        step(&root, "run", "compile", 0);
        let dir = root.join(".wright");
        for suffix in ["db", "lock", "anchor"] {
            let file = dir.join(format!("flight_recorder.{suffix}"));
            assert_eq!(
                fs::metadata(file)
                    .expect("private file")
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600
            );
        }
        let path = dir.join("flight_recorder.db");
        fs::rename(&path, dir.join("saved.db")).expect("simulate loss");
        let m = FlightRecorderManager::new();
        assert_eq!(
            m.list_runs(&root).expect_err("orphan anchor").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            m.save_checkpoint(&root, "cp", "run", "test", vec![], 1)
                .expect_err("cannot initialize")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!path.exists());
        symlink("saved.db", path).expect("redirect");
        assert_eq!(
            m.list_runs(&root).expect_err("no symlinks").code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }
}

/// Each engine has a separate sealed database, lock and MAC namespace. Rebuild
/// state by reducing the exact authenticated log, never from an unsigned cache.
pub(crate) mod journal {
    use crate::maia_ir::{
        MaiaError as Error,
        sealed::{self, Signer, Snapshot},
    };
    use rusqlite::{Connection, params};
    use std::cell::Cell;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    const MAX_FIELDS: usize = 264;
    const MAX_BYTES: usize = 6144;

    macro_rules! engine_error {
        ($name:ident) => {
            #[derive(Clone, Debug, PartialEq, Eq)]
            pub struct $name {
                pub code: &'static str,
                pub message: String,
            }
            impl std::fmt::Display for $name {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "{}: {}", self.code, self.message)
                }
            }
            impl std::error::Error for $name {}
            impl From<$crate::maia_ir::MaiaError> for $name {
                fn from(e: $crate::maia_ir::MaiaError) -> Self {
                    Self {
                        code: e.code,
                        message: e.message,
                    }
                }
            }
        };
    }
    pub(crate) use engine_error;

    pub(crate) fn now() -> Result<u64, Error> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .ok_or_else(|| Error::new("CLOCK_ERROR", "invalid epoch"))
    }

    pub(crate) fn id(s: &str) -> bool {
        (1..=128).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    }

    pub(crate) fn text(s: &str, limit: usize) -> bool {
        !s.is_empty() && s.len() <= limit && s.trim() == s && !s.chars().any(char::is_control)
    }

    pub(crate) fn digest(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    pub(crate) fn blocked(message: &'static str) -> Error {
        Error::new("POLICY_BLOCKED", message)
    }

    pub(crate) fn invalid(message: &'static str) -> Error {
        Error::new("INVALID_ARGUMENT", message)
    }

    pub(crate) fn number(s: &str) -> Result<u64, Error> {
        s.parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == s)
            .ok_or_else(|| invalid("invalid journal counter"))
    }

    pub(crate) fn flag(s: &str) -> Result<bool, Error> {
        s.parse().map_err(|_| invalid("invalid flag"))
    }

    pub(crate) trait Stream: Default {
        const NAME: &'static str;
        const LIMIT: u64;
        fn apply(
            &mut self,
            signer: &Signer,
            seq: u64,
            kind: &str,
            fields: &[&str],
        ) -> Result<(), Error>;
    }

    #[derive(Default)]
    struct Journal<S> {
        state: Cell<S>,
        seq: u64,
        head: String,
    }

    pub(crate) fn read<S: Stream>(root: &Path) -> Result<(S, String), Error> {
        let (log, anchor) = sealed::read::<Journal<S>>(root)?;
        Ok((log.state.into_inner(), anchor))
    }

    /// `sealed` has already checked the old anchor and will reload the whole
    /// post-image before COMMIT. Move the reducer out once instead of copying
    /// potentially thousands of authenticated records for a single mutation.
    pub(crate) fn update<S: Stream, T>(
        root: &Path,
        edit: impl FnOnce(Edit<'_, S>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        sealed::update::<Journal<S>, _>(root, |db, signer, log| {
            edit(Edit {
                db,
                signer,
                log,
                state: log.state.take(),
            })
        })
    }

    pub(crate) struct Edit<'a, S> {
        db: &'a Connection,
        log: &'a Journal<S>,
        pub signer: &'a Signer,
        pub state: S,
    }

    fn unpack(mut bytes: &[u8]) -> Result<Vec<&str>, Error> {
        let fault = || Error::integrity("invalid journal frame");
        if bytes.len() > MAX_BYTES {
            return Err(fault());
        }
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            if fields.len() == MAX_FIELDS {
                return Err(fault());
            }
            let (size, rest) = bytes.split_first_chunk::<8>().ok_or_else(fault)?;
            let len = usize::try_from(u64::from_be_bytes(*size)).map_err(|_| fault())?;
            let (field, tail) = rest.split_at_checked(len).ok_or_else(fault)?;
            fields.push(std::str::from_utf8(field).map_err(|_| fault())?);
            bytes = tail;
        }
        Ok(fields)
    }

    impl<S: Stream> Journal<S> {
        fn mac(&self, signer: &Signer, kind: &str, data: &[u8]) -> String {
            signer.mac(
                b"wright-journal-entry-v1",
                &[
                    self.head.as_bytes(),
                    &(self.seq + 1).to_be_bytes(),
                    kind.as_bytes(),
                    data,
                ],
            )
        }

        fn seal(signer: &Signer, seq: u64, head: &str) -> String {
            signer.mac(
                b"wright-journal-anchor-v1",
                &[&seq.to_be_bytes(), head.as_bytes()],
            )
        }
    }

    impl<S: Stream> Edit<'_, S> {
        /// Validate the new event in the same reducer used for replay. Any
        /// error aborts the enclosing immediate transaction and its anchor.
        pub fn append(mut self, kind: &str, fields: &[&str]) -> Result<(S, String), Error> {
            if self.log.seq >= S::LIMIT {
                return Err(Error::new("LIMIT_EXCEEDED", "journal capacity reached"));
            }
            if !id(kind)
                || fields.len() > MAX_FIELDS
                || fields.iter().any(|s| s.len() > MAX_BYTES)
                || fields.iter().map(|s| 8 + s.len()).sum::<usize>() > MAX_BYTES
            {
                return Err(invalid("invalid or oversized journal entry"));
            }
            let seq = self.log.seq + 1;
            self.state.apply(self.signer, seq, kind, fields)?;
            let data = sealed::frame(&fields.iter().map(|s| s.as_bytes()).collect::<Vec<_>>());
            let mac = self.log.mac(self.signer, kind, &data);
            self.db.execute(
                "INSERT INTO events(seq,kind,fields,entry_mac) VALUES(?1,?2,?3,?4)",
                params![seq, kind, data, mac],
            )?;
            Ok((self.state, Journal::<S>::seal(self.signer, seq, &mac)))
        }
    }

    impl<S: Stream> Snapshot for Journal<S> {
        const NAME: &'static str = S::NAME;
        const SCHEMA: &'static [&'static str] = &[
            "CREATE TABLE events(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,fields BLOB NOT NULL,entry_mac TEXT NOT NULL) STRICT",
        ];

        fn load(db: &Connection, signer: &Signer) -> Result<Self, Error> {
            let mut journal = Self::default();
            let mut stmt =
                db.prepare("SELECT seq,kind,fields,entry_mac FROM events ORDER BY seq LIMIT ?1")?;
            let mut rows = stmt.query([S::LIMIT + 1])?;
            while let Some(row) = rows.next()? {
                let seq: u64 = row.get(0)?;
                let kind: String = row.get(1)?;
                let data: Vec<u8> = row.get(2)?;
                let mac: String = row.get(3)?;
                if seq != journal.seq + 1
                    || seq > S::LIMIT
                    || !id(&kind)
                    || data.len() > MAX_BYTES
                    || !sealed::matches_mac(&mac, &journal.mac(signer, &kind, &data))
                {
                    return Err(Error::integrity("journal sequence, bound or MAC mismatch"));
                }
                journal
                    .state
                    .get_mut()
                    .apply(signer, seq, &kind, &unpack(&data)?)
                    .map_err(|_| Error::integrity("invalid authenticated journal transition"))?;
                journal.head = mac;
                journal.seq = seq;
            }
            Ok(journal)
        }

        fn anchor(&self, signer: &Signer) -> String {
            Self::seal(signer, self.seq, &self.head)
        }
    }
}
