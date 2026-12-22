//! `run.json`: the state of one `gshank check` run, written atomically as it goes.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Step;

pub const RUN_SCHEMA: &str = "gshank.run/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Queued,
    /// A heavy project's run holds the project lock and is queued for the machine-wide heavy
    /// lock; the Windows VM may be running.
    WaitingHeavy,
    /// The run holds its locks and waits for its memory lease. Now
    /// each step waits for its own lease and nothing sets this: kept to read older records.
    WaitingLease,
    Running,
    Done,
    /// The run's process went away without finishing (machine restart, killed unit).
    Lost,
}

impl RunState {
    pub fn is_final(self) -> bool {
        matches!(self, RunState::Done | RunState::Lost)
    }

    /// The one line `gshank show` prints for the run as a whole.
    pub fn label(self) -> &'static str {
        match self {
            RunState::Queued => "queued",
            RunState::WaitingHeavy => "waiting for the heavy lock (the Windows VM may be running)",
            RunState::WaitingLease => "waiting for memory (lease)",
            RunState::Running => "running",
            RunState::Done => "done",
            RunState::Lost => "lost",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// The snapshot commit (HEAD plus the working copy's changes).
    pub commit: String,
    pub tree: String,
    /// The commit the working copy was on (HEAD), if any.
    pub base: Option<String>,
    /// True when the working copy differed from HEAD.
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    pub n: usize,
    pub step: Step,
    /// The command as run, for people and agents to copy.
    pub cmd: String,
    pub started_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    pub exit: Option<i32>,
    pub timed_out: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema: String,
    pub id: String,
    pub project: String,
    /// The working copy that was snapshotted.
    pub repo_path: PathBuf,
    pub state: RunState,
    pub created_ms: u64,
    pub started_ms: Option<u64>,
    pub finished_ms: Option<u64>,
    pub snapshot: Snapshot,
    pub steps: Vec<StepRecord>,
    /// Set when the run is final: the exit code `gshank wait` returns.
    pub exit: Option<u8>,
    /// Set when the run was started detached: the systemd user unit's name.
    pub unit: Option<String>,
    /// The process running the steps, when not under systemd.
    pub pid: Option<u32>,
    /// `--clean`: the run removed the project's shared target folder before starting.
    #[serde(default)]
    pub clean_target: bool,
    /// Pinned at check time from `[project] heavy`: the run takes the heavy lock.
    #[serde(default)]
    pub heavy: bool,
    /// The check's cache key, steps part: the hash of the resolved step list (design §1).
    #[serde(default)]
    pub steps_hash: String,
    /// The gshank build (commit) that ran the check: the cache key's build part.
    #[serde(default)]
    pub gshank_build: String,
    /// `"on"` when the steps run in the bwrap sandbox, else why not. Absent in older
    /// records, which ran unsandboxed.
    #[serde(default)]
    pub sandbox: Option<String>,
    /// A sandboxed run's repo key (its shared git folder), which names its project
    /// folder and policy; checked again when the run starts.
    #[serde(default)]
    pub repo_key: Option<PathBuf>,
    /// How the run gets the machine: `"own"` (the lock file) or `"lease <class>
    /// <size>"`, fixed at queue time and checked again when the run starts. Absent in older
    /// records, which took the lock file.
    #[serde(default)]
    pub machine: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use super::*;
    use crate::config::StepKind;

    fn rec() -> RunRecord {
        RunRecord {
            schema: RUN_SCHEMA.into(),
            id: "c-20261009-221530-7f3a".into(),
            project: "p".into(),
            repo_path: PathBuf::from("/srv/p"),
            state: RunState::Running,
            created_ms: 1,
            started_ms: None,
            finished_ms: None,
            snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: Some("h".into()), dirty: true },
            steps: vec![],
            exit: None,
            unit: None,
            pid: None,
            clean_target: false,
            heavy: false,
            steps_hash: String::new(),
            gshank_build: String::new(),
            sandbox: None,
            repo_key: None,
            machine: None,
        }
    }

    #[test]
    fn the_run_schema_is_gshank_run_1() {
        assert_eq!(RUN_SCHEMA, "gshank.run/1");
        assert_eq!(rec().schema, "gshank.run/1");
    }

    #[test]
    fn run_states_are_written_in_snake_case_and_read_back() {
        for (s, name) in
            [(RunState::Queued, "queued"), (RunState::WaitingHeavy, "waiting_heavy"), (RunState::Running, "running"), (RunState::Done, "done"), (RunState::Lost, "lost")]
        {
            assert_eq!(serde_json::to_value(s).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<RunState>(json!(name)).unwrap(), s);
        }
        assert!(serde_json::from_str::<RunState>("\"queued-for-ever\"").is_err());
    }

    #[test]
    fn done_and_lost_are_final_and_the_labels_are_the_show_lines() {
        assert!(RunState::Done.is_final() && RunState::Lost.is_final());
        assert!(!RunState::Queued.is_final() && !RunState::Running.is_final() && !RunState::WaitingHeavy.is_final());
        assert_eq!(RunState::Queued.label(), "queued");
        assert_eq!(RunState::WaitingHeavy.label(), "waiting for the heavy lock (the Windows VM may be running)");
        assert_eq!(RunState::Running.label(), "running");
        assert_eq!(RunState::Done.label(), "done");
        assert_eq!(RunState::Lost.label(), "lost");
    }

    #[test]
    fn a_dirty_snapshot_round_trips_with_its_base_commit() {
        let s = Snapshot { commit: "c".into(), tree: "t".into(), base: Some("h".into()), dirty: true };
        assert_eq!(serde_json::from_value::<Snapshot>(serde_json::to_value(&s).unwrap()).unwrap(), s);
    }

    #[test]
    fn a_full_run_record_round_trips_through_json() {
        let mut r = rec();
        r.state = RunState::Done;
        r.started_ms = Some(5);
        r.finished_ms = Some(9);
        r.exit = Some(1);
        r.unit = Some("gshank-run.service".into());
        r.pid = Some(42);
        r.clean_target = true;
        r.heavy = true;
        r.steps_hash = "abc".into();
        r.gshank_build = "def".into();
        r.steps = vec![StepRecord {
            n: 1,
            step: crate::config::Step { kind: StepKind::Fmt, args: vec!["--all".into()], timeout_s: 120, env: BTreeMap::new() },
            cmd: "cargo fmt --all --check".into(),
            started_ms: Some(0),
            duration_ms: Some(3),
            exit: Some(0),
            timed_out: false,
        }];
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(serde_json::from_value::<RunRecord>(v).unwrap(), r);
    }

    #[test]
    fn a_run_record_written_by_an_older_build_still_reads() {
        let mut v = serde_json::to_value(rec()).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["clean_target", "heavy", "steps_hash", "gshank_build"] {
            o.remove(k);
        }
        let r = serde_json::from_value::<RunRecord>(v).unwrap();
        assert!(!r.clean_target && !r.heavy);
        assert_eq!(r.steps_hash, "");
        assert_eq!(r.gshank_build, "");
    }

    #[test]
    fn the_waiting_lease_state_is_written_labeled_and_not_final() {
        assert_eq!(serde_json::to_value(RunState::WaitingLease).unwrap(), json!("waiting_lease"));
        assert_eq!(serde_json::from_value::<RunState>(json!("waiting_lease")).unwrap(), RunState::WaitingLease);
        assert!(!RunState::WaitingLease.is_final(), "a run waiting for its lease is not over");
        assert_eq!(RunState::WaitingLease.label(), "waiting for memory (lease)");
    }

    #[test]
    fn the_sandbox_repo_key_and_machine_fields_round_trip_and_older_records_lack_them() {
        let mut r = rec();
        r.sandbox = Some("on".into());
        r.repo_key = Some(PathBuf::from("p"));
        r.machine = Some("lease big 4096".into());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["sandbox"], json!("on"));
        assert_eq!(v["repo_key"], json!("p"));
        assert_eq!(v["machine"], json!("lease big 4096"));
        assert_eq!(serde_json::from_value::<RunRecord>(v.clone()).unwrap(), r);
        // "own" is the other machine value: the run takes the lock file itself.
        let mut v = v;
        v["machine"] = json!("own");
        assert_eq!(serde_json::from_value::<RunRecord>(v.clone()).unwrap().machine.as_deref(), Some("own"));
        // A record written before each of these fields existed still reads, with none.
        let o = v.as_object_mut().unwrap();
        for k in ["sandbox", "repo_key", "machine"] {
            o.remove(k);
        }
        let r = serde_json::from_value::<RunRecord>(v.clone()).unwrap();
        assert_eq!((r.sandbox, r.repo_key, r.machine), (None, None, None));
        // A field a newer writer added that this reader does not know is ignored, not refused.
        v["something_newer"] = json!(1);
        assert!(serde_json::from_value::<RunRecord>(v).is_ok());
        // The wrong type for any of the three is refused, not guessed.
        for (k, bad) in [("sandbox", json!(true)), ("repo_key", json!(7)), ("machine", json!({}))] {
            let mut v: Value = serde_json::to_value(rec()).unwrap();
            v[k] = bad;
            assert!(serde_json::from_value::<RunRecord>(v).is_err(), "{k}");
        }
    }

    #[test]
    fn malformed_run_json_is_refused() {
        assert!(serde_json::from_str::<RunRecord>("{\"id\": \"c-20261009-221530-7f3a\"").is_err());
        let mut v: Value = serde_json::to_value(rec()).unwrap();
        v["state"] = json!("flying");
        assert!(serde_json::from_value::<RunRecord>(v.clone()).is_err());
        v["state"] = json!("done");
        v["created_ms"] = json!("yesterday");
        assert!(serde_json::from_value::<RunRecord>(v.clone()).is_err());
        v["created_ms"] = json!(1);
        v.as_object_mut().unwrap().remove("snapshot");
        assert!(serde_json::from_value::<RunRecord>(v).is_err());
    }
}
