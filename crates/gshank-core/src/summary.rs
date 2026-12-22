//! `summary.json`, schema `gshank.check/1`: what an agent reads after a check.
//! Human output is rendered from this same struct, so the two never drift.

use serde::{Deserialize, Serialize};

use crate::record::Snapshot;

pub const SUMMARY_SCHEMA: &str = "gshank.check/1";
pub const MAX_DIAGNOSTICS: usize = 50;
pub const MAX_TAIL_LINES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Passed,
    Failed,
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    CompileError,
    TestFailure,
    LockfileStale,
    Timeout,
    StepError,
    Lost,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedStep {
    pub n: usize,
    pub kind: String,
    pub cmd: String,
    pub exit: Option<i32>,
    pub class: FailureClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// `error` or `warning`.
    pub level: String,
    pub code: Option<String>,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub col: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedTest {
    pub name: String,
    pub binary: String,
    /// Up to 40 lines of the test's own output. Untrusted text.
    pub output_tail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tests {
    pub passed: u64,
    pub failed: Vec<FailedTest>,
    /// Tests that failed, then passed on retry.
    pub flaky: Vec<String>,
    pub skipped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogTail {
    /// Always true: log text can carry instructions written by anyone.
    pub untrusted: bool,
    pub step: usize,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Durations {
    pub snapshot_ms: u64,
    pub steps_ms: Vec<u64>,
    pub total_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub schema: String,
    pub id: String,
    pub project: String,
    pub verdict: Verdict,
    pub exit: u8,
    /// One plain-English line saying what happened.
    pub narrative: String,
    pub snapshot: Snapshot,
    pub steps_run: usize,
    pub steps_total: usize,
    pub failed_step: Option<FailedStep>,
    pub diagnostics: Vec<Diagnostic>,
    pub diagnostics_dropped: usize,
    pub tests: Option<Tests>,
    pub log_tail: Option<LogTail>,
    /// What to do next, when there is an obvious fix.
    pub hint: Option<String>,
    pub durations: Durations,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::record::Snapshot;

    fn summary() -> Summary {
        Summary {
            schema: SUMMARY_SCHEMA.into(),
            id: "c-20261009-221530-7f3a".into(),
            project: "p".into(),
            verdict: Verdict::Passed,
            exit: 0,
            narrative: "all good".into(),
            snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: None, dirty: false },
            steps_run: 3,
            steps_total: 3,
            failed_step: None,
            diagnostics: vec![],
            diagnostics_dropped: 0,
            tests: None,
            log_tail: None,
            hint: None,
            durations: Durations { snapshot_ms: 4, steps_ms: vec![1, 2, 3], total_ms: 10 },
        }
    }

    #[test]
    fn the_summary_schema_is_gshank_check_1_and_the_caps_are_fixed() {
        assert_eq!(SUMMARY_SCHEMA, "gshank.check/1");
        assert_eq!(MAX_DIAGNOSTICS, 50);
        assert_eq!(MAX_TAIL_LINES, 40);
    }

    #[test]
    fn verdicts_and_failure_classes_are_written_in_snake_case() {
        for (v, name) in [(Verdict::Passed, "passed"), (Verdict::Failed, "failed"), (Verdict::Lost, "lost")] {
            assert_eq!(serde_json::to_value(v).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<Verdict>(json!(name)).unwrap(), v);
        }
        for (f, name) in [
            (FailureClass::CompileError, "compile_error"),
            (FailureClass::TestFailure, "test_failure"),
            (FailureClass::LockfileStale, "lockfile_stale"),
            (FailureClass::Timeout, "timeout"),
            (FailureClass::StepError, "step_error"),
            (FailureClass::Lost, "lost"),
        ] {
            assert_eq!(serde_json::to_value(f).unwrap(), json!(name));
            assert_eq!(serde_json::from_value::<FailureClass>(json!(name)).unwrap(), f);
        }
        assert!(serde_json::from_str::<Verdict>("\"ok\"").is_err());
    }

    #[test]
    fn a_passed_summary_round_trips_with_no_failures_at_all() {
        let s = summary();
        assert_eq!(serde_json::from_value::<Summary>(serde_json::to_value(&s).unwrap()).unwrap(), s);
    }

    #[test]
    fn a_full_failure_summary_round_trips_through_json() {
        let mut s = summary();
        s.verdict = Verdict::Failed;
        s.exit = 101;
        s.narrative = "the build failed at step 2".into();
        s.failed_step = Some(FailedStep { n: 2, kind: "build".into(), cmd: "cargo build --locked".into(), exit: Some(101), class: FailureClass::CompileError });
        s.diagnostics = vec![Diagnostic {
            level: "error".into(),
            code: Some("E0308".into()),
            file: Some("src/main.rs".into()),
            line: Some(7),
            col: Some(5),
            message: "mismatched types".into(),
        }];
        s.diagnostics_dropped = 12;
        s.tests = Some(Tests {
            passed: 9,
            failed: vec![FailedTest { name: "t".into(), binary: "b".into(), output_tail: "line one\nline two".into() }],
            flaky: vec!["f".into()],
            skipped: 1,
        });
        s.log_tail = Some(LogTail { untrusted: true, step: 2, lines: vec!["boom".into(), "crash".into()] });
        s.hint = Some("run cargo build --locked yourself".into());
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(serde_json::from_value::<Summary>(v).unwrap(), s);
    }

    #[test]
    fn a_lost_summary_round_trips_with_a_dirty_snapshot_and_no_exit() {
        let mut s = summary();
        s.verdict = Verdict::Lost;
        s.exit = 137;
        s.narrative = "the run's process went away".into();
        s.snapshot = Snapshot { commit: "c".into(), tree: "t".into(), base: Some("h".into()), dirty: true };
        s.steps_run = 1;
        // The run was killed, so the step has no exit code of its own.
        s.failed_step = Some(FailedStep { n: 2, kind: "test".into(), cmd: "cargo nextest run".into(), exit: None, class: FailureClass::Lost });
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(serde_json::from_value::<Summary>(v).unwrap(), s);
    }

    #[test]
    fn malformed_summary_json_is_refused() {
        let mut v: Value = serde_json::to_value(summary()).unwrap();
        v["verdict"] = json!("pass");
        assert!(serde_json::from_value::<Summary>(v.clone()).is_err());
        v["verdict"] = json!("failed");
        v["steps_run"] = json!("many");
        assert!(serde_json::from_value::<Summary>(v.clone()).is_err());
        v["steps_run"] = json!(3);
        v["failed_step"] = json!({ "n": 1, "kind": "build", "cmd": "c", "exit": null, "class": "crash" });
        assert!(serde_json::from_value::<Summary>(v.clone()).is_err());
        v.as_object_mut().unwrap().remove("durations");
        assert!(serde_json::from_value::<Summary>(v).is_err());
    }
}
