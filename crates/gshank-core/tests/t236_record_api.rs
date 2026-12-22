//! `summary::Summary` and `record::RunRecord` are what agents read, so their exact JSON
//! field names, enum spellings and exit-code numbers must never drift: each is pinned here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::Value;

use gshank_core::config::{Step, StepKind};
use gshank_core::exit::ExitCode;
use gshank_core::record::{RUN_SCHEMA, RunRecord, RunState, Snapshot, StepRecord};
use gshank_core::summary::{Diagnostic, Durations, FailedStep, FailedTest, FailureClass, LogTail, SUMMARY_SCHEMA, Summary, Tests, Verdict};

fn full_summary() -> Summary {
    Summary {
        schema: SUMMARY_SCHEMA.into(),
        id: "c-20261009-221530-7f3a".into(),
        project: "p".into(),
        verdict: Verdict::Failed,
        exit: 101,
        narrative: "the build failed at step 2".into(),
        snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: Some("h".into()), dirty: true },
        steps_run: 1,
        steps_total: 3,
        failed_step: Some(FailedStep { n: 2, kind: "build".into(), cmd: "cargo build --locked".into(), exit: Some(101), class: FailureClass::CompileError }),
        diagnostics: vec![Diagnostic {
            level: "error".into(),
            code: Some("E0308".into()),
            file: Some("src/main.rs".into()),
            line: Some(7),
            col: Some(5),
            message: "mismatched types".into(),
        }],
        diagnostics_dropped: 12,
        tests: Some(Tests { passed: 9, failed: vec![FailedTest { name: "t".into(), binary: "b".into(), output_tail: "boom".into() }], flaky: vec!["f".into()], skipped: 1 }),
        log_tail: Some(LogTail { untrusted: true, step: 2, lines: vec!["crash".into()] }),
        hint: Some("run cargo build --locked yourself".into()),
        durations: Durations { snapshot_ms: 4, steps_ms: vec![1, 2], total_ms: 10 },
    }
}

#[test]
fn a_full_summary_round_trips_as_json_text_with_exactly_the_declared_field_names() {
    let s = full_summary();
    let text = serde_json::to_string(&s).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let keys: BTreeSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let want = BTreeSet::from([
        "schema",
        "id",
        "project",
        "verdict",
        "exit",
        "narrative",
        "snapshot",
        "steps_run",
        "steps_total",
        "failed_step",
        "diagnostics",
        "diagnostics_dropped",
        "tests",
        "log_tail",
        "hint",
        "durations",
    ]);
    assert_eq!(keys, want, "an added or dropped top-level field drifts agents");
    assert_eq!(serde_json::from_str::<Summary>(&text).unwrap(), s);
}

fn full_record() -> RunRecord {
    RunRecord {
        schema: RUN_SCHEMA.into(),
        id: "c-20261009-221530-7f3a".into(),
        project: "p".into(),
        repo_path: PathBuf::from("/srv/p"),
        state: RunState::Done,
        created_ms: 1,
        started_ms: Some(5),
        finished_ms: Some(9),
        snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: Some("h".into()), dirty: true },
        steps: vec![StepRecord {
            n: 1,
            step: Step { kind: StepKind::Fmt, args: vec!["--all".into()], timeout_s: 120, env: BTreeMap::new() },
            cmd: "cargo fmt --all --check".into(),
            started_ms: Some(0),
            duration_ms: Some(3),
            exit: Some(0),
            timed_out: false,
        }],
        exit: Some(1),
        unit: Some("gshank-run.service".into()),
        pid: Some(42),
        clean_target: true,
        heavy: true,
        steps_hash: "abc".into(),
        gshank_build: "def".into(),
        sandbox: Some("on".into()),
        repo_key: Some(PathBuf::from("p")),
        machine: Some("lease big 4096".into()),
    }
}

#[test]
fn a_full_run_record_round_trips_as_json_text_with_exactly_the_declared_field_names() {
    let r = full_record();
    let text = serde_json::to_string(&r).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let keys: BTreeSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let want = BTreeSet::from([
        "schema",
        "id",
        "project",
        "repo_path",
        "state",
        "created_ms",
        "started_ms",
        "finished_ms",
        "snapshot",
        "steps",
        "exit",
        "unit",
        "pid",
        "clean_target",
        "heavy",
        "steps_hash",
        "gshank_build",
        "sandbox",
        "repo_key",
        "machine",
    ]);
    assert_eq!(keys, want, "an added or dropped top-level field drifts agents");
    let step_keys: BTreeSet<&str> = v["steps"][0].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(step_keys, BTreeSet::from(["n", "step", "cmd", "started_ms", "duration_ms", "exit", "timed_out"]));
    assert_eq!(serde_json::from_str::<RunRecord>(&text).unwrap(), r);
}

#[test]
fn the_exit_code_wire_names_are_fixed_for_every_variant() {
    for (c, name) in [
        (ExitCode::Ok, "ok"),
        (ExitCode::Failed, "failed"),
        (ExitCode::Refused, "refused"),
        (ExitCode::PendingApproval, "pending_approval"),
        (ExitCode::Reverted, "reverted"),
        (ExitCode::StillRunning, "still_running"),
        (ExitCode::Usage, "usage"),
        (ExitCode::Internal, "internal"),
    ] {
        assert_eq!(serde_json::to_string(&c).unwrap(), format!("\"{name}\""));
        assert_eq!(serde_json::from_str::<ExitCode>(&format!("\"{name}\"")).unwrap(), c);
    }
}
