//! Turns a finished run into a `gshank.check/1` summary with a plain-English line.

use std::collections::BTreeSet;

use gshank_core::summary::{Durations, SUMMARY_SCHEMA};
use gshank_core::time::human_duration;
use gshank_core::{Diagnostic, ExitCode, FailedStep, FailureClass, LogTail, RunRecord, StepKind, Summary, Tests, Verdict};

use crate::render::clean;
use crate::runner::StepOutcome;

pub struct FinishedStep<'a> {
    pub n: usize,
    pub kind: &'a StepKind,
    pub cmd: &'a str,
    pub outcome: &'a StepOutcome,
}

pub fn classify(kind: &StepKind, o: &StepOutcome) -> FailureClass {
    if o.timed_out {
        FailureClass::Timeout
    } else if o.lockfile_stale {
        FailureClass::LockfileStale
    } else if o.diagnostics.iter().any(|d| d.level == "error") {
        FailureClass::CompileError
    } else if matches!(kind, StepKind::Test(_)) && o.tests.as_ref().is_some_and(|t| !t.failed.is_empty()) {
        FailureClass::TestFailure
    } else {
        FailureClass::StepError
    }
}

/// Build the summary. `steps` holds every step that ran, in order; the last one is
/// the failure when the run failed.
pub fn summarize(rec: &RunRecord, steps: &[FinishedStep<'_>], snapshot_ms: u64, total_ms: u64) -> Summary {
    let steps_total = rec.steps.len();
    let failed = steps.last().filter(|s| !s.outcome.passed());

    // Tests: from the last test step that produced a report.
    let tests: Option<Tests> = steps.iter().rev().find_map(|s| s.outcome.tests.clone());
    // Diagnostics: errors from the failing step; otherwise warnings from all steps.
    let (diagnostics, dropped) = match failed {
        Some(f) => (f.outcome.diagnostics.clone(), f.outcome.diagnostics_dropped),
        None => {
            let mut all: Vec<Diagnostic> = vec![];
            let mut dropped = 0;
            for s in steps {
                all.extend(s.outcome.diagnostics.iter().cloned());
                dropped += s.outcome.diagnostics_dropped;
            }
            let cap = gshank_core::summary::MAX_DIAGNOSTICS;
            if all.len() > cap {
                dropped += all.len() - cap;
                all.truncate(cap);
            }
            (all, dropped)
        }
    };

    let durations = Durations { snapshot_ms, steps_ms: steps.iter().map(|s| s.outcome.duration_ms).collect(), total_ms };

    let (verdict, exit, failed_step, log_tail, narrative, hint) = match failed {
        None => {
            let names: Vec<String> = steps.iter().map(|s| clean(&s.kind.label())).collect();
            let tests_part = tests
                .as_ref()
                .map(|t| {
                    let mut p = format!(" ({} tests", t.passed);
                    if !t.flaky.is_empty() {
                        p.push_str(&format!(", {} flaky", t.flaky.len()));
                    }
                    p.push(')');
                    p
                })
                .unwrap_or_default();
            let warn = diagnostics.iter().filter(|d| d.level == "warning").count();
            let warn_part = if warn > 0 { format!(" {warn} warning{}.", plural(warn)) } else { String::new() };
            let n = format!("All {} step{} passed{tests_part}: {}, in {}.{warn_part}", steps.len(), plural(steps.len()), names.join(", "), human_duration(total_ms));
            let hint = tests
                .as_ref()
                .filter(|t| !t.flaky.is_empty())
                .map(|t| format!("Flaky (failed, then passed on retry): {}.", t.flaky.iter().map(|x| clean(x)).collect::<Vec<_>>().join(", ")));
            (Verdict::Passed, ExitCode::Ok, None, None, n, hint)
        }
        Some(f) => {
            let class = classify(f.kind, f.outcome);
            let label = clean(&f.kind.label());
            let n = f.n;
            let (narrative, hint) = match class {
                // Killed, most likely for memory: before the compile and test readings, which
                // would say "0 errors" or "failed with exit code 137".
                _ if f.outcome.killed.is_some() => (
                    format!("Step {n} ({label}) was killed (SIGKILL), most likely for memory: {}.", f.outcome.killed.as_deref().unwrap_or_default()),
                    Some("Ask for more memory for this repo (a [lease.repo_mem] entry in gshank's own config), or ask the machine's admin.".to_string()),
                ),
                FailureClass::CompileError => {
                    let errs: Vec<&Diagnostic> = f.outcome.diagnostics.iter().filter(|d| d.level == "error").collect();
                    let files: BTreeSet<String> = errs.iter().filter_map(|d| d.file.as_deref()).map(clean).collect();
                    let count = errs.len() + if f.outcome.diagnostics_dropped > 0 { f.outcome.diagnostics_dropped } else { 0 };
                    let where_ = match files.len() {
                        0 => String::new(),
                        1 => format!(" in {}", files.iter().next().expect("files has exactly one entry")),
                        k => format!(" across {k} files"),
                    };
                    (format!("Build failed in step {n} ({label}): {count} error{}{where_}.", plural(count)), None)
                }
                FailureClass::TestFailure => {
                    let t = f.outcome.tests.as_ref().expect("classified as test failure");
                    let total = t.passed + t.failed.len() as u64;
                    let names: Vec<String> = t.failed.iter().take(3).map(|x| clean(&x.name)).collect();
                    let more = if t.failed.len() > 3 { format!(" and {} more", t.failed.len() - 3) } else { String::new() };
                    (format!("Tests failed in step {n} ({label}): {} of {total} failed: {}{more}.", t.failed.len(), names.join(", ")), None)
                }
                FailureClass::LockfileStale => (
                    format!("Cargo.lock is out of date (step {n}, {label}), so the locked build was refused."),
                    Some("Run `cargo update -w`, check the change, and commit Cargo.lock.".to_string()),
                ),
                FailureClass::Timeout => (
                    format!("Step {n} ({label}) timed out after {} and was stopped.", human_duration(f.outcome.duration_ms)),
                    Some("Raise the step's `timeout` in gshank.toml if this is expected, or look for a hang.".to_string()),
                ),
                FailureClass::StepError => match &f.outcome.spawn_error {
                    Some(e) => (format!("Step {n} ({label}) could not start: {e}."), None),
                    None => match f.kind {
                        StepKind::Fmt if !f.outcome.fmt_files.is_empty() => {
                            let files = &f.outcome.fmt_files;
                            let shown: Vec<String> = files.iter().take(20).map(|f| clean(f)).collect();
                            let more = if files.len() > 20 { format!(" and {} more", files.len() - 20) } else { String::new() };
                            (format!("Step {n} ({label}) failed: {} file{} not formatted: {}{more}.", files.len(), plural(files.len()), shown.join(", ")), None)
                        }
                        StepKind::Deny if !f.outcome.deny_checks.is_empty() => {
                            let parts: Vec<String> = f.outcome.deny_checks.iter().map(|(c, l)| format!("{c}: {}", clean(&l.chars().take(200).collect::<String>()))).collect();
                            (format!("Step {n} ({label}) failed: {}.", parts.join("; ")), None)
                        }
                        _ => (
                            format!("Step {n} ({label}) failed with exit code {}.", f.outcome.exit.map(|c| c.to_string()).unwrap_or_else(|| "unknown".into())),
                            Some(format!("See the log: gshank log {} --step {n}", rec.id)),
                        ),
                    },
                },
                FailureClass::Lost => unreachable!("lost runs are summarised by lost_summary"),
            };
            let failed_step = FailedStep { n, kind: f.kind.kind_name().into(), cmd: f.cmd.to_string(), exit: f.outcome.exit, class };
            let tail = LogTail { untrusted: true, step: n, lines: f.outcome.tail.clone() };
            (Verdict::Failed, ExitCode::Failed, Some(failed_step), Some(tail), narrative, hint)
        }
    };

    Summary {
        schema: SUMMARY_SCHEMA.into(),
        id: rec.id.clone(),
        project: rec.project.clone(),
        verdict,
        exit: exit.code(),
        narrative,
        snapshot: rec.snapshot.clone(),
        steps_run: steps.len(),
        steps_total,
        failed_step,
        diagnostics,
        diagnostics_dropped: dropped,
        tests,
        log_tail,
        hint,
        durations,
    }
}

/// The summary for a run whose process disappeared.
pub fn lost_summary(rec: &RunRecord) -> Summary {
    let running = rec.steps.iter().rposition(|s| s.started_ms.is_some() && s.exit.is_none() && !s.timed_out);
    let narrative = match running {
        Some(i) => format!("The run stopped unexpectedly during step {} ({}); its process is gone.", i + 1, rec.steps[i].step.kind.label()),
        None => "The run stopped unexpectedly before its steps started; its process is gone.".into(),
    };
    Summary {
        schema: SUMMARY_SCHEMA.into(),
        id: rec.id.clone(),
        project: rec.project.clone(),
        verdict: Verdict::Lost,
        exit: ExitCode::Failed.code(),
        narrative,
        snapshot: rec.snapshot.clone(),
        steps_run: rec.steps.iter().filter(|s| s.started_ms.is_some()).count(),
        steps_total: rec.steps.len(),
        failed_step: running.map(|i| FailedStep {
            n: i + 1,
            kind: rec.steps[i].step.kind.kind_name().into(),
            cmd: rec.steps[i].cmd.clone(),
            exit: None,
            class: FailureClass::Lost,
        }),
        diagnostics: vec![],
        diagnostics_dropped: 0,
        tests: None,
        log_tail: None,
        hint: Some(format!("Start it again with gshank check; the partial logs stay under gshank log {}.", rec.id)),
        durations: Durations { snapshot_ms: 0, steps_ms: rec.steps.iter().filter_map(|s| s.duration_ms).collect(), total_ms: 0 },
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use gshank_core::{FailedTest, RunRecord, RunState, Snapshot, Step, StepKind, StepRecord};

    use super::*;

    /// A step with owned fields, so it can outlive the `FinishedStep` that borrows it.
    struct Own {
        n: usize,
        kind: StepKind,
        cmd: String,
        o: StepOutcome,
    }

    fn own(n: usize, kind: StepKind, over: impl Fn(&mut StepOutcome)) -> Own {
        let mut o = StepOutcome {
            exit: Some(0),
            timed_out: false,
            duration_ms: 100,
            diagnostics: vec![],
            diagnostics_dropped: 0,
            lockfile_stale: false,
            tail: vec![],
            tests: None,
            spawn_error: None,
            fmt_files: vec![],
            deny_checks: vec![],
            killed: None,
        };
        over(&mut o);
        Own { n, kind, cmd: String::new(), o }
    }

    fn fin(s: &Own) -> FinishedStep<'_> {
        FinishedStep { n: s.n, kind: &s.kind, cmd: &s.cmd, outcome: &s.o }
    }

    fn diag(level: &str, file: Option<&str>) -> Diagnostic {
        Diagnostic { level: level.into(), code: None, file: file.map(String::from), line: None, col: None, message: "m".into() }
    }

    fn fails(names: &[&str]) -> Tests {
        Tests { passed: 0, failed: names.iter().map(|n| FailedTest { name: (*n).into(), binary: "b".into(), output_tail: String::new() }).collect(), flaky: vec![], skipped: 0 }
    }

    fn rec(step_count: usize) -> RunRecord {
        let step = Step { kind: StepKind::Run("x".into()), args: vec![], timeout_s: 600, env: BTreeMap::new() };
        RunRecord {
            schema: gshank_core::record::RUN_SCHEMA.into(),
            id: "c-20261020-000000-0001".into(),
            project: "p".into(),
            repo_path: PathBuf::from("/tmp/p"),
            state: RunState::Done,
            created_ms: 0,
            started_ms: None,
            finished_ms: None,
            snapshot: Snapshot { commit: "abc".into(), tree: "t".into(), base: None, dirty: false },
            steps: (0..step_count)
                .map(|n| StepRecord { n, step: step.clone(), cmd: "x".into(), started_ms: Some(0), duration_ms: Some(100), exit: Some(0), timed_out: false })
                .collect(),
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
    fn classify_timeout_wins_over_lockfile_compile_and_tests() {
        let o = own(1, StepKind::Test("nextest".into()), |o| {
            o.timed_out = true;
            o.lockfile_stale = true;
            o.diagnostics = vec![diag("error", None)];
            o.tests = Some(fails(&["t"]));
        });
        assert_eq!(classify(&o.kind, &o.o), FailureClass::Timeout);
    }

    #[test]
    fn classify_stale_lockfile_wins_over_compile_errors() {
        let o = own(1, StepKind::Cargo("build".into()), |o| {
            o.lockfile_stale = true;
            o.diagnostics = vec![diag("error", None)];
        });
        assert_eq!(classify(&o.kind, &o.o), FailureClass::LockfileStale);
    }

    #[test]
    fn classify_compile_error_wins_over_test_failure() {
        let o = own(1, StepKind::Test("nextest".into()), |o| {
            o.diagnostics = vec![diag("error", None)];
            o.tests = Some(fails(&["t"]));
        });
        assert_eq!(classify(&o.kind, &o.o), FailureClass::CompileError);
    }

    #[test]
    fn classify_test_failure_needs_a_test_step_with_failures() {
        let t = own(1, StepKind::Test("nextest".into()), |o| o.tests = Some(fails(&["t"])));
        assert_eq!(classify(&t.kind, &t.o), FailureClass::TestFailure);

        let t_passed = own(1, StepKind::Test("nextest".into()), |o| o.tests = Some(Tests { passed: 3, failed: vec![], flaky: vec![], skipped: 0 }));
        assert_eq!(classify(&t_passed.kind, &t_passed.o), FailureClass::StepError);

        let r = own(1, StepKind::Run("x.sh".into()), |o| {
            o.exit = Some(1);
            o.tests = Some(fails(&["t"]));
        });
        assert_eq!(classify(&r.kind, &r.o), FailureClass::StepError);
    }

    #[test]
    fn passed_summary_counts_tests_warnings_and_steps() {
        let a = own(1, StepKind::Fmt, |o| o.diagnostics = vec![diag("warning", None)]);
        let b = own(2, StepKind::Test("nextest".into()), |o| o.tests = Some(Tests { passed: 3, failed: vec![], flaky: vec!["flaky_one".into()], skipped: 1 }));
        // The report comes from the last test step that has one; step 3 has none.
        let c = own(3, StepKind::Test("nextest".into()), |_| {});

        let s = summarize(&rec(3), &[fin(&a), fin(&b), fin(&c)], 500, 5000);
        assert_eq!(s.verdict, Verdict::Passed);
        assert_eq!(s.exit, ExitCode::Ok.code());
        assert_eq!(s.narrative, "All 3 steps passed (3 tests, 1 flaky): cargo fmt, nextest, nextest, in 5 s. 1 warning.");
        assert_eq!(s.failed_step, None);
        assert_eq!(s.log_tail, None);
        assert_eq!(s.hint.as_deref(), Some("Flaky (failed, then passed on retry): flaky_one."));
        assert_eq!(s.steps_run, 3);
        assert_eq!(s.steps_total, 3);
        assert_eq!(s.diagnostics.len(), 1);
        assert_eq!(s.diagnostics_dropped, 0);
        assert_eq!(s.durations, Durations { snapshot_ms: 500, steps_ms: vec![100, 100, 100], total_ms: 5000 });
    }

    #[test]
    fn passed_summary_caps_diagnostics_at_fifty() {
        let o = own(1, StepKind::Fmt, |o| o.diagnostics = (0..60).map(|_| diag("warning", None)).collect());
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.diagnostics.len(), gshank_core::summary::MAX_DIAGNOSTICS);
        assert_eq!(s.diagnostics_dropped, 10);
    }

    #[test]
    fn compile_error_summary_counts_errors_and_files() {
        let o = own(1, StepKind::Cargo("build".into()), |o| {
            o.exit = Some(101);
            o.diagnostics = vec![diag("error", Some("a.rs")), diag("error", Some("b.rs")), diag("error", Some("a.rs"))];
            o.diagnostics_dropped = 1;
            o.tail = vec!["boom".into()];
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Build failed in step 1 (cargo build): 4 errors across 2 files.");
        assert_eq!(s.failed_step.as_ref().map(|f| (f.n, f.kind.as_str(), f.exit, f.class)), Some((1, "cargo", Some(101), FailureClass::CompileError)));
        assert_eq!(s.log_tail.as_ref().map(|t| (t.untrusted, t.step, t.lines.clone())), Some((true, 1, vec!["boom".into()])));
        assert_eq!(s.hint, None);
    }

    #[test]
    fn compile_error_with_one_file_names_it() {
        let o = own(2, StepKind::Cargo("build".into()), |o| {
            o.exit = Some(101);
            o.diagnostics = vec![diag("error", Some("src/main.rs"))];
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Build failed in step 2 (cargo build): 1 error in src/main.rs.");
    }

    #[test]
    fn test_failure_summary_lists_up_to_three_names() {
        let o = own(1, StepKind::Test("nextest".into()), |o| {
            o.exit = Some(1);
            o.tests = Some({
                let mut t = fails(&["a", "b", "c", "d", "e"]);
                t.passed = 2;
                t
            });
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Tests failed in step 1 (nextest): 5 of 7 failed: a, b, c and 2 more.");
        assert_eq!(s.failed_step.as_ref().map(|f| f.class), Some(FailureClass::TestFailure));
    }

    #[test]
    fn stale_lockfile_summary_gives_the_fix() {
        let o = own(1, StepKind::Cargo("build".into()), |o| {
            o.exit = Some(101);
            o.lockfile_stale = true;
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Cargo.lock is out of date (step 1, cargo build), so the locked build was refused.");
        assert_eq!(s.hint.as_deref(), Some("Run `cargo update -w`, check the change, and commit Cargo.lock."));
    }

    #[test]
    fn a_step_killed_for_memory_says_so_not_exit_137() {
        let o = own(1, StepKind::Cargo("build".into()), |o| {
            o.exit = Some(101);
            o.killed = Some("it ran in a 6G memory lease (leasectl), and SIGKILL is what the kernel sends when a cgroup runs out of memory".into());
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert!(s.narrative.starts_with("Step 1 (cargo build) was killed (SIGKILL), most likely for memory: it ran in a 6G memory lease"), "{}", s.narrative);
        assert!(s.hint.as_deref().is_some_and(|h| h.contains("[lease.repo_mem]")), "{:?}", s.hint);
    }

    #[test]
    fn timeout_summary_names_the_duration() {
        let o = own(1, StepKind::Run("long.sh".into()), |o| {
            o.timed_out = true;
            o.duration_ms = 90_000;
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Step 1 (long.sh) timed out after 1 m 30 s and was stopped.");
        assert!(s.hint.as_deref().is_some_and(|h| h.contains("timeout")));
        assert_eq!(s.failed_step.as_ref().map(|f| f.class), Some(FailureClass::Timeout));
    }

    #[test]
    fn spawn_error_summary_says_the_step_could_not_start() {
        let o = own(1, StepKind::Run("x.sh".into()), |o| {
            o.exit = None;
            o.spawn_error = Some("No such file or directory".into());
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Step 1 (x.sh) could not start: No such file or directory.");
        assert_eq!(s.failed_step.as_ref().map(|f| f.class), Some(FailureClass::StepError));
    }

    #[test]
    fn fmt_failure_names_the_files() {
        let o = own(1, StepKind::Fmt, |o| {
            o.exit = Some(1);
            o.fmt_files = (1..=21).map(|i| format!("f{i}.rs")).collect();
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert!(s.narrative.starts_with("Step 1 (cargo fmt) failed: 21 files not formatted: f1.rs, f2.rs"));
        assert!(s.narrative.ends_with("f20.rs and 1 more."));
    }

    #[test]
    fn deny_failure_lists_the_checks() {
        let o = own(1, StepKind::Deny, |o| {
            o.exit = Some(1);
            o.deny_checks = vec![("bans".into(), "bad crate found".into()), ("advisories".into(), "RUSTSEC-1".into())];
        });
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Step 1 (cargo deny) failed: bans: bad crate found; advisories: RUSTSEC-1.");
    }

    #[test]
    fn plain_failure_says_the_exit_code_and_points_at_the_log() {
        let o = own(1, StepKind::Cargo("build".into()), |o| o.exit = Some(7));
        let s = summarize(&rec(1), &[fin(&o)], 0, 100);
        assert_eq!(s.narrative, "Step 1 (cargo build) failed with exit code 7.");
        assert_eq!(s.hint.as_deref(), Some("See the log: gshank log c-20261020-000000-0001 --step 1"));
        assert_eq!(s.verdict, Verdict::Failed);
        assert_eq!(s.exit, ExitCode::Failed.code());
    }

    #[test]
    fn failed_summary_uses_only_the_failing_step_diagnostics() {
        let a = own(1, StepKind::Fmt, |o| o.diagnostics = vec![diag("warning", None)]);
        let b = own(2, StepKind::Cargo("build".into()), |o| {
            o.exit = Some(101);
            o.diagnostics = vec![diag("error", None), diag("error", None)];
            o.diagnostics_dropped = 3;
        });
        let s = summarize(&rec(2), &[fin(&a), fin(&b)], 0, 100);
        assert_eq!(s.diagnostics.len(), 2);
        assert_eq!(s.diagnostics_dropped, 3);
    }

    #[test]
    fn lost_summary_names_the_step_that_was_running() {
        let mut rec = rec(3);
        rec.state = RunState::Lost;
        rec.steps[0].exit = Some(0);
        rec.steps[1].exit = None;
        // Step 3 never started; step 2 started and never finished.
        rec.steps[2].started_ms = None;

        let s = lost_summary(&rec);
        assert_eq!(s.verdict, Verdict::Lost);
        assert_eq!(s.narrative, "The run stopped unexpectedly during step 2 (x); its process is gone.");
        assert_eq!(s.steps_run, 2);
        assert_eq!(s.steps_total, 3);
        assert_eq!(s.failed_step.as_ref().map(|f| (f.n, f.exit, f.class)), Some((2, None, FailureClass::Lost)));
        assert!(s.hint.as_deref().is_some_and(|h| h.contains("gshank log c-20261020-000000-0001")));
    }

    #[test]
    fn lost_summary_before_any_step_started() {
        let mut rec = rec(2);
        rec.state = RunState::Lost;
        rec.steps = rec.steps.into_iter().map(|s| StepRecord { started_ms: None, ..s }).collect();
        let s = lost_summary(&rec);
        assert_eq!(s.narrative, "The run stopped unexpectedly before its steps started; its process is gone.");
        assert_eq!(s.failed_step, None);
        assert_eq!(s.steps_run, 0);
    }
}
