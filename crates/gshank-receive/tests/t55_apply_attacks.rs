//! t55: attack tests for `apply::run`'s step order and what each failure leads to.
//!
//! `apply::run` is pure logic over the `Steps` trait (docs/receiver-wiring.md, "Steps in
//! `apply-run`"), so the fake below can fail, flake (fail once, then pass), or lie at any
//! chosen step, in any chosen order. Tests that mirror the unit tests inside `apply.rs`
//! are not repeated here; see the task report for what was already covered.

use std::collections::HashMap;

use gshank_receive::Refused;
use gshank_receive::apply::{Outcome, Plan, Steps};

/// What a scripted step does on one of its calls.
#[derive(Clone)]
enum Act {
    Ok,
    Fail(&'static str),
    /// A health check answers with this text.
    Health(&'static str),
}

/// A `Steps` whose behaviour is scripted per call name ("stop", "switch:v2-8", ...); each
/// script is consumed in order and its last entry repeats.
struct Attacker {
    calls: Vec<String>,
    steps: Vec<String>,
    script: HashMap<String, Vec<Act>>,
    used: HashMap<String, usize>,
    /// Answers to `live()`, in order; the last repeats. Empty means `current` names nothing.
    live: Vec<Option<String>>,
    live_i: usize,
}

impl Attacker {
    fn new(script: &[(&str, &[Act])], live: &[Option<String>]) -> Self {
        Self {
            calls: Vec::new(),
            steps: Vec::new(),
            script: script.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect(),
            used: HashMap::new(),
            live: live.to_vec(),
            live_i: 0,
        }
    }

    /// The scripted act for the Nth call of this name: `Ok` when unscripted.
    fn act(&mut self, name: &str) -> Act {
        let v = match self.script.get(name) {
            Some(v) => v,
            None => return Act::Ok,
        };
        let i = self.used.get(name).copied().unwrap_or(0).min(v.len() - 1);
        if i + 1 < v.len() {
            self.used.insert(name.to_string(), i + 1);
        }
        v[i].clone()
    }

    fn step(&mut self, name: &str) -> Result<(), Refused> {
        self.calls.push(name.to_string());
        match self.act(name) {
            Act::Ok => Ok(()),
            Act::Fail(w) => Err(Refused(w.to_string())),
            Act::Health(_) => unreachable!("health is the only step that answers"),
        }
    }
}

impl Steps for Attacker {
    fn preflight(&mut self, f: &str) -> Result<String, Refused> {
        self.step(&format!("preflight:{f}")).map(|()| String::new())
    }
    fn may_stop(&mut self) -> Result<(), Refused> {
        self.step("may-stop")
    }
    fn stop(&mut self) -> Result<(), Refused> {
        self.step("stop")
    }
    fn snapshot(&mut self) -> Result<i64, Refused> {
        self.step("snapshot").map(|()| 42)
    }
    fn switch(&mut self, f: &str) -> Result<(), Refused> {
        self.step(&format!("switch:{f}"))
    }
    fn install(&mut self, f: &str) -> Result<String, Refused> {
        self.step(&format!("install:{f}")).map(|()| String::new())
    }
    fn start(&mut self) -> Result<(), Refused> {
        self.step("start")
    }
    fn health(&mut self, f: &str) -> Result<String, Refused> {
        self.calls.push(format!("health:{f}"));
        match self.act(&format!("health:{f}")) {
            // A health check reports the release of the folder it runs in: "v2-8" runs v2.
            Act::Ok => Ok(format!("ok release={}", f.split('-').next().unwrap())),
            Act::Health(s) => Ok(s.to_string()),
            Act::Fail(w) => Err(Refused(w.to_string())),
        }
    }
    fn restore(&mut self, t: i64) -> Result<(), Refused> {
        self.step(&format!("restore:{t}"))
    }
    fn root_install(&mut self) -> Result<(), Refused> {
        self.step("root-install")
    }
    fn root_restore(&mut self) -> Result<(), Refused> {
        self.step("root-restore")
    }
    fn module_restore(&mut self) -> Result<(), Refused> {
        self.step("module-restore")
    }
    fn timers(&mut self) -> Result<(), Refused> {
        self.step("timers")
    }
    fn at(&mut self, step: &str) {
        self.steps.push(step.to_string());
    }
    fn live(&mut self) -> Option<String> {
        let a = if self.live.is_empty() { None } else { self.live[self.live_i.min(self.live.len() - 1)].clone() };
        self.live_i += 1;
        a
    }
}

fn plan() -> Plan {
    Plan {
        folder: "v2-8".into(),
        release: "v2".into(),
        previous: Some("v1-7".into()),
        previous_release: Some("v1".into()),
        has_state: true,
        migrates: false,
        lock_on_failed_migration: false,
        root: false,
        module: false,
    }
}

fn rooted() -> Plan {
    Plan { root: true, ..plan() }
}

fn migrating() -> Plan {
    Plan { migrates: true, ..plan() }
}

fn first() -> Plan {
    Plan { previous: None, previous_release: None, ..plan() }
}

fn go(p: &Plan, script: &[(&str, &[Act])]) -> (gshank_receive::apply::Ended, Attacker) {
    let mut a = Attacker::new(script, &[]);
    let e = gshank_receive::apply::run(p, &mut a);
    (e, a)
}

/// A script that makes the new release's health check fail, then applies `extra`.
/// The rollback's tail, for a plain (non-migrating, non-rooted) plan.
const ROLLBACK_TAIL: [&str; 5] = ["stop", "switch:v1-7", "start", "health:v1-7", "timers"];

#[test]
fn each_step_failing_matches_the_documented_table() {
    // If it got through: a deploy broken at step N is reported as if it broke elsewhere, so the
    // target says the machine is fine when it is not.
    let p = plan();
    // Steps 3–6: the old release is started again and the deploy is refused.
    for step in ["preflight:v2-8", "may-stop", "stop", "snapshot", "switch:v2-8"] {
        let (e, a) = go(&p, &[(step, &[Act::Fail("broke")])]);
        assert_eq!(e.outcome, Outcome::Refused, "{step}: {}", e.message);
        assert!(e.idle && e.lock.is_none(), "{step}");
        assert!(e.message.starts_with("nothing changed:"), "{step}: {}", e.message);
        if step == "preflight:v2-8" {
            assert_eq!(a.calls, ["preflight:v2-8".to_string()], "{step}: nothing stopped: {:?}", a.calls);
        } else if step == "may-stop" {
            assert_eq!(a.calls, ["preflight:v2-8".to_string(), "may-stop".to_string()], "{step}: nothing stopped: {:?}", a.calls);
        } else {
            assert_eq!(a.calls[a.calls.len() - 2..], [step.to_string(), "start".to_string()], "{step}: the old one must start again: {:?}", a.calls);
        }
    }
    // Steps 7–9b: roll back to the old release and lock (a failure here must roll back).
    for (step, acts) in [
        ("root-install", vec![Act::Fail("broke")]),
        ("install:v2-8", vec![Act::Fail("broke")]),
        ("start", vec![Act::Fail("broke"), Act::Ok]),
        ("health:v2-8", vec![Act::Fail("broke")]),
        ("timers", vec![Act::Fail("broke"), Act::Ok]),
    ] {
        let plan = if step == "root-install" { rooted() } else { p.clone() };
        let (e, a) = go(&plan, &[(step, acts.as_slice())]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{step}: {}", e.message);
        assert!(e.idle && e.lock.is_some(), "{step}: locked, with the reason");
        assert!(e.message.contains("v1 is back"), "{step}: {}", e.message);
        assert!(a.calls.ends_with(&ROLLBACK_TAIL.iter().map(|s| s.to_string()).collect::<Vec<_>>()), "{step}: {:#?}", a.calls);
    }
    // The two lock rows of the table.
    let locked = Plan { migrates: true, lock_on_failed_migration: true, ..plan() };
    let (e, _) = go(&locked, &[("health:v2-8", &[Act::Fail("broke")])]);
    assert_eq!(e.outcome, Outcome::LockedInPlace, "{}", e.message);
    assert!(e.idle && e.lock.is_some());
    let (e, a) = go(&first(), &[("health:v2-8", &[Act::Fail("broke")])]);
    assert_eq!(e.outcome, Outcome::LockedInPlace, "{}", e.message);
    assert!(e.idle && e.lock.is_some());
    assert_eq!(a.calls.last().map(String::as_str), Some("stop"), "stopped: {:?}", a.calls);
}

#[test]
fn a_failure_after_the_switch_is_never_reported_as_nothing_changed() {
    // If it got through: the operator is told "nothing changed" while `current` points at a broken
    // new release, so a broken deploy is accepted as fine.
    let p = plan();
    for (step, s) in
        [("root-install", &[Act::Fail("x")]), ("install:v2-8", &[Act::Fail("x")]), ("start", &[Act::Fail("x")]), ("health:v2-8", &[Act::Fail("x")]), ("timers", &[Act::Fail("x")])]
    {
        let (e, _) = go(&p, &[(step, s)]);
        assert_ne!(e.outcome, Outcome::Refused, "{step} was reported as \"nothing changed\": {}", e.message);
    }
    let locked = Plan { migrates: true, lock_on_failed_migration: true, ..plan() };
    for p in [&locked, &first()] {
        let (e, _) = go(p, &[("health:v2-8", &[Act::Fail("x")])]);
        assert_eq!(e.outcome, Outcome::LockedInPlace, "{}", e.message);
    }
    let (e, _) = go(&p, &[("health:v2-8", &[Act::Fail("x")]), ("switch:v1-7", &[Act::Fail("x")])]);
    assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
}

#[test]
fn a_start_that_fails_after_the_switch_is_not_a_clean_deploy() {
    // If it got through: a new release that will not start is reported as deployed.
    // Failing forever, the rollback's own start fails too: RollbackFailed.
    let (e, a) = go(&plan(), &[("start", &[Act::Fail("unit failed")])]);
    assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
    assert!(!e.idle && e.lock.is_some());
    assert!(a.calls.contains(&"switch:v1-7".to_string()), "the rollback was attempted: {:?}", a.calls);
    assert!(e.message.contains("rolling back to v1 failed too (start:"), "{}", e.message);
    // Failing once, the old release comes back: RolledBack and locked.
    let (e, a) = go(&plan(), &[("start", &[Act::Fail("one-off"), Act::Ok])]);
    assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
    assert!(e.idle && e.lock.is_some());
    assert!(a.calls.ends_with(&ROLLBACK_TAIL.iter().map(|s| s.to_string()).collect::<Vec<_>>()), "{:?}", a.calls);
}

#[test]
fn timers_that_fail_are_handled_like_every_other_post_switch_failure() {
    // If it got through: the env ends with its timers dead while the target reports a clean deploy.
    let (e, a) = go(&plan(), &[("timers", &[Act::Fail("broke"), Act::Ok])]);
    assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
    assert_eq!(a.calls.iter().filter(|c| c.as_str() == "timers").count(), 2, "one in the deploy, one in the rollback: {:?}", a.calls);
    // Failing forever, the rollback's timers fail too: RollbackFailed.
    let (e, _) = go(&plan(), &[("timers", &[Act::Fail("broke")])]);
    assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
    assert!(!e.idle && e.lock.is_some());
}

#[test]
fn a_rollback_that_fails_at_its_stop_start_or_timers_needs_a_person() {
    // If it got through: a rollback that dies halfway is reported as done, so the old release is
    // not actually running and nobody has been told to look. (The rollback's switch-back,
    // restore, health and root-restore failures are already tested in apply.rs's unit tests.)
    let scripts: [&[(&str, &[Act])]; 3] = [
        &[("health:v2-8", &[Act::Fail("unhealthy")]), ("stop", &[Act::Ok, Act::Fail("broke")])],
        &[("health:v2-8", &[Act::Fail("unhealthy")]), ("start", &[Act::Ok, Act::Fail("broke")])],
        &[("health:v2-8", &[Act::Fail("unhealthy")]), ("timers", &[Act::Fail("broke")])],
    ];
    for (s, why) in scripts.iter().zip(["failed too (stop:", "failed too (start:", "failed too (timers:"]) {
        let (e, _) = go(&plan(), s);
        assert_eq!(e.outcome, Outcome::RollbackFailed, "{why}: {}", e.message);
        assert!(!e.idle, "{why}: the phase must stay not-idle");
        assert!(e.lock.is_some(), "{why}: locked, with the reason");
        assert!(e.message.contains(why), "{why}: {}", e.message);
    }
}

#[test]
fn a_first_deploy_that_fails_and_cannot_be_stopped_needs_a_person() {
    // If it got through: a broken first release keeps running while the target says it was stopped
    // and locked.
    let (e, a) = go(&first(), &[("health:v2-8", &[Act::Fail("bad")]), ("stop", &[Act::Ok, Act::Fail("broke")])]);
    assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
    assert!(!e.idle && e.lock.is_some());
    assert!(e.message.contains("stopping it failed too"), "{}", e.message);
    assert_eq!(a.calls.last().map(String::as_str), Some("stop"), "stopped trying at stop: {:?}", a.calls);
}

#[test]
fn a_migrating_rollback_that_fails_at_restore_needs_a_person() {
    // If it got through: a migrated database is left half-restored while the target reports a clean
    // rollback onto the old release. (Same shape as apply.rs's unit test, which fails `restore`
    // via its plain failure list; here the fail is scripted onto the rollback's call only.)
    let (e, a) = go(&migrating(), &[("health:v2-8", &[Act::Fail("bad")]), ("restore:42", &[Act::Fail("broke")])]);
    assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
    assert!(!e.idle && e.lock.is_some());
    assert!(e.message.contains("failed too (restore:"), "{}", e.message);
    let restore = a.calls.iter().position(|c| c == "restore:42").unwrap();
    let back = a.calls.iter().position(|c| c == "switch:v1-7").unwrap();
    assert!(restore > back, "restore after the switch back: {:?}", a.calls);
}

#[test]
fn a_health_check_that_passes_is_not_rechecked_after_it_deploys() {
    // If it got through: a health check that flakes on a second, undocumented call would kill (or
    // let through) a deploy the documented flow never checks.
    let (e, a) = go(&plan(), &[("health:v2-8", &[Act::Health("ok release=v2"), Act::Fail("now it flakes")])]);
    assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
    assert_eq!(a.calls.iter().filter(|c| c.as_str() == "health:v2-8").count(), 1, "exactly one check of the new release: {:?}", a.calls);
    // The only later check is the rollback's, of the old release, and it runs only when the new
    // release has already failed: a passing health means the old release's health is never asked.
    let (e, a) = go(&plan(), &[("health:v2-8", &[Act::Health("ok release=v2")]), ("health:v1-7", &[Act::Fail("now it flakes")])]);
    assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
    assert!(!a.calls.iter().any(|c| c.as_str() == "health:v1-7"), "{:?}", a.calls);
}

#[test]
fn a_health_check_that_never_answers_is_unhealthy_not_deployed() {
    // If it got through: a release whose health endpoint never answers is reported as deployed.
    // In the real helper the answer never comes because the command is wrapped in
    // `/usr/bin/timeout` (helper.rs); here the timeout surfaces as the Err the code must handle.
    let (e, a) = go(&plan(), &[("health:v2-8", &[Act::Fail("timed out")])]);
    assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
    assert!(e.idle && e.lock.is_some());
    assert!(e.message.contains("v2 unhealthy: health:"), "{}", e.message);
    assert!(a.calls.ends_with(&ROLLBACK_TAIL.iter().map(|s| s.to_string()).collect::<Vec<_>>()), "{:?}", a.calls);
}

#[test]
fn a_switch_that_reports_ok_but_left_current_on_the_old_release() {
    // If it got through: a helper that reports ok without renaming would let the old release keep
    // serving while the target says the new one is running. The code re-reads `current` only when
    // the switch reports failure (the switch is one rename); on a reported success it trusts the
    // report. This test pins that choice, in both directions.
    let mut a = Attacker::new(&[], &[Some("v1-7".to_string())]);
    a.script.insert("switch:v2-8".to_string(), vec![Act::Ok]);
    let e = gshank_receive::apply::run(&plan(), &mut a);
    assert_eq!(e.outcome, Outcome::Deployed, "trusts the helper's ok: {}", e.message);
    assert!(a.live_i == 0, "`current` is never re-read after a reported success: {:?}", a.calls);
    // And a reported failure with `current` still on the old release does carry on to a refusal.
    let mut a = Attacker::new(&[], &[Some("v1-7".to_string())]);
    a.script.insert("switch:v2-8".to_string(), vec![Act::Fail("broke")]);
    let e = gshank_receive::apply::run(&plan(), &mut a);
    assert_eq!(e.outcome, Outcome::Refused, "{}", e.message);
    assert!(a.calls.ends_with(&["switch:v2-8".to_string(), "start".to_string()]), "{:?}", a.calls);
}

#[test]
fn apply_rechecks_quiet_hours_between_accept_and_apply_but_not_the_freeze() {
    // If it got through: a deploy that started before quiet hours (or a hand-made freeze) would
    // stop the env mid-apply. apply re-checks only quiet hours, once, after preflight and before
    // stop (`may_stop`); the freeze is checked at accept (checks.rs) and not re-checked in apply.
    let (e, a) = go(&plan(), &[]);
    assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
    assert_eq!(a.calls[0..3], ["preflight:v2-8".to_string(), "may-stop".to_string(), "stop".to_string()], "{:?}", a.calls);
    assert_eq!(a.calls.iter().filter(|c| c.as_str() == "may-stop").count(), 1, "the one re-check: {:?}", a.calls);
    assert_eq!(a.steps.iter().position(|s| s == "stopping"), Some(1), "it happens before anything changes: {:?}", a.steps);
    // When the re-check fails, only the preflight has run: nothing was stopped.
    let (e, a) = go(&plan(), &[("may-stop", &[Act::Fail("quiet hours began")])]);
    assert_eq!(e.outcome, Outcome::Refused, "{}", e.message);
    assert_eq!(a.calls, ["preflight:v2-8".to_string(), "may-stop".to_string()], "nothing stopped: {:?}", a.calls);
    assert!(e.idle && e.lock.is_none());
}
