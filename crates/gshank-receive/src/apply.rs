//! The order of a deploy's steps once the machine applies it on its own, and what each
//! failure leads to (docs/receiver-wiring.md, "Steps in `apply-run`"). Pure logic over
//! [`Steps`], so every path is testable; the real steps call the root helper.

use crate::Refused;

/// The root helper's verbs, as `apply-run` uses them. Each returns the helper's output, or
/// why it failed.
pub trait Steps {
    fn preflight(&mut self, release_folder: &str) -> Result<String, Refused>;
    /// Whether the env may be stopped now (quiet hours, checked again just before Stop).
    fn may_stop(&mut self) -> Result<(), Refused>;
    fn stop(&mut self) -> Result<(), Refused>;
    /// Returns the snapshot's `taken` stamp.
    fn snapshot(&mut self) -> Result<i64, Refused>;
    fn switch(&mut self, release_folder: &str) -> Result<(), Refused>;
    fn install(&mut self, release_folder: &str) -> Result<String, Refused>;
    fn start(&mut self) -> Result<(), Refused>;
    fn health(&mut self, release_folder: &str) -> Result<String, Refused>;
    fn restore(&mut self, taken: i64) -> Result<(), Refused>;
    /// Install the confirmed root files (docs/apply-root.md §7). All or nothing: on failure
    /// it has already put back what it changed.
    fn root_install(&mut self) -> Result<(), Refused>;
    /// Put back the root files `root_install` replaced, exactly as they were.
    fn root_restore(&mut self) -> Result<(), Refused>;
    /// A module env: put back the module file this deploy's install replaced (or remove it if
    /// there was none).
    fn module_restore(&mut self) -> Result<(), Refused>;
    /// Start (and enable, as listed) the env's timers: only after a passing health check.
    fn timers(&mut self) -> Result<(), Refused>;
    /// Called as each step begins, so the env's state can say where it is.
    fn at(&mut self, step: &str);
    /// The release folder `current` names now, if any.
    fn live(&mut self) -> Option<String>;
}

/// What `apply-run` is asked to do: facts from the root-owned request file.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The new release's folder in `releases/`.
    pub folder: String,
    /// The release name, which a healthy release's health check must report.
    pub release: String,
    /// The folder `current` names now, if any.
    pub previous: Option<String>,
    /// Its release name, for the health check after a rollback.
    pub previous_release: Option<String>,
    /// The env lists state files to snapshot.
    pub has_state: bool,
    /// The release declared migrations.
    pub migrates: bool,
    /// A failed migrating release is locked in place rather than rolled back.
    pub lock_on_failed_migration: bool,
    /// The approver confirmed root files for this deploy with `gshank-apply-root`: they are
    /// installed after the switch and put back on a rollback.
    pub root: bool,
    /// A module env (docs/module-envs.md): a failure after the switch puts the old module
    /// back and always starts its program again, even on a first deploy.
    pub module: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Deployed,
    /// Nothing changed: the old release still runs.
    Refused,
    RolledBack,
    LockedInPlace,
    /// The machine is in an unknown state: a person must look.
    RollbackFailed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Deployed => "deployed",
            Outcome::Refused => "refused",
            Outcome::RolledBack => "rolled_back",
            Outcome::LockedInPlace => "locked_in_place",
            Outcome::RollbackFailed => "rollback_failed",
        }
    }
}

/// How a deploy ended, and what the env's state must become.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub outcome: Outcome,
    pub message: String,
    /// Lock the env, with this reason.
    pub lock: Option<String>,
    /// The phase may go back to idle (false after RollbackFailed: a person must look).
    pub idle: bool,
}

/// A health check passes only if it ran and reported the expected release, as a word of its
/// own (`v2`) or as `release=v2` (the `/healthz` form a module env's program answers).
pub(crate) fn healthy(out: Result<String, Refused>, release: &str) -> Result<(), Refused> {
    let out = out?;
    if !out.split_whitespace().any(|w| w == release || w.strip_prefix("release=") == Some(release)) {
        return Err(Refused(format!("the health check passed but did not report {release}")));
    }
    Ok(())
}

/// Run steps 3–9 for `plan`.
pub fn run(plan: &Plan, s: &mut dyn Steps) -> Ended {
    let refused = |why: String| Ended { outcome: Outcome::Refused, message: format!("nothing changed: {why}"), lock: None, idle: true };
    let failed_back = |what: String| Ended { outcome: Outcome::RollbackFailed, lock: Some(what.clone()), message: what, idle: false };

    // 3. Preflight, on the new release, before anything changes.
    s.at("preflight");
    if let Err(e) = s.preflight(&plan.folder) {
        return refused(format!("preflight: {}", e.0));
    }
    // Quiet hours may have begun since Accept (upload and unpack take time).
    if let Err(e) = s.may_stop() {
        return refused(e.0);
    }
    // 4–6. Stop, snapshot, switch. A failure here starts the old release again.
    s.at("stopping");
    let before = (|| {
        s.stop().map_err(|e| format!("stop: {}", e.0))?;
        let taken = if plan.has_state {
            s.at("snapshot");
            Some(s.snapshot().map_err(|e| format!("snapshot: {}", e.0))?)
        } else {
            None
        };
        s.at("switching");
        if let Err(e) = s.switch(&plan.folder) {
            // The switch is one rename: if `current` names the new release, it happened even
            // though the helper reported a failure (it died just after), so carry on.
            if s.live().as_deref() != Some(plan.folder.as_str()) {
                return Err(format!("switch: {}", e.0));
            }
        }
        Ok::<_, String>(taken)
    })();
    let taken = match before {
        Ok(t) => t,
        Err(why) => {
            s.at("starting");
            return match s.start() {
                Ok(()) => refused(why),
                Err(e) => failed_back(format!("{why}; starting the old release again failed too: {}", e.0)),
            };
        }
    };
    // 7–9. Root files, install, start, health, on the new release. The units are stopped
    // here, so new root files can't take effect before they've been checked.
    let mut root_installed = false;
    let mut install_began = false;
    let new = (|| {
        if plan.root {
            s.at("root-files");
            s.root_install().map_err(|e| format!("root files: {}", e.0))?;
            root_installed = true;
        }
        s.at("installing");
        install_began = true;
        s.install(&plan.folder).map_err(|e| format!("install: {}", e.0))?;
        s.at("starting");
        s.start().map_err(|e| format!("start: {}", e.0))?;
        s.at("health");
        healthy(s.health(&plan.folder), &plan.release).map_err(|e| format!("health: {}", e.0))?;
        s.at("timers");
        s.timers().map_err(|e| format!("timers: {}", e.0))
    })();
    let why = match new {
        Ok(()) => return Ended { outcome: Outcome::Deployed, message: format!("{} is running", plan.release), lock: None, idle: true },
        Err(why) => why,
    };
    // A failure after the switch.
    let unhealthy = format!("{} unhealthy: {why}", plan.release);
    if plan.module {
        return module_back(plan, s, unhealthy, install_began);
    }
    if plan.migrates && plan.lock_on_failed_migration {
        // Never run old code on a migrated database: leave it, lock, and let a person look.
        return Ended {
            outcome: Outcome::LockedInPlace,
            message: format!("{unhealthy}; left in place (it migrated){}", if root_installed { ", with its new root files" } else { "" }),
            lock: Some(format!("{unhealthy}, left in place")),
            idle: true,
        };
    }
    let (Some(prev), Some(prev_release)) = (&plan.previous, &plan.previous_release) else {
        // A first deploy has nothing to go back to.
        s.at("stopping");
        let stopped = s.stop();
        return match stopped {
            Ok(()) => Ended {
                outcome: Outcome::LockedInPlace,
                message: format!("{unhealthy}; a first deploy has nothing to roll back to, so it is stopped"),
                lock: Some(unhealthy),
                idle: true,
            },
            Err(e) => failed_back(format!("{unhealthy}; stopping it failed too: {}", e.0)),
        };
    };
    s.at("rolling-back");
    let back = (|| {
        s.stop().map_err(|e| format!("stop: {}", e.0))?;
        s.switch(prev).map_err(|e| format!("switch back: {}", e.0))?;
        if root_installed {
            s.root_restore().map_err(|e| format!("putting back the root files: {}", e.0))?;
        }
        if plan.migrates
            && let Some(t) = taken
        {
            s.restore(t).map_err(|e| format!("restore: {}", e.0))?;
        }
        s.start().map_err(|e| format!("start: {}", e.0))?;
        healthy(s.health(prev), prev_release).map_err(|e| format!("health: {}", e.0))?;
        s.timers().map_err(|e| format!("timers: {}", e.0))
    })();
    match back {
        Ok(()) => Ended {
            outcome: Outcome::RolledBack,
            message: format!(
                "{unhealthy}; {prev_release} is back{}{}",
                if plan.migrates && taken.is_some() { ", with its data restored" } else { "" },
                if root_installed { ", and its root files put back" } else { "" }
            ),
            lock: Some(format!("{unhealthy}, rolled back")),
            idle: true,
        },
        Err(e) => failed_back(format!("{unhealthy}; rolling back to {prev_release} failed too ({e})")),
    }
}

/// A module env's failure after the switch (docs/module-envs.md step 5): stop, switch back if
/// there is a release to go back to, put the old module back, each best effort, then always
/// start the program and check its health. It is never left stopped by a deploy's own hand.
fn module_back(plan: &Plan, s: &mut dyn Steps, unhealthy: String, install_began: bool) -> Ended {
    s.at("rolling-back");
    let mut problems = vec![];
    if let Err(e) = s.stop() {
        problems.push(format!("stop: {}", e.0));
    }
    if let Some(prev) = &plan.previous
        && let Err(e) = s.switch(prev)
    {
        problems.push(format!("switch back: {}", e.0));
    }
    if install_began && let Err(e) = s.module_restore() {
        problems.push(format!("putting back the module: {}", e.0));
    }
    s.at("starting");
    if let Err(e) = s.start() {
        problems.push(format!("start: {}", e.0));
    }
    s.at("health");
    let (folder, release) = match (&plan.previous, &plan.previous_release) {
        (Some(f), Some(r)) => (f.as_str(), r.as_str()),
        _ => (plan.folder.as_str(), plan.release.as_str()),
    };
    if let Err(e) = healthy(s.health(folder), release) {
        problems.push(format!("health: {}", e.0));
    }
    if problems.is_empty() {
        let back = if plan.previous.is_some() { "the old module is back" } else { "the module was taken out again" };
        return Ended {
            outcome: Outcome::RolledBack,
            message: format!("{unhealthy}; {back} and the program is healthy"),
            lock: Some(format!("{unhealthy}, rolled back")),
            idle: true,
        };
    }
    let what = format!("{unhealthy}; putting the module back failed too ({}); the program was started again, but may not be running", problems.join("; "));
    Ended { outcome: Outcome::RollbackFailed, lock: Some(what.clone()), message: what, idle: false }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records each call; fails the calls named in `fail` (by "verb" or "verb:folder").
    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        steps: Vec<String>,
        fail: Vec<&'static str>,
        /// What `current` names, as `live` reports it.
        live: Option<String>,
    }

    impl Fake {
        fn go(&mut self, call: String) -> Result<(), Refused> {
            let verb = call.split(':').next().unwrap().to_string();
            self.calls.push(call.clone());
            if self.fail.iter().any(|f| *f == call || *f == verb) {
                return Err(Refused(format!("{call} broke")));
            }
            Ok(())
        }
    }

    impl Steps for Fake {
        fn preflight(&mut self, f: &str) -> Result<String, Refused> {
            self.go(format!("preflight:{f}")).map(|()| String::new())
        }
        fn root_install(&mut self) -> Result<(), Refused> {
            self.go("root-install".into())
        }
        fn root_restore(&mut self) -> Result<(), Refused> {
            self.go("root-restore".into())
        }
        fn module_restore(&mut self) -> Result<(), Refused> {
            self.go("module-restore".into())
        }
        fn may_stop(&mut self) -> Result<(), Refused> {
            if self.fail.contains(&"may_stop") {
                return Err(Refused("quiet hours began".into()));
            }
            Ok(())
        }
        fn stop(&mut self) -> Result<(), Refused> {
            self.go("stop".into())
        }
        fn snapshot(&mut self) -> Result<i64, Refused> {
            self.go("snapshot".into()).map(|()| 42)
        }
        fn switch(&mut self, f: &str) -> Result<(), Refused> {
            self.go(format!("switch:{f}"))
        }
        fn install(&mut self, f: &str) -> Result<String, Refused> {
            self.go(format!("install:{f}")).map(|()| String::new())
        }
        fn start(&mut self) -> Result<(), Refused> {
            self.go("start".into())
        }
        fn health(&mut self, f: &str) -> Result<String, Refused> {
            // A health check reports the release of the folder it runs in: "v2-8" runs v2.
            self.go(format!("health:{f}")).map(|()| format!("ok release={}", f.split('-').next().unwrap()))
        }
        fn restore(&mut self, t: i64) -> Result<(), Refused> {
            self.go(format!("restore:{t}"))
        }
        fn timers(&mut self) -> Result<(), Refused> {
            self.go("timers".into())
        }
        fn at(&mut self, step: &str) {
            self.steps.push(step.into());
        }
        fn live(&mut self) -> Option<String> {
            self.live.clone()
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

    fn go(p: &Plan, fail: &[&'static str]) -> (Ended, Vec<String>) {
        let mut f = Fake { fail: fail.to_vec(), ..Fake::default() };
        let e = run(p, &mut f);
        (e, f.calls)
    }

    #[test]
    fn root_files_go_in_after_the_switch_and_come_out_on_a_rollback() {
        let (e, calls) = go(&rooted(), &[]);
        assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
        assert_eq!(calls, ["preflight:v2-8", "stop", "snapshot", "switch:v2-8", "root-install", "install:v2-8", "start", "health:v2-8", "timers"]);

        let (e, calls) = go(&rooted(), &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
        assert!(e.message.contains("root files put back"), "{}", e.message);
        let back = calls.iter().position(|c| c == "switch:v1-7").unwrap();
        let restore = calls.iter().position(|c| c == "root-restore").unwrap();
        let start = calls.iter().rposition(|c| c == "start").unwrap();
        assert!(back < restore && restore < start, "{calls:?}");
    }

    #[test]
    fn a_root_install_that_failed_undid_itself_so_nothing_restores_it() {
        let (e, calls) = go(&rooted(), &["root-install"]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
        assert!(e.message.contains("root files:"), "{}", e.message);
        assert!(!calls.iter().any(|c| c == "root-restore" || c.starts_with("install:")), "{calls:?}");
    }

    #[test]
    fn a_failed_root_restore_is_a_failed_rollback() {
        let (e, _) = go(&rooted(), &["health:v2-8", "root-restore"]);
        assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
        assert!(e.message.contains("putting back the root files"), "{}", e.message);
    }

    #[test]
    fn root_files_stay_with_a_release_locked_in_place() {
        let p = Plan { migrates: true, lock_on_failed_migration: true, ..rooted() };
        let (e, calls) = go(&p, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::LockedInPlace);
        assert!(e.message.contains("with its new root files"), "{}", e.message);
        assert!(!calls.iter().any(|c| c == "root-restore"));
        let first = Plan { previous: None, previous_release: None, ..rooted() };
        let (e, calls) = go(&first, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::LockedInPlace);
        assert!(!calls.iter().any(|c| c == "root-restore"));
    }

    #[test]
    fn a_healthy_deploy_runs_every_step_in_order() {
        let (e, calls) = go(&plan(), &[]);
        assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
        assert_eq!(calls, ["preflight:v2-8", "stop", "snapshot", "switch:v2-8", "install:v2-8", "start", "health:v2-8", "timers"]);
        assert!(e.lock.is_none() && e.idle);
    }

    #[test]
    fn no_snapshot_without_state() {
        let p = Plan { has_state: false, ..plan() };
        let (_, calls) = go(&p, &[]);
        assert!(!calls.contains(&"snapshot".to_string()));
    }

    #[test]
    fn quiet_hours_that_began_since_accept_stop_it_before_anything_changes() {
        let (e, calls) = go(&plan(), &["may_stop"]);
        assert_eq!(e.outcome, Outcome::Refused);
        assert_eq!(calls, ["preflight:v2-8"], "nothing stopped");
        assert!(e.message.contains("quiet hours"));
    }

    #[test]
    fn a_switch_that_happened_but_reported_failure_carries_on() {
        let mut f = Fake { fail: vec!["switch"], live: Some("v2-8".into()), ..Fake::default() };
        let e = run(&plan(), &mut f);
        assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
        assert!(f.calls.contains(&"install:v2-8".to_string()));
    }

    #[test]
    fn a_failed_preflight_changes_nothing() {
        let (e, calls) = go(&plan(), &["preflight"]);
        assert_eq!(e.outcome, Outcome::Refused);
        assert_eq!(calls, ["preflight:v2-8"]);
    }

    #[test]
    fn failures_before_the_switch_start_the_old_release_again() {
        for (fail, last_before_start) in [("stop", "stop"), ("snapshot", "snapshot"), ("switch", "switch:v2-8")] {
            let (e, calls) = go(&plan(), &[fail]);
            assert_eq!(e.outcome, Outcome::Refused, "{fail}");
            let i = calls.iter().position(|c| c == last_before_start).unwrap();
            assert_eq!(calls[i + 1..], ["start"], "{fail}: {calls:?}");
            assert!(e.idle && e.lock.is_none());
        }
        // ... and if starting the old one fails too, a person must look.
        let (e, _) = go(&plan(), &["switch", "start"]);
        assert_eq!(e.outcome, Outcome::RollbackFailed);
        assert!(!e.idle && e.lock.is_some());
    }

    #[test]
    fn failures_after_the_switch_roll_back_and_lock() {
        for fail in ["install", "health:v2-8"] {
            let (e, calls) = go(&plan(), &[fail]);
            assert_eq!(e.outcome, Outcome::RolledBack, "{fail}");
            assert!(calls.ends_with(&["stop".into(), "switch:v1-7".into(), "start".into(), "health:v1-7".into(), "timers".into()]), "{fail}: {calls:?}");
            assert_eq!(calls.iter().filter(|c| *c == "timers").count(), 1, "timers only after a passing health check: {calls:?}");
            assert!(!calls.iter().any(|c| c.starts_with("restore")), "no migration, no restore");
            assert!(e.lock.is_some() && e.idle);
        }
    }

    #[test]
    fn a_health_check_that_does_not_report_the_release_is_unhealthy() {
        // The new folder's health reports "v9", not "v2".
        let p = Plan { folder: "v9-8".into(), ..plan() };
        let (e, _) = go(&p, &[]);
        assert_eq!(e.outcome, Outcome::RolledBack);
        assert!(e.message.contains("did not report v2"), "{}", e.message);
    }

    #[test]
    fn a_migrating_release_restores_its_snapshot_on_rollback() {
        let p = Plan { migrates: true, ..plan() };
        let (e, calls) = go(&p, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::RolledBack);
        assert!(calls.ends_with(&["stop".into(), "switch:v1-7".into(), "restore:42".into(), "start".into(), "health:v1-7".into(), "timers".into()]), "{calls:?}");
        assert!(e.message.contains("data restored"));
    }

    #[test]
    fn a_migrating_release_set_to_lock_stays_in_place() {
        let p = Plan { migrates: true, lock_on_failed_migration: true, ..plan() };
        let (e, calls) = go(&p, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::LockedInPlace);
        assert_eq!(calls.last().unwrap(), "health:v2-8", "nothing after: the old code never meets the migrated data");
        assert!(e.lock.is_some());
    }

    #[test]
    fn a_first_deploy_that_fails_is_stopped_and_locked() {
        let p = Plan { previous: None, previous_release: None, ..plan() };
        let (e, calls) = go(&p, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::LockedInPlace);
        assert_eq!(calls.last().unwrap(), "stop");
    }

    #[test]
    fn a_rollback_that_fails_needs_a_person() {
        for fail in [&["install", "switch:v1-7"][..], &["install", "restore"], &["health:v2-8", "health:v1-7"]] {
            let p = Plan { migrates: true, ..plan() };
            let (e, _) = go(&p, fail);
            assert_eq!(e.outcome, Outcome::RollbackFailed, "{fail:?}");
            assert!(!e.idle && e.lock.is_some());
        }
    }

    #[test]
    fn the_steps_are_reported_as_they_begin() {
        let mut f = Fake::default();
        run(&plan(), &mut f);
        assert_eq!(f.steps, ["preflight", "stopping", "snapshot", "switching", "installing", "starting", "health", "timers"]);
    }

    fn module() -> Plan {
        Plan { module: true, has_state: false, ..plan() }
    }

    #[test]
    fn a_module_deploy_runs_the_usual_steps() {
        let (e, calls) = go(&module(), &[]);
        assert_eq!(e.outcome, Outcome::Deployed, "{}", e.message);
        assert_eq!(calls, ["preflight:v2-8", "stop", "switch:v2-8", "install:v2-8", "start", "health:v2-8", "timers"]);
    }

    #[test]
    fn a_failed_module_goes_back_and_the_program_is_started_again() {
        let (e, calls) = go(&module(), &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
        let i = calls.iter().rposition(|c| c == "stop").unwrap();
        assert_eq!(calls[i..], ["stop", "switch:v1-7", "module-restore", "start", "health:v1-7"]);
        assert!(e.message.contains("old module is back"), "{}", e.message);
        assert!(e.lock.is_some() && e.idle);
    }

    #[test]
    fn a_failed_first_module_deploy_takes_it_out_and_starts_the_program() {
        let first = Plan { previous: None, previous_release: None, ..module() };
        let (e, calls) = go(&first, &["install"]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
        let i = calls.iter().position(|c| c == "install:v2-8").unwrap();
        assert_eq!(calls[i + 1..], ["stop", "module-restore", "start", "health:v2-8"], "never left stopped");
        assert!(e.message.contains("taken out again"), "{}", e.message);
    }

    #[test]
    fn a_failed_module_restore_still_starts_the_program() {
        let (e, calls) = go(&module(), &["install", "module-restore"]);
        assert_eq!(e.outcome, Outcome::RollbackFailed, "{}", e.message);
        let r = calls.iter().position(|c| c == "module-restore").unwrap();
        assert_eq!(calls[r + 1..], ["start", "health:v1-7"]);
        assert!(e.message.contains("putting back the module") && !e.idle, "{}", e.message);
        // ... and a failed switch back too.
        let (e, calls) = go(&module(), &["install", "switch:v1-7"]);
        assert_eq!(e.outcome, Outcome::RollbackFailed);
        assert!(calls.ends_with(&["module-restore".into(), "start".into(), "health:v1-7".into()]), "{calls:?}");
    }

    #[test]
    fn a_module_env_never_locks_in_place_or_restores_data() {
        let p = Plan { migrates: true, lock_on_failed_migration: true, has_state: true, ..module() };
        let (e, calls) = go(&p, &["health:v2-8"]);
        assert_eq!(e.outcome, Outcome::RolledBack, "{}", e.message);
        assert!(!calls.iter().any(|c| c.starts_with("restore:")), "{calls:?}");
    }

    #[test]
    fn health_output_forms() {
        assert!(healthy(Ok("v2".into()), "v2").is_ok());
        assert!(healthy(Ok("ok release=v2 commit=abc schema=7".into()), "v2").is_ok());
        for bad in ["ok release=v21", "v2x", "ok", "release=v1 v20", "release=", "notv2"] {
            assert!(healthy(Ok(bad.into()), "v2").is_err(), "{bad}");
        }
    }
}
