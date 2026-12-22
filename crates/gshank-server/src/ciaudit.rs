//! The audit's decisions, as pure functions (docs/push-checks.md §3). No thread, no git,
//! no timer: `judge` takes one round of `git ls-remote` and says what changed; `metrics`
//! renders the gauges the monitoring reads. The `list_main` job owns the timer, the git
//! call and the deploy keys; this file only decides.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::metrics::esc;

/// The problem an audit found, or `None` when `main` is fine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    /// `main` holds a commit no passing check covered.
    Unchecked,
    /// `ls-remote` failed or `main` is missing.
    Unaudited,
    /// The project has no deploy key, so the audit can't see it.
    Skipped,
}

/// One line for the audit log, produced only when a project's state changes — once, not
/// every 15 minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLine {
    pub project: String,
    pub kind: AuditKind,
    /// The `main` commit, for an [`AuditKind::Unchecked`] line.
    pub commit: Option<String>,
    /// What `ls-remote` said, for an [`AuditKind::Unaudited`] line.
    pub detail: Option<String>,
}

impl AuditLine {
    /// The human-readable detail, worded as the monitoring's rules (docs/push-checks.md §3).
    pub fn message(&self) -> String {
        match self.kind {
            AuditKind::Unchecked => match &self.commit {
                Some(c) => format!("main of {} holds a commit no passing check covered: {c}", self.project),
                None => format!("main of {} holds a commit no passing check covered", self.project),
            },
            AuditKind::Unaudited => match &self.detail {
                Some(d) => format!("Greenshank can't see {}'s main: {d}", self.project),
                None => format!("Greenshank can't see {}'s main", self.project),
            },
            AuditKind::Skipped => format!("{} has no deploy key; the audit skips it", self.project),
        }
    }
}

/// The newest release tag's audit state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagState {
    pub name: String,
    /// The tag's commit has no passing check.
    pub unchecked: bool,
}

/// A project's audit state, carried between rounds by the `list_main` job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// `main` exists but holds a commit no passing check covered.
    pub unchecked: bool,
    /// The last `main` commit seen: a round that can't see `main` judges this one again, so an
    /// alert holds through an outage yet clears once that commit is checked (`--record`).
    pub main_commit: Option<String>,
    /// When the current unchecked streak began; `None` while `main` is fine.
    pub unchecked_since_ms: Option<u64>,
    /// The last audit ran: `ls-remote` succeeded and `main` exists.
    pub audited_ok: bool,
    /// When the audit last ran; `None` until the first success.
    pub last_success_ms: Option<u64>,
    /// The newest release tag, and whether its commit is unchecked.
    pub tag: Option<TagState>,
    /// The problem last noted in the audit log; `None` when fine or never noted.
    pub noted: Option<AuditKind>,
}

impl State {
    /// A project that has never been audited.
    pub fn fresh() -> Self {
        State { unchecked: false, main_commit: None, unchecked_since_ms: None, audited_ok: false, last_success_ms: None, tag: None, noted: None }
    }
}

/// The problem the round's result amounts to, or `None` when `main` is fine.
fn kind_of(audited_ok: bool, unchecked: bool, skipped: bool) -> Option<AuditKind> {
    if skipped {
        Some(AuditKind::Skipped)
    } else if !audited_ok {
        Some(AuditKind::Unaudited)
    } else if unchecked {
        Some(AuditKind::Unchecked)
    } else {
        None
    }
}

/// A problem newly appeared (or changed): the line to note, or `None`.
fn line_if_changed(project: &str, current: Option<AuditKind>, prev: &State, commit: Option<String>, detail: Option<String>) -> Option<AuditLine> {
    current.filter(|k| Some(*k) != prev.noted).map(|kind| AuditLine { project: project.to_string(), kind, commit, detail })
}

/// One round of the audit for a project that has a deploy key: the new state and, when the
/// state changed, the audit line. `ls_remote` is `Ok(Some(commit))` when `main` is at
/// `commit`, `Ok(None)` when `main` is missing, `Err(what)` when `ls-remote` failed.
/// `passed(commit)` says whether a passing check of that exact commit is recorded (any kind).
/// `now_ms` is the round's time, supplied by the caller so this stays a pure function.
pub fn judge(project: &str, now_ms: u64, ls_remote: Result<Option<String>, String>, passed: impl Fn(&str) -> bool, prev: &State) -> (State, Option<AuditLine>) {
    // A round that couldn't see `main` keeps what the last one found: an error must never
    // clear a firing "unchecked" alert.
    let held = || prev.main_commit.as_deref().is_some_and(|c| !passed(c));
    let (audited_ok, unchecked, commit, detail) = match ls_remote {
        Ok(Some(commit)) => (true, !passed(&commit), Some(commit), None),
        Ok(None) => (false, held(), None, Some("main is missing".to_string())),
        Err(e) => (false, held(), None, Some(e)),
    };
    let main_commit = commit.clone().or_else(|| prev.main_commit.clone());

    // Keep the streak's start while `main` stays unchecked; start it now when it begins.
    let unchecked_since_ms = if unchecked { Some(prev.unchecked_since_ms.unwrap_or(now_ms)) } else { None };
    // Every audit that ran (ls-remote saw `main`) is a success; a failed round keeps the old one.
    let last_success_ms = if audited_ok { Some(now_ms) } else { prev.last_success_ms };

    let current = kind_of(audited_ok, unchecked, false);
    // `main` moved from one unchecked commit to another: note the new commit too.
    let moved = current == Some(AuditKind::Unchecked) && prev.noted == current && commit.is_some() && commit != prev.main_commit;
    let line = if moved { current.map(|kind| AuditLine { project: project.to_string(), kind, commit, detail }) } else { line_if_changed(project, current, prev, commit, detail) };
    let state = State { unchecked, main_commit, unchecked_since_ms, audited_ok, last_success_ms, tag: prev.tag.clone(), noted: current };
    (state, line)
}

/// A project without a deploy key: the audit can't see it. Noted once.
pub fn skipped(project: &str, passed: impl Fn(&str) -> bool, prev: &State) -> (State, Option<AuditLine>) {
    let current = Some(AuditKind::Skipped);
    let line = line_if_changed(project, current, prev, None, None);
    // The inherited alert: the last-seen commit still has no passing check.
    let still_unchecked = prev.main_commit.as_deref().is_some_and(|c| !passed(c));
    let state = State {
        unchecked: still_unchecked,
        main_commit: prev.main_commit.clone(),
        unchecked_since_ms: prev.unchecked_since_ms.filter(|_| still_unchecked),
        audited_ok: false,
        last_success_ms: prev.last_success_ms, // the audit did not run; keep the old success
        tag: prev.tag.clone(),
        noted: current,
    };
    (state, line)
}

/// The newest release tag's audit state: unchecked while its commit has no passing check.
pub fn tag_state(name: &str, commit: &str, passed: impl Fn(&str) -> bool) -> TagState {
    TagState { name: name.to_string(), unchecked: !passed(commit) }
}

/// The five series of docs/push-checks.md §3, each labelled `service="greenshank"`, in
/// Prometheus textfile format. Timestamps are in seconds. The last-success line is left out
/// for a project that has never succeeded, so an alert on its age can't fire at once.
pub fn metrics(states: &BTreeMap<String, State>) -> String {
    let mut o = String::new();
    // `writeln!` to a `String` never fails.
    help_type(&mut o, "greenshank_main_unchecked", "1 while a project's main holds a commit no passing check covered.");
    for (project, s) in states {
        let _ = writeln!(o, "greenshank_main_unchecked{{service=\"greenshank\",project=\"{}\"}} {}", esc(project), u8::from(s.unchecked));
    }
    help_type(&mut o, "greenshank_main_unchecked_since_timestamp_seconds", "When the current unchecked streak began.");
    for (project, s) in states {
        if let Some(ms) = s.unchecked_since_ms {
            let _ = writeln!(o, "greenshank_main_unchecked_since_timestamp_seconds{{service=\"greenshank\",project=\"{}\"}} {}", esc(project), ms / 1000);
        }
    }
    // One series per project, 0 once checked, never absent and never relabelled: the monitoring holds
    // a firing alert through a missing series, and a newer tag would strand the old one's. The
    // tag's name goes in a separate info series.
    help_type(&mut o, "greenshank_tag_unchecked", "1 while a project's newest release tag was never checked.");
    for (project, s) in states {
        if let Some(tag) = &s.tag {
            let _ = writeln!(o, "greenshank_tag_unchecked{{service=\"greenshank\",project=\"{}\"}} {}", esc(project), u8::from(tag.unchecked));
        }
    }
    help_type(&mut o, "greenshank_tag_unchecked_info", "The newest release tag the audit looked at.");
    for (project, s) in states {
        if let Some(tag) = &s.tag {
            let _ = writeln!(o, "greenshank_tag_unchecked_info{{service=\"greenshank\",project=\"{}\",tag=\"{}\"}} 1", esc(project), esc(&tag.name));
        }
    }
    help_type(&mut o, "greenshank_ci_audit_ok", "1 after a successful audit, 0 when it fails or is skipped.");
    for (project, s) in states {
        let _ = writeln!(o, "greenshank_ci_audit_ok{{service=\"greenshank\",project=\"{}\"}} {}", esc(project), u8::from(s.audited_ok));
    }
    help_type(&mut o, "greenshank_ci_audit_last_success_timestamp_seconds", "When the audit last saw a project's main.");
    for (project, s) in states {
        if let Some(ms) = s.last_success_ms {
            let _ = writeln!(o, "greenshank_ci_audit_last_success_timestamp_seconds{{service=\"greenshank\",project=\"{}\"}} {}", esc(project), ms / 1000);
        }
    }
    o
}

/// A series' `# HELP` and `# TYPE` lines.
fn help_type(o: &mut String, name: &str, help: &str) {
    let _ = writeln!(o, "# HELP {name} {help}");
    let _ = writeln!(o, "# TYPE {name} gauge");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn always_passed() -> impl Fn(&str) -> bool {
        |_| true
    }
    fn never_passed() -> impl Fn(&str) -> bool {
        |_| false
    }
    fn passed_only(c: &str) -> impl Fn(&str) -> bool + '_ {
        move |x| x == c
    }

    fn states(pairs: &[(&str, &State)]) -> BTreeMap<String, State> {
        let mut m = BTreeMap::new();
        for (k, v) in pairs {
            m.insert(k.to_string(), State::clone(v));
        }
        m
    }

    #[test]
    fn a_passed_main_is_fine() {
        let prev = State::fresh();
        let (s, line) = judge("hello", 1_000, Ok(Some("c1".into())), always_passed(), &prev);
        assert!(line.is_none(), "a fine main notes nothing");
        assert!(s.audited_ok && !s.unchecked);
        assert_eq!(s.last_success_ms, Some(1_000));
        assert_eq!(s.noted, None);
    }

    #[test]
    fn an_unchecked_main_goes_to_one_and_back_to_zero() {
        // Round 1: `main` is unchecked. Metric 1, a line, and the streak's start is noted.
        let (s1, line1) = judge("hello", 1_000, Ok(Some("c1".into())), never_passed(), &State::fresh());
        assert_eq!(line1.unwrap().kind, AuditKind::Unchecked);
        assert_eq!(s1.unchecked_since_ms, Some(1_000));
        let m1 = metrics(&states(&[("hello", &s1)]));
        assert!(m1.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"hello\"} 1"), "{m1}");
        assert!(m1.contains("greenshank_main_unchecked_since_timestamp_seconds{service=\"greenshank\",project=\"hello\"} 1"), "{m1}");

        // Still unchecked: the streak keeps its start, and no second line is noted.
        let (s2, line2) = judge("hello", 1_900_000, Ok(Some("c1".into())), never_passed(), &s1);
        assert!(line2.is_none(), "still unchecked: no repeat line");
        assert_eq!(s2.unchecked_since_ms, Some(1_000), "the streak's start is kept");

        // Round 3: checked again. Metric back to 0, the since line goes away, no line.
        let (s3, line3) = judge("hello", 2_000_000, Ok(Some("c1".into())), always_passed(), &s2);
        assert!(line3.is_none());
        assert!(!s3.unchecked && s3.unchecked_since_ms.is_none());
        let m3 = metrics(&states(&[("hello", &s3)]));
        assert!(m3.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"hello\"} 0"), "{m3}");
        assert!(!m3.contains("greenshank_main_unchecked_since_timestamp_seconds{"), "the since sample is gone\n{m3}");
    }

    #[test]
    fn a_failed_or_missing_main_is_unaudited_with_one_line() {
        // A failed ls-remote notes once.
        let (s1, line1) = judge("hello", 1_000, Err("ssh timed out".into()), never_passed(), &State::fresh());
        assert_eq!(line1.as_ref().unwrap().kind, AuditKind::Unaudited);
        assert!(!s1.audited_ok);

        // The next failing round notes nothing.
        let (s2, line2) = judge("hello", 1_900_000, Err("ssh timed out".into()), never_passed(), &s1);
        assert!(line2.is_none(), "not one every 15 minutes");

        // A missing main is the same kind, so it notes nothing either.
        let (_s3, line3) = judge("hello", 2_000_000, Ok(None), never_passed(), &s2);
        assert!(line3.is_none());

        let m = metrics(&states(&[("hello", &s2)]));
        assert!(m.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "{m}");
    }

    #[test]
    fn an_unchecked_main_stays_unchecked_through_a_failed_round() {
        let (s1, _) = judge("p", 1_000, Ok(Some("c1".into())), never_passed(), &State::fresh());
        for round in [Err("ssh: Could not resolve host".to_string()), Ok(None)] {
            let (s2, _) = judge("p", 2_000, round, never_passed(), &s1);
            assert!(s2.unchecked && s2.unchecked_since_ms == Some(1_000), "{s2:?}");
            let m = metrics(&states(&[("p", &s2)]));
            assert!(m.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"p\"} 1"), "{m}");
        }
        let (s3, _) = skipped("p", never_passed(), &s1);
        assert!(s3.unchecked, "a lost key must not clear the alert either");
        // But once that commit is checked (`--record`), the alert clears without seeing main.
        let (s4, _) = judge("p", 3_000, Err("down".into()), always_passed(), &s1);
        assert!(!s4.unchecked && s4.unchecked_since_ms.is_none(), "{s4:?}");
        let (s5, _) = skipped("p", always_passed(), &s1);
        assert!(!s5.unchecked, "{s5:?}");
    }

    #[test]
    fn a_project_without_a_key_is_skipped_once() {
        let (s1, line1) = skipped("hello", never_passed(), &State::fresh());
        assert_eq!(line1.as_ref().unwrap().kind, AuditKind::Skipped);
        assert!(!s1.audited_ok);

        let (_s2, line2) = skipped("hello", never_passed(), &s1);
        assert!(line2.is_none(), "a skip is noted once");

        let m = metrics(&states(&[("hello", &s1)]));
        assert!(m.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "{m}");
    }

    #[test]
    fn the_last_success_is_absent_until_the_first_success() {
        let m = metrics(&states(&[("hello", &State::fresh())]));
        assert!(!m.contains("greenshank_ci_audit_last_success_timestamp_seconds{"), "none before the first success\n{m}");
        assert!(m.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "present from the start\n{m}");

        let (s, _line) = judge("hello", 4_200, Ok(Some("c1".into())), always_passed(), &State::fresh());
        let m = metrics(&states(&[("hello", &s)]));
        assert!(m.contains("greenshank_ci_audit_last_success_timestamp_seconds{service=\"greenshank\",project=\"hello\"} 4"), "{m}");

        // A later failing round keeps the old success, so its age can be alerted on.
        let (s2, _line2) = judge("hello", 8_000, Err("down".into()), always_passed(), &s);
        assert_eq!(s2.last_success_ms, Some(4_200));
        let m = metrics(&states(&[("hello", &s2)]));
        assert!(m.contains("greenshank_ci_audit_last_success_timestamp_seconds{service=\"greenshank\",project=\"hello\"} 4"), "{m}");
    }

    #[test]
    fn an_unchecked_new_tag_sets_its_gauge() {
        let tag = tag_state("v39", "ctag", never_passed());
        let s = State { tag: Some(tag), ..State::fresh() };
        let m = metrics(&states(&[("hello", &s)]));
        assert!(m.contains("greenshank_tag_unchecked{service=\"greenshank\",project=\"hello\"} 1"), "{m}");
        assert!(m.contains("greenshank_tag_unchecked_info{service=\"greenshank\",project=\"hello\",tag=\"v39\"} 1"), "{m}");

        // A checked tag reads 0, not absent: the monitoring would hold a firing alert through a gap.
        let tag = tag_state("v39", "ctag", always_passed());
        let s = State { tag: Some(tag), ..State::fresh() };
        let m = metrics(&states(&[("hello", &s)]));
        assert!(m.contains("greenshank_tag_unchecked{service=\"greenshank\",project=\"hello\"} 0"), "{m}");
    }

    #[test]
    fn only_the_commit_that_is_passed_counts() {
        // A different commit than the one that passed is unchecked.
        let (s, line) = judge("hello", 1_000, Ok(Some("c2".into())), passed_only("c1"), &State::fresh());
        assert!(s.unchecked && line.is_some());
        // The commit that passed is fine.
        let (s2, line2) = judge("hello", 2_000, Ok(Some("c1".into())), passed_only("c1"), &State::fresh());
        assert!(!s2.unchecked && line2.is_none());
    }

    #[test]
    fn the_line_is_worded_as_mons_rules() {
        let u = AuditLine { project: "hello".into(), kind: AuditKind::Unchecked, commit: Some("abc123".into()), detail: None };
        assert_eq!(u.message(), "main of hello holds a commit no passing check covered: abc123");
        let u2 = AuditLine { project: "hello".into(), kind: AuditKind::Unchecked, commit: None, detail: None };
        assert_eq!(u2.message(), "main of hello holds a commit no passing check covered");
        let a = AuditLine { project: "hello".into(), kind: AuditKind::Unaudited, commit: None, detail: Some("ssh timed out".into()) };
        assert_eq!(a.message(), "Greenshank can't see hello's main: ssh timed out");
        let a2 = AuditLine { project: "hello".into(), kind: AuditKind::Unaudited, commit: None, detail: None };
        assert_eq!(a2.message(), "Greenshank can't see hello's main");
        let k = AuditLine { project: "hello".into(), kind: AuditKind::Skipped, commit: None, detail: None };
        assert_eq!(k.message(), "hello has no deploy key; the audit skips it");
    }

    #[test]
    fn main_moving_to_another_unchecked_commit_notes_the_new_commit() {
        let (s1, l1) = judge("p", 1_000, Ok(Some("c1".into())), never_passed(), &State::fresh());
        assert_eq!(l1.unwrap().commit.as_deref(), Some("c1"));
        // The same commit again: still no line.
        let (s2, l2) = judge("p", 2_000, Ok(Some("c1".into())), never_passed(), &s1);
        assert!(l2.is_none());
        // A new unchecked commit: a new line naming it, and the streak keeps its start.
        let (s3, l3) = judge("p", 3_000, Ok(Some("c2".into())), never_passed(), &s2);
        let l3 = l3.expect("the new commit is noted too");
        assert_eq!(l3.kind, AuditKind::Unchecked);
        assert_eq!(l3.commit.as_deref(), Some("c2"));
        assert_eq!(s3.unchecked_since_ms, Some(1_000), "the streak started at c1");
        assert_eq!(s3.main_commit.as_deref(), Some("c2"));
    }

    #[test]
    fn a_state_change_between_problems_notes_the_new_one() {
        // Unchecked, then the audit itself fails: the kind changed, so a line is noted.
        let (s1, _l1) = judge("hello", 1_000, Ok(Some("c1".into())), never_passed(), &State::fresh());
        let (s2, line2) = judge("hello", 2_000, Err("down".into()), never_passed(), &s1);
        assert_eq!(line2.as_ref().unwrap().kind, AuditKind::Unaudited);
        assert_eq!(s2.noted, Some(AuditKind::Unaudited));
    }
}
