//! The push audit's `list_main` job (docs/push-checks.md §3): what the state says,
//! which audit line is noted, and the gauges the monitoring reads. The git call is a fake runner, so
//! the test never touches a real remote; the database and the state table are the real ones.

use gshank_server::build::{Action, Dirs, Job, JobResult, Runner};
use gshank_server::ciaudit;
use gshank_server::db;
use gshank_server::worker;
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// What the fake runner answers when asked for `refs/heads/main`.
#[derive(Clone)]
enum LsRemote {
    /// `main` is at this commit.
    MainAt(String),
    /// `main` is missing.
    NoMain,
    /// `ls-remote` itself failed, with this message.
    Fail(String),
}
impl Default for LsRemote {
    fn default() -> Self {
        LsRemote::Fail("the runner is unconfigured".to_string())
    }
}

/// A runner that only serves the audit's `git ls-remote`, with a controlled answer and a
/// call counter (a skipped project must never reach it).
struct AuditRunner {
    ls: Mutex<Option<LsRemote>>,
    calls: AtomicU64,
}

impl AuditRunner {
    /// The controlled answer for the next `ls-remote`.
    fn set(&self, b: LsRemote) {
        *self.ls.lock().unwrap() = Some(b);
    }
    /// How many git calls it made (0 for a skipped project).
    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Default for AuditRunner {
    fn default() -> Self {
        AuditRunner { ls: Mutex::new(None), calls: AtomicU64::new(0) }
    }
}

impl Runner for AuditRunner {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        let dir = &d.job(tag);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let is_ls = matches!(&job.action, Action::Run { argv, .. } if argv.iter().any(|a| a == "ls-remote"));
        assert!(is_ls, "the audit runs only ls-remote, got {job:?}");
        std::fs::create_dir_all(dir).unwrap();
        match self.ls.lock().unwrap().clone().unwrap_or_default() {
            LsRemote::MainAt(commit) => {
                std::fs::write(dir.join("log"), format!("{commit}\trefs/heads/main\n")).unwrap();
                Ok(JobResult { ok: true, timed_out: false, records: vec![] })
            }
            LsRemote::NoMain => {
                std::fs::write(dir.join("log"), "").unwrap();
                Ok(JobResult { ok: true, timed_out: false, records: vec![] })
            }
            LsRemote::Fail(msg) => {
                std::fs::write(dir.join("log"), &msg).unwrap();
                Ok(JobResult { ok: false, timed_out: false, records: vec![] })
            }
        }
    }
}

/// A 40-hex commit: `ch` repeated, where `ch` is a hex digit.
fn commit(ch: char) -> String {
    assert!(ch.is_ascii_hexdigit());
    ch.to_string().repeat(40)
}

/// A world: a temp database, `Dirs` whose ssh deploy key is present only when `with_key`, and
/// the audit's runner (concrete, so the test can steer it) plus the same thing as the
/// `Arc<dyn Runner>` the audit takes.
struct World {
    _d: tempfile::TempDir,
    db_path: PathBuf,
    db: Connection,
    dirs: Arc<Dirs>,
    ar: Arc<AuditRunner>,
    r: Arc<dyn Runner>,
}

fn world(with_key: bool) -> World {
    let t = tempfile::tempdir().unwrap();
    let p = |s: &str| t.path().join(s);
    for s in ["mirrors", "builds", "steps", "cargo", "keys"] {
        std::fs::create_dir_all(p(s)).unwrap();
    }
    let keys = p("keys");
    if with_key {
        std::fs::write(keys.join("hello"), b"deploy key").unwrap();
    }
    let dirs = Arc::new(Dirs {
        mirrors: p("mirrors"),
        builds: p("builds"),
        steps: p("steps"),
        results: p("results"),
        cargo_home: p("cargo"),
        toolchain: p("toolchain"),
        artifacts: p("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: BTreeMap::new(),
        // The server can only see whether a keys folder is configured, not inside it.
        repo_keys: with_key.then_some(keys),
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
    });
    let db_path = t.path().join("g.db");
    let db = db::open(&db_path).unwrap();
    let ar = Arc::new(AuditRunner::default());
    let r: Arc<dyn Runner> = ar.clone();
    World { _d: t, db_path, db, dirs, ar, r }
}

/// A recorded passing check of `commit` (the audit's "covered" test).
fn add_pass(c: &Connection, commit: &str) {
    db::add_push_check(
        c,
        1,
        &db::NewPushCheck {
            actor: "alice".into(),
            remote: "git@x:hello.git".into(),
            commit: commit.into(),
            refs: vec!["refs/heads/main".into()],
            verdict: "passed".into(),
            kind: "push".into(),
            dirty: false,
            run_id: "c-1".into(),
            steps_hash: "h".into(),
            gshank_build: "dev".into(),
        },
    )
    .unwrap();
}

/// The audit's own log lines (the `list_main` job's), newest first. The job is the `actor`;
/// `via` is `server` for every server-side line.
fn list_main_lines(c: &Connection) -> Vec<db::AuditEntry> {
    db::recent_audit(c, 100).unwrap().into_iter().filter(|e| e.actor == "list_main").collect()
}

/// The gauges the metrics writer would render for the current state.
fn gauges(c: &Connection) -> String {
    ciaudit::metrics(&db::load_audit_states(c).unwrap())
}

#[test]
fn a_passed_main_is_fine() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let main = commit('a');
    add_pass(&w.db, &main);
    w.ar.set(LsRemote::MainAt(main.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();

    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(s.audited_ok && !s.unchecked, "{s:?}");
    assert_eq!(s.last_success_ms, Some(1_000));
    assert!(list_main_lines(&w.db).is_empty(), "a fine main notes nothing: {:?}", list_main_lines(&w.db));
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"hello\"} 0"), "{g}");
    assert!(g.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 1"), "{g}");
    assert!(g.contains("greenshank_ci_audit_last_success_timestamp_seconds{service=\"greenshank\",project=\"hello\"} 1"), "{g}");
}

#[test]
fn an_unchecked_main_goes_to_one_and_back_to_zero() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let main = commit('b');
    w.ar.set(LsRemote::MainAt(main.clone()));

    // Round 1: no passing check covers main: unchecked, noted once, the streak's start set.
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(s.unchecked && s.unchecked_since_ms == Some(1_000), "{s:?}");
    assert!(list_main_lines(&w.db).len() == 1, "{:?}", list_main_lines(&w.db));

    // Round 2: still unchecked: no repeat line, the streak keeps its start.
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 900_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(s.unchecked && s.unchecked_since_ms == Some(1_000), "{s:?}");
    assert!(list_main_lines(&w.db).len() == 1, "not one every 15 minutes: {:?}", list_main_lines(&w.db));

    // Round 3: the commit is now checked: back to 0, the since sample gone, nothing noted.
    add_pass(&w.db, &main);
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 2_000_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(!s.unchecked && s.unchecked_since_ms.is_none(), "{s:?}");
    assert!(list_main_lines(&w.db).len() == 1, "clearing notes nothing: {:?}", list_main_lines(&w.db));
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"hello\"} 0"), "{g}");
    assert!(!g.contains("greenshank_main_unchecked_since_timestamp_seconds{"), "the since sample is gone\n{g}");
}

#[test]
fn a_failed_or_missing_main_is_unaudited_with_one_line() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();

    // A failed ls-remote notes once.
    w.ar.set(LsRemote::Fail("ssh timed out".into()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let lines = list_main_lines(&w.db);
    assert!(lines.len() == 1 && lines[0].action == "main unaudited", "{lines:?}");

    // A second failing round notes nothing.
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 900_000).unwrap();
    assert!(list_main_lines(&w.db).len() == 1, "{:?}", list_main_lines(&w.db));

    // A missing main is the same kind, so it notes nothing either.
    w.ar.set(LsRemote::NoMain);
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000_000).unwrap();
    assert!(list_main_lines(&w.db).len() == 1, "{:?}", list_main_lines(&w.db));
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "{g}");
}

#[test]
fn an_unchecked_main_stays_unchecked_through_a_failed_round() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let main = commit('c');
    w.ar.set(LsRemote::MainAt(main.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap(); // unchecked, noted

    // A failed round must not clear the firing alert: main is still the unchecked commit.
    w.ar.set(LsRemote::Fail("down".into()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 2_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(s.unchecked && s.unchecked_since_ms == Some(1_000), "{s:?}");
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_main_unchecked{service=\"greenshank\",project=\"hello\"} 1"), "{g}");

    // Once that commit is checked, the alert clears without the audit seeing main again.
    add_pass(&w.db, &main);
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 3_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert!(!s.unchecked && s.unchecked_since_ms.is_none(), "{s:?}");
}

#[test]
fn a_project_without_a_key_is_skipped_once_and_never_reaches_git() {
    let mut w = world(false); // no repo_keys folder configured
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();

    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let lines = list_main_lines(&w.db);
    assert!(lines.len() == 1 && lines[0].action == "main skipped" && lines[0].detail.contains("no deploy key"), "{lines:?}");
    assert_eq!(w.ar.calls(), 0, "a skipped project must not reach git");

    // A second round notes nothing and still never reaches git.
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 900_000).unwrap();
    assert!(list_main_lines(&w.db).len() == 1, "{:?}", list_main_lines(&w.db));
    assert_eq!(w.ar.calls(), 0, "still not a git call");
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "{g}");
}

#[test]
fn the_last_success_is_absent_until_the_first_success() {
    // A project the audit can never see (no key) has no last-success sample at all, so an
    // alert on its age can't fire at once; the ok gauge is present and 0.
    let mut w = world(false);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_ci_audit_ok{service=\"greenshank\",project=\"hello\"} 0"), "present from the start\n{g}");
    assert!(!g.contains("greenshank_ci_audit_last_success_timestamp_seconds{service=\"greenshank\",project=\"hello\"}"), "absent before the first success\n{g}");
}

#[test]
fn the_state_survives_a_restart_without_renoting() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let main = commit('d');
    w.ar.set(LsRemote::MainAt(main.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap(); // unchecked, noted
    assert!(list_main_lines(&w.db).len() == 1, "{:?}", list_main_lines(&w.db));

    // A "restart": a fresh connection on the same file. The unchanged problem must not be
    // noted again, and the streak must keep its start.
    let mut c2 = db::open(&w.db_path).unwrap();
    worker::audit_round(&mut c2, &w.r, &w.dirs, 900_000).unwrap();
    let lines = list_main_lines(&c2);
    assert!(lines.len() == 1, "a restart must not re-note: {lines:?}");
    let s = &db::load_audit_states(&c2).unwrap()["hello"];
    assert!(s.unchecked && s.unchecked_since_ms == Some(1_000), "the streak survives: {s:?}");
}

#[test]
fn an_unchecked_new_tag_sets_its_gauge() {
    let w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    db::set_release_tags(&w.db, "hello", Some("v*")).unwrap();
    db::set_baselined(&w.db, "hello").unwrap();

    // A new release tag whose commit has no passing check: the gauge goes to 1.
    let c39 = commit('f');
    worker::record_tags(&w.db, "hello", "v*", true, vec![("v39".into(), c39.clone())]).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert_eq!(s.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v39", true)), "{s:?}");
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_tag_unchecked{service=\"greenshank\",project=\"hello\"} 1"), "{g}");
    assert!(g.contains("greenshank_tag_unchecked_info{service=\"greenshank\",project=\"hello\",tag=\"v39\"} 1"), "{g}");

    // A tag whose commit was checked reads 0, not absent.
    let c40 = commit('0');
    add_pass(&w.db, &c40);
    worker::record_tags(&w.db, "hello", "v*", true, vec![("v40".into(), c40.clone())]).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert_eq!(s.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v40", false)), "{s:?}");
    let g = gauges(&w.db);
    assert!(g.contains("greenshank_tag_unchecked{service=\"greenshank\",project=\"hello\"} 0"), "{g}");
}

#[test]
fn the_audit_keeps_the_tag_gauge() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    db::set_release_tags(&w.db, "hello", Some("v*")).unwrap();
    db::set_baselined(&w.db, "hello").unwrap();
    // An unchecked tag sets its gauge first.
    let c39 = commit('f');
    worker::record_tags(&w.db, "hello", "v*", true, vec![("v39".into(), c39.clone())]).unwrap();

    // A list_main round must judge main without clobbering the tag's gauge.
    let main = commit('a');
    add_pass(&w.db, &main);
    w.ar.set(LsRemote::MainAt(main.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert_eq!(s.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v39", true)), "the tag gauge survives the audit: {s:?}");
    assert!(s.audited_ok && !s.unchecked, "main is judged: {s:?}");
}

#[test]
fn a_later_pass_clears_the_tag_gauge_at_the_next_round() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    db::set_release_tags(&w.db, "hello", Some("v*")).unwrap();
    db::set_baselined(&w.db, "hello").unwrap();
    let c39 = commit('f');
    worker::record_tags(&w.db, "hello", "v*", true, vec![("v39".into(), c39.clone())]).unwrap();
    let main = commit('a');
    add_pass(&w.db, &main);
    w.ar.set(LsRemote::MainAt(main.clone()));

    // `gshank check --commit <tag's commit> --record` adds a pass: the next round clears it.
    add_pass(&w.db, &c39);
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    let s = &db::load_audit_states(&w.db).unwrap()["hello"];
    assert_eq!(s.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v39", false)), "{s:?}");
    assert!(gauges(&w.db).contains("greenshank_tag_unchecked{service=\"greenshank\",project=\"hello\"} 0"));
}

#[test]
fn main_moving_to_another_unchecked_commit_is_noted_with_it() {
    let mut w = world(true);
    db::add_project(&w.db, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let (a, b) = (commit('a'), commit('b'));
    w.ar.set(LsRemote::MainAt(a.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 1_000).unwrap();
    w.ar.set(LsRemote::MainAt(b.clone()));
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 2_000).unwrap();
    let lines = list_main_lines(&w.db);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().any(|l| l.detail.contains(&b)), "the new commit is named: {lines:?}");
    // The same commit again notes nothing.
    worker::audit_round(&mut w.db, &w.r, &w.dirs, 3_000).unwrap();
    assert_eq!(list_main_lines(&w.db).len(), 2);
}
