//! Attack tests for the server's job queues (task t58): full queues, panicking jobs, a
//! panic holding the database, two deploys racing to one machine, a restart mid-flight,
//! ids that do not exist, a cancel of a cancel, and a locked or read-only database.

#[path = "common/answer.rs"]
mod answer;
use gshank_server::build::{Dirs, Job, JobResult, Runner};
use gshank_server::config::{Config, Role};
use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{self, Queued};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// The machine, as the workers' transport: one sequence counter, honest replies, and
/// attack knobs (a gate that parks the first call, a first-call panic, an unreachable host).
#[derive(Default)]
struct Machine {
    last_seq: AtomicU64,
    in_flight: AtomicI64,
    max_in_flight: AtomicI64,
    deploy_seq: Mutex<Vec<u64>>,
    commands: Mutex<Vec<String>>,
    cancel_down: Mutex<Vec<String>>,
    first_gate: Mutex<Option<mpsc::Receiver<()>>>,
    parked: AtomicBool,
    panic_first: AtomicBool,
    /// Env "f" is applying (false) or waiting for a root step (true).
    f_busy: Mutex<Option<bool>>,
    /// Env "e" is in quiet hours until this unix second (0: not).
    e_quiet_until: AtomicU64,
    /// Env "e"'s next quiet hours start at this unix second (0: none), and a deploy of
    /// it may take up to 30 minutes.
    e_next_start: AtomicU64,
    /// The busy check's status call fails.
    status_fails: AtomicBool,
}

impl Machine {
    fn with_seq(seq: u64) -> Arc<Self> {
        Arc::new(Self { last_seq: AtomicU64::new(seq), ..Self::default() })
    }
    fn gate(&self) -> mpsc::Sender<()> {
        // park the first call until the sender is dropped
        let (tx, rx) = mpsc::channel();
        self.first_gate.lock().unwrap().replace(rx);
        tx
    }
    /// Set once the worker has entered the gated call and is holding it open.
    fn parked(&self) -> bool {
        self.parked.load(SeqCst)
    }
    fn deploys(&self) -> Vec<u64> {
        self.deploy_seq.lock().unwrap().clone()
    }
    fn calls(&self, what: &str) -> u64 {
        self.commands.lock().unwrap().iter().filter(|c| c.ends_with(what)).count() as u64
    }
    fn max_in_flight(&self) -> i64 {
        self.max_in_flight.load(SeqCst)
    }
}

/// Counts the calls in flight so a race shows up as a peak above one.
struct Dec<'a>(&'a AtomicI64);
impl Drop for Dec<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> anyhow::Result<Value> {
        let n = self.in_flight.fetch_add(1, SeqCst) + 1;
        self.max_in_flight.fetch_max(n, SeqCst);
        let _dec = Dec(&self.in_flight);
        if let Some(rx) = self.first_gate.lock().unwrap().take() {
            self.parked.store(true, SeqCst);
            let _ = rx.recv();
        }
        // Planted in the deploy thread's own first call, before anything is sent (the
        // busy check asks for status on a thread of its own first).
        if std::thread::current().name() == Some("gshank-deploys") && self.panic_first.swap(false, SeqCst) {
            panic!("planted fault in the machine call");
        }
        self.commands.lock().unwrap().push(format!("{host} {command}"));
        match command {
            "status" => {
                if self.status_fails.load(SeqCst) && std::thread::current().name() == Some("gshank-status") {
                    anyhow::bail!("ssh: connection timed out");
                }
                // Only host "h" is busy; "h2" is another machine.
                let f = if host == "h" { *self.f_busy.lock().unwrap() } else { None };
                let quiet = Some(self.e_quiet_until.load(SeqCst)).filter(|u| *u > 0);
                let next = Some(self.e_next_start.load(SeqCst)).filter(|u| *u > 0);
                Ok(json!({"outcome": "status", "message": "", "detail": {
                    "host": host, "last_seq": self.last_seq.load(SeqCst), "envs": {
                        "e": {"gated": false, "app": "a", "current_hash": null, "idle": true, "waiting_root": null, "quiet": {"until": quiet, "next_start": next}, "max_apply_secs": 1800},
                        "f": {"gated": false, "app": "b", "current_hash": null, "idle": f.is_none(),
                              "waiting_root": if f == Some(true) { json!({"seq": 3}) } else { Value::Null }},
                        "g": {"gated": false, "app": "a", "current_hash": null, "idle": true, "waiting_root": null}}}}))
            }
            "deploy" => {
                let mut line = Vec::new();
                BufReader::new(input).read_until(b'\n', &mut line)?;
                let seq = serde_json::from_slice::<Value>(&line)?["statement"]
                    .as_str()
                    .unwrap_or("")
                    .lines()
                    .find_map(|l| l.strip_prefix("target_seq=").and_then(|s| s.trim().parse().ok()))
                    .unwrap_or(0);
                self.deploy_seq.lock().unwrap().push(seq);
                self.last_seq.store(seq, SeqCst);
                Ok(json!({ "outcome": "deployed", "message": "ok" }))
            }
            c if c.starts_with("cancel") => {
                if self.cancel_down.lock().unwrap().iter().any(|h| h == host) {
                    anyhow::bail!("ssh: no route to host {host}");
                }
                Ok(json!({ "outcome": "dropped", "message": format!("{host} dropped the change") }))
            }
            _ => anyhow::bail!("unknown command {command}"),
        }
    }
}

/// A build runner that never succeeds: the queue tests only need jobs that run and finish.
#[derive(Default)]
struct FakeRunner {
    first_gate: Mutex<Option<mpsc::Receiver<()>>>,
    parked: AtomicBool,
    panic_first: AtomicBool,
}

impl FakeRunner {
    fn gate(&self) -> mpsc::Sender<()> {
        // park the first build job until the sender is dropped
        let (tx, rx) = mpsc::channel();
        self.first_gate.lock().unwrap().replace(rx);
        tx
    }
    /// Set once the worker has entered the gated job and is holding it open.
    fn parked(&self) -> bool {
        self.parked.load(SeqCst)
    }
}

impl Runner for FakeRunner {
    fn run(&self, _d: &Dirs, _tag: &str, _job: &Job) -> anyhow::Result<JobResult> {
        if let Some(rx) = self.first_gate.lock().unwrap().take() {
            self.parked.store(true, SeqCst);
            let _ = rx.recv();
        }
        if self.panic_first.swap(false, SeqCst) {
            panic!("planted fault in the build job");
        }
        anyhow::bail!("no cargo in this test");
    }
}

struct World {
    d: tempfile::TempDir,
    db: Arc<Mutex<Connection>>,
    workers: worker::Workers,
    runner: Arc<FakeRunner>,
    m: Arc<Machine>,
    store: PathBuf,
    ids: Vec<i64>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Lock the shared database, recovering from a poisoned lock (as the workers must).
fn unlock(db: &Mutex<Connection>) -> std::sync::MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_for(secs: u64, what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        if t.elapsed() > Duration::from_secs(secs) {
            panic!("{what}: timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn dep(c: &Connection, id: i64) -> db::Deployment {
    db::deployments(c, Some(id), 1).unwrap().remove(0)
}

fn bld(c: &Connection, id: i64) -> db::Build {
    db::builds(c, Some(id), 1).unwrap().remove(0)
}

/// A fresh database, one project, one env `e` on host `h`, one build with a real artifact
/// (when `with_artifact`), `n_deploys` queued deploys, and live workers on it.
fn world(n_deploys: usize, with_artifact: bool, with_dirs: bool) -> World {
    // The busy-wait hold timings are one setting per process: every world uses the short ones.
    worker::set_hold_timing_for_tests(100, 300);
    let d = tempfile::tempdir().unwrap();
    let store = d.path().join("artifacts");
    std::fs::create_dir_all(&store).unwrap();
    let c = db::open(&d.path().join("g.db")).unwrap();
    db::add_project(&c, "hello", "https://x/hello.git", 1, "alice").unwrap();
    db::add_env(
        &c,
        &db::Env {
            name: "e".into(),
            host: "h".into(),
            project: "hello".into(),
            app: "a".into(),
            gated: false,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        },
    )
    .unwrap();
    let mut ids = vec![];
    if with_artifact {
        let bytes = b"artifact bytes for t58";
        let fp = blake3::hash(bytes).to_hex();
        std::fs::write(store.join(format!("{fp}.tar.zst")), bytes).unwrap();
        let b = db::new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        db::finish_build(&c, b, true, Some(&format!("blake3:{fp}")), None, "ok", 2).unwrap();
        let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
        ids = (0..n_deploys).map(|i| db::new_deployment(&c, "e", &b, false, "queued", "alice", (10 + i) as u64).unwrap()).collect();
    }
    let dirs = with_dirs.then(|| {
        for s in ["mirrors", "builds", "steps", "cargo"] {
            std::fs::create_dir_all(d.path().join(s)).unwrap();
        }
        let p = |s: &str| d.path().join(s);
        Arc::new(Dirs {
            mirrors: p("mirrors"),
            builds: p("builds"),
            steps: p("steps"),
            results: p("results"),
            cargo_home: p("cargo"),
            toolchain: p("toolchain"),
            artifacts: d.path().join("artifacts"),
            deny: None,
            nextest: None,
            fetch_hosts: vec![],
            fetch_max_mb: 200,
            fetch_keys: BTreeMap::new(),
            repo_keys: None,
            zigbuild: None,
            zig: None,
            xwin: None,
            xwin_cache: None,
            win_zig: None,
        })
    });
    let m = Machine::with_seq(10);
    let runner = Arc::new(FakeRunner::default());
    let db = Arc::new(Mutex::new(c));
    let workers = worker::Workers::start(
        db.clone(),
        m.clone(),
        dirs.map(|d| Arc::new(gshank_server::buildhost::Local { runner: runner.clone(), dirs: d }) as Arc<dyn gshank_server::buildhost::BuildHost>),
        Arc::new(store.clone()),
        None,
        None,
    );
    World { d, db, workers, runner, m, store, ids }
}

#[test]
fn a_full_deploy_queue_tells_the_extra_to_retry_and_drops_nothing() {
    // If the 18th request were dropped, or a queued one re-run, a machine would get two
    // deploys for one request, or one request would never be deployed.
    let w = world(18, true, false);
    let tx = w.m.gate();
    assert!(matches!(w.workers.deploy(w.ids[0]), Queued::Yes), "deploy 0 must be queued");
    // Let the worker take it and park inside the gate, so the queue is provably full below
    // instead of full only while the worker happens to be slow.
    wait_for(10, "the worker to park on the first deploy", || w.m.parked());
    for id in &w.ids[1..17] {
        assert!(matches!(w.workers.deploy(*id), Queued::Yes), "deploy {id} must be queued");
    }
    assert!(matches!(w.workers.deploy(w.ids[17]), Queued::Full), "the 18th must be told to retry");
    drop(tx);
    wait_for(20, "the seventeen queued deploys", || w.ids[..17].iter().all(|id| dep(&unlock(&w.db), *id).state == "finished"));
    for id in &w.ids[..17] {
        assert_eq!(dep(&unlock(&w.db), *id).outcome.as_deref(), Some("deployed"), "deploy {id}");
    }
    assert_eq!(dep(&unlock(&w.db), w.ids[17]).state, "queued", "the rejected deploy is left to be asked again, not touched");
    assert_eq!(w.m.deploys(), (11..=27).collect::<Vec<_>>(), "each queued deploy ran exactly once, in order");
}

#[test]
fn a_full_build_queue_tells_the_extra_to_retry_and_drops_nothing() {
    // If a queued build were dropped or re-run, a release would be built twice under one
    // name, or a request would never be built.
    let w = world(0, false, true);
    let ids: Vec<i64> = {
        let c = unlock(&w.db);
        (0..18).map(|i| db::new_build(&c, "hello", &"a".repeat(40), &format!("v{i}"), "alice", i as u64 + 1).unwrap()).collect()
    };
    let tx = w.runner.gate();
    assert!(matches!(w.workers.build(ids[0]), Queued::Yes), "build 0 must be queued");
    // Let the worker take it and park inside the gate, so the queue is provably full below
    // instead of full only while the worker happens to be slow.
    wait_for(10, "the worker to park on the first build", || w.runner.parked());
    for id in &ids[1..17] {
        assert!(matches!(w.workers.build(*id), Queued::Yes), "build {id} must be queued");
    }
    assert!(matches!(w.workers.build(ids[17]), Queued::Full), "the 18th must be told to retry");
    drop(tx);
    wait_for(20, "the seventeen queued builds", || ids[..17].iter().all(|id| bld(&unlock(&w.db), *id).state == "finished"));
    for id in &ids[..17] {
        let b = bld(&unlock(&w.db), *id);
        assert_eq!(b.ok, Some(false), "build {id}: failed plainly, not silently lost");
        assert!(b.message.as_deref().unwrap().contains("no cargo"), "build {id}: {b:?}");
    }
    let b17 = bld(&unlock(&w.db), ids[17]);
    assert_eq!(b17.state.as_str(), "queued", "the rejected build waits to be asked again");
    assert_eq!(b17.ok, None);
}

#[test]
fn a_panic_in_a_deploy_is_recorded_and_the_queue_keeps_moving() {
    // A fault that could wedge the worker would stall every later deploy, or leave one
    // "in progress" forever.
    let w = world(2, true, false);
    w.m.panic_first.store(true, SeqCst);
    for id in &w.ids {
        assert!(matches!(w.workers.deploy(*id), Queued::Yes));
    }
    wait_for(15, "both deploys", || w.ids.iter().all(|id| dep(&unlock(&w.db), *id).state == "finished"));
    let d0 = dep(&unlock(&w.db), w.ids[0]);
    assert_eq!(d0.outcome.as_deref(), Some("not_sent"), "{d0:?}");
    assert!(d0.message.as_deref().unwrap().contains("failed internally"), "the panic is recorded, not hidden: {d0:?}");
    assert_eq!(dep(&unlock(&w.db), w.ids[1]).outcome.as_deref(), Some("deployed"), "the next job runs");
    assert_eq!(w.m.deploys(), vec![11], "the panicking deploy never reached the machine");
}

#[test]
fn a_panic_in_a_build_is_failed_and_the_queue_keeps_moving() {
    // A fault that could wedge the build worker would leave every later build queued
    // behind a ghost "running" build.
    let w = world(0, false, true);
    let (b0, b1) = {
        let c = unlock(&w.db);
        let b0 = db::new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        let b1 = db::new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 2).unwrap();
        (b0, b1)
    };
    w.runner.panic_first.store(true, SeqCst);
    assert!(matches!(w.workers.build(b0), Queued::Yes));
    assert!(matches!(w.workers.build(b1), Queued::Yes));
    wait_for(15, "both builds", || [b0, b1].iter().all(|id| bld(&unlock(&w.db), *id).state == "finished"));
    let f0 = bld(&unlock(&w.db), b0);
    assert_eq!(f0.ok, Some(false), "{f0:?}");
    assert!(f0.message.as_deref().unwrap().contains("failed internally"), "the panic is recorded, not hidden: {f0:?}");
    let f1 = bld(&unlock(&w.db), b1);
    assert_eq!(f1.ok, Some(false), "the next job runs");
    assert!(f1.message.as_deref().unwrap().contains("no cargo"), "{f1:?}");
}

#[test]
fn a_panic_holding_the_database_does_not_wedge_the_workers() {
    // If a poisoned database mutex deadlocked the workers, one fault would stop every
    // build and deploy until the server was restarted.
    let w = world(1, true, false);
    let bad = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = w.db.lock().unwrap();
        panic!("a fault while holding the database");
    }));
    assert!(bad.is_err());
    assert!(w.db.is_poisoned());
    assert!(matches!(w.workers.deploy(w.ids[0]), Queued::Yes));
    wait_for(15, "the deploy after the poisoned lock", || dep(&unlock(&w.db), w.ids[0]).state == "finished");
    assert_eq!(dep(&unlock(&w.db), w.ids[0]).outcome.as_deref(), Some("deployed"));
}

#[test]
fn two_deploys_to_one_machine_run_in_order_never_at_once() {
    // If two deploys to one machine ran at once or out of order, it would get two
    // sequence numbers out of step and run an older release on top of a newer one.
    let w = world(2, true, false);
    for id in &w.ids {
        assert!(matches!(w.workers.deploy(*id), Queued::Yes));
    }
    wait_for(20, "both deploys", || w.ids.iter().all(|id| dep(&unlock(&w.db), *id).state == "finished"));
    for id in &w.ids {
        assert_eq!(dep(&unlock(&w.db), *id).outcome.as_deref(), Some("deployed"), "deploy {id}");
    }
    assert_eq!(w.m.deploys(), vec![11, 12], "one sequence counter per machine, in order");
    assert_eq!(w.m.max_in_flight(), 1, "never two calls to the machine at once");
}

#[test]
fn a_restart_closes_in_progress_work_honestly_and_never_reruns_it() {
    // If cut-off work were rerun silently, a machine would take the same deploy twice; if
    // it stayed "in progress", the approver would wait on a ghost.
    let w = world(0, true, false);
    let (d_sent, d_not, d_wait, d_watch, b_run) = {
        let c = unlock(&w.db);
        let b = db::builds(&c, None, 1).unwrap()[0].clone();
        let d_sent = db::new_deployment(&c, "e", &b, false, "sending", "alice", 3).unwrap();
        db::set_statement(&c, d_sent, "deploy target_seq=9\n").unwrap();
        let d_not = db::new_deployment(&c, "e", &b, false, "sending", "alice", 4).unwrap();
        let d_wait = db::new_deployment(&c, "e", &b, false, "queued", "alice", 5).unwrap();
        let d_watch = db::new_deployment(&c, "e", &b, false, "sending", "alice", 6).unwrap();
        worker::record_delivered(
            &c,
            d_watch,
            &Delivered { statement: None, outcome: "accepted".into(), message: "e: accepted, applying".into(), detail: Some(json!({ "seq": 7, "max_apply_secs": 600 })) },
            now_ms(),
        )
        .unwrap();
        let b_run = db::new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 7).unwrap();
        db::set_build_state(&c, b_run, "running").unwrap();
        (d_sent, d_not, d_wait, d_watch, b_run)
    };
    let path = w.d.path().join("g.db");
    drop(w.workers); // the old server is gone
    // The new server, on the same database file.
    let c2 = db::open(&path).unwrap();
    assert_eq!(db::mark_interrupted(&c2, now_ms()).unwrap(), 4, "three deploys and the build were cut off");
    assert_eq!(worker::give_up_on_running(&c2, now_ms()).unwrap(), 1, "the ordinary watch is abandoned, not kept forever");
    let stuck: i64 = c2.query_row("SELECT COUNT(*) FROM deployments WHERE state IN ('queued','sending','running')", [], |r| r.get(0)).unwrap();
    assert_eq!(stuck, 0, "nothing may stay in progress after a restart");
    let d1 = dep(&c2, d_sent);
    assert_eq!(d1.outcome.as_deref(), Some("unknown"), "it may have been sent; only the machine knows");
    assert_eq!(d1.message.as_deref().unwrap(), "the server restarted while sending; check the target's status");
    assert_eq!(dep(&c2, d_not).outcome.as_deref(), Some("not_sent"));
    assert_eq!(dep(&c2, d_wait).outcome.as_deref(), Some("not_sent"));
    assert_eq!(dep(&c2, d_watch).outcome.as_deref(), Some("unknown"));
    assert_eq!(bld(&c2, b_run).ok, Some(false));
    // And nothing is rerun: a fresh worker on the same database does only the new job.
    let c2 = Arc::new(Mutex::new(c2));
    let b = db::builds(&unlock(&c2), None, 10).unwrap().into_iter().find(|b| b.ok == Some(true)).unwrap();
    let d_new = db::new_deployment(&unlock(&c2), "e", &b, false, "queued", "alice", now_ms()).unwrap();
    let workers = worker::Workers::start(c2.clone(), w.m.clone(), None, Arc::new(w.store.clone()), None, None);
    assert!(matches!(workers.deploy(d_new), Queued::Yes));
    wait_for(15, "the new deploy", || dep(&unlock(&c2), d_new).state == "finished");
    assert_eq!(dep(&unlock(&c2), d_new).outcome.as_deref(), Some("deployed"));
    assert_eq!(w.m.deploys(), vec![11], "only the new deploy reached the machine");
}

#[test]
fn a_job_id_that_does_not_exist_fails_cleanly_and_the_queue_keeps_moving() {
    // A forged or stale id must not stop the worker or be invented: the real job behind
    // it still has to run.
    let w = world(1, true, true);
    let b = {
        let c = unlock(&w.db);
        db::new_build(&c, "hello", &"c".repeat(40), "v9", "alice", 9).unwrap()
    };
    assert!(matches!(w.workers.deploy(987654), Queued::Yes));
    assert!(matches!(w.workers.build(987654), Queued::Yes));
    assert!(matches!(w.workers.deploy(w.ids[0]), Queued::Yes));
    assert!(matches!(w.workers.build(b), Queued::Yes));
    wait_for(15, "the real jobs", || dep(&unlock(&w.db), w.ids[0]).state == "finished" && bld(&unlock(&w.db), b).state == "finished");
    assert_eq!(dep(&unlock(&w.db), w.ids[0]).outcome.as_deref(), Some("deployed"));
    assert_eq!(bld(&unlock(&w.db), b).ok, Some(false), "the real build ran, so the ghost id did not stop the queue");
    let ghost: i64 = unlock(&w.db).query_row("SELECT COUNT(*) FROM deployments WHERE id = 987654", [], |r| r.get(0)).unwrap();
    assert_eq!(ghost, 0, "no deployment is invented for a ghost id");
}

/// The real server on a temp socket, with the machine in-process and host `g` unreachable.
struct Api {
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: PathBuf,
    db_path: PathBuf,
    m: Arc<Machine>,
    d1: i64,
    d2: i64,
}

fn call(sock: &Path, path: &str) -> (u16, Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    write!(s, "POST {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    let code = out[9..12].parse().unwrap();
    let v = serde_json::from_str(out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")).unwrap_or(Value::Null);
    (code, v)
}

fn api_world() -> Api {
    let d = tempfile::tempdir().unwrap();
    let db_path = d.path().join("g.db");
    {
        let c = db::open(&db_path).unwrap();
        db::add_project(&c, "hello", "https://x/hello.git", 1, "alice").unwrap();
        for (env, host, app) in [("e", "h", "a"), ("f", "g", "b")] {
            db::add_env(
                &c,
                &db::Env {
                    name: env.into(),
                    host: host.into(),
                    project: "hello".into(),
                    app: app.into(),
                    gated: false,
                    needs_same_build: None,
                    needs_at_least_env: None,
                    needs_at_least_build: None,
                },
            )
            .unwrap();
        }
        let b = db::new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        db::finish_build(&c, b, true, Some(&format!("blake3:{}", "0".repeat(64))), None, "ok", 2).unwrap();
        let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
        let d1 = db::new_deployment(&c, "e", &b, false, "sending", "alice", 3).unwrap();
        let d2 = db::new_deployment(&c, "f", &b, false, "sending", "alice", 4).unwrap();
        // Both are root changes the approver is waiting on, so the server restart keeps them
        // running (ordinary watches are abandoned on restart, and there is nothing left
        // to cancel).
        for (id, seq) in [(d1, 5), (d2, 6)] {
            let wait_until = now_ms() / 1000 + 86400;
            worker::record_delivered(
                &c,
                id,
                &Delivered {
                    statement: None,
                    outcome: "accepted".into(),
                    message: "accepted, applying".into(),
                    detail: Some(json!({ "seq": seq, "max_apply_secs": 600, "waiting_root": true, "wait_until": wait_until })),
                },
                now_ms(),
            )
            .unwrap();
        }
    }
    let m = Machine::with_seq(6);
    m.cancel_down.lock().unwrap().push("g".into());
    let store = d.path().join("artifacts");
    std::fs::create_dir_all(&store).unwrap();
    let sock = d.path().join("cli.sock");
    let users = std::collections::HashMap::from([(
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .unwrap()
            .parse::<u32>()
            .unwrap(),
        "alice".to_string(),
    )]);
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: db_path.clone(),
        artifacts: store,
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mt = m.clone();
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, mt, Arc::new(FakeRunner::default())).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Api { _d: d, _rt: rt, sock, db_path, m, d1: 1, d2: 2 }
}

fn cancel(a: &Api, id: i64) -> (u16, Value) {
    call(&a.sock, &format!("/v1/deployments/{id}/cancel"))
}

#[test]
fn cancelling_asks_the_machine_once_and_a_second_cancel_is_refused() {
    // If a cancel could be repeated, a held root change could be dropped twice under two
    // sequence numbers, or a finished deploy re-opened; if an unanswered cancel were
    // recorded as dropped, the machine would keep applying a change nobody knows about.
    let a = api_world();
    let (code, v) = cancel(&a, a.d1);
    assert_eq!(code, 200, "{v}");
    assert_eq!(a.m.calls("h cancel e 5"), 1, "the machine is asked once");
    let d = dep(&db::open(&a.db_path).unwrap(), a.d1);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("finished", Some("dropped")), "{d:?}");
    // The same cancel again: it is already done, so refused, and the machine is not asked.
    let (code, v) = cancel(&a, a.d1);
    assert_eq!(code, 409, "{v}");
    assert_eq!(a.m.calls("h cancel e 5"), 1, "a second cancel must not reach the machine");
    // And an id that does not exist is a clean 404, not a fault.
    let (code, v) = cancel(&a, 987654);
    assert_eq!(code, 404, "{v}");
    // The unreachable machine: the cancel is reported as no answer, and the deploy stays
    // running, never silently dropped.
    let (code, v) = cancel(&a, a.d2);
    assert_eq!(code, 502, "{v}");
    let d = dep(&db::open(&a.db_path).unwrap(), a.d2);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("running", None), "no answer means nothing changed: {d:?}");
    let (code, v) = cancel(&a, a.d2);
    assert_eq!(code, 502, "{v}");
    let d = dep(&db::open(&a.db_path).unwrap(), a.d2);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("running", None), "still running after the second refused cancel: {d:?}");
}

#[test]
fn a_worker_facing_a_locked_database_reports_and_keeps_moving() {
    // If a second connection's lock wedged the worker, any tool holding the database
    // would freeze every deploy; if the worker retried silently, a deploy could go out
    // twice.
    let w = world(2, true, false);
    let other = db::open(&w.d.path().join("g.db")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE; UPDATE projects SET repo = 'git@x:held.git' WHERE name = 'hello'").unwrap();
    assert!(matches!(w.workers.deploy(w.ids[0]), Queued::Yes));
    std::thread::sleep(Duration::from_millis(500)); // the worker hits the lock and gives up honestly
    assert_eq!(dep(&unlock(&w.db), w.ids[0]).state.as_str(), "queued", "an unsent, unrecorded deploy stays queued: ask again, never rerun");
    assert!(w.m.deploys().is_empty(), "nothing may have reached the machine while the database was locked");
    other.execute_batch("ROLLBACK").unwrap();
    assert!(matches!(w.workers.deploy(w.ids[1]), Queued::Yes));
    wait_for(15, "the deploy after the lock was released", || dep(&unlock(&w.db), w.ids[1]).state == "finished");
    assert_eq!(dep(&unlock(&w.db), w.ids[1]).outcome.as_deref(), Some("deployed"), "the worker is still alive after a locked database");
}

#[test]
fn a_worker_facing_a_read_only_database_reports_and_keeps_moving() {
    // If a read-only database wedged the worker (or made it retry silently), a disk-full
    // or permission fault would freeze every deploy, or send one twice. The live
    // connection keeps the file handles open, so "read-only" is set on the connection
    // itself; a file that is read-only at start is refused by db::open, so the server
    // cannot begin at all.
    let w = world(2, true, false);
    unlock(&w.db).pragma_update(None, "query_only", "ON").unwrap();
    assert!(matches!(w.workers.deploy(w.ids[0]), Queued::Yes));
    std::thread::sleep(Duration::from_millis(500)); // the worker hits the read-only database and gives up honestly
    assert_ne!(dep(&unlock(&w.db), w.ids[0]).outcome.as_deref(), Some("deployed"), "nothing may be recorded as deployed while the database cannot be written");
    assert!(w.m.deploys().is_empty(), "nothing may have reached the machine while the database was read-only");
    unlock(&w.db).pragma_update(None, "query_only", "OFF").unwrap();
    assert!(matches!(w.workers.deploy(w.ids[1]), Queued::Yes));
    wait_for(15, "the deploy after the database was writable again", || dep(&unlock(&w.db), w.ids[1]).state == "finished");
    assert_eq!(dep(&unlock(&w.db), w.ids[1]).outcome.as_deref(), Some("deployed"), "the worker is still alive after a read-only database");
}

#[test]
fn opening_a_read_only_database_fails_cleanly_at_start() {
    // A server that starts on a read-only database file must refuse with an error, not
    // crash or believe it wrote anything.
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("g.db");
    drop(db::open(&p).unwrap());
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let r = db::open(&p);
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r.is_err(), "a read-only database must be refused, not crashed on");
}

#[test]
fn a_cancelled_queued_build_never_starts_and_the_queue_moves_on() {
    // A superseded release must not hold the one-at-a-time builder; a cancel that
    // raced the start, or touched a running build, would lose a build or record a ghost.
    let w = world(0, false, true);
    let (b0, b1, b2) = {
        let c = unlock(&w.db);
        let b = |i: u64| db::new_build(&c, "hello", &"a".repeat(40), &format!("v{i}"), "alice", i).unwrap();
        (b(1), b(2), b(3))
    };
    let tx = w.runner.gate();
    assert!(matches!(w.workers.build(b0), Queued::Yes));
    wait_for(10, "the worker to park on the first build", || w.runner.parked());
    assert!(matches!(w.workers.build(b1), Queued::Yes));
    assert!(matches!(w.workers.build(b2), Queued::Yes));
    {
        let c = unlock(&w.db);
        assert!(!db::cancel_build(&c, b0, "agent-x", 10).unwrap(), "a running build is left alone");
        assert!(db::cancel_build(&c, b1, "agent-x", 10).unwrap(), "a queued build is cancelled");
        assert!(!db::cancel_build(&c, b1, "agent-x", 11).unwrap(), "a second cancel changes nothing");
    }
    drop(tx);
    wait_for(20, "the other two builds", || [b0, b2].iter().all(|id| bld(&unlock(&w.db), *id).state == "finished"));
    let f1 = bld(&unlock(&w.db), b1);
    assert_eq!((f1.state.as_str(), f1.ok), ("finished", Some(false)), "{f1:?}");
    assert_eq!(f1.message.as_deref(), Some("cancelled by agent-x before it started"), "the cancel is kept, not overwritten by a run: {f1:?}");
    assert_eq!(f1.started_ms, None, "it never started");
    for id in [b0, b2] {
        let f = bld(&unlock(&w.db), id);
        assert!(f.message.as_deref().unwrap().contains("no cargo"), "build {id} ran: {f:?}");
    }
}

// A deploy waits while its machine is busy, instead of being
// refused. If these failed, a deploy would be sent into a busy machine (and refused, costing a
// gated approval), never sent at all, sent after it was withdrawn, or sent stale.

fn held_world() -> World {
    world(0, true, false)
}

/// A new deployment of the world's build to env "e", asked for at `at_ms`.
fn fresh_at(w: &World, at_ms: u64) -> i64 {
    let c = unlock(&w.db);
    let b = db::builds(&c, None, 1).unwrap().remove(0);
    db::new_deployment(&c, "e", &b, false, "queued", "agent-a", at_ms).unwrap()
}

fn fresh(w: &World) -> i64 {
    fresh_at(w, gshank_core::time::now_ms())
}

fn held_now(w: &World, id: i64) -> bool {
    let d = dep(&unlock(&w.db), id);
    d.state == "queued" && d.message.as_deref().is_some_and(|m| m.starts_with(worker::HELD))
}

fn finished(w: &World, id: i64) -> bool {
    dep(&unlock(&w.db), id).state == "finished"
}

fn deploys_sent(w: &World) -> u64 {
    w.m.calls(" deploy")
}

#[test]
fn a_deploy_waits_while_another_env_applies_then_goes() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy to be held", || held_now(&w, id));
    let d = dep(&unlock(&w.db), id);
    assert!(d.message.as_deref().unwrap().contains("f is applying"), "{d:?}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(deploys_sent(&w), 0, "nothing is sent into a busy machine");
    *w.m.f_busy.lock().unwrap() = None;
    wait_for(10, "the deploy to go once the machine is free", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
    assert_eq!(deploys_sent(&w), 1);
}

#[test]
fn an_env_waiting_for_a_root_step_does_not_hold_a_deploy() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(true);
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
}

#[test]
fn quiet_hours_hold_a_deploy_too() {
    let w = held_world();
    w.m.e_quiet_until.store(gshank_core::time::now_ms() / 1000 + 3600, SeqCst);
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy to be held", || held_now(&w, id) && dep(&unlock(&w.db), id).message.as_deref().unwrap().contains("quiet hours"));
    w.m.e_quiet_until.store(0, SeqCst);
    wait_for(10, "the deploy", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
}

#[test]
fn a_withdrawn_held_deploy_is_never_sent_and_the_next_one_goes() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let (a, b) = (fresh(&w), fresh(&w));
    assert!(matches!(w.workers.deploy(a), Queued::Yes));
    assert!(matches!(w.workers.deploy(b), Queued::Yes));
    wait_for(10, "both held", || held_now(&w, a) && held_now(&w, b));
    assert!(db::withdraw(&unlock(&w.db), a, "agent-a", 1).unwrap());
    *w.m.f_busy.lock().unwrap() = None;
    wait_for(10, "the second", || finished(&w, b));
    assert_eq!(dep(&unlock(&w.db), a).outcome.as_deref(), Some("withdrawn"), "withdrawn stays withdrawn");
    assert_eq!(deploys_sent(&w), 1, "only the second was sent");
}

#[test]
fn an_ungated_deploy_waits_an_hour_at_most() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = fresh_at(&w, gshank_core::time::now_ms() - 61 * 60_000);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "it to give up", || finished(&w, id));
    let d = dep(&unlock(&w.db), id);
    assert_eq!(d.outcome.as_deref(), Some("not_sent"), "{d:?}");
    assert!(d.message.as_deref().unwrap().contains("busy for an hour"), "{d:?}");
    assert_eq!(deploys_sent(&w), 0);
}

/// An approved (gated) deployment to "e" whose signed statement has `target_seq` and `not_after`.
fn approved(w: &World, target_seq: u64, not_after: u64) -> i64 {
    let c = unlock(&w.db);
    let b = db::builds(&c, None, 1).unwrap().remove(0);
    let id = db::new_deployment(&c, "e", &b, false, "waiting_approval", "agent-a", gshank_core::time::now_ms()).unwrap();
    let st = gshank_statement::Statement::Deploy(gshank_statement::Deploy {
        target_seq,
        deployment: id as u64,
        project: "hello".into(),
        env: "e".into(),
        host: "h".into(),
        app: "a".into(),
        release: "v1".into(),
        commit: "a".repeat(40),
        artifact: b.artifact.clone().unwrap(),
        from: None,
        not_before: 0,
        not_after,
        hotfix: false,
        nonce: "0123456789abcdef0123456789abcdef".into(),
    })
    .to_text();
    db::set_statement(&c, id, &st).unwrap();
    assert!(db::approve(&c, id, &st, "{}", "alice", 1).unwrap());
    id
}

#[test]
fn a_held_approval_the_machine_moved_past_is_never_sent() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = approved(&w, 11, gshank_core::time::now_ms() / 1000 + 3000);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "it to be held", || held_now(&w, id));
    w.m.last_seq.store(11, SeqCst); // something else reached the machine with its seq
    *w.m.f_busy.lock().unwrap() = None;
    wait_for(10, "it to finish", || finished(&w, id));
    let d = dep(&unlock(&w.db), id);
    assert_eq!(d.outcome.as_deref(), Some("not_sent"), "{d:?}");
    assert!(d.message.as_deref().unwrap().contains("moved on"), "{d:?}");
    assert_eq!(deploys_sent(&w), 0, "a stale approval is never sent");
}

#[test]
fn a_held_approval_near_its_end_is_given_up_not_sent() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = approved(&w, 11, gshank_core::time::now_ms() / 1000 + 200); // inside the 5-minute margin
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "it to finish", || finished(&w, id));
    let d = dep(&unlock(&w.db), id);
    assert_eq!(d.outcome.as_deref(), Some("not_sent"), "{d:?}");
    assert!(d.message.as_deref().unwrap().contains("approval ran out"), "{d:?}");
    assert_eq!(deploys_sent(&w), 0);
}

#[test]
fn a_held_approval_goes_before_an_older_ungated_deploy() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let older = fresh(&w);
    let gated = approved(&w, 11, gshank_core::time::now_ms() / 1000 + 3000);
    assert!(matches!(w.workers.deploy(older), Queued::Yes));
    assert!(matches!(w.workers.deploy(gated), Queued::Yes));
    wait_for(10, "both held", || held_now(&w, older) && held_now(&w, gated));
    *w.m.f_busy.lock().unwrap() = None;
    wait_for(20, "both to finish", || finished(&w, older) && finished(&w, gated));
    assert_eq!(w.m.deploys().first(), Some(&11), "the approved one went first, with its own seq: {:?}", w.m.deploys());
    assert_eq!(dep(&unlock(&w.db), gated).outcome.as_deref(), Some("deployed"));
    assert_eq!(dep(&unlock(&w.db), older).outcome.as_deref(), Some("deployed"));
}

#[test]
fn a_busy_machine_does_not_hold_a_deploy_to_another() {
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = {
        let c = unlock(&w.db);
        let mut env = db::envs(&c).unwrap().into_iter().find(|e| e.name == "e").unwrap();
        (env.name, env.host) = ("g".into(), "h2".into());
        db::add_env(&c, &env).unwrap();
        let b = db::builds(&c, None, 1).unwrap().remove(0);
        db::new_deployment(&c, "g", &b, false, "queued", "agent-a", gshank_core::time::now_ms()).unwrap()
    };
    let held = fresh(&w);
    assert!(matches!(w.workers.deploy(held), Queued::Yes));
    wait_for(10, "the deploy to h to be held", || held_now(&w, held));
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy to h2", || finished(&w, id));
    let d = dep(&unlock(&w.db), id);
    assert_eq!(d.outcome.as_deref(), Some("deployed"), "{d:?}");
    assert!(held_now(&w, held), "h is still busy");
}

#[test]
fn a_failed_busy_check_holds_a_deploy_until_the_machine_answers() {
    // A held approval costs nothing; a refused one costs the approver another passkey. An ordinary
    // deploy waits too: sending it would make the one deploy thread wait out a hung host.
    let w = held_world();
    w.m.status_fails.store(true, SeqCst);
    let gated = approved(&w, 11, gshank_core::time::now_ms() / 1000 + 3000);
    assert!(matches!(w.workers.deploy(gated), Queued::Yes));
    wait_for(10, "the approval to be held", || held_now(&w, gated));
    let m = dep(&unlock(&w.db), gated).message.unwrap();
    assert!(m.contains("connection timed out"), "{m}");
    w.m.status_fails.store(false, SeqCst);
    wait_for(10, "the approval to go", || finished(&w, gated));
    assert_eq!(dep(&unlock(&w.db), gated).outcome.as_deref(), Some("deployed"));
    w.m.status_fails.store(true, SeqCst);
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the ordinary deploy to be held", || held_now(&w, id));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(deploys_sent(&w), 1, "only the approval so far");
    w.m.status_fails.store(false, SeqCst);
    wait_for(10, "the ordinary deploy", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
}

#[test]
fn a_deploy_is_not_sent_into_quiet_hours_that_start_before_it_could_finish() {
    let w = held_world();
    w.m.e_next_start.store(gshank_core::time::now_ms() / 1000 + 600, SeqCst); // in 10 min; a deploy may take 30
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy to be held", || held_now(&w, id) && dep(&unlock(&w.db), id).message.as_deref().unwrap().contains("before a deploy could finish"));
    assert_eq!(deploys_sent(&w), 0);
    w.m.e_next_start.store(gshank_core::time::now_ms() / 1000 + 7200, SeqCst); // in 2 h: room enough
    wait_for(10, "the deploy", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
}

#[test]
fn a_machine_just_seen_idle_gets_a_grace_first() {
    // Its apply unit may still be stopping; a deploy sent then would be refused.
    let w = held_world();
    *w.m.f_busy.lock().unwrap() = Some(false);
    let id = fresh(&w);
    assert!(matches!(w.workers.deploy(id), Queued::Yes));
    wait_for(10, "the deploy to be held", || held_now(&w, id));
    *w.m.f_busy.lock().unwrap() = None;
    wait_for(10, "the grace", || held_now(&w, id) && dep(&unlock(&w.db), id).message.as_deref().unwrap().contains("only just finished"));
    wait_for(10, "the deploy", || finished(&w, id));
    assert_eq!(dep(&unlock(&w.db), id).outcome.as_deref(), Some("deployed"));
}
