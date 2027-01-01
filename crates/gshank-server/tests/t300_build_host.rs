//! The build host: what it refuses, the
//! one-build lock, and stopping a build's units when the link drops. In-process, over a
//! socket pair, with a fake runner: no systemd, no ssh, no git.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use gshank_server::build::{Action, Built, Dirs, Job, JobResult, Runner};
use gshank_server::buildhost::{self, BuildHost, Connect, HostConfig, Link, Reply, Request, Ssh};

const C1: &str = "abcdef0123456789abcdef0123456789abcdef01";

/// Answers the poll's and the audit's git jobs from canned text; a release build's first job
/// blocks until its units are stopped. Records every `stop_jobs`.
#[derive(Default)]
struct Fake {
    stops: Mutex<Vec<String>>,
    stopped: Condvar,
    started: AtomicBool,
}

impl Runner for Fake {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        let dir = d.job(tag);
        let tags = matches!(&job.action, Action::Run { argv, .. } if argv.iter().any(|a| a == "for-each-ref"));
        if tag.starts_with("poll-") && tags {
            std::fs::write(dir.join("log"), format!("v1  {C1}\n"))?;
        } else if tag.starts_with("audit-") {
            std::fs::write(dir.join("log"), format!("{C1}\trefs/heads/main\n"))?;
        } else if tag.starts_with(|c: char| c.is_ascii_digit()) && !matches!(job.action, Action::Clean { .. }) {
            self.started.store(true, Ordering::SeqCst);
            let mut s = self.stops.lock().unwrap();
            while !s.iter().any(|x| x.ends_with("-*") && x != "[0-9]*") {
                s = self.stopped.wait(s).unwrap();
            }
            anyhow::bail!("stopped");
        }
        Ok(JobResult { ok: true, timed_out: false, records: vec![] })
    }
    fn stop_jobs(&self, ids: &[&str]) {
        self.stops.lock().unwrap().extend(ids.iter().map(|s| s.to_string()));
        self.stopped.notify_all();
    }
}

fn me() -> String {
    // SAFETY: getuid can't fail.
    let uid = unsafe { libc::getuid() };
    gshank_server::peer::user_names().remove(&uid).expect("this user has a passwd line")
}

struct World {
    _d: tempfile::TempDir,
    cfg: HostConfig,
    runner: Arc<Fake>,
    /// How often a connection reached the build lock (production arms SIGTERM there).
    building: Arc<std::sync::atomic::AtomicUsize>,
}

fn world(caller: &str) -> World {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    for f in ["mirrors", "builds", "steps", "cargo", "artifacts", "results"] {
        std::fs::create_dir(p.join(f)).unwrap();
    }
    let text = format!(
        "artifacts = \"{a}/artifacts\"\ncaller = \"{caller}\"\n[build]\nmirrors = \"{a}/mirrors\"\nbuilds = \"{a}/builds\"\nsteps = \"{a}/steps\"\ncargo_home = \"{a}/cargo\"\ntoolchain = \"/opt/none\"\nresults = \"{a}/results\"\n[projects]\nhello = \"/srv/hello.git\"\nprivate = \"git@github.com:x/private.git\"\n",
        a = p.display()
    );
    World { cfg: HostConfig::parse(&text).unwrap(), _d: d, runner: Arc::new(Fake::default()), building: Default::default() }
}

/// Serve one connection in a thread; returns our end and whether the link-drop path ran.
fn connect(w: &World) -> (UnixStream, Arc<AtomicBool>, std::thread::JoinHandle<anyhow::Result<()>>) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let (cfg, runner, d2, b2) = (w.cfg.clone(), w.runner.clone(), dropped.clone(), w.building.clone());
    let hooks = buildhost::Hooks {
        on_drop: Arc::new(move || d2.store(true, Ordering::SeqCst)),
        building: Arc::new(move || {
            b2.fetch_add(1, Ordering::SeqCst);
        }),
    };
    let h = std::thread::spawn(move || buildhost::serve(&cfg, runner, theirs, hooks));
    (ours, dropped, h)
}

fn ask_raw(w: &World, line: &[u8]) -> Vec<Reply> {
    let (mut s, _, h) = connect(w);
    s.write_all(line).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let _ = h.join().unwrap();
    out.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn ask(w: &World, r: &Request) -> Vec<Reply> {
    let mut line = serde_json::to_vec(r).unwrap();
    line.push(b'\n');
    ask_raw(w, &line)
}

fn refused(replies: &[Reply], why: &str) {
    match replies {
        [Reply::Error(e)] => assert!(e.contains(why), "{e:?} lacks {why:?}"),
        _ => panic!("expected one error reply containing {why:?}, got {} replies", replies.len()),
    }
}

fn build_req(project: &str, commit: &str) -> Request {
    Request::Build { id: 7, project: project.into(), commit: commit.into(), release: "v1".into(), test_minutes: 30, test_jobs: 4, test_tz: "UTC".into(), bases: None }
}

#[test]
fn only_the_named_caller_may_connect() {
    let w = world("root");
    refused(&ask(&w, &Request::Ping {}), "only root may call");
    let w = world("no-such-user-here");
    refused(&ask(&w, &Request::Ping {}), "only no-such-user-here may call");
}

#[test]
fn a_ping_answers_and_says_whether_a_build_runs() {
    let w = world(&me());
    assert!(matches!(&ask(&w, &Request::Ping {})[..], [Reply::Pong { building: false, .. }]));
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(w.cfg.build.steps.join(".build-host.lock")).unwrap();
    use std::os::fd::AsRawFd;
    // SAFETY: flock on our own descriptor.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    assert!(matches!(&ask(&w, &Request::Ping {})[..], [Reply::Pong { building: true, .. }]));
    refused(&ask(&w, &build_req("hello", C1)), "the build host is already building");
    // A server that sends a stored setting above the cap (12) is taken, and run at 8:
    // it gets past the settings check to the lock.
    let r = Request::Build { id: 7, project: "hello".into(), commit: C1.into(), release: "v1".into(), test_minutes: 30, test_jobs: 12, test_tz: "UTC".into(), bases: None };
    refused(&ask(&w, &r), "the build host is already building");
}

#[test]
fn requests_outside_the_wire_are_refused() {
    let w = world(&me());
    refused(&ask_raw(&w, b"not json\n"), "not a request");
    refused(&ask_raw(&w, b"{\"req\":\"ping\",\"extra\":1}\n"), "not a request");
    refused(&ask_raw(&w, b"{\"req\":\"sweep\"}\n"), "not a request");
    // A server newer than its build host reads this to say the host needs upgrading.
    refused(&ask_raw(&w, b"{\"req\":\"sweep\"}\n"), "unknown variant");
    refused(&ask_raw(&w, b"{\"req\":\"ping\"}"), "ended before its newline");
    let mut long = vec![b' '; buildhost::MAX_REQUEST + 1];
    long.push(b'\n');
    refused(&ask_raw(&w, &long), "over 65536 bytes");
}

#[test]
fn only_listed_projects_and_plain_facts_are_taken() {
    let w = world(&me());
    refused(&ask(&w, &build_req("other", C1)), "not in build-host.toml");
    refused(&ask(&w, &Request::Tags { project: "other".into(), pattern: "v*".into() }), "not in build-host.toml");
    refused(&ask(&w, &Request::LsRemote { project: "other".into() }), "not in build-host.toml");
    refused(&ask(&w, &Request::Changes { deployment: 1, project: "other".into(), from: None, to: C1.into() }), "not a changes request");
    refused(&ask(&w, &Request::Changes { deployment: 1, project: "hello".into(), from: Some("HEAD".into()), to: C1.into() }), "not a changes request");
    let script = |project: &str, from: Option<&str>, to: &str, path: &str| Request::ScriptDiff {
        step: 3,
        project: project.into(),
        from: from.map(str::to_string),
        to: to.into(),
        path: path.into(),
    };
    refused(&ask(&w, &script("other", None, C1, "scripts/x.sh")), "not in build-host.toml");
    for (from, to, path) in
        [(None, "HEAD", "scripts/x.sh"), (Some("main"), C1, "scripts/x.sh"), (None, C1, "../x.sh"), (None, C1, "-x"), (None, C1, ":(top)x"), (None, C1, "/etc/shadow")]
    {
        refused(&ask(&w, &script("hello", from, to, path)), "not a script request");
    }
    refused(&ask(&w, &build_req("hello", "HEAD")), "not a build");
    refused(&ask(&w, &build_req("hello", &C1.to_uppercase())), "not a build");
    for (m, j, tz, rel) in [(0, 4, "UTC", "v1"), (181, 4, "UTC", "v1"), (30, 0, "UTC", "v1"), (30, 65, "UTC", "v1"), (30, 4, "../x", "v1"), (30, 4, "UTC", "../v1")] {
        let r = Request::Build { id: 7, project: "hello".into(), commit: C1.into(), release: rel.into(), test_minutes: m, test_jobs: j, test_tz: tz.into(), bases: None };
        refused(&ask(&w, &r), "not a build");
    }
    assert!(!w.runner.started.load(Ordering::SeqCst), "nothing refused reached the runner");
}

#[test]
fn tags_and_ls_remote_use_the_host_s_own_repo_list() {
    let w = world(&me());
    match &ask(&w, &Request::Tags { project: "hello".into(), pattern: "v*".into() })[..] {
        [Reply::Tags(t)] => assert_eq!(t, &vec![("v1".to_string(), C1.to_string())]),
        _ => panic!("no tags"),
    }
    assert!(matches!(&ask(&w, &Request::LsRemote { project: "hello".into() })[..], [Reply::LsRemote(Some(Some(c)))] if c == C1));
    // An ssh repo with no deploy keys configured: skipped, not tried.
    assert!(matches!(&ask(&w, &Request::LsRemote { project: "private".into() })[..], [Reply::LsRemote(None)]));
}

#[test]
fn a_dropped_link_stops_that_build_s_units() {
    let w = world(&me());
    let (mut s, dropped, _h) = connect(&w);
    let mut line = serde_json::to_vec(&build_req("hello", C1)).unwrap();
    line.push(b'\n');
    s.write_all(&line).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !w.runner.started.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "the build never started");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // A second build while this one holds the lock.
    refused(&ask(&w, &build_req("hello", C1)), "the build host is already building");
    drop(s);
    while !dropped.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < deadline, "the drop was never noticed");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let stops = w.runner.stops.lock().unwrap().clone();
    assert_eq!(stops.first().map(String::as_str), Some("[0-9]*"), "leftovers stopped under the lock first: {stops:?}");
    assert!(stops.contains(&"7-*".to_string()), "{stops:?}");
    assert_eq!(w.building.load(Ordering::SeqCst), 1, "only the build that took the lock");
}

/// A build host that answers with fixed bytes, for the client's checks.
struct Canned(Vec<u8>);

impl Connect for Canned {
    fn connect(&self) -> anyhow::Result<Link> {
        Ok(Link { input: Box::new(std::io::sink()), output: Box::new(std::io::Cursor::new(self.0.clone())), child: None })
    }
}

fn line(r: &Reply) -> Vec<u8> {
    let mut l = serde_json::to_vec(r).unwrap();
    l.push(b'\n');
    l
}

fn built(artifact: &str) -> Built {
    serde_json::from_value(serde_json::json!({ "artifact": artifact, "glibc": null, "toolchain": "rustc 1.98.1", "migrations": null, "notes": [], "fetch": [] })).unwrap()
}

fn client_build(bytes: Vec<u8>) -> (tempfile::TempDir, anyhow::Result<Built>, Vec<String>) {
    let d = tempfile::tempdir().unwrap();
    let ssh = Ssh { connect: Box::new(Canned(bytes)), artifacts: d.path().to_path_buf(), line_key: None };
    let mut said = vec![];
    let r = ssh.build(7, "hello", "ignored", C1, "v1", &Default::default(), None, &mut |l| said.push(l.to_string()));
    (d, r, said)
}

fn nothing_stored(d: &tempfile::TempDir) {
    let left: Vec<_> = std::fs::read_dir(d.path()).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn the_artifact_must_arrive_whole_and_match_its_record() {
    let body = b"not really an artifact".to_vec();
    let hex = blake3::hash(&body).to_hex().to_string();
    let reply = |name: &str, size: u64, bytes: &[u8]| {
        let mut v = line(&Reply::Say("built".into()));
        v.extend(line(&Reply::Built { built: built(name), size }));
        v.extend_from_slice(bytes);
        v
    };
    let n = body.len() as u64;
    for (bytes, why) in [
        (reply(&format!("blake3:{hex}"), n, &body[..5]), "didn't arrive intact"),
        (reply(&format!("blake3:{hex}"), n, &[&body[..], b"x"].concat()), "more than the artifact"),
        (reply(&format!("blake3:{}", "0".repeat(64)), n, &body), "didn't arrive intact"),
        (reply("blake3:../../etc/passwd", n, &body), "not blake3:<64 hex>"),
        (reply(&format!("sha256:{hex}"), n, &body), "not blake3:<64 hex>"),
        (reply(&format!("blake3:{hex}"), (1 << 30) + 1, &body), "over the"),
        // The right bytes, but not an artifact: this side's own check refuses it.
        (reply(&format!("blake3:{hex}"), n, &body), "bad tar entry"),
    ] {
        let (d, r, said) = client_build(bytes);
        let e = format!("{:#}", r.err().unwrap_or_else(|| panic!("{why}: accepted")));
        assert!(e.contains(why), "{why}: {e}");
        assert_eq!(said, vec!["built".to_string()]);
        nothing_stored(&d);
    }
}

#[test]
fn a_link_that_ends_early_or_lies_is_a_failed_build() {
    for (bytes, why) in [
        (line(&Reply::Say("fetching".into())), "lost contact with the build host"),
        (vec![], "lost contact with the build host"),
        (line(&Reply::Error("the build host is already building".into())), "the build host is already building"),
        (line(&Reply::Tags(vec![])), "answered a build with tags"),
        (b"{\"say\":\"no newline\"}".to_vec(), "too long or cut short"),
        (b"garbage\n".to_vec(), "can't read"),
    ] {
        let (d, r, _) = client_build(bytes);
        let e = format!("{:#}", r.err().unwrap_or_else(|| panic!("{why}: accepted")));
        assert!(e.contains(why), "{why}: {e}");
        nothing_stored(&d);
    }
}

/// The client and the build host, end to end over a socket pair.
struct Pair(World);

impl Connect for Pair {
    fn connect(&self) -> anyhow::Result<Link> {
        let (s, _, _) = connect(&self.0);
        Ok(Link { input: Box::new(s.try_clone()?), output: Box::new(s), child: None })
    }
}

#[test]
fn the_client_reaches_the_build_host() {
    let d = tempfile::tempdir().unwrap();
    let w = world(&me());
    let building = w.building.clone();
    let ssh = Ssh { connect: Box::new(Pair(w)), artifacts: d.path().to_path_buf(), line_key: None };
    assert!(!ssh.ping().unwrap().1);
    assert_eq!(ssh.tags("hello", "ignored", "v*").unwrap(), vec![("v1".to_string(), C1.to_string())]);
    assert_eq!(ssh.ls_remote("hello", "ignored").unwrap().unwrap(), Some(C1.to_string()));
    assert!(ssh.ls_remote("private", "ignored").is_none());
    assert_eq!(building.load(Ordering::SeqCst), 0, "ping, tags and ls-remote never arm a build's clean-up");
    let e = format!("{:#}", ssh.tags("other", "ignored", "v*").unwrap_err());
    assert!(e.contains("refused") && e.contains("not in build-host.toml"), "{e}");
}

#[test]
fn build_host_toml_is_strict() {
    let w = world(&me());
    let base = format!(
        "artifacts = \"{}\"\n[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n",
        w.cfg.artifacts.display()
    );
    assert!(HostConfig::parse(&format!("{base}[projects]\nhello = \"x\"\n")).is_ok());
    assert!(HostConfig::parse(&format!("{base}socket = \"/x\"\n[projects]\n")).is_err(), "unknown key");
    assert!(HostConfig::parse(&format!("{base}[projects]\n\"../x\" = \"x\"\n")).is_err(), "bad project name");
    let base = format!("{base}[projects]\n");
    assert!(HostConfig::parse(&base).is_ok());
    assert!(HostConfig::parse(&base.replace("mirrors = \"/m\"", "mirrors = \"m\"")).is_err(), "relative folder");
    assert!(HostConfig::parse(&base.replacen(&format!("artifacts = \"{}\"", w.cfg.artifacts.display()), "artifacts = \"a\"", 1)).is_err(), "relative artifacts");
}

/// The example `examples/deploy/build-host/build-host.toml` parses, and builds exactly its one
/// project, by name.
#[test]
fn the_example_build_host_settings_parse() {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/deploy/build-host/build-host.toml")).unwrap();
    let c = HostConfig::parse(&text).unwrap();
    assert_eq!(c.projects.keys().map(String::as_str).collect::<Vec<_>>(), ["web"]);
    assert_eq!(c.projects["web"], "git@github.com:example/web.git");
}

#[test]
fn a_quiet_step_says_it_is_still_running_until_stopped() {
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let s = said.clone();
    let beat = buildhost::Heartbeat::start(
        move |r: &Reply| {
            if let Reply::Say(l) = r {
                s.lock().unwrap().push(l.clone());
            }
            Ok(())
        },
        std::time::Duration::from_millis(300),
    );
    // Nothing said yet: no step, so no line.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(said.lock().unwrap().is_empty());
    beat.said("test (gshank-build, no network)");
    std::thread::sleep(std::time::Duration::from_millis(2000));
    beat.stop();
    let n = said.lock().unwrap().len();
    assert!((1..=8).contains(&n), "about one line per 300 ms of quiet: {:?}", said.lock().unwrap());
    assert!(said.lock().unwrap().iter().all(|l| l == "test: still running, 0 min"), "{:?}", said.lock().unwrap());
    // Stopped: nothing more.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(said.lock().unwrap().len(), n);
}

#[test]
fn a_build_asking_for_a_line_with_envs_a_line_cant_hold_is_refused() {
    let w = world(&me());
    let b = |env: &str, last: Option<String>| gshank_server::line::Base { env: env.into(), last, last_build: None };
    for bases in [vec![b("Live", None)], vec![b("b", None), b("a", None)], vec![b("live", Some("A".repeat(40)))]] {
        let r =
            Request::Build { id: 7, project: "hello".into(), commit: C1.into(), release: "v1".into(), test_minutes: 30, test_jobs: 4, test_tz: "UTC".into(), bases: Some(bases) };
        refused(&ask(&w, &r), "or envs");
    }
}
