//! A project's own account asking for its own root steps (docs/root-step-hosts.md §3):
//! only on a `[root_steps]` grant for that project and host; seeing only its projects' steps;
//! held back an hour after the approver rejects one (an owner lifts it); and nobody's new step while
//! one delivered to the host still waits there, by the host's own word.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use gshank_server::config::{Config, Role, User};
use gshank_server::db;
use gshank_server::deploy::Transport;
use serde_json::{Value, json};

/// The hosts' receivers: `status` answers from a list (`None`: no answer), one per call.
struct Hosts(Mutex<Vec<Option<Value>>>);

impl Transport for Hosts {
    fn call(&self, _host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(command, "status", "asking for a step only ever asks the host for its status");
        match self.0.lock().unwrap().pop() {
            Some(Some(v)) => Ok(v),
            _ => anyhow::bail!("ssh: connection reset"),
        }
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(Value::Null))
}

struct World {
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: PathBuf,
    db: PathBuf,
    hosts: Arc<Hosts>,
}

/// Projects auth, app3 and hello, with an env on build1 and on hub1; agent-auth holds auth
/// and app3, granted root steps for auth on build1 only. We are `me`.
fn world(me: &str) -> World {
    let d = tempfile::tempdir().unwrap();
    let dbp = d.path().join("g.db");
    {
        let c = db::open(&dbp).unwrap();
        for p in ["auth", "app3", "hello"] {
            db::add_project(&c, p, &format!("git@x:{p}.git"), 1, "alice").unwrap();
        }
        for (name, host) in [("auth-build1", "build1"), ("auth-hub1", "hub1")] {
            let env = db::Env {
                name: name.into(),
                host: host.into(),
                project: "auth".into(),
                app: "a".into(),
                gated: true,
                needs_same_build: None,
                needs_at_least_env: None,
                needs_at_least_build: None,
            };
            db::add_env(&c, &env).unwrap();
        }
    }
    std::fs::create_dir_all(d.path().join("artifacts")).unwrap();
    let sock = d.path().join("cli.sock");
    let config = Config {
        root_steps: BTreeMap::from([("agent-auth".to_string(), BTreeMap::from([("auth".to_string(), vec!["build1".to_string()])]))]),
        mesh: None,
        socket: sock.clone(),
        db: dbp.clone(),
        artifacts: d.path().join("artifacts"),
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([
            ("alice".to_string(), Role::Owner.into()),
            ("agent".to_string(), Role::Agent.into()),
            ("agent-auth".to_string(), User { role: Role::Agent, projects: Some(["auth".to_string(), "app3".to_string()].into()) }),
        ]),
    };
    let hosts = Arc::new(Hosts(Mutex::new(vec![])));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = HashMap::from([(my_uid(), me.to_string())]);
    let h = hosts.clone();
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, h, Arc::new(gshank_server::build::Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    World { _d: d, _rt: rt, sock, db: dbp, hosts }
}

fn ask(project: &str, host: &str) -> String {
    format!(r#"{{"project":"{project}","host":"{host}","commit":"{}","script":"scripts/x.sh"}}"#, "a".repeat(40))
}

fn steps(db: &Path) -> i64 {
    rusqlite::Connection::open(db).unwrap().query_row("SELECT count(*) FROM root_steps", [], |r| r.get(0)).unwrap()
}

/// Step `id` as if the approver approved it and its host took it: waiting there for `run`.
fn delivered(db: &Path, id: i64) {
    let c = rusqlite::Connection::open(db).unwrap();
    assert!(db::approve_root_step(&c, id, "{}", "alice", 2).unwrap());
    db::finish_root_step(&c, id, "root_step_waiting", "waits on the host", 3).unwrap();
}

fn status(root_step: Option<Value>) -> Value {
    let mut d = json!({ "host": "build1", "last_seq": 1, "envs": {} });
    if let Some(r) = root_step {
        d["root_step"] = r;
    }
    json!({ "outcome": "status", "message": "", "detail": d })
}

// If this failed, a project's own account could ask for another project's root step, or for
// its own on a host it wasn't granted: root on that host by an account the approver limited.

#[test]
fn a_project_account_asks_only_for_its_granted_project_and_host() {
    let w = world("agent-auth");
    let me = call(&w.sock, "GET", "/v1/whoami", None).1;
    assert_eq!(me["root_steps"], json!({ "auth": ["build1"] }), "whoami shows the grant: {me}");
    for (project, host, why) in
        [("auth", "hub1", "auth's root steps on hub1"), ("app3", "build1", "app3's root steps on build1"), ("hello", "build1", "hello's root steps on build1")]
    {
        let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask(project, host)));
        assert_eq!(code, 403, "{project} on {host}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains(why) && e.contains("[root_steps]")), "{v}");
    }
    assert_eq!(steps(&w.db), 0, "a refusal writes nothing");
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1")));
    assert_eq!((code, v["state"].as_str()), (202, Some("waiting_approval")), "{v}");
    assert!(v.get("short_code").is_none(), "the asker is not handed the code: {v}");
    // Lifting a hold is the owner's.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/lift-hold", Some("")).0, 403);
}

// If this failed, a project's account could read another project's root steps (their
// scripts, commits and arguments).

#[test]
fn a_project_account_sees_only_its_projects_root_steps() {
    let w = world("agent-auth");
    {
        let c = rusqlite::Connection::open(&w.db).unwrap();
        for (p, h) in [("hello", "build1"), ("auth", "hub1"), ("app3", "web1")] {
            db::new_root_step(&c, p, h, &"a".repeat(40), "scripts/x.sh", "", "agent", 1, |id| format!("statement {id}")).unwrap();
        }
    }
    let (code, v) = call(&w.sock, "GET", "/v1/root-steps?limit=50", None);
    assert_eq!(code, 200, "{v}");
    let mut seen: Vec<&str> = v.as_array().unwrap().iter().map(|r| r["project"].as_str().unwrap()).collect();
    seen.sort();
    assert_eq!(seen, ["app3", "auth"], "{v}");
    assert_eq!(call(&w.sock, "GET", "/v1/root-steps/1", None).0, 404, "hello's step is not found");
    assert_eq!(call(&w.sock, "GET", "/v1/root-steps/2", None).0, 200);
    // The statement hashes to the code the approver types: never handed to the agent that asked.
    assert!(call(&w.sock, "GET", "/v1/root-steps/2", None).1.get("statement").is_none());
    assert!(call(&w.sock, "GET", "/v1/root-steps?limit=50", None).1.as_array().unwrap().iter().all(|x| x.get("statement").is_none()));
}

// If this failed, an account the approver turned down could ask again at once, over and over,
// until a look-alike got through.

#[test]
fn a_rejected_step_holds_its_project_account_back_an_hour_until_an_owner_lifts_it() {
    let w = world("agent-auth");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    let now = gshank_core::time::now_ms();
    assert!(db::reject_root_step(&rusqlite::Connection::open(&w.db).unwrap(), 1, "alice", now).unwrap());
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1")));
    assert_eq!(code, 429, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("rejected root step 1") && e.contains("--lift-hold")), "{v}");
    assert_eq!(steps(&w.db), 1);
    // An hour later, or another account's rejected step: no hold.
    let c = rusqlite::Connection::open(&w.db).unwrap();
    assert_eq!(db::root_step_hold(&c, "agent-auth", "build1", now + db::ROOT_STEP_HOLD_MS + 1).unwrap(), None);
    assert_eq!(db::root_step_hold(&c, "agent", "build1", now).unwrap(), None);
    assert_eq!(db::root_step_hold(&c, "agent-auth", "hub1", now).unwrap(), None, "only on that host");
    // An owner lifts it (in the database, as the route does); then it may ask again.
    assert!(db::clear_root_step_hold(&c, 1, "alice").unwrap());
    assert!(!db::clear_root_step_hold(&c, 1, "alice").unwrap(), "lifted once");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
}

#[test]
fn the_owner_lifts_a_hold_and_an_unscoped_agent_is_never_held() {
    let w = world("alice");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    let c = rusqlite::Connection::open(&w.db).unwrap();
    db::reject_root_step(&c, 1, "alice", gshank_core::time::now_ms()).unwrap();
    // The owner asks again at once: only project accounts are held.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps/1/lift-hold", Some(""));
    assert_eq!(code, 200, "{v}");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/lift-hold", Some("")).0, 409);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/2/lift-hold", Some("")).0, 409, "not a rejected step");
}

// If this failed, a new step could replace one the approver approved that still waits on the
// host (the receiver keeps only one), or pile up behind it.

#[test]
fn no_new_step_while_one_delivered_still_waits_on_its_host() {
    let w = world("agent");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    delivered(&w.db, 1);
    // The host says step 1 waits; then that it can't be asked; then an older receiver (no
    // root_step field); each refused. Replies are popped from the end.
    *w.hosts.0.lock().unwrap() = vec![
        Some(json!({ "outcome": "status", "message": "", "detail": { "host": "build1", "last_seq": 1 } })),
        None,
        Some(status(Some(json!({ "step": 1, "project": "auth", "until": 9_999_999_999u64, "expired": false })))),
    ];
    for want in ["waits on build1 for gshank-apply-root run", "did not answer", "an older receiver"] {
        let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1")));
        assert_eq!(code, 409, "{want}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains(want)), "{want}: {v}");
    }
    assert_eq!(steps(&w.db), 1);
    // Another host isn't asked; and once build1 says nothing waits (shown, run or declined), or
    // only an expired step, a new one is taken.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "hub1"))).0, 202);
    *w.hosts.0.lock().unwrap() = vec![Some(status(Some(json!({ "step": 1, "project": "auth", "until": 1, "expired": true })))), Some(status(Some(Value::Null)))];
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    delivered(&w.db, 3);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("hello", "build1"))).0, 202, "an expired one doesn't block");
}

// If this failed, a step whose delivery answer was lost (it may wait on the host) could be
// replaced by a new one without the host being asked.

#[test]
fn a_step_sent_with_its_answer_lost_also_asks_the_host() {
    let w = world("agent");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    {
        let c = rusqlite::Connection::open(&w.db).unwrap();
        assert!(db::approve_root_step(&c, 1, "{}", "alice", 2).unwrap());
        db::finish_root_step(&c, 1, "unknown", "ssh: reset; the target may have acted", 3).unwrap();
    }
    *w.hosts.0.lock().unwrap() = vec![Some(status(Some(Value::Null))), Some(status(Some(json!({ "step": 1, "project": "auth", "until": 9_999_999_999u64, "expired": false }))))];
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1")));
    assert_eq!(code, 409, "the host says it has it: {v}");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202, "the host says nothing waits");
    assert!(w.hosts.0.lock().unwrap().is_empty(), "the host was asked both times");
}

// If this failed, a project's own account could close its root step as run (hiding one the approver
// never ran), or the owner's close would lose its note or show as still waiting.

#[test]
fn only_the_owner_closes_a_sent_step_as_run_with_a_note() {
    let w = world("agent-auth");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    delivered(&w.db, 1);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/done", Some(r#"{"note":"ran it"}"#)).0, 403);
    drop(w);
    let w = world("alice");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("auth", "build1"))).0, 202);
    delivered(&w.db, 1);
    assert_eq!(call(&w.sock, "GET", "/v1/root-steps/1", None).1["status"], "waiting_on_host");
    for bad in [r#"{"note":"  "}"#, r#"{"note":"two\nlines"}"#] {
        assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/done", Some(bad)).0, 400, "{bad}");
    }
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps/1/done", Some(r#"{"note":"ticked on the page"}"#));
    assert_eq!(code, 200, "{v}");
    let r = call(&w.sock, "GET", "/v1/root-steps/1", None).1;
    assert_eq!((r["status"].as_str(), r["done_note"].as_str()), (Some("run"), Some("ticked on the page")), "{r}");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/done", Some(r#"{"note":"again"}"#)).0, 409);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/9/done", Some(r#"{"note":"x"}"#)).0, 409, "no such step");
}
