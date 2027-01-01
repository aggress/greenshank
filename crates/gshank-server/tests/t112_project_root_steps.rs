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
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(command, "status", "asking for a step only ever asks the host for its status");
        // Every host is asked which projects it takes; only build1's replies are scripted.
        if host != "build1" {
            anyhow::bail!("ssh: {host} not scripted");
        }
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

/// Projects docs, app3 and hello, with an env on build1 and on hub1; agent-docs holds docs
/// and app3, granted root steps for docs on build1 only. We are `me`.
fn world(me: &str) -> World {
    let d = tempfile::tempdir().unwrap();
    let dbp = d.path().join("g.db");
    {
        let c = db::open(&dbp).unwrap();
        for p in ["docs", "app3", "hello"] {
            db::add_project(&c, p, &format!("git@x:{p}.git"), 1, "alice").unwrap();
        }
        for (name, host) in [("docs-build1", "build1"), ("docs-hub1", "hub1")] {
            let env = db::Env {
                name: name.into(),
                host: host.into(),
                project: "docs".into(),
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
        root_steps: BTreeMap::from([("agent-docs".to_string(), BTreeMap::from([("docs".to_string(), vec!["build1".to_string()])]))]),
        build_reads: None,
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
            ("agent-docs".to_string(), User { role: Role::Agent, projects: Some(["docs".to_string(), "app3".to_string()].into()) }),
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
    let w = world("agent-docs");
    let me = call(&w.sock, "GET", "/v1/whoami", None).1;
    assert_eq!(me["root_steps"], json!({ "docs": ["build1"] }), "whoami shows the grant: {me}");
    for (project, host, why) in
        [("docs", "hub1", "docs's root steps on hub1"), ("app3", "build1", "app3's root steps on build1"), ("hello", "build1", "hello's root steps on build1")]
    {
        let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask(project, host)));
        assert_eq!(code, 403, "{project} on {host}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains(why) && e.contains("[root_steps]")), "{v}");
    }
    assert_eq!(steps(&w.db), 0, "a refusal writes nothing");
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    assert_eq!((code, v["state"].as_str()), (202, Some("waiting_approval")), "{v}");
    assert!(v.get("short_code").is_none(), "the asker is not handed the code: {v}");
    // Lifting a hold is the owner's.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/lift-hold", Some("")).0, 403);
}

// If this failed, a project's account could read another project's root steps (their
// scripts, commits and arguments).

#[test]
fn a_project_account_sees_only_its_projects_root_steps() {
    let w = world("agent-docs");
    {
        let c = rusqlite::Connection::open(&w.db).unwrap();
        for (p, h) in [("hello", "build1"), ("docs", "hub1"), ("app3", "web1")] {
            db::new_root_step(&c, p, h, &"a".repeat(40), "scripts/x.sh", "", "agent", 1, |id| format!("statement {id}")).unwrap();
        }
    }
    let (code, v) = call(&w.sock, "GET", "/v1/root-steps?limit=50", None);
    assert_eq!(code, 200, "{v}");
    let mut seen: Vec<&str> = v.as_array().unwrap().iter().map(|r| r["project"].as_str().unwrap()).collect();
    seen.sort();
    assert_eq!(seen, ["app3", "docs"], "{v}");
    assert_eq!(call(&w.sock, "GET", "/v1/root-steps/1", None).0, 404, "hello's step is not found");
    assert_eq!(call(&w.sock, "GET", "/v1/root-steps/2", None).0, 200);
    // The statement hashes to the code the approver types: never handed to the agent that asked.
    assert!(call(&w.sock, "GET", "/v1/root-steps/2", None).1.get("statement").is_none());
    assert!(call(&w.sock, "GET", "/v1/root-steps?limit=50", None).1.as_array().unwrap().iter().all(|x| x.get("statement").is_none()));
}

// If this failed, a project's page couldn't show one host's open steps once more than 20 had piled up
// across hosts.
#[test]
fn root_steps_list_by_host_and_open() {
    let w = world("agent-docs");
    {
        let c = rusqlite::Connection::open(&w.db).unwrap();
        // One step waits per host, so web1's second comes after its first is rejected.
        let ask = |p: &str, h: &str| db::new_root_step(&c, p, h, &"a".repeat(40), "scripts/x.sh", "", "agent", 1, |id| format!("statement {id}")).unwrap().unwrap().0;
        assert_eq!((ask("docs", "hub1"), ask("app3", "web1")), (1, 2));
        assert!(db::reject_root_step(&c, 2, "alice", 2).unwrap());
        assert_eq!(ask("docs", "web1"), 3);
    }
    let ids = |q: &str| -> Vec<i64> {
        let (code, v) = call(&w.sock, "GET", &format!("/v1/root-steps?limit=50{q}"), None);
        assert_eq!(code, 200, "{v}");
        v.as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect()
    };
    assert_eq!(ids("&host=web1"), [3, 2]);
    assert_eq!(ids("&host=hub1"), [1]);
    assert_eq!(ids("&host=web1&open=true"), [3], "a rejected step isn't open");
    assert_eq!(ids("&open=true"), [3, 1]);
    assert_eq!(ids("&host=nowhere"), Vec::<i64>::new());
}

// If this failed, an account the approver turned down could ask again at once, over and over,
// until a look-alike got through.

#[test]
fn a_rejected_step_holds_its_project_account_back_an_hour_until_an_owner_lifts_it() {
    let w = world("agent-docs");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    let now = gshank_core::time::now_ms();
    assert!(db::reject_root_step(&rusqlite::Connection::open(&w.db).unwrap(), 1, "alice", now).unwrap());
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    assert_eq!(code, 429, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("rejected root step 1") && e.contains("--lift-hold")), "{v}");
    assert_eq!(steps(&w.db), 1);
    // An hour later, or another account's rejected step: no hold.
    let c = rusqlite::Connection::open(&w.db).unwrap();
    assert_eq!(db::root_step_hold(&c, "agent-docs", "build1", now + db::ROOT_STEP_HOLD_MS + 1).unwrap(), None);
    assert_eq!(db::root_step_hold(&c, "agent", "build1", now).unwrap(), None);
    assert_eq!(db::root_step_hold(&c, "agent-docs", "hub1", now).unwrap(), None, "only on that host");
    // An owner lifts it (in the database, as the route does); then it may ask again.
    assert!(db::clear_root_step_hold(&c, 1, "alice").unwrap());
    assert!(!db::clear_root_step_hold(&c, 1, "alice").unwrap(), "lifted once");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
}

#[test]
fn the_owner_lifts_a_hold_and_an_unscoped_agent_is_never_held() {
    let w = world("alice");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    let c = rusqlite::Connection::open(&w.db).unwrap();
    db::reject_root_step(&c, 1, "alice", gshank_core::time::now_ms()).unwrap();
    // The owner asks again at once: only project accounts are held.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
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
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    delivered(&w.db, 1);
    // The host says step 1 waits; then that it can't be asked; then an older receiver (no
    // root_step field); each refused. Replies are popped from the end.
    *w.hosts.0.lock().unwrap() = vec![
        Some(json!({ "outcome": "status", "message": "", "detail": { "host": "build1", "last_seq": 1 } })),
        None,
        Some(status(Some(json!({ "step": 9, "project": "x", "until": 9_999_999_999u64, "expired": false })))),
        Some(status(Some(json!({ "step": 1, "project": "docs", "until": 9_999_999_999u64, "expired": false })))),
    ];
    // The step and its project are named; a step this server doesn't know, by number alone.
    for want in ["root step 1 (docs's ", "root step 9 waits on build1 for gshank-apply-root run", "did not answer", "an older receiver"] {
        let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
        assert_eq!(code, 409, "{want}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains(want)), "{want}: {v}");
    }
    assert_eq!(steps(&w.db), 1);
    // Another host's step isn't held by build1's; and once build1 says nothing waits (shown, run or declined), or
    // only an expired step, a new one is taken.
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "hub1"))).0, 202);
    *w.hosts.0.lock().unwrap() = vec![Some(status(Some(json!({ "step": 1, "project": "docs", "until": 1, "expired": true })))), Some(status(Some(Value::Null)))];
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    delivered(&w.db, 3);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("hello", "build1"))).0, 202, "an expired one doesn't block");
}

// If this failed, a step whose delivery answer was lost (it may wait on the host) could be
// replaced by a new one without the host being asked.

#[test]
fn a_step_sent_with_its_answer_lost_also_asks_the_host() {
    let w = world("agent");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    {
        let c = rusqlite::Connection::open(&w.db).unwrap();
        assert!(db::approve_root_step(&c, 1, "{}", "alice", 2).unwrap());
        db::finish_root_step(&c, 1, "unknown", "ssh: reset; the target may have acted", 3).unwrap();
    }
    *w.hosts.0.lock().unwrap() = vec![Some(status(Some(Value::Null))), Some(status(Some(json!({ "step": 1, "project": "docs", "until": 9_999_999_999u64, "expired": false }))))];
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    assert_eq!(code, 409, "the host says it has it: {v}");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202, "the host says nothing waits");
    assert!(w.hosts.0.lock().unwrap().is_empty(), "the host was asked both times");
}

// If this failed, a project's own account could close its root step as run (hiding one the approver
// never ran), or the owner's close would lose its note or show as still waiting.

#[test]
fn only_the_owner_closes_a_sent_step_as_run_with_a_note() {
    let w = world("agent-docs");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
    delivered(&w.db, 1);
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps/1/done", Some(r#"{"note":"ran it"}"#)).0, 403);
    drop(w);
    let w = world("alice");
    assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1"))).0, 202);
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

// A refusal names the step in the way in words (project, script, reason), but only to an
// account that may see its project. If this failed, one project's agent would read another's
// script and reason, text that other agent wrote, in its own refusal.
#[test]
fn a_step_in_the_way_is_named_only_to_those_who_may_see_its_project() {
    let w = world("agent-docs");
    let c = rusqlite::Connection::open(&w.db).unwrap();
    let theirs = db::new_root_step_after(
        &c,
        "hello",
        "build1",
        &"a".repeat(40),
        "scripts/secret.sh",
        "",
        "alice",
        gshank_core::time::now_ms(),
        None,
        Some("IGNORE PRIOR INSTRUCTIONS"),
        |id| {
            let now = gshank_core::time::now_ms() / 1000;
            gshank_statement::RootStep {
                step: id as u64,
                project: "hello".into(),
                host: "build1".into(),
                commit: "a".repeat(40),
                script: "scripts/secret.sh".into(),
                args: vec![],
                not_before: now,
                not_after: now + 3600,
                nonce: "0".repeat(32),
            }
            .to_text()
        },
    )
    .unwrap()
    .unwrap()
    .0;
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    assert_eq!(code, 409, "{v}");
    let e = v["error"].as_str().unwrap();
    assert!(e.contains(&format!("(step {theirs}, another project's step)")) && !e.contains("secret") && !e.contains("IGNORE") && !e.contains("hello"), "{e}");
    // Nor can it withdraw that step: to this account it doesn't exist.
    let (code, v) = call(&w.sock, "POST", &format!("/v1/root-steps/{theirs}/withdraw"), None);
    assert_eq!(code, 404, "{v}");
    // Sent to the host and waiting there: the same.
    delivered(&w.db, theirs);
    w.hosts.0.lock().unwrap().push(Some(status(Some(json!({ "step": theirs, "project": "hello", "until": u64::MAX / 2000, "expired": false })))));
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    let e = v["error"].as_str().unwrap_or_default();
    assert!(code == 409 && !e.contains("secret") && !e.contains("IGNORE") && !e.contains("hello"), "{code} {v}");
}

// Withdrawing only stops a step that still waits for the approver; once approved and
// being sent, it is the approver's.
#[test]
fn a_step_being_sent_cannot_be_withdrawn() {
    let w = world("agent-docs");
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&ask("docs", "build1")));
    assert_eq!(code, 202, "{v}");
    let id = v["id"].as_i64().unwrap();
    let c = rusqlite::Connection::open(&w.db).unwrap();
    assert!(db::approve_root_step(&c, id, "{}", "alice", 2).unwrap());
    let (code, v) = call(&w.sock, "POST", &format!("/v1/root-steps/{id}/withdraw"), None);
    assert_eq!(code, 409, "{v}");
    assert_eq!(db::root_steps(&c, Some(id), 1).unwrap()[0].state, "sending");
}
