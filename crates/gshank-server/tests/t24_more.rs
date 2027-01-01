//! Task t24 extras: the cancel endpoint, the waiting-for-you step message, and the
//! `wait_until` checks.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gshank_server::config::{Config, Role};
use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{record_delivered, watch_once};
use rusqlite::Connection;
use serde_json::{Value, json};

/// A machine whose replies come from a list, one per call; `None` is a failed call.
/// With `status_neutral`, `status` calls get a neutral answer instead of a list reply, so
/// the server's 15-second watcher never eats a reply meant for `cancel`.
struct Machine(Mutex<VecDeque<Option<Value>>>, Mutex<Vec<String>>, bool);

fn neutral_status() -> Value {
    json!({ "outcome": "status", "message": "",
        "detail": { "host": "web1", "last_seq": 7, "envs": { "prod": { "idle": true } } } })
}

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        self.1.lock().unwrap().push(format!("{host} {command}"));
        if self.2 && command == "status" {
            return Ok(neutral_status());
        }
        match self.0.lock().unwrap().pop_front() {
            Some(v) => v.map_or_else(|| anyhow::bail!("ssh: connection reset"), Ok),
            None => anyhow::bail!("ssh: no reply left (test bug)"),
        }
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

struct World {
    d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: std::path::PathBuf,
    machine: Arc<Machine>,
    id: i64,
}

/// A server whose only caller is an agent, with a waiting root change of `prod` (host
/// web1) at seq 7: the deployment is `running`, watched for the day. Real time, because
/// the server's watcher expires by the real clock.
fn world() -> World {
    let d = tempfile::tempdir().unwrap();
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let id;
    {
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        db::add_env(
            &c,
            &db::Env {
                name: "prod".into(),
                host: "web1".into(),
                project: "hello".into(),
                app: "hello".into(),
                gated: false,
                needs_same_build: None,
                needs_at_least_env: None,
                needs_at_least_build: None,
            },
        )
        .unwrap();
        let b = db::new_build(&c, "hello", &"a".repeat(40), "v2", "alice", 1).unwrap();
        db::finish_build(&c, b, true, Some("blake3:aa"), None, "ok", 2).unwrap();
        let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
        id = db::new_deployment(&c, "prod", &b, false, "sending", "alice", 3).unwrap();
        record_delivered(
            &c,
            id,
            &Delivered {
                statement: None,
                outcome: "accepted".into(),
                message: "prod: waiting on web1".into(),
                detail: Some(json!({ "seq": 7, "max_apply_secs": 600, "waiting_root": true, "wait_until": now_ms / 1000 + 86_400 })),
            },
            now_ms,
        )
        .unwrap();
    }
    let machine = Arc::new(Machine(Mutex::new(VecDeque::new()), Mutex::new(Vec::new()), true));
    std::fs::create_dir_all(d.path().join("artifacts")).unwrap();
    let sock = d.path().join("cli.sock");
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: d.path().join("g.db"),
        artifacts: d.path().join("artifacts"),
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into()), ("agent".to_string(), Role::Agent.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = HashMap::from([(my_uid(), "agent".to_string())]);
    let m = machine.clone();
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, m, Arc::new(gshank_server::build::Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    World { d, _rt: rt, sock, machine, id }
}

fn get_state(w: &World) -> Value {
    let (_, d) = call(&w.sock, "GET", &format!("/v1/deployments/{}", w.id));
    d
}

#[test]
fn a_waiting_deploy_is_cancelled_as_dropped() {
    let w = world();
    w.machine.0.lock().unwrap().push_back(Some(json!({ "outcome": "dropped", "message": "prod: dropped" })));
    let (code, v) = call(&w.sock, "POST", &format!("/v1/deployments/{}/cancel", w.id));
    assert_eq!((code, &v), (200, &json!({ "outcome": "dropped" })), "{v}");
    assert!(w.machine.1.lock().unwrap().iter().any(|c| c == "web1 cancel prod 7"), "{:?}", w.machine.1.lock().unwrap());
    let d = get_state(&w);
    assert_eq!((d["state"].as_str(), d["outcome"].as_str()), (Some("finished"), Some("dropped")), "{d}");
    assert_eq!(d["message"], "prod: dropped", "{d}");
    let audit = db::recent_audit(&db::open(&w.d.path().join("g.db")).unwrap(), 50).unwrap();
    let audit = serde_json::to_string(&audit).unwrap();
    assert!(audit.contains("cancelled"), "the audit says what changed: {audit}");
    // A second cancel: not running any more, refused with no machine call.
    let calls = w.machine.1.lock().unwrap().len();
    let (code, v) = call(&w.sock, "POST", &format!("/v1/deployments/{}/cancel", w.id));
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].is_string(), "{v}");
    assert_eq!(w.machine.1.lock().unwrap().len(), calls, "a refusal makes no machine call");
    // No such deployment: 404.
    let (code, _) = call(&w.sock, "POST", "/v1/deployments/999/cancel");
    assert_eq!(code, 404);
}

#[test]
fn a_refusing_or_failed_machine_leaves_the_watch_running() {
    let w = world();
    w.machine.0.lock().unwrap().push_back(Some(json!({ "outcome": "refused", "message": "prod: not waiting" })));
    let (code, v) = call(&w.sock, "POST", &format!("/v1/deployments/{}/cancel", w.id));
    assert_eq!((code, &v), (409, &json!({ "error": "prod: not waiting" })), "{v}");
    assert_eq!(get_state(&w)["state"], "running");
    w.machine.0.lock().unwrap().push_back(None);
    let (code, v) = call(&w.sock, "POST", &format!("/v1/deployments/{}/cancel", w.id));
    assert_eq!(code, 502, "{v}");
    assert!(v["error"].is_string(), "{v}");
    assert_eq!(get_state(&w)["state"], "running");
}

fn dep(c: &Connection, id: i64) -> db::Deployment {
    db::deployments(c, Some(id), 1).unwrap().remove(0)
}

/// A local database with a waiting root change at seq 7 (no server involved).
fn waiting_world(d: &std::path::Path) -> (Connection, i64) {
    let c = db::open(&d.join("g.db")).unwrap();
    db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
    db::add_env(
        &c,
        &db::Env {
            name: "prod".into(),
            host: "web1".into(),
            project: "hello".into(),
            app: "hello".into(),
            gated: false,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        },
    )
    .unwrap();
    let b = db::new_build(&c, "hello", &"a".repeat(40), "v2", "alice", 1).unwrap();
    db::finish_build(&c, b, true, Some("blake3:aa"), None, "ok", 2).unwrap();
    let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
    let id = db::new_deployment(&c, "prod", &b, false, "sending", "alice", 3).unwrap();
    (c, id)
}

fn waiting_reply(until: Value) -> Delivered {
    let mut detail = json!({ "seq": 7, "max_apply_secs": 600, "waiting_root": true });
    if !until.is_null() {
        detail["wait_until"] = until;
    }
    Delivered { statement: None, outcome: "accepted".into(), message: "prod: waiting".into(), detail: Some(detail) }
}

#[test]
fn the_watcher_says_waiting_for_you_in_build1es_own_words() {
    let d = tempfile::tempdir().unwrap();
    let (c, id) = waiting_world(d.path());
    record_delivered(&c, id, &waiting_reply(json!(90_000)), 1_000).unwrap();
    let st = json!({
        "outcome": "status",
        "message": "",
        "detail": { "host": "web1", "last_seq": 7, "envs": { "prod": { "idle": true, "waiting_root": { "seq": 7, "wait_until": 90_000 } } } }
    });
    let m = Machine(Mutex::new(VecDeque::from([Some(st)])), Mutex::new(Vec::new()), false);
    let c = Mutex::new(c);
    assert_eq!(watch_once(&c, &m, 2_000).unwrap(), 0);
    assert_eq!(dep(&c.lock().unwrap(), id).message.as_deref(), Some("waiting for you on web1 (seq 7): run sudo /services/greenshank-receive/bin/gshank-apply-root prod"));
}

#[test]
fn a_waiting_reply_needs_a_usable_wait_until() {
    // now is 1 s into the epoch: wait_until must be strictly ahead and within two days.
    for bad in [json!(1), json!(172_802), Value::Null, json!(90_000.5), json!("-5")] {
        let d = tempfile::tempdir().unwrap();
        let (c, id) = waiting_world(d.path());
        let until = bad.clone();
        record_delivered(&c, id, &waiting_reply(bad), 1_000).unwrap();
        assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "{until}");
    }
    // The two boundaries are usable.
    for good in [json!(2), json!(172_801)] {
        let d = tempfile::tempdir().unwrap();
        let (c, id) = waiting_world(d.path());
        let until = good.clone();
        record_delivered(&c, id, &waiting_reply(good), 1_000).unwrap();
        assert_eq!(dep(&c, id).state, "running", "{until}");
    }
}

#[test]
fn without_waiting_root_the_wait_until_is_ignored() {
    let d = tempfile::tempdir().unwrap();
    let (c, id) = waiting_world(d.path());
    let mut reply = waiting_reply(json!(90_000));
    reply.detail.as_mut().unwrap()["waiting_root"] = false.into();
    record_delivered(&c, id, &reply, 1_000).unwrap();
    assert_eq!(dep(&c, id).state, "running");
    // The ordinary deadline: max_apply_secs + five minutes from now, not the day of it.
    let c = Mutex::new(c);
    assert_eq!(watch_once(&c, &Machine(Mutex::new(VecDeque::new()), Mutex::new(Vec::new()), true), 1_000 + (600 + 300) * 1000 + 1).unwrap(), 1);
    assert_eq!(dep(&c.lock().unwrap(), id).outcome.as_deref(), Some("unknown"));
}
