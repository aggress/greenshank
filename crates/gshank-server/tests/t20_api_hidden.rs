//! Acceptance tests for task t20's endpoint. Do not edit.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use gshank_server::config::{Config, Role};
use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{record_delivered, watch_once};
use serde_json::{Value, json};

/// A status-only machine: its replies come from a list, one per call; `None` is a failed
/// call.
struct Machine(Mutex<Vec<Option<Value>>>);

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(host, "web1", "the server must address the env's host");
        assert_eq!(command, "status", "a poll asks for status");
        let mut l = self.0.lock().unwrap();
        if l.is_empty() {
            anyhow::bail!("ssh: no reply left (test bug)");
        }
        match l.remove(0) {
            Some(v) => Ok(v),
            None => anyhow::bail!("ssh: connection reset"),
        }
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

struct World {
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: std::path::PathBuf,
    machine: Arc<Machine>,
    id: i64,
}

/// A server whose only caller is an agent, with a deploy of `prod` (host web1) left
/// `unknown` at seq 7.
fn world() -> World {
    let d = tempfile::tempdir().unwrap();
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
        record_delivered(&c, id, &Delivered { statement: None, outcome: "accepted".into(), message: "a".into(), detail: Some(json!({ "seq": 7, "max_apply_secs": 60 })) }, 1_000)
            .unwrap();
        let m = Mutex::new(c);
        assert_eq!(watch_once(&m, &Machine(Mutex::new(vec![])), 10_000_000).unwrap(), 1);
    }
    let machine = Arc::new(Machine(Mutex::new(Vec::new())));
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
    World { _d: d, _rt: rt, sock, machine, id }
}

fn status(seq: u64, outcome: &str) -> Value {
    json!({ "outcome": "status", "message": "", "detail": { "host": "web1", "last_seq": seq,
        "envs": { "prod": { "idle": true, "outcome": { "seq": seq, "outcome": outcome, "message": "fine" } } } } })
}

#[test]
fn h_an_agent_can_poll_and_the_codes_are_right() {
    let w = world();
    let path = format!("/v1/deployments/{}/poll", w.id);
    w.machine.0.lock().unwrap().push(None);
    let (code, v) = call(&w.sock, "POST", &path, None);
    assert_eq!(code, 502, "{v}");
    assert!(v["error"].is_string(), "{v}");
    w.machine.0.lock().unwrap().push(Some(status(7, "deployed")));
    let (code, v) = call(&w.sock, "POST", &path, None);
    assert_eq!((code, &v), (200, &json!({ "outcome": "deployed" })));
    let (code, v) = call(&w.sock, "POST", &path, None);
    assert_eq!(code, 409, "no longer unknown: {v}");
    assert!(v["error"].is_string(), "{v}");
    let (code, v) = call(&w.sock, "POST", "/v1/deployments/999/poll", None);
    assert_eq!(code, 404, "{v}");
    assert!(v["error"].is_string(), "{v}");
    let (_, d) = call(&w.sock, "GET", &format!("/v1/deployments/{}", w.id), None);
    assert_eq!(d["outcome"], "deployed", "{d}");
    let audit = db::recent_audit(&db::open(&w._d.path().join("g.db")).unwrap(), 50).unwrap();
    let audit = serde_json::to_string(&audit).unwrap();
    assert!(audit.contains("found later"), "the audit says what changed: {audit}");
}
