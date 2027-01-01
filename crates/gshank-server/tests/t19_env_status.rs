//! Acceptance tests for task t19: `GET /v1/envs/{name}/status` asks the env's machine for
//! a `status` over its usual transport and answers with only that env's listed fields.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use gshank_server::config::{Config, Role};
use gshank_server::db;
use gshank_server::deploy::Transport;
use serde_json::{Value, json};

/// A status-only machine: its replies come from a list, one per call; `None` is a failed
/// call.
struct Machine(Mutex<Vec<Option<Value>>>);

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(host, "web1", "the server must address the env's host");
        assert_eq!(command, "status", "status asks for status");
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

/// A server with one project and one env, `prod`, on host `web1`; the machine answers
/// from `Machine`'s list.
struct World {
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: std::path::PathBuf,
    machine: Arc<Machine>,
}

fn world() -> World {
    let d = tempfile::tempdir().unwrap();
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
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = HashMap::from([(my_uid(), "alice".to_string())]);
    let m = machine.clone();
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, m, Arc::new(gshank_server::build::Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    World { _d: d, _rt: rt, sock, machine }
}

/// A status reply, wrapped like the receiver's: with a top-level `message` and another
/// env that must never come back.
fn reply(prod: Value) -> Value {
    json!({
        "outcome": "status",
        "message": "a machine message that must never be relayed",
        "detail": {
            "host": "web1",
            "last_seq": 9,
            "envs": { "other": { "live": "not-for-us" }, "prod": prod }
        }
    })
}

#[test]
fn a_known_env_gets_only_its_listed_fields() {
    let w = world();
    w.machine.0.lock().unwrap().push(Some(reply(json!({
        "app": "hello", "gated": true,
        "current_hash": "blake3:aa", "live": "cur-1",
        "locked": { "seq": 3, "until": 123, "reason": "deploy" },
        "frozen": false, "idle": false,
        "applying": { "seq": 9, "step": "snapshot" },
        "outcome": { "seq": 8, "outcome": "deployed", "message": "running v2" },
        "last_attempt": "seq 9 ok"
    }))));
    let (code, v) = call(&w.sock, "GET", "/v1/envs/prod/status", None);
    assert_eq!(code, 200);
    assert_eq!(v["host"], "web1", "{v}");
    assert_eq!(v["env"], "prod");
    assert_eq!(v["last_seq"], 9);
    let st = &v["status"];
    assert_eq!(st["current_hash"], "blake3:aa", "{st}");
    assert_eq!(st["live"], "cur-1");
    assert_eq!(st["locked"], json!({ "seq": 3, "until": 123, "reason": "deploy" }));
    assert_eq!(st["frozen"], false);
    assert_eq!(st["idle"], false);
    assert_eq!(st["applying"], json!({ "seq": 9, "step": "snapshot" }));
    assert_eq!(st["outcome"], json!({ "seq": 8, "outcome": "deployed", "message": "running v2" }));
    assert_eq!(st["last_attempt"], "seq 9 ok");
    // Only the listed fields: no `app` or `gated`, no machine `message`, no other envs.
    let keys: BTreeSet<String> = st.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["applying", "current_hash", "frozen", "idle", "last_attempt", "live", "locked", "outcome"].into_iter().map(String::from).collect());
    assert!(!v.to_string().contains("never be relayed"), "{v}");
    assert!(!v.to_string().contains("not-for-us"), "{v}");
}

#[test]
fn an_unknown_env_gives_404() {
    let w = world();
    let (code, v) = call(&w.sock, "GET", "/v1/envs/staging/status", None);
    assert_eq!(code, 404, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no env"), "{v}");
    assert!(w.machine.0.lock().unwrap().is_empty(), "an unknown env is never sent to the machine");
}

#[test]
fn a_failed_call_gives_502() {
    let w = world();
    w.machine.0.lock().unwrap().push(None);
    let (code, v) = call(&w.sock, "GET", "/v1/envs/prod/status", None);
    assert_eq!(code, 502, "{v}");
    assert!(v["error"].as_str().unwrap().contains("web1 did not answer"), "{v}");
}

#[test]
fn a_reply_without_detail_gives_502() {
    let w = world();
    w.machine.0.lock().unwrap().push(Some(json!({ "outcome": "status", "message": "" })));
    let (code, v) = call(&w.sock, "GET", "/v1/envs/prod/status", None);
    assert_eq!(code, 502, "{v}");
    assert!(v["error"].as_str().unwrap().contains("web1 gave no status"), "{v}");
}

#[test]
fn an_env_the_machine_does_not_know_gives_502() {
    let w = world();
    w.machine.0.lock().unwrap().push(Some(reply(Value::Null)));
    let (code, v) = call(&w.sock, "GET", "/v1/envs/prod/status", None);
    assert_eq!(code, 502, "{v}");
    assert!(v["error"].as_str().unwrap().contains("web1 does not know env prod"), "{v}");
}
