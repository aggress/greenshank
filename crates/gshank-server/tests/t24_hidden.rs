//! Acceptance tests for task t24. Do not edit.
//! The build host waits for a root change the approver applies on the machine (docs/apply-root.md §5).

use std::io::Read;
use std::sync::Mutex;

use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{give_up_on_running, record_delivered, watch_once};
use rusqlite::Connection;
use serde_json::{Value, json};

/// A machine whose `status` replies come from a list, one per call; `None` is a failed call.
struct Machine(Mutex<Vec<Option<Value>>>, Mutex<Vec<String>>);

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        self.1.lock().unwrap().push(format!("{host} {command}"));
        assert_eq!(command, "status", "the watcher only asks for status");
        match self.0.lock().unwrap().remove(0) {
            Some(v) => Ok(v),
            None => anyhow::bail!("ssh: connection reset"),
        }
    }
}

fn machine(replies: Vec<Option<Value>>) -> Machine {
    Machine(Mutex::new(replies), Mutex::new(vec![]))
}

#[allow(dead_code)]
fn status(seq: u64, outcome: &str, message: &str) -> Value {
    json!({ "outcome": "status", "message": "", "detail": { "host": "web1", "last_seq": seq,
        "envs": { "prod": { "idle": true, "outcome": { "seq": seq, "outcome": outcome, "message": message } } } } })
}

/// A database with a deployment of build v2 to `prod` on `web1`, sent and waiting.
fn world() -> (tempfile::TempDir, Mutex<Connection>, i64) {
    let d = tempfile::tempdir().unwrap();
    let c = db::open(&d.path().join("g.db")).unwrap();
    db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
    let env = db::Env {
        name: "prod".into(),
        host: "web1".into(),
        project: "hello".into(),
        app: "hello".into(),
        gated: false,
        needs_same_build: None,
        needs_at_least_env: None,
        needs_at_least_build: None,
    };
    assert!(db::add_env(&c, &env).unwrap());
    let b = db::new_build(&c, "hello", &"a".repeat(40), "v2", "alice", 1).unwrap();
    db::finish_build(&c, b, true, Some("blake3:aa"), None, "ok", 2).unwrap();
    let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
    let id = db::new_deployment(&c, "prod", &b, false, "sending", "alice", 3).unwrap();
    (d, Mutex::new(c), id)
}

fn dep(c: &Mutex<Connection>, id: i64) -> db::Deployment {
    db::deployments(&c.lock().unwrap(), Some(id), 1).unwrap().remove(0)
}

#[allow(dead_code)]
fn accepted(seq: u64, secs: u64) -> Delivered {
    Delivered { statement: None, outcome: "accepted".into(), message: "prod: accepted, applying".into(), detail: Some(json!({ "seq": seq, "max_apply_secs": secs })) }
}

const T0: u64 = 1_000_000_000;

fn waiting(seq: u64, until_s: Value) -> Delivered {
    Delivered {
        statement: None,
        outcome: "accepted".into(),
        message: "m".into(),
        detail: Some(json!({ "seq": seq, "max_apply_secs": 600, "waiting_root": true, "wait_until": until_s })),
    }
}

#[test]
fn h_bad_wait_until_is_unknown() {
    for v in [json!(null), json!("x"), json!(-1), json!(T0 / 1000 - 10), json!(T0 / 1000 + 3 * 86_400), json!(1.5)] {
        let (_d, c, id) = world();
        record_delivered(&c.lock().unwrap(), id, &waiting(7, v.clone()), T0).unwrap();
        assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "{v}");
    }
}

#[test]
fn h_without_waiting_root_the_deadline_is_as_before() {
    let (_d, c, id) = world();
    let d =
        Delivered { statement: None, outcome: "accepted".into(), message: "m".into(), detail: Some(json!({ "seq": 7, "max_apply_secs": 600, "wait_until": T0 / 1000 + 86_000 })) };
    record_delivered(&c.lock().unwrap(), id, &d, T0).unwrap();
    let m = machine(vec![]);
    watch_once(&c, &m, T0 + 3600 * 1000).unwrap();
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "wait_until ignored without waiting_root");
}

#[test]
fn h_waiting_message_from_status() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &waiting(7, json!(T0 / 1000 + 86_000)), T0).unwrap();
    let st = json!({ "outcome": "status", "message": "", "detail": { "host": "web1", "last_seq": 7, "envs": { "prod": { "idle": false, "outcome": null, "applying": null, "waiting_root": { "seq": 7, "wait_until": T0 / 1000 + 86_000, "expired": false } } } } });
    let m = machine(vec![Some(st)]);
    watch_once(&c, &m, T0 + 1000).unwrap();
    let msg = dep(&c, id).message.unwrap();
    assert!(msg.contains("waiting for you on web1 (seq ") && msg.ends_with("run sudo /services/greenshank-receive/bin/gshank-apply-root prod"), "{msg}");
}

#[test]
fn h_a_restart_still_gives_up_on_ordinary_ones() {
    let (_d, c, id) = world();
    let d = Delivered { statement: None, outcome: "accepted".into(), message: "m".into(), detail: Some(json!({ "seq": 7, "max_apply_secs": 600 })) };
    record_delivered(&c.lock().unwrap(), id, &d, T0).unwrap();
    assert_eq!(give_up_on_running(&c.lock().unwrap(), T0 + 1000).unwrap(), 1, "the old rule: an ordinary watch is lost on restart");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}
