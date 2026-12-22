//! Acceptance tests for task t20. Do not edit.
//! Settling a deploy left `unknown` from what its machine reports later.

use std::io::Read;
use std::sync::Mutex;

use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{Polled, poll_deployment, record_delivered, watch_once};
use rusqlite::Connection;
use serde_json::{Value, json};

/// A machine whose `status` replies come from a list, one per call; `None` is a failed call.
struct Machine(Mutex<Vec<Option<Value>>>, Mutex<Vec<String>>);

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        self.1.lock().unwrap().push(format!("{host} {command}"));
        assert_eq!(command, "status", "a poll only asks for status");
        match self.0.lock().unwrap().remove(0) {
            Some(v) => Ok(v),
            None => anyhow::bail!("ssh: connection reset"),
        }
    }
}

fn machine(replies: Vec<Option<Value>>) -> Machine {
    Machine(Mutex::new(replies), Mutex::new(vec![]))
}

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

fn accepted(seq: u64, secs: u64) -> Delivered {
    Delivered { statement: None, outcome: "accepted".into(), message: "prod: accepted, applying".into(), detail: Some(json!({ "seq": seq, "max_apply_secs": secs })) }
}

const T0: u64 = 1_000_000;

/// Accepted for seq 7, then nothing heard by the deadline: finished as `unknown`.
fn left_unknown() -> (tempfile::TempDir, Mutex<Connection>, i64) {
    let (d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    assert_eq!(watch_once(&c, &machine(vec![]), T0 + 10_000_000).unwrap(), 1);
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
    (d, c, id)
}

fn applying(seq: u64, step: &str) -> Value {
    json!({ "outcome": "status", "message": "", "detail": { "host": "web1", "last_seq": seq,
        "envs": { "prod": { "idle": false, "applying": { "seq": seq, "step": step }, "outcome": null } } } })
}

#[test]
fn the_machines_outcome_for_its_seq_settles_an_unknown_deploy() {
    let (_d, c, id) = left_unknown();
    let m = machine(vec![Some(status(7, "rolled_back", "v2 was unhealthy; v1 is back"))]);
    assert_eq!(poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap(), Polled::Recorded("rolled_back".into()));
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("finished", Some("rolled_back")));
    let msg = d.message.unwrap();
    assert!(msg.contains("v2 was unhealthy") && msg.contains("found later"), "{msg}");
    assert_eq!(m.1.lock().unwrap().as_slice(), ["web1 status"]);
}

#[test]
fn a_deploy_that_is_not_unknown_is_left_alone_without_asking() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    let m = machine(vec![Some(status(7, "deployed", "prod is running v2"))]);
    watch_once(&c, &m, T0 + 15_000).unwrap();
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 20_000).unwrap(), Polled::Unchanged(_)));
    assert!(m.1.lock().unwrap().is_empty(), "no machine call");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("deployed"));
}

#[test]
fn still_applying_changes_nothing() {
    let (_d, c, id) = left_unknown();
    let m = machine(vec![Some(applying(7, "installing"))]);
    let Polled::Unchanged(why) = poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap() else { panic!() };
    assert!(why.contains("still applying") && why.contains("installing"), "{why}");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn no_such_deployment() {
    let (_d, c, _) = world();
    assert_eq!(poll_deployment(&c, &machine(vec![]), 999, T0).unwrap(), Polled::NoSuchDeployment);
}
