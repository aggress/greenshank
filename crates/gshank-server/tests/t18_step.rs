//! Acceptance tests for task t18: while a machine applies a deploy, the watcher shows which
//! step it has reached in the deployment's message.

use std::io::Read;
use std::sync::Mutex;

use gshank_server::db;
use gshank_server::deploy::{Delivered, Transport};
use gshank_server::worker::{record_delivered, watch_once};
use rusqlite::Connection;
use serde_json::{Value, json};

/// A machine whose `status` replies come from a list, one per call; `None` is a failed call.
struct Machine(Mutex<Vec<Option<Value>>>);

impl Transport for Machine {
    fn call(&self, _host: &str, command: &str, _input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(command, "status", "the watcher only asks for status");
        match self.0.lock().unwrap().remove(0) {
            Some(v) => Ok(v),
            None => anyhow::bail!("ssh: connection reset"),
        }
    }
}

fn machine(replies: Vec<Option<Value>>) -> Machine {
    Machine(Mutex::new(replies))
}

/// A `status` reply: an optional `applying` step and/or an `outcome` for the deploy.
fn status(seq: u64, step: Option<&str>, outcome: Option<(&str, &str)>) -> Value {
    let mut env = json!({ "idle": step.is_none() });
    if let Some(s) = step {
        env["applying"] = json!({ "seq": seq, "step": s });
    }
    if let Some((o, m)) = outcome {
        env["outcome"] = json!({ "seq": seq, "outcome": o, "message": m });
    }
    json!({ "outcome": "status", "message": "", "detail": { "host": "web1", "last_seq": seq,
        "envs": { "prod": env } } })
}

/// A database with a deployment of build v2 to `prod` on `web1`, accepted and being watched.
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
    let deliv = Delivered { statement: None, outcome: "accepted".into(), message: "prod: accepted, applying".into(), detail: Some(json!({ "seq": 7, "max_apply_secs": 600 })) };
    record_delivered(&c, id, &deliv, T0).unwrap();
    (d, Mutex::new(c), id)
}

fn dep(c: &Mutex<Connection>, id: i64) -> db::Deployment {
    db::deployments(&c.lock().unwrap(), Some(id), 1).unwrap().remove(0)
}

const T0: u64 = 1_000_000;

#[test]
fn a_running_deploy_shows_its_current_step() {
    let (_d, c, id) = world();
    let m = machine(vec![Some(status(7, Some("snapshot"), None))]);
    assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
    let d = dep(&c, id);
    assert_eq!(d.state, "running", "a step is not an outcome");
    assert_eq!(d.message.as_deref(), Some("applying seq 7: snapshot"));
    // The next pass moves on to a later step.
    let m = machine(vec![Some(status(7, Some("health"), None))]);
    assert_eq!(watch_once(&c, &m, T0 + 30_000).unwrap(), 0);
    assert_eq!(dep(&c, id).message.as_deref(), Some("applying seq 7: health"));
}

#[test]
fn a_step_for_a_different_seq_is_ignored() {
    let (_d, c, id) = world();
    let before = dep(&c, id).message.clone();
    let m = machine(vec![Some(status(6, Some("snapshot"), None))]);
    assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
    assert_eq!(dep(&c, id).message, before, "an older deploy's step is not this one's");
    assert_eq!(dep(&c, id).state, "running");
}

#[test]
fn an_odd_step_is_ignored() {
    for step in ["rm -rf", &"x".repeat(40), "Install", ""] {
        let (_d, c, id) = world();
        let before = dep(&c, id).message.clone();
        let m = machine(vec![Some(status(7, Some(step), None))]);
        assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
        assert_eq!(dep(&c, id).message, before, "{step:?} is not a step");
        assert_eq!(dep(&c, id).state, "running");
    }
}

#[test]
fn the_outcome_replaces_the_step() {
    let (_d, c, id) = world();
    // First a step, then the outcome for the same seq.
    let m = machine(vec![Some(status(7, Some("switching"), None)), Some(status(7, None, Some(("deployed", "prod is running v2"))))]);
    assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
    assert_eq!(dep(&c, id).message.as_deref(), Some("applying seq 7: switching"));
    assert_eq!(watch_once(&c, &m, T0 + 30_000).unwrap(), 1);
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("finished", Some("deployed")));
    assert_eq!(d.message.as_deref(), Some("prod is running v2"));
}
