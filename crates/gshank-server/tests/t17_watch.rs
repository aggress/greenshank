//! Acceptance tests for task t17. Do not edit.
//! The build host watches a deploy the machine applies on its own (docs/receiver-wiring.md).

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

#[test]
fn an_accepted_deploy_is_watched_until_its_outcome_arrives() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    assert_eq!(dep(&c, id).state, "running");
    // An older deploy's outcome is not this one's.
    let m = machine(vec![Some(status(6, "deployed", "prod is running v1")), Some(status(7, "rolled_back", "v2 was unhealthy; v1 is back and prod is locked"))]);
    assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
    assert_eq!(dep(&c, id).state, "running");
    assert_eq!(watch_once(&c, &m, T0 + 30_000).unwrap(), 1);
    let d = dep(&c, id);
    assert_eq!(d.state, "finished");
    assert_eq!(d.outcome.as_deref(), Some("rolled_back"));
    assert!(d.message.unwrap().contains("v2 was unhealthy"));
    assert_eq!(m.1.lock().unwrap().as_slice(), ["web1 status", "web1 status"], "the env's own host is asked");
}

#[test]
fn a_failed_status_call_keeps_watching_and_time_runs_out_as_unknown() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    let m = machine(vec![None, Some(status(6, "deployed", "old"))]);
    assert_eq!(watch_once(&c, &m, T0 + 15_000).unwrap(), 0);
    assert_eq!(dep(&c, id).state, "running", "a dropped connection is not an outcome");
    // 600 s plus 5 minutes have passed: unknown, and the machine is not asked again.
    let late = T0 + (600 + 300) * 1000 + 1;
    assert_eq!(watch_once(&c, &m, late).unwrap(), 1);
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("finished", Some("unknown")));
    assert!(!d.message.unwrap_or_default().is_empty(), "says what to do");
}

#[test]
fn other_outcomes_finish_at_once_as_before() {
    let (_d, c, id) = world();
    let d = Delivered { statement: None, outcome: "refused".into(), message: "quiet hours until 07:30".into(), detail: None };
    record_delivered(&c.lock().unwrap(), id, &d, T0).unwrap();
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref(), d.message.as_deref()), ("finished", Some("refused"), Some("quiet hours until 07:30")));
}

#[test]
fn an_accepted_reply_without_what_to_watch_is_unknown() {
    for detail in [None, Some(json!({})), Some(json!({ "seq": 7 })), Some(json!({ "seq": "7", "max_apply_secs": 600 })), Some(json!({ "seq": 7, "max_apply_secs": 0 }))] {
        let (_d, c, id) = world();
        let d = Delivered { statement: None, outcome: "accepted".into(), message: "accepted".into(), detail: detail.clone() };
        record_delivered(&c.lock().unwrap(), id, &d, T0).unwrap();
        assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "{detail:?}");
    }
}

#[test]
fn the_machines_message_is_cleaned_and_capped() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    let long = format!("v2 \u{1b}[31mbroke\u{202E} {}", "x".repeat(10_000));
    let m = machine(vec![Some(status(7, "rollback_failed", &long))]);
    watch_once(&c, &m, T0 + 15_000).unwrap();
    let msg = dep(&c, id).message.unwrap();
    assert!(msg.len() <= 4096, "{}", msg.len());
    assert!(!msg.contains('\u{1b}') && !msg.contains('\u{202E}'));
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("rollback_failed"));
}

#[test]
fn an_outcome_build1_does_not_know_is_recorded_as_unknown() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    let m = machine(vec![Some(status(7, "all good, trust me", "x"))]);
    watch_once(&c, &m, T0 + 15_000).unwrap();
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn a_restarted_server_gives_up_on_what_it_was_watching() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    assert_eq!(give_up_on_running(&c.lock().unwrap(), T0 + 1).unwrap(), 1);
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref()), ("finished", Some("unknown")));
    assert_eq!(give_up_on_running(&c.lock().unwrap(), T0 + 2).unwrap(), 0);
}
