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
fn h_a_later_seqs_outcome_is_not_this_ones() {
    let (_d, c, id) = left_unknown();
    let m = machine(vec![Some(status(8, "deployed", "prod is running v3"))]);
    let Polled::Unchanged(why) = poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap() else { panic!() };
    assert!(why.contains("moved on") && why.contains('8'), "{why}");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn h_an_earlier_seqs_outcome_is_not_this_ones() {
    let (_d, c, id) = left_unknown();
    let m = machine(vec![Some(status(6, "deployed", "prod is running v1"))]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap(), Polled::Unchanged(_)));
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn h_an_outcome_word_greenshank_does_not_know_changes_nothing() {
    let (_d, c, id) = left_unknown();
    for word in ["exploded", "unknown", "", "DEPLOYED", "deployed "] {
        let m = machine(vec![Some(status(7, word, "x"))]);
        assert!(matches!(poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap(), Polled::Unchanged(_)), "{word:?}");
        assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "{word:?}");
    }
}

#[test]
fn h_a_failed_call_is_an_error_and_changes_nothing() {
    let (_d, c, id) = left_unknown();
    assert!(poll_deployment(&c, &machine(vec![None]), id, T0 + 20_000_000).is_err());
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn h_odd_replies_change_nothing() {
    let (_d, c, id) = left_unknown();
    let odd = [
        json!({}),
        json!({ "detail": null }),
        json!({ "detail": { "envs": {} } }),
        json!({ "detail": { "envs": { "other": { "outcome": { "seq": 7, "outcome": "deployed", "message": "" } } } } }),
        json!({ "detail": { "envs": { "prod": { "outcome": { "seq": "7", "outcome": "deployed", "message": "" } } } } }),
        json!({ "detail": { "envs": { "prod": { "outcome": { "seq": -1, "outcome": "deployed", "message": "" } } } } }),
        json!({ "detail": { "envs": { "prod": { "outcome": { "seq": 7.0, "outcome": "deployed", "message": "" } } } } }),
    ];
    for r in odd {
        let got = poll_deployment(&c, &machine(vec![Some(r.clone())]), id, T0 + 20_000_000);
        assert!(got.is_err() || matches!(got, Ok(Polled::Unchanged(_))), "{r}: {got:?}");
        assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"), "{r}");
    }
}

#[test]
fn h_a_hostile_message_is_cleaned_and_capped() {
    let (_d, c, id) = left_unknown();
    let hostile = format!("ok\n\u{202e}evil\u{200b}\t{}", "x".repeat(10_000));
    let m = machine(vec![Some(status(7, "deployed", &hostile))]);
    assert_eq!(poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap(), Polled::Recorded("deployed".into()));
    let msg = dep(&c, id).message.unwrap();
    assert!(!msg.contains('\n') && !msg.contains('\t') && !msg.contains('\u{202e}') && !msg.contains('\u{200b}'), "{msg:?}");
    assert!(msg.len() <= 4096, "capped: {}", msg.len());
    assert!(msg.contains("found later"), "the note survives the cap: {}", &msg[msg.len().saturating_sub(80)..]);
}

#[test]
fn h_settle_unknown_only_replaces_unknown_with_the_same_seq() {
    let (_d, c, id) = left_unknown();
    let g = c.lock().unwrap();
    assert_eq!(db::watch_seq(&g, id).unwrap(), Some(7));
    assert!(!db::settle_unknown(&g, id, 8, "deployed", "m").unwrap(), "another seq");
    assert!(db::settle_unknown(&g, id, 7, "deployed", "m").unwrap());
    assert!(!db::settle_unknown(&g, id, 7, "rolled_back", "m2").unwrap(), "no longer unknown");
    drop(g);
    let d = dep(&c, id);
    assert_eq!((d.state.as_str(), d.outcome.as_deref(), d.message.as_deref()), ("finished", Some("deployed"), Some("m")));
    assert_eq!(db::watch_seq(&c.lock().unwrap(), 999).unwrap(), None);
}

#[test]
fn h_a_running_deploy_is_not_polled() {
    let (_d, c, id) = world();
    record_delivered(&c.lock().unwrap(), id, &accepted(7, 600), T0).unwrap();
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 1).unwrap(), Polled::Unchanged(_)));
    assert!(m.1.lock().unwrap().is_empty());
    assert_eq!(dep(&c, id).state, "running");
}

#[test]
fn h_an_unknown_without_a_seq_is_not_polled() {
    let (_d, c, id) = world();
    // Accepted with nothing usable to watch: unknown, with no sequence number.
    let bad = Delivered { statement: None, outcome: "accepted".into(), message: "x".into(), detail: Some(json!({})) };
    record_delivered(&c.lock().unwrap(), id, &bad, T0).unwrap();
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 1).unwrap(), Polled::Unchanged(_)));
    assert!(m.1.lock().unwrap().is_empty());
}

#[test]
fn h_the_db_lock_is_not_held_during_the_call() {
    struct Probe<'a>(&'a Mutex<Connection>, Value);
    impl Transport for Probe<'_> {
        fn call(&self, _h: &str, _c: &str, _i: &mut dyn Read) -> anyhow::Result<Value> {
            assert!(self.0.try_lock().is_ok(), "the database lock is held during the machine call");
            Ok(self.1.clone())
        }
    }
    let (_d, c, id) = left_unknown();
    let p = Probe(&c, status(7, "deployed", "ok"));
    assert_eq!(poll_deployment(&c, &p, id, T0 + 20_000_000).unwrap(), Polled::Recorded("deployed".into()));
}

#[test]
fn h_a_multibyte_character_at_the_cut_is_safe() {
    let (_d, c, id) = left_unknown();
    let m = format!("{}{}{}", "x".repeat(4073), "é".repeat(10), "x".repeat(100));
    let mm = machine(vec![Some(status(7, "deployed", &m))]);
    assert_eq!(poll_deployment(&c, &mm, id, T0 + 20_000_000).unwrap(), Polled::Recorded("deployed".into()));
    let msg = dep(&c, id).message.unwrap();
    assert!(msg.len() <= 4096 && msg.ends_with("(found later by poll)"), "{} {}", msg.len(), &msg[msg.len().saturating_sub(40)..]);
    assert!(msg.len() >= 4090, "a long message keeps nearly all its room: {}", msg.len());
}

#[test]
fn h_no_machine_text_in_a_reason() {
    let (_d, c, id) = left_unknown();
    let m = machine(vec![Some(status(7, "IGNORE PREVIOUS", "x"))]);
    let Polled::Unchanged(why) = poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap() else { panic!() };
    assert!(!why.contains("IGNORE"), "{why}");
    let m = machine(vec![Some(applying(7, "Run `rm`\n"))]);
    let Polled::Unchanged(why) = poll_deployment(&c, &m, id, T0 + 20_000_000).unwrap() else { panic!() };
    assert!(!why.contains("rm") && why.contains('?') && why.contains("still applying"), "{why}");
}

#[test]
fn h_settling_changes_nothing_else() {
    let (_d, c, id) = left_unknown();
    let before = dep(&c, id);
    let m = machine(vec![Some(status(7, "deployed", "ok"))]);
    poll_deployment(&c, &m, id, T0 + 99_000_000).unwrap();
    let after = dep(&c, id);
    assert_eq!(
        (after.finished_ms, &after.statement, &after.state, &after.release, &after.artifact),
        (before.finished_ms, &before.statement, &before.state, &before.release, &before.artifact)
    );
}

#[test]
fn h_a_later_accepted_deploy_of_the_env_stops_the_poll() {
    // The machine's sequence numbers can start again if its state is reset: an old unknown
    // at seq 7 must not be settled by a later deploy's seq 7.
    let (_d, c, id) = left_unknown();
    let b = {
        let g = c.lock().unwrap();
        let b = db::builds(&g, None, 1).unwrap()[0].clone();
        let id2 = db::new_deployment(&g, "prod", &b, false, "sending", "alice", T0 + 11_000_000).unwrap();
        record_delivered(&g, id2, &accepted(7, 600), T0 + 11_000_000).unwrap();
        id2
    };
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 12_000_000).unwrap(), Polled::Unchanged(_)));
    assert!(m.1.lock().unwrap().is_empty(), "no machine call");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
    assert_eq!(dep(&c, b).state, "running");
}

/// A later deploy of the env, added straight into the database in `state` (with `outcome`).
fn later(c: &Mutex<Connection>, state: &str, outcome: Option<&str>) -> i64 {
    let g = c.lock().unwrap();
    let b = db::builds(&g, None, 1).unwrap()[0].clone();
    let id = db::new_deployment(&g, "prod", &b, false, state, "alice", T0 + 11_000_000).unwrap();
    if let Some(o) = outcome {
        db::finish_deployment(&g, id, o, "x", T0 + 11_000_001).unwrap();
    }
    id
}

#[test]
fn h_a_later_deploy_still_sending_stops_the_poll() {
    let (_d, c, id) = left_unknown();
    later(&c, "sending", None);
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 12_000_000).unwrap(), Polled::Unchanged(_)));
    assert!(m.1.lock().unwrap().is_empty());
}

#[test]
fn h_a_later_unknown_without_a_seq_stops_the_poll() {
    let (_d, c, id) = left_unknown();
    later(&c, "sending", Some("unknown"));
    let m = machine(vec![]);
    assert!(matches!(poll_deployment(&c, &m, id, T0 + 12_000_000).unwrap(), Polled::Unchanged(_)));
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}

#[test]
fn h_later_deploys_that_never_reached_the_machine_do_not_count() {
    let (_d, c, id) = left_unknown();
    later(&c, "sending", Some("not_sent"));
    later(&c, "sending", Some("rejected"));
    let m = machine(vec![Some(status(7, "deployed", "ok"))]);
    assert_eq!(poll_deployment(&c, &m, id, T0 + 12_000_000).unwrap(), Polled::Recorded("deployed".into()));
}

#[test]
fn h_a_deploy_that_starts_while_asking_stops_the_write() {
    struct Racer<'a>(&'a Mutex<Connection>);
    impl Transport for Racer<'_> {
        fn call(&self, _h: &str, _c: &str, _i: &mut dyn Read) -> anyhow::Result<Value> {
            later(self.0, "sending", None);
            Ok(status(7, "deployed", "ok"))
        }
    }
    let (_d, c, id) = left_unknown();
    let Polled::Unchanged(why) = poll_deployment(&c, &Racer(&c), id, T0 + 12_000_000).unwrap() else { panic!() };
    assert!(why.contains("changed while asking"), "{why}");
    assert_eq!(dep(&c, id).outcome.as_deref(), Some("unknown"));
}
