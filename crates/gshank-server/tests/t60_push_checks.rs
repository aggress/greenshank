//! Task t97: the server's `push_checks` table and API. Rows are added
//! only, kept for good, like the audit table; the actor comes from the socket,
//! never from the body; a remote URL with credentials is refused; a recorded
//! pass must not be dirty.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use gshank_server::config::{Config, Role};

const COMMIT: &str = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0";
const COMMIT2: &str = "0011223344556677889900112233445566778899";

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

/// One HTTP/1.1 request over the socket; returns (status, body).
fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let status = out[9..12].parse().unwrap();
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

struct Server {
    _d: tempfile::TempDir,
    sock: PathBuf,
    db: PathBuf,
    _rt: tokio::runtime::Runtime,
}

fn start(me_as: &str) -> Server {
    let d = tempfile::tempdir().unwrap();
    let sock = d.path().join("cli.sock");
    let db = d.path().join("g.db");
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: db.clone(),
        artifacts: d.path().join("artifacts"),
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into()), ("agent".to_string(), Role::Agent.into())]),
    };
    let users = HashMap::from([(my_uid(), me_as.to_string())]);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.spawn(async move { gshank_server::api::serve(&config, users).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Server { _d: d, sock, db, _rt: rt }
}

/// A record body: every field a record has, with the named fields replaced.
fn body(overrides: &[(&str, &str)]) -> String {
    let all: [(&str, String); 9] = [
        ("remote", "\"https://github.com/o/r\"".into()),
        ("commit", format!("\"{COMMIT}\"")),
        ("refs", "[\"refs/heads/main\"]".into()),
        ("verdict", "\"passed\"".into()),
        ("kind", "\"push\"".into()),
        ("dirty", "false".into()),
        ("run_id", "\"c-20261019-210000-0007\"".into()),
        ("steps_hash", "\"hash-of-steps\"".into()),
        ("gshank_build", "\"b1\"".into()),
    ];
    let mut parts: Vec<String> = all
        .iter()
        .map(|(k, v)| match overrides.iter().find(|(o, _)| *o == *k) {
            Some((_, v2)) => format!("\"{k}\": {v2}"),
            None => format!("\"{k}\": {v}"),
        })
        .collect();
    // A field the record does not have (an attack or a test of them) goes in as well.
    for (k, v) in overrides {
        if !all.iter().any(|(a, _)| a == k) {
            parts.push(format!("\"{k}\": {v}"));
        }
    }
    format!("{{{}}}", parts.join(", "))
}

fn rows(db: &Path) -> i64 {
    let c = rusqlite::Connection::open(db).unwrap();
    c.query_row("SELECT count(*) FROM push_checks", [], |r| r.get(0)).unwrap()
}

#[test]
fn actor_comes_from_the_socket_not_the_body() {
    let s = start("agent");
    // whoami already shows the kernel's verdict.
    let (code, v) = call(&s.sock, "GET", "/v1/whoami", None);
    assert_eq!((code, v["user"].as_str()), (200, Some("agent")));

    // An "actor" in the body is an unknown field: refused.
    let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[("actor", "\"owner\"")])));
    assert_eq!(code, 422);
    assert_eq!(rows(&s.db), 0);

    // A clean record goes in, as the socket's user.
    let (code, v) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[])));
    assert_eq!((code, v["id"].is_i64()), (201, true));
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let actor: String = c.query_row("SELECT actor FROM push_checks", [], |r| r.get(0)).unwrap();
    assert_eq!(actor, "agent");
}

#[test]
fn credential_urls_are_refused() {
    let s = start("agent");
    for url in ["https://user:ghp_abc123@github.com/o/r", "https://user@github.com/o/r", "http://a:b@example.com/o/r"] {
        let (code, v) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[("remote", &format!("{url:?}"))])));
        assert_eq!(code, 400, "{url}");
        assert!(v["error"].as_str().unwrap().contains("credential"), "{url}: {}", v["error"]);
    }
    assert_eq!(rows(&s.db), 0);
    // The stripped spelling is accepted.
    let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[("remote", "\"https://github.com/o/r\"")])));
    assert_eq!(code, 201);
}

#[test]
fn rows_cannot_be_changed_or_deleted() {
    let s = start("agent");
    let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[])));
    assert_eq!(code, 201);
    let c = rusqlite::Connection::open(&s.db).unwrap();
    for sql in [
        "UPDATE push_checks SET actor = 'alice'",
        "UPDATE push_checks SET verdict = 'failed' WHERE verdict = 'passed'",
        "UPDATE push_checks SET remote = 'x'",
        "DELETE FROM push_checks",
        // REPLACE deletes the old row without a DELETE trigger: refused by its own.
        "INSERT OR REPLACE INTO push_checks SELECT id, at_ms, 'alice', remote, \"commit\", refs, 'failed', kind, dirty, run_id, steps_hash, gshank_build FROM push_checks",
        "REPLACE INTO push_checks SELECT id, at_ms, 'alice', remote, \"commit\", refs, 'failed', kind, dirty, run_id, steps_hash, gshank_build FROM push_checks",
    ] {
        assert!(c.execute(sql, []).is_err(), "{sql}");
    }
    // The audit log has the same guard.
    gshank_server::db::audit(&c, 1, "agent", "test", "an entry", "", 200).unwrap();
    assert!(c.execute("INSERT OR REPLACE INTO audit SELECT * FROM audit", []).is_err(), "audit REPLACE");
    // And the row is still there, unchanged.
    assert_eq!(
        c.query_row("SELECT verdict, actor FROM push_checks", [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap(),
        ("passed".to_string(), "agent".to_string())
    );
}

/// Insert a recorded check straight into the db with the named fields changed.
fn check(c: &rusqlite::Connection, id: u64, mut f: impl FnMut(&mut gshank_server::db::NewPushCheck)) -> i64 {
    let mut p = gshank_server::db::NewPushCheck {
        actor: "agent".into(),
        remote: "https://github.com/o/r".into(),
        commit: COMMIT.into(),
        refs: vec!["refs/heads/main".into()],
        verdict: "passed".into(),
        kind: "push".into(),
        dirty: false,
        run_id: format!("c-20261019-210000-{id:04}"),
        steps_hash: "hash-of-steps".into(),
        gshank_build: "b1".into(),
    };
    f(&mut p);
    gshank_server::db::add_push_check(c, id, &p).unwrap()
}

#[test]
fn passed_ignores_dirty_rows_and_wrong_keys() {
    let d = tempfile::tempdir().unwrap();
    let c = gshank_server::db::open(&d.path().join("g.db")).unwrap();
    // A dirty run, whatever it says, never counts.
    check(&c, 7, |p| p.dirty = true);
    assert_eq!(gshank_server::db::passed(&c, COMMIT, "hash-of-steps", "b1").unwrap(), None);
    // A different commit, steps hash or build does not count either; neither does a failure.
    check(&c, 8, |p| p.commit = COMMIT2.into());
    check(&c, 9, |p| p.steps_hash = "other-steps".into());
    check(&c, 10, |p| p.gshank_build = "b2".into());
    check(&c, 11, |p| p.verdict = "failed".into());
    assert_eq!(gshank_server::db::passed(&c, COMMIT, "hash-of-steps", "b1").unwrap(), None);
    // Every kind counts, wherever the commit was pushed.
    check(&c, 12, |p| {
        p.remote = "https://github.com/other/remote".into();
        p.refs = vec![];
        p.kind = "advisory".into();
    });
    assert_eq!(gshank_server::db::passed(&c, COMMIT, "hash-of-steps", "b1").unwrap().as_deref(), Some("c-20261019-210000-0012"));
}

#[test]
fn bad_fields_are_refused() {
    let s = start("agent");
    // 400: the field is well-formed but the value is not allowed. 422: the
    // body is not well-formed (this server's convention, as axum 0.8 gives it).
    let cases: [(&str, &str, u16, &str); 10] = [
        ("commit", &format!("\"{COMMIT}f\""), 400, "41 characters"),
        ("commit", "\"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b\"", 400, "39 characters"),
        ("commit", "\"zzb2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0\"", 400, "not hex"),
        ("commit", "\"A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6E7F8A9B0\"", 400, "upper case"),
        ("run_id", "\"../../etc\"", 400, "not a check id"),
        ("run_id", "7", 422, "a number, not a check id"),
        ("verdict", "\"ok\"", 400, "unknown verdict"),
        ("kind", "\"cache\"", 400, "unknown kind"),
        ("dirty", "\"no\"", 422, "not a bool"),
        ("extra", "\"x\"", 422, "unknown field"),
    ];
    for (field, value, want, what) in &cases {
        let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[(field, value)])));
        assert_eq!(code, *want, "{what}");
    }
    assert_eq!(rows(&s.db), 0);
    // The three verdicts and the four kinds are all accepted.
    for verdict in ["passed", "failed", "lost"] {
        for kind in ["push", "advisory", "cached", "record"] {
            let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[("verdict", &format!("{verdict:?}")), ("kind", &format!("{kind:?}"))])));
            assert_eq!(code, 201, "{verdict}/{kind}");
        }
    }
    assert_eq!(rows(&s.db), 12);
}

#[test]
fn get_returns_the_rows_for_a_commit() {
    let s = start("agent");
    let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[])));
    assert_eq!(code, 201);
    let (code, _) = call(&s.sock, "POST", "/v1/push-checks", Some(&body(&[("kind", "\"cached\""), ("refs", "[]")])));
    assert_eq!(code, 201);

    let (code, v) = call(&s.sock, "GET", &format!("/v1/push-checks?commit={COMMIT}"), None);
    assert_eq!(code, 200);
    let got = v.as_array().unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0]["commit"].as_str(), Some(COMMIT));
    assert_eq!(got[0]["remote"].as_str(), Some("https://github.com/o/r"));
    assert_eq!(got[0]["refs"].as_array().unwrap().len(), 1);
    assert_eq!(got[1]["kind"].as_str(), Some("cached"));
    assert!(got[1]["refs"].as_array().unwrap().is_empty());
    assert_eq!(got[1]["dirty"].as_bool(), Some(false));

    // Another commit has no rows; a missing commit is a bad request.
    let (code, v) = call(&s.sock, "GET", &format!("/v1/push-checks?commit={COMMIT2}"), None);
    assert_eq!((code, v.as_array().unwrap().len()), (200, 0));
    let (code, _) = call(&s.sock, "GET", "/v1/push-checks", None);
    assert_eq!(code, 400);
}
