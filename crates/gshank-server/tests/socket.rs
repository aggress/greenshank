//! The server over a real Unix socket. The kernel reports this test's own uid, so the test
//! decides who that uid "is" by the user map it starts the server with.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use gshank_server::config::{Config, Role};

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
    let mut roles = BTreeMap::new();
    roles.insert("alice".to_string(), Role::Owner.into());
    roles.insert("agent".to_string(), Role::Agent.into());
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
        users: roles,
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

#[test]
fn the_owner_is_identified_by_linux_and_everything_is_audited() {
    let s = start("alice");
    let (code, v) = call(&s.sock, "GET", "/v1/whoami", None);
    assert_eq!((code, v["user"].as_str(), v["role"].as_str()), (200, Some("alice"), Some("owner")));
    assert_eq!(call(&s.sock, "GET", "/v1/health", None).0, 200);

    let (code, _) = call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"notes","repo":"git@github.com:alice/notes.git"}"#));
    assert_eq!(code, 201);
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"notes","repo":"x"}"#)).0, 409);
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"../etc","repo":"x"}"#)).0, 400);
    // A token in the repo URL would be kept for good in the audit log, however it is sent.
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"tokened","repo":"https://u:ghp_x@github.com/o/r"}"#)).0, 400);
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"tokened","repo":"gcrypt::https://u:ghp_x@github.com/o/r"}"#)).0, 400);
    assert_ne!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"tokened","repo":["https://u:ghp_x@github.com/o/r"]}"#)).0, 201);
    call(&s.sock, "GET", "/v1/projects?remote=https://u:ghp_x@github.com/o/r", None);
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"gcrypt::https://u:ghp_x@github.com/o/r","repo":"x"}"#)).0, 400);
    call(&s.sock, "GET", "/v1/push-checks?commit=https://u:ghp_x@github.com/o/r", None);
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"a","repo":"x","admin":true}"#)).0, 422);
    let (_, list) = call(&s.sock, "GET", "/v1/projects", None);
    assert_eq!(list[0]["created_by"], "alice");

    let (code, audit) = call(&s.sock, "GET", "/v1/audit?limit=100", None);
    assert_eq!(code, 200);
    let actions: Vec<&str> = audit.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions.iter().filter(|a| **a == "POST /v1/projects").count(), 8, "{actions:?}");
    assert!(!audit.to_string().contains("ghp_x"), "a token reached the audit log: {audit}");
    assert!(audit.as_array().unwrap().iter().any(|e| e["outcome"] == 409));

    // The audit log stays append-only even for someone with the database file.
    let c = rusqlite::Connection::open(&s.db).unwrap();
    assert!(c.execute("DELETE FROM audit", []).is_err());
}

#[test]
fn agents_get_less_and_strangers_get_nothing() {
    let s = start("agent");
    assert_eq!(call(&s.sock, "GET", "/v1/whoami", None).1["role"], "agent");
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"x","repo":"y"}"#)).0, 403);
    assert_eq!(call(&s.sock, "GET", "/v1/audit", None).0, 403);
    assert_eq!(call(&s.sock, "GET", "/v1/projects", None).0, 200);

    let s = start("mallory");
    let (code, v) = call(&s.sock, "GET", "/v1/whoami", None);
    assert_eq!(code, 403, "{v}");
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let (actor, outcome): (String, i64) = c.query_row("SELECT actor, outcome FROM audit", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((actor.as_str(), outcome), ("mallory", 403), "refusals are audited too");
}

#[test]
fn release_test_settings_are_owner_only_and_per_project() {
    let s = start("alice");
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"mi","repo":"x"}"#)).0, 201);
    // Nothing set yet: all null (the defaults are applied at build time).
    let (_, p) = call(&s.sock, "GET", "/v1/projects", None);
    assert!(p[0]["test_minutes"].is_null() && p[0]["test_jobs"].is_null() && p[0]["test_tz"].is_null());
    // Set a couple; the rest stay unset.
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"minutes":90,"tz":"Europe/London"}"#)).0, 200);
    let (_, p) = call(&s.sock, "GET", "/v1/projects", None);
    assert_eq!(p[0]["test_minutes"].as_i64(), Some(90));
    assert_eq!(p[0]["test_tz"].as_str(), Some("Europe/London"));
    assert!(p[0]["test_jobs"].is_null(), "an untouched field keeps its default");
    // Ranges and the zone name are checked.
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"minutes":0}"#)).0, 400);
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"minutes":181}"#)).0, 400);
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"jobs":65}"#)).0, 400);
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"tz":"../etc"}"#)).0, 400);
    // Nothing to set: refused, not a silent reset.
    assert_eq!(call(&s.sock, "POST", "/v1/projects/mi/tests", Some(r#"{}"#)).0, 400);
    // A project that isn't there: 404.
    assert_eq!(call(&s.sock, "POST", "/v1/projects/nope/tests", Some(r#"{"minutes":30}"#)).0, 404);
    // Not the owner: 403.
    let a = start("agent");
    assert_eq!(call(&a.sock, "POST", "/v1/projects/mi/tests", Some(r#"{"minutes":30}"#)).0, 403);
}

#[test]
fn a_stray_file_at_the_socket_path_is_not_deleted() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("cli.sock");
    std::fs::write(&p, "precious").unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async { assert!(gshank_server::api::bind(&p, None).is_err()) });
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "precious");
}

#[test]
fn a_caller_that_hangs_up_still_gets_audited() {
    let s = start("alice");
    for i in 0..30 {
        let mut c = UnixStream::connect(&s.sock).unwrap();
        let body = format!(r#"{{"name":"p{i}","repo":"r"}}"#);
        write!(c, "POST /v1/projects HTTP/1.1\r\nHost: g\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(i % 4));
        drop(c); // gone before (or just as) the answer comes
    }
    // Each request finishes in its own task; on a busy machine the last ones take a while.
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let count = |q: &str| -> i64 { c.query_row(q, [], |r| r.get(0)).unwrap() };
    let (mut made, mut logged, mut before) = (0, -1, -1);
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        (made, logged) = (count("SELECT count(*) FROM projects"), count("SELECT count(*) FROM audit WHERE action = 'POST /v1/projects'"));
        // Settled: equal, and no new project since the last look.
        if made > 0 && made == logged && made == before {
            break;
        }
        before = made;
    }
    assert!(made > 0, "some requests got through");
    assert_eq!(made, logged, "every project made has its audit row");
    let detail: String = c.query_row("SELECT detail FROM audit WHERE action = 'POST /v1/projects' LIMIT 1", [], |r| r.get(0)).unwrap();
    assert!(detail.contains("name=\"p"), "the audit row says what was asked: {detail}");
}

#[test]
fn an_envs_needs_gate_is_owner_only_and_refuses_loops_of_any_length() {
    let s = start("alice");
    assert_eq!(call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"hello","repo":"x"}"#)).0, 201);
    assert_eq!(call(&s.sock, "POST", "/v1/envs", Some(r#"{"name":"prod","host":"web1","project":"hello","app":"hello","gated":true}"#)).0, 201);
    assert_eq!(call(&s.sock, "POST", "/v1/envs", Some(r#"{"name":"rehearsal","host":"build1","project":"hello","app":"hello","gated":false}"#)).0, 201);
    // The owner can set the rule.
    assert_eq!(call(&s.sock, "POST", "/v1/envs/prod/needs", Some(r#"{"same_build_on":"rehearsal"}"#)).0, 200);
    // An agent cannot set it — or lift it.
    let a = start("agent");
    assert_eq!(call(&a.sock, "POST", "/v1/envs/prod/needs", Some(r#"{"same_build_on":"rehearsal"}"#)).0, 403);
    assert_eq!(call(&a.sock, "POST", "/v1/envs/prod/needs", Some(r#"{"same_build_on":null}"#)).0, 403);
    // The rule is what the owner set it to.
    let (_, envs) = call(&s.sock, "GET", "/v1/envs", None);
    let prod = envs.as_array().unwrap().iter().find(|e| e["name"] == "prod").unwrap();
    assert_eq!(prod["needs_same_build"].as_str(), Some("rehearsal"));
    // A loop of three is refused the way a loop of two is: prod -> rehearsal, canary -> prod,
    // so rehearsal -> canary would close prod -> rehearsal -> canary -> prod.
    assert_eq!(call(&s.sock, "POST", "/v1/envs", Some(r#"{"name":"canary","host":"mars","project":"hello","app":"hello","gated":false}"#)).0, 201);
    assert_eq!(call(&s.sock, "POST", "/v1/envs/canary/needs", Some(r#"{"same_build_on":"prod"}"#)).0, 200);
    let (code, v) = call(&s.sock, "POST", "/v1/envs/rehearsal/needs", Some(r#"{"same_build_on":"canary"}"#));
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("loop"), "{v}");
}
