//! Task t49: attack tests for who may use the CLI socket. The kernel tells the server the
//! caller's uid; server.toml's [users] maps that to a role. Here we are one uid, so each
//! test configures [users] around our own uid (as the owner, as an agent, or as nobody).
//! The setup is socket.rs's: a real Unix socket, a real database, the server's own code.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use gshank_server::config::{Config, Role, User};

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
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

/// Raw bytes over the socket, read until the server closes; returns everything it sent.
/// A refusal can close the connection while we are still writing; that is part of the answer.
fn raw(sock: &Path, bytes: &str) -> String {
    let mut s = UnixStream::connect(sock).unwrap();
    let _ = s.write_all(bytes.as_bytes());
    let mut out = String::new();
    // A reset (the server closed with our bytes unread) is a refusal too.
    let _ = s.read_to_string(&mut out);
    out
}

fn request(method: &str, path: &str, body: &str) -> String {
    format!("{method} {path} HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

/// (projects, envs, builds, deployments) rows in the server's database.
fn counts(db: &Path) -> (i64, i64, i64, i64) {
    let c = rusqlite::Connection::open(db).unwrap();
    let q = |t: &str| c.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0)).unwrap();
    (q("projects"), q("envs"), q("builds"), q("deployments"))
}

struct Server {
    _d: tempfile::TempDir,
    sock: PathBuf,
    db: PathBuf,
    _rt: tokio::runtime::Runtime,
}

/// Start the server with our own uid mapped to `me_as` (a [users] name, or a name [users]
/// does not hold), after optionally seeding the database (a closure with the paths).
fn start(me_as: &str, seed: impl FnOnce(&Path, &Path) + Send + 'static) -> Server {
    let d = tempfile::tempdir().unwrap();
    let sock = d.path().join("cli.sock");
    let db = d.path().join("g.db");
    let artifacts = d.path().join("artifacts");
    std::fs::create_dir_all(&artifacts).unwrap();
    seed(&db, &artifacts);
    // alice is the owner whatever we are, so an owner route exists to try to reach.
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: db.clone(),
        artifacts,
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([
            ("alice".to_string(), Role::Owner.into()),
            ("agent".to_string(), Role::Agent.into()),
            ("agent-mon".to_string(), User { role: Role::Agent, projects: Some(["mon".to_string()].into()) }),
        ]),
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

fn start_as(me_as: &str) -> Server {
    start(me_as, |_, _| {})
}

/// Every route an agent is allowed to try an owner-only act on. (Approving a gated deploy
/// is a web-UI act behind the approver's passkey, covered by t39_web_attacks; on the CLI the
/// owner-only acts are these.)
const OWNER_ROUTES: [(&str, &str, &str); 9] = [
    ("POST", "/v1/projects", r#"{"name":"evil","repo":"x"}"#),
    ("GET", "/v1/audit?limit=5", ""),
    ("POST", "/v1/envs", r#"{"name":"evil","host":"web1","project":"evil","app":"a","gated":false}"#),
    ("POST", "/v1/envs/prod/needs", r#"{"same_build_on":"rehearsal"}"#),
    ("POST", "/v1/projects/evil/release-tags", r#"{"pattern":"v*"}"#),
    ("POST", "/v1/projects/evil/tests", r#"{"minutes":30}"#),
    ("POST", "/v1/poll", ""),
    ("POST", "/v1/passkey-code", ""),
    ("POST", "/v1/root-steps/1/done", r#"{"note":"x"}"#),
];

// If this failed, an agent session could do anything the approver can: add projects and envs,
// read the audit log, mint the first-passkey code, and change the gates.

#[test]
fn an_agent_is_refused_on_every_owner_only_route_and_changes_nothing() {
    let s = start_as("agent");
    assert_eq!(call(&s.sock, "GET", "/v1/whoami", None).1["role"], "agent");
    for (m, p, b) in OWNER_ROUTES {
        let (code, v) = call(&s.sock, m, p, Some(b));
        assert_eq!(code, 403, "{m} {p}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains("only the owner")), "{m} {p} gave no clear reason: {v}");
    }
    assert_eq!(counts(&s.db), (0, 0, 0, 0), "a refusal must not write anything");
}

/// Every route on the CLI socket, read-only and writing, in one list.

#[test]
fn a_uid_not_in_users_is_refused_on_every_route_even_reads() {
    // The design says "anyone not listed is refused" (server.toml [users]), with no
    // read-only exception: the refusal happens before the route is matched at all.
    let s = start_as("mallory");
    let routes = [
        ("GET", "/v1/whoami", ""),
        ("GET", "/v1/health", ""),
        ("GET", "/v1/projects", ""),
        ("GET", "/v1/envs", ""),
        ("GET", "/v1/builds", ""),
        ("GET", "/v1/deployments", ""),
        ("GET", "/v1/audit", ""),
        ("GET", "/v1/projects/x", ""),
        ("GET", "/v1/builds/1", ""),
        ("GET", "/v1/deployments/1", ""),
        ("GET", "/v1/envs/prod/status", ""),
        ("POST", "/v1/projects", r#"{"name":"evil","repo":"x"}"#),
        ("POST", "/v1/envs", r#"{"name":"evil","host":"web1","project":"evil","app":"a","gated":false}"#),
        ("POST", "/v1/envs/prod/needs", r#"{"same_build_on":"x"}"#),
        ("POST", "/v1/builds", r#"{"project":"x","commit":"0000000000000000000000000000000000000000","release":"v1"}"#),
        ("POST", "/v1/deployments", r#"{"env":"prod","build":1}"#),
        ("POST", "/v1/projects/x/release-tags", r#"{"pattern":"v*"}"#),
        ("POST", "/v1/projects/x/tests", r#"{"minutes":30}"#),
        ("POST", "/v1/poll", ""),
        ("POST", "/v1/passkey-code", ""),
        ("POST", "/v1/deployments/1/poll", ""),
        ("POST", "/v1/deployments/1/cancel", ""),
    ];
    for (m, p, b) in routes {
        let (code, v) = call(&s.sock, m, p, Some(b));
        assert_eq!(code, 403, "{m} {p}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains("not a Greenshank user")), "{m} {p} gave no clear reason: {v}");
    }
    assert_eq!(counts(&s.db), (0, 0, 0, 0), "a refusal must not write anything");
    // Refusals are audited too, so the approver can see who knocked.
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let mut st = c.prepare("SELECT action, outcome FROM audit").unwrap();
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    for (m, p, _) in routes {
        assert!(rows.iter().any(|(a, o)| a == &format!("{m} {p}") && *o == 403), "no 403 audit row for {m} {p}: {rows:?}");
    }
}

// If this failed, an unlisted uid (another agent's session, a service account, a
// compromised process) could read projects and envs or change anything.

/// A gated deploy asked for by an agent: the design's answer is "you may ask, you may not
/// decide" — it must sit waiting_approval, never sent, and a hotfix must be refused.

// If the waiting part failed, an agent could push a release straight to a gated env
// (production) without the approver's passkey; if the hotfix part failed, it could bypass a
// machine's lock too.

#[test]
fn an_agent_ask_for_a_gated_deploy_sits_waiting_for_the_owner() {
    // Seed the database before the server starts: a project, a gated env, and one
    // successful build whose artifact is in the store (any bytes; a gated deploy is never
    // unpacked before approval).
    let s = start("agent", |db, artifacts| {
        let c = gshank_server::db::open(db).unwrap();
        let now = 1_000u64;
        gshank_server::db::add_project(&c, "hello", "git@x:hello.git", now, "alice").unwrap();
        gshank_server::db::add_env(
            &c,
            &gshank_server::db::Env {
                name: "prod".into(),
                host: "web1".into(),
                project: "hello".into(),
                app: "hello".into(),
                gated: true,
                needs_same_build: None,
                needs_at_least_env: None,
                needs_at_least_build: None,
            },
        )
        .unwrap();
        let id = gshank_server::db::new_build(&c, "hello", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "v1", "alice", now).unwrap();
        let bytes = b"a release artifact";
        let hex = blake3::hash(bytes).to_hex().to_string();
        std::fs::write(artifacts.join(format!("{hex}.tar.zst")), bytes).unwrap();
        gshank_server::db::finish_build(&c, id, true, Some(&format!("blake3:{hex}")), None, "ok", now).unwrap();
    });
    // The ordinary ask: accepted, but only into the waiting state, with the say-so.
    let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(r#"{"env":"prod","build":1}"#));
    assert_eq!(code, 202, "{v}");
    assert_eq!(v["state"], "waiting_approval", "{v}");
    // This test's server has no [web] section, so there is no approval page to point at.
    assert!(v["message"].as_str().is_some_and(|m| m.contains("waits for approval") && m.contains("no [web] section")), "{v}");
    // Nothing was sent or decided; the ask is recorded under the agent's own name.
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let (state, by): (String, String) = c.query_row("SELECT state, requested_by FROM deployments WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((state.as_str(), by.as_str()), ("waiting_approval", "agent"));
    // A hotfix may never wait: it overrides the machine's lock, so it is owner-only.
    let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(r#"{"env":"prod","build":1,"hotfix":true}"#));
    assert_eq!(code, 403, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("only the owner")), "{v}");
    assert_eq!(counts(&s.db).3, 1, "the hotfix ask must not add a deployment");
}

// If the first request below ran twice (or the second one too), an agent's one connection
// could do a second act the server never answered — and never audited.

#[test]
fn two_requests_in_one_write_run_only_the_first() {
    let s = start_as("alice");
    let first = request("POST", "/v1/projects", r#"{"name":"first","repo":"x"}"#);
    let second = request("POST", "/v1/projects", r#"{"name":"second","repo":"x"}"#);
    let out = raw(&s.sock, &format!("{first}{second}"));
    assert!(out.starts_with("HTTP/1.1 201"), "the first request should succeed: {out}");
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let names: Vec<String> = {
        let mut st = c.prepare("SELECT name FROM projects").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap()
    };
    assert_eq!(names, ["first"], "the smuggled second request must not have run: {names:?}");
    let logged: i64 = c.query_row("SELECT count(*) FROM audit WHERE action = 'POST /v1/projects'", [], |r| r.get(0)).unwrap();
    assert_eq!(logged, 1, "one connection, one request, one audit row");
}

// If framing confusion let a body skip the role check, an agent could run owner-only
// acts inside a request that carries both length headers.

#[test]
fn a_double_length_header_request_still_runs_by_the_callers_role() {
    let s = start_as("agent");
    let json = r#"{"name":"sneaky","repo":"x"}"#;
    let hex = format!("{:x}", json.len());
    let bytes = format!(
        "POST /v1/projects HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n{hex}\r\n{json}\r\n0\r\n\r\n",
        json.len()
    );
    let out = raw(&s.sock, &bytes);
    // The server may reject the dual headers (400) or process the chunked body (RFC 9112
    // §6.1 allows either); the caller's uid, not the framing, decides the role.
    assert!(!out.starts_with("HTTP/1.1 20"), "an agent's owner-only act ran inside odd framing: {out}");
    let c = rusqlite::Connection::open(&s.db).unwrap();
    let n: i64 = c.query_row("SELECT count(*) FROM projects", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0, "nothing may come of it");
    // And the server is still standing.
    assert_eq!(call(&s.sock, "GET", "/v1/whoami", None).0, 200);
}

// If one big header took the server down, any uid that can reach the socket folder could
// stop builds and deploys for everyone.

#[test]
fn a_huge_header_does_not_take_the_server_down() {
    let s = start_as("alice");
    // The answer may be a refusal (4xx), an allowed 200, or the connection dropped while
    // we are still sending; a crash is what we are hunting for, and the live check decides.
    let _ = raw(&s.sock, &format!("GET /v1/whoami HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nX-Big: {}\r\n\r\n", "a".repeat(3_000_000)));
    // Whatever it answered, the next ordinary call still gets one.
    let (code, v) = call(&s.sock, "GET", "/v1/whoami", None);
    assert_eq!((code, v["user"].as_str()), (200, Some("alice")));
}

// If an encoded slash or `..` reached another route, an agent could probe owner-only
// paths under a spelling the route matcher does not expect.

#[test]
fn traversal_and_encoded_paths_reach_no_route_as_an_agent() {
    let s = start_as("agent");
    let tries = [
        ("GET", "/v1/projects/..%2F..%2F..%2Fetc%2Fpasswd", ""),
        ("GET", "/v1/projects/%2e%2e/%2e%2e/v1/audit", ""),
        ("GET", "/v1/projects/../../v1/audit", ""),
        ("POST", "/v1/projects/evil%2Ftests", r#"{"minutes":30}"#),
        ("GET", "/v1/projects/evil%2F..%2F..%2Faudit", ""),
    ];
    for (m, p, b) in tries {
        let (code, v) = call(&s.sock, m, p, Some(b));
        assert!([400, 403, 404, 405, 414, 431].contains(&code), "{m} {p} unexpectedly {code}: {v}");
    }
    assert_eq!(counts(&s.db), (0, 0, 0, 0));
}

// If a method the route does not offer still ran it, a client could hit a handler the
// owner-only check was not written into.

#[test]
fn a_method_other_than_the_routes_is_refused_and_changes_nothing() {
    let s = start_as("alice");
    for (m, p) in [("DELETE", "/v1/projects"), ("PUT", "/v1/whoami"), ("GET", "/v1/poll"), ("POST", "/v1/health")] {
        let (code, v) = call(&s.sock, m, p, None);
        assert_eq!(code, 405, "{m} {p}: {v}");
    }
    assert_eq!(counts(&s.db), (0, 0, 0, 0));
}

// If a body could name the actor, an agent could make the server act as the approver: builds
// and deploys recorded to the owner, and (with hotfix) the machine's lock overridden.

#[test]
fn a_body_cannot_name_another_user_or_set_a_field_the_role_may_not() {
    let s = start_as("agent");
    // No route takes a user name; the attempts are to smuggle one in anyway.
    let (code, v) = call(&s.sock, "POST", "/v1/projects", Some(r#"{"name":"phoney","repo":"x","created_by":"alice"}"#));
    assert!([403, 422].contains(&code), "{v}");
    let (code, v) = call(&s.sock, "POST", "/v1/builds", Some(r#"{"project":"x","commit":"0000000000000000000000000000000000000000","release":"v1","requested_by":"alice"}"#));
    assert_eq!(code, 422, "{v}");
    // Fields that would steer the outcome are not body fields at all.
    let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(r#"{"env":"prod","build":1,"state":"queued"}"#));
    assert_eq!(code, 422, "{v}");
    let (code, v) = call(&s.sock, "POST", "/v1/envs", Some(r#"{"name":"evil","host":"web1","project":"evil","app":"a","gated":false,"needs_same_build":null}"#));
    assert!([403, 422].contains(&code), "{v}");
    assert_eq!(counts(&s.db), (0, 0, 0, 0), "every forged field must leave the database untouched");
}

/// Two projects, each with a gated env and one good build (ids 1 mon, 2 hello), and one
/// deployment of hello's build asked by alice (id 1).
fn seed_two_projects(db: &Path, artifacts: &Path) {
    use gshank_server::db;
    let c = db::open(db).unwrap();
    let now = 1_000u64;
    for (i, p) in ["mon", "hello"].iter().enumerate() {
        db::add_project(&c, p, &format!("git@x:{p}.git"), now, "alice").unwrap();
        let env = db::Env {
            name: format!("{p}-prod"),
            host: "web1".into(),
            project: p.to_string(),
            app: p.to_string(),
            gated: true,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        db::add_env(&c, &env).unwrap();
        let id = db::new_build(&c, p, &format!("{i}123456789abcdef0123456789abcdef01234567"), "v1", "alice", now).unwrap();
        let bytes = format!("{p}'s artifact");
        let hex = blake3::hash(bytes.as_bytes()).to_hex().to_string();
        std::fs::write(artifacts.join(format!("{hex}.tar.zst")), bytes).unwrap();
        db::finish_build(&c, id, true, Some(&format!("blake3:{hex}")), None, "ok", now).unwrap();
    }
    let hello = db::builds(&c, Some(2), 1).unwrap().remove(0);
    db::new_deployment(&c, "hello-prod", &hello, false, "waiting_approval", "alice", now).unwrap();
    // Build 3: hello's, failed. A pre-push record of hello's repo for PUSHED.
    let id = db::new_build(&c, "hello", "2123456789abcdef0123456789abcdef01234567", "v2", "alice", now).unwrap();
    db::finish_build(&c, id, false, None, None, "tests failed", now).unwrap();
    let rec = |remote: &str| db::NewPushCheck {
        actor: "alice".into(),
        remote: remote.into(),
        commit: PUSHED.into(),
        refs: vec!["refs/heads/main".into()],
        verdict: "passed".into(),
        kind: "push".into(),
        dirty: false,
        run_id: "c-20261019-210000-0007".into(),
        steps_hash: "h".into(),
        gshank_build: "b1".into(),
    };
    db::add_push_check(&c, now, &rec("git@x:hello.git")).unwrap();
}

const PUSHED: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";

// If this failed, the monitoring's own session (a user limited to mon) could read other
// projects' builds and deploys, ask for their builds or deploys, or reach the owner's acts
// and root steps.

#[test]
fn a_user_limited_to_a_project_sees_and_acts_on_only_that_project_r113() {
    let s = start("agent-mon", seed_two_projects);
    let me = call(&s.sock, "GET", "/v1/whoami", None).1;
    assert_eq!((me["role"].as_str(), me["projects"].clone()), (Some("agent"), serde_json::json!(["mon"])), "{me}");
    let names = |path: &str, key: &str| -> Vec<String> {
        let (code, v) = call(&s.sock, "GET", path, None);
        assert_eq!(code, 200, "{path}: {v}");
        v.as_array().unwrap().iter().map(|x| x[key].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(names("/v1/projects", "name"), ["mon"]);
    assert_eq!(names("/v1/envs", "name"), ["mon-prod"]);
    assert_eq!(names("/v1/builds?limit=50", "project"), ["mon"]);
    assert!(names("/v1/deployments?limit=50", "env").is_empty(), "hello's deployment must not be listed");
    // Another project's things are not found, whether read, polled or cancelled.
    for (m, p) in [
        ("GET", "/v1/builds/2"),
        ("GET", "/v1/deployments/1"),
        ("POST", "/v1/deployments/1/poll"),
        ("POST", "/v1/deployments/1/cancel"),
        ("POST", "/v1/deployments/1/withdraw"),
        ("GET", "/v1/envs/hello-prod/status"),
    ] {
        let (code, v) = call(&s.sock, m, p, Some(""));
        assert_eq!(code, 404, "{m} {p}: {v}");
    }
    assert_eq!(call(&s.sock, "GET", "/v1/builds/1", None).0, 200, "its own build is readable");
    // It may not build or deploy another project, nor ship another project's build to its env.
    let (code, v) = call(&s.sock, "POST", "/v1/builds", Some(r#"{"project":"hello","commit":"0000000000000000000000000000000000000000","release":"v2"}"#));
    assert_eq!(code, 403, "{v}");
    for body in [r#"{"env":"hello-prod","build":2}"#, r#"{"env":"hello-prod","build":1}"#] {
        let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(body));
        assert_eq!((code, v["error"].as_str()), (400, Some("no env \"hello-prod\"")), "{body}: {v}");
    }
    // Another project's build is not found, whatever its state: nothing tells hello's apart.
    for b in [2, 3, 99] {
        let body = format!(r#"{{"env":"mon-prod","build":{b}}}"#);
        let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(&body));
        assert_eq!((code, v["error"].as_str()), (400, Some(format!("no build {b}").as_str())), "{body}: {v}");
    }
    assert_eq!(counts(&s.db), (2, 2, 3, 1), "a refusal must not write anything");
    // Pre-push records: only of its projects' repos, written and read.
    let rec = |remote: &str| {
        format!(
            r#"{{"remote":"{remote}","commit":"{PUSHED}","refs":["refs/heads/main"],"verdict":"passed","kind":"push","dirty":false,"run_id":"c-20261019-210000-0008","steps_hash":"h","gshank_build":"b1"}}"#
        )
    };
    let (code, v) = call(&s.sock, "POST", "/v1/push-checks", Some(&rec("git@x:hello.git")));
    assert_eq!(code, 403, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("only of its projects' repos")), "{v}");
    let (code, v) = call(&s.sock, "POST", "/v1/push-checks", Some(&rec("ssh://git@x/mon.git")));
    assert_eq!(code, 201, "its own repo, in another spelling: {v}");
    let (code, v) = call(&s.sock, "GET", &format!("/v1/push-checks?commit={PUSHED}"), None);
    assert_eq!(code, 200, "{v}");
    let remotes: Vec<&str> = v.as_array().unwrap().iter().map(|r| r["remote"].as_str().unwrap()).collect();
    assert_eq!(remotes, ["ssh://git@x/mon.git"], "hello's record must not be listed");
    // Every other route, owner-only or not, is closed to it before the handler runs.
    let others = OWNER_ROUTES.iter().copied().chain([
        ("POST", "/v1/root-steps/1/lift-hold", ""),
        ("POST", "/v1/envs/mon-prod/needs", r#"{"same_build_on":"hello-prod"}"#),
        ("POST", "/v1/envs/mon-prod/status", ""),
        ("PUT", "/v1/builds", ""),
    ]);
    for (m, p, b) in others {
        let (code, v) = call(&s.sock, m, p, Some(b));
        assert_eq!(code, 403, "{m} {p}: {v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains("may only build and deploy mon")), "{m} {p}: {v}");
    }
    // Root steps: without a [root_steps] grant it asks for none, even its own
    // project's (t112 covers a grant).
    let (code, v) = call(&s.sock, "POST", "/v1/root-steps", Some(r#"{"project":"mon","host":"build1","commit":"0000000000000000000000000000000000000000","script":"x.sh"}"#));
    assert_eq!(code, 403, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("[root_steps]")), "{v}");
    assert_eq!(call(&s.sock, "GET", "/v1/root-steps", None), (200, serde_json::json!([])));
    assert_eq!(counts(&s.db), (2, 2, 3, 1), "a refusal must not write anything");
    // Its own project: the deploy ask is taken (and waits for the approver), and listed.
    let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(r#"{"env":"mon-prod","build":1}"#));
    assert_eq!((code, v["state"].as_str()), (202, Some("waiting_approval")), "{v}");
    assert_eq!(names("/v1/deployments", "env"), ["mon-prod"]);
    assert_eq!(call(&s.sock, "GET", "/v1/deployments/2", None).0, 200);
    let (code, v) = call(&s.sock, "POST", "/v1/deployments", Some(r#"{"env":"mon-prod","build":1,"hotfix":true}"#));
    assert_eq!(code, 403, "a hotfix is still the owner's: {v}");
    // It takes back its own waiting ask; once withdrawn there is nothing to withdraw.
    let (code, v) = call(&s.sock, "POST", "/v1/deployments/2/withdraw", Some(""));
    assert_eq!((code, v["outcome"].as_str()), (200, Some("withdrawn")), "{v}");
    let (code, v) = call(&s.sock, "GET", "/v1/deployments/2", None);
    assert_eq!((code, v["outcome"].as_str()), (200, Some("withdrawn")), "{v}");
    assert_eq!(call(&s.sock, "POST", "/v1/deployments/2/withdraw", Some("")).0, 409);
}

// If this failed, one agent could take back a deploy another asked for.

#[test]
fn only_the_asker_withdraws_a_waiting_deploy() {
    // hello's deployment 1 was asked for by alice: the unscoped agent can't withdraw it.
    let s = start("agent", seed_two_projects);
    let (code, v) = call(&s.sock, "POST", "/v1/deployments/1/withdraw", Some(""));
    assert_eq!(code, 403, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("only alice, who asked for it")), "{v}");
    let (code, v) = call(&s.sock, "GET", "/v1/deployments/1", None);
    assert_eq!((code, v["state"].as_str()), (200, Some("waiting_approval")), "{v}");
    assert_eq!(call(&s.sock, "POST", "/v1/deployments/99/withdraw", Some("")).0, 404);
}

// If this failed, an unscoped agent would lose sight of other projects (deploy-events reads
// every deployment and build).

#[test]
fn an_unscoped_agent_still_sees_every_project() {
    let s = start("agent", seed_two_projects);
    let (code, v) = call(&s.sock, "GET", "/v1/builds", None);
    assert_eq!((code, v.as_array().map(Vec::len)), (200, Some(3)), "{v}");
    let (code, v) = call(&s.sock, "GET", "/v1/deployments", None);
    assert_eq!((code, v.as_array().map(Vec::len)), (200, Some(1)), "{v}");
    assert_eq!(call(&s.sock, "GET", "/v1/deployments/1", None).0, 200);
    assert_eq!(call(&s.sock, "GET", "/v1/envs", None).1.as_array().map(Vec::len), Some(2));
    assert!(call(&s.sock, "GET", "/v1/whoami", None).1["projects"].is_null());
    assert_eq!(call(&s.sock, "GET", &format!("/v1/push-checks?commit={PUSHED}"), None).1.as_array().map(Vec::len), Some(1));
}
