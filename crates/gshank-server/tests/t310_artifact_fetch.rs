//! A project fetches its own build's artifact over the CLI
//! socket. Who may (the owner, or an account limited to that project; never an unscoped agent),
//! which builds (finished and good), the framing (Content-Length, never chunked), the slots
//! (one per caller, two in all), and the audit row. The socket's write deadlines are tested in
//! download.rs's unit tests.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use gshank_server::config::{Config, Role, User};

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

/// Send one request; return the connection for the caller to read.
fn send(sock: &Path, method: &str, path: &str) -> UnixStream {
    let mut s = UnixStream::connect(sock).unwrap();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
    s
}

/// (status, lower-cased head, body bytes)
fn get(sock: &Path, method: &str, path: &str) -> (u16, String, Vec<u8>) {
    let mut s = send(sock, method, path);
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
    let head = String::from_utf8_lossy(&all[..end]).to_ascii_lowercase();
    (head[9..12].parse().unwrap(), head, all[end + 4..].to_vec())
}

struct Server {
    _d: tempfile::TempDir,
    sock: PathBuf,
    db: PathBuf,
    artifacts: PathBuf,
    _rt: tokio::runtime::Runtime,
}

/// Builds: 1 mon's (good, 8 MiB, so a download can be held open), 2 hello's (good),
/// 3 hello's (failed), 4 mon's (queued), 5 mon's (good, its file then deleted).
fn start(me_as: &str) -> Server {
    use gshank_server::db;
    let d = tempfile::tempdir().unwrap();
    let sock = d.path().join("cli.sock");
    let dbp = d.path().join("g.db");
    let artifacts = d.path().join("artifacts");
    std::fs::create_dir_all(&artifacts).unwrap();
    let c = db::open(&dbp).unwrap();
    let now = 1_000u64;
    let good = |p: &str, commit: &str, bytes: &[u8]| {
        let id = db::new_build(&c, p, commit, "v1", "alice", now).unwrap();
        let hex = blake3::hash(bytes).to_hex().to_string();
        std::fs::write(artifacts.join(format!("{hex}.tar.zst")), bytes).unwrap();
        db::finish_build(&c, id, true, Some(&format!("blake3:{hex}")), None, "ok", now).unwrap();
        hex
    };
    for p in ["mon", "hello"] {
        db::add_project(&c, p, &format!("git@x:{p}.git"), now, "alice").unwrap();
    }
    good("mon", "0123456789abcdef0123456789abcdef01234567", &mon_bytes());
    good("hello", "1123456789abcdef0123456789abcdef01234567", b"hello's artifact");
    let id = db::new_build(&c, "hello", "2123456789abcdef0123456789abcdef01234567", "v2", "alice", now).unwrap();
    db::finish_build(&c, id, false, None, None, "tests failed", now).unwrap();
    db::new_build(&c, "mon", "3123456789abcdef0123456789abcdef01234567", "v3", "alice", now).unwrap();
    let gone = good("mon", "4123456789abcdef0123456789abcdef01234567", b"deleted later");
    std::fs::remove_file(artifacts.join(format!("{gone}.tar.zst"))).unwrap();
    drop(c);
    let config = Config {
        root_steps: Default::default(),
        mesh: None,
        socket: sock.clone(),
        db: dbp.clone(),
        artifacts: artifacts.clone(),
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
            ("agent-two".to_string(), User { role: Role::Agent, projects: Some(["mon".to_string(), "hello".to_string()].into()) }),
        ]),
    };
    let users = HashMap::from([(my_uid(), me_as.to_string())]);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.spawn(async move { gshank_server::api::serve(&config, users).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Server { _d: d, sock, db: dbp, artifacts, _rt: rt }
}

fn mon_bytes() -> Vec<u8> {
    (0..8u32 << 20).map(|i| (i % 251) as u8).collect()
}

fn audit(db: &Path) -> Vec<String> {
    let c = rusqlite::Connection::open(db).unwrap();
    let mut q = c.prepare("SELECT action || ' ' || detail || ' ' || outcome FROM audit ORDER BY id").unwrap();
    q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

// If this failed, a project could not get its own build, or would get it chunked or altered.

#[test]
fn a_project_gets_its_own_good_build_whole_with_its_length() {
    let s = start("agent-mon");
    let (code, head, body) = get(&s.sock, "GET", "/v1/builds/1/artifact");
    assert_eq!(code, 200, "{head}");
    assert!(head.contains(&format!("content-length: {}", 8u32 << 20)), "{head}");
    assert!(!head.contains("transfer-encoding"), "{head}");
    assert!(head.contains("content-type: application/octet-stream"), "{head}");
    assert!(body == mon_bytes(), "the bytes sent are the build's");
    let rows = audit(&s.db);
    let hex = blake3::hash(&mon_bytes()).to_hex().to_string();
    assert!(
        rows.iter().any(|r| r.contains("GET /v1/builds/1/artifact") && r.contains(&format!("artifact offered: {} bytes, blake3:{hex}", 8u32 << 20)) && r.ends_with(" 200")),
        "{rows:?}"
    );
}

// If this failed, a project could read another's artifact (shop's licensed builds),
// or an unscoped agent would gain bytes it can't read today.

#[test]
fn nothing_but_its_own_good_builds_and_never_for_an_unscoped_agent() {
    let s = start("agent-mon");
    for (id, why) in [(2, "another project's"), (3, "another project's failed"), (4, "its own, queued"), (99, "none")] {
        let (code, head, body) = get(&s.sock, "GET", &format!("/v1/builds/{id}/artifact"));
        assert_eq!(code, 404, "{why}: {head}");
        assert!(String::from_utf8_lossy(&body).contains(&format!("\"no build {id}\"")), "{why}: the same answer as for none: {}", String::from_utf8_lossy(&body));
    }
    let (code, _, body) = get(&s.sock, "GET", "/v1/builds/5/artifact");
    assert_eq!(code, 404, "a missing file: {}", String::from_utf8_lossy(&body));
    assert_eq!(get(&s.sock, "GET", "/v1/builds/2").0, 404, "the record of another's is hidden too");
    drop(s);
    let s = start("agent");
    for id in [1, 2] {
        assert_eq!(get(&s.sock, "GET", &format!("/v1/builds/{id}")).0, 200, "it still reads the record");
        assert_eq!(get(&s.sock, "GET", &format!("/v1/builds/{id}/artifact")).0, 404, "but not the bytes");
    }
}

#[test]
fn the_owner_and_an_account_limited_to_two_projects_get_both() {
    for who in ["alice", "agent-two"] {
        let s = start(who);
        assert_eq!(get(&s.sock, "GET", "/v1/builds/1/artifact").0, 200, "{who}");
        let (code, _, body) = get(&s.sock, "GET", "/v1/builds/2/artifact");
        assert_eq!((code, body.as_slice()), (200, b"hello's artifact".as_slice()), "{who}");
    }
}

// If this failed, the route would answer more than one method and path for a limited account.

#[test]
fn other_methods_and_paths_near_the_route_are_refused() {
    let s = start("agent-mon");
    for (m, p) in [("POST", "/v1/builds/1/artifact"), ("GET", "/v1/builds/1/artifact/"), ("GET", "/v1/builds/1/artifact/x"), ("PUT", "/v1/builds/1/artifact")] {
        assert_eq!(get(&s.sock, m, p).0, 403, "{m} {p}");
    }
}

// If this failed, one project could hold every download slot, or a dropped download would
// keep its slot for good.

#[test]
fn one_download_per_caller_and_a_dropped_one_gives_its_slot_back() {
    let s = start("agent-mon");
    // Read the head only, then stop: the 8 MiB body can't all be sent, so the slot stays held.
    let mut held = send(&s.sock, "GET", "/v1/builds/1/artifact");
    let mut head = [0u8; 12];
    held.read_exact(&mut head).unwrap();
    assert_eq!(&head[9..12], b"200");
    let (code, _, body) = get(&s.sock, "GET", "/v1/builds/1/artifact");
    assert_eq!(code, 503, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("already have an artifact download running"));
    drop(held);
    let mut code = 0;
    for _ in 0..100 {
        code = get(&s.sock, "GET", "/v1/builds/2/artifact").0;
        if code != 503 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(code, 404, "the slot came back (and 2 is still not mon's)");
    assert!(s.artifacts.exists());
}

// On the same server: if this failed, a project could cancel another's build (hidden
// as for none), or a cancel would touch a build that already started or finished.

#[test]
fn a_project_cancels_only_its_own_queued_build() {
    let s = start("agent-mon");
    for id in [2, 3, 99] {
        let (code, _, body) = get(&s.sock, "POST", &format!("/v1/builds/{id}/cancel"));
        assert_eq!(code, 404, "build {id}: {}", String::from_utf8_lossy(&body));
    }
    let (code, _, body) = get(&s.sock, "POST", "/v1/builds/1/cancel");
    assert_eq!(code, 409, "a finished build: {}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("build 1 is finished, not queued"), "{}", String::from_utf8_lossy(&body));
    // The server fails builds left queued when it starts (4 among them), so queue one now.
    let c = gshank_server::db::open(&s.db).unwrap();
    let q = gshank_server::db::new_build(&c, "mon", "5123456789abcdef0123456789abcdef01234567", "v5", "alice", 2_000).unwrap();
    assert_eq!(get(&s.sock, "POST", "/v1/builds/4/cancel").0, 409, "already finished by the start");
    let (code, _, body) = get(&s.sock, "POST", &format!("/v1/builds/{q}/cancel"));
    assert_eq!(code, 200, "its own queued build: {}", String::from_utf8_lossy(&body));
    let b = gshank_server::db::builds(&c, Some(q), 1).unwrap().remove(0);
    assert_eq!((b.state.as_str(), b.ok, b.message.as_deref()), ("finished", Some(false), Some("cancelled by agent-mon before it started")));
    assert_eq!(get(&s.sock, "POST", &format!("/v1/builds/{q}/cancel")).0, 409, "a second cancel changes nothing");
    assert_eq!(get(&s.sock, "GET", &format!("/v1/builds/{q}/cancel")).0, 403, "only POST");
    assert!(String::from_utf8_lossy(&body).contains("\"tag_build\":false"), "{}", String::from_utf8_lossy(&body));
    let tag = gshank_server::db::new_build(&c, "mon", "6123456789abcdef0123456789abcdef01234567", "v6", "tag-poller", 2_000).unwrap();
    let (code, _, body) = get(&s.sock, "POST", &format!("/v1/builds/{tag}/cancel"));
    assert_eq!(code, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"tag_build\":true"), "the CLI says a tag build isn't built again: {}", String::from_utf8_lossy(&body));
    let a = audit(&s.db);
    assert!(a.iter().any(|r| r.contains(&format!("POST /v1/builds/{q}/cancel")) && r.contains(&format!("build {q}: cancelled")) && r.ends_with(" 200")), "{a:?}");
}
