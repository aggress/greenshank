//! The `/v1/mesh/*` routes (docs/mesh-table-approval.md §1, §4, §6), over a real
//! socket with a real database: who may call them, the request states, the chain's checks
//! (canonical, signed by a `[mesh]` key, contiguous, forks) and the hold after a restore.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gshank_passkey::testkit::{Knobs, ORIGIN, assertion, key, pinned};
use gshank_server::config::{Config, MeshConfig, Role, WebConfig};
use gshank_table::statement::{Statement, ZERO, hex, sha256};
use gshank_table::table::tests::rows;
use serde_json::{Value, json};

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(Value::Null))
}

struct Server {
    _d: tempfile::TempDir,
    sock: PathBuf,
    db: PathBuf,
    seq_file: PathBuf,
    _rt: tokio::runtime::Runtime,
}

/// The server with our uid as `me_as`, `[mesh]` pinning `keys`; `seq_file` holds `seq_text`
/// (None: missing, so the server starts on hold).
fn start_with(me_as: &str, keys: Vec<String>, seq_text: Option<&str>) -> Server {
    let d = tempfile::tempdir().unwrap();
    let (sock, db, artifacts, seq_file) = (d.path().join("cli.sock"), d.path().join("g.db"), d.path().join("artifacts"), d.path().join("mesh-seq"));
    std::fs::create_dir_all(&artifacts).unwrap();
    if let Some(t) = seq_text {
        std::fs::write(&seq_file, t).unwrap();
    }
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        socket: sock.clone(),
        db: db.clone(),
        artifacts,
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: Some(WebConfig {
            socket: d.path().join("web.sock"),
            socket_group: None,
            origin: ORIGIN.into(),
            approver: "alice".into(),
            house_apps: None,
            theme_dir: None,
            house_kit: None,
            theme_names: Default::default(),
            every_session_projects: vec![],
        }),
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into()), ("agent".to_string(), Role::Agent.into()), ("meshd".to_string(), Role::Mesh.into())]),
        mesh: Some(MeshConfig { keys, origin: ORIGIN.into(), network: "10.0.0.0/24".into(), seq_file: seq_file.clone() }),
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
    Server { _d: d, sock, db, seq_file, _rt: rt }
}

fn start(me_as: &str) -> Server {
    start_with(me_as, vec![pinned(&key(7))], Some("0\n"))
}

/// Table `n` of a test chain: rows a..=n, each row's values from its index.
fn table_bytes(n: u8) -> Vec<u8> {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
    let r: Vec<(&str, u8)> = (1..=n).map(|i| (names[(i - 1) as usize], i + 1)).collect();
    rows(&r).into_bytes()
}

/// The statement for table `n` after table `n-1`.
fn statement(n: u8) -> Vec<u8> {
    let prev = if n == 1 { ZERO } else { sha256(&table_bytes(n - 1)) };
    Statement { seq: n as u64, prev, table: sha256(&table_bytes(n)) }.emit().into_bytes()
}

fn entry(seed: u8, st: &[u8], tb: &[u8]) -> Value {
    let a = assertion(&key(seed), std::str::from_utf8(st).unwrap(), Knobs::default());
    json!({ "statement": STANDARD.encode(st), "assertion": a, "table": STANDARD.encode(tb) })
}

fn chain(s: &Server, entries: Vec<Value>) -> (u16, Value) {
    call(&s.sock, "POST", "/v1/mesh/chain", Some(&json!({ "chain": entries }).to_string()))
}

fn ask(s: &Server, st: &[u8], tb: &[u8]) -> (u16, Value) {
    call(&s.sock, "POST", "/v1/mesh/requests", Some(&json!({ "statement": STANDARD.encode(st), "table": STANDARD.encode(tb) }).to_string()))
}

fn counter(db: &Path, col: &str) -> i64 {
    let c = rusqlite::Connection::open(db).unwrap();
    c.query_row(&format!("SELECT {col} FROM mesh_state WHERE id = 1"), [], |r| r.get(0)).unwrap()
}

// If this failed, meshd's user could build and deploy, or an agent session could ask
// The approver to approve a peer table.
#[test]
fn the_mesh_role_reaches_only_the_mesh_routes_and_agents_none() {
    let s = start("meshd");
    for (m, p) in [("GET", "/v1/projects"), ("GET", "/v1/whoami"), ("POST", "/v1/builds"), ("GET", "/v1/audit"), ("POST", "/v1/mesh/latest")] {
        assert_eq!(call(&s.sock, m, p, Some("{}")).0, 403, "{m} {p}");
    }
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None), (200, json!({ "seq": 0 })));
    drop(s);
    let s = start("agent");
    for (m, p) in [("GET", "/v1/mesh/latest"), ("GET", "/v1/mesh/entries?after=0"), ("POST", "/v1/mesh/requests"), ("POST", "/v1/mesh/chain")] {
        assert_eq!(call(&s.sock, m, p, Some("{}")).0, 403, "{m} {p}");
    }
    drop(s);
    let s = start("alice");
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None).0, 200);
    let (st, tb) = (statement(1), table_bytes(1));
    assert_eq!(ask(&s, &st, &tb).0, 403, "the owner only reads");
}

#[test]
fn a_request_waits_once_comes_back_the_same_and_cancels() {
    let s = start("meshd");
    let (st, tb) = (statement(1), table_bytes(1));
    let (code, v) = ask(&s, &st, &tb);
    assert_eq!(code, 201, "{v}");
    assert_eq!(v["state"], "waiting_approval");
    let id = v["id"].as_i64().unwrap();
    let code_shown = gshank_table::show::short_code(&st);
    assert_eq!(v["short_code"], code_shown);
    // The same statement again: the same request.
    let (code, again) = ask(&s, &st, &tb);
    assert_eq!((code, again["id"].as_i64()), (200, Some(id)));
    // A different one while it waits: 409 naming it.
    let other = Statement { seq: 1, prev: ZERO, table: sha256(&table_bytes(2)) }.emit().into_bytes();
    let (code, v) = ask(&s, &other, &table_bytes(2));
    assert_eq!((code, v["id"].as_i64(), v["short_code"].as_str()), (409, Some(id), Some(code_shown.as_str())));
    assert_eq!(call(&s.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None).1["state"], "cancelled");
    assert_eq!(call(&s.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None).0, 200, "cancelled again is fine");
    // Asked again after a cancel: a new id.
    let (code, v) = ask(&s, &st, &tb);
    assert_eq!(code, 201);
    assert_ne!(v["id"].as_i64(), Some(id));
}

#[test]
fn a_request_must_follow_on_be_canonical_and_change_something() {
    let s = start("meshd");
    // seq 2 on an empty server.
    assert_eq!(ask(&s, &statement(2), &table_bytes(2)).0, 400);
    // The table isn't the one the statement names.
    assert_eq!(ask(&s, &statement(1), &table_bytes(2)).0, 400);
    // Not canonical: the same rows with a comment.
    let mut tb = table_bytes(1);
    tb.extend_from_slice(b"# hi\n");
    let st = Statement { seq: 1, prev: ZERO, table: sha256(&tb) }.emit().into_bytes();
    assert_eq!(ask(&s, &st, &tb).0, 400);
    // The empty table at seq 1 changes nothing.
    let empty = b"[peer]\n".to_vec();
    let st = Statement { seq: 1, prev: ZERO, table: sha256(&empty) }.emit().into_bytes();
    let (code, v) = ask(&s, &st, &empty);
    assert_eq!(code, 400, "{v}");
    // A statement in another spelling.
    let bad = String::from_utf8(statement(1)).unwrap().replace("seq 1", "seq 01");
    assert_eq!(ask(&s, bad.as_bytes(), &table_bytes(1)).0, 400);
}

#[test]
fn the_chain_takes_signed_contiguous_entries_and_is_safe_to_send_again() {
    let s = start("meshd");
    let e: Vec<Value> = (1..=3).map(|n| entry(7, &statement(n), &table_bytes(n))).collect();
    assert_eq!(chain(&s, e.clone()), (200, json!({ "seq": 3 })));
    assert_eq!(std::fs::read_to_string(&s.seq_file).unwrap(), "3\n");
    // Again, and again with fresh signatures over the same statements: not a fork.
    assert_eq!(chain(&s, e.clone()).1["seq"], 3);
    let fresh: Vec<Value> = (2..=3).map(|n| entry(7, &statement(n), &table_bytes(n))).collect();
    assert_eq!(chain(&s, fresh).1["seq"], 3);
    assert_eq!(counter(&s.db, "fork_total"), 0);
    let (code, v) = call(&s.sock, "GET", "/v1/mesh/latest", None);
    assert_eq!((code, v["seq"].as_u64()), (200, Some(3)));
    assert_eq!(v["statement_sha256"], hex(&sha256(&statement(3))));
    let (_, v) = call(&s.sock, "GET", "/v1/mesh/entries?after=1", None);
    assert_eq!(v["chain"].as_array().unwrap().len(), 2);
    assert_eq!(v["chain"][0]["statement"], STANDARD.encode(statement(2)));
    // A gap: seq 5 when the server is at 3.
    let (code, _) = chain(&s, vec![entry(7, &statement(5), &table_bytes(5))]);
    assert_eq!(code, 400);
}

// If this failed, a signed table in a newer grammar would stop the server catching up (§3:
// stored, and only new requests wait for the crate), and a huge one would be stored.
#[test]
fn the_chain_stores_a_newer_grammar_but_nothing_over_80_kib() {
    let s = start("meshd");
    let mut tb = table_bytes(1);
    tb.extend_from_slice(b"\n[future]\nx = 1\n");
    let st = Statement { seq: 1, prev: ZERO, table: sha256(&tb) }.emit().into_bytes();
    let (code, v) = chain(&s, vec![entry(7, &st, &tb)]);
    assert_eq!(code, 200, "{v}");
    let (code, v) = ask(&s, &Statement { seq: 2, prev: sha256(&tb), table: sha256(&table_bytes(2)) }.emit().into_bytes(), &table_bytes(2));
    assert_eq!(code, 400, "{v}");
    let big = vec![b'#'; 80 * 1024 + 1];
    let st = Statement { seq: 2, prev: sha256(&tb), table: sha256(&big) }.emit().into_bytes();
    let (code, v) = chain(&s, vec![entry(7, &st, &big)]);
    assert_eq!(code, 400, "{v}");
    assert!(v.to_string().contains("80 KiB"), "{v}");
    // Over the old 64 KiB and within 80 : stored.
    let mid = vec![b'#'; 72 * 1024];
    let st = Statement { seq: 2, prev: sha256(&tb), table: sha256(&mid) }.emit().into_bytes();
    let (code, v) = chain(&s, vec![entry(7, &st, &mid)]);
    assert_eq!(code, 200, "{v}");
}

// If this failed, a coordinator could slip a table no mesh key approved into the server's
// chain, or junk could raise fork alerts.
#[test]
fn the_chain_refuses_unpinned_keys_and_counts_only_real_forks() {
    let s = start("meshd");
    // Signed by a key that isn't in [mesh] keys.
    let (code, _) = chain(&s, vec![entry(8, &statement(1), &table_bytes(1))]);
    assert_eq!(code, 400);
    // Signed on another origin.
    let st = statement(1);
    let a = assertion(&key(7), std::str::from_utf8(&st).unwrap(), Knobs { origin: "https://evil.example", ..Knobs::default() });
    let (code, _) = chain(&s, vec![json!({ "statement": STANDARD.encode(&st), "assertion": a, "table": STANDARD.encode(table_bytes(1)) })]);
    assert_eq!(code, 400);
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None).1["seq"], 0);
    assert_eq!(chain(&s, vec![entry(7, &st, &table_bytes(1))]).1["seq"], 1);
    // A different seq 1, unsigned by a pinned key: refused, not a fork.
    let other_tb = table_bytes(2);
    let other = Statement { seq: 1, prev: ZERO, table: sha256(&other_tb) }.emit().into_bytes();
    assert_eq!(chain(&s, vec![entry(8, &other, &other_tb)]).0, 400);
    assert_eq!(counter(&s.db, "fork_total"), 0);
    // Signed by a pinned key: a fork, and nothing of its batch is kept.
    let (code, v) = chain(&s, vec![entry(7, &other, &other_tb)]);
    assert_eq!((code, v["kind"].as_str()), (409, Some("fork")));
    assert_eq!(counter(&s.db, "fork_total"), 1);
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None).1["statement_sha256"], hex(&sha256(&st)));
}

#[test]
fn a_chain_raise_supersedes_the_waiting_request() {
    let s = start("meshd");
    let (_, v) = ask(&s, &statement(1), &table_bytes(1));
    let id = v["id"].as_i64().unwrap();
    assert_eq!(chain(&s, vec![entry(7, &statement(1), &table_bytes(1))]).1["seq"], 1);
    assert_eq!(call(&s.sock, "GET", &format!("/v1/mesh/requests/{id}"), None).1["state"], "superseded");
    // The next one follows on from the chain.
    assert_eq!(ask(&s, &statement(2), &table_bytes(2)).0, 201);
}

#[test]
fn at_most_six_new_requests_an_hour() {
    let s = start("meshd");
    for i in 0..6 {
        let (code, v) = ask(&s, &statement(1), &table_bytes(1));
        assert_eq!(code, 201, "request {i}: {v}");
        let id = v["id"].as_i64().unwrap();
        call(&s.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None);
    }
    assert_eq!(ask(&s, &statement(1), &table_bytes(1)).0, 429);
    assert_eq!(counter(&s.db, "rate_limited_total"), 1);
}

// If this failed, a restored server that forgot later statements could be fed a short
// chain and asked to approve a fork.
#[test]
fn a_missing_or_wrong_seq_file_holds_requests_but_not_the_chain() {
    for seq_text in [None, Some("4\n"), Some("junk")] {
        let s = start_with("meshd", vec![pinned(&key(7))], seq_text);
        assert_eq!(counter(&s.db, "hold"), 1, "{seq_text:?}");
        assert_eq!(ask(&s, &statement(1), &table_bytes(1)).0, 423);
        assert_eq!(chain(&s, vec![entry(7, &statement(1), &table_bytes(1))]).1["seq"], 1);
    }
    let s = start("meshd");
    assert_eq!(counter(&s.db, "hold"), 0);
}

#[test]
fn a_retired_key_signs_only_up_to_its_pinned_statement() {
    let pin = hex(&sha256(&statement(2)));
    let keys = vec![format!("{};until=2;at={pin}", pinned(&key(7))), pinned(&key(9))];
    let s = start_with("meshd", keys, Some("0\n"));
    // Below the old key's last statement nothing is asked for.
    assert_eq!(ask(&s, &statement(1), &table_bytes(1)).0, 423);
    assert_eq!(chain(&s, vec![entry(7, &statement(1), &table_bytes(1)), entry(7, &statement(2), &table_bytes(2))]).1["seq"], 2);
    // Past it the old key no longer verifies; the new one does.
    assert_eq!(chain(&s, vec![entry(7, &statement(3), &table_bytes(3))]).0, 400);
    assert_eq!(chain(&s, vec![entry(9, &statement(3), &table_bytes(3))]).1["seq"], 3);
    // Statement 2 must be the pinned one, whoever signed it.
    let s = start_with("meshd", vec![format!("{};until=2;at={}", pinned(&key(7)), "ab".repeat(32)), pinned(&key(9))], Some("0\n"));
    assert_eq!(chain(&s, vec![entry(9, &statement(1), &table_bytes(1))]).1["seq"], 1);
    assert_eq!(chain(&s, vec![entry(9, &statement(2), &table_bytes(2))]).0, 400);
}

#[test]
fn bad_key_lists_stop_the_server() {
    let k = pinned(&key(7));
    let pin = "ab".repeat(32);
    for keys in [
        vec![format!("{k};until=2;at={pin}")],
        vec![k.clone(), k.clone()],
        vec![k.clone(), format!("{k};until=2;at={pin}")],
        vec![format!("{k};until=02;at={pin}"), pinned(&key(9))],
        vec![format!("{k};until=2"), pinned(&key(9))],
        vec![format!("{k};at={pin};until=2"), pinned(&key(9))],
        vec![format!("{k};until=2;at={}", pin.to_uppercase()), pinned(&key(9))],
        vec![format!("{k};until=2;at={pin}"), format!("{};until=2;at={}", pinned(&key(9)), "cd".repeat(32)), pinned(&key(10))],
        vec!["es256:nope".to_string()],
    ] {
        let toml = format!(
            "socket = \"/s\"\ndb = \"/d\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\nmeshd = \"mesh\"\n[web]\nsocket = \"/w\"\norigin = \"{ORIGIN}\"\napprover = \"alice\"\n[mesh]\nkeys = {keys:?}\norigin = \"{ORIGIN}\"\nnetwork = \"10.0.0.0/24\"\nseq_file = \"/m\"\n"
        );
        assert!(Config::parse(&toml).is_err(), "took {keys:?}");
    }
    let ok = format!(
        "socket = \"/s\"\ndb = \"/d\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\nmeshd = \"mesh\"\n[web]\nsocket = \"/w\"\norigin = \"{ORIGIN}\"\napprover = \"alice\"\n[mesh]\nkeys = [\"{k};until=2;at={pin}\", \"{}\"]\norigin = \"{ORIGIN}\"\nnetwork = \"10.0.0.0/24\"\nseq_file = \"/m\"\n",
        pinned(&key(9))
    );
    Config::parse(&ok).unwrap();
}

#[test]
fn the_chain_takes_a_body_over_64_kib() {
    let s = start("meshd");
    // 32 entries of up to 30 long-named rows: well over the 64 KiB other callers get.
    let names: Vec<String> = (0..30).map(|i| format!("host-with-a-long-name-{i:02}")).collect();
    let mut prev = ZERO;
    let mut batch = Vec::new();
    for n in 1..=32u8 {
        let r: Vec<(&str, u8)> = names.iter().take((n as usize).min(30)).enumerate().map(|(i, s)| (s.as_str(), (i + 2) as u8)).collect();
        let tb = rows(&r).into_bytes();
        let st = Statement { seq: n as u64, prev, table: sha256(&tb) }.emit().into_bytes();
        prev = sha256(&tb);
        batch.push(entry(7, &st, &tb));
    }
    let body = json!({ "chain": batch }).to_string();
    assert!(body.len() > 64 * 1024, "{}", body.len());
    let (code, v) = call(&s.sock, "POST", "/v1/mesh/chain", Some(&body));
    assert_eq!((code, v["seq"].as_u64()), (200, Some(32)), "{v}");
}

// If this failed, the hub1 install script's config check would pass a server.toml the
// server then refuses at start, or need the build host up.
#[test]
fn check_config_loads_a_server_toml_and_refuses_a_bad_mesh() {
    let d = tempfile::tempdir().unwrap();
    let base = format!(
        "socket = \"{0}/cli.sock\"\ndb = \"{0}/g.db\"\nartifacts = \"{0}/a\"\n[web]\nsocket = \"{0}/web.sock\"\norigin = \"{ORIGIN}\"\napprover = \"alice\"\n[users]\nalice = \"owner\"\nmeshd = \"mesh\"\n",
        d.path().display()
    );
    let run = |text: &str| {
        let p = d.path().join("server.toml");
        std::fs::write(&p, text).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_gshank-server")).arg("check-config").arg(&p).output().unwrap()
    };
    let mesh = |net: &str| format!("[mesh]\nkeys = [\"{}\"]\norigin = \"{ORIGIN}\"\nnetwork = \"{net}\"\nseq_file = \"/x/seq\"\n", pinned(&key(7)));
    let ok = run(&format!("{base}{}", mesh("10.0.0.0/24")));
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(!d.path().join("g.db").exists(), "check-config opened the database");
    let bad = run(&format!("{base}{}", mesh("10.0.0.0/99")));
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("[mesh] network"), "{}", String::from_utf8_lossy(&bad.stderr));
    assert!(!run(&base).status.success(), "a mesh user without [mesh]");
}
