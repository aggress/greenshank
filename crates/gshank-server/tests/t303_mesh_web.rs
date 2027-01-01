//! The mesh approval page `/m/{id}` and the hold page `/mesh`
//! (docs/mesh-table-approval.md §5, §6), over the real web socket: only a `[mesh]` passkey
//! approves, only exactly the statement shown, only while it still follows on; reject needs
//! its own touch; the hold clears only with a touch; enrols can't change the access.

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
use gshank_table::statement::{Statement, ZERO, sha256};
use gshank_table::table::tests::rows;
use serde_json::{Value, json};

const CRED7: &str = "BwcHBwcHBwcHBwcHBwcHBw";
const CRED8: &str = "CAgICAgICAgICAgICAgICA";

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
    web: PathBuf,
    _rt: tokio::runtime::Runtime,
}

/// The server with our uid as `me_as`, `[mesh]` pinning `keys`; `seq_file` holds `seq_text`
/// (None: missing, so the server starts on hold).
fn start_with(me_as: &str, keys: Vec<String>, seq_text: Option<&str>) -> Server {
    start_in(tempfile::tempdir().unwrap(), me_as, keys, seq_text)
}

/// As `start_with`, in `d` (a second start keeps the database and the passkeys).
fn start_in(d: tempfile::TempDir, me_as: &str, keys: Vec<String>, seq_text: Option<&str>) -> Server {
    let fresh = !d.path().join("g.db").exists();
    let _ = std::fs::remove_file(d.path().join("cli.sock"));
    let _ = std::fs::remove_file(d.path().join("web.sock"));
    let (sock, db, artifacts, seq_file) = (d.path().join("cli.sock"), d.path().join("g.db"), d.path().join("artifacts"), d.path().join("mesh-seq"));
    std::fs::create_dir_all(&artifacts).unwrap();
    if let Some(t) = seq_text {
        std::fs::write(&seq_file, t).unwrap();
    }
    // Two registered passkeys: key 7 (a [mesh] key) and key 8 (deploys only).
    if fresh {
        let c = gshank_server::db::open(&db).unwrap();
        for (cred, seed) in [(CRED7, 7u8), (CRED8, 8u8)] {
            c.execute(
                "INSERT INTO passkeys (credential_id, public_key, name, created_ms, created_by) VALUES (?1, ?2, 'k', 0, 'test')",
                rusqlite::params![cred, pinned(&key(seed))],
            )
            .unwrap();
        }
    }
    let web = d.path().join("web.sock");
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
            socket: web.clone(),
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
        if UnixStream::connect(&sock).is_ok() && UnixStream::connect(&web).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Server { _d: d, sock, db, seq_file, web, _rt: rt }
}

/// Stop `s` and start a server on the same database and seq file, pinning `keys`.
fn restart(s: Server, keys: Vec<String>) -> Server {
    let Server { _d, _rt, .. } = s;
    _rt.shutdown_timeout(std::time::Duration::from_secs(5));
    start_in(_d, "meshd", keys, None)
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

const ALICE: &str = "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n";

/// One web request the way nginx forwards it; returns (status, body).
fn web(s: &Server, method: &str, path: &str, extra: &str, body: &str) -> (u16, String) {
    let mut c = UnixStream::connect(&s.web).unwrap();
    let _ = write!(c, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len());
    let out = answer::answer(&mut c);
    (out[9..12].parse().unwrap(), out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default())
}

fn page(s: &Server, path: &str) -> String {
    let (code, html) = web(s, "GET", path, "Remote-User: alice\r\n", "");
    assert_eq!(code, 200, "{path}: {html}");
    html
}

fn attr(html: &str, name: &str) -> String {
    let k = format!("data-{name}=\"");
    let i = html.find(&k).unwrap_or_else(|| panic!("no data-{name} in page")) + k.len();
    html[i..].split('"').next().unwrap().to_string().replace("&amp;", "&")
}

/// A touch over the text whose challenge is `challenge`, as the page's JS posts it.
fn touch(seed: u8, cred: &str, challenge: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Signer;
    use sha2::Digest;
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#);
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.extend_from_slice(&[0x05, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(client.as_bytes()));
    let sig: p256::ecdsa::Signature = key(seed).sign(&signed);
    json!({ "credential_id": cred, "authenticator_data": URL_SAFE_NO_PAD.encode(&auth), "client_data_json": URL_SAFE_NO_PAD.encode(client.as_bytes()), "signature": URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()) }).to_string()
}

fn waiting(s: &Server) -> i64 {
    let (code, v) = ask(s, &statement(1), &table_bytes(1));
    assert_eq!(code, 201, "{v}");
    v["id"].as_i64().unwrap()
}

fn state(s: &Server, id: i64) -> Value {
    call(&s.sock, "GET", &format!("/v1/mesh/requests/{id}"), None).1
}

#[test]
fn alice_approves_exactly_the_statement_shown_and_meshd_gets_it() {
    let s = start("meshd");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let code = gshank_table::show::short_code(&statement(1));
    assert!(html.contains(&code), "the page shows the short code");
    assert!(html.contains("Approve only if every group matches"));
    assert!(html.contains("<a class=\"house-nav-tab\" href=\"/mesh\" aria-current=\"page\">"), "Mesh is in the menu, current");
    assert!(html.contains("enrol</span> on"), "one host added: compare with enrol");
    assert_eq!(attr(&html, "creds"), CRED7, "only the [mesh] passkey is offered");
    let url = attr(&html, "approve-url");
    let (c, out) = web(&s, "POST", &url, ALICE, &touch(7, CRED7, &attr(&html, "challenge")));
    assert_eq!(c, 200, "{out}");
    let v = state(&s, id);
    assert_eq!(v["state"], "approved");
    // What meshd gets back verifies against the mesh key over the statement.
    let a: gshank_passkey::Assertion = serde_json::from_value(v["assertion"].clone()).unwrap();
    gshank_passkey::verify(std::str::from_utf8(&statement(1)).unwrap(), &a, ORIGIN, &[pinned(&key(7))]).unwrap();
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None).1["seq"], 1);
    assert_eq!(std::fs::read_to_string(&s.seq_file).unwrap(), "1\n");
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/entries?after=0", None).1["chain"].as_array().unwrap().len(), 1);
}

// If this failed, a passkey every mesh host refuses could approve, and the chain would be stuck.
#[test]
fn a_passkey_not_in_mesh_keys_is_refused_before_anything_is_stored() {
    let s = start("meshd");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let (c, out) = web(&s, "POST", &attr(&html, "approve-url"), ALICE, &touch(8, CRED8, &attr(&html, "challenge")));
    assert_eq!(c, 400);
    assert!(out.contains("isn't pinned on the mesh hosts"), "{out}");
    assert_eq!(state(&s, id)["state"], "waiting_approval");
}

#[test]
fn an_approval_must_match_the_statement_and_still_follow_on() {
    let s = start("meshd");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let url = attr(&html, "approve-url");
    // The reject challenge doesn't approve.
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(7, CRED7, &attr(&html, "reject-challenge"))).0, 400);
    // Another prev than the page showed.
    let wrong = format!("/m/{id}/approve?prev={}", "ab".repeat(32));
    assert_eq!(web(&s, "POST", &wrong, ALICE, &touch(7, CRED7, &attr(&html, "challenge"))).0, 400);
    assert_eq!(state(&s, id)["state"], "waiting_approval");
    // The chain overtakes it: the touch is refused, and nothing changes.
    chain(&s, vec![entry(7, &statement(1), &table_bytes(1))]);
    let (c, out) = web(&s, "POST", &url, ALICE, &touch(7, CRED7, &attr(&html, "challenge")));
    assert_eq!(c, 400, "{out}");
    assert_eq!(state(&s, id)["state"], "superseded");
}

#[test]
fn reject_needs_its_own_touch() {
    let s = start("meshd");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let url = format!("/m/{id}/reject");
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(7, CRED7, &attr(&html, "challenge"))).0, 400);
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(7, CRED7, &attr(&html, "reject-challenge"))).0, 200);
    assert_eq!(state(&s, id)["state"], "rejected");
    assert_eq!(ask(&s, &statement(1), &table_bytes(1)).0, 409, "rejected by the approver");
}

#[test]
fn only_the_approver_from_the_site_may_post() {
    let s = start("meshd");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let t = touch(7, CRED7, &attr(&html, "challenge"));
    for hdr in [
        "Remote-User: mallory\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        "Remote-User: alice\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\n",
    ] {
        for p in [attr(&html, "approve-url"), format!("/m/{id}/reject"), "/mesh/clear-hold?seq=0".to_string()] {
            assert_eq!(web(&s, "POST", &p, hdr, &t).0, 403, "{p} {hdr}");
        }
    }
    assert_eq!(state(&s, id)["state"], "waiting_approval");
}

#[test]
fn the_hold_clears_only_with_a_mesh_passkey_touch() {
    let s = start_with("meshd", vec![pinned(&key(7))], None);
    let html = page(&s, "/mesh");
    assert!(html.contains("on hold after a restore"), "{html}");
    let url = attr(&html, "approve-url");
    let ch = attr(&html, "challenge");
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(8, CRED8, &ch)).0, 400, "a deploy-only passkey");
    assert_eq!(web(&s, "POST", "/mesh/clear-hold?seq=3", ALICE, &touch(7, CRED7, &ch)).0, 400, "another latest");
    assert_eq!(counter(&s.db, "hold"), 1);
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(7, CRED7, &ch)).0, 200);
    assert_eq!(counter(&s.db, "hold"), 0);
    assert_eq!(std::fs::read_to_string(&s.seq_file).unwrap(), "0\n");
    assert_eq!(ask(&s, &statement(1), &table_bytes(1)).0, 201);
}

// If this failed, a lost (retired) passkey could clear the hold a restore set, and approve
// a fork on top of it.
#[test]
fn a_retired_key_can_neither_clear_the_hold_nor_be_offered_for_it() {
    let retired = format!("{};until=1;at={}", pinned(&key(7)), "ab".repeat(32));
    let s = start_with("meshd", vec![retired, pinned(&key(8))], None);
    let html = page(&s, "/mesh");
    let (url, ch) = (attr(&html, "approve-url"), attr(&html, "challenge"));
    assert!(!attr(&html, "creds").contains(CRED7), "a retired passkey is offered: {html}");
    let (code, body) = web(&s, "POST", &url, ALICE, &touch(7, CRED7, &ch));
    assert_eq!(code, 400, "{body}");
    assert_eq!(counter(&s.db, "hold"), 1);
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(8, CRED8, &ch)).0, 200);
    assert_eq!(counter(&s.db, "hold"), 0);
}

// If this failed, the server would keep building on a statement every host refuses, because
// a retired key's pin, added later, names another one there.
#[test]
fn a_pin_the_held_chain_contradicts_stops_requests_and_approvals() {
    let s = start("meshd");
    assert_eq!(chain(&s, (1..=2).map(|n| entry(7, &statement(n), &table_bytes(n))).collect()).0, 200);
    let id = {
        let (code, v) = ask(&s, &statement(3), &table_bytes(3));
        assert_eq!(code, 201, "{v}");
        v["id"].as_i64().unwrap()
    };
    let html = page(&s, &format!("/m/{id}"));
    let (url, ch) = (attr(&html, "approve-url"), attr(&html, "challenge"));
    // The same database under a [mesh] whose retired key 8 pins another statement at seq 2.
    let keys = vec![format!("{};until=2;at={}", pinned(&key(8)), "ab".repeat(32)), pinned(&key(7))];
    let s2 = restart(s, keys);
    let (code, body) = web(&s2, "POST", &url, ALICE, &touch(7, CRED7, &ch));
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("pins"), "{body}");
    assert_eq!(state(&s2, id)["state"], "waiting_approval");
    call(&s2.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None);
    let (code, v) = ask(&s2, &statement(3), &table_bytes(3));
    assert_eq!(code, 400, "{v}");
}

// If this failed, a routine-looking enrol could also change who may reach what.
#[test]
fn an_enrol_or_rotation_must_leave_the_access_as_it_was() {
    use gshank_table::table::tests::{ACCESS, row};
    let s = start("meshd");
    let t1 = (row("build1", 17) + ACCESS).into_bytes();
    let st1 = Statement { seq: 1, prev: ZERO, table: sha256(&t1) }.emit().into_bytes();
    assert_eq!(chain(&s, vec![entry(7, &st1, &t1)]).1["seq"], 1);
    let next = |t: String| {
        let t = t.into_bytes();
        (Statement { seq: 2, prev: sha256(&t1), table: sha256(&t) }.emit().into_bytes(), t)
    };
    // Enrol zeta and change a transport's port: refused.
    let (st, tb) = next(row("build1", 17) + &row("zeta", 18) + &ACCESS.replace("873", "874"));
    let (c, v) = ask(&s, &st, &tb);
    assert_eq!(c, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("policy and grants"), "{v}");
    // Rotate build1's key and change the policy: refused.
    let (st, tb) = next(row("build1", 19).replace("10.0.0.19", "10.0.0.17").replace("192.0.2.19", "192.0.2.17") + &ACCESS.replace("resource);", "resource); "));
    assert_eq!(ask(&s, &st, &tb).0, 400);
    // The same enrol with the access unchanged: taken, and the page shows the row.
    let long = "h".repeat(32);
    let (st, tb) = next(row("build1", 17) + &row(&long, 18) + ACCESS);
    let (c, v) = ask(&s, &st, &tb);
    assert_eq!(c, 201, "{v}");
    let html = page(&s, &format!("/m/{}", v["id"]));
    assert!(html.contains(&long));
    // A policy change on its own is a review, shown first.
    call(&s.sock, "POST", &format!("/v1/mesh/requests/{}/cancel", v["id"]), None);
    let (st, tb) = next(row("build1", 17) + &ACCESS.replace("873", "874"));
    let (c, v) = ask(&s, &st, &tb);
    assert_eq!(c, 201, "{v}");
    let html = page(&s, &format!("/m/{}", v["id"]));
    assert!(html.contains("Who may reach what"), "{html}");
    assert!(html.contains("review</span>, as root"));
}

#[test]
fn table_text_on_the_page_is_escaped() {
    use gshank_table::table::tests::{ACCESS, row};
    let s = start("meshd");
    let t1 = (row("build1", 17) + ACCESS).into_bytes();
    let st1 = Statement { seq: 1, prev: ZERO, table: sha256(&t1) }.emit().into_bytes();
    chain(&s, vec![entry(7, &st1, &t1)]);
    // The policy text is free text: markup in it must reach the page as text.
    let t2 = (row("build1", 17) + &ACCESS.replace("resource);", "resource); // <script>alert(1)</script>\\\"&")).into_bytes();
    let st2 = Statement { seq: 2, prev: sha256(&t1), table: sha256(&t2) }.emit().into_bytes();
    let (c, v) = ask(&s, &st2, &t2);
    assert_eq!(c, 201, "{v}");
    let html = page(&s, &format!("/m/{}", v["id"]));
    assert!(!html.contains("<script>alert"), "unescaped policy text");
    assert!(html.contains("&lt;script&gt;alert"), "{html}");
}

/// Not a check: writes the real `/mesh/m/{id}` pages, from test data, as self-contained HTML
/// for review (`GSHANK_MESH_MOCK_DIR=<dir> cargo test --test t303_mesh_web -- --ignored mock`).
#[test]
#[ignore]
fn mock_pages_for_review() {
    use gshank_table::table::tests::{ACCESS, row};
    let out = PathBuf::from(std::env::var("GSHANK_MESH_MOCK_DIR").expect("GSHANK_MESH_MOCK_DIR"));
    std::fs::create_dir_all(&out).unwrap();
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let read = |f: &str| std::fs::read_to_string(assets.join(f)).unwrap();
    let (look, css, theme, js) = (read("plain.css"), read("app.css"), read("plain.js"), read("app.js"));
    // The page's links carry a fingerprint (?v=...); drop it so the files can be put inline.
    let unversion = |html: String| {
        let mut out = String::new();
        let mut rest = html.as_str();
        while let Some(i) = rest.find("?v=") {
            out.push_str(&rest[..i]);
            rest = &rest[i + 3..];
            rest = &rest[rest.find('"').unwrap_or(0)..];
        }
        out.push_str(rest);
        out
    };
    let inline = |html: String, note: &str| {
        unversion(html)
            .replace("<link rel=\"stylesheet\" href=\"/static/plain.css\">", &format!("<style>{look}</style>"))
            .replace("<link rel=\"stylesheet\" href=\"/static/app.css\">", &format!("<style>{css}</style>"))
            .replace("<script src=\"/static/plain.js\"></script>", &format!("<script>{theme}</script>"))
            .replace("<script src=\"/static/app.js\" defer></script>", &format!("<script>{js}</script>"))
            .replace("<body>", &format!("<body><p style=\"margin:0;padding:8px 16px;font:14px system-ui;background:#fde68a;color:#422006\">Mock from test data: {note}. The passkey buttons don't work here.</p>"))
    };
    let s = start("meshd");
    let t1 = (row("build1", 18) + &row("mon1", 19) + &row("web1", 17) + ACCESS).into_bytes();
    let st1 = Statement { seq: 1, prev: ZERO, table: sha256(&t1) }.emit().into_bytes();
    assert_eq!(chain(&s, vec![entry(7, &st1, &t1)]).0, 200);
    let next = |t: String| {
        let t = t.into_bytes();
        (Statement { seq: 2, prev: sha256(&t1), table: sha256(&t) }.emit().into_bytes(), t)
    };
    let pages = [
        ("mesh-enrol.html", "adding hub1 to the mesh", row("build1", 18) + &row("hub1", 20) + &row("mon1", 19) + &row("web1", 17) + ACCESS),
        ("mesh-review.html", "a change to who may reach what", row("build1", 18) + &row("mon1", 19) + &row("web1", 17) + &ACCESS.replace("873", "874")),
    ];
    for (file, note, table) in pages {
        let (st, tb) = next(table);
        let (c, v) = ask(&s, &st, &tb);
        assert_eq!(c, 201, "{v}");
        std::fs::write(out.join(file), inline(page(&s, &format!("/m/{}", v["id"])), note)).unwrap();
        if file == "mesh-enrol.html" {
            std::fs::write(out.join("mesh-waiting.html"), inline(page(&s, "/mesh"), "/mesh while table 2 waits")).unwrap();
        }
        call(&s.sock, "POST", &format!("/v1/mesh/requests/{}/cancel", v["id"]), None);
    }
    std::fs::write(out.join("mesh-hold.html"), inline(page(&start_with("meshd", vec![pinned(&key(7))], None), "/mesh"), "the hold after a restore")).unwrap();
}

// If this failed, a passkey removed from Greenshank but still in `[mesh] keys` could clear the
// hold or approve a table by signing itself while naming another key's credential id.
#[test]
fn a_touch_must_verify_against_the_named_passkey_itself() {
    let s = start_with("meshd", vec![pinned(&key(7)), pinned(&key(8))], None);
    let c = rusqlite::Connection::open(&s.db).unwrap();
    assert_eq!(c.execute("DELETE FROM passkeys WHERE credential_id = ?1", [CRED7]).unwrap(), 1, "key 7 removed from Greenshank");
    let html = page(&s, "/mesh");
    let (url, ch) = (attr(&html, "approve-url"), attr(&html, "challenge"));
    let (code, body) = web(&s, "POST", &url, ALICE, &touch(7, CRED8, &ch));
    assert_eq!(code, 400, "key 7 signing as key 8 clears the hold: {body}");
    assert_eq!(counter(&s.db, "hold"), 1);
    assert_eq!(web(&s, "POST", &url, ALICE, &touch(8, CRED8, &ch)).0, 200, "key 8 itself");
    let id = waiting(&s);
    let html = page(&s, &format!("/m/{id}"));
    let (code, body) = web(&s, "POST", &attr(&html, "approve-url"), ALICE, &touch(7, CRED8, &attr(&html, "challenge")));
    assert_eq!(code, 400, "key 7 signing as key 8 approves: {body}");
    assert_eq!(state(&s, id)["state"], "waiting_approval");
    assert_eq!(web(&s, "POST", &attr(&html, "approve-url"), ALICE, &touch(8, CRED8, &attr(&html, "challenge"))).0, 200, "key 8 itself approves");
}

// If this failed, a table could wait its 24 h with nothing on the overview or in the menu
// pointing at it, as a real table once did.
#[test]
fn a_waiting_table_is_on_the_overview_and_counted_on_the_mesh_tab() {
    let s = start("meshd");
    let home = page(&s, "/");
    assert!(home.contains("Nothing needs you"), "{home}");
    assert!(!home.contains("house-nav-count"), "nothing counted yet");
    let id = waiting(&s);
    let home = page(&s, "/");
    assert!(home.contains("One mesh table is waiting for you."), "the first line says so: {home}");
    assert!(home.contains("Approve mesh table 1"));
    assert!(home.contains(&format!("href=\"/m/{id}\"")), "Needs you links to its approve page");
    assert!(home.contains("Needs you · <span class=\"count\">1</span>"));
    // The desktop counts it on Mesh, where it waits, not on Deploys; the phone on Overview and More.
    assert!(home.contains("<a class=\"house-nav-tab\" href=\"/mesh\">Mesh<span class=\"house-nav-count\">"), "{home}");
    assert!(home.contains("<a class=\"house-nav-tab\" href=\"/deploys\">Deploys</a>"));
    assert!(home.contains("Overview<span class=\"house-nav-count\">"));
    assert!(home.contains("More<span class=\"house-nav-count\">"));
    // Once rejected it is gone from both.
    let html = page(&s, &format!("/m/{id}"));
    let (c, out) = web(&s, "POST", &format!("/m/{id}/reject"), ALICE, &touch(7, CRED7, &attr(&html, "reject-challenge")));
    assert_eq!(c, 200, "{out}");
    let home = page(&s, "/");
    assert!(home.contains("Nothing needs you") && !home.contains("house-nav-count"), "{home}");
}

// If this failed, /mesh would again show only the live table's code while a table
// waits (the approver compared a host's code for table 29 with table 28's), or its button could
// approve a newer table than the one whose code it showed.
#[test]
fn on_mesh_a_waiting_table_leads_and_its_button_approves_only_that_table() {
    let s = start("meshd");
    assert_eq!(chain(&s, vec![entry(7, &statement(1), &table_bytes(1))]).0, 200);
    let live = gshank_table::show::short_code(&statement(1));
    let (c, v) = ask(&s, &statement(2), &table_bytes(2));
    assert_eq!(c, 201, "{v}");
    let id = v["id"].as_i64().unwrap();
    let html = page(&s, "/mesh");
    let code = gshank_table::show::short_code(&statement(2));
    let g: Vec<&str> = code.split('-').collect();
    assert!(html.contains("Table 2 waits for your passkey"), "{html}");
    assert!(html.contains(&format!("{}-<br>{}", g[..4].join("-"), g[4..].join("-"))), "table 2's own code, in two lines: {html}");
    assert!(!html.contains(&live), "the live table's code isn't on the page while one waits: {html}");
    assert!(html.contains("The machines run table 1 now."));
    assert!(html.contains(&format!("href=\"/m/{id}\">What changes from table 1</a>")));
    assert!(html.contains("Approve table 2 with passkey") && html.contains("data-watch=\"1\""));
    assert_eq!(attr(&html, "challenge"), attr(&page(&s, &format!("/m/{id}")), "challenge"), "the same statement as table 2's own page");
    let (url, ch) = (attr(&html, "approve-url"), attr(&html, "challenge"));
    assert!(url.starts_with(&format!("/m/{id}/approve?prev=")), "{url}");

    // A newer table arrives after the page loaded: the mesh service cancels 2 and asks 2'.
    assert_eq!(call(&s.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None).0, 200);
    let other = rows(&[("a", 2), ("z", 9)]).into_bytes();
    let st = Statement { seq: 2, prev: sha256(&table_bytes(1)), table: sha256(&other) }.emit().into_bytes();
    let (c, v) = ask(&s, &st, &other);
    assert_eq!(c, 201, "{v}");
    let newer = v["id"].as_i64().unwrap();
    // The button the page showed is refused, with the words the page reloads on; nothing is approved.
    let (c, out) = web(&s, "POST", &url, ALICE, &touch(7, CRED7, &ch));
    assert_eq!(c, 400, "{out}");
    assert!(out.contains("changed while you were approving"), "{out}");
    assert_eq!(state(&s, newer)["state"], "waiting_approval");
    assert_eq!(call(&s.sock, "GET", "/v1/mesh/latest", None).1["seq"], 1);
    // Reloaded, the page shows the newer table, its own code and a button for it.
    let html = page(&s, "/mesh");
    assert!(html.contains(&format!("/m/{newer}/approve?prev=")) && !html.contains(&format!("/m/{id}/approve")), "{html}");
    assert!(html.contains(&gshank_table::show::short_code(&st)[..19]), "{html}");
}

// If this failed, an expired or cancelled table would keep its card and button on /mesh.
#[test]
fn on_mesh_an_expired_or_cancelled_table_takes_its_card_away() {
    let s = start("meshd");
    let gone = |s: &Server| {
        let html = page(s, "/mesh");
        assert!(!html.contains("waits for your passkey") && !html.contains("data-approve-url"), "{html}");
        assert!(html.contains("Latest you approved"), "the page as when nothing waits: {html}");
    };
    // Expired: asked more than 24 hours ago.
    let id = waiting(&s);
    assert!(page(&s, "/mesh").contains("Table 1 waits for your passkey"));
    let c = rusqlite::Connection::open(&s.db).unwrap();
    c.execute("UPDATE mesh_requests SET created_ms = created_ms - 25 * 3600 * 1000 WHERE id = ?1", [id]).unwrap();
    gone(&s);
    let (code, v) = web(&s, "GET", &format!("/m/{id}/state"), "Remote-User: alice\r\n", "");
    assert_eq!(code, 200);
    assert!(v.contains("\"state\":\"finished\"") && v.contains("expired"), "the card's watch sees it end: {v}");
    // Cancelled by the mesh service.
    let id = waiting(&s);
    assert!(page(&s, "/mesh").contains("Table 1 waits for your passkey"));
    assert_eq!(call(&s.sock, "POST", &format!("/v1/mesh/requests/{id}/cancel"), None).0, 200);
    gone(&s);
}
