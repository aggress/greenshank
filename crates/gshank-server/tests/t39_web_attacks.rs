//! Attack tests for the web UI's own request checks (the last line behind nginx and the
//! home sign-in): the sign-in header, the same-origin check, and that a passkey touch
//! matches the exact deploy and action. The server is run for real on a temp socket with an
//! in-process receiver (as in deploy_e2e.rs); every request is a raw HTTP/1.1 message the
//! way nginx would forward it.

#[path = "common/answer.rs"]
mod answer;
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use gshank_receive::serve::{Paths, serve};
use gshank_server::build::Direct;
use gshank_server::config::{BuildConfig, Config, Role, WebConfig};
use gshank_server::deploy::Transport;

const ORIGIN: &str = "https://greenshank.example.com";
/// The test's software passkey credential id (16 bytes, base64url).
const CRED: &str = "CQkJCQkJCQkJCQkJCQkJCQ";

/// The receiver, called in-process as if over ssh.
struct Local(Paths);

impl Transport for Local {
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> anyhow::Result<serde_json::Value> {
        assert_eq!(host, "build1", "the server must address the env's host");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let r = serve(&self.0, command, &mut BufReader::new(input), now, true);
        Ok(serde_json::to_value(r)?)
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

/// One CLI-socket request (how agents talk to the server): returns status and body JSON.
fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

/// One web-socket request with arbitrary extra headers, the way nginx would forward it.
fn raw(w: &World, method: &str, path: &str, extra: &str, body: &str) -> (u16, String) {
    let mut s = UnixStream::connect(&w.web).unwrap();
    // The server may answer a bad request and close before reading it all: a broken pipe on
    // our side is then expected, and its answer is still there to read.
    if let Err(e) = write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let out = answer::answer(&mut s);
    (out[9..12].parse().unwrap(), out)
}

fn private(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// One world at a time: forked helpers briefly hold copies of every open file.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct World {
    _serial: std::sync::MutexGuard<'static, ()>,
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: PathBuf,
    web: PathBuf,
    repo: PathBuf,
    key: p256::ecdsa::SigningKey,
}

// Sealed releases are read-only folders; open them up so the temp folder can go.
impl Drop for World {
    fn drop(&mut self) {
        gshank_receive::seal::remove_stale(self._d.path());
    }
}

/// A tiny crate whose release ships its binary. `deploy_section` is extra gshank.toml text
/// (a `[deploy]` table) committed with the repo, so the release can declare migrations/notes.
fn make_repo(root: &Path, deploy_section: &str) -> PathBuf {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("gshank.toml"), format!("[release]\nbinaries = [\"hello\"]\ninclude = [\"version\"]\n{}\n", deploy_section)).unwrap();
    std::fs::write(r.join("version"), "v1").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    r
}

fn world() -> World {
    world_with("")
}

fn world_with(deploy_section: &str) -> World {
    world_opts(deploy_section, false)
}

/// `kit`: a theme kit in the world's folder (`theme_dir`), and `[web] house_apps` set to a list
/// file beside it (not written: a test writes it).
fn world_opts(deploy_section: &str, kit: bool) -> World {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recv");
    let app = d.path().join("app");
    let gated_app = d.path().join("gated-app");
    for p in [root.join("state"), root.join("freeze"), root.join("incoming"), root.join("metrics"), root.join("run"), app.join("releases"), gated_app.join("releases")] {
        private(&p, 0o700);
    }
    private(&app, 0o755);
    private(&gated_app, 0o755);
    // The approver's passkey (a software one here), pinned on the gated env.
    let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let pinned = format!("es256:{}", b64(key.verifying_key().to_sec1_point(false).as_bytes()));
    std::fs::write(
        root.join("envs.toml"),
        format!(
            "host = \"build1\"\napps_root = \"{}\"\n[env.build1-hello]\napp = \"hello\"\napp_dir = \"{}\"\napp_user = \"hello\"\ngated = false\n\n[env.prod-hello]\napp = \"hello\"\napp_dir = \"{}\"\napp_user = \"hello\"\ngated = true\npasskeys = [\"{pinned}\"]\norigin = \"{ORIGIN}\"\n\n[root]\npasskeys = [\"{pinned}\"]\norigin = \"{ORIGIN}\"\n",
            app.parent().unwrap().display(),
            app.display(),
            gated_app.display()
        ),
    )
    .unwrap();
    let helper = d.path().join("helper.sh");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$2\" in prod-hello) APP='{}' ;; *) APP='{}' ;; esac\nRUN='{}'\ncase \"$1\" in\n  switch) ln -s \"releases/$3\" \"$APP/.cur\" && mv -T \"$APP/.cur\" \"$APP/current\" ;;\n  check) echo ok state_bytes=0 ;;\n  apply) printf '{{\"env\":\"%s\",\"folder\":\"%s\",\"seq\":%s,\"release\":\"%s\",\"commit\":\"0000000000000000000000000000000000000000\",\"migrates\":false,\"hotfix\":%s}}' \"$2\" \"$3\" \"$4\" \"${{3%-*}}\" \"$(grep -q '\"hotfix\":true' \"$APP/releases/$3/.gshank-release.json\" && echo true || echo false)\" > \"$RUN/$2.json\" ;;\n  preflight|install|stop|start|timers|restore) exit 0 ;;\n  snapshot) echo \"$3\" ;;\n  health) echo \"ok $(cat \"$APP/releases/$3/version\")\" ;;\nesac\n",
            gated_app.display(),
            app.display(),
            root.join("run").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let paths = Paths {
        waiting: root.join("waiting"),
        live_root: String::new(),
        settings: root.join("envs.toml"),
        state: root.join("state"),
        freeze: root.join("freeze"),
        incoming: root.join("incoming"),
        metrics: root.join("metrics/m.prom"),
        helper: vec![helper.display().to_string()],
        run_dir: root.join("run"),
        root_requests: false,
        sealing: root.join("sealing"),
        root_steps_done: root.join("root-steps/done.json"),
        seal_here: Some(gshank_receive::serve::SealHere {
            owner: gshank_receive::seal::Owner { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } },
            sealed: root.join("sealed"),
            previous: root.join("previous"),
            apply_root_record: root.join("apply-root.json"),
        }),
    };

    let b = d.path().join("build");
    let toolchain = PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf();
    let build = BuildConfig {
        mirrors: b.join("mirrors"),
        builds: b.join("builds"),
        steps: b.join("steps"),
        cargo_home: b.join("cargo"),
        toolchain,
        results: b.join("results"),
        poll_minutes: None,
        cargo_deny: None,
        deny_config: None,
        cargo_nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: BTreeMap::new(),
        repo_keys: None,
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
        memory_lease: Default::default(),
    };
    for p in [&build.mirrors, &build.builds, &build.steps, &build.cargo_home, &d.path().join("artifacts")] {
        std::fs::create_dir_all(p).unwrap();
    }
    let sock = d.path().join("cli.sock");
    let web = d.path().join("web.sock");
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: d.path().join("g.db"),
        artifacts: d.path().join("artifacts"),
        ssh: None,
        build: Some(build),
        build_host: None,
        metrics: Some(d.path().join("greenshank.prom")),
        agent_user: None,
        web: Some(WebConfig {
            socket: web.clone(),
            socket_group: None,
            origin: ORIGIN.into(),
            approver: "alice".into(),
            house_apps: kit.then(|| d.path().join("apps.js")),
            theme_dir: kit.then(|| test_kit(&d)),
            house_kit: None,
            theme_names: Default::default(),
            every_session_projects: vec![],
        }),
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = std::collections::HashMap::from([(my_uid(), "alice".to_string())]);
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, Arc::new(Local(paths)), Arc::new(Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let repo = make_repo(d.path(), deploy_section);
    call(&sock, "POST", "/v1/projects", Some(&format!(r#"{{"name":"hello","repo":"{}"}}"#, repo.display())));
    call(&sock, "POST", "/v1/envs", Some(r#"{"name":"build1-hello","host":"build1","project":"hello","app":"hello","gated":false}"#));
    call(&sock, "POST", "/v1/envs", Some(r#"{"name":"prod-hello","host":"build1","project":"hello","app":"hello","gated":true}"#));
    World { _serial: serial, _d: d, _rt: rt, sock, web, repo, key }
}

fn wait_for(w: &World, what: &str, id: i64) -> serde_json::Value {
    for _ in 0..1200 {
        let (_, v) = call(&w.sock, "GET", &format!("/v1/{what}/{id}"), None);
        if v["state"] == "finished" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{what} {id} never finished");
}

fn build(w: &World, release: &str) -> serde_json::Value {
    let commit = git(&w.repo, &["rev-parse", "HEAD"]);
    let body = format!(r#"{{"project":"hello","commit":"{commit}","release":"{release}"}}"#);
    let (code, v) = call(&w.sock, "POST", "/v1/builds", Some(&body));
    assert_eq!(code, 202, "{v}");
    wait_for(w, "builds", v["id"].as_i64().unwrap())
}

/// Deploy `build` to a gated env; it waits for the approver. Returns the deployment id.
fn waiting_deploy(w: &World, build: i64) -> i64 {
    let (code, v) = call(&w.sock, "POST", "/v1/deployments", Some(&format!(r#"{{"env":"prod-hello","build":{build}}}"#)));
    assert_eq!((code, v["state"].as_str()), (202, Some("waiting_approval")), "{v}");
    v["id"].as_i64().unwrap()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The value of `data-<name>="..."` in a page.
fn attr(html: &str, name: &str) -> String {
    let k = format!("data-{name}=\"");
    let i = html.find(&k).unwrap_or_else(|| panic!("no data-{name} in page")) + k.len();
    html[i..].split('"').next().unwrap().to_string()
}

/// What an authenticator returns from `navigator.credentials.get` over `challenge`.
fn touch(key: &p256::ecdsa::SigningKey, challenge: &str, kind: &str) -> (String, String, String) {
    use p256::ecdsa::signature::Signer;
    use sha2::Digest;
    let client = format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#);
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.extend_from_slice(&[0x05, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(client.as_bytes()));
    let sig: p256::ecdsa::Signature = key.sign(&signed);
    (b64(&auth), b64(client.as_bytes()), b64(sig.to_der().as_bytes()))
}

/// A CBOR byte string, the way the authenticator's attestation embeds its fields.
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut o = vec![];
    match b.len() {
        n if n < 24 => o.push(0x40 | n as u8),
        n if n < 256 => o.extend([0x58, n as u8]),
        n => {
            o.push(0x59);
            o.extend((n as u16).to_be_bytes());
        }
    }
    o.extend_from_slice(b);
    o
}

/// What an authenticator returns from `navigator.credentials.create` ("none" attestation).
fn attestation(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use sha2::Digest;
    let pt = key.verifying_key().to_sec1_point(false);
    let (x, y) = (&pt.as_bytes()[1..33], &pt.as_bytes()[33..65]);
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cose.extend(cbor_bytes(x));
    cose.push(0x22);
    cose.extend(cbor_bytes(y));
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.push(0x45);
    auth.extend([0, 0, 0, 0]);
    auth.extend([0u8; 16]);
    auth.extend(16u16.to_be_bytes());
    auth.extend([9u8; 16]);
    auth.extend(cose);
    let mut o = vec![0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0];
    o.extend([0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    o.extend(cbor_bytes(&auth));
    o
}

/// Register the world's passkey through the web page, with a one-time code from the CLI.
fn register_key(w: &World) {
    use p256::pkcs8::EncodePublicKey;
    let att = attestation(&w.key);
    let spki = w.key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();

    let (_, v) = call(&w.sock, "POST", "/v1/passkey-code", None);
    let mut code = v["code"].as_str().unwrap().to_string();
    code.replace_range(..1, &code[..1].to_uppercase());
    // Check the code, then create the passkey.
    let (_, out) = raw(
        w,
        "POST",
        "/passkeys/code",
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        &format!(r#"{{"code":"{code}"}}"#),
    );
    assert!(out.contains("\"ok\":true"), "{out}");
    let (_, page) = raw(w, "GET", "/passkeys", "Remote-User: alice\r\n", "");
    let challenge = attr(&page, "challenge");
    let (_, client, _) = touch(&w.key, &challenge, "webauthn.create");
    let (code, out) = raw(
        w,
        "POST",
        "/passkeys",
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        &format!(
            r#"{{"name":"test key","credential_id":"{CRED}","client_data_json":"{client}","attestation_object":"{}","public_key":"{}","code":"{code}"}}"#,
            b64(&att),
            b64(&spki)
        ),
    );
    assert_eq!(code, 200, "register: {out}");
}

/// The `data-challenge` (approve) and `data-reject-challenge` on a waiting deploy's page.
fn challenges(w: &World, id: i64) -> (String, String) {
    let (_, page) = raw(w, "GET", &format!("/d/{id}"), "Remote-User: alice\r\n", "");
    (attr(&page, "challenge"), attr(&page, "reject-challenge"))
}

/// POST a touch to a web route as the approver from the right origin; returns (status, body).
fn post_touch(w: &World, path: &str, challenge: &str, kind: &str) -> (u16, String) {
    let (a, c, s) = touch(&w.key, challenge, kind);
    raw(
        w,
        "POST",
        path,
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        &format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#),
    )
}

// --- Attack tests ---------------------------------------------------------------------

// An attacker who can set the sign-in header to anything but the approver's exact name could
// open the approver's pages and approve deploys.

#[test]
fn every_post_route_refuses_a_non_approver_sign_in() {
    let w = world();
    let touch = r#"{"credential_id":"CQkJ","authenticator_data":"AA","client_data_json":"AA","signature":"AA"}"#;
    let routes = [
        ("POST", "/passkeys", r#"{"code":"x"}"#),
        ("POST", "/passkeys/code", r#"{"code":"x"}"#),
        ("POST", "/locks/prepare", r#"{"env":"prod-hello","action":"lock","reason":"r","hours":1}"#),
        ("POST", "/locks/deadbeef/apply", touch),
        ("POST", "/d/1/approve", touch),
        ("POST", "/d/1/reject", touch),
        ("POST", "/d/1/cancel", ""),
    ];
    let users = [
        ("no sign-in header", ""),
        ("an empty sign-in header", "Remote-User:\r\n"),
        ("two sign-in headers", "Remote-User: alice\r\nRemote-User: alice\r\n"),
        ("a different approver's name", "Remote-User: mallory\r\n"),
        ("a name differing only in case", "Remote-User: the approver\r\n"),
        ("a name with a trailing space", "Remote-User: alice \r\n"),
    ];
    for (m, p, body) in routes {
        for (label, hdr) in users {
            let (code, out) = raw(&w, m, p, &format!("{hdr}Content-Type: application/json\r\n"), body);
            assert_eq!(code, 403, "{m} {p} with {label}: {code}\n{out}");
        }
    }
}

// A page another site opens could post to these routes and change what is approved; the
// Origin/Sec-Fetch-Site pair must be the exact site, so any lookalike is refused.

#[test]
fn every_post_route_refuses_a_bad_origin_or_fetch_site() {
    let w = world();
    let variants = [
        ("no Origin and no Sec-Fetch-Site", ""),
        ("Origin is null", "Origin: null\r\nSec-Fetch-Site: cross-site\r\n"),
        ("another site", "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n"),
        ("the right host, another scheme", "Origin: http://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\n"),
        ("the right host, another port", "Origin: https://greenshank.example.com:8443\r\nSec-Fetch-Site: same-origin\r\n"),
        ("the right host as a lookalike's suffix", "Origin: https://greenshank.example.com.evil.com\r\nSec-Fetch-Site: same-origin\r\n"),
        ("the right host, mixed case", "Origin: https://GREENSHANK.EXAMPLE.COM\r\nSec-Fetch-Site: same-origin\r\n"),
        ("same-site, not same-origin", "Origin: https://greenshank.example.com\r\nSec-Fetch-Site: same-site\r\n"),
        ("same-origin claim, missing Origin", "Sec-Fetch-Site: same-origin\r\n"),
    ];
    for (label, hdr) in variants {
        let (code, out) = raw(&w, "POST", "/passkeys/code", &format!("Remote-User: alice\r\n{hdr}Content-Type: application/json\r\n"), r#"{"code":"x"}"#);
        assert_eq!(code, 403, "POST with {label}: {code}\n{out}");
    }
    // Control: the exact right pair reaches the handler (which then refuses the wrong code
    // with a 400, not the guard's 403), so the guard is what let it through.
    let (code, out) = raw(
        &w,
        "POST",
        "/passkeys/code",
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        r#"{"code":"x"}"#,
    );
    assert_eq!(code, 400, "the guard lets the right origin through: {code}\n{out}");
}

// A touch signed for one deploy must not approve a different one, and a touch signed for one
// action must not perform the other: replaying the wrong signature would approve what
// The approver never meant.

#[test]
fn a_touch_must_match_the_deploy_and_the_action() {
    let w = world();
    register_key(&w);
    let b = build(&w, "v1");
    let id_a = waiting_deploy(&w, b["id"].as_i64().unwrap());
    let id_b = waiting_deploy(&w, b["id"].as_i64().unwrap());
    let (a_approve, a_reject) = challenges(&w, id_a);
    let (b_approve, b_reject) = challenges(&w, id_b);
    assert_ne!(a_approve, b_approve, "the two deploys have different statements");

    // A touch for deploy A's statement posted to approve deploy B: refused.
    let (code, out) = post_touch(&w, &format!("/d/{id_b}/approve"), &a_approve, "webauthn.get");
    assert_eq!(code, 400, "another deploy's challenge: {out}");
    // A touch for deploy A's reject posted to approve A: refused.
    let (code, out) = post_touch(&w, &format!("/d/{id_a}/approve"), &a_reject, "webauthn.get");
    assert_eq!(code, 400, "reject's challenge sent to approve: {out}");
    // A touch for deploy A's approve posted to reject B: refused.
    let (code, out) = post_touch(&w, &format!("/d/{id_b}/reject"), &a_approve, "webauthn.get");
    assert_eq!(code, 400, "approve's challenge sent to reject: {out}");
    // The matching touch, though, is accepted.
    let (code, out) = post_touch(&w, &format!("/d/{id_a}/reject"), &a_reject, "webauthn.get");
    assert_eq!(code, 200, "the right deploy's own reject challenge: {out}");
    let _ = b_reject;
}

// A deploy that has already been decided must stay decided: approving a rejected or
// already-approved deploy, or rejecting twice, would act on something that is over.

#[test]
fn a_touch_can_only_act_on_a_still_waiting_deploy() {
    let w = world();
    register_key(&w);
    let b = build(&w, "v1");
    let id_a = waiting_deploy(&w, b["id"].as_i64().unwrap());
    let id_b = waiting_deploy(&w, b["id"].as_i64().unwrap());
    // Fetch both challenges while both are still waiting (a decided deploy's page has none).
    let (a_approve, a_reject) = challenges(&w, id_a);
    let (b_approve, _) = challenges(&w, id_b);

    // Reject A.
    let (code, out) = post_touch(&w, &format!("/d/{id_a}/reject"), &a_reject, "webauthn.get");
    assert_eq!(code, 200, "reject A: {out}");
    // ...then reject A again: the statement is the same, so the touch still verifies, but the
    // deploy is no longer waiting.
    let (code, out) = post_touch(&w, &format!("/d/{id_a}/reject"), &a_reject, "webauthn.get");
    assert_eq!(code, 400, "a second reject: {out}");
    // ...and approve the rejected A: refused.
    let (code, out) = post_touch(&w, &format!("/d/{id_a}/approve"), &a_approve, "webauthn.get");
    assert!(code != 200, "approving a rejected deploy: {code}\n{out}");

    // Approve B, then approve B again: refused. (No need to wait for the deploy to finish:
    // approving it is what moves it out of waiting, and that is what the second check tests.)
    let (code, out) = post_touch(&w, &format!("/d/{id_b}/approve"), &b_approve, "webauthn.get");
    assert_eq!(code, 200, "approve B: {out}");
    let (code, out) = post_touch(&w, &format!("/d/{id_b}/approve"), &b_approve, "webauthn.get");
    assert!(code != 200, "a second approve: {code}\n{out}");
}

// A deploy id that points at nothing (or isn't a clean id) must not resolve to a real
// deployment the attacker can act on.

#[test]
fn a_bad_deploy_id_never_reaches_a_deploy() {
    let w = world();
    let g = |p: &str| raw(&w, "GET", p, "Remote-User: alice\r\n", "").0;
    assert_eq!(g("/d/999999"), 404, "no such deploy");
    assert_eq!(g("/d/-5"), 404, "a negative id");
    assert_eq!(g("/d/+5"), 404, "a leading +");
    assert_eq!(g("/d/99999999999999999999"), 400, "an id past i64::MAX");
    assert_eq!(g("/d/1.5"), 400, "a fractional id");
    assert_eq!(g("/d/abc"), 400, "a non-numeric id");
    // The same for the state endpoint.
    assert_eq!(g("/d/999999/state"), 404, "state of a missing deploy");
    // And a POST approve of a missing deploy is refused, not a crash.
    let (code, out) = raw(
        &w,
        "POST",
        "/d/999999/approve",
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
        r#"{"credential_id":"CQkJ","authenticator_data":"AA","client_data_json":"AA","signature":"AA"}"#,
    );
    assert!(code != 200 && code != 500, "approve a missing deploy: {code}\n{out}");
}

// Every value the repo wrote (migrations, notes) is rendered on the approval page; if it
// weren't escaped, a repo could run script on the approver's screen and click approve for it.

#[test]
fn repo_written_values_are_escaped_on_the_approval_page() {
    let ml = "[deploy]\nmigrations = \"<script>mig</script>\"\nnotes = [\n  \"quote \\\" and ' and <b>bold</b>\",\n  \"javascript:alert(1)\",\n]\n";
    let w = world_with(ml);
    register_key(&w);
    let b = build(&w, "v1");
    let id = waiting_deploy(&w, b["id"].as_i64().unwrap());
    let (_, page) = raw(&w, "GET", &format!("/d/{id}"), "Remote-User: alice\r\n", "");
    assert!(page.contains("Declared by the release"), "the declared block is shown: {page}");
    assert!(page.contains("&lt;script&gt;mig&lt;/script&gt;"), "the migration is escaped: {page}");
    assert!(!page.contains("<script>mig"), "no raw script tag from the migration");
    assert!(page.contains("quote &quot; and &#39; and &lt;b&gt;bold&lt;/b&gt;"), "the note's quotes and tags are escaped: {page}");
    assert!(!page.contains("quote \" and ' and <b>"), "no raw quotes/tags from the note");
    // A javascript: URL the repo wrote must never become a clickable href.
    assert!(!page.contains("href=\"javascript:"), "a javascript: URL is not an href: {page}");
}

// The release's one sentence, the asker's words, shown as theirs and escaped; one that
// could hide or reorder words is refused; one from an older CLI that sends none says so.
#[test]
fn the_release_sentence_is_the_projects_words_escaped_and_checked() {
    let w = world();
    register_key(&w);
    let b = build(&w, "v1")["id"].as_i64().unwrap();
    for bad in ["x".repeat(121), "two\nlines".into(), "rev\u{202E}ersed".into(), "zero\u{200B}width".into()] {
        let body = serde_json::json!({ "env": "prod-hello", "build": b, "why": bad }).to_string();
        let (code, v) = call(&w.sock, "POST", "/v1/deployments", Some(&body));
        assert_eq!(code, 400, "{v}");
        assert!(v["error"].as_str().unwrap().contains("at most 120 characters"), "{v}");
    }
    let body = serde_json::json!({ "env": "prod-hello", "build": b, "why": "Fixes the <b>login</b> page" }).to_string();
    let (code, v) = call(&w.sock, "POST", "/v1/deployments", Some(&body));
    assert_eq!(code, 202, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (_, d) = call(&w.sock, "GET", &format!("/v1/deployments/{id}"), None);
    assert_eq!(d["why"], "Fixes the <b>login</b> page", "{d}");
    let (_, page) = raw(&w, "GET", &format!("/d/{id}"), "Remote-User: alice\r\n", "");
    assert!(page.contains("<p class=\"ap-for\">Hello</p>"), "{page}");
    assert!(page.contains("<span class=\"says-who\">Hello says:</span> <bdi>Fixes the &lt;b&gt;login&lt;/b&gt; page</bdi>"), "{page}");
    assert!(page.find("class=\"ap-for\"").unwrap() < page.find("<h1>").unwrap());
    let old = waiting_deploy(&w, b);
    let (_, page) = raw(&w, "GET", &format!("/d/{old}"), "Remote-User: alice\r\n", "");
    assert!(page.contains("<p class=\"says says-none\">Hello gave no summary of what this does.</p>"), "{page}");
}

// G3 holds on reads too: the page opens only for exactly one header carrying the exact
// name, so a proxy that forwards a duplicated or misspelled sign-in gets a refusal.

#[test]
fn the_sign_in_header_rules_hold_on_reads_too() {
    let w = world();
    for (label, hdr) in [
        ("two sign-in headers, both the approver", "Remote-User: alice\r\nRemote-User: alice\r\n"),
        ("an empty sign-in header", "Remote-User:\r\n"),
        ("a name differing only in case", "Remote-User: the approver\r\n"),
    ] {
        let (code, out) = raw(&w, "GET", "/", hdr, "");
        assert_eq!(code, 403, "GET / with {label}: {code}\n{out}");
    }
}

// G5: the health check answers without a user, for GET and HEAD, and with a query; but
// POST /healthz, and /healthz/ (which is a different path), still need the sign-in.

#[test]
fn healthz_answers_without_a_user_and_only_on_its_own_path() {
    let w = world();
    for (m, p) in [("GET", "/healthz"), ("HEAD", "/healthz"), ("GET", "/healthz?x=1")] {
        let (code, out) = raw(&w, m, p, "", "");
        assert_eq!(code, 200, "{m} {p} without a user: {code}\n{out}");
    }
    for (m, p) in [("POST", "/healthz"), ("GET", "/healthz/")] {
        let (code, out) = raw(&w, m, p, "", "");
        assert_eq!(code, 403, "{m} {p} without a user: {code}\n{out}");
    }
}

// G1 for reads: a plain link-follow to a page (or a request with no fetch metadata at all)
// is fine; an embed or a fetch() from another site, or from another app on the same site,
// is refused.

#[test]
fn a_page_allows_plain_navigation_but_refuses_other_fetches() {
    let w = world();
    let u = "Remote-User: alice\r\n";
    let req = |extra: &str| raw(&w, "GET", "/", &format!("{u}{extra}"), "");
    let (code, out) = req("Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n");
    assert_eq!(code, 200, "a cross-site link-follow: {code}\n{out}");
    let (code, out) = req("Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n");
    assert_eq!(code, 403, "a cross-site iframe: {code}\n{out}");
    let (code, out) = req("Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: document\r\n");
    assert_eq!(code, 403, "a cross-site fetch: {code}\n{out}");
    let (code, out) = req("Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: document\r\n");
    assert_eq!(code, 403, "a fetch from another app on the same site: {code}\n{out}");
    let (code, out) = req("");
    assert_eq!(code, 200, "no Sec-Fetch-Site at all: {code}\n{out}");
}

// G1's Origin must equal the configured string exactly: the browser's other spellings of
// the same host are lookalikes to the guard, as is the exact Origin with the wrong
// Sec-Fetch-Site claim.

#[test]
fn the_origin_must_match_the_configured_string_exactly() {
    let w = world();
    for (label, origin) in [
        ("a trailing slash", "https://greenshank.example.com/"),
        ("the default port written out", "https://greenshank.example.com:443"),
        ("an upper-case letter", "https://Greenshank.example.com"),
        ("http, not https", "http://greenshank.example.com"),
    ] {
        let (code, out) = raw(
            &w,
            "POST",
            "/passkeys/code",
            &format!("Remote-User: alice\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n"),
            r#"{"code":"x"}"#,
        );
        assert_eq!(code, 403, "POST with Origin {origin} ({label}): {code}\n{out}");
    }
    let (code, out) = raw(
        &w,
        "POST",
        "/passkeys/code",
        "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-site\r\nContent-Type: application/json\r\n",
        r#"{"code":"x"}"#,
    );
    assert_eq!(code, 403, "the exact Origin claimed as same-site: {code}\n{out}");
}

// G4/G8: the security headers ride on every answer, not only on pages — including the
// refusals and the health check nobody is signed in to.

#[test]
fn the_security_headers_are_on_refusals_and_healthz_too() {
    let w = world();
    let want = ["content-security-policy: default-src 'self'", "cache-control: no-store", "x-content-type-options: nosniff", "referrer-policy: same-origin"];
    let check = |out: &str, what: &str| {
        let head = out.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(out).to_lowercase();
        for h in &want {
            assert!(head.contains(h), "{what} lacks {h}: {out}");
        }
    };
    let (_, out) = raw(&w, "GET", "/", "", "");
    check(&out, "a page refusal for nobody");
    let (_, out) = raw(&w, "POST", "/passkeys/code", "Remote-User: alice\r\nOrigin: null\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\n", r#"{"code":"x"}"#);
    check(&out, "a change refusal for another site");
    let (_, out) = raw(&w, "GET", "/healthz", "", "");
    check(&out, "the health check");
}

// A request body the handler can't make sense of must be refused, and a body larger than the
// server's limit must not be accepted: an oversized or mislabelled body could otherwise be
// smuggled past the checks that read a well-formed one.

#[test]
fn request_bodies_are_checked_before_any_action() {
    let w = world();
    let hdr = "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\n";
    // Malformed JSON.
    let (code, out) = raw(&w, "POST", "/passkeys/code", &format!("{hdr}Content-Type: application/json\r\n"), "{ nope");
    assert_eq!(code, 400, "malformed JSON: {out}");
    // A field the handler does not know (deny_unknown_fields).
    let (code, out) = raw(&w, "POST", "/passkeys/code", &format!("{hdr}Content-Type: application/json\r\n"), r#"{"code":"x","extra":1}"#);
    assert_eq!(code, 422, "an unknown field: {out}");
    // The wrong content type.
    let (code, out) = raw(&w, "POST", "/passkeys/code", &format!("{hdr}Content-Type: text/plain\r\n"), r#"{"code":"x"}"#);
    assert_eq!(code, 415, "the wrong content type: {out}");
    // A body well over the 2 MiB limit. The server stops reading (and may close) before we
    // finish; either way it must not accept the body.
    let big = "a".repeat(3 * 1024 * 1024);
    let body = format!("{{\"code\":\"{big}\"}}");
    let mut s = UnixStream::connect(&w.web).unwrap();
    let _ = write!(s, "POST /passkeys/code HTTP/1.1\r\nHost: g\r\nConnection: close\r\n{hdr}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
    let mut sent = 0usize;
    while sent < body.len() {
        match s.write(&body.as_bytes()[sent..]) {
            Ok(n) => sent += n,
            Err(_) => break, // the server stopped reading: it refused
        }
    }
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.get(9..12).and_then(|c| c.parse::<u16>().ok());
    assert!(status != Some(200), "an oversized body is not accepted; got {status:?}: {out}");
}

// Randomised: 2,000 hostile-but-well-formed requests from nobody but the approver. Only the
// health check may answer 2xx, nothing may answer 5xx, and every answer carries the security
// headers.

#[test]
fn random_requests_never_answer_2xx_or_5xx_outside_healthz() {
    let w = world();
    let methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"];
    let bases = [
        "/",
        "/healthz",
        "/d/1",
        "/d/1/state",
        "/d/1/approve",
        "/d/1/reject",
        "/d/999999",
        "/passkeys",
        "/passkeys/code",
        "/locks",
        "/locks/deadbeef/apply",
        "/static/plain.js",
        "/theme/kit.css",
        "/favicon.ico",
        "/no/such/page",
    ];
    let twists = ["", "?x=1", "/", "//", "/..", "/..%2f", "/%2e%2e", "/.//.", "/%2e", "/a//b"];
    let users = ["", "Remote-User:\r\n", "Remote-User: mallory\r\n", "Remote-User: the approver\r\n"];
    let hdrs = ["content-security-policy: default-src 'self'", "cache-control: no-store", "x-content-type-options: nosniff", "referrer-policy: same-origin"];
    let mut xs: u64 = 0x243f6a8885a308d3;
    let draw = |xs: &mut u64, n: usize| -> usize {
        *xs ^= *xs << 13;
        *xs ^= *xs >> 7;
        *xs ^= *xs << 17;
        (*xs % n as u64) as usize
    };
    for i in 0..2000u64 {
        let m = methods[draw(&mut xs, methods.len())];
        let p = format!("{}{}", bases[draw(&mut xs, bases.len())], twists[draw(&mut xs, twists.len())]);
        let u = users[draw(&mut xs, users.len())];
        let (code, out) = raw(&w, m, &p, &format!("{u}Content-Type: application/json\r\n"), if m == "POST" { r#"{"code":"x"}"# } else { "" });
        if (m == "GET" || m == "HEAD") && (p == "/healthz" || p.starts_with("/healthz?")) {
            assert_eq!(code, 200, "{m} {p} health check: {code}\n{out}");
        } else {
            assert!(!(200..300).contains(&code), "{m} {p} from {u:?} answered 2xx: {code}\n{out}");
        }
        assert!(!(500..600).contains(&code), "{m} {p} answered 5xx: {code}\n{out}");
        let head = out.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(&out).to_ascii_lowercase();
        for h in &hdrs {
            assert!(head.contains(h), "request {i}: {m} {p} lacks {h}: {out}");
        }
    }
}

/// A small theme kit, laid out as a deploy fills `theme_dir`.
fn test_kit(d: &tempfile::TempDir) -> std::path::PathBuf {
    let k = d.path().join("kit");
    for (rel, body) in [
        ("kit.css", "@font-face { src: url(\"fonts/a-latin.woff2\") format(\"woff2\"); }\n.dot { background: url(birds/mon.svg); }\n"),
        ("kit-theme.js", "/* pre-paint */"),
        ("kit.js", "/* shell */"),
        ("fonts/a-latin.woff2", "wOF2"),
        ("birds/greenshank.svg", "<svg>kit bird</svg>"),
        ("birds/mon.svg", "<svg>c</svg>"),
    ] {
        std::fs::create_dir_all(k.join(rel).parent().unwrap()).unwrap();
        std::fs::write(k.join(rel), body).unwrap();
    }
    k
}

#[test]
fn unknown_addresses_icons_and_the_theme_script_answer_only_the_approver() {
    let w = world();
    let me = "Remote-User: alice\r\n";
    let (code, out) = raw(&w, "GET", "/no/such/page", me, "");
    assert_eq!(code, 404, "{out}");
    assert!(out.contains("Nothing is at this address.") && out.contains("content-security-policy"), "{out}");
    assert!(!out.contains("/no/such/page"), "the address is not echoed: {out}");
    for (path, kind) in [("/static/plain.js", "text/javascript"), ("/static/plain.css", "text/css"), ("/static/favicon.svg", "image/svg+xml"), ("/favicon.ico", "image/svg+xml")] {
        let (code, out) = raw(&w, "GET", path, me, "");
        assert_eq!(code, 200, "{path}: {out}");
        assert!(out.to_ascii_lowercase().contains(&format!("content-type: {kind}")), "{path}: {out}");
        let (code, _) = raw(&w, "GET", path, "", "");
        assert_eq!(code, 403, "{path} without a sign-in");
    }
    // No kit: nothing under /theme/, and the page wears the plain look.
    for path in ["/theme/kit.css", "/theme/kit-theme.js", "/theme/kit.js", "/theme/apps.js", "/theme/birds/greenshank.svg", "/theme/fonts/a-latin.woff2"] {
        assert_eq!(raw(&w, "GET", path, me, "").0, 404, "{path}");
    }
    let (_, page) = raw(&w, "GET", "/", me, "");
    assert!(page.contains("/static/plain.css?v=") && page.contains("<img class=\"house-brand-icon\" src=\"/static/favicon.svg?v="), "{page}");
    let (code, _) = raw(&w, "GET", "/no/such/page", "", "");
    assert_eq!(code, 403, "an unknown address without a sign-in");
}

#[test]
fn a_theme_kit_is_served_under_theme_and_only_to_the_approver() {
    let me = "Remote-User: alice\r\n";
    let w = world_opts("", true);
    for (path, kind) in [
        ("/theme/kit.css", "text/css"),
        ("/theme/kit-theme.js", "text/javascript"),
        ("/theme/kit.js", "text/javascript"),
        ("/theme/fonts/a-latin.woff2", "font/woff2"),
        ("/theme/birds/mon.svg", "image/svg+xml"),
    ] {
        let (code, out) = raw(&w, "GET", path, me, "");
        assert_eq!(code, 200, "{path}: {out}");
        assert!(out.to_ascii_lowercase().contains(&format!("content-type: {kind}")), "{path}: {out}");
        assert_eq!(raw(&w, "GET", path, "", "").0, 403, "{path} without a sign-in");
    }
    for path in ["/theme/birds/nobody.svg", "/theme/birds/..%2fkit.css", "/theme/fonts/nobody.woff2", "/theme/other.js", "/static/plain.css?x"] {
        let want = if path.starts_with("/static/") { 200 } else { 404 };
        assert_eq!(raw(&w, "GET", path, me, "").0, want, "{path}");
    }
    // The stylesheet's links carry the kit's fingerprint; the tab and top bar show the kit's bird.
    let (_, css) = raw(&w, "GET", "/theme/kit.css", me, "");
    assert!(css.contains("url(birds/mon.svg?v=") && css.contains("a-latin.woff2?v="), "{css}");
    assert!(raw(&w, "GET", "/static/favicon.svg", me, "").1.ends_with("<svg>kit bird</svg>"));
    let (_, page) = raw(&w, "GET", "/", me, "");
    assert!(page.contains("/theme/kit.css?v=") && !page.contains("plain.css"), "{page}");
}

#[test]
fn the_list_of_apps_is_served_only_when_set() {
    let me = "Remote-User: alice\r\n";
    // Unset (anyone else's install): no tag on the page, and nothing at the address.
    let w = world();
    let (code, page) = raw(&w, "GET", "/", me, "");
    assert_eq!(code, 200, "{page}");
    assert!(!page.contains("apps.js"), "{page}");
    assert_eq!(raw(&w, "GET", "/theme/apps.js", me, "").0, 404);
    drop(w);
    // Set beside a kit: linked before kit.js, served from the file as it is now, never without a sign-in.
    let w = world_opts("", true);
    let list = w._d.path().join("apps.js");
    let (code, page) = raw(&w, "GET", "/", me, "");
    assert_eq!(code, 200, "{page}");
    assert!(page.contains("<script src=\"/theme/apps.js\"></script><script src=\"/theme/kit.js"), "{page}");
    assert_eq!(raw(&w, "GET", "/theme/apps.js", me, "").0, 404, "a missing file is not found, and the page still works");
    std::fs::write(&list, "window.HOUSE_APPS = [];\n").unwrap();
    let (code, out) = raw(&w, "GET", "/theme/apps.js", me, "");
    assert_eq!(code, 200, "{out}");
    assert!(out.to_ascii_lowercase().contains("content-type: text/javascript"), "{out}");
    assert!(out.ends_with("window.HOUSE_APPS = [];\n"), "{out}");
    std::fs::write(&list, "window.HOUSE_APPS = [1];\n").unwrap();
    assert!(raw(&w, "GET", "/theme/apps.js", me, "").1.ends_with("[1];\n"), "a new list needs no restart");
    assert_eq!(raw(&w, "GET", "/theme/apps.js", "", "").0, 403, "without a sign-in");
    std::fs::write(&list, vec![b' '; 256 * 1024 + 1]).unwrap();
    assert_eq!(raw(&w, "GET", "/theme/apps.js", me, "").0, 404, "a list over 256 KiB is refused");
}

// --- Root steps (docs/root-step.md) ------------------------------------------------

/// A root step's JSON view (what an approval page will show), as the approver.
fn root_view(w: &World, id: i64) -> serde_json::Value {
    let (code, out) = raw(w, "GET", &format!("/r/{id}/view"), "Remote-User: alice\r\n", "");
    assert_eq!(code, 200, "{out}");
    serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn a_root_step_is_asked_for_signed_and_kept_on_its_host_and_only_one_waits_per_host() {
    let w = world();
    register_key(&w);
    let commit = git(&w.repo, &["rev-parse", "HEAD"]);
    let ask = |args: &str| {
        call(&w.sock, "POST", "/v1/root-steps", Some(&format!(r#"{{"project":"hello","host":"build1","commit":"{commit}","script":"scripts/install/pilot.sh","args":{args}}}"#)))
    };
    // Refused before anything is stored: odd arguments, scripts, commits and hosts.
    for bad in [r#"["$(id)"]"#, r#"["a b"]"#, r#"[""]"#] {
        assert_eq!(ask(bad).0, 400, "{bad}");
    }
    for body in [
        format!(r#"{{"project":"hello","host":"build1","commit":"{commit}","script":"../x.sh"}}"#),
        format!(r#"{{"project":"hello","host":"build1","commit":"{}","script":"x.sh"}}"#, &commit[..12]),
        format!(r#"{{"project":"hello","host":"web1","commit":"{commit}","script":"x.sh"}}"#),
        format!(r#"{{"project":"nope","host":"build1","commit":"{commit}","script":"x.sh"}}"#),
    ] {
        assert_eq!(call(&w.sock, "POST", "/v1/root-steps", Some(&body)).0, 400, "{body}");
    }
    let (code, v) = ask(r#"["--check","name=v1"]"#);
    assert_eq!(code, 202, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (code, v2) = ask("[]");
    assert_eq!(code, 409, "a second step for the same host waits for the first: {v2}");

    let view = root_view(&w, id);
    let statement = view["statement"].as_str().unwrap().to_string();
    let st = gshank_statement::RootStep::parse(&statement).unwrap();
    assert_eq!(
        (st.step, st.host.as_str(), st.script.as_str(), st.args.clone()),
        (id as u64, "build1", "scripts/install/pilot.sh", vec!["--check".to_string(), "name=v1".to_string()])
    );
    assert_eq!(view["short_code"], gshank_receive::rootstep::short_code(&statement));
    assert!(v.get("short_code").is_none() && !v.to_string().contains(&view["short_code"].as_str().unwrap()[..9]), "the asker is not handed the code the approver types: {v}");
    assert_eq!(view["challenge"], gshank_receive::passkey::challenge_for(&statement));
    assert_eq!((view["first_run"].as_bool(), view["link"].is_null()), (Some(true), true), "a local repo has no GitHub link");

    // A touch over the reject text, or over nothing, doesn't approve it.
    let (code, _) = post_touch(&w, &format!("/r/{id}/approve"), view["reject_challenge"].as_str().unwrap(), "webauthn.get");
    assert_eq!(code, 400);
    let (code, _) = post_touch(&w, &format!("/r/{id}/approve"), view["challenge"].as_str().unwrap(), "webauthn.create");
    assert_eq!(code, 400, "a registration's touch");
    // The right touch: the bundle is made, sent, and kept by the host's receiver.
    let (code, out) = post_touch(&w, &format!("/r/{id}/approve"), view["challenge"].as_str().unwrap(), "webauthn.get");
    assert_eq!(code, 200, "{out}");
    let done = wait_for(&w, "root-steps", id);
    assert_eq!(done["outcome"], "root_step_waiting", "{done}");
    assert!(done["message"].as_str().unwrap().contains("gshank-apply-root run and type"), "{done}");
    let kept = w._d.path().join("recv/waiting/.root-step");
    assert_eq!(std::fs::read_to_string(kept.join("statement")).unwrap(), statement);
    let heads = Command::new("git").args(["bundle", "list-heads"]).arg(kept.join("bundle")).output().unwrap();
    assert!(String::from_utf8_lossy(&heads.stdout).contains(&commit), "the bundle holds the commit: {heads:?}");
    let (code, _) = post_touch(&w, &format!("/r/{id}/approve"), view["challenge"].as_str().unwrap(), "webauthn.get");
    assert_eq!(code, 400, "approved once only");

    // While the host still holds it, no new step (the host's status says so). Once
    // shown there (gshank-apply-root takes it out of waiting), the host is free again; the
    // next step of the same script links to the last one's commit (none here: the same
    // commit), and the approver can reject it with their passkey.
    let (code, v) = ask("[]");
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains(&format!("root step {id} (hello's scripts/install/pilot.sh) waits on build1"))), "{v}");
    std::fs::remove_dir_all(&kept).unwrap();
    let (code, v) = ask("[]");
    assert_eq!(code, 202, "{v}");
    let id2 = v["id"].as_i64().unwrap();
    let view2 = root_view(&w, id2);
    assert_eq!((view2["first_run"].as_bool(), view2["last_commit"].as_str()), (Some(false), Some(commit.as_str())));
    let (code, out) = post_touch(&w, &format!("/r/{id2}/reject"), view2["reject_challenge"].as_str().unwrap(), "webauthn.get");
    assert_eq!(code, 200, "{out}");
    assert_eq!(call(&w.sock, "GET", &format!("/v1/root-steps/{id2}"), None).1["outcome"], "rejected");
    // A commit on no branch or tag is never bundled.
    let (code, v) = call(&w.sock, "POST", "/v1/root-steps", Some(&format!(r#"{{"project":"hello","host":"build1","commit":"{}","script":"x.sh"}}"#, "1".repeat(40))));
    assert_eq!(code, 202, "{v}");
    let id3 = v["id"].as_i64().unwrap();
    let view3 = root_view(&w, id3);
    assert_eq!(post_touch(&w, &format!("/r/{id3}/approve"), view3["challenge"].as_str().unwrap(), "webauthn.get").0, 200);
    let done = wait_for(&w, "root-steps", id3);
    assert_eq!(done["outcome"], "not_sent", "{done}");
    assert!(done["message"].as_str().unwrap().contains("not on any branch"), "{done}");
}
