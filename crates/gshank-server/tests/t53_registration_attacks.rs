//! Attack tests for passkey registration (task t53): the first key's one-time code, the
//! attestation the browser hands over, the spare-key touch, and how a key's name is shown.
//! Real server on a temp socket (as in t39_web_attacks.rs); requests are raw HTTP/1.1 as nginx would send them.

#[path = "common/answer.rs"]
mod answer;
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use gshank_receive::serve::{Paths, serve};
use gshank_server::config::{Config, Role, WebConfig};
use gshank_server::deploy::Transport;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://greenshank.example.com";
const RP: &str = "greenshank.example.com";
const WEB_HDR: &str = "Remote-User: alice\r\nOrigin: https://greenshank.example.com\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n";

const CRED1: [u8; 16] = [0x09; 16];
const CRED2: [u8; 16] = [0x21; 16];
const CRED3: [u8; 16] = [0x33; 16];

/// The receiver, in-process as if over ssh (never called: these tests only register).
struct Local(Paths);
impl Transport for Local {
    fn call(&self, _host: &str, command: &str, input: &mut dyn Read) -> anyhow::Result<serde_json::Value> {
        Ok(serde_json::to_value(serve(&self.0, command, &mut BufReader::new(input), 0, true))?)
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|l| l.split_whitespace().next()).unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    (out[9..12].parse().unwrap(), serde_json::from_str(out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")).unwrap_or(serde_json::Value::Null))
}

fn raw(w: &World, method: &str, path: &str, extra: &str, body: &str) -> (u16, String) {
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    (out[9..12].parse().unwrap(), out)
}

/// One world at a time: forked helpers briefly hold copies of every open file.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct World {
    _serial: std::sync::MutexGuard<'static, ()>,
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: PathBuf,
    web: PathBuf,
    key: SigningKey,
}

// Sealed releases are read-only folders; open them up so the temp folder can go.
impl Drop for World {
    fn drop(&mut self) {
        gshank_receive::seal::remove_stale(self._d.path());
    }
}

fn world() -> World {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recv"); // never read: the receiver is only called on a deploy
    let paths = Paths {
        waiting: root.join("waiting"),
        live_root: String::new(),
        settings: root.join("envs.toml"),
        state: root.join("state"),
        freeze: root.join("freeze"),
        incoming: root.join("incoming"),
        metrics: root.join("metrics/m.prom"),
        helper: vec![],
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
        build: None,
        build_host: None,
        metrics: Some(d.path().join("greenshank.prom")),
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
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = std::collections::HashMap::from([(my_uid(), "alice".to_string())]);
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, Arc::new(Local(paths)), Arc::new(gshank_server::build::Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    World { _serial: serial, _d: d, _rt: rt, sock, web, key: SigningKey::from_slice(&[7u8; 32]).unwrap() }
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

// --- Building hostile registrations ----------------------------------------------------

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut o = match b.len() {
        n if n < 24 => vec![0x40 | n as u8],
        n if n < 256 => vec![0x58, n as u8],
        n => {
            let mut v = vec![0x59];
            v.extend((n as u16).to_be_bytes());
            v
        }
    };
    o.extend_from_slice(b);
    o
}

fn cbor_int(i: i64) -> Vec<u8> {
    if i >= 0 {
        assert!(i < 24);
        return vec![i as u8];
    }
    let n = -1 - i;
    if n < 24 {
        vec![0x20 | n as u8]
    } else if n < 256 {
        vec![0x38, n as u8]
    } else {
        vec![0x39, (n >> 8) as u8, n as u8]
    }
}

/// The coordinates of a key's P-256 point, as the attestation's COSE key spells them.
fn coords(k: &SigningKey) -> ([u8; 32], [u8; 32]) {
    let pt = k.verifying_key().to_sec1_point(false);
    let p = pt.as_bytes();
    (p[1..33].try_into().unwrap(), p[33..65].try_into().unwrap())
}

/// The browser's `getPublicKey()` copy: the fixed 91-byte SPKI front, then the point.
fn spki(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut s =
        vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];
    s.extend_from_slice(x);
    s.extend_from_slice(y);
    s
}

fn spki_of(k: &SigningKey) -> Vec<u8> {
    let (x, y) = coords(k);
    spki(&x, &y)
}

/// A "none" attestation object with every part attacker-controlled: the site it was made
/// for (`rp`), the flags, the credential id, and the COSE key (kty, alg, crv, x, y).
fn attestation(rp: &str, flags: u8, cred: &[u8], cose: (i64, i64, i64), x: &[u8], y: &[u8]) -> Vec<u8> {
    let (kty, alg, crv) = cose;
    let mut k = vec![0xa5, 0x01];
    k.extend(cbor_int(kty));
    k.push(0x03);
    k.extend(cbor_int(alg));
    k.push(0x20);
    k.extend(cbor_int(crv));
    k.push(0x21);
    k.extend(cbor_bytes(x));
    k.push(0x22);
    k.extend(cbor_bytes(y));
    let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
    auth.push(flags);
    auth.extend([0u8; 20]); // signCount, then 16 reserved bytes
    auth.extend((cred.len() as u16).to_be_bytes());
    auth.extend_from_slice(cred);
    auth.extend(k);
    let mut o = vec![0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0];
    o.extend([0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    o.extend(cbor_bytes(&auth));
    o
}

fn es256_att(rp: &str, flags: u8, cred: &[u8], k: &SigningKey) -> Vec<u8> {
    let (x, y) = coords(k);
    attestation(rp, flags, cred, (2, -7, 1), &x, &y)
}

/// The registration's clientDataJSON, with knobs.
fn cd(kind: &str, challenge: &str, origin: &str, cross_origin: &str, top_origin: &str) -> String {
    format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":{cross_origin}{top_origin}}}"#)
}

fn create_cd(challenge: &str) -> String {
    cd("webauthn.create", challenge, ORIGIN, "false", "")
}

/// POST one registration to /passkeys; `extra` is (one-time code, spare-key touch).
fn register(w: &World, name: &str, cred: &[u8], client: &str, att: &[u8], spk: &[u8], extra: (Option<&str>, Option<&str>)) -> (u16, String) {
    let (code, approval) = extra;
    let mut b = serde_json::json!({ "name": name, "credential_id": b64(cred), "client_data_json": b64(client.as_bytes()), "attestation_object": b64(att), "public_key": b64(spk) });
    if let Some(c) = code {
        b["code"] = serde_json::json!(c);
    }
    if let Some(a) = approval {
        b["approval"] = serde_json::from_str::<serde_json::Value>(a).unwrap();
    }
    raw(w, "POST", "/passkeys", WEB_HDR, &b.to_string())
}

/// The page's (challenge, text) for a fresh registration.
fn page(w: &World) -> (String, String) {
    let (_, html) = raw(w, "GET", "/passkeys", "Remote-User: alice\r\n", "");
    let attr = |name: &str| {
        let k = format!("data-{name}=\"");
        let i = html.find(&k).unwrap() + k.len();
        html[i..].split('"').next().unwrap().to_string()
    };
    (attr("challenge"), attr("text"))
}

fn page_html(w: &World) -> String {
    raw(w, "GET", "/passkeys", "Remote-User: alice\r\n", "").1
}

/// How many keys the passkeys page shows (the warning box also says "fingerprint").
fn key_count(html: &str) -> usize {
    html.matches("muted\">fingerprint ").count()
}

/// A valid first-key registration of `k` under `cred`, with the page's own challenge.
fn first_key(w: &World, k: &SigningKey, cred: &[u8], code: Option<&str>) -> (u16, String) {
    let (ch, _) = page(w);
    register(w, "test key", cred, &create_cd(&ch), &es256_att(RP, 0x45, cred, k), &spki_of(k), (code, None))
}

/// A second-key registration POSTed by hand (the touch, or the whole body, is what's hostile).
fn second_key(w: &World, name: &str, cred: &[u8], k: &SigningKey, page: (&str, &str), touch: &SigningKey, bound_spk: &[u8]) -> (u16, String) {
    let (ch, text) = page;
    raw(
        w,
        "POST",
        "/passkeys",
        WEB_HDR,
        &serde_json::json!({
            "name": name, "credential_id": b64(cred), "client_data_json": b64(create_cd(ch).as_bytes()),
            "attestation_object": b64(&es256_att(RP, 0x45, cred, k)), "public_key": b64(&spki_of(k)),
            "approval": serde_json::from_str::<serde_json::Value>(&approval(touch, &CRED1, &format!("{text}key={}\n", b64(bound_spk)))).unwrap(),
        })
        .to_string(),
    )
}

/// A touch from `touch` (signed over `statement`), as the /passkeys page would send one.
fn approval(touch: &SigningKey, touch_cred: &[u8], statement: &str) -> String {
    let client = cd("webauthn.get", &b64(&Sha256::digest(statement.as_bytes())), ORIGIN, "false", "");
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.extend_from_slice(&[0x05, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let sig: p256::ecdsa::Signature = touch.sign(&signed);
    format!(
        r#"{{"credential_id":"{}","authenticator_data":"{}","client_data_json":"{}","signature":"{}"}}"#,
        b64(touch_cred),
        b64(&auth),
        b64(client.as_bytes()),
        b64(sig.to_der().as_bytes())
    )
}

/// A new one-time code, as `gshank passkey-code` prints it.
fn new_code(w: &World) -> String {
    let (_, v) = call(&w.sock, "POST", "/v1/passkey-code", None);
    v["code"].as_str().unwrap().to_string()
}

fn check_code(w: &World, code: &str) -> (u16, String) {
    raw(w, "POST", "/passkeys/code", WEB_HDR, &serde_json::json!({ "code": code }).to_string())
}

/// A wrong code guaranteed different from `code` (same alphabet, first letter changed).
fn wrong_code(code: &str) -> String {
    const A: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
    let other = A.iter().find(|&&c| c as char != code.chars().next().unwrap()).copied().unwrap() as char;
    format!("{other}{}", &code[1..])
}

// --- The one-time code ----------------------------------------------------------------

// An attacker who saw the code (shared terminal, shoulder, screenshot) after the real first
// key is in would replay it to make their own key the first one the targets pin.
#[test]
fn a_spent_code_cannot_be_reused_to_add_another_key() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&code));
    assert_eq!(st, 200, "the first key registers: {out}");
    // The same code again, now with a key already present: dead.
    let (st, out) = first_key(&w, &SigningKey::from_slice(&[11u8; 32]).unwrap(), &CRED2, Some(&code));
    assert_eq!(st, 400, "reusing a spent code: {out}");
    // And a spent code does not even pass the "check code" step.
    let (st, out) = check_code(&w, &code);
    assert_eq!(st, 400, "the spent code at the check step: {out}");
    assert_eq!(key_count(&page_html(&w)), 1, "only the first key exists");
}

// A code is 31^8 possibilities; if the 5-wrong-tries limit didn't hold, steady guessing
// would eventually land one and register an attacker's key as the first.
#[test]
fn five_wrong_codes_kill_the_code_so_the_sixth_right_one_fails() {
    let w = world();
    let code = new_code(&w);
    let wrong = wrong_code(&code);
    for i in 1..=4 {
        let (st, out) = check_code(&w, &wrong);
        assert_eq!(st, 400, "wrong code {i}: {out}");
    }
    let (st, out) = check_code(&w, &wrong);
    assert_eq!(st, 400, "fifth wrong: {out}");
    assert!(out.contains("fifth"), "says the code is dead: {out}");
    // The sixth try is the real code: it must fail, and as "no code", not "wrong".
    let (st, out) = check_code(&w, &code);
    assert_eq!(st, 400, "the right code after five misses: {out}");
    assert!(out.contains("no code"), "the code is dead, not wrong: {out}");
}

// If the miss counter reset every time a new code was made, an attacker could spend five
// guesses per new code, forever; the counter must carry over into the fresh code.
#[test]
fn wrong_tries_carry_over_into_a_fresh_code() {
    let w = world();
    let c1 = new_code(&w);
    let wrong = wrong_code(&c1);
    for _ in 0..4 {
        let (st, out) = check_code(&w, &wrong);
        assert_eq!(st, 400, "{out}");
    }
    let c2 = new_code(&w);
    assert_ne!(c2, c1);
    let (st, out) = check_code(&w, &wrong);
    assert_eq!(st, 400, "the fifth miss on the fresh code: {out}");
    assert!(out.contains("fifth"), "the fresh code dies on the fifth miss too: {out}");
    let (st, out) = check_code(&w, &c2);
    assert_eq!(st, 400, "the fresh code is dead: {out}");
}

// A phone autocapitalises and people paste with stray spaces; those variants must be the
// same code at both steps, or the checker and the spender could disagree about what counts.
#[test]
fn code_case_and_whitespace_variants_are_the_same_code() {
    let w = world();
    let code = new_code(&w);
    let upper: String = code.chars().map(|c| c.to_ascii_uppercase()).collect();
    let (st, out) = check_code(&w, &upper);
    assert_eq!(st, 200, "the uppercased code: {out}");
    let (st, out) = check_code(&w, &format!("  {code}\t\n"));
    assert_eq!(st, 200, "the space-padded code: {out}");
    // ...and the variant really does register.
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&format!(" \t{upper}\n")));
    assert_eq!(st, 200, "registering with the variant: {out}");
}

// An attacker holding an old code (screen, clipboard, history) tries it after the approver ran passkey-code again.
#[test]
fn an_older_code_is_wrong_once_a_newer_one_exists() {
    let w = world();
    let c1 = new_code(&w);
    let c2 = new_code(&w);
    assert_ne!(c1, c2);
    let (st, out) = check_code(&w, &c1);
    assert_eq!(st, 400, "the older code: {out}");
    let (st, out) = check_code(&w, &c2);
    assert_eq!(st, 200, "the newer code still works: {out}");
}
// (The 10-minute expiry can't be tested without waiting ten minutes; noted in the report.)

// --- The attestation -------------------------------------------------------------------

// If any of these got through, the attacker pins a key they alone control — made for their
// site, of an algorithm the targets can't verify, or of a curve point that forges approval
// signatures — and it is what the approver copies to every gated machine.
#[test]
fn every_hostile_attestation_is_refused() {
    let w = world();
    let code = new_code(&w);
    let (x, y) = coords(&w.key);
    let z = [0u8; 32];
    let (ch, _) = page(&w);
    let cd_ok = create_cd(&ch);
    let good_att = || es256_att(RP, 0x45, &CRED1, &w.key);
    let good_spk = || spki_of(&w.key);
    // Each case: (label, clientDataJSON, attestation, browser key).
    let cases: Vec<(&str, String, Vec<u8>, Vec<u8>)> = vec![
        // rpIdHash for another site: a key the attacker's own site made.
        ("an attestation for another site", cd_ok.clone(), es256_att("evil.example", 0x45, &CRED1, &w.key), good_spk()),
        // Flags: no one at the device, or no PIN, still adding a key.
        ("user-present off", cd_ok.clone(), es256_att(RP, 0x44, &CRED1, &w.key), good_spk()),
        ("user-verified off", cd_ok.clone(), es256_att(RP, 0x41, &CRED1, &w.key), good_spk()),
        // Algorithms the targets do not verify, and P-256 points the targets' parser accepts
        // but that forge approval signatures: off-curve, or the identity point.
        ("RS256", cd_ok.clone(), attestation(RP, 0x45, &CRED1, (3, -257, 1), &x, &y), spki(&x, &y)),
        ("EdDSA", cd_ok.clone(), attestation(RP, 0x45, &CRED1, (4, -8, 6), &x, &y), spki(&x, &y)),
        ("unknown algorithm -99", cd_ok.clone(), attestation(RP, 0x45, &CRED1, (2, -99, 1), &x, &y), spki(&x, &y)),
        ("a point not on the curve", cd_ok.clone(), attestation(RP, 0x45, &CRED1, (2, -7, 1), &[1; 32], &[2; 32]), spki(&[1; 32], &[2; 32])),
        ("the identity point", cd_ok.clone(), attestation(RP, 0x45, &CRED1, (2, -7, 1), &z, &z), spki(&z, &z)),
        // The browser's copy in another encoding: compressed, or a tampered SPKI front.
        ("a compressed point", cd_ok.clone(), good_att(), {
            let mut c = vec![0x02];
            c.extend_from_slice(&x);
            c
        }),
        ("a tampered SPKI prefix", cd_ok.clone(), good_att(), {
            let mut s = spki_of(&w.key);
            s[5] ^= 1;
            s
        }),
        // The client data: another type, site, frame, or an unknown challenge.
        ("webauthn.get, not create", cd("webauthn.get", &ch, ORIGIN, "false", ""), good_att(), good_spk()),
        ("another origin", cd("webauthn.create", &ch, "https://evil.example", "false", ""), good_att(), good_spk()),
        ("crossOrigin true", cd("webauthn.create", &ch, ORIGIN, "true", ""), good_att(), good_spk()),
        ("a topOrigin (framed page)", cd("webauthn.create", &ch, ORIGIN, "false", r#","topOrigin":"https://evil.example"#), good_att(), good_spk()),
        ("a challenge nobody issued", create_cd("AAAA"), good_att(), good_spk()),
    ];
    for (label, client, att, spk) in &cases {
        let (st, out) = register(&w, "x", &CRED1, client, att, spk, (Some(&code), None));
        assert_eq!(st, 400, "{label}: {out}");
    }
    assert_eq!(key_count(&page_html(&w)), 0, "nothing was registered");
    // A refused attestation must not burn the code.
    let (st, out) = check_code(&w, &code);
    assert_eq!(st, 200, "the code survives the refused attestations: {out}");
}

// Replaying a spent challenge would add a second key without a new ceremony.
#[test]
fn a_spent_challenge_cannot_register_a_second_key() {
    let w = world();
    let code = new_code(&w);
    let (ch, _) = page(&w);
    let (st, out) = register(&w, "first", &CRED1, &create_cd(&ch), &es256_att(RP, 0x45, &CRED1, &w.key), &spki_of(&w.key), (Some(&code), None));
    assert_eq!(st, 200, "the first key registers: {out}");
    // Replay the very same challenge for a second key. The touch is bound to the second
    // page's text (correct), so only the spent challenge can stop this one.
    let (_, text) = page(&w);
    let other = SigningKey::from_slice(&[11u8; 32]).unwrap();
    let (st, out) = second_key(&w, "replay", &CRED2, &other, (&ch, &text), &w.key, &spki_of(&other));
    assert_eq!(st, 400, "replaying a spent challenge: {out}");
    assert_eq!(key_count(&page_html(&w)), 1, "only the first key exists");
}

// --- Keys and the spare-key touch ------------------------------------------------------

// An attacker aliasing a known credential id could add their own key under a name the approver already trusts.
#[test]
fn the_same_credential_id_cannot_be_registered_twice() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&code));
    assert_eq!(st, 200, "the first key registers: {out}");
    // A different key claiming the same id, with a valid touch.
    let other = SigningKey::from_slice(&[11u8; 32]).unwrap();
    let (ch, text) = page(&w);
    let (st, out) = second_key(&w, "alias", &CRED1, &other, (&ch, &text), &w.key, &spki_of(&other));
    assert_eq!(st, 400, "the same credential id again: {out}");
    assert_eq!(key_count(&page_html(&w)), 1, "only the first key exists");
}

// Without a valid touch from a key the approver already trusts, anyone with a session could add their own key as the second one.
#[test]
fn a_second_key_needs_a_valid_touch_from_the_first() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&code));
    assert_eq!(st, 200, "the first key registers: {out}");
    let other = SigningKey::from_slice(&[11u8; 32]).unwrap();
    let stranger = SigningKey::from_slice(&[13u8; 32]).unwrap();
    let (ch, text) = page(&w);
    let (_ch2, text2) = page(&w);
    let sp2 = b64(&spki_of(&other));
    let sp3 = b64(&spki_of(&stranger));
    let reg = |ap: Option<&str>| -> (u16, String) { register(&w, "spare", &CRED2, &create_cd(&ch), &es256_att(RP, 0x45, &CRED2, &other), &spki_of(&other), (None, ap)) };
    // (a) No touch at all.
    let (st, out) = reg(None);
    assert_eq!(st, 400, "no touch: {out}");
    assert!(out.contains("touch"), "asks for a touch: {out}");
    // (b) A touch signed by a key Greenshank has never registered.
    let (st, out) = reg(Some(&approval(&stranger, &CRED1, &format!("{text}key={sp2}\n"))));
    assert_eq!(st, 400, "a stranger's touch: {out}");
    // (c) A touch bound to a different new key than the one being registered.
    let (st, out) = reg(Some(&approval(&w.key, &CRED1, &format!("{text2}key={sp3}\n"))));
    assert_eq!(st, 400, "a touch bound to the wrong key: {out}");
    // (d) Control: the right touch, bound to the right key, works.
    let (st, out) = reg(Some(&approval(&w.key, &CRED1, &format!("{text}key={sp2}\n"))));
    assert_eq!(st, 200, "the right touch: {out}");
    assert_eq!(key_count(&page_html(&w)), 2, "both keys exist");
}

// A key's name is typed by whoever has a session; unescaped HTML in it could run script on
// the approver's passkeys page, and an unbounded one could bloat or break it.
#[test]
fn a_key_name_is_escaped_and_capped_on_the_passkeys_page() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key_named(&w, &w.key, &CRED1, Some(&code), "<img src=x onerror=\"alert(1)\">\n<script>alert(2)</script>");
    assert_eq!(st, 200, "the first key registers: {out}");
    let html = page_html(&w);
    assert!(html.contains("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"), "the name is escaped: {html}");
    assert!(!html.contains("<img src=x"), "no raw img tag: {html}");
    assert!(!html.contains("<script>alert(2)"), "no raw script tag: {html}");
    // A very long name is capped, not stored whole.
    let (st, out) = second_key_named(&w, &CRED2, &"a".repeat(300));
    assert_eq!(st, 200, "the second key registers: {out}");
    let html = page_html(&w);
    assert!(!html.contains(&"a".repeat(61)), "the name is capped at 60");
    assert!(html.contains(&format!("{} ", "a".repeat(60))), "the first 60 letters are kept");
    // A name of only control characters becomes the default.
    let (st, out) = second_key_named(&w, &CRED3, "\u{1}\u{8}\n\t ");
    assert_eq!(st, 200, "the third key registers: {out}");
    assert!(page_html(&w).contains(">passkey <span"), "control-only name shows the default");
}

fn first_key_named(w: &World, k: &SigningKey, cred: &[u8], code: Option<&str>, name: &str) -> (u16, String) {
    let (ch, _) = page(w);
    register(w, name, cred, &create_cd(&ch), &es256_att(RP, 0x45, cred, k), &spki_of(k), (code, None))
}

fn second_key_named(w: &World, cred: &[u8], name: &str) -> (u16, String) {
    let k = SigningKey::from_slice(&[cred[0] + 5; 32]).unwrap();
    let (ch, text) = page(w);
    let sp = b64(&spki_of(&k));
    register(w, name, cred, &create_cd(&ch), &es256_att(RP, 0x45, cred, &k), &spki_of(&k), (None, Some(&approval(&w.key, &CRED1, &format!("{text}key={sp}\n")))))
}

/// The Passkeys page's remove rows, in key order: (url, nonce).
fn remove_urls(html: &str) -> Vec<(String, String)> {
    html.match_indices("data-url=\"/passkeys/")
        .map(|(i, _)| {
            let url = html[i + 10..].split('"').next().unwrap().to_string();
            let nonce = url.split("nonce=").nth(1).unwrap().to_string();
            (url, nonce)
        })
        .collect()
}

fn remove_text(spk: &[u8], nonce: &str) -> String {
    format!("greenshank-removekey/1\norigin={ORIGIN}\nkey=es256:{}\nnonce={nonce}\n", b64(spk))
}

// Removing a key needs a touch from a key Greenshank knows, bound to that key and this page's
// nonce; the nonce is one use; and the last key can never go.
#[test]
fn a_key_is_removed_only_with_a_bound_touch_and_never_the_last() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&code));
    assert_eq!(st, 200, "the first key registers: {out}");
    assert!(!page_html(&w).contains("rm-ask"), "one key: no Remove button");
    let other = SigningKey::from_slice(&[11u8; 32]).unwrap();
    let stranger = SigningKey::from_slice(&[13u8; 32]).unwrap();
    let (ch, text) = page(&w);
    let (st, out) = second_key(&w, "spare", &CRED2, &other, (&ch, &text), &w.key, &spki_of(&other));
    assert_eq!(st, 200, "the second key registers: {out}");
    let html = page_html(&w);
    assert_eq!(key_count(&html), 2);
    let rows = remove_urls(&html);
    assert_eq!(rows.len(), 2, "a Remove for each key: {html}");
    let (url2, nonce) = rows[1].clone();
    let post = |touch: &str| raw(&w, "POST", &url2, WEB_HDR, touch);
    // (a) A touch bound to the other key's text.
    let (st, out) = post(&approval(&w.key, &CRED1, &remove_text(&spki_of(&w.key), &nonce)));
    assert_eq!(st, 400, "bound to the wrong key: {out}");
    // (b) A stranger's touch, bound right.
    let (st, out) = post(&approval(&stranger, &CRED1, &remove_text(&spki_of(&other), &nonce)));
    assert_eq!(st, 400, "a stranger's touch: {out}");
    // (c) A nonce the server never gave.
    let (st, out) = raw(&w, "POST", &url2.replace(&nonce, "00ff"), WEB_HDR, &approval(&w.key, &CRED1, &remove_text(&spki_of(&other), "00ff")));
    assert_eq!(st, 400, "an unknown nonce: {out}");
    assert_eq!(key_count(&page_html(&w)), 2, "nothing removed yet");
    // (d) The right touch removes it.
    let good = approval(&w.key, &CRED1, &remove_text(&spki_of(&other), &nonce));
    let (st, out) = post(&good);
    assert_eq!(st, 200, "the right touch: {out}");
    // This world has no gated env, so no machine keeps a copy (say where to run it).
    assert!(out.contains("No machine here takes gated deploys") && out.contains("\"cancel\":null"), "names the machines, here none: {out}");
    assert_eq!(key_count(&page_html(&w)), 1, "one key left");
    // (e) The same touch again: the nonce is spent.
    let (st, out) = post(&good);
    assert_eq!(st, 400, "a replay: {out}");
    // (f) One key left: no Remove button.
    assert!(!page_html(&w).contains("rm-ask"), "one key: no Remove button");
}

// The server refuses to remove the last key itself, not only the page: two removals each with
// a good touch and its own fresh nonce, from pages loaded while both keys existed.
#[test]
fn the_server_never_removes_the_last_key() {
    let w = world();
    let code = new_code(&w);
    assert_eq!(first_key(&w, &w.key, &CRED1, Some(&code)).0, 200);
    let other = SigningKey::from_slice(&[11u8; 32]).unwrap();
    let (ch, text) = page(&w);
    assert_eq!(second_key(&w, "spare", &CRED2, &other, (&ch, &text), &w.key, &spki_of(&other)).0, 200);
    let (a, b) = (remove_urls(&page_html(&w)), remove_urls(&page_html(&w)));
    let (st, out) = raw(&w, "POST", &a[1].0, WEB_HDR, &approval(&w.key, &CRED1, &remove_text(&spki_of(&other), &a[1].1)));
    assert_eq!(st, 200, "the spare goes: {out}");
    let (st, out) = raw(&w, "POST", &b[0].0, WEB_HDR, &approval(&w.key, &CRED1, &remove_text(&spki_of(&w.key), &b[0].1)));
    assert_eq!(st, 400, "the last key stays: {out}");
    assert!(out.contains("only passkey"), "{out}");
    assert_eq!(key_count(&page_html(&w)), 1);
}

// The Passkeys page's test says which key signed, or why it was refused, and changes nothing.
#[test]
fn a_passkey_test_names_the_key_or_the_refusal() {
    let w = world();
    let code = new_code(&w);
    let (st, out) = first_key(&w, &w.key, &CRED1, Some(&code));
    assert_eq!(st, 200, "the first key registers: {out}");
    let html = page_html(&w);
    let i = html.find("data-test-url=\"").expect("a test panel") + 15;
    let url = html[i..].split('"').next().unwrap().to_string();
    let nonce = url.split("nonce=").nth(1).unwrap().to_string();
    let text = format!("greenshank-testkey/1\norigin={ORIGIN}\nnonce={nonce}\nThis approves nothing.\n");
    let (st, out) = raw(&w, "POST", &url, WEB_HDR, &approval(&w.key, &CRED1, &text));
    assert_eq!(st, 200, "a good test: {out}");
    assert!(out.contains("works"), "{out}");
    // Again, with the same page: the nonce isn't spent.
    let (st, _) = raw(&w, "POST", &url, WEB_HDR, &approval(&w.key, &CRED1, &text));
    assert_eq!(st, 200, "a second test from the same page");
    // A key Greenshank doesn't know.
    let (st, out) = raw(&w, "POST", &url, WEB_HDR, &approval(&w.key, &CRED2, &text));
    assert_eq!(st, 400);
    assert!(out.contains("doesn't have on its list"), "{out}");
    // The right key over other words: refused, with the reason.
    let (st, out) = raw(&w, "POST", &url, WEB_HDR, &approval(&w.key, &CRED1, &remove_text(&spki_of(&w.key), &nonce)));
    assert_eq!(st, 400);
    assert!(out.contains("was refused") && out.contains("different statement"), "{out}");
    // A nonce the server never gave.
    let (st, out) = raw(&w, "POST", &url.replace(&nonce, "00ff"), WEB_HDR, &approval(&w.key, &CRED1, &text));
    assert_eq!(st, 400, "{out}");
    assert_eq!(key_count(&page_html(&w)), 1, "nothing changed");
}
