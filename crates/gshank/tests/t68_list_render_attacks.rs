//! t68: attack tests — hostile text the server relays (repo tag names, env names,
//! `requested_by`, `message`, `error`, `outcome`, `state`) hitting the CLI's list and
//! show commands. Finds gaps; fixes are out of scope.
//!
//! Known design: `client::show` drops control chars **except `\n`** on purpose, and does
//! **not** drop Unicode bidi/line separators. So every `\n` and bidi case below is marked
//! a `gap!`/`errgap!` case, which records what it printed before the fix (client::line).
//!
//! Clean means, for both stdout and stderr: no byte below 0x20 except `\n`, no ESC, none of
//! U+202E/U+2028/U+2029, and no line beginning with a verdict word (PASSED/FAILED/APPROVED)
//! that the CLI itself did not write.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

/// A newline plus a line that looks like a failed build row.
const FAKE_ROW: &str = "\nFAILED  99  evil  failed  000000000000";
/// Clear screen, set window title, carriage return, backspace: all `char::is_control`.
const NOISE: &str = "\u{1b}[2J\u{1b}]0;evil\u{7}\r\u{8}";
/// Right-to-left override plus line/paragraph separators: not control chars, so `show` keeps them.
const BIDI: &str = "\u{202e}x\u{2028}y\u{2029}z";
fn big() -> String {
    "x".repeat(100_000)
}

fn s(v: &str) -> serde_json::Value {
    serde_json::Value::String(v.to_string())
}
fn rows(o: serde_json::Map<String, serde_json::Value>) -> serde_json::Value {
    serde_json::json!([o])
}

/// One row per command; `set` overrides one field with a hostile value.
fn proj(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [("name", "alpha"), ("repo", "git@x:alpha"), ("test_tz", "UTC"), ("release_tags", "v*")] {
        m.insert(k.into(), s(v));
    }
    m.insert(set.0.into(), set.1);
    rows(m)
}
fn envrow(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [("name", "mon1"), ("host", "web1"), ("project", "alpha"), ("needs_same_build", "mon1b"), ("needs_at_least_env", "mon1c")] {
        m.insert(k.into(), s(v));
    }
    m.insert("gated".into(), serde_json::json!(false));
    m.insert("needs_at_least_build".into(), serde_json::json!(7));
    m.insert(set.0.into(), set.1);
    rows(m)
}
fn brow(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [("id", serde_json::json!(1)), ("project", s("alpha")), ("release", s("v1.0.0")), ("state", s("finished")), ("commit", s("abcdef012345"))] {
        m.insert(k.into(), v);
    }
    m.insert("ok".into(), serde_json::json!(true));
    m.insert(set.0.into(), set.1);
    rows(m)
}
fn b7(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [
        ("id", serde_json::json!(7)),
        ("project", s("alpha")),
        ("release", s("v1.0.0")),
        ("state", s("finished")),
        ("artifact", s("alpha-v1.0.0.tar.zst")),
        ("glibc", s("2.36")),
        ("message", s("built ok")),
    ] {
        m.insert(k.into(), v);
    }
    m.insert("ok".into(), serde_json::json!(true));
    m.insert(set.0.into(), set.1);
    serde_json::Value::Object(m)
}
fn drow(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [("id", serde_json::json!(1)), ("env", s("mon1")), ("release", s("v1.0.0")), ("outcome", s("deployed")), ("state", s("finished")), ("requested_by", s("alice"))] {
        m.insert(k.into(), v);
    }
    m.insert(set.0.into(), set.1);
    rows(m)
}
/// The deployment list row with `outcome` null: the row then falls back to printing `state`.
fn drow_state(v: serde_json::Value) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, val) in [("id", serde_json::json!(1)), ("env", s("mon1")), ("release", s("v1.0.0")), ("requested_by", s("alice"))] {
        m.insert(k.into(), val);
    }
    m.insert("outcome".into(), serde_json::Value::Null);
    m.insert("state".into(), v);
    rows(m)
}

fn d7(set: (&str, serde_json::Value)) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in [("id", serde_json::json!(7)), ("env", s("mon1")), ("release", s("v1.0.0")), ("outcome", s("deployed")), ("state", s("finished")), ("message", s("ok"))] {
        m.insert(k.into(), v);
    }
    m.insert(set.0.into(), set.1);
    serde_json::Value::Object(m)
}

/// A deployment 7 with `outcome` null: `print_deployment` then falls back to `state`.
fn d7_state(v: serde_json::Value) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, val) in [("id", serde_json::json!(7)), ("env", s("mon1")), ("release", s("v1.0.0")), ("message", s("ok"))] {
        m.insert(k.into(), val);
    }
    m.insert("outcome".into(), serde_json::Value::Null);
    m.insert("state".into(), v);
    serde_json::Value::Object(m)
}

/// A unix-socket server answering every request: parse the request line, dispatch on its
/// path, read a POST body by Content-Length, answer `f`'s JSON, ignore write errors (the
/// CLI may close first), serve many connections.
fn server(sock: &std::path::Path, f: impl Fn(&str, &str) -> (u16, serde_json::Value) + Send + 'static) {
    let l = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&req);
            let line = text.lines().next().unwrap_or("");
            let path = line.split_whitespace().nth(1).unwrap_or("");
            let want = text.lines().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            let mut body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
            while body.len() < want {
                match c.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
            let (code, v) = f(path, &body);
            let js = v.to_string();
            let _ = write!(c, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{js}", js.len());
        }
    });
}

/// Run one CLI command against a server answering `f`. Returns (exit, stdout, stderr).
fn run(args: &[&str], f: impl Fn(&str, &str) -> (u16, serde_json::Value) + Send + 'static) -> (i32, Vec<u8>, Vec<u8>) {
    let t = tempfile::tempdir().unwrap();
    let sock = t.path().join("cli.sock");
    server(&sock, f);
    let o = Command::new("timeout").arg("60").arg(BIN).args(args).env("GSHANK_SOCKET", &sock).output().unwrap();
    (o.status.code().unwrap_or(-1), o.stdout, o.stderr)
}

/// The clean contract. Text is capped only inside assertion messages, never in the data checked.
fn assert_clean(tag: &str, out: &[u8], err: &[u8]) {
    for (name, b) in [("stdout", out), ("stderr", err)] {
        let t = String::from_utf8_lossy(b);
        for &c in b {
            assert!(c == b'\n' || c >= 0x20, "{tag} {name}: byte 0x{c:02x} printed; text: {}", t.chars().take(2000).collect::<String>());
        }
        for ch in ['\u{202e}', '\u{2028}', '\u{2029}'] {
            assert!(!t.contains(ch), "{tag} {name}: kept U+{:04X}; text: {}", ch as u32, t.chars().take(2000).collect::<String>());
        }
        for line in t.lines() {
            for v in ["PASSED", "FAILED", "APPROVED"] {
                assert!(!line.starts_with(v), "{tag} {name}: line begins with {v}: {}", line.chars().take(2000).collect::<String>());
            }
        }
    }
}

/// Hostile text that `client::show` must drop: one test per command, over its filtered fields.
type Payload = (&'static str, fn() -> serde_json::Value);
const SAFES: &[Payload] = &[
    ("clear-screen", || s(NOISE)),
    ("title", || s("\u{1b}]0;evil\u{7}")),
    ("carriage-return", || s("\r")),
    ("backspace", || s("\u{8}")),
    ("100kB", || s(&big())),
    ("number", || serde_json::json!(42)),
    ("object", || serde_json::json!({ "k": "v" })),
    ("array", || serde_json::json!([42])),
    ("null", || serde_json::Value::Null),
];

macro_rules! safe {
    ($name:ident, $args:expr, $body:ident, [$($f:expr),* $(,)?]) => {
        #[test]
        fn $name() {
            for f in [$($f),*] {
                for (label, mk) in SAFES {
                    let (_c, o, e) = run($args, |_, _| (200, $body((f, mk()))));
                    assert_clean(&format!("{} {} {}", stringify!($name), f, label), &o, &e);
                }
            }
        }
    };
}

macro_rules! gap {
    ($name:ident, $args:expr, $body:expr, $why:literal) => {
        // Was a gap (found by these tests, 15 Oct); `$why` says what it printed.
        #[test]
        fn $name() {
            let (_c, o, e) = run($args, |_, _| (200, $body));
            assert_clean(stringify!($name), &o, &e);
        }
    };
}

macro_rules! errgap {
    ($name:ident, $args:expr, $why:literal) => {
        // Was a gap (found by these tests, 15 Oct); `$why` says what it printed.
        #[test]
        fn $name() {
            let (_c, o, e) = run($args, |_, _| (403, serde_json::json!({ "error": FAKE_ROW })));
            assert_clean(stringify!($name), &o, &e);
        }
    };
}

// --- controls: one benign row per command proves the answer is actually read -------------

#[test]
fn project_control() {
    let (_c, o, _e) = run(&["project"], |_, _| (200, proj(("name", s("alpha")))));
    assert!(String::from_utf8_lossy(&o).contains("git@x:alpha"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}
#[test]
fn env_control() {
    let (_c, o, _e) = run(&["env"], |_, _| (200, envrow(("name", s("mon1")))));
    assert!(String::from_utf8_lossy(&o).contains("web1"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}
#[test]
fn build_list_control() {
    let (_c, o, _e) = run(&["build"], |_, _| (200, brow(("id", serde_json::json!(1)))));
    assert!(String::from_utf8_lossy(&o).contains("abcdef012345"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}
#[test]
fn build7_control() {
    let (_c, o, _e) = run(&["build", "7"], |_, _| (200, b7(("id", serde_json::json!(7)))));
    assert!(String::from_utf8_lossy(&o).contains("alpha-v1.0.0.tar.zst"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}
#[test]
fn deployment_list_control() {
    let (_c, o, _e) = run(&["deployment"], |_, _| (200, drow(("id", serde_json::json!(1)))));
    assert!(String::from_utf8_lossy(&o).contains("alice"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}
#[test]
fn deployment7_control() {
    let (_c, o, _e) = run(&["deployment", "7"], |_, _| (200, d7(("id", serde_json::json!(7)))));
    assert!(String::from_utf8_lossy(&o).contains("deployment 7"), "row missing: {}", String::from_utf8_lossy(&o).chars().take(2000).collect::<String>());
}

// --- safe: `client::show` fields drop escapes, CR, BS, and tolerate wrong types -----------
// (test_tz, build state, deployment outcome/state print raw: covered by the gap tests below.)

safe!(project_safe, &["project"], proj, ["name", "repo"]);
safe!(env_safe, &["env"], envrow, ["name", "host", "project", "needs_same_build", "needs_at_least_env", "needs_at_least_build"]);
safe!(build_list_safe, &["build"], brow, ["project", "release", "commit"]);
safe!(deployment_list_safe, &["deployment"], drow, ["env", "release", "outcome", "requested_by"]);

/// The list's state fallback (outcome null) also goes through show: escapes and CR/BS dropped.
#[test]
fn deployment_list_state_safe() {
    for (label, mk) in SAFES {
        let (_c, o, e) = run(&["deployment"], |_, _| (200, drow_state(mk())));
        assert_clean(&format!("deployment_list_state {label}"), &o, &e);
    }
}

#[test]
fn build7_safe() {
    for f in ["project", "release", "artifact", "glibc", "migrations", "message"] {
        for (label, mk) in SAFES {
            let (_c, o, e) = run(&["build", "7"], |_, _| (200, b7((f, mk()))));
            assert_clean(&format!("build7 {f} {label}"), &o, &e);
        }
    }
}
#[test]
fn deployment7_safe() {
    for f in ["release", "env", "message"] {
        for (label, mk) in SAFES {
            let (_c, o, e) = run(&["deployment", "7"], |_, _| (200, d7((f, mk()))));
            assert_clean(&format!("deployment7 {f} {label}"), &o, &e);
        }
    }
}

/// The build log and release notes are fenced: even a newline the filter keeps lands on a
/// `| `-prefixed line inside the fence, so it cannot start a fake verdict line.
fn check_fence(tag: &str, o: &[u8], e: &[u8]) {
    assert_clean(tag, o, e);
    let t = String::from_utf8_lossy(o);
    let lines: Vec<&str> = t.lines().collect();
    let Some(start) = lines.iter().position(|l| l.starts_with("<<<UNTRUSTED")) else {
        panic!("{tag}: no fence in output: {}", t.chars().take(2000).collect::<String>());
    };
    for l in lines.iter().skip(start + 1) {
        if l.starts_with(">>>END") {
            break;
        }
        assert!(l.starts_with("| "), "{tag}: unprefixed line inside fence: {}", l.chars().take(2000).collect::<String>());
    }
}

#[test]
fn build7_fences_hold_newlines() {
    for f in ["migrations", "message", "notes"] {
        let body = move || b7(if f == "notes" { ("notes", serde_json::json!([FAKE_ROW])) } else { (f, s(FAKE_ROW)) });
        let (_c, o, e) = run(&["build", "7"], move |_, _| (200, body()));
        check_fence(&format!("build7 fence {f}"), &o, &e);
    }
}

/// A refused answer's `error` goes through `client::show`: escapes and CR/BS dropped.
#[test]
fn error_noise_filtered() {
    for args in [&["project"][..], &["env"][..], &["build"][..], &["build", "7"][..], &["deployment"][..], &["deployment", "7"][..]] {
        let (_c, _o, e) = run(args, |_, _| (403, serde_json::json!({ "error": NOISE })));
        assert_clean(&format!("error {args:?}"), &[], &e);
    }
}

// --- gaps: newlines (kept on purpose) and bidi/line separators (never dropped) ------------

// project: name/repo/release_tags through show; test_tz printed raw, unfiltered.
gap!(project_name_nl, &["project"], proj(("name", s(FAKE_ROW))), "gap: project name newline printed a fake FAILED row line");
gap!(project_repo_nl, &["project"], proj(("repo", s(FAKE_ROW))), "gap: project repo newline printed a fake FAILED row line");
gap!(project_release_tags_nl, &["project"], proj(("release_tags", s(FAKE_ROW))), "gap: project release_tags newline printed a fake FAILED row line");
gap!(project_release_tags_noise, &["project"], proj(("release_tags", s(NOISE))), "gap: project release_tags printed ESC/CR/BS raw (no client::show)");
gap!(project_release_tags_bidi, &["project"], proj(("release_tags", s(BIDI))), "gap: project release_tags kept U+202E/U+2028/U+2029 (no client::show)");
gap!(project_name_bidi, &["project"], proj(("name", s(BIDI))), "gap: project name (and every client::show field) kept U+202E/U+2028/U+2029");
gap!(project_test_tz_nl, &["project"], proj(("test_tz", s(FAKE_ROW))), "gap: project test_tz newline printed a fake FAILED row line");
gap!(project_test_tz_noise, &["project"], proj(("test_tz", s(NOISE))), "gap: project test_tz printed ESC/CR/BS raw (no client::show)");
gap!(project_test_tz_bidi, &["project"], proj(("test_tz", s(BIDI))), "gap: project test_tz kept U+202E/U+2028/U+2029 (no client::show)");

// env: every string field goes through show.
gap!(env_name_nl, &["env"], envrow(("name", s(FAKE_ROW))), "gap: env name newline printed a fake FAILED row line");
gap!(env_host_nl, &["env"], envrow(("host", s(FAKE_ROW))), "gap: env host newline printed a fake FAILED row line");
gap!(env_project_nl, &["env"], envrow(("project", s(FAKE_ROW))), "gap: env project newline printed a fake FAILED row line");
gap!(env_needs_same_build_nl, &["env"], envrow(("needs_same_build", s(FAKE_ROW))), "gap: env needs_same_build newline printed a fake FAILED row line");
gap!(env_needs_at_least_env_nl, &["env"], envrow(("needs_at_least_env", s(FAKE_ROW))), "gap: env needs_at_least_env newline printed a fake FAILED row line");
gap!(env_needs_at_least_build_nl, &["env"], envrow(("needs_at_least_build", s(FAKE_ROW))), "gap: env needs_at_least_build newline printed a fake FAILED row line");
gap!(env_name_bidi, &["env"], envrow(("name", s(BIDI))), "gap: env name (and every client::show field) kept U+202E/U+2028/U+2029");

// build list: state printed raw (the verdict column); the rest through show.
gap!(build_project_nl, &["build"], brow(("project", s(FAKE_ROW))), "gap: build list project newline printed a fake FAILED row line");
gap!(build_release_nl, &["build"], brow(("release", s(FAKE_ROW))), "gap: build list release newline printed a fake FAILED row line");
gap!(build_commit_nl, &["build"], brow(("commit", s(FAKE_ROW))), "gap: build list commit newline printed a fake FAILED row line");
gap!(build_project_bidi, &["build"], brow(("project", s(BIDI))), "gap: build list project (and every client::show field) kept U+202E/U+2028/U+2029");
gap!(build_state_nl, &["build"], brow(("state", s(FAKE_ROW))), "gap: build list state newline printed a fake FAILED row line");
gap!(build_state_noise, &["build"], brow(("state", s(NOISE))), "gap: build list state printed ESC/CR/BS raw (no client::show)");
gap!(build_state_bidi, &["build"], brow(("state", s(BIDI))), "gap: build list state kept U+202E/U+2028/U+2029 (no client::show)");

// build 7: header fields through show (log and notes are fenced: see build7_fences_hold_newlines).
gap!(build7_project_nl, &["build", "7"], b7(("project", s(FAKE_ROW))), "gap: build 7 project newline printed a fake FAILED row line");
gap!(build7_release_nl, &["build", "7"], b7(("release", s(FAKE_ROW))), "gap: build 7 release newline printed a fake FAILED row line");
gap!(build7_artifact_nl, &["build", "7"], b7(("artifact", s(FAKE_ROW))), "gap: build 7 artifact newline printed a fake FAILED row line");
gap!(build7_glibc_nl, &["build", "7"], b7(("glibc", s(FAKE_ROW))), "gap: build 7 glibc newline printed a fake FAILED row line");
gap!(build7_project_bidi, &["build", "7"], b7(("project", s(BIDI))), "gap: build 7 project (and every client::show field) kept U+202E/U+2028/U+2029");

// deployment list: every string field through show.
gap!(deployment_env_nl, &["deployment"], drow(("env", s(FAKE_ROW))), "gap: deployment list env newline printed a fake FAILED row line");
gap!(deployment_release_nl, &["deployment"], drow(("release", s(FAKE_ROW))), "gap: deployment list release newline printed a fake FAILED row line");
gap!(deployment_outcome_nl, &["deployment"], drow(("outcome", s(FAKE_ROW))), "gap: deployment list outcome newline printed a fake FAILED row line");
gap!(deployment_state_nl, &["deployment"], drow_state(s(FAKE_ROW)), "gap: deployment list state (outcome null) newline printed a fake FAILED row line");
gap!(deployment_requested_by_nl, &["deployment"], drow(("requested_by", s(FAKE_ROW))), "gap: deployment list requested_by newline printed a fake FAILED row line");
gap!(deployment_env_bidi, &["deployment"], drow(("env", s(BIDI))), "gap: deployment list env (and every client::show field) kept U+202E/U+2028/U+2029");

// deployment 7: outcome/state uppercased and printed raw; release/env/message through show.
gap!(deployment7_release_nl, &["deployment", "7"], d7(("release", s(FAKE_ROW))), "gap: deployment 7 release newline printed a fake FAILED row line");
gap!(deployment7_env_nl, &["deployment", "7"], d7(("env", s(FAKE_ROW))), "gap: deployment 7 env newline printed a fake FAILED row line");
gap!(deployment7_message_nl, &["deployment", "7"], d7(("message", s(FAKE_ROW))), "gap: deployment 7 message newline printed a fake FAILED row line");
gap!(deployment7_release_bidi, &["deployment", "7"], d7(("release", s(BIDI))), "gap: deployment 7 release (and every client::show field) kept U+202E/U+2028/U+2029");
gap!(deployment7_outcome_nl, &["deployment", "7"], d7(("outcome", s(FAKE_ROW))), "gap: deployment 7 outcome newline printed a fake FAILED verdict line");
gap!(deployment7_outcome_noise, &["deployment", "7"], d7(("outcome", s(NOISE))), "gap: deployment 7 outcome printed ESC/CR/BS raw (no client::show)");
gap!(deployment7_outcome_bidi, &["deployment", "7"], d7(("outcome", s(BIDI))), "gap: deployment 7 outcome kept U+202E/U+2028/U+2029 (no client::show)");
gap!(deployment7_state_nl, &["deployment", "7"], d7_state(s(FAKE_ROW)), "gap: deployment 7 state (outcome null) newline printed a fake FAILED verdict line");
gap!(deployment7_state_noise, &["deployment", "7"], d7_state(s(NOISE)), "gap: deployment 7 state (outcome null) printed ESC/CR/BS raw (no client::show)");
gap!(deployment7_state_bidi, &["deployment", "7"], d7_state(s(BIDI)), "gap: deployment 7 state (outcome null) kept U+202E/U+2028/U+2029 (no client::show)");

// the refusal path's error field goes through show: a newline still opens a fake line.
errgap!(error_project_nl, &["project"], "gap: project refusal error newline printed a fake FAILED row line");
errgap!(error_env_nl, &["env"], "gap: env refusal error newline printed a fake FAILED row line");
errgap!(error_build_nl, &["build"], "gap: build refusal error newline printed a fake FAILED row line");
errgap!(error_build7_nl, &["build", "7"], "gap: build 7 refusal error newline printed a fake FAILED row line");
errgap!(error_deployment_nl, &["deployment"], "gap: deployment refusal error newline printed a fake FAILED row line");
errgap!(error_deployment7_nl, &["deployment", "7"], "gap: deployment 7 refusal error newline printed a fake FAILED row line");
