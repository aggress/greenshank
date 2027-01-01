//! A poll the server refuses (for example while a release is in flight) must name the
//! command to come back to, on the one refusal line:
//! `gshank release: refused: <reason> (build 7: see gshank build 7)`.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;

const REASON: &str = "a release is in flight";

fn poll_server(sock: &std::path::Path) {
    let l = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            // Read the whole request before answering: the headers, then the POST's
            // body, exactly as long as its Content-Length says.
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
                // Once the headers are in, the body is exactly Content-Length bytes.
                let Some(hd) = req.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else { continue };
                let head = String::from_utf8_lossy(&req[..hd]).to_string();
                let need = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).and_then(|n| n.trim().parse().ok()).unwrap_or(0) + hd;
                if req.len() >= need {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&req).to_string();
            let (code, body) = if req.starts_with("POST /v1/builds") {
                (202, r#"{"id":7}"#.to_string())
            } else if req.starts_with("POST /v1/deployments") {
                (202, r#"{"id":9}"#.to_string())
            } else {
                (403, format!("{{\"error\":\"{REASON}\"}}"))
            };
            let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
}

fn run(args: &[&str], sock: &std::path::Path) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_gshank")).args(args).env("GSHANK_SOCKET", sock).output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

#[test]
fn a_refused_poll_names_the_command_to_come_back_to() {
    let t = tempfile::tempdir().unwrap();
    let sock = t.path().join("cli.sock");
    poll_server(&sock);

    let (code, out, err) = run(&["release", "gshank", "--commit", "0123456789abcdef0123456789abcdef01234567", "--release", "v39", "--wait"], &sock);
    assert_eq!(code, 2, "stdout: {out} stderr: {err}");
    let refused: Vec<_> = err.lines().filter(|l| l.contains("refused")).collect();
    assert_eq!(refused.len(), 1, "expected exactly one refused line, got: {err}");
    assert!(refused[0].contains(REASON), "{}", refused[0]);
    assert!(refused[0].contains("build 7: see gshank build 7"), "{}", refused[0]);
    assert!(!err.contains("gshank deployment"), "{err}");

    let (code, out, err) = run(&["deploy", "staging", "--build", "7", "--why", "Fixes the login page"], &sock);
    assert_eq!(code, 2, "stdout: {out} stderr: {err}");
    let refused: Vec<_> = err.lines().filter(|l| l.contains("refused")).collect();
    assert_eq!(refused.len(), 1, "expected exactly one refused line, got: {err}");
    assert!(refused[0].contains(REASON), "{}", refused[0]);
    assert!(refused[0].contains("deployment 9: see gshank deployment 9"), "{}", refused[0]);
    assert!(!err.contains("gshank build"), "{err}");
}

// The sentence is required, and a blank one is refused before anything is asked.
#[test]
fn deploy_and_a_root_step_ask_need_a_sentence() {
    let t = tempfile::tempdir().unwrap();
    let sock = t.path().join("none.sock");
    let c = "0123456789abcdef0123456789abcdef01234567";
    for args in [
        vec!["deploy", "staging", "--build", "7"],
        vec!["deploy", "staging", "--build", "7", "--why", "  "],
        vec!["root-step", "--project", "p", "--host", "h", "--commit", c, "--script", "s.sh"],
        vec!["root-step", "--project", "p", "--host", "h", "--commit", c, "--script", "s.sh", "--why", ""],
    ] {
        let (code, out, err) = run(&args, &sock);
        assert_eq!(code, 64, "{args:?}: stdout {out} stderr {err}");
        assert!(err.contains("--why"), "{args:?}: {err}");
    }
}
