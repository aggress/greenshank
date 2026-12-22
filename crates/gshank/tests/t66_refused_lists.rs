//! A list the server refuses (for example "alice is not a Greenshank user") must say so and
//! exit non-zero, never print nothing and exit 0 as if the list were empty. Found by the
//! install sheet's review on 15 Oct: `gshank deployment` was the sheet's "server works" check.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;

fn refusing_server(sock: &std::path::Path) {
    let l = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            // Read the whole request (headers end the GET) before answering.
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let body = r#"{"error":"alice is not a Greenshank user (see server.toml)"}"#;
            let _ = write!(s, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
}

#[test]
fn every_list_command_refuses_loudly_when_the_server_refuses() {
    let t = tempfile::tempdir().unwrap();
    let sock = t.path().join("cli.sock");
    refusing_server(&sock);
    for args in [&["project"][..], &["env"], &["build"], &["build", "7"], &["deployment"], &["deployment", "7"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_gshank")).args(args).env("GSHANK_SOCKET", &sock).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "gshank {args:?} exited 0 on a 403; stdout: {}", String::from_utf8_lossy(&o.stdout));
        assert!(err.contains("not a Greenshank user"), "gshank {args:?} gave no reason: {err}");
    }
}
