//! Acceptance tests for task t22. Do not edit.

use gshank_core::rootfile::{check_text, escape, look_at, short_code};

#[test]
fn text_rules() {
    assert!(check_text(b"[Service]\nUser=mi\n\tExecStart=/x\n").is_ok());
    assert!(check_text(b"").is_err(), "empty");
    let e = check_text(b"ok\x1b[2Kbad").unwrap_err();
    assert!(e.contains('2') && !e.contains('\x1b'), "names the offset, never the byte: {e}");
    assert!(check_text(b"caf\xc3\xa9").is_err(), "not ASCII");
    assert!(check_text(b"a\rb").is_err(), "carriage return");
    assert!(check_text(&vec![b'a'; 64 * 1024]).is_ok());
    assert!(check_text(&vec![b'a'; 64 * 1024 + 1]).is_err());
}

#[test]
fn escaping() {
    assert_eq!(escape(b"plain text\n\tok"), "plain text\n\tok");
    assert_eq!(escape(b"\x1b[1A"), "\\x1b[1A");
    assert_eq!(escape(b"a\\x41"), "a\\\\x41", "a real backslash can't fake an escape");
    assert_eq!(escape("é".as_bytes()), "\\xc3\\xa9");
    assert_eq!(escape(b"\r\x7f\x00"), "\\x0d\\x7f\\x00");
}

#[test]
fn short_codes() {
    let h = "9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
    assert_eq!(short_code(h), Some("9f2c41d7"));
    assert_eq!(short_code(&h[..63]), None);
    assert_eq!(short_code(&h.to_uppercase()), None);
    assert_eq!(short_code(&format!("{}g", &h[..63])), None);
}

#[test]
fn look_at_finds_the_main_settings() {
    let unit = "[Unit]\nDescription=mi\nOnFailure=notify.service\n\n[Service]\nUser=mi\nNoNewPrivileges=yes\nExecStart=/srv/mi/current/bin/mi\nExecStartPre=+/bin/chown mi /x\nStandardOutput=append:/var/log/mi.log\nStateDirectory=mi\n\n[Install]\nWantedBy=multi-user.target\n";
    let found: Vec<(usize, String)> = look_at(unit).into_iter().map(|l| (l.line, l.key)).collect();
    assert_eq!(
        found,
        [(3, "OnFailure"), (6, "User"), (9, "ExecStartPre"), (10, "StandardOutput"), (11, "StateDirectory"), (14, "WantedBy")].map(|(n, k)| (n, k.to_string())).to_vec()
    );
    assert!(look_at(unit).iter().all(|l| !l.why.is_empty()));
}

#[test]
fn look_at_reads_lines_the_way_systemd_does() {
    let unit = "[Service]\n  User = root  \n# User=root\n; NoNewPrivileges=no\nNoNewPrivileges = no\n";
    let keys: Vec<(usize, String)> = look_at(unit).into_iter().map(|l| (l.line, l.key)).collect();
    assert_eq!(keys, [(2, "User".to_string()), (5, "NoNewPrivileges".to_string())]);
    assert!(look_at("[Service]\nNoNewPrivileges=yes\n").is_empty());
}
