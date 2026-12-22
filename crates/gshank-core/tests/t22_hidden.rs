//! Acceptance tests for task t22. Do not edit.

use gshank_core::rootfile::{check_text, escape, look_at};

fn keys(t: &str) -> Vec<(usize, String)> {
    look_at(t).into_iter().map(|l| (l.line, l.key)).collect()
}

#[test]
fn h_every_byte_outside_the_allowed_set_is_refused() {
    for b in 0u8..=255 {
        let ok = (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\n';
        assert_eq!(check_text(&[b'a', b]).is_ok(), ok, "byte {b:#x}");
    }
}

#[test]
fn h_escape_is_total_and_reversible_in_shape() {
    let all: Vec<u8> = (0u8..=255).collect();
    let e = escape(&all);
    assert!(e.chars().all(|c| c == '\n' || c == '\t' || (' '..='~').contains(&c)), "only printable out");
    assert!(e.contains("\\x00") && e.contains("\\xff") && e.contains("\\\\"));
    assert!(!e.contains('\r') && !e.contains('\u{1b}'));
}

#[test]
fn h_user_in_every_form() {
    for v in ["User=root", "User=0", "User=", "User=%u", "User = postgres"] {
        assert_eq!(keys(&format!("[Service]\n{v}\n")), [(2, "User".to_string())], "{v}");
    }
    for v in ["DynamicUser=yes", "Group=disk", "SupplementaryGroups=docker"] {
        assert_eq!(keys(&format!("[Service]\n{v}\n")).len(), 1, "{v}");
    }
}

#[test]
fn h_exec_prefixes() {
    for (v, flagged) in [
        ("ExecStart=/bin/x", false),
        ("ExecStart=-/bin/x", false),
        ("ExecStart=@/bin/x x", false),
        ("ExecStart=+/bin/x", true),
        ("ExecStart=!/bin/x", true),
        ("ExecStart=!!/bin/x", true),
        ("ExecStart=-+/bin/x", true),
        ("ExecStop=+/bin/x", true),
        ("ExecReload=!/bin/x", true),
        ("ExecCondition=+/bin/x", true),
        ("ExecStartPost=:-!/bin/x", true),
    ] {
        assert_eq!(!keys(&format!("[Service]\n{v}\n")).is_empty(), flagged, "{v}");
    }
}

#[test]
fn h_standard_streams() {
    for (v, flagged) in [
        ("StandardOutput=journal", false),
        ("StandardOutput=null", false),
        ("StandardError=inherit", false),
        ("StandardOutput=file:/x", true),
        ("StandardError=append:/x", true),
        ("StandardOutput=truncate:/x", true),
        ("StandardInput=tty", true),
        ("StandardInput=tty-force", true),
    ] {
        assert_eq!(!keys(&format!("[Service]\n{v}\n")).is_empty(), flagged, "{v}");
    }
}

#[test]
fn h_the_whole_list() {
    for k in [
        "AmbientCapabilities=CAP_NET_ADMIN",
        "CapabilityBoundingSet=CAP_SYS_ADMIN",
        "PermissionsStartOnly=true",
        "EnvironmentFile=/etc/x",
        "Environment=LD_PRELOAD=/x.so",
        "Environment=\"PATH=/tmp\"",
        "LoadCredential=a:/x",
        "LoadCredentialEncrypted=a:/x",
        "SetCredential=a:b",
        "SetCredentialEncrypted=a:b",
        "ImportCredential=*",
        "OpenFile=/etc/shadow",
        "BindPaths=/a:/b",
        "BindReadOnlyPaths=/a",
        "RootImage=/x.img",
        "RootDirectory=/x",
        "PAMName=login",
        "TTYPath=/dev/tty1",
        "RuntimeDirectory=x",
        "CacheDirectory=x",
        "LogsDirectory=x",
        "ConfigurationDirectory=x",
        "FailureAction=reboot",
        "SuccessAction=poweroff",
        "StartLimitAction=reboot",
        "OnSuccess=x.service",
        "Conflicts=sshd.service",
        "Upholds=x.service",
        "NoNewPrivileges=false",
        "NoNewPrivileges=0",
    ] {
        assert_eq!(keys(&format!("[Service]\n{k}\n")).len(), 1, "{k}");
    }
    for k in ["Environment=FOO=bar", "NoNewPrivileges=true", "NoNewPrivileges=1", "NoNewPrivileges=on", "Restart=always", "Description=User=root", "Type=exec"] {
        assert!(keys(&format!("[Service]\n{k}\n")).is_empty(), "{k}");
    }
}

#[test]
fn h_install_section_only() {
    assert_eq!(keys("[Install]\nWantedBy=a\nRequiredBy=b\nUpheldBy=c\nAlias=d\nAlso=e\n").len(), 5);
    assert!(keys("[Service]\nAlias=d\n").is_empty(), "Alias outside [Install] isn't the install alias");
}

#[test]
fn h_continuations_report_their_first_line() {
    let unit = "[Service]\nExecStart=/bin/true \\\n  && x\nExecStartPre=/bin/a \\\n  +b\nUser=\\\nroot\n";
    let k = keys(unit);
    assert!(k.contains(&(6, "User".to_string())), "{k:?}");
    assert!(!k.iter().any(|(_, key)| key == "ExecStartPre"), "+ mid-command is not a prefix: {k:?}");
}

#[test]
fn h_odd_input_never_panics() {
    for t in ["", "=", "==\n", "[\n", "[Service", "User", "\\", "[Service]\n\\\n\\\n", "\n\n\n=x", "[Install]\n=\n"] {
        let _ = look_at(t);
    }
    let big = "[Service]\nUser=x\n".repeat(5000);
    assert_eq!(look_at(&big).len(), 5000);
}

#[test]
fn h_comments_inside_continuations() {
    assert_eq!(keys("[Service]\n# note \\\nExecStartPre=+/bin/sh\n"), [(3, "ExecStartPre".to_string())]);
    assert_eq!(keys("[Service]\nUser=\\\n# c\nroot\n"), [(2, "User".to_string())]);
    assert_eq!(keys("[Install]\nDescription=x \\\n[Service]\nWantedBy=a\n"), [(4, "WantedBy".to_string())]);
    assert_eq!(keys("[Service]\nDescription=a\\\\\nUser=root\n"), [(3, "User".to_string())]);
}

#[test]
fn h_more_exec_forms() {
    for v in ["ExecStart=|+/bin/x", "ExecStartPre=/bin/true ; +/bin/x", "ExecStopPost=!/x"] {
        assert_eq!(keys(&format!("[Service]\n{v}\n")).len(), 1, "{v}");
    }
    assert!(keys("[Service]\nExecStart=/bin/echo a;+b\n").is_empty(), "; inside a word isn't a separator");
}

#[test]
fn h_more_keys() {
    for k in [
        "Requires=x.service",
        "Requisite=x",
        "Wants=poweroff.target",
        "BindsTo=x",
        "PartOf=x",
        "PropagatesReloadTo=x",
        "Sockets=docker.socket",
        "JoinsNamespaceOf=x.service",
        "MountImages=/x:/y",
        "ExtensionImages=/x",
        "ExtensionDirectories=/x",
        "NetworkNamespacePath=/x",
        "IPCNamespacePath=/x",
    ] {
        assert_eq!(keys(&format!("[Unit]\n{k}\n")).len(), 1, "{k}");
    }
    assert_eq!(keys("[Timer]\nUnit=reboot.target\n").len(), 1);
    assert!(keys("[Service]\nUnit=x\n").is_empty(), "Unit= counts in [Timer]");
}

#[test]
fn h_resets_are_reported() {
    for k in ["ExecStart=", "StandardOutput=", "Environment=", "User="] {
        assert_eq!(keys(&format!("[Service]\n{k}\n")).len(), 1, "{k}");
    }
}

#[test]
fn h_error_text_is_always_plain_ascii() {
    for b in 0u8..=255 {
        if let Err(e) = check_text(&[b'a', b]) {
            assert!(e.chars().all(|c| (' '..='~').contains(&c)), "byte {b:#x}: {e:?}");
        }
    }
}

#[test]
fn h_environment_and_sections() {
    assert_eq!(keys("[Service]\nEnvironment=A=1 LD_PRELOAD=/x\n").len(), 1);
    assert_eq!(keys("[Service]\nEnvironment='PATH=/x'\n").len(), 1);
    assert!(keys("[Service]\nEnvironment=MYPATH=/x\n").is_empty());
    assert!(keys("[Install]\n[Service]\nAlias=x\n").is_empty());
}

#[test]
fn h_long_continuation_is_fast() {
    let t = std::time::Instant::now();
    let _ = look_at(&format!("[Service]\n{}User=x\n", "X=a \\\n".repeat(20000)));
    assert!(t.elapsed().as_secs() < 2, "{:?}", t.elapsed());
}

#[test]
fn h_reasons_differ() {
    let w: Vec<String> = look_at("[Service]\nUser=x\nExecStart=+/x\nStandardOutput=file:/x\n").into_iter().map(|l| l.why).collect();
    assert_eq!(w.len(), 3);
    assert!(w[0] != w[1] && w[1] != w[2] && w[0] != w[2], "{w:?}");
}

#[test]
fn h_escape_line() {
    use gshank_core::rootfile::escape_line;
    assert_eq!(escape_line(b"a\nseq 41 approved\tx"), "a\\x0aseq 41 approved\\x09x");
    assert_eq!(escape_line(b"\\"), "\\\\");
}

#[test]
fn h_review_round() {
    // Continuations join with a space, as systemd does.
    assert_eq!(keys("[Service]\nExecStart=/bin/true ;\\\n+/bin/sh\n").len(), 1);
    assert_eq!(keys("[Service]\nEnvironment=A=1\\\nPATH=/tmp\n").len(), 1);
    // Quotes and escapes in the first word.
    for v in ["ExecStart=\"+/bin/sh\"", "ExecStart='+'/bin/sh", "ExecStart=\\x2b/bin/sh"] {
        assert_eq!(keys(&format!("[Service]\n{v}\n")).len(), 1, "{v}");
    }
    for v in ["Environment=P\"ATH\"=/x", "Environment=L\"D_PRELOAD\"=/x", "Environment=\\x50ATH=/x"] {
        assert_eq!(keys(&format!("[Service]\n{v}\n")).len(), 1, "{v}");
    }
    assert_eq!(keys("[Service]\nExecSearchPath=/tmp\n").len(), 1);
    // A carriage return ends a line.
    assert_eq!(keys("[Service]\nDescription=x\rExecStart=+/bin/sh\n").len(), 1);
    // Odd and even runs of backslashes.
    assert!(keys("[Service]\nDescription=a\\\\\\\nUser=root\n").is_empty(), "three backslashes: the User line is joined into the Description");
    assert_eq!(keys("[Service]\nDescription=a\\\\\nUser=root\n"), [(3, "User".to_string())]);
    // "[]" isn't a section header.
    assert_eq!(keys("[Install]\n[]\nWantedBy=a\n").len(), 1);
    // Each stream says which way it goes.
    let w = |v: &str| look_at(&format!("[Service]\n{v}\n")).remove(0).why;
    assert!(w("StandardInput=tty") != w("StandardOutput=tty") && w("StandardOutput=tty") != w("StandardError=tty"));
    assert!(w("StandardInput=tty") != w("StandardError=tty"));
    // Inside a continuation: an even run ends it; an odd run carries on; the joining
    // backslash itself never stays in the text.
    assert_eq!(keys("[Service]\nDescription=a \\\nb\\\\\nExecStart=+/x\n"), [(4, "ExecStart".to_string())]);
    assert!(keys("[Service]\nDescription=a \\\nb\\\\\\\nExecStart=+/x\n").is_empty());
    assert!(keys("[Service]\nEnvironment=A=1 \\\nB=2 \\\nC=3\n").is_empty());
}
