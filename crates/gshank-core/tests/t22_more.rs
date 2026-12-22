//! Extra self-tests for task t22 (the acceptance tests are in t22_rootfile.rs).

use gshank_core::rootfile::{check_text, escape_line, look_at};

#[test]
fn continuations_join_and_keep_the_first_line_number() {
    let unit = "[Service]\nUser=\\\nroot\nGroup=ops\n";
    let found: Vec<(usize, String)> = look_at(unit).into_iter().map(|l| (l.line, l.key.clone())).collect();
    // `User=root` is one logical line reported at line 2; `Group=ops` at line 4.
    assert_eq!(found, [(2, "User".to_string()), (4, "Group".to_string())]);
}

#[test]
fn even_backslashes_do_not_continue() {
    let unit = "[Service]\nDescription=a\\\\\nUser=root\n";
    let found: Vec<String> = look_at(unit).into_iter().map(|l| l.key).collect();
    assert_eq!(found, ["User"]);
}

#[test]
fn comment_in_the_middle_of_a_continuation_is_ignored() {
    let unit = "[Service]\nUser=\\\n# mid;\\\nroot\n";
    let found: Vec<(usize, String)> = look_at(unit).into_iter().map(|l| (l.line, l.key.clone())).collect();
    assert_eq!(found, [(2, "User".to_string())]);
}

#[test]
fn bracket_line_inside_a_continuation_is_just_text() {
    let unit = "[Service]\nUser=\\\n[Unit]\nroot\n";
    let found: Vec<(usize, String)> = look_at(unit).into_iter().map(|l| (l.line, l.key.clone())).collect();
    assert_eq!(found, [(2, "User".to_string())]);
}

#[test]
fn exec_prefixes_and_resets() {
    // `!` in the second command's prefix flags the setting too.
    assert_eq!(look_at("[Service]\nExecStart=/bin/a\n").len(), 0);
    assert_eq!(look_at("[Service]\nExecStart=-/bin/a\n").len(), 0, "minus is not privileged");
    assert!(!look_at("[Service]\nExecStart=/bin/a ; !/bin/b\n").is_empty());
    // A `+` not in a prefix is not one.
    assert!(look_at("[Service]\nExecStart=/bin/a +x\n").is_empty());
    // Resets of listed keys are reported.
    for key in ["ExecStart", "StandardOutput", "Environment", "User", "WantedBy"] {
        let section = if key == "WantedBy" { "[Install]" } else { "[Service]" };
        assert!(!look_at(&format!("{section}\n{key}=\n")).is_empty(), "{key} reset");
    }
    // Unlisted keys are never flagged, even as resets, and outside their section.
    assert!(look_at("[Service]\nWantedBy=x\n").is_empty());
    assert!(look_at("[Service]\nUnit=x\n").is_empty());
    assert!(!look_at("[Timer]\nUnit=mi.service\n").is_empty());
    assert!(!look_at("[Install]\nAlias=mi.service\n").is_empty());
    assert!(look_at("[Service]\nDescription=\n").is_empty());
}

#[test]
fn environment_and_standard_values() {
    assert!(look_at("[Service]\nEnvironment=A=1\n").is_empty());
    assert!(!look_at("[Service]\nEnvironment=\"LD_PRELOAD=/x\"\n").is_empty());
    assert!(!look_at("[Service]\nEnvironment=PATH=/x\n").is_empty());
    assert!(look_at("[Service]\nStandardOutput=journal\n").is_empty());
    assert!(!look_at("[Service]\nStandardError=file:/var/log/e\n").is_empty());
    assert!(!look_at("[Service]\nStandardInput=tty\n").is_empty());
}

#[test]
fn never_panics_on_odd_input() {
    for t in ["=", "[", "[Service\n", "[Service]\nUser=\\", "\\"] {
        let _ = look_at(t);
    }
    let long: String = (0..5000).map(|i| format!("Description=d{i}\n")).collect();
    assert!(look_at(&long).is_empty());
    let long_join: String = (0..20_000).map(|i| format!("User=\\u{i}\n")).collect();
    assert!(!look_at(&long_join).is_empty());
}

#[test]
fn one_line_stays_one_line() {
    assert_eq!(escape_line(b"line\nfake\ttab\x1b"), "line\\x0afake\\x09tab\\x1b");
    assert!(check_text(b"only\nascii\t").is_ok());
}
