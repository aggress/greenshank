//! Held-out tests for the account and tmpfiles checks kept from whoever writes the code:
//! hostile shapes the visible tests don't list, and randomised inputs whose every
//! accepted line must still obey the rules.

use std::path::{Path, PathBuf};

use gshank_receive::rootkinds::{AccountLine, AccountRules, TmpKind, TmpRules, check_accounts, check_tmpfiles};

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn tmp(text: &str) -> Result<Vec<gshank_receive::rootkinds::TmpLine>, String> {
    let d = vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")];
    let u = s(&["root", "signin", "lego"]);
    let sec = vec![PathBuf::from("/etc/signin")];
    check_tmpfiles(text, TmpRules { dirs: &d, users: &u, groups: &u, secret_dirs: &sec }).map_err(|e| e.0)
}

fn acc(text: &str) -> Result<Vec<AccountLine>, String> {
    let a = s(&["signin", "lego"]);
    let h = vec![PathBuf::from("/var/lib/lego")];
    check_accounts(text, AccountRules { accounts: &a, homes: &h }).map_err(|e| e.0)
}

#[test]
fn more_hostile_tmpfiles_lines() {
    for line in [
        "d /var/lib/lego 0750 lego lego -\x00",
        "d /var/lib/lego\x00/x 0750 lego lego -",
        "d /var/lib/lego/\u{2215}x 0750 lego lego -",
        "d /var/lib/lego/x\r 0750 lego lego -",
        "d /var/lib/lego 0750 lego lego - \"-\"",
        "d /var/lib/lego 0o750 lego lego -",
        "d /var/lib/lego +0750 lego lego -",
        "d /var/lib/lego 00750 lego lego -",
        "d /var/lib/lego 0750 lego: lego -",
        "d /var/lib/lego 0750 lego lego: -",
        "d /var/lib/lego 0750 lego lego ~10d",
        "d /var/lib/lego 0750 lego lego -10",
        "d /var/lib/lego/.. 0750 lego lego -",
        "d /var/lib/lego/... 0750 lego lego -",
        "z /var/lib/lego/** 0640 lego lego -",
        "d /var/lib/lego +750 lego lego -",
        "d /var/lib/lego/a\u{e9} 0750 lego lego -",
        "z /var/lib/lego/*/x 0640 lego lego -",
        "d /var/lib/lego/$HOME 0750 lego lego -",
        "d /var/lib/lego/'x' 0750 lego lego -",
        "d /var/lib/legoX 0750 lego lego -",
        "d /var/lib 0750 lego lego -",
        "d / 0750 lego lego -",
        "d /var/lib/lego 0757 lego lego -",
        "d /var/lib/lego 0753 lego lego -",
        "d /var/lib/lego 7777 lego lego -",
        "d /etc/signin/sub 0755 root signin -",
        "f /etc/signin 0640 root signin -",
        "z /etc/signin 0705 root signin -",
        " - /var/lib/lego 0750 lego lego -",
    ] {
        assert!(tmp(&format!("{line}\n")).is_err(), "{line:?} passed");
    }
}

#[test]
fn more_hostile_account_lines() {
    for line in [
        "u signin - \"x\" /nonexistent\x00",
        "u signin\x00 - \"x\" /nonexistent",
        "u Signin - \"x\" /nonexistent",
        "u 1signin - \"x\" /nonexistent",
        "u signin - 'x' /nonexistent",
        "u signin - \"x\" /nonexistent/",
        "u signin - \"x\" /var/lib/lego/",
        "u signin - \"x\" /var/lib/lego/../../root",
        "u signin - \"x\" /var/lib/legoX",
        "u signin - \"x\"/nonexistent",
        "u signin - \"x\" /nonexistent /usr/sbin/nologin2",
        "u signin - \"x\" /nonexistent /sbin/nologin",
        "u signin - \"x\" \"/nonexistent\"",
        "u signin -- \"x\" /nonexistent",
        "u signin - \"x\u{7f}\" /nonexistent",
        "u signin - \"x\ty\" /nonexistent",
        "g signin -:root",
        "g signin",
        "g %g -",
        "u signin - \"x\" /nonexistent # trailing comment",
    ] {
        assert!(acc(&format!("{line}\n")).is_err(), "{line:?} passed");
    }
}

/// A tiny seeded generator, so a failure prints the seed and repeats.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[(self.next() % v.len() as u64) as usize]
    }
}

const PIECES: &[&str] = &[
    "d",
    "z",
    "f",
    "D",
    "u",
    "g",
    "m",
    "-",
    " ",
    "\t",
    "/",
    "//",
    "/etc/signin",
    "/var/lib/lego",
    "/etc",
    "..",
    ".",
    "*",
    "?",
    "x",
    "%u",
    "\\",
    "\"",
    "'",
    "0750",
    "0640",
    "4755",
    "0777",
    "~",
    ":",
    "root",
    "lego",
    "signin",
    "sudo",
    "0",
    "\n",
    "#",
    "/nonexistent",
    "/usr/sbin/nologin",
    "!",
    "+",
    "=",
    "[",
    "{",
];

/// Whatever random text passes, each accepted line obeys every rule: inside a listed folder by
/// whole parts, no `..`, a safe mode, a listed owner, and secret folders untouched by `f`.
#[test]
fn randomised_tmpfiles_text_never_passes_a_bad_line() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let dirs = [Path::new("/etc/signin"), Path::new("/var/lib/lego")];
    for i in 0..200_000 {
        let n = 1 + r.next() % 12;
        let text: String = (0..n).map(|_| r.pick(PIECES)).collect();
        let Ok(lines) = tmp(&text) else { continue };
        for l in lines {
            let path = Path::new(&l.path);
            let folder = if l.path.rsplit('/').next().is_some_and(|last| last.contains(['*', '?'])) { path.parent().unwrap() } else { path };
            assert!(dirs.iter().any(|d| folder.starts_with(d)), "#{i} {text:?}: {} outside", l.path);
            assert!(!l.path.split('/').any(|c| c == ".." || c == "."), "#{i} {text:?}");
            assert!(!l.path.contains(['%', '\\', '"', '\'', '[', ']', '{', '}']) && !l.path.contains("//"), "#{i} {text:?}");
            assert_eq!(l.mode & 0o7002, 0, "#{i} {text:?}: mode {:o}", l.mode);
            assert!(["root", "signin", "lego"].contains(&l.user.as_str()) && ["root", "signin", "lego"].contains(&l.group.as_str()), "#{i} {text:?}");
            if folder.starts_with("/etc/signin") {
                assert!(l.kind != TmpKind::File && l.mode & 0o007 == 0, "#{i} {text:?}: secret folder");
            }
        }
    }
}

#[test]
fn randomised_account_text_never_passes_a_bad_line() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    for i in 0..200_000 {
        let n = 1 + r.next() % 14;
        let text: String = (0..n).map(|_| r.pick(PIECES)).collect();
        let Ok(lines) = acc(&text) else { continue };
        for l in lines {
            match l {
                AccountLine::User { name, comment, home } => {
                    assert!(["signin", "lego"].contains(&name.as_str()), "#{i} {text:?}");
                    assert!(home == Path::new("/nonexistent") || home == Path::new("/var/lib/lego"), "#{i} {text:?}: {home:?}");
                    assert!(!comment.is_empty() && !comment.contains(['"', '\\', '%']), "#{i} {text:?}");
                }
                AccountLine::Group { name } => assert!(["signin", "lego"].contains(&name.as_str()), "#{i} {text:?}"),
            }
        }
    }
}

/// systemd ends a line at a lone CR or a NUL too: a "comment" hiding a second line.
#[test]
fn control_bytes_anywhere_refuse_the_whole_file() {
    for text in [
        "# c\rf+ /etc/x 0644 root root - y\nd /var/lib/lego 0750 lego lego -\n",
        "# c\0f+ /etc/x 0644 root root - y\nd /var/lib/lego 0750 lego lego -\n",
        "\rd /var/lib/lego 0750 lego lego -\n",
        "d /var/lib/lego 0750 lego lego -\r\n",
        "d /var/lib/lego 0750 lego lego -\n\x0b\n",
        "# \x7f\nd /var/lib/lego 0750 lego lego -\n",
    ] {
        assert!(tmp(text).is_err(), "{text:?} passed");
    }
    for text in ["# c\rm signin sudo\nu signin - \"x\" /nonexistent\n", "# c\0g evil -\nu signin - \"x\" /nonexistent\n", "u signin - \"x\" /nonexistent\r\n"] {
        assert!(acc(text).is_err(), "{text:?} passed");
    }
    // Non-ASCII is fine in a comment line (real nginx files have em-dashes there).
    assert!(tmp("# folder \u{2014} note\nd /var/lib/lego 0750 lego lego -\n").is_ok());
}

#[test]
fn users_and_groups_are_checked_against_their_own_lists() {
    let d = vec![PathBuf::from("/var/lib/lego")];
    let (u, g) = (s(&["root", "lego"]), s(&["root", "lego", "signin"]));
    let r = TmpRules { dirs: &d, users: &u, groups: &g, secret_dirs: &[] };
    assert!(check_tmpfiles("d /var/lib/lego 0750 signin lego -\n", r).is_err(), "a group-only name as user");
    assert!(check_tmpfiles("d /var/lib/lego 0750 lego signin -\n", r).is_ok());
    let (u, g) = (s(&["root", "lego", "signin"]), s(&["root", "lego"]));
    let r = TmpRules { dirs: &d, users: &u, groups: &g, secret_dirs: &[] };
    assert!(check_tmpfiles("d /var/lib/lego 0750 lego signin -\n", r).is_err(), "a user-only name as group");
}

#[test]
fn account_name_format_duplicates_and_limits() {
    let a = s(&["Signin", "1x", "lego", "signin"]);
    let r = AccountRules { accounts: &a, homes: &[] };
    assert!(check_accounts("u Signin - \"x\" /nonexistent\n", r).is_err());
    assert!(check_accounts("g 1x -\n", r).is_err());
    assert!(check_accounts("g lego -\ng lego -\n", r).is_err());
    assert!(check_accounts("g signin -\nu signin - \"x\" /nonexistent\n", r).is_err());
    assert!(check_accounts("u signin - \"a: b\" /nonexistent\n", r).is_err(), "a colon in the comment");
    let long = "a".repeat(32);
    let a2 = vec![long.clone()];
    assert!(check_accounts(&format!("g {long} -\n"), AccountRules { accounts: &a2, homes: &[] }).is_err(), "32 characters");
    assert!(check_accounts(&format!("u signin - \"x\"{}/nonexistent\n", " ".repeat(500)), r).is_err(), "over 512 bytes");
    let names: Vec<String> = (0..65).map(|i| format!("g{i}")).collect();
    let text: String = names.iter().map(|n| format!("g {n} -\n")).collect();
    assert!(check_accounts(&text, AccountRules { accounts: &names, homes: &[] }).is_err(), "65 lines");
}

/// Code review round 1 (16 Oct).
#[test]
fn review_round_1_cases() {
    let d = vec![PathBuf::from("/var/lib/app"), PathBuf::from("/var/lib/app/keys")];
    let u = s(&["agent", "root"]);
    let sec = vec![PathBuf::from("/var/lib/app/keys")];
    let r = TmpRules { dirs: &d, users: &u, groups: &u, secret_dirs: &sec };
    assert!(check_tmpfiles("z /var/lib/app/* 0755 agent agent -\n", r).is_err(), "a glob in the parent reaches the secret folder");
    assert!(check_tmpfiles("z /var/lib/app/* 0750 agent agent -\n", r).is_ok(), "giving others nothing is fine");
    assert!(tmp("\u{a0}\nd /var/lib/lego 0750 lego lego -\n").is_err(), "a line of Unicode space");
    assert!(acc("\u{2028}\nu signin - \"x\" /nonexistent\n").is_err(), "a line of Unicode space");
    assert!(tmp("d /var/lib/lego/x* 0750 lego lego -\n").is_err(), "a glob in a d line");
    assert!(tmp("f /var/lib/lego/y? 0640 lego lego -\n").is_err(), "a glob in an f line");
}
