//! Randomised tests for the account and tmpfiles checkers (docs/root-kinds.md): 100,000
//! random texts, built field by field, never panic the checkers, and nothing that passes holds
//! anything the rules refuse. The rules are the ones tests/t75_root_kinds.rs sets up:
//! accounts `signin` and `lego`, tmpfiles dirs `/etc/signin` and `/var/lib/lego`, users
//! and groups `root`, `signin` and `lego`, the secret dir `/etc/signin`.

use std::path::PathBuf;

use gshank_receive::rootkinds::{AccountRules, TmpRules, check_accounts, check_tmpfiles};

/// A small xorshift RNG.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x % n as u64) as usize
    }
}

/// 1-3 lines, each built field by field from `fields` (one pool per field, its first value a
/// valid one and picked most often; any field may be left out), joined by random spacing.
fn random_texts(rng: &mut Rng, fields: &[&[&str]], n: usize) -> Vec<String> {
    const SEP: &[&str] = &[" ", "  ", "\t", " \t"];
    (0..n)
        .map(|_| {
            (0..1 + rng.below(3))
                .map(|_| {
                    let mut parts = vec![];
                    for pool in fields {
                        if rng.below(20) > 0 {
                            parts.push(if rng.below(10) < 7 { pool[0] } else { pool[rng.below(pool.len())] });
                        }
                    }
                    parts.iter().map(|p| format!("{p}{}", SEP[rng.below(SEP.len())])).collect::<String>() + "\n"
                })
                .collect()
        })
        .collect()
}

const ACC_FIELDS: &[&[&str]] = &[
    &["u", "g", "m", "r", "u!", "#"],
    &["signin", "lego", "root", "kvm", "%u"],
    &["-", "0", "999", "-:root"],
    &["\"x\"", "\"a b\"", "x", "\"%u\"", "\"\r\"", "\"\0\""],
    &["/nonexistent", "/etc/signin", "/var/lib/lego", "/home/x", "/etc"],
    &["/usr/sbin/nologin", "/bin/sh", "x"],
];

const TMP_FIELDS: &[&[&str]] = &[
    &["d", "z", "f", "D", "L", "w", "d+", "z!"],
    &["/etc/signin", "/etc/signin/*", "/var/lib/lego", "/var/lib/lego/x", "/etc", "/etc/shadow", "/var/lib/lego/../x", "/etc/signin2", "/var/lib/lego/%u"],
    &["0640", "0750", "0600", "4755", "0777", "0752", "640"],
    &["root", "signin", "lego", "kvm", "0"],
    &["root", "signin", "lego", "kvm", "0"],
    &["-", "10d"],
    &["-", "x"],
];

/// Nothing that passes the account check holds anything the rules refuse: read the passing
/// text itself, split lines, skip blank and `#` lines, split on spaces and tabs.
fn passing_accounts_hold_nothing_refused(text: &str) {
    for line in text.lines() {
        if line.trim_matches([' ', '\t']).is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split([' ', '\t']).filter(|f| !f.is_empty()).collect();
        assert!(fields.first() == Some(&"u") || fields.first() == Some(&"g"), "{text:?}: the line {line:?} is not a u or g line");
        assert!(!fields.contains(&"root"), "{text:?}: the line {line:?} names root");
        assert!(!fields.contains(&"kvm"), "{text:?}: the line {line:?} names kvm");
        assert!(!fields.contains(&"/bin/sh"), "{text:?}: the line {line:?} has a login shell");
        assert!(!line.contains(['%', '\r', '\0']), "{text:?}: the line {line:?} holds %, \\r or \\0");
    }
}

/// The two folders a tmpfiles line may touch, by whole parts (`/etc/signin2` is not inside
/// `/etc/signin`).
fn inside_dirs(path: &str) -> bool {
    let effective = path[..path.find(['*', '?']).unwrap_or(path.len())].trim_end_matches('/');
    ["/etc/signin", "/var/lib/lego"].iter().any(|d| effective == *d || effective.strip_prefix(d).is_some_and(|rest| rest.starts_with('/')))
}

/// Nothing that passes the tmpfiles check holds anything the rules refuse: read the passing
/// text itself, split lines, skip blank and `#` lines, split on spaces and tabs.
fn passing_tmpfiles_hold_nothing_refused(text: &str) {
    for line in text.lines() {
        if line.trim_matches([' ', '\t']).is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split([' ', '\t']).filter(|f| !f.is_empty()).collect();
        assert!(fields.len() >= 5, "{text:?}: the line {line:?} has fewer than five fields");
        assert!(matches!(fields[0], "d" | "z" | "f"), "{text:?}: the line {line:?} is not a d, z or f line");
        assert!(inside_dirs(fields[1]), "{text:?}: the line {line:?} leaves the two dirs");
        let mode = u32::from_str_radix(fields[2], 8).expect("a passing line's mode is four octal digits");
        assert!(mode & 0o6000 == 0, "{text:?}: the line {line:?} sets setuid or setgid");
        assert!(mode & 0o002 == 0, "{text:?}: the line {line:?} gives others write");
        assert!(!line.contains(".."), "{text:?}: the line {line:?} holds ..");
        assert!(!line.contains(['%', '\r', '\0']), "{text:?}: the line {line:?} holds %, \\r or \\0");
        assert!(!fields[3..].contains(&"kvm"), "{text:?}: the line {line:?} names kvm as user or group");
    }
}

#[test]
fn randomised_accounts_never_panic_and_never_pass_something_refused() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let accounts = vec!["signin".to_string(), "lego".to_string()];
    let homes = vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")];
    let rules = AccountRules { accounts: &accounts, homes: &homes };
    let mut passed = 0;
    for text in random_texts(&mut rng, ACC_FIELDS, 100_000) {
        if check_accounts(&text, rules).is_ok() {
            passed += 1;
            passing_accounts_hold_nothing_refused(&text);
        }
    }
    assert!(passed > 1000, "only {passed} of 100,000 passed: the properties would test almost nothing");
}

#[test]
fn randomised_tmpfiles_never_panic_and_never_pass_something_refused() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let dirs = vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")];
    let users = vec!["root".to_string(), "signin".to_string(), "lego".to_string()];
    let groups = users.clone();
    let secret = vec![PathBuf::from("/etc/signin")];
    let rules = TmpRules { dirs: &dirs, users: &users, groups: &groups, secret_dirs: &secret };
    let mut passed = 0;
    for text in random_texts(&mut rng, TMP_FIELDS, 100_000) {
        if check_tmpfiles(&text, rules).is_ok() {
            passed += 1;
            passing_tmpfiles_hold_nothing_refused(&text);
        }
    }
    assert!(passed > 1000, "only {passed} of 100,000 passed: the properties would test almost nothing");
}
