//! Root file kinds, step 1: the account and tmpfiles checks. A sign-in proxy's files
//! (tests/fixtures/auth/) pass with the settings its owner would use; every shape the three challenger rounds named is refused.

use std::path::PathBuf;

use gshank_receive::rootkinds::{AccountLine, AccountRules, TmpKind, TmpRules, check_accounts, check_tmpfiles};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/auth").join(name)).unwrap()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn p(v: &[&str]) -> Vec<PathBuf> {
    v.iter().map(PathBuf::from).collect()
}

// --- accounts -----------------------------------------------------------------------------

fn acc_ok(text: &str) -> Vec<AccountLine> {
    let (a, h) = (s(&["signin", "lego"]), p(&["/etc/signin", "/var/lib/lego"]));
    check_accounts(text, AccountRules { accounts: &a, homes: &h }).unwrap_or_else(|e| panic!("{text:?}: {}", e.0))
}

fn acc_refused(text: &str, why: &str) {
    let (a, h) = (s(&["signin", "lego"]), p(&["/etc/signin", "/var/lib/lego"]));
    assert!(check_accounts(text, AccountRules { accounts: &a, homes: &h }).is_err(), "{why}: {text:?} passed");
}

#[test]
fn auths_real_account_file_passes() {
    let lines = acc_ok(&fixture("sysusers-signin.conf"));
    assert_eq!(lines, vec![AccountLine::User { name: "signin".into(), comment: "Signin Daemon User".into(), home: "/nonexistent".into() }]);
}

#[test]
fn allowed_account_shapes() {
    acc_ok("u lego - \"ACME client\" /var/lib/lego /usr/sbin/nologin\n");
    acc_ok("\tu\tlego\t-\t\"ACME\"\t/nonexistent\n# comment\n\n");
    assert_eq!(acc_ok("g lego -\n"), vec![AccountLine::Group { name: "lego".into() }]);
}

#[test]
fn account_lines_outside_the_two_shapes_are_refused() {
    acc_refused("", "nothing made");
    acc_refused("# only a comment\n", "nothing made");
    acc_refused("m signin sudo\n", "membership");
    acc_refused("r - 500-900\n", "range");
    acc_refused("u! signin - \"x\" /nonexistent\n", "u!");
    acc_refused("U signin - \"x\" /nonexistent\n", "capital type");
    acc_refused("u signin 0 \"x\" /nonexistent\n", "uid 0");
    acc_refused("u signin 999 \"x\" /nonexistent\n", "a fixed uid");
    acc_refused("u signin -:sudo \"x\" /nonexistent\n", "uid:group");
    acc_refused("u signin /usr/bin/sudo \"x\" /nonexistent\n", "an id from a file's owner");
    acc_refused("g signin 27\n", "a fixed gid");
    acc_refused("g signin - extra\n", "extra field on g");
    acc_refused("u signin - \"x\" /nonexistent /bin/sh\n", "a login shell");
    acc_refused("u signin - \"x\" /nonexistent /usr/sbin/nologin extra\n", "a sixth field");
    acc_refused("u signin -\n", "no comment or home");
}

#[test]
fn account_names_comments_and_homes_are_checked() {
    acc_refused("u root - \"x\" /nonexistent\n", "not in accounts");
    acc_refused("u kvm - \"x\" /nonexistent\n", "an existing group's name, not in accounts");
    acc_refused("u %u - \"x\" /nonexistent\n", "a specifier");
    acc_refused("u signin - x /nonexistent\n", "unquoted comment");
    acc_refused("u signin - \"a\\\"b\" /nonexistent\n", "an escaped quote");
    acc_refused("u signin - \"100%\" /nonexistent\n", "% in the comment");
    acc_refused("u signin - \"\" /nonexistent\n", "empty comment");
    acc_refused("u signin - \"x\" /home/signin\n", "a home outside tmpfiles_dirs");
    acc_refused("u signin - \"x\" /etc/signin/sub\n", "a home inside, not equal to, a tmpfiles_dir");
    acc_refused("u signin - \"x\" /etc\n", "a parent of a tmpfiles_dir");
    acc_refused("u signin - \"x\" -\n", "home -");
    acc_refused("u signin - \"x\" /nonexistent\nu signin - \"y\" /nonexistent\n", "the same user twice");
    acc_refused("u signin - \"x\" /nonexistent\ng signin -\n", "a group with a user's name");
    acc_refused(&format!("u signin - \"{}\" /nonexistent\n", "x".repeat(600)), "an over-long line");
}

// --- tmpfiles -----------------------------------------------------------------------------

fn tmp_rules<'a>(d: &'a [PathBuf], u: &'a [String], g: &'a [String], sec: &'a [PathBuf]) -> TmpRules<'a> {
    TmpRules { dirs: d, users: u, groups: g, secret_dirs: sec }
}

fn tmp_check(text: &str) -> Result<Vec<gshank_receive::rootkinds::TmpLine>, String> {
    let d = p(&["/etc/signin", "/var/lib/lego"]);
    let u = s(&["root", "signin", "lego"]);
    let g = s(&["root", "signin", "lego"]);
    let sec = p(&["/etc/signin"]);
    check_tmpfiles(text, tmp_rules(&d, &u, &g, &sec)).map_err(|e| e.0)
}

fn tmp_refused(text: &str, why: &str) {
    assert!(tmp_check(text).is_err(), "{why}: {text:?} passed");
}

#[test]
fn auths_real_tmpfiles_file_passes() {
    let lines = tmp_check(&fixture("tmpfiles-signin.conf")).unwrap();
    // Each file named, since a glob over /etc/signin would take assets/'s x bit.
    assert_eq!(lines.len(), 7);
    assert_eq!((lines[0].kind, lines[0].path.as_str(), lines[0].mode, lines[0].user.as_str(), lines[0].group.as_str()), (TmpKind::Dir, "/etc/signin", 0o750, "root", "signin"));
    assert_eq!((lines[1].kind, lines[1].path.as_str(), lines[1].mode), (TmpKind::Fix, "/etc/signin/configuration.yml", 0o640));
    assert_eq!((lines[5].kind, lines[5].path.as_str(), lines[5].mode), (TmpKind::Dir, "/etc/signin/assets", 0o750));
    assert_eq!((lines[6].kind, lines[6].path.as_str(), lines[6].mode), (TmpKind::Fix, "/etc/signin/assets/*", 0o640));
    assert!(!lines.iter().any(|l| l.path == "/etc/signin/*"), "no glob over /etc/signin itself");
}

#[test]
fn allowed_tmpfiles_shapes() {
    tmp_check("d /var/lib/lego 0750 lego lego -\n").unwrap();
    tmp_check("f /var/lib/lego/accounts.json 0640 lego lego - -\n").unwrap();
    tmp_check("z /var/lib/lego/certs?.pem 0640 root lego - -\n").unwrap();
    tmp_check("d\t/var/lib/lego/sub\t0700\tlego\tlego\t-\n").unwrap();
}

#[test]
fn tmpfiles_types_and_modifiers_are_refused() {
    for t in ["D", "e", "x", "r", "R", "L", "C", "w", "a", "Z", "h", "q", "v", "p", "c", "b", "F", "d+", "d!", "d-", "d=", "d~", "d^", "d$", "f+", "f^", "z!", "dd"] {
        tmp_refused(&format!("{t} /var/lib/lego 0750 lego lego -\n"), t);
    }
}

#[test]
fn tmpfiles_fields_are_exact() {
    tmp_refused("d /var/lib/lego 0750 lego lego 10d\n", "an age");
    tmp_refused("d /var/lib/lego 0750 lego lego - arg\n", "an argument");
    tmp_refused("d /var/lib/lego 0750 lego lego\n", "five fields");
    tmp_refused("d /var/lib/lego 0750 lego lego - - extra\n", "eight fields");
    tmp_refused("d /var/lib/lego 750 lego lego -\n", "three digits");
    tmp_refused("d /var/lib/lego ~0750 lego lego -\n", "~ mode");
    tmp_refused("d /var/lib/lego :0750 lego lego -\n", ": mode");
    tmp_refused("d /var/lib/lego - lego lego -\n", "mode -");
    tmp_refused("d /var/lib/lego 4750 lego lego -\n", "setuid");
    tmp_refused("d /var/lib/lego 2750 lego lego -\n", "setgid");
    tmp_refused("d /var/lib/lego 1750 lego lego -\n", "sticky");
    tmp_refused("d /var/lib/lego 0752 lego lego -\n", "others write");
    tmp_refused("d /var/lib/lego 0759 lego lego -\n", "not octal");
    tmp_refused("d /var/lib/lego 0750 0 lego -\n", "a numeric user");
    tmp_refused("d /var/lib/lego 0750 lego 0 -\n", "a numeric group");
    tmp_refused("d /var/lib/lego 0750 - lego -\n", "user -");
    tmp_refused("d /var/lib/lego 0750 agent lego -\n", "an account not the env's");
    tmp_refused("d /var/lib/lego 0750 lego sudo -\n", "a group not the env's");
}

#[test]
fn tmpfiles_paths_stay_inside_their_folders() {
    for (path, why) in [
        ("/etc", "a parent"),
        ("/etc/signin2", "a sibling sharing a prefix"),
        ("/var/lib/lego/../../etc/shadow", ".."),
        ("/var/lib/lego/./x", "."),
        ("/var/lib/lego//x", "//"),
        ("/var/lib/lego/x/", "a trailing /"),
        ("/var/lib/lego/%u", "a specifier"),
        ("/var/lib/lego/\\x2e\\x2e/x", "an escape"),
        ("\"/var/lib/lego/x\"", "quotes"),
        ("/var/lib/lego/[ab]", "[]"),
        ("/var/lib/lego/{a,b}", "{}"),
        ("/var/lib/*/x", "a glob before the last part"),
        ("/var/lib/lego*", "a glob in the folder's own name"),
        ("var/lib/lego/x", "relative"),
        ("/var/lib/lego/x y", "a space (a seventh field)"),
    ] {
        tmp_refused(&format!("z {path} 0640 lego lego -\n"), why);
    }
}

#[test]
fn secret_folders_get_owner_and_mode_only() {
    tmp_refused("f /etc/signin/new 0640 root signin -\n", "f in a secret folder");
    tmp_refused("z /etc/signin/* 0644 root signin -\n", "others may read a secret");
    tmp_refused("d /etc/signin 0751 root signin -\n", "others may enter a secret folder");
    tmp_check("z /etc/signin/* 0600 signin signin -\n").unwrap();
}

#[test]
fn tmpfiles_size_limits() {
    tmp_refused("", "nothing");
    tmp_refused("# only\n\n", "nothing");
    let many: String = (0..65).map(|i| format!("d /var/lib/lego/d{i} 0750 lego lego -\n")).collect();
    tmp_refused(&many, "over 64 lines");
    tmp_refused(&format!("d /var/lib/lego/{} 0750 lego lego -\n", "x".repeat(600)), "an over-long line");
}
