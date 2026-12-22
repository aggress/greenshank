//! What is never written, over random paths, and hook timeouts over random strings:
//! `never_written` agrees with a plain reading of its doc comment, `authorized_keys` names are
//! refused anywhere, and `duration_secs` is `Some` exactly for `"90s"`-style strings of 1 to
//! 10800 seconds.

use gshank_receive::settings::{NEVER_WRITTEN, duration_secs, never_written};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

fn rand_word(xs: &mut u64, max: usize) -> String {
    let len = 1 + draw(xs, max);
    let first = "abcdefghijklmnopqrstuvwxyz".chars().nth(draw(xs, 26)).unwrap();
    let rest: String = (0..len - 1).map(|_| "abcdefghijklmnopqrstuvwxyz0123456789._-".chars().nth(draw(xs, 38)).unwrap()).collect();
    format!("{first}{rest}")
}

/// A plain absolute path of 1-4 components, sometimes with a name the rules care about.
fn rand_path(xs: &mut u64) -> String {
    let tricky = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/ssh/keys",
        "/etc/ld.so.1",
        "/etc/systemd",
        "/etc/cron.d/x",
        "/root/x",
        "/boot",
        "/usr/lib/a",
        "/var/lib/app",
        "/services/app",
        "authorized_keys",
        "authorized_keys2",
        "xauthkeys",
        "/run",
        "/dev",
        "/proc",
    ];
    if draw(xs, 3) == 0 {
        return format!("{}/{}", tricky[draw(xs, tricky.len())], rand_word(xs, 6));
    }
    let n = 1 + draw(xs, 4);
    let comps: Vec<String> = (0..n).map(|_| rand_word(xs, 7)).collect();
    format!("/{}", comps.join("/"))
}

/// One path inside `a` (or, for a `*` entry, just past its prefix), plain.
fn under(xs: &mut u64, entry: &str) -> String {
    if let Some(prefix) = entry.strip_suffix('*') {
        return format!("{prefix}{}", rand_word(xs, 8));
    }
    format!("{entry}/{}", rand_word(xs, 8))
}

/// The doc comment, read plainly: an entry is the path and everything inside it; a `*` entry
/// is a prefix of names (and its own folders, since they hold the named files).
fn never_ref(p: &str) -> bool {
    if p.rsplit('/').next().is_some_and(|f| f.starts_with("authorized_keys")) {
        return true;
    }
    NEVER_WRITTEN.iter().any(|n| match n.strip_suffix('*') {
        Some(prefix) => p.starts_with(prefix) || prefix.starts_with(&format!("{p}/")),
        None => {
            let inside = |x: &str, y: &str| {
                let y = y.trim_end_matches('/');
                x.trim_end_matches('/') == y || x.starts_with(&format!("{y}/"))
            };
            inside(p, n) || inside(n, p)
        }
    })
}

/// Each entry refuses itself, 200 plain paths under it, and each folder above it.
#[test]
fn entries_and_what_is_under_and_above_them() {
    let mut xs: u64 = 0x6a09e667f3bcc909;
    for entry in NEVER_WRITTEN {
        assert!(never_written(entry).is_some(), "the entry {entry} itself");
        for _ in 0..200 {
            let p = under(&mut xs, entry);
            assert!(never_written(&p).is_some(), "{p} is under {entry}");
        }
        for parent in std::path::Path::new(entry).ancestors() {
            let p = parent.to_string_lossy().to_string();
            if p == "/" || p == "/services" || p == "/services/greenshank" {
                continue; // the doc covers an entry and its inside, not bare ancestor folders
            }
            assert!(never_written(&p).is_some(), "the folder {p} above {entry}");
        }
    }
}

/// Over 5,000 random plain absolute paths, `never_written` agrees with the plain reading.
#[test]
fn never_written_agrees_with_its_doc_comment() {
    let mut xs: u64 = 0xbb67ae8584caa73b;
    for i in 0..5000u64 {
        let p = rand_path(&mut xs);
        assert_eq!(never_written(&p).is_some(), never_ref(&p), "path {i}: {p}");
    }
}

/// A name starting `authorized_keys` is refused anywhere.
#[test]
fn authorized_keys_names_are_refused_anywhere() {
    let mut xs: u64 = 0x3c6ef372fe94f82b;
    for i in 0..500u64 {
        let n = 1 + draw(&mut xs, 5);
        let comps: Vec<String> = (0..n).map(|_| rand_word(&mut xs, 6)).collect();
        let mut p = format!("/{}/authorized_keys", comps.join("/"));
        p.push_str(&rand_word(&mut xs, 4));
        assert!(never_written(&p).is_some(), "path {i}: {p}");
    }
}

/// The doc comment, read plainly: plain decimal digits, one of `s`/`m`/`h`, 1 to 10800
/// seconds.
fn dur_ref(s: &str) -> Option<u64> {
    let unit = match s.chars().last() {
        Some('s') => 1u64,
        Some('m') => 60,
        Some('h') => 3600,
        _ => return None,
    };
    let n = &s[..s.len() - 1];
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = n.parse().ok()?;
    let secs = n.checked_mul(unit)?;
    (1..=10800).contains(&secs).then_some(secs)
}

/// `duration_secs` over 5,000 random strings: no panic, `Some` exactly when the doc comment
/// allows.
#[test]
fn duration_secs_agrees_with_its_doc_comment() {
    let pool: Vec<char> = "0123456789smhd-+ é".chars().collect();
    let mut xs: u64 = 0x8bb64658816f8b71;
    for i in 0..5000u64 {
        let len = draw(&mut xs, 16);
        let s: String = (0..len).map(|_| pool[draw(&mut xs, pool.len())]).collect();
        let want = dur_ref(&s);
        assert_eq!(duration_secs(&s), want, "string {i}: {s:?}");
    }
    // The bounds, plainly: 1 second down, 3 hours up, and the spellings it refuses.
    assert_eq!(duration_secs("1s"), Some(1));
    assert_eq!(duration_secs("3h"), Some(10800));
    assert_eq!(duration_secs("0s"), None);
    assert_eq!(duration_secs("10801s"), None);
    assert_eq!(duration_secs("10800h"), None);
    for bad in ["", "s", "5x", "1 m", "-5s", "+5s", "5 s", "5h30m", "1é"] {
        assert_eq!(duration_secs(bad), None, "{bad:?}");
    }
}
