//! t43: attack tests for `fetchpolicy::check_url`, the rule that keeps a release's
//! downloads on https, on exactly the hosts the owner listed, and never on addresses
//! inside the home network. Each test names its attack; where an attack is refused we
//! assert the refusal, and where something passes we say below why passing is right.
//! Attacks already covered by the existing tests (fetchpolicy's unit tests and
//! tests/t16_hosts.rs) are not duplicated here; see the task report for the list.

use gshank_server::build::{Action, Direct, Dirs, Job, Who, run_step};
use gshank_server::config::fetch_host_ok;
use gshank_server::fetchpolicy::check_url;

fn hosts() -> Vec<String> {
    vec!["github.com".into(), "objects.githubusercontent.com".into()]
}

#[test]
fn a_url_without_https_or_with_a_broken_scheme_is_refused() {
    // If this got through, the build would fetch over plain http, file, data or an
    // arbitrary protocol, and the host list would be meaningless.
    let h = hosts();
    for bad in [
        "github.com/x",          // no scheme at all
        "https:/github.com/x",   // one slash
        "https:github.com/x",    // no slashes
        "https ://github.com/x", // a space inside the scheme
        "https//github.com/x",   // missing colon
        "//evil.com/x",          // scheme-relative (a 302 Location form)
        "/etc/passwd",           // absolute path only
        "file:///etc/passwd",    // local file
        "data:text/plain,x",     // inline data
        "gopher://github.com/x", // an exotic protocol
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn a_listed_host_hidden_behind_userinfo_is_refused() {
    // If this got through, the client would connect to the attacker's host while the
    // URL still looks like a listed one in logs and on the approval page.
    let h = hosts();
    for bad in [
        "https://github.com@evil.com/x",     // the listed host is the user name
        "https://github.com:443@evil.com/x", // same, with a port on the fake part
        "https://evil.com\\@github.com/x",   // backslash before @ (parser quirks)
        "https://user:pw@gitHub.COM/x",      // the decoy is the listed host in caps
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn ip_literals_in_other_spellings_are_refused() {
    // If this got through, a build could talk to 127.0.0.1, the router, or a cloud
    // metadata endpoint on the home network.
    let h = hosts();
    for bad in [
        "https://0.0.0.0/x",           // the whole-network address
        "https://2130706433/x",        // dotted-decimal as one number (127.0.0.1)
        "https://0177.0.0.1/x",        // octal spelling
        "https://127.1/x",             // short dotted form
        "https://[::1]:443/x",         // loopback with a port
        "https://[0:0:0:0:0:0:0:1]/x", // loopback, fully spelled
        "https://[v1.fe80::1]/x",      // IPvFuture form
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
    // Even an owner who lists the address cannot opt in.
    let permissive = vec!["0.0.0.0".to_string(), "[::1]".to_string()];
    assert!(check_url("https://0.0.0.0/x", &permissive).is_err());
    assert!(check_url("https://[::1]/x", &permissive).is_err());
}

#[test]
fn localhost_in_other_cases_and_short_forms_is_refused() {
    // If this got through, a release could install or read from this machine.
    let h = hosts();
    for bad in ["https://LOCALHOST/x", "https://LocalHost/x", "https://127.1/x", "https://localhost.:443/x"] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn a_listed_host_in_the_path_or_as_a_decoy_does_not_count() {
    // If this got through, the URL would show a listed host while the connection went
    // to the attacker's.
    let h = hosts();
    for bad in [
        "https://evil.com/github.com/x",     // listed host only in the path
        "https://evil.com?host=github.com",  // listed host only in the query
        "https://github.com.evil.com/x",     // listed host as a prefix label
        "https://com.github.com.evil.com/x", // listed name inside a longer suffix
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn case_and_trailing_dot_rules_behave_as_documented() {
    // A wrong-case host would just be another way to reach the same allowed name —
    // DNS is case-insensitive, so these must pass; a wrong-case scheme is refused,
    // which is the safe direction (a legitimate listed URL is always lowercase).
    let h = hosts();
    assert!(check_url("https://GITHUB.COM/x", &h).is_ok(), "DNS names are case-insensitive");
    assert!(check_url("https://GitHub.CoM/owner/file", &h).is_ok());
    assert!(check_url("https://github.com:0443/x", &h).is_ok(), "0443 is 443");
    assert!(check_url("HTTPS://GITHUB.COM/x", &h).is_err(), "an upper-case scheme is refused");
    // A trailing dot is the same DNS name, but the shared shape rule refuses it: the
    // owner must list exactly what the URL says. Safe direction.
    assert!(check_url("https://github.com./x", &h).is_err());
}

#[test]
fn idn_punycode_and_percent_encoded_look_alikes_are_refused() {
    // If this got through, a visually identical or URL-decoded host could point at a
    // domain the attacker owns.
    let h = hosts();
    for bad in [
        "https://ｇｉｔｈｕｂ.com/x",  // full-width (IDN) look-alike
        "https://xn--githb-cua.com/x", // punycode look-alike of a github-ish name
        "https://githu%62.com/x",      // percent-encoding standing in for 'b'
        "https://git%68ub.com/x",      // same trick, mid-name
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn a_backslash_in_place_of_a_slash_is_refused() {
    // Some libraries treat backslash like slash; if this got through the host part
    // could be anything the attacker wants.
    let h = hosts();
    for bad in ["https://github.com\\evil.com/x", "https://github.com\\@evil.com/x", "https://github.com\\/x"] {
        assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
    }
}

#[test]
fn fragments_and_queries_cannot_hide_the_real_host() {
    // The fragment is never sent and the query is data for the server at the host, so
    // a URL whose host is listed must pass even when the tail mentions another host;
    // the reverse (unlisted host, listed host in the tail) must fail.
    let h = hosts();
    assert!(check_url("https://github.com#https://evil.com/x", &h).is_ok(), "the fragment is client-side only");
    assert!(check_url("https://github.com/x?next=https://evil.com/", &h).is_ok(), "the query is not the connection target");
    assert!(check_url("https://evil.com#github.com", &h).is_err(), "the host is evil.com, whatever follows the #");
    assert!(check_url("https://evil.com/x?host=github.com", &h).is_err());
}

#[test]
fn a_host_longer_than_dns_will_ever_serve_is_refused() {
    // A name no DNS can resolve is a way to reach a parser with a different (shorter)
    // idea of where the host ends.
    let h = hosts();
    let long_label = format!("https://{}.example/x", "a".repeat(64));
    assert!(check_url(&long_label, &h).is_err(), "a 64-character label");
    let long_name = format!("https://{}.x/x", "a".repeat(300));
    assert!(check_url(&long_name, &h).is_err(), "a 300-character name");
    let many_labels = format!("https://{}/x", vec!["a".repeat(63); 6].join("."));
    assert!(check_url(&many_labels, &h).is_err(), "a name longer than 253 characters");
}

#[test]
fn whitespace_and_invisible_characters_are_refused() {
    // A parser that trims or folds whitespace could connect to a different host than
    // the one checked; CRLF could inject lines into whatever consumes the URL.
    let h = hosts();
    for bad in [
        "https:// github.com/x",                      // a space before the host
        "https://github.com /x",                      // a space after the host
        "https://github.com\t/x",                     // a tab (a control character)
        "https://github.com/x\r\nSet-Cookie: evil=1", // CRLF injection
        "https://github.com\x0b.com/x",               // a vertical tab in the name
    ] {
        assert!(check_url(bad, &h).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn an_odd_host_list_cannot_widen_the_policy() {
    // A wildcard, an empty string, a URL or a padded name in the owner's list must
    // match nothing: matching is exact, so the only way in is to be exactly the host.
    for list in [vec!["*".to_string()], vec![String::new()], vec!["github.com ".to_string()], vec!["https://github.com".to_string()], vec!["*.example".to_string()]] {
        let e = check_url("https://github.com/x", &list).expect_err("an odd list entry matched");
        assert!(e.contains("not in the server's fetch hosts"), "{list:?}: {e}");
    }
    // And the server's own list-checking refuses the odd entries at config time.
    for bad in ["*", "", "github.com ", "https://github.com", "*.example"] {
        assert!(!fetch_host_ok(bad), "{bad:?} would be a bad list entry");
    }
    // A plainly listed, plainly shaped host still passes through exactly once.
    assert!(check_url("https://evil.com/x", &["evil.com".to_string()]).is_ok());
}

#[test]
fn a_fetch_job_refuses_an_unlisted_host_before_any_connection() {
    // The download entry point (the same one that re-checks every redirect) must refuse
    // the URL before it touches the network, through the public Runner API: the job ends
    // not-ok and the refusal is the policy's own message, so it failed at the policy.
    // A full 302 test needs a real https endpoint the client will trust — a local
    // TcpListener can only speak plain http — so the redirect hops are covered by the
    // unit tests above, on the same `check_url` that `fetch_download` calls on each hop.
    let tmp = tempfile::tempdir().unwrap();
    let p = |n: &str| tmp.path().join(n);
    let d = Dirs {
        mirrors: p("mirrors"),
        builds: p("builds"),
        steps: p("steps"),
        results: p("results"),
        cargo_home: p("cargo"),
        toolchain: p("toolchain"),
        artifacts: p("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: Default::default(),
        repo_keys: None,
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
    };
    for f in [&d.builds, &d.steps] {
        std::fs::create_dir_all(f).unwrap();
    }
    let dest = tmp.path().join("out").join("lego");
    let job = Job {
        who: Who::Fetch,
        action: Action::Fetch {
            url: "https://evil.example/lego".into(),
            sha256: "a".repeat(64),
            dest: dest.clone(),
            max_bytes: 1 << 20,
            hosts: vec!["files.example".to_string()],
            signed: None,
            gunzip: None,
        },
        env: std::collections::BTreeMap::new(),
        timeout_s: 30,
    };
    let r = run_step(&Direct, &d, "1-x", "fetch-0", job).expect("the job must finish without the runner itself failing");
    assert!(!r.ok, "the download must be refused");
    let log = std::fs::read_to_string(d.step("1-x", "fetch-0").join("log")).unwrap_or_default();
    // The refusal is the policy's own message, so the failure is at the policy — a
    // network attempt would have failed with a connection error instead.
    assert!(log.contains("not in the server's fetch hosts"), "log: {log}");
    assert!(!dest.exists() && !dest.with_extension("part").exists(), "nothing was written");
}
