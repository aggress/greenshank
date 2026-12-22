//! Acceptance tests for task t16. Do not edit.

use gshank_core::config::{Config, dns_name_ok};
use gshank_server::config::fetch_host_ok;
use gshank_server::fetchpolicy::check_url;

const GOOD: &[&str] = &["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "a-b.example.org", "GitHub.com", "x1.example"];
const BAD: &[&str] = &[
    "",
    "github",
    "github.com.",
    ".github.com",
    "a..b.com",
    "-a.com",
    "a-.com",
    "a_b.com",
    "a b.com",
    "1.2.3.4",
    "127.1",
    "2130706433",
    "0x7f.1",
    "x.0x7f",
    "[::1]",
    "::1",
    "localhost",
    "localhost.",
    "LOCALHOST",
    "foo.localhost",
    "x.local",
    "x.lan",
];

#[test]
fn the_shape_of_a_host_name() {
    for h in GOOD {
        assert_eq!(dns_name_ok(h), Ok(()), "{h}");
    }
    for h in BAD {
        let e = dns_name_ok(h).expect_err(h);
        assert!(!e.is_empty(), "{h}: the refusal says why");
    }
    let long_label = format!("{}.com", "a".repeat(64));
    assert!(dns_name_ok(&long_label).is_err(), "a 64-character label");
    let ok_label = format!("{}.com", "a".repeat(63));
    assert_eq!(dns_name_ok(&ok_label), Ok(()), "a 63-character label");
    let long = format!("{}.com", vec!["a".repeat(60); 5].join("."));
    assert!(long.len() > 253 && dns_name_ok(&long).is_err(), "longer than 253");
}

#[test]
fn the_servers_list_uses_the_same_rule() {
    for h in GOOD {
        assert!(fetch_host_ok(h), "{h}");
    }
    for h in BAD {
        assert!(!fetch_host_ok(h), "{h:?}");
    }
}

#[test]
fn a_url_is_refused_for_a_bad_host_even_if_listed() {
    for h in ["127.1", "github.com.", "foo.localhost", "x.0x7f"] {
        let e = check_url(&format!("https://{h}/x"), &[h.to_string()]).expect_err(h);
        assert!(!e.contains("not in the server's fetch hosts"), "{h}: refused for its shape, not the list: {e}");
    }
    check_url("https://github.com/o/r/file", &["github.com".to_string()]).unwrap();
}

#[test]
fn a_release_cant_name_a_bad_host() {
    let sha = "a".repeat(64);
    for h in ["127.1", "2130706433", "foo.localhost", "github.com.", "x.lan"] {
        let toml = format!("[release]\n\n[[release.fetch]]\nurl = \"https://{h}/x\"\nsha256 = \"{sha}\"\nto = \"x\"\n");
        assert!(Config::parse(&toml).is_err(), "{h}");
    }
    let toml = format!("[release]\n\n[[release.fetch]]\nurl = \"https://github.com/x\"\nsha256 = \"{sha}\"\nto = \"x\"\n");
    Config::parse(&toml).unwrap();
}
