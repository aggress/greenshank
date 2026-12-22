//! t223 (open): `gshank_core::config`'s public checks, seen from outside the crate.
//! The inline `tests` module already covers parse's step/release/deploy/root shapes and the
//! hash stability rules; this file checks the promises those tests don't reach.

use gshank_core::config::*;

fn step(cmd: &str) -> Step {
    Step { kind: StepKind::Run(cmd.into()), args: vec![], timeout_s: DEFAULT_TIMEOUT_S, env: Default::default() }
}

// ---- Config::parse ---------------------------------------------------------------

#[test]
fn an_empty_file_and_absent_tables_are_the_defaults() {
    for text in ["", "\n", "# nothing"] {
        let c = Config::parse(text).unwrap();
        assert_eq!(c.steps, Config::default_steps(), "{text:?}");
        assert_eq!(c.project_name, None);
        assert!(c.release.binaries.is_empty());
        assert!(c.deploy.migrations.is_none());
        assert!(!c.heavy);
    }
    // A build table with no steps still uses the defaults, and heavy defaults to false
    // inside a project table.
    let c = Config::parse("[build]\n[project]\nname = \"notes\"\n").unwrap();
    assert_eq!(c.steps, Config::default_steps());
    assert_eq!(c.project_name.as_deref(), Some("notes"));
    assert!(!c.heavy);
}

#[test]
fn a_unknown_key_is_refused_wherever_it_lands() {
    let sha = "a".repeat(64);
    for toml in [
        "other = 1",
        "[weird]\nx = 1",
        "[project]\nname = \"p\"\nrelease_tag = \"v*\"",
        "[build]\nsteps = [{ cargo = \"build\" }]\njobs = 2",
        "[release]\nbinaries = [\"x\"]\ninclude_extra = []",
        &format!("[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{sha}\"\nto = \"x\"\nsha1 = \"0\""),
        "[[root]]\nsrc = \"a\"\ndest = \"/opt/x\"\nowner = \"root\"",
        "[deploy]\nnote = \"one line\"",
    ] {
        assert!(Config::parse(toml).is_err(), "{toml:?} should be refused");
    }
}

#[test]
fn a_release_may_carry_root_files_without_a_release_table() {
    // `[[root]]` sits at the top level: it must survive a file that has no [release].
    let c = Config::parse("[[root]]\nsrc = \"deploy/install.sh\"\ndest = \"/opt/greenshank/install.sh\"\n").unwrap();
    assert_eq!(c.release.root.len(), 1);
    assert_eq!(c.release.root[0].dest, "/opt/greenshank/install.sh");
    assert!(c.release.binaries.is_empty());
}

// ---- the standalone checkers ------------------------------------------------------

#[test]
fn check_target_allows_only_the_two_listed_triples() {
    for t in [TARGET_X86_64, TARGET_AARCH64] {
        assert!(check_target(t).is_ok(), "{t}");
    }
    for bad in ["x86_64-unknown-linux-gnu.2.36", "aarch64-unknown-linux-gnu", "AARCH64-UNKNOWN-LINUX-GNU.2.36", ""] {
        let e = check_target(bad).unwrap_err().to_string();
        assert!(e.contains(bad) && e.contains(TARGET_X86_64) && e.contains(TARGET_AARCH64), "{bad:?}: {e}");
    }
}

#[test]
fn dns_names_pass_and_the_refusals_are_tellable() {
    assert!(dns_name_ok("github.com").is_ok());
    assert!(dns_name_ok("GitHub.COM").is_ok(), "any case is allowed");
    assert!(dns_name_ok("a1.b2.c3.d4.e5.example.com").is_ok());
    let long_label = "a".repeat(63);
    assert!(dns_name_ok(&format!("{long_label}.{long_label}.com")).is_ok(), "two 63-char labels are fine");
    // Exactly 253 characters is fine; one more is not.
    let label = |n: usize| "a".repeat(n);
    let exact = format!("{}.{}.{}.{}", label(63), label(62), label(62), label(63));
    assert_eq!(exact.len(), 253);
    assert!(dns_name_ok(&exact).is_ok(), "253 characters is fine");
    assert!(dns_name_ok(&format!("{exact}.x")).is_err(), "257 characters is refused");

    let refused: &[(&str, &str)] = &[
        ("com", "fewer than two labels"),
        ("localhost", "fewer than two labels"),
        ("a.", "empty label"),
        (".a.com", "empty label"),
        ("a..com", "empty label"),
        ("-a.com", "not 1-63"),
        ("a-.com", "not 1-63"),
        ("a_b.com", "not 1-63"),
        ("a.b.c\u{e9}.com", "non-ASCII character"),
        ("a.b.c.5", "looks like an IP address"),
        ("a.b.0x7f", "looks like an IP address"),
        ("x.localhost", "localhost"),
        ("localhost.example", "localhost"),
        ("a.b.local", ".local name"),
        ("a.b.lan", ".lan name"),
    ];
    for (host, want) in refused {
        let e = dns_name_ok(host).unwrap_err();
        assert!(e.contains(want), "{host:?}: {e}");
    }
    // A 64-char label is refused on its own.
    let e = dns_name_ok(&format!("{}.com", "a".repeat(64))).unwrap_err();
    assert!(e.contains("longer than 63"), "{e}");
}

#[test]
fn project_names_are_plain_directory_names() {
    assert!(validate_project_name("notes").is_ok());
    assert!(validate_project_name("a-b_c9").is_ok());
    assert!(validate_project_name(&"a".repeat(64)).is_ok(), "64 chars is fine");
    for bad in ["", "-lead", "dot.name", "a b", "sl/ash", "p\u{fc}", &"a".repeat(65)] {
        assert!(validate_project_name(bad).is_err(), "{bad:?} should be refused");
    }
}

// ---- the cache keys ---------------------------------------------------------------

#[test]
fn the_cache_keys_track_steps_toolchain_and_sandboxing() {
    let a = vec![step("one"), step("two")];
    let b = vec![step("one"), step("two")];
    assert_eq!(steps_hash(&a), steps_hash(&b), "equal steps give an equal hash");
    let c = vec![step("two"), step("one")];
    assert_ne!(steps_hash(&a), steps_hash(&c), "a reordered step changes it");
    let d = vec![step("one"), step("twee")];
    assert_ne!(steps_hash(&a), steps_hash(&d), "a changed step changes it");

    assert_eq!(cache_hash(&a, None), steps_hash(&a), "no toolchain: the plain steps hash");
    assert_ne!(cache_hash(&a, Some("1.90.0")), steps_hash(&a), "a toolchain changes the key");
    assert_ne!(cache_hash(&a, Some("1.90.0")), cache_hash(&a, Some("1.91.0")), "a changed toolchain changes it");
    assert_eq!(cache_hash(&a, Some("1.90.0")), cache_hash(&a, Some("1.90.0")), "stable");

    let tc = "1.90.0";
    assert_ne!(sandbox_cache_hash(&a, tc), cache_hash(&a, Some(tc)), "sandboxed is never unsandboxed");
    assert_ne!(sandbox_cache_hash(&a, tc), cache_hash(&a, None));
    assert_ne!(sandbox_cache_hash(&a, tc), sandbox_cache_hash(&a, "1.91.0"));
    assert_eq!(sandbox_cache_hash(&a, tc), sandbox_cache_hash(&a, tc), "stable");
    assert_eq!(steps_hash(&a).len(), 64);
    assert_eq!(cache_hash(&a, Some(tc)).len(), 64);
    assert_eq!(sandbox_cache_hash(&a, tc).len(), 64);
}
