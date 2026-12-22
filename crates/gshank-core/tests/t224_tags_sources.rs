//! t224 (open): release-tag patterns and the crates.io-only source checks, from outside the
//! crate. The inline tests cover the star mechanics and the in/out vendor shapes; this file
//! adds the literal-character promises and `check_lock_sources`.

use gshank_core::sources::{CRATES_IO, check_lock_sources, check_manifest_paths};
use gshank_core::tags::{tag_matches, tag_pattern_ok};

// ---- tag patterns -----------------------------------------------------------------

#[test]
fn only_the_star_is_special_the_rest_are_literal() {
    // `?`, `[`, `{`, `\` mean themselves in both the pattern and the tag.
    assert!(tag_matches("v?x", "v?x"));
    assert!(!tag_matches("v?x", "v1x"), "? is not a one-character wildcard");
    assert!(tag_matches("a[b]c", "a[b]c"));
    assert!(tag_matches("a[c-d]e", "a[c-d]e"), "[ is not a character class");
    assert!(!tag_matches("a[c-d]e", "a[c]e"));
    assert!(!tag_matches("a[c]e", "a[d]e"));
    assert!(tag_matches("{v}*", "{v}1"));
    assert!(tag_matches("v\\*x", "v\\*x"));
    assert!(!tag_matches("v\\*x", "v9x"), "\\ is not an escape");
    assert!(tag_matches("*?*", "??"));
    assert!(tag_matches("v[", "v["), "a lone [ at the end is literal");
}

#[test]
fn a_pattern_keeps_only_the_allowed_characters() {
    for p in ["v?", "a[b]", "{v}", "v\\", "v*", "v*.tar+1", "a_b.c-d"] {
        let want = matches!(p, "a[b]" | "{v}" | "v?" | "v\\");
        assert_eq!(!tag_pattern_ok(p), want, "{p:?}");
    }
}

// ---- check_lock_sources ------------------------------------------------------------

fn lock(packages: &[&str], patch_unused: &[&str]) -> String {
    let mut s = String::new();
    for p in packages {
        s.push_str(p);
        s.push('\n');
    }
    for p in patch_unused {
        s.push_str(p);
        s.push('\n');
    }
    s
}

fn entry(table: &str, name: &str, source: &str) -> String {
    format!("[[{table}]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n")
}

#[test]
fn a_lock_without_sources_or_without_packages_passes() {
    assert!(check_lock_sources("").is_ok(), "empty lock");
    assert!(check_lock_sources("   \n").is_ok(), "blank lock");
    assert!(check_lock_sources("version = 4\n").is_ok(), "no package key");
    let members = "[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n";
    let ok = lock(&[members, &entry("package", "dep", CRATES_IO[0]), &entry("package", "dep2", CRATES_IO[1])], &[]);
    assert!(check_lock_sources(&ok).is_ok(), "{ok}");
}

#[test]
fn a_lock_source_that_is_not_crates_io_is_refused_and_named() {
    for (source, note) in [
        ("git+https://example.invalid/repo#abc123", "git over https"),
        ("git+file:///srv/mirror/secrets", "git over file, the private-mirror case"),
        ("registry+https://mirror.example/index", "another registry"),
        ("sparse+https://mirror.example/index/", "another sparse registry"),
        ("registry+https://github.com/rust-lang/crates.io-index/", "a trailing slash on crates.io"),
        ("sparse+https://index.crates.io", "a missing trailing slash on crates.io"),
        ("https://index.crates.io/", "the sparse URL without its protocol prefix"),
    ] {
        let e = check_lock_sources(&lock(&[&entry("package", "evil", source)], &[])).unwrap_err().to_string();
        assert!(e.contains("evil") && e.contains(source) && e.contains("crates.io only"), "{note} ({source}): {e}");
    }
}

#[test]
fn a_lock_that_is_not_toml_is_refused() {
    let e = check_lock_sources("[[package]\nname = \"a\"\n").unwrap_err().to_string();
    assert!(e.contains("not valid TOML"), "{e}");
}

#[test]
fn patch_unused_sources_are_checked_too() {
    let good = &entry("patch.unused", "patched-out", CRATES_IO[0]);
    assert!(check_lock_sources(&lock(&[], &[good])).is_ok(), "a crates.io patch.unused passes");
    let bad = &entry("patch.unused", "patched-out", "git+https://example.invalid/x");
    let e = check_lock_sources(&lock(&[], &[bad])).unwrap_err().to_string();
    assert!(e.contains("patched-out") && e.contains("crates.io only"), "{e}");
}

// ---- check_manifest_paths -----------------------------------------------------------

fn graph_json(pkgs: &[serde_json::Value]) -> Vec<u8> {
    serde_json::json!({ "packages": pkgs }).to_string().into_bytes()
}

fn manifest(pkg: &str, source: Option<&str>, path: &str) -> serde_json::Value {
    serde_json::json!({ "name": pkg, "source": source, "manifest_path": path })
}

#[test]
fn a_manifest_path_is_read_from_the_graph_and_must_resolve() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    std::fs::create_dir_all(src.join("crates/dep")).unwrap();
    std::fs::write(src.join("Cargo.toml"), "").unwrap();
    std::fs::write(src.join("crates/dep/Cargo.toml"), "").unwrap();
    let vendor = t.path().join("vendor");
    let s = |p: std::path::PathBuf| p.display().to_string();
    // Workspace members (null source) and a crates.io dep may both sit under the source.
    let ok = graph_json(&[manifest("me", None, &s(src.join("Cargo.toml"))), manifest("dep", Some(CRATES_IO[1]), &s(src.join("crates/dep/Cargo.toml")))]);
    assert!(check_manifest_paths(&ok, &src, &vendor, None).is_ok());
    // A manifest that does not exist is refused, and the message says why.
    let gone = graph_json(&[manifest("ghost", None, &s(src.join("nope/Cargo.toml")))]);
    let e = check_manifest_paths(&gone, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("ghost") && e.contains("cannot resolve"), "{e}");
    // A dep under a vendor folder that was never created cannot resolve either.
    let unvendored = graph_json(&[manifest("dep", Some(CRATES_IO[0]), &s(vendor.join("dep/Cargo.toml")))]);
    let e = check_manifest_paths(&unvendored, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("cannot resolve"), "{e}");
}

#[test]
fn a_missing_source_folder_is_named_in_the_error() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("no-such-folder");
    let vendor = t.path().join("vendor");
    let g = graph_json(&[manifest("me", None, &src.join("Cargo.toml").display().to_string())]);
    let e = check_manifest_paths(&g, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains(&src.display().to_string()), "the error names the missing folder: {e}");
}

#[test]
fn the_graph_shape_is_checked_before_anything_is_trusted() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let vendor = t.path().join("vendor");
    let s = |p: std::path::PathBuf| p.display().to_string();
    std::fs::write(src.join("Cargo.toml"), "").unwrap();
    let no_packages = serde_json::json!({}).to_string().into_bytes();
    let e = check_manifest_paths(&no_packages, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("no packages"), "{e}");
    let wrong_type = serde_json::json!({ "packages": "x" }).to_string().into_bytes();
    assert!(check_manifest_paths(&wrong_type, &src, &vendor, None).is_err());
    let not_json = b"nope".to_vec();
    let e = check_manifest_paths(&not_json, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("not a dependency graph"), "{e}");
    assert!(check_manifest_paths(&graph_json(&[]), &src, &vendor, None).is_ok(), "an empty package list passes");
    let no_path = serde_json::json!({ "packages": [ { "name": "x", "source": null } ] }).to_string().into_bytes();
    let e = check_manifest_paths(&no_path, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("no manifest path"), "{e}");
    // A source that is not a string (or not crates.io) is refused.
    let src5 = serde_json::json!({ "packages": [ { "name": "x", "source": 5, "manifest_path": s(src.join("Cargo.toml")) } ] }).to_string().into_bytes();
    let e = check_manifest_paths(&src5, &src, &vendor, None).unwrap_err().to_string();
    assert!(e.contains("crates.io only"), "{e}");
}
