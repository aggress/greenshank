//! t233 (given): reading the advisory database for a lock diff
//! (`gshank_server::advisorydb`). Do not edit.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use gshank_server::advisorydb::{MAX_ADVISORY, load, marks};

fn advisory(id: &str, package: &str, patched: &[&str]) -> String {
    let p: Vec<String> = patched.iter().map(|r| format!("{r:?}")).collect();
    format!("```toml\n[advisory]\nid = \"{id}\"\npackage = \"{package}\"\n\n[versions]\npatched = [{}]\n```\n\n# Title\n", p.join(", "))
}

fn put(root: &Path, db: &str, krate: &str, file: &str, text: &str) {
    let d = root.join(db).join("crates").join(krate);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(file), text).unwrap();
}

fn names(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn lock(pkgs: &[(&str, &str)]) -> String {
    let mut s = String::from("version = 4\n");
    for (n, v) in pkgs {
        s.push_str(&format!("\n[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n"));
    }
    s
}

fn ids(v: &[gshank_server::lockfix::Advisory]) -> Vec<&str> {
    v.iter().map(|a| a.id.as_str()).collect()
}

#[test]
fn only_the_named_crates_advisories_are_read_sorted_by_id() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0398.md", &advisory("RUSTSEC-2026-0398", "zstd", &[">= 0.14.3"]));
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 0.14.3"]));
    put(t.path(), "db", "other", "RUSTSEC-2025-0001.md", &advisory("RUSTSEC-2025-0001", "other", &[]));
    assert_eq!(ids(&load(t.path(), &names(&["zstd"])).unwrap()), ["RUSTSEC-2026-0391", "RUSTSEC-2026-0398"]);
}

#[test]
fn every_database_folder_is_read_and_an_id_counts_once() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "a-db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 0.14.3"]));
    put(t.path(), "b-db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 9.0.0"]));
    put(t.path(), "b-db", "zstd", "RUSTSEC-2026-0410.md", &advisory("RUSTSEC-2026-0410", "zstd", &[]));
    let got = load(t.path(), &names(&["zstd"])).unwrap();
    assert_eq!(ids(&got), ["RUSTSEC-2026-0391", "RUSTSEC-2026-0410"]);
    assert_eq!(got[0].patched, [">= 0.14.3"], "the first database folder by name wins");
}

#[test]
fn a_missing_root_or_one_without_a_database_is_an_error() {
    let t = tempfile::tempdir().unwrap();
    assert!(load(&t.path().join("nope"), &names(&["zstd"])).is_err());
    fs::write(t.path().join("stray-file"), "x").unwrap();
    fs::create_dir(t.path().join(".hidden")).unwrap();
    assert!(load(t.path(), &names(&["zstd"])).is_err(), "a file and a dot folder are not databases");
}

#[test]
fn a_crate_with_no_folder_has_no_advisories() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir_all(t.path().join("db/crates")).unwrap();
    assert!(load(t.path(), &names(&["serde"])).unwrap().is_empty());
}

#[test]
fn a_name_that_is_not_a_plain_crate_name_is_never_a_path() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "x", "RUSTSEC-2025-0002.md", &advisory("RUSTSEC-2025-0002", "../x", &[]));
    fs::create_dir_all(t.path().join("x")).unwrap();
    fs::create_dir_all(t.path().join("db/crates/a/b")).unwrap();
    fs::write(t.path().join("db/crates/a/b/RUSTSEC-2025-0003.md"), advisory("RUSTSEC-2025-0003", "a/b", &[])).unwrap();
    assert!(load(t.path(), &names(&["../x", "a/b", "", ".", ".."])).unwrap().is_empty());
}

#[test]
fn a_name_with_a_dot_or_a_non_ascii_letter_is_skipped() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "a.b", "RUSTSEC-2025-0004.md", &advisory("RUSTSEC-2025-0004", "a.b", &[]));
    put(t.path(), "db", "zstdé", "RUSTSEC-2025-0005.md", &advisory("RUSTSEC-2025-0005", "zstdé", &[]));
    assert!(load(t.path(), &names(&["a.b", "zstdé"])).unwrap().is_empty());
}

#[test]
fn a_symlinked_crates_folder_is_not_followed() {
    let t = tempfile::tempdir().unwrap();
    put(&t.path().join("outside"), "db", "zstd", "RUSTSEC-2026-0014.md", &advisory("RUSTSEC-2026-0014", "zstd", &[]));
    fs::create_dir_all(t.path().join("root/db")).unwrap();
    std::os::unix::fs::symlink(t.path().join("outside/db/crates"), t.path().join("root/db/crates")).unwrap();
    assert!(load(&t.path().join("root"), &names(&["zstd"])).unwrap().is_empty());
}

#[test]
fn damaged_misfiled_misnamed_and_oversized_files_are_skipped() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0001.md", "not an advisory");
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0002.md", &advisory("RUSTSEC-2026-0002", "zstd-safe", &[]));
    put(t.path(), "db", "zstd", "notes.md", &advisory("RUSTSEC-2026-0003", "zstd", &[]));
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0004.txt", &advisory("RUSTSEC-2026-0004", "zstd", &[]));
    let big = advisory("RUSTSEC-2026-0005", "zstd", &[]) + &"x".repeat(MAX_ADVISORY as usize);
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0005.md", &big);
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0006.md", &advisory("RUSTSEC-2026-0006", "zstd", &[]));
    assert_eq!(ids(&load(t.path(), &names(&["zstd"])).unwrap()), ["RUSTSEC-2026-0006"]);
}

#[test]
fn symlinked_files_crate_folders_and_databases_are_not_followed() {
    let t = tempfile::tempdir().unwrap();
    let outside = t.path().join("outside");
    put(&outside, "db", "zstd", "RUSTSEC-2026-0007.md", &advisory("RUSTSEC-2026-0007", "zstd", &[]));
    let root = t.path().join("root");
    fs::create_dir_all(root.join("real/crates/serde")).unwrap();
    fs::create_dir_all(root.join("real/crates/zstd")).unwrap();
    std::os::unix::fs::symlink(outside.join("db"), root.join("linked-db")).unwrap();
    std::os::unix::fs::symlink(outside.join("db/crates/zstd/RUSTSEC-2026-0007.md"), root.join("real/crates/zstd/RUSTSEC-2026-0007.md")).unwrap();
    std::os::unix::fs::symlink(outside.join("db/crates/zstd"), root.join("real/crates/toml")).unwrap();
    assert!(load(&root, &names(&["zstd", "toml"])).unwrap().is_empty());
}

#[test]
fn marks_name_the_advisories_each_change_fixes() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 0.14.3"]));
    put(t.path(), "db", "serde", "RUSTSEC-2026-0500.md", &advisory("RUSTSEC-2026-0500", "serde", &[">= 9.0.0"]));
    let old = lock(&[("serde", "1.0.0"), ("zstd", "0.14.2"), ("gone", "1.0.0")]);
    let new = lock(&[("serde", "1.0.1"), ("zstd", "0.14.3"), ("added", "0.1.0")]);
    let got: Vec<(String, Vec<String>)> = marks(&old, &new, t.path()).unwrap().into_iter().map(|(c, f)| (c.name, f)).collect();
    let want: Vec<(String, Vec<String>)> = vec![("added".into(), vec![]), ("gone".into(), vec![]), ("serde".into(), vec![]), ("zstd".into(), vec!["RUSTSEC-2026-0391".into()])];
    assert_eq!(got, want);
}

#[test]
fn marks_without_changes_never_read_the_database() {
    let t = tempfile::tempdir().unwrap();
    let l = lock(&[("zstd", "0.14.3")]);
    assert!(marks(&l, &l, &t.path().join("nope")).unwrap().is_empty());
}

#[test]
fn marks_refuse_a_bad_lock_or_a_missing_database() {
    let t = tempfile::tempdir().unwrap();
    let old = lock(&[("zstd", "0.14.2")]);
    let new = lock(&[("zstd", "0.14.3")]);
    assert!(marks("[[package]\n", &new, t.path()).is_err());
    assert!(marks(&old, &new, &t.path().join("nope")).is_err(), "no database is an error, never 'fixes nothing'");
}
