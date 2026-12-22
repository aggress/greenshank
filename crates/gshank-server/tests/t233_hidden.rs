//! t233 hidden tests (Gate row: what the approver sees on the approval page). Held out from whoever
//! writes the code; it is copied in next to the given target and run.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use gshank_server::advisorydb::{MAX_ADVISORY, load, marks};

fn advisory(id: &str, package: &str, patched: &[&str], extra: &str) -> String {
    let p: Vec<String> = patched.iter().map(|r| format!("{r:?}")).collect();
    format!("```toml\n[advisory]\nid = \"{id}\"\npackage = \"{package}\"\n{extra}\n[versions]\npatched = [{}]\n```\n", p.join(", "))
}

fn put(root: &Path, db: &str, krate: &str, file: &str, text: &str) {
    let d = root.join(db).join("crates").join(krate);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(file), text).unwrap();
}

fn one(n: &str) -> BTreeSet<String> {
    BTreeSet::from([n.to_string()])
}

fn lock(n: &str, v: &str) -> String {
    format!("version = 4\n\n[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n")
}

#[test]
fn the_first_database_by_name_wins_whatever_order_they_were_made_in() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "z-db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 9.0.0"], ""));
    put(t.path(), "a-db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 0.14.3"], ""));
    let got = load(t.path(), &one("zstd")).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].patched, [">= 0.14.3"]);
}

#[test]
fn a_file_exactly_at_the_limit_is_read() {
    let t = tempfile::tempdir().unwrap();
    let mut text = advisory("RUSTSEC-2026-0008", "zstd", &[], "");
    text.push_str(&"x".repeat(MAX_ADVISORY as usize - text.len()));
    assert_eq!(text.len() as u64, MAX_ADVISORY);
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0008.md", &text);
    assert_eq!(load(t.path(), &one("zstd")).unwrap().len(), 1);
}

#[test]
fn a_dot_database_and_a_crate_path_that_is_a_file_are_skipped() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), ".partial", "zstd", "RUSTSEC-2026-0009.md", &advisory("RUSTSEC-2026-0009", "zstd", &[], ""));
    fs::create_dir_all(t.path().join("db/crates")).unwrap();
    fs::write(t.path().join("db/crates/zstd"), "a file").unwrap();
    assert!(load(t.path(), &one("zstd")).unwrap().is_empty());
}

#[test]
fn an_unreadable_crate_folder_is_an_error_not_silence() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0010.md", &advisory("RUSTSEC-2026-0010", "zstd", &[], ""));
    let d = t.path().join("db/crates/zstd");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    let r = load(t.path(), &one("zstd"));
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    let e = r.unwrap_err();
    assert!(e.contains("zstd"), "the error names the path: {e}");
}

#[test]
fn a_withdrawn_advisory_marks_nothing() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0011.md", &advisory("RUSTSEC-2026-0011", "zstd", &[">= 0.14.3"], "withdrawn = \"2026-10-01\""));
    let got = marks(&lock("zstd", "0.14.2"), &lock("zstd", "0.14.3"), t.path()).unwrap();
    assert_eq!(got.len(), 1);
    assert!(got[0].1.is_empty(), "{got:?}");
}

#[test]
fn a_removal_of_an_affected_version_counts_as_a_fix() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0012.md", &advisory("RUSTSEC-2026-0012", "zstd", &[">= 0.14.3"], ""));
    let got = marks(&lock("zstd", "0.14.2"), "version = 4\n", t.path()).unwrap();
    assert_eq!(got[0].1, ["RUSTSEC-2026-0012"]);
}

#[test]
fn a_real_cargo_deny_database_name_is_read() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "github.com-a946fc29ac602819", "zstd", "RUSTSEC-2026-0015.md", &advisory("RUSTSEC-2026-0015", "zstd", &[], ""));
    assert_eq!(load(t.path(), &one("zstd")).unwrap().len(), 1);
}

#[test]
fn an_unreadable_advisory_file_is_an_error_naming_it() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0013.md", &advisory("RUSTSEC-2026-0013", "zstd", &[], ""));
    let f = t.path().join("db/crates/zstd/RUSTSEC-2026-0013.md");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
    let r = load(t.path(), &one("zstd"));
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    let e = r.unwrap_err();
    assert!(e.contains("RUSTSEC-2026-0013"), "{e}");
}

#[test]
fn no_crates_still_needs_a_database() {
    let t = tempfile::tempdir().unwrap();
    assert!(load(t.path(), &BTreeSet::new()).is_err());
    fs::create_dir(t.path().join("db")).unwrap();
    assert!(load(t.path(), &BTreeSet::new()).unwrap().is_empty());
}

#[test]
fn one_byte_over_the_limit_is_skipped() {
    let t = tempfile::tempdir().unwrap();
    let mut text = advisory("RUSTSEC-2026-0016", "zstd", &[], "");
    text.push_str(&"x".repeat(MAX_ADVISORY as usize + 1 - text.len()));
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0016.md", &text);
    assert!(load(t.path(), &one("zstd")).unwrap().is_empty());
}

#[test]
fn a_file_that_is_not_utf8_is_skipped() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("db/crates/zstd");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("RUSTSEC-2026-0017.md"), b"```toml\n\xff\n```\n").unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0018.md", &advisory("RUSTSEC-2026-0018", "zstd", &[], ""));
    assert_eq!(load(t.path(), &one("zstd")).unwrap().len(), 1);
}

#[test]
fn marks_never_read_an_unchanged_crates_folder() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "serde", "RUSTSEC-2026-0019.md", &advisory("RUSTSEC-2026-0019", "serde", &[], ""));
    let d = t.path().join("db/crates/serde");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    let old = "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"zstd\"\nversion = \"0.14.2\"\n";
    let new = "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"zstd\"\nversion = \"0.14.3\"\n";
    let r = marks(old, new, t.path());
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(r.unwrap().len(), 1);
}

#[test]
fn two_files_with_one_id_in_a_folder_keep_the_first_by_file_name() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0391.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 0.14.3"], ""));
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0391-copy.md", &advisory("RUSTSEC-2026-0391", "zstd", &[">= 9.0.0"], ""));
    let got = load(t.path(), &one("zstd")).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].patched, [">= 9.0.0"], "RUSTSEC-2026-0391-copy.md sorts first");
}

#[test]
fn a_fifo_named_like_an_advisory_is_skipped_not_waited_on() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "db", "zstd", "RUSTSEC-2026-0001.md", &advisory("RUSTSEC-2026-0001", "zstd", &[], ""));
    let fifo = t.path().join("db/crates/zstd/RUSTSEC-2026-0002.md");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let got = load(t.path(), &one("zstd")).unwrap();
    assert_eq!(got.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["RUSTSEC-2026-0001"]);
}
