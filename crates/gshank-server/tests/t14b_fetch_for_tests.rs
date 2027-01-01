//! A release's checked downloads are given to its tests, read-only copies under
//! `GSHANK_FETCH_DIR`, after the artifact is staged (shop's DuckDB extension).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use gshank_server::build::{Action, Direct, Dirs, Job, JobResult, Runner, TestSettings, release_build};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// sha256 of `LEGO`, the bytes every fake download writes.
const SHA: &str = "901c762b83d4d1124a987154336e86fc741dc4103e44b6b468b1fe7291fdac07";
const URL: &str = "https://files.example/lego";

/// A one-binary crate with `gshank_toml` as its gshank.toml, `files` written (path, content;
/// content "->target" makes a symlink), committed. Returns (repo, commit).
fn repo(root: &Path, gshank_toml: &str, files: &[(&str, &str)]) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("gshank.toml"), gshank_toml).unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    for (p, c) in files {
        let p = r.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        match c.strip_prefix("->") {
            Some(t) => std::os::unix::fs::symlink(t, &p).unwrap(),
            None => std::fs::write(&p, c).unwrap(),
        }
    }
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    let c = git(&r, &["rev-parse", "HEAD"]);
    (r, c)
}

fn toolchain() -> PathBuf {
    PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf()
}

fn dirs(root: &Path) -> Dirs {
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain: toolchain(),
        artifacts: root.join("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec!["files.example".into()],
        fetch_max_mb: 200,
        fetch_keys: std::collections::BTreeMap::new(),
        repo_keys: None,
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
    };
    for p in [&d.mirrors, &d.builds, &d.steps, &d.cargo_home, &d.artifacts] {
        std::fs::create_dir_all(p).unwrap();
    }
    d
}

/// Every step runs for real except downloads: a Fetch job writes `LEGO` at the `dest` the
/// server chose (as the real job would after checking the sha256), and records each dest.
struct FakeFetch {
    dests: Mutex<Vec<PathBuf>>,
    /// For each download, whether its folder's path had no symlink in it at fetch time.
    plain_parent: Mutex<Vec<bool>>,
    write: bool,
}
impl Runner for FakeFetch {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        let dir = &d.job(tag);
        if let Action::Fetch { dest, .. } = &job.action {
            std::fs::create_dir_all(dir)?;
            self.dests.lock().unwrap().push(dest.clone());
            if self.write {
                let parent = dest.parent().unwrap();
                std::fs::create_dir_all(parent)?;
                self.plain_parent.lock().unwrap().push(std::fs::canonicalize(parent)? == parent);
                std::fs::write(dest, b"LEGO")?;
            }
            return Ok(JobResult { ok: true, timed_out: false, records: vec![] });
        }
        Direct.run(d, tag, job)
    }
}
fn fake() -> FakeFetch {
    FakeFetch { dests: Mutex::new(vec![]), plain_parent: Mutex::new(vec![]), write: true }
}

fn fetch_toml(include: &str, to: &str) -> String {
    format!("[release]\nbinaries = [\"hello\"]\ninclude = [{include}]\n\n[[release.fetch]]\nurl = \"{URL}\"\nsha256 = \"{SHA}\"\nto = \"{to}\"\n")
}

#[test]
fn the_tests_see_the_checked_downloads_under_gshank_fetch_dir() {
    let t = tempfile::tempdir().unwrap();
    let test_rs = "#[test]\nfn sees_the_download() {\n    let d = std::env::var(\"GSHANK_FETCH_DIR\").expect(\"GSHANK_FETCH_DIR\");\n    assert_eq!(std::fs::read(format!(\"{d}/lib/duckdb/icu\")).unwrap(), b\"LEGO\");\n    assert!(std::fs::write(format!(\"{d}/lib/duckdb/icu\"), b\"x\").is_err(), \"read-only\");\n}\n";
    let (r1, commit) = repo(t.path(), &fetch_toml("", "lib/duckdb/icu"), &[("tests/fetched.rs", test_rs)]);
    let d = dirs(t.path());
    let f = fake();
    let mut said = vec![];
    let b = release_build(&f, &d, 1, "hello", &r1.display().to_string(), &commit, "v1", &TestSettings::default(), |l| said.push(l.to_string()))
        .unwrap_or_else(|e| panic!("{e:#}\n{said:?}"));
    assert!(said.iter().any(|l| l == "test (gshank-build, no network): passed"), "{said:?}");
    assert_eq!(b.fetch.len(), 1);
    // A release that fetches nothing gets no GSHANK_FETCH_DIR.
    let t2 = tempfile::tempdir().unwrap();
    let none_rs = "#[test]\nfn no_dir() { assert!(std::env::var_os(\"GSHANK_FETCH_DIR\").is_none()); }\n";
    let (repo2, commit2) = repo(t2.path(), "[release]\nbinaries = [\"hello\"]\n", &[("tests/none.rs", none_rs)]);
    let d = dirs(t2.path());
    release_build(&fake(), &d, 2, "hello", &repo2.display().to_string(), &commit2, "v1", &TestSettings::default(), |_| {}).unwrap_or_else(|e| panic!("{e:#}"));
}

#[test]
fn a_gzip_entry_is_checked_both_ways() {
    let bad = "[release]\nbinaries = [\"hello\"]\n\n[[release.fetch]]\nurl = \"https://files.example/icu.gz\"\nsha256 = \"SHA\"\ngunzip_sha256 = \"ABC\"\nto = \"lib/icu\"\n"
        .replace("SHA", SHA);
    assert!(gshank_core::Config::parse(&bad).is_err(), "gunzip_sha256 must be 64 hex");
    let good = bad.replace("ABC", &"a".repeat(64));
    let c = gshank_core::Config::parse(&good).unwrap();
    assert_eq!(c.release.fetch[0].gunzip_sha256.as_deref(), Some("a".repeat(64).as_str()));
}

/// Build 27: the export step dropped `gunzip_sha256`, so the download was never
/// unpacked and the tests (and the release) got the still-gzipped bytes. The real export
/// must pass it through to the fetch job, and the record must name the unpacked file.
#[test]
fn a_gzip_entry_reaches_the_fetch_job_and_its_record() {
    struct Gz(Mutex<Vec<Option<String>>>);
    impl Runner for Gz {
        fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
            let dir = &d.job(tag);
            if let Action::Fetch { dest, gunzip, .. } = &job.action {
                std::fs::create_dir_all(dir)?;
                self.0.lock().unwrap().push(gunzip.clone());
                std::fs::create_dir_all(dest.parent().unwrap())?;
                std::fs::write(dest, b"LEGO")?;
                return Ok(JobResult { ok: true, timed_out: false, records: vec![] });
            }
            Direct.run(d, tag, job)
        }
    }
    // The fake writes `LEGO` as the unpacked file, so SHA is the unpacked hash here.
    let packed = "c".repeat(64);
    let toml = format!("{}gunzip_sha256 = \"{SHA}\"\n", fetch_toml("", "lib/duckdb/icu").replace(SHA, &packed));
    let t = tempfile::tempdir().unwrap();
    let (r, commit) = repo(t.path(), &toml, &[]);
    let d = dirs(t.path());
    let f = Gz(Mutex::new(vec![]));
    let b = release_build(&f, &d, 1, "hello", &r.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).unwrap_or_else(|e| panic!("{e:#}"));
    assert_eq!(*f.0.lock().unwrap(), vec![Some(SHA.to_string())]);
    assert_eq!(b.fetch[0].sha256, SHA);
    assert_eq!(b.fetch[0].packed_sha256.as_deref(), Some(packed.as_str()));
}
