//! Acceptance tests for task t14. Do not edit.
//! Fetched third-party files: kept outside the source tree, added only when packaging.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use gshank_core::FetchRecord;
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

/// (path, content) of every file in a stored artifact.
fn contents(d: &Dirs, artifact: &str) -> Vec<(String, Vec<u8>)> {
    use std::io::Read;
    let bytes = std::fs::read(d.artifacts.join(format!("{}.tar.zst", artifact.trim_start_matches("blake3:")))).unwrap();
    let mut ar = tar::Archive::new(zstd::Decoder::new(&bytes[..]).unwrap());
    ar.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let p = e.path().unwrap().display().to_string();
            let mut v = vec![];
            e.read_to_end(&mut v).unwrap();
            (p, v)
        })
        .collect()
}

#[test]
fn a_fetched_file_ships_at_its_place_and_the_build_never_sees_it() {
    let t = tempfile::tempdir().unwrap();
    // The repo's build script fails the build if the fetched file is anywhere in its tree.
    let build_rs = "fn main() { for p in [\"etc/lego\", \"lego\"] { assert!(!std::path::Path::new(p).exists(), \"the build saw {p}\"); } }\n";
    let (repo, commit) = repo(t.path(), &fetch_toml("", "etc/lego"), &[("build.rs", build_rs)]);
    let d = dirs(t.path());
    let f = fake();
    let b = release_build(&f, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).unwrap_or_else(|e| panic!("{e:#}"));
    let files = contents(&d, &b.artifact);
    assert!(files.iter().any(|(p, c)| p == "etc/lego" && c == b"LEGO"), "{:?}", files.iter().map(|f| &f.0).collect::<Vec<_>>());
    // The record comes from the server (the fake job wrote no records.json).
    assert_eq!(b.fetch, vec![FetchRecord { to: "etc/lego".into(), url: URL.into(), sha256: SHA.into(), size: 4, signed_by: None, packed_sha256: None }]);
}

#[test]
fn a_symlinked_folder_in_the_repo_cannot_redirect_a_download() {
    let t = tempfile::tempdir().unwrap();
    let outside = t.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let (repo, commit) = repo(t.path(), &fetch_toml("", "etc/lego"), &[("etc", &format!("->{}", outside.display()))]);
    let d = dirs(t.path());
    let f = fake();
    let r = release_build(&f, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {});
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "nothing was written through the link ({:?})", r.as_ref().err().map(|e| format!("{e:#}")));
    let plain = f.plain_parent.lock().unwrap();
    assert!(!plain.is_empty() && plain.iter().all(|&p| p), "the download folder has no link in its path: {:?}", f.dests.lock().unwrap());
}

#[test]
fn a_download_inside_an_included_folder_ships_beside_the_repo_files() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), &fetch_toml("\"etc\"", "etc/lego"), &[("etc/lego.toml", "x = 1\n")]);
    let d = dirs(t.path());
    let b = release_build(&fake(), &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).unwrap_or_else(|e| panic!("{e:#}"));
    let names: Vec<String> = contents(&d, &b.artifact).into_iter().map(|f| f.0).collect();
    assert!(names.contains(&"etc/lego".to_string()) && names.contains(&"etc/lego.toml".to_string()), "{names:?}");
}

#[test]
fn a_download_onto_a_repo_file_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), &fetch_toml("\"etc\"", "etc/lego"), &[("etc/lego", "the repo's own\n")]);
    let d = dirs(t.path());
    let e = release_build(&fake(), &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
    let m = format!("{e:#}");
    assert!(m.contains("etc/lego") && m.contains("twice"), "{m}");
}

#[test]
fn downloads_may_not_land_in_deploy_or_bin() {
    for to in ["deploy/install.sh", "deploy/health.sh", "deploy", "bin/hello", "bin"] {
        let e = gshank_core::config::Config::parse(&fetch_toml("", to)).err().unwrap_or_else(|| panic!("{to} accepted"));
        assert!(format!("{e:#}").contains(to), "{to}: {e:#}");
    }
    for to in ["etc/lego", "share/deploy/x", "binaries/x", "lego"] {
        gshank_core::config::Config::parse(&fetch_toml("", to)).unwrap_or_else(|e| panic!("{to}: {e:#}"));
    }
}

#[test]
fn a_download_that_produced_no_file_fails_the_build() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), &fetch_toml("", "etc/lego"), &[]);
    let d = dirs(t.path());
    let f = FakeFetch { dests: Mutex::new(vec![]), plain_parent: Mutex::new(vec![]), write: false };
    let e = release_build(&f, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
    let m = format!("{e:#}");
    assert!(m.contains("downloaded file for etc/lego is missing or not a plain file"), "{m}");
}

/// release.json is written by the export job's user. The server checks the fetch list in it
/// again and works out every path itself.
#[test]
fn the_server_rechecks_the_fetch_list_it_reads_back() {
    struct Tamper(FakeFetch);
    impl Runner for Tamper {
        fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
            let dir = &d.job(tag);
            let r = self.0.run(d, tag, job)?;
            if matches!(job.action, Action::Export { .. }) {
                let p = dir.join("release.json");
                let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p)?)?;
                v["fetch"][0]["to"] = "../../escape".into();
                std::fs::remove_file(&p)?;
                std::fs::write(&p, serde_json::to_vec(&v)?)?;
            }
            Ok(r)
        }
    }
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), &fetch_toml("", "etc/lego"), &[]);
    let d = dirs(t.path());
    let f = Tamper(fake());
    let e = release_build(&f, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
    assert!(format!("{e:#}").contains("plain relative path"), "{e:#}");
    assert!(f.0.dests.lock().unwrap().is_empty(), "nothing was downloaded");
}
