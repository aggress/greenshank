//! Acceptance tests for task t13. Do not edit.

use std::path::{Path, PathBuf};
use std::process::Command;

use gshank_server::build::{Direct, Dirs, JOB_TIMEOUT_EXIT, TestSettings, Timeout, job_exit_code, release_build, unit_verdict};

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

/// A one-binary crate whose src/main.rs is `main_rs`, committed. Returns (repo, commit).
fn repo(root: &Path, main_rs: &str) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), main_rs).unwrap();
    std::fs::write(r.join("deploy/health.sh"), "echo ok\n").unwrap();
    std::fs::write(r.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\n").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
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
        fetch_hosts: vec![],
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

fn artifact_path(d: &Dirs, artifact: &str) -> PathBuf {
    d.artifacts.join(format!("{}.tar.zst", artifact.trim_start_matches("blake3:")))
}

/// Two builds of one commit make byte-identical artifacts and so share one stored file. The
/// second build's tests fail (they fail only for the release named "bad"). The first build's
/// artifact must survive: its deploys and rollbacks point at it.
#[test]
fn a_failing_rebuild_never_deletes_an_earlier_builds_artifact() {
    let t = tempfile::tempdir().unwrap();
    let main = "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn not_bad() {\n        assert_ne!(std::env::var(\"GSHANK_RELEASE\").unwrap(), \"bad\");\n    }\n}\n";
    let (repo, commit) = repo(t.path(), main);
    let d = dirs(t.path());
    let url = repo.display().to_string();
    let good = release_build(&Direct, &d, 1, "hello", &url, &commit, "v1", &TestSettings::default(), |_| {}).unwrap();
    let kept = artifact_path(&d, &good.artifact);
    let before = std::fs::read(&kept).unwrap();
    let e = release_build(&Direct, &d, 2, "hello", &url, &commit, "bad", &TestSettings::default(), |_| {}).err().expect("the second build's tests fail");
    assert!(format!("{e:#}").contains("the project's tests failed"), "{e:#}");
    assert_eq!(std::fs::read(&kept).expect("the first build's artifact still exists"), before);
}

/// A failed build step shows the end of its log in the order it was written.
#[test]
fn a_failed_build_shows_its_log_in_order() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), "fn main() {\n    let x: u32 = \"not a number\";\n    println!(\"{x}\");\n}\n");
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    let msg = format!("{e:#}");
    let first = msg.find("error[E0308]").unwrap_or_else(|| panic!("the compiler error is shown: {msg}"));
    let last = msg.find("could not compile").unwrap_or_else(|| panic!("cargo's last line is shown: {msg}"));
    assert!(first < last, "oldest line first: {msg}");
}

/// A test run whose log is far bigger than 1 MB still yields a summary of the failure.
#[test]
fn a_huge_test_log_still_gives_a_summary() {
    let t = tempfile::tempdir().unwrap();
    let main = "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn loud() {\n        let line = \"x\".repeat(1000);\n        for _ in 0..3000 {\n            println!(\"{line}\");\n        }\n        panic!(\"loud and broken\");\n    }\n}\n";
    let (repo, commit) = repo(t.path(), main);
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    let msg = format!("{e:#}");
    assert!(msg.contains("the project's tests failed"), "{msg}");
    assert!(msg.contains("test result: FAILED"), "{msg}");
    assert!(msg.contains("panicked at"), "{msg}");
    assert!(msg.len() < 16 * 1024, "the summary stays small: {} bytes", msg.len());
}

#[test]
fn only_a_real_timeout_gives_the_timeout_exit_code() {
    assert_eq!(JOB_TIMEOUT_EXIT, 124);
    assert_eq!(job_exit_code(&Ok(0)), 0);
    assert_eq!(job_exit_code(&Ok(101)), 101);
    assert_ne!(job_exit_code(&Ok(124)), 124, "a command can't claim the timeout code");
    assert_eq!(job_exit_code(&Err(anyhow::Error::new(Timeout { secs: 5 }))), 124);
    assert_eq!(job_exit_code(&Err(anyhow::anyhow!("job.json is missing"))), 1);
}

#[test]
fn the_unit_verdict_reports_timeouts() {
    assert_eq!(unit_verdict("0 success"), (true, false));
    assert_eq!(unit_verdict("0 success\n"), (true, false));
    assert_eq!(unit_verdict("1 exit-code"), (false, false));
    assert_eq!(unit_verdict("124 exit-code"), (false, true));
    assert_eq!(unit_verdict("9 timeout"), (false, true));
    assert_eq!(unit_verdict(""), (false, false));
    assert_eq!(unit_verdict("success 0"), (false, false));
}
