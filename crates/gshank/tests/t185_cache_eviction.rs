//! The cache cap end to end: after a passing check, the clean-up that follows the saved verdict
//! takes an idle folder's `target/` and says so in `runs/cache.log`; `gshank doctor`
//! reports every folder's size and last use, and refuses `idle_days = 0`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

const PASSING: &str = "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)] mod t { #[test] fn ok() { assert_eq!(super::add(2, 2), 4); } }\n";

struct Env {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    config: PathBuf,
    repo: PathBuf,
}

fn git(dir: &Path, args: &[&str]) {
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
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn project(name: &str) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let config = tmp.path().join("config");
    let repo = tmp.path().join(name);
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), format!("[workspace]\n[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), PASSING).unwrap();
    std::fs::write(repo.join(".gitignore"), "target\n").unwrap();
    let lock = Command::new("cargo").arg("generate-lockfile").current_dir(&repo).output().unwrap();
    assert!(lock.status.success());
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    Env { _tmp: tmp, home, config, repo }
}

fn gshank(env: &Env, args: &[&str]) -> Output {
    Command::new(BIN).args(args).current_dir(&env.repo).env("GSHANK_HOME", &env.home).env("GSHANK_CONFIG_DIR", &env.config).env_remove("SSH_AUTH_SOCK").output().unwrap()
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn an_idle_folder_loses_its_target_and_doctor_says_so() {
    let env = project("checker");
    // A second, stale project folder: a target with a file, a run.lock 5 days old.
    let old = env.home.join("stale");
    std::fs::create_dir_all(old.join("target/debug")).unwrap();
    std::fs::write(old.join("target/debug/blob"), vec![7u8; 4096]).unwrap();
    let lock = std::fs::File::create(old.join("run.lock")).unwrap();
    lock.set_modified(SystemTime::now() - Duration::from_secs(5 * 86_400)).unwrap();

    let out = gshank(&env, &["check", "--wait", "--timeout", "300", "--json"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let s: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}\nstderr: {}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(s["verdict"], "passed", "{s}");

    // The clean-up runs after the verdict is saved, in the background run, so `check --wait`
    // returned before it ended. The one allowed wait here: poll for the removal line.
    let log = env.home.join("runs").join("cache.log");
    let mut line: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while line.is_none() {
        if let Ok(t) = std::fs::read_to_string(&log) {
            line = t.lines().find(|l| l.contains(" removed stale/target (")).map(str::to_string);
        }
        if line.is_none() {
            assert!(Instant::now() < deadline, "no removal line in cache.log after 30 s");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let line = line.unwrap();

    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1, "exactly one line: {line}");
    let i = line.find(" removed stale/target (").unwrap();
    let at = &line[..i];
    assert!(at.len() == 20 && at.contains('T') && at.ends_with('Z'), "no RFC 3339 time: {line}");
    assert!(line[i..].ends_with("): unused for 5 days"), "{line}");
    assert!(line[i..].contains(" MB): unused"), "{line}");

    assert!(!old.join("target").exists(), "the stale target/ survived");
    assert!(old.join("run.lock").exists(), "run.lock must stay");
    assert!(env.home.join("checker").join("target").is_dir(), "the checked project's own target/ stays");

    let t = String::from_utf8_lossy(&gshank(&env, &["doctor"]).stdout).to_string();
    assert!(t.contains("note  check caches:"), "{t}");
    assert!(!t.lines().any(|l| l.starts_with("FAIL check caches")), "{t}");
    assert!(t.lines().any(|l| l.trim_start().starts_with("checker ") && l.contains("used today")), "{t}");
    assert!(t.lines().any(|l| l.trim_start().starts_with("stale ") && l.contains("used 5 days ago")), "{t}");

    std::fs::write(env.config.join("config.toml"), "[cache]\nidle_days = 0\n").unwrap();
    let t = String::from_utf8_lossy(&gshank(&env, &["doctor"]).stdout).to_string();
    assert!(t.lines().any(|l| l.starts_with("FAIL check caches") && l.contains("idle_days")), "{t}");
    assert!(!t.contains("note  check caches:"), "{t}");
}
