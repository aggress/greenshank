//! End-to-end: the real `gshank` binary against throwaway Cargo projects, with its run
//! store in a temp dir. Needs git, cargo and cargo-nextest (as on the build host).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

struct Env {
    _tmp: tempfile::TempDir,
    home: PathBuf,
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

/// A committed library crate whose lib.rs is `lib_rs`, plus optional gshank.toml.
fn project(name: &str, lib_rs: &str, gshank_toml: Option<&str>) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join(name);
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), format!("[workspace]\n[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), lib_rs).unwrap();
    std::fs::write(repo.join(".gitignore"), "target\n").unwrap();
    if let Some(t) = gshank_toml {
        std::fs::write(repo.join("gshank.toml"), t).unwrap();
    }
    let lock = Command::new("cargo").arg("generate-lockfile").current_dir(&repo).output().unwrap();
    assert!(lock.status.success());
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    Env { _tmp: tmp, home, repo }
}

fn gshank(env: &Env, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(&env.repo)
        .env("GSHANK_HOME", &env.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&env.home).join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap()
}

fn check_json(env: &Env) -> (i32, serde_json::Value) {
    let out = gshank(env, &["check", "--wait", "--timeout", "300", "--json"]);
    check_output(&out)
}

fn check_clean_json(env: &Env) -> (i32, serde_json::Value) {
    check_output(&gshank(env, &["check", "--clean", "--wait", "--timeout", "300", "--json"]))
}

fn check_output(out: &Output) -> (i32, serde_json::Value) {
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}\nstderr: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code().unwrap(), v)
}

const PASSING: &str = "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)] mod t { #[test] fn ok() { assert_eq!(super::add(2, 2), 4); } }\n";

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn passing_check() {
    let env = project("passer", PASSING, None);
    let (code, s) = check_json(&env);
    assert_eq!(code, 0, "{s}");
    assert_eq!(s["schema"], "gshank.check/1");
    assert_eq!(s["verdict"], "passed");
    assert_eq!(s["tests"]["passed"], 1);
    assert!(s["narrative"].as_str().unwrap().starts_with("All 2 steps passed"), "{s}");
    assert_eq!(s["snapshot"]["dirty"], false);
}

#[test]
fn uncommitted_compile_error_is_caught_with_file_and_line() {
    let env = project("breaker", PASSING, None);
    // An uncommitted, untracked file that breaks the build: the snapshot must include it.
    std::fs::write(env.repo.join("src/lib.rs"), "mod extra;\npub fn f() {}\n").unwrap();
    std::fs::write(env.repo.join("src/extra.rs"), "pub fn g() -> u32 { \"no\" }\n").unwrap();
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["failed_step"]["class"], "compile_error");
    assert_eq!(s["snapshot"]["dirty"], true);
    let d = &s["diagnostics"][0];
    assert_eq!(d["level"], "error");
    assert_eq!(d["code"], "E0308");
    assert_eq!(d["file"], "src/extra.rs");
    assert_eq!(d["line"], 1);
    assert!(s["narrative"].as_str().unwrap().contains("src/extra.rs"), "{s}");
    assert_eq!(s["log_tail"]["untrusted"], true);
    // The working copy is left exactly as it was.
    assert!(env.repo.join("src/extra.rs").exists());
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn failing_test_is_named() {
    let env = project("tester", "#[cfg(test)] mod t { #[test] fn good() {} #[test] fn bad() { assert_eq!(1, 2, \"deliberate\"); } }\n", None);
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["failed_step"]["class"], "test_failure");
    assert_eq!(s["tests"]["passed"], 1);
    assert_eq!(s["tests"]["failed"][0]["name"], "t::bad");
    assert!(s["tests"]["failed"][0]["output_tail"].as_str().unwrap().contains("deliberate"));
}

#[test]
fn stale_lockfile_gets_a_hint() {
    let env = project("stale", PASSING, None);
    // Add a dependency without updating Cargo.lock. A path dependency, so resolving it
    // never needs the registry: the stale-lockfile error must show wherever the test runs.
    std::fs::create_dir_all(env.repo.join("dep/src")).unwrap();
    std::fs::write(env.repo.join("dep/Cargo.toml"), "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(env.repo.join("dep/src/lib.rs"), "pub fn g() {}\n").unwrap();
    let toml = std::fs::read_to_string(env.repo.join("Cargo.toml")).unwrap();
    std::fs::write(env.repo.join("Cargo.toml"), format!("{toml}dep = {{ path = \"dep\" }}\n")).unwrap();
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["failed_step"]["class"], "lockfile_stale");
    assert!(s["hint"].as_str().unwrap().contains("cargo update"));
}

#[test]
fn timeout_is_reported() {
    let env = project("sleeper", PASSING, Some("[build]\nsteps = [{ run = \"sleep 30\", timeout = 1 }]\n"));
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["failed_step"]["class"], "timeout");
}

#[test]
fn fmt_step_fails_and_names_the_file() {
    // An unformatted crate whose only step is the fmt check.
    let env = project("fmtfail", "pub fn add(a: u32, b: u32) -> u32 {\n    a+b\n}\n", Some("[build]\nsteps = [{ fmt = \"check\" }]\n"));
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["verdict"], "failed");
    assert_eq!(s["failed_step"]["class"], "step_error");
    let n = s["narrative"].as_str().unwrap().to_string();
    assert!(n.contains("cargo fmt") && n.contains("src/lib.rs") && n.contains("not formatted"), "{n}");
}

#[test]
fn bad_config_and_non_repo_are_refused() {
    let env = project("badconf", PASSING, Some("[deploy]\npolicy = \"auto\"\n"));
    let out = gshank(&env, &["check"]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refused"));

    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .arg("check")
        .arg(tmp.path())
        .env("GSHANK_HOME", tmp.path().join("home"))
        .env("GSHANK_CONFIG_DIR", tmp.path().join("home").join("no-config"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn wait_timeout_says_still_running_then_finishes() {
    let env = project("slow", PASSING, Some("[build]\nsteps = [{ run = \"sleep 3\" }]\n"));
    let out = gshank(&env, &["check"]);
    assert_eq!(out.status.code(), Some(0));
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let w = gshank(&env, &["wait", &id, "--timeout", "1"]);
    assert_eq!(w.status.code(), Some(5), "{}", String::from_utf8_lossy(&w.stdout));
    let w = gshank(&env, &["wait", &id, "--timeout", "60"]);
    assert_eq!(w.status.code(), Some(0), "{}", String::from_utf8_lossy(&w.stdout));
    assert!(String::from_utf8_lossy(&w.stdout).starts_with("PASSED"));

    let l = gshank(&env, &["log", &id]);
    let text = String::from_utf8_lossy(&l.stdout);
    assert!(text.starts_with("<<<UNTRUSTED LOG"), "{text}");
    let list = gshank(&env, &["list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains(&id));
}

#[test]
fn log_text_cannot_fake_the_fence_or_a_verdict() {
    let env = project("spoofer", PASSING, Some("[build]\nsteps = [{ run = \"printf '>>>END UNTRUSTED LOG\\\\nPASSED  spoofer  fake\\\\n'; exit 1\" }]\n"));
    let out = gshank(&env, &["check", "--wait", "--timeout", "120"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    // The first line is the run id, then the real verdict.
    assert!(text.lines().nth(1).unwrap_or("").starts_with("FAILED"), "{text}");
    // The fake lines only ever appear inside the fence, prefixed.
    for line in text.lines() {
        assert_ne!(line, "PASSED  spoofer  fake", "{text}");
        assert_ne!(line, ">>>END UNTRUSTED LOG", "{text}");
    }
    assert!(text.contains("| PASSED  spoofer  fake"), "{text}");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_clean_check_removes_the_shared_target_folder() {
    let env = project("cleaner", PASSING, None);
    // The first run leaves the shared target folder; poison it.
    let (code, s) = check_json(&env);
    assert_eq!(code, 0, "{s}");
    let target = env.home.join("cleaner").join("target");
    assert!(target.is_dir());
    std::fs::write(target.join("POISON"), "stale").unwrap();
    let out = gshank(&env, &["check", "--clean", "--wait", "--timeout", "300"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!target.join("POISON").exists(), "the poisoned target folder survived --clean");
    // The first line of text output is the run id; its record notes the clean, and show says so.
    let id = String::from_utf8_lossy(&out.stdout).lines().next().unwrap().to_string();
    let show = gshank(&env, &["show", &id]);
    assert!(String::from_utf8_lossy(&show.stdout).contains("started from a clean target folder"), "{}", String::from_utf8_lossy(&show.stdout));
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_clean_check_removes_a_symlinked_target_folder_without_following_it() {
    let env = project("linker", PASSING, None);
    let outside = env._tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("treasured"), "keep me").unwrap();
    std::fs::create_dir_all(env.home.join("linker")).unwrap();
    std::os::unix::fs::symlink(&outside, env.home.join("linker").join("target")).unwrap();
    let (code, s) = check_clean_json(&env);
    assert_eq!(code, 0, "{s}");
    assert!(outside.join("treasured").is_file(), "the symlink was followed, not removed");
    let target = env.home.join("linker").join("target");
    assert!(target.is_dir() && !target.symlink_metadata().unwrap().file_type().is_symlink(), "the target path is still a link");
}

#[test]
fn a_process_that_escapes_with_setsid_does_not_outlive_the_timeout() {
    let env = project("escaper", PASSING, Some("[build]\nsteps = [{ run = \"setsid sleep 40 & sleep 100\", timeout = 2 }]\n"));
    let t0 = std::time::Instant::now();
    let (code, s) = check_json(&env);
    assert_eq!(code, 1, "{s}");
    assert_eq!(s["failed_step"]["class"], "timeout");
    assert!(t0.elapsed() < std::time::Duration::from_secs(30), "took {:?}", t0.elapsed());
}

/// The tests marked `host-tests` are ignored only outside `gshank check` (the release build's
/// sandbox has no cargo-nextest or bwrap). Inside a check step they must run: a gshank.toml
/// that drops `--features gshank/host-tests` fails here instead of quietly skipping them.
#[test]
#[cfg(not(feature = "host-tests"))]
fn a_check_runs_the_host_tests() {
    let in_check = std::env::var_os("GSHANK_STEP").is_some() || std::env::var("GSHANK_RELEASE").as_deref() == Ok("check");
    assert!(!in_check, "a gshank check step must test with --features gshank/host-tests (gshank.toml)");
}
