//! t67: `gshank show` on a finished run ends with `unit: gshank-check-<id>` when the run
//! had a systemd user unit, so a reader can find it in the journal. `unit` is read from the
//! run's own run.json, whatever the host supports (the store is in a temp dir).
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

/// A committed library crate that builds and tests cleanly.
fn project(name: &str) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join(name);
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), format!("[workspace]\n[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[cfg(test)] mod t { #[test] fn ok() { assert_eq!(super::add(2, 2), 4); } }\n").unwrap();
    std::fs::write(repo.join(".gitignore"), "target\n").unwrap();
    let lock = Command::new("cargo").arg("generate-lockfile").current_dir(&repo).output().unwrap();
    assert!(lock.status.success());
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    let home = tmp.path().join("home");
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

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn t67_show_unit() {
    let env = project("unitpass");
    let out = gshank(&env, &["check", "--wait", "--timeout", "300"]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let id = text.lines().next().unwrap().to_string();
    // The summary follows the id: the verdict is still line 2.
    assert!(text.lines().nth(1).unwrap_or("").starts_with("PASSED"), "{text}");

    // The run's own record says whether it had a systemd user unit.
    let run = env.home.join("runs").join(&id);
    let rec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(run.join("run.json")).unwrap()).unwrap();
    let unit = rec.get("unit").and_then(|v| v.as_str());

    let show = gshank(&env, &["show", &id]);
    assert_eq!(show.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&show.stderr));
    let stext = String::from_utf8_lossy(&show.stdout).to_string();
    let lines: Vec<&str> = stext.lines().collect();
    assert!(lines.first().map_or("", |l| *l).starts_with("PASSED"), "{stext}");
    assert_eq!(lines.iter().filter(|l| l.starts_with("unit: ")).count(), unit.is_some() as usize, "{stext}");
    if let Some(u) = unit {
        assert_eq!(lines.last().unwrap(), &format!("unit: {u}"), "{stext}");
    }

    // The --json output is unchanged: exactly the saved summary, with no unit key.
    let js = gshank(&env, &["show", "--json", &id]);
    let jtext = String::from_utf8_lossy(&js.stdout).to_string();
    assert_eq!(jtext, std::fs::read_to_string(run.join("summary.json")).unwrap());
    let v: serde_json::Value = serde_json::from_str(&jtext).unwrap();
    assert!(v.get("unit").is_none(), "{jtext}");
}
