//! t102: every git call drops all `GIT_*` variables of the process (design §1, step 2).

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

fn sh(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(st.status.success(), "{:?}", String::from_utf8_lossy(&st.stderr));
}

fn repo() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    sh(d.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(d.path().join("a.txt"), "one\n").unwrap();
    sh(d.path(), &["add", "-A"]);
    sh(d.path(), &["commit", "-q", "-m", "first"]);
    d
}

/// With every kind of `GIT_*` variable inherited from a hostile shell, a check of a temp
/// repo still snapshots *that* repo, not the one the variables point at. The variables are
/// set on the child only, never on this test process.
#[test]
fn a_leaked_git_environment_does_not_change_what_is_snapshot() {
    // A is checked; B is where the leaked variables point.
    let a = repo();
    std::fs::write(a.path().join("gshank.toml"), "[build]\nsteps = [{ run = \"true\" }]\n").unwrap();
    std::fs::write(a.path().join("new.txt"), "from the working copy\n").unwrap();
    let b = repo();
    let home = tempfile::tempdir().unwrap();
    let params = format!("[core]\n\tworktree = {}", b.path().display());
    let out = Command::new(BIN)
        .arg("check")
        .arg(a.path())
        .env("GSHANK_HOME", home.path())
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(home.path()).join("no-config"))
        .env("GIT_DIR", b.path().join(".git"))
        .env("GIT_WORK_TREE", b.path())
        .env("GIT_OBJECT_DIRECTORY", b.path().join(".git/objects"))
        .env("GIT_CONFIG_PARAMETERS", &params)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let id = String::from_utf8_lossy(&out.stdout).lines().next().unwrap().to_string();
    let rec_path = home.path().join("runs").join(&id).join("run.json");
    // The run (started by `check`) finishes fast: a single `true` step.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let rec = loop {
        let rec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&rec_path).unwrap()).unwrap();
        if rec["state"] == "done" {
            break rec;
        }
        assert!(std::time::Instant::now() < deadline, "run {id} never finished: {rec}");
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert_eq!(rec["exit"], 0, "{rec}");
    assert_eq!(rec["snapshot"]["dirty"], true, "{rec}");
    // The snapshot commit is A's: it holds A's untracked file, not B's contents.
    let commit = rec["snapshot"]["commit"].as_str().unwrap();
    let shown = Command::new("git").arg("-C").arg(a.path()).args(["show", &format!("{commit}:new.txt")]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&shown.stdout), "from the working copy\n");
}
