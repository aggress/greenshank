//! The heavy lock: a project marked `heavy = true` takes root's machine-wide heavy
//! lock (after its project lock, before the machine-wide check lock) so its memory-hungry
//! build and tests never run at the same time as the Windows VM. These tests run the real
//! `gshank` binary against throwaway repos with a fast `run = "true"` step and point
//! `GSHANK_HEAVY_LOCK` at a file in a temp dir.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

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

/// A git repo with a `gshank.toml` (`[project] heavy = ..` and one fast `run = "true"` step).
/// `home` is the GSHANK_HOME, so repos sharing it share the machine-wide check lock.
fn project_repo(tmp: &tempfile::TempDir, name: &str, heavy: bool) -> (PathBuf, PathBuf) {
    let home = tmp.path().join("home");
    let repo = tmp.path().join(name);
    std::fs::create_dir_all(&repo).unwrap();
    let toml = format!("[project]\nname = \"{name}\"\nheavy = {heavy}\n\n[build]\nsteps = [{{ run = \"true\" }}]\n");
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    (home, repo)
}

fn gshank(home: &Path, repo: &Path, heavy: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(repo)
        .env("GSHANK_HOME", home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(home).join("no-config"))
        .env("GSHANK_HEAVY_LOCK", heavy)
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap()
}

/// Open the heavy-lock file and hold its exclusive flock. O_CLOEXEC so the `gshank` children
/// we spawn do not inherit this open file description (they would otherwise block on a copy
/// of our own lock).
fn hold_heavy(heavy: &Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(heavy).unwrap();
    f.lock().expect("hold the heavy lock");
    f
}

/// Poll `gshank show` until its text contains `needle` (or the deadline); returns the last text.
fn wait_for_show(home: &Path, repo: &Path, heavy: &Path, id: &str, needle: &str, secs: u64) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let mut last = String::new();
    while std::time::Instant::now() < deadline {
        let s = gshank(home, repo, heavy, &["show", id]);
        last = String::from_utf8_lossy(&s.stdout).to_string();
        if last.contains(needle) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    last
}

fn run_id(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn a_heavy_check_waits_for_the_lock_then_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = project_repo(&tmp, "hwait", true);
    let heavy = tmp.path().join("heavy.lock");
    std::fs::write(&heavy, "").unwrap();
    let holder = hold_heavy(&heavy);

    let out = gshank(&home, &repo, &heavy, &["check"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let id = run_id(&out);

    // While we hold the lock, the run must sit in the heavy-wait state.
    let shown = wait_for_show(&home, &repo, &heavy, &id, "waiting for the heavy lock", 30);
    assert!(shown.contains("waiting for the heavy lock"), "{shown}");

    // Release it: the run proceeds and passes.
    drop(holder);
    let w = gshank(&home, &repo, &heavy, &["wait", &id, "--timeout", "120"]);
    assert_eq!(w.status.code(), Some(0), "{}", String::from_utf8_lossy(&w.stdout));
    assert!(String::from_utf8_lossy(&w.stdout).starts_with("PASSED"), "{}", String::from_utf8_lossy(&w.stdout));
}

#[test]
fn a_heavy_check_fails_when_the_lock_file_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = project_repo(&tmp, "hmiss", true);
    let missing = tmp.path().join("no_such_heavy.lock");
    assert!(!missing.exists());
    let out = gshank(&home, &repo, &missing, &["check", "--wait", "--timeout", "120"]);
    // Refused before the run starts, naming the file: a missing heavy lock is never skipped.
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("heavy lock missing") && err.contains("no_such_heavy.lock"), "{err}");
}

#[test]
fn a_non_heavy_check_ignores_a_missing_heavy_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = project_repo(&tmp, "nh", false);
    let missing = tmp.path().join("no_such_heavy.lock");
    let out = gshank(&home, &repo, &missing, &["check", "--wait", "--timeout", "120"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn a_heavy_check_waiting_on_heavy_does_not_hold_the_machine_lock() {
    let tmp = tempfile::tempdir().unwrap();
    // Two projects sharing one GSHANK_HOME, so they share the machine-wide check lock.
    let (home, heavy_repo) = project_repo(&tmp, "orderheavy", true);
    let (home2, light_repo) = project_repo(&tmp, "orderlight", false);
    assert_eq!(home, home2, "the two repos must share the machine lock");
    let heavy = tmp.path().join("heavy.lock");
    std::fs::write(&heavy, "").unwrap();
    let holder = hold_heavy(&heavy);

    // Start the heavy check; it blocks on the heavy lock (taken before the machine lock).
    let out = gshank(&home, &heavy_repo, &heavy, &["check"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let id = run_id(&out);
    let shown = wait_for_show(&home, &heavy_repo, &heavy, &id, "waiting for the heavy lock", 30);
    assert!(shown.contains("waiting for the heavy lock"), "{shown}");

    // While it waits on the heavy lock, the non-heavy check must still run: it takes the
    // machine-wide lock, which the heavy check does not yet hold. If the heavy check held the
    // machine lock, this would block and time out.
    let w2 = gshank(&home, &light_repo, &heavy, &["check", "--wait", "--timeout", "120"]);
    assert_eq!(w2.status.code(), Some(0), "the non-heavy check could not take the machine lock: {}", String::from_utf8_lossy(&w2.stdout));

    // Release the heavy lock; the heavy check now runs.
    drop(holder);
    let w = gshank(&home, &heavy_repo, &heavy, &["wait", &id, "--timeout", "120"]);
    assert_eq!(w.status.code(), Some(0), "{}", String::from_utf8_lossy(&w.stdout));
    assert!(String::from_utf8_lossy(&w.stdout).starts_with("PASSED"), "{}", String::from_utf8_lossy(&w.stdout));
}
