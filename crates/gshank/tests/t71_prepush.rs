//! End to end: the pre-push hook through real `git push` against a bare repo on disk,
//! with a fake Greenshank server on `GSHANK_SOCKET` (design §1, the "pre-push" list in
//! the design's Tests). The hook the test installs execs this test's own binary, so the
//! whole loop — hook, check, record — runs the code under test.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const BIN: &str = env!("CARGO_BIN_EXE_gshank");
const PASSING: &str = "[build]\nsteps = [{ run = \"true\" }]\n";
const FAILING: &str = "[build]\nsteps = [{ run = \"false\" }]\n";
const SLOW: &str = "[build]\nsteps = [{ run = \"sleep 30\" }]\n";
const ZERO: &str = "0000000000000000000000000000000000000000";

/// What the fake server saw: every POST body, in order.
type Posts = Arc<Mutex<Vec<serde_json::Value>>>;
/// The project the server reports for `GET /v1/projects` (set after setup, when the
/// bare path is known): the repo as stored server-side, release tags `v*`.
type Project = Arc<Mutex<Option<String>>>;

struct T {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    repo: PathBuf,
    bare: PathBuf,
    sock: PathBuf,
    project: Project,
}

/// The fake server: `GET /v1/projects` (the project, when set), `GET /v1/push-checks`
/// (always empty), `POST /v1/push-checks` (recorded in `posts`; refused with 400 when
/// the remote starts with `http://refuse`).
fn start_server(t: &Path, project: Project, posts: Posts) -> PathBuf {
    let sock = t.join("cli.sock");
    let l = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            // Read the whole request before answering: headers, then the body, exactly
            // Content-Length bytes (closing early resets the connection).
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
                let Some(hd) = req.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else { continue };
                let head = String::from_utf8_lossy(&req[..hd]).to_string();
                let need = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).and_then(|n| n.trim().parse().ok()).unwrap_or(0) + hd;
                if req.len() >= need {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&req).to_string();
            let (code, body) = if let Some(body) = text.strip_prefix("POST /v1/push-checks") {
                let json: serde_json::Value = serde_json::from_str(body.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}")).unwrap();
                posts.lock().unwrap().push(json.clone());
                if json["remote"].as_str().is_some_and(|r| r.starts_with("http://refuse")) {
                    (400, r#"{"error":"remote must be a plain git URL or path with no credentials"}"#.to_string())
                } else {
                    (201, r#"{"id":1}"#.to_string())
                }
            } else if text.starts_with("GET /v1/projects") {
                let body = match project.lock().unwrap().clone() {
                    Some(r) => serde_json::json!([{ "name": "demo", "repo": r, "release_tags": "v*" }]).to_string(),
                    None => "[]".to_string(),
                };
                (200, body)
            } else if text.starts_with("GET /v1/push-checks") {
                (200, "[]".to_string())
            } else {
                (404, r#"{"error":"not found"}"#.to_string())
            };
            let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    sock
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
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// A work repo (branch `main`) plus a bare repo on disk as its `origin`.
fn setup(toml: &str) -> (T, Posts) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let bare = tmp.path().join("origin.git");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    std::fs::write(repo.join("note.txt"), "one\n").unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    git(tmp.path(), &["init", "-q", "--bare", "-b", "main", bare.file_name().unwrap().to_str().unwrap()]);
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let posts: Posts = Arc::new(Mutex::new(Vec::new()));
    let project: Project = Arc::new(Mutex::new(None));
    let sock = start_server(tmp.path(), project.clone(), posts.clone());
    let t = T { _tmp: tmp, home, repo, bare, sock, project };
    (t, posts)
}

fn rev(repo: &Path, what: &str) -> String {
    let out = Command::new("git").arg("-C").arg(repo).args(["rev-parse", what]).output().unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The build identity the records carry, the way `gshank --version` prints it.
fn build_commit() -> String {
    let out = Command::new(BIN).arg("--version").output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout).to_string();
    // A build with no commit is named by its binary's hash: `..., build exe-<hex>)`.
    let key = if line.contains(", build ") { "build " } else { "commit " };
    let i = line.rfind(key).unwrap();
    line[i + key.len()..].trim().trim_end_matches(')').to_string()
}

fn commit(t: &T, msg: &str) -> String {
    git(&t.repo, &["commit", "-q", "--allow-empty", "-m", msg]);
    rev(&t.repo, "HEAD")
}

/// `gshank hook install --exe <this binary>` in the work repo.
fn install(t: &T) {
    let out = Command::new(BIN)
        .args(["hook", "install", "--exe", BIN])
        .current_dir(&t.repo)
        .env("GSHANK_HOME", &t.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "install: {}", String::from_utf8_lossy(&out.stderr));
}

/// A real `git push` (so the installed hook runs), plus the test's env for the hook. The
/// outer check's `GSHANK_STEP` is removed: these tests run inside a `gshank check` step.
fn push(t: &T, extra: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(&t.repo)
        .args(args)
        .env("GSHANK_HOME", &t.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
        .env("GSHANK_SOCKET", &t.sock)
        .env_remove("GSHANK_STEP");
    for (k, v) in extra {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// `gshank <args>` with the test's env; `extra` for the odd needs.
fn gshank(t: &T, extra: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(BIN);
    c.args(args)
        .current_dir(&t.repo)
        .env("GSHANK_HOME", &t.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
        .env("GSHANK_SOCKET", &t.sock)
        .env_remove("GSHANK_STEP");
    for (k, v) in extra {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// The one run id a push's output printed (the hook prints the check it started or joined).
fn run_id_of(out: &str, err: &str) -> String {
    for line in out.lines().chain(err.lines()) {
        let l = line.trim();
        if l.starts_with("c-") && gshank_core::time::is_valid_run_id(l) {
            return l.to_string();
        }
    }
    panic!("no run id in output:\nstdout: {out}\nstderr: {err}");
}

#[test]
fn unchecked_main_starts_a_check_and_the_push_goes_through() {
    let (t, posts) = setup(PASSING);
    install(&t);
    let sha = commit(&t, "second");

    let (code, out, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "push: stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/heads/main"), sha, "main is on the remote");

    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "one record per push: {rows:?}");
    let r = &rows[0];
    assert_eq!(r["verdict"], "passed");
    assert_eq!(r["kind"], "push");
    assert_eq!(r["commit"], sha);
    assert_eq!(r["remote"], t.bare.to_str().unwrap());
    assert_eq!(r["refs"][0], "refs/heads/main");
    assert!(!r["dirty"].as_bool().unwrap());
    assert!(gshank_core::time::is_valid_run_id(r["run_id"].as_str().unwrap()));
    // The key includes RUSTUP_TOOLCHAIN when it is set (the hook inherits the test's env).
    assert_eq!(r["steps_hash"], gshank_core::cache_hash(&parse_steps(PASSING), std::env::var("RUSTUP_TOOLCHAIN").ok().as_deref()));
    assert_eq!(r["gshank_build"], build_commit());
}

/// `gshank.toml`'s steps, just for the expected hash in the assertions.
fn parse_steps(toml: &str) -> Vec<gshank_core::Step> {
    let c = gshank_core::Config::parse(toml).unwrap();
    c.steps
}

#[test]
fn a_second_push_of_a_passed_commit_is_cached() {
    let (t, posts) = setup(PASSING);
    install(&t);
    let sha = commit(&t, "second");
    let (code, _, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(posts.lock().unwrap().len(), 1);

    // The remote's main back to "nothing": the same commit is a new ref again, so the
    // hook runs for it — and this time the local pass counts at once.
    git(&t.bare, &["update-ref", "refs/heads/main", ZERO]);
    let (code, out, err) = push(&t, &[], &["push", "origin", "main"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["kind"], "cached", "the pass is counted from the cache: {rows:?}");
    assert_eq!(rows[1]["verdict"], "passed");
    assert_eq!(rows[1]["commit"], sha);
    assert!(rows[1]["run_id"].as_str().is_some_and(gshank_core::time::is_valid_run_id));
}

#[test]
fn still_running_main_is_refused_and_the_second_push_goes_through() {
    let (t, posts) = setup(SLOW);
    install(&t);
    let sha = commit(&t, "second");

    // The check cannot finish inside the hook's 1 s: the push is refused, naming it.
    let (code, out, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "1")], &["push", "origin", "main"]);
    assert_ne!(code, 0, "stdout: {out} stderr: {err}");
    assert!(!ref_exists(&t.bare, "refs/heads/main"), "nothing reached the remote");
    let joined = err.contains("checking (`gshank wait") && err.contains("push again once it passes");
    assert!(joined, "the refusal names the command to come back to: stderr: {err}");
    let id = run_id_of(&out, &err);

    // The check carries on in the background; once it has passed, the push goes through.
    let (code, _, err) = gshank(&t, &[("GSHANK_HOOK_WAIT_S", "1")], &["wait", &id, "--timeout", "90"]);
    assert_eq!(code, 0, "the background check passes: {err}");
    let (code, out, err) = push(&t, &[], &["push", "origin", "main"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/heads/main"), sha);
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "one record, from the cached pass: {rows:?}");
    assert_eq!(rows[0]["kind"], "cached");
}

fn ref_exists(bare: &Path, refn: &str) -> bool {
    Command::new("git").arg("-C").arg(bare).args(["rev-parse", "--verify", "--quiet", refn]).output().unwrap().status.success()
}

#[test]
fn a_failing_main_is_refused_naming_the_run() {
    let (t, posts) = setup(FAILING);
    install(&t);
    let sha = commit(&t, "second");

    let (code, out, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_ne!(code, 0, "stdout: {out} stderr: {err}");
    assert!(!ref_exists(&t.bare, "refs/heads/main"), "the failing commit did not go out");
    let id = run_id_of(&out, &err);
    let named = err.lines().any(|l| l.contains(&id) && l.contains("the push is refused"));
    assert!(named, "the refusal names the run: stderr: {err}");
    let rows = posts.lock().unwrap().clone();
    assert!(rows.is_empty(), "a refused push records nothing: {rows:?}");
    let _ = sha;
}

#[test]
fn a_failing_wip_branch_goes_through_recorded_advisory() {
    let (t, posts) = setup(FAILING);
    install(&t);
    git(&t.repo, &["checkout", "-q", "-b", "wip"]);
    let sha = commit(&t, "wip work");

    let (code, out, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "wip"]);
    assert_eq!(code, 0, "a branch never refuses: stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/heads/wip"), sha);
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["kind"], "advisory", "{rows:?}");
    assert_eq!(rows[0]["verdict"], "failed", "the failing check is said plainly: {rows:?}");
    assert_eq!(rows[0]["refs"][0], "refs/heads/wip");
}

/// Name the bare repo as the server's project: from then on its tags `v*` are release tags.
fn project(t: &T) {
    *t.project.lock().unwrap() = Some(t.bare.to_str().unwrap().to_string());
}

#[test]
fn a_release_tag_is_checked_and_a_non_release_tag_needs_nothing() {
    let (t, posts) = setup(PASSING);
    project(&t);
    install(&t);
    let sha = commit(&t, "second");
    // First get the commit's pass recorded (through main), so the tag's record is `cached`.
    let (code, _, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(posts.lock().unwrap().len(), 1);

    git(&t.repo, &["tag", "v1"]);
    let (code, out, err) = push(&t, &[], &["push", "origin", "v1"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/tags/v1"), sha, "the tag peeled to its commit went out");
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1]["kind"], "cached");
    assert_eq!(rows[1]["commit"], sha);
    assert_eq!(rows[1]["refs"][0], "refs/tags/v1");

    git(&t.repo, &["tag", "wip-thing"]);
    let (code, out, err) = push(&t, &[], &["push", "origin", "wip-thing"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert_eq!(posts.lock().unwrap().len(), 2, "a non-release tag is not checked or recorded");
}

#[test]
fn a_tree_tag_matching_the_pattern_is_refused() {
    let (t, posts) = setup(PASSING);
    project(&t);
    install(&t);
    git(&t.repo, &["commit", "-q", "--allow-empty", "-m", "second"]);
    // A tag of a tree: `vtree` matches the release pattern, so it must be peeled — and
    // the peel fails.
    // The empty tree, so the tag matches the release pattern and must be peeled — and the
    // peel fails: a tree is not a commit.
    git(&t.repo, &["tag", "vtree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904"]);
    let _ = posts;
    let (code, out, err) = push(&t, &[], &["push", "origin", "vtree"]);
    assert_ne!(code, 0, "stdout: {out} stderr: {err}");
    assert!(!ref_exists(&t.bare, "refs/tags/vtree"), "the tree tag did not go out");
    assert!(err.contains("does not point at a commit"), "{err}");
    assert!(posts.lock().unwrap().is_empty());
}

#[test]
fn a_push_from_inside_a_step_is_refused() {
    let (t, posts) = setup(PASSING);
    install(&t);
    commit(&t, "second");
    let (code, out, err) = push(&t, &[("GSHANK_STEP", "1")], &["push", "origin", "main"]);
    assert_ne!(code, 0, "stdout: {out} stderr: {err}");
    assert!(err.contains("no pushes from inside a check step"), "{err}");
    assert!(posts.lock().unwrap().is_empty());
}

#[test]
fn the_commit_toml_is_used_not_the_working_copy() {
    let (t, _posts) = setup(PASSING);
    install(&t);
    let sha = commit(&t, "second");
    // The working copy now says the build fails — uncommitted. The push must still use
    // the commit's own passing steps.
    std::fs::write(t.repo.join("gshank.toml"), FAILING).unwrap();
    let (code, out, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "the commit's own toml is what was checked: stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/heads/main"), sha);
}

#[test]
fn a_dirty_run_never_counts_as_a_pass() {
    let (t, posts) = setup(PASSING);
    install(&t);
    let sha = commit(&t, "second");
    // A passing check of the dirty working copy: it must not be the hook's cached pass.
    std::fs::write(t.repo.join("note.txt"), "changed\n").unwrap();
    let (code, _, err) = gshank(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["check", "--wait", "--timeout", "120"]);
    assert_eq!(code, 0, "{err}");

    let (code, out, err) = push(&t, &[], &["push", "origin", "main"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "the hook started its own check, not the dirty one: {rows:?}");
    assert_eq!(rows[0]["kind"], "push", "{rows:?}");
    assert_eq!(rows[0]["commit"], sha);
    assert!(!rows[0]["dirty"].as_bool().unwrap(), "a --commit check is never dirty");
}

#[test]
fn a_commit_without_gshank_toml_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let bare = tmp.path().join("origin.git");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("note.txt"), "one\n").unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "no toml"]);
    let sha = rev(&repo, "HEAD");
    let posts: Posts = Arc::new(Mutex::new(Vec::new()));
    let project: Project = Arc::new(Mutex::new(None));
    let sock = start_server(tmp.path(), project.clone(), posts.clone());
    let t = T { _tmp: tmp, home, repo, bare, sock, project };
    let (code, out, err) = direct_hook(&t, &[], &format!("refs/heads/main {sha} refs/heads/main {ZERO}\n"));
    assert_eq!(code, 2, "stdout: {out} stderr: {err}");
    assert!(err.contains("no gshank.toml"), "{err}");
}

#[test]
fn the_server_being_down_refuses_main_unless_unrecorded_allows_it() {
    let (t, posts) = setup(PASSING);
    install(&t);
    let sha = commit(&t, "second");
    let dead = t._tmp.path().join("dead.sock");

    // No server: the check passes locally, but the push may not go unrecorded.
    let (code, out, err) = push_dead(&t, &dead, &[], &["push", "origin", "main"]);
    assert_ne!(code, 0, "stdout: {out} stderr: {err}");
    assert!(!ref_exists(&t.bare, "refs/heads/main"));
    assert!(err.contains("cannot be reached"), "{err}");

    // Again without the override: the pass is now a local cache hit, and a cached main
    // still may not go out unrecorded.
    let (code, out, err) = push_dead(&t, &dead, &[], &["push", "origin", "main"]);
    assert_ne!(code, 0, "a cached main is refused unrecorded too: stdout: {out} stderr: {err}");
    assert!(err.contains("passed locally") && err.contains("GSHANK_PUSH_UNRECORDED=1"), "the message names the way out: {err}");
    assert!(!ref_exists(&t.bare, "refs/heads/main"));

    // The pass is recorded locally: with the override, the push goes on and the record
    // waits in unsent/.
    let (code, out, err) = push_dead(&t, &dead, &[("GSHANK_PUSH_UNRECORDED", "1")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert_eq!(rev(&t.bare, "refs/heads/main"), sha);
    let unsent = t.home.join("unsent");
    let n: u32 = std::fs::read_dir(&unsent).unwrap().count() as u32;
    assert_eq!(n, 1, "the record is queued: {unsent:?}");

    // The next hook (with a server) sends it.
    let (code, out, err) = gshank(&t, &[], &["hook", "flush"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert_eq!(posts.lock().unwrap().len(), 1, "the queued record reached the server");
    assert_eq!(std::fs::read_dir(&unsent).unwrap().count(), 0);
}

/// A push with the server socket pointed at nothing.
fn push_dead(t: &T, dead: &Path, extra: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(&t.repo)
        .args(args)
        .env("GSHANK_HOME", &t.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
        .env("GSHANK_SOCKET", dead)
        .env_remove("GSHANK_STEP");
    for (k, v) in extra {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

#[test]
fn the_second_hook_joins_the_running_check() {
    let (t, _posts) = setup(SLOW);
    install(&t);
    let sha = commit(&t, "second");
    let line = format!("refs/heads/main {sha} refs/heads/main {ZERO}\n");
    let url = t.bare.to_str().unwrap();

    // Both hooks read the push's refs from stdin (git closes the pipe when the line is
    // written), so each gets its line at once; the pause lets the first hook start the
    // check before the second arrives.
    let spawn = || {
        let mut c = Command::new(BIN);
        c.args(["hook", "pre-push", "origin", url])
            .current_dir(&t.repo)
            .env("GSHANK_HOME", &t.home)
            .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
            .env_remove("GSHANK_STEP")
            .env("GSHANK_SOCKET", &t.sock)
            .env("GSHANK_HOOK_WAIT_S", "2")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
        ch
    };
    let a = spawn();
    std::thread::sleep(std::time::Duration::from_millis(1500)); // the first hook has started the check
    let b = spawn();
    let b = b.wait_with_output().unwrap();
    let a = a.wait_with_output().unwrap();
    // Both refused (the check cannot finish in 2 s), but both saw the one check.
    assert_ne!(a.status.code().unwrap(), 0);
    assert_ne!(b.status.code().unwrap(), 0);
    let ia = run_id_of(&String::from_utf8_lossy(&a.stdout), &String::from_utf8_lossy(&a.stderr));
    let ib = run_id_of(&String::from_utf8_lossy(&b.stdout), &String::from_utf8_lossy(&b.stderr));
    assert_eq!(ia, ib, "the second hook joined the first's check");
}

/// Two hooks for the same commit, started at the same moment: one of them starts the
/// check, the other joins it (the per-commit start lock), so the store holds one run.
#[test]
fn two_hooks_at_the_same_moment_share_one_check() {
    let (t, _posts) = setup(SLOW);
    install(&t);
    let sha = commit(&t, "second");
    let line = format!("refs/heads/main {sha} refs/heads/main {ZERO}\n");
    let url = t.bare.to_str().unwrap();

    let spawn = || {
        let mut c = Command::new(BIN);
        c.args(["hook", "pre-push", "origin", url])
            .current_dir(&t.repo)
            .env("GSHANK_HOME", &t.home)
            .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
            .env_remove("GSHANK_STEP")
            .env("GSHANK_SOCKET", &t.sock)
            .env("GSHANK_HOOK_WAIT_S", "2")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
        ch
    };
    let a = spawn();
    let b = spawn(); // no pause: both hooks are in flight at the same moment
    let b = b.wait_with_output().unwrap();
    let a = a.wait_with_output().unwrap();
    // Both refused (the check cannot finish in 2 s), but both saw the one check.
    assert_ne!(a.status.code().unwrap(), 0, "a: {}", String::from_utf8_lossy(&a.stderr));
    assert_ne!(b.status.code().unwrap(), 0, "b: {}", String::from_utf8_lossy(&b.stderr));
    let ia = run_id_of(&String::from_utf8_lossy(&a.stdout), &String::from_utf8_lossy(&a.stderr));
    let ib = run_id_of(&String::from_utf8_lossy(&b.stdout), &String::from_utf8_lossy(&b.stderr));
    assert_eq!(ia, ib, "the two hooks share one check: a printed {ia}, b printed {ib}");
    let n = std::fs::read_dir(t.home.join("runs")).unwrap().flatten().filter(|e| std::fs::read_to_string(e.path().join("run.json")).is_ok_and(|j| j.contains(&sha))).count();
    assert_eq!(n, 1, "the store holds exactly one run for the commit");
}

#[test]
fn empty_input_and_deletions_need_nothing() {
    let (t, posts) = setup(PASSING);
    install(&t);

    // Empty stdin: a push with nothing to send.
    let (code, out, err) = direct_hook(&t, &[], "");
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");

    // A deletion: the local sha is all zeros.
    let (code, out, err) = direct_hook(&t, &[], &format!("refs/heads/wip {ZERO} refs/heads/wip {ZERO}\n"));
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert!(posts.lock().unwrap().is_empty(), "nothing was checked or recorded");
}

#[test]
fn a_malformed_line_refuses() {
    let (t, _posts) = setup(PASSING);
    install(&t);
    let (code, out, err) = direct_hook(&t, &[], "garbage\n");
    assert_eq!(code, 2, "a parse error refuses: stdout: {out} stderr: {err}");
}

#[test]
fn credentials_are_stripped_before_recording() {
    let (t, posts) = setup(PASSING);
    install(&t);
    // A cached pass first, through main.
    let (code, _, err) = push(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["push", "origin", "main"]);
    assert_eq!(code, 0, "{err}");
    // Then the same commit on a branch, pushed to a URL that carries a credential.
    git(&t.repo, &["branch", "wip"]);
    let (code, out, err) = direct_hook(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &format!("refs/heads/wip {} refs/heads/wip {ZERO}\n", rev(&t.repo, "HEAD")));
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["remote"], "https://example.com/o/r.git", "the credential is off: {rows:?}");
    assert_eq!(rows[1]["kind"], "cached");
}

/// `gshank hook pre-push origin <url>` directly, with stdin. Stdout and stderr are
/// piped: `wait_with_output` only captures what is piped.
fn direct_hook(t: &T, extra: &[(&str, &str)], stdin: &str) -> (i32, String, String) {
    let url = "https://user:secret@example.com/o/r.git";
    direct_hook_at(t, url, extra, stdin)
}

fn direct_hook_at(t: &T, url: &str, extra: &[(&str, &str)], stdin: &str) -> (i32, String, String) {
    let mut c = Command::new(BIN);
    c.args(["hook", "pre-push", "origin", url])
        .current_dir(&t.repo)
        .env("GSHANK_HOME", &t.home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&t.home).join("no-config"))
        .env_remove("GSHANK_STEP")
        .env("GSHANK_SOCKET", &t.sock)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in extra {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

#[test]
fn check_commit_record_records_the_pass_with_no_refs() {
    let (t, posts) = setup(PASSING);
    let sha = commit(&t, "second");
    let (code, out, err) = gshank(&t, &[("GSHANK_HOOK_WAIT_S", "120")], &["check", "--commit", &sha, "--wait", "--timeout", "120", "--record"]);
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    let rows = posts.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["kind"], "record");
    assert_eq!(rows[0]["verdict"], "passed");
    assert_eq!(rows[0]["commit"], sha);
    assert!(rows[0]["refs"].as_array().map(|a| a.is_empty()).unwrap_or(false), "a record has no refs");
    assert_eq!(rows[0]["remote"], t.bare.to_str().unwrap());
}

#[test]
fn a_remote_the_server_refuses_refuses_main_but_not_branches() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let bare = tmp.path().join("origin.git");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("gshank.toml"), PASSING).unwrap();
    std::fs::write(repo.join("note.txt"), "one\n").unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    git(tmp.path(), &["init", "-q", "--bare", "-b", "main", bare.file_name().unwrap().to_str().unwrap()]);
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let posts: Posts = Arc::new(Mutex::new(Vec::new()));
    let project: Project = Arc::new(Mutex::new(None));
    let sock = start_server(tmp.path(), project.clone(), posts.clone());
    let t = T { _tmp: tmp, home, repo, bare, sock, project };
    install(&t);
    let sha = commit(&t, "second");

    // The server refuses this remote's spelling: a main push must not go out.
    let refuse = "http://refuse.example.com/o/r.git";
    let (code, out, err) = direct_hook_refuse(&t, refuse, &format!("refs/heads/main {sha} refs/heads/main {ZERO}\n"));
    assert_eq!(code, 2, "stdout: {out} stderr: {err}");
    assert!(err.contains(refuse), "the refusal names the remote's spelling: {err}");

    // The same remote on a branch: the push goes on (the record is simply not made).
    git(&t.repo, &["branch", "wip", sha.as_str()]);
    let (code, out, err) = direct_hook_refuse(&t, refuse, &format!("refs/heads/wip {sha} refs/heads/wip {ZERO}\n"));
    assert_eq!(code, 0, "a branch push goes on: stdout: {out} stderr: {err}");
    let _ = posts;
}

fn direct_hook_refuse(t: &T, url: &str, stdin: &str) -> (i32, String, String) {
    direct_hook_at(t, url, &[("GSHANK_HOOK_WAIT_S", "120")], stdin)
}
