//! t104 (design §1, "What is checked"): `gshank check --commit <sha> [--git-dir <dir>]`
//! checks the commit itself, never the working copy: steps come from the commit's own
//! `gshank.toml`, the worktree is exactly the commit's tree, and it works from a linked
//! worktree and the main clone alike.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

fn sh(dir: &Path, args: &[&str]) {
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
    assert!(out.status.success(), "{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_toml(repo: &Path, run: &str) {
    std::fs::write(repo.join("gshank.toml"), format!("[project]\nname = \"t104\"\n\n[build]\nsteps = [{{ run = {run:?} }}]\n")).unwrap();
}

fn repo_with(make: impl Fn(&Path)) -> (tempfile::TempDir, PathBuf, String) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    sh(&repo, &["init", "-q", "-b", "main"]);
    make(&repo);
    sh(&repo, &["add", "-A"]);
    sh(&repo, &["commit", "-q", "-m", "init"]);
    let sha = git_out(&repo, &["rev-parse", "HEAD"]);
    (tmp, repo, sha)
}

fn check(home: &Path, cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .env("GSHANK_HOME", home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(home).join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn the_committed_config_wins_over_the_working_copy() {
    let home = tempfile::tempdir().unwrap();
    // Commit says pass; the working copy's edited (uncommitted) file says fail.
    let (_tmp, repo, sha) = repo_with(|r| write_toml(r, "true"));
    write_toml(&repo, "false");
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha, "--wait", "--timeout", "120", "--json"]);
    assert_eq!(code, 0, "{out} {err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"], "passed");
    assert_eq!(v["snapshot"]["commit"], sha);
    assert_eq!(v["snapshot"]["base"], sha);
    assert_eq!(v["snapshot"]["dirty"], false);

    // The reverse: commit says fail, working copy says pass. The commit loses.
    let (_tmp, repo, sha) = repo_with(|r| write_toml(r, "false"));
    write_toml(&repo, "true");
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha, "--wait", "--timeout", "120"]);
    assert_eq!(code, 1, "{out} {err}");
}

#[test]
fn the_working_copy_never_reaches_the_worktree() {
    let home = tempfile::tempdir().unwrap();
    let (_tmp, repo, sha) = repo_with(|r| {
        write_toml(r, "sh -c 'test \"$(cat a.txt)\" = committed && test ! -e untracked.txt'");
        std::fs::write(r.join("a.txt"), "committed\n").unwrap();
    });
    // The working copy disagrees in both directions: an uncommitted edit and an
    // untracked file. Neither may reach the worktree.
    std::fs::write(repo.join("a.txt"), "working\n").unwrap();
    std::fs::write(repo.join("untracked.txt"), "x").unwrap();
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha, "--wait", "--timeout", "120"]);
    assert_eq!(code, 0, "{out} {err}");
}

#[test]
fn a_commit_without_gshank_toml_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let (_tmp, repo, sha) = repo_with(|r| std::fs::write(r.join("a.txt"), "x").unwrap());
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha]);
    assert_eq!(code, 2, "{out} {err}");
    assert!(err.contains("add gshank.toml"), "{err}");
}

#[test]
fn an_unknown_sha_and_a_short_sha_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let (_tmp, repo, sha) = repo_with(|r| write_toml(r, "true"));
    let none = "0".repeat(40);
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &none]);
    assert_eq!(code, 2, "{out} {err}");
    assert!(err.contains(&none), "{err}");
    let short = sha[..7].to_string();
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &short]);
    assert_eq!(code, 2, "{out} {err}");
}

#[test]
fn it_works_from_a_linked_worktree_and_with_an_explicit_git_dir() {
    let home = tempfile::tempdir().unwrap();
    let (tmp, repo, sha) = repo_with(|r| write_toml(r, "true"));
    let wt = tmp.path().join("worktree");
    sh(&repo, &["worktree", "add", "--quiet", wt.to_str().unwrap(), "HEAD"]);
    let (code, out, err) = check(home.path(), &wt, &["check", "--commit", &sha, "--wait", "--timeout", "120"]);
    assert_eq!(code, 0, "{out} {err}");
    // An explicit --git-dir is the same repo.
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha, "--git-dir", repo.join(".git").to_str().unwrap(), "--wait", "--timeout", "120"]);
    assert_eq!(code, 0, "{out} {err}");
}

#[test]
fn a_sparse_clone_still_checks_the_whole_tree() {
    let home = tempfile::tempdir().unwrap();
    // The step fails if tests/check.sh is in the worktree; a sparse clone that hides
    // tests/ must not make it pass.
    let (_tmp, repo, sha) = repo_with(|r| {
        write_toml(r, "test ! -e tests/check.sh");
        std::fs::create_dir_all(r.join("tests")).unwrap();
        std::fs::write(r.join("tests/check.sh"), "exit 1\n").unwrap();
        std::fs::create_dir_all(r.join("keep")).unwrap();
        std::fs::write(r.join("keep/a"), "a\n").unwrap();
    });
    sh(&repo, &["sparse-checkout", "set", "keep"]);
    assert!(!repo.join("tests").exists(), "the clone is sparse");
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha, "--wait", "--timeout", "120"]);
    assert_eq!(code, 1, "the whole tree is checked: {out} {err}");
}

#[test]
fn a_commit_with_submodules_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let (_tmp, repo, sha) = repo_with(|r| {
        write_toml(r, "true");
        std::fs::write(r.join(".gitmodules"), "[submodule \"x\"]\n\tpath = x\n\turl = ./x\n").unwrap();
    });
    let (code, out, err) = check(home.path(), &repo, &["check", "--commit", &sha]);
    assert_eq!(code, 2, "{out} {err}");
    assert!(err.contains("submodules"), "{err}");
}
