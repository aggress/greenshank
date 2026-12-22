//! t44: attack tests for `gshank check`'s snapshot of an untrusted working copy.
//!
//! The repo belongs to the agent, so everything in it is hostile input. These tests build
//! hostile repos in temp folders and run the real binary; they assert that nothing outside
//! the repo leaks into the snapshot (or its object store) and no repo-supplied program is
//! executed. Needs git, like the rest of the crate's integration tests.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

/// One fast, always-passing step, so each check finishes in seconds instead of building.
const FAST_GSHANK_TOML: &str = "[build]\nsteps = [{ run = \"true\", timeout = 30 }]\n";

struct Hostile {
    tmp: tempfile::TempDir,
    repo: PathBuf,
    secret: PathBuf,
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// A throwaway git repo (one committed file plus the fast gshank.toml), a scratch
/// directory outside it, and a "the approver's file" the snapshot must never see.
fn hostile() -> Hostile {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let secret = tmp.path().join("secret");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(&secret, "SECRET-FILE-DO-NOT-COPY\n").unwrap();
    std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
    std::fs::write(repo.join("gshank.toml"), FAST_GSHANK_TOML).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    Hostile { tmp, repo, secret }
}

/// Run `gshank check --wait --json` from the repo, bounded by `timeout` so a hung
/// snapshot can never hang the test suite. Refusals print no JSON, so the summary is
/// [Option]; [check_json] is for runs that must reach it.
fn check(env: &Hostile) -> (i32, Option<serde_json::Value>, String) {
    let home = env.tmp.path().join("home");
    let out = Command::new("timeout")
        .args(["240", BIN])
        .args(["check", env.repo.to_str().unwrap(), "--wait", "--timeout", "120", "--json"])
        .env("GSHANK_HOME", &home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(&home).join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_ne!(code, 124, "gshank check hung (killed by timeout)\nstderr: {stderr}");
    let v = serde_json::from_str(stdout.trim()).ok();
    (code, v, stderr)
}

/// [check], but the run must have produced the JSON summary (i.e. it was not refused).
fn check_json(env: &Hostile) -> (i32, serde_json::Value, String) {
    let (code, v, err) = check(env);
    (code, v.unwrap_or_else(|| panic!("no JSON summary, code={code}\nstderr: {err}")), err)
}

/// Every blob, tree and commit stored in the repo's object database, decompressed.
/// The snapshot's objects live here even after the run's pin is removed, so this is how
/// we inspect what the snapshot captured.
fn objects(repo: &Path) -> String {
    let out = Command::new("git").arg("-C").arg(repo).args(["cat-file", "--batch-all-objects", "--batch"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// A shell script that writes `marker` when run, passing stdin through so git keeps going.
fn marker_script(dir: &Path, name: &str, marker: &Path) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\nprintf x >> {marker}\ncat\n", marker = marker.display())).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// A check that succeeded: the snapshot stage and the fast step both passed.
fn assert_check_ok(code: i32, v: &serde_json::Value) {
    assert_eq!(code, 0, "verdict: {}", v.get("verdict").unwrap_or(&serde_json::Value::Null));
    assert_eq!(v["verdict"], "passed");
}

#[test]
fn untracked_symlink_to_file_outside_repo_not_copied() {
    // A copied target would hand the build (and its log) a file like ~/.ssh/id_ed25519.
    let env = hostile();
    symlink(&env.secret, env.repo.join("link")).unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(!dump.contains("SECRET-FILE-DO-NOT-COPY"), "the symlink target's content leaked into the object store");
}

#[test]
fn tracked_symlink_to_file_outside_repo_not_copied() {
    // Same leak, but the link was committed, so the snapshot must not resolve it either.
    let env = hostile();
    symlink(&env.secret, env.repo.join("link")).unwrap();
    git(&env.repo, &["add", "link"]);
    git(&env.repo, &["commit", "-q", "-m", "link"]);
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(!dump.contains("SECRET-FILE-DO-NOT-COPY"), "the tracked symlink target's content leaked into the object store");
}

#[test]
fn symlinked_folder_pointing_outside_repo_not_copied() {
    // A followed directory link would copy a whole foreign tree (and hang on a fifo in it).
    let env = hostile();
    let outdir = env.tmp.path().join("outside");
    std::fs::create_dir_all(&outdir).unwrap();
    std::fs::write(outdir.join("inner.txt"), "OUTSIDE-DIR-SECRET\n").unwrap();
    symlink(&outdir, env.repo.join("dirlink")).unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(!dump.contains("OUTSIDE-DIR-SECRET"), "a symlinked folder's contents leaked into the object store");
}

#[test]
fn nested_repo_contents_not_copied() {
    // A nested clone inside the worktree would drag its files (and its remotes) along.
    let env = hostile();
    let nested = env.repo.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("s.txt"), "NESTED-REPO-SECRET\n").unwrap();
    git(&nested, &["init", "-q", "-b", "main"]);
    git(&nested, &["add", "-A"]);
    git(&nested, &["commit", "-q", "-m", "n"]);
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(!dump.contains("NESTED-REPO-SECRET"), "the nested repo's files leaked into the outer snapshot");
}

#[test]
fn git_dir_file_with_bogus_gitdir_is_refused() {
    // A `.git` file could steer the snapshot at a foreign repo's objects and refs.
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join(".git"), format!("gitdir: {}\n", tmp.path().join("nowhere").display())).unwrap();
    let out = Command::new("timeout")
        .args(["120", BIN])
        .args(["check", repo.to_str().unwrap(), "--json"])
        .env("GSHANK_HOME", tmp.path().join("home"))
        .env("GSHANK_CONFIG_DIR", tmp.path().join("home").join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refused"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn linked_worktree_snapshots_its_own_working_copy() {
    // With a `.git` file (a real linked worktree), using the wrong index would snapshot
    // the parent worktree's files, or a parent-only file would leak into this check.
    let env = hostile();
    let parent = env.repo.clone();
    let wt = env.tmp.path().join("wt");
    git(&parent, &["worktree", "add", "-q", "-d", wt.to_str().unwrap(), "HEAD"]);
    std::fs::write(parent.join("parent-only.txt"), "PARENT-ONLY-SECRET\n").unwrap();
    std::fs::write(wt.join("wt-only.txt"), "WT-ONLY-FILE\n").unwrap();
    let out = Command::new("timeout")
        .args(["240", BIN])
        .args(["check", wt.to_str().unwrap(), "--wait", "--timeout", "120", "--json"])
        .env("GSHANK_HOME", env.tmp.path().join("home"))
        .env("GSHANK_CONFIG_DIR", env.tmp.path().join("home").join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| panic!("no JSON summary, code={code}\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr)));
    assert_check_ok(code, &v);
    assert_eq!(v["snapshot"]["dirty"], true, "the worktree's own untracked file must make the snapshot dirty: {v}");
    let dump = objects(&parent); // objects are shared between worktrees
    assert!(dump.contains("WT-ONLY-FILE"), "the worktree's own file was not snapshotted");
    assert!(!dump.contains("PARENT-ONLY-SECRET"), "the parent worktree's file leaked into the linked worktree's snapshot");
}

#[test]
fn repo_with_gitmodules_is_refused() {
    // Submodules would pull foreign repos (and their hooks and URLs) into the check.
    let env = hostile();
    std::fs::write(env.repo.join(".gitmodules"), "[submodule \"x\"]\n\tpath = x\n").unwrap();
    let (code, _v, err) = check(&env);
    assert_eq!(code, 2, "a .gitmodules repo must be refused before any snapshot");
    assert!(err.contains("refused") && err.contains("submodules"), "{err}");
}

/// Create `name` with `content` in the repo, run the check, and require the content to be
/// captured in the object store (the snapshot took the file whole, under that exact name).
fn name_is_captured(name: &str, content: &str) {
    let env = hostile();
    std::fs::write(env.repo.join(name), content).unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(objects(&env.repo).contains(content), "a file named {name:?} was not captured in the snapshot");
}

#[test]
fn file_name_with_newline_is_captured_whole() {
    // A mangled name could hide an edited file from the snapshot the build and log use.
    name_is_captured("weird\nname.txt", "NEWLINE-NAME-CONTENT\n");
}

#[test]
fn file_name_starting_with_dash_is_captured_whole() {
    // A name eaten as an option could drop the file from the snapshot or the run's flags.
    name_is_captured("-dash.txt", "DASH-NAME-CONTENT\n");
}

#[test]
fn unicode_normalisation_twins_are_both_captured() {
    // Merging the composed and decomposed forms could drop or overwrite one of two files.
    let env = hostile();
    std::fs::write(env.repo.join("caf\u{e9}.txt"), "NFC-TWIN-CONTENT\n").unwrap();
    std::fs::write(env.repo.join("cafe\u{301}.txt"), "NFD-TWIN-CONTENT\n").unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(dump.contains("NFC-TWIN-CONTENT") && dump.contains("NFD-TWIN-CONTENT"), "one of the normalisation twins was lost");
}

#[test]
fn git_quoted_file_name_is_captured_whole() {
    // A name git wraps in quotes and octals could be dropped by a parser of its output.
    name_is_captured("q\"uo te\ttab.txt", "QUOTED-NAME-CONTENT\n");
}

/// A program the repo's git config points at, writing `marker` when it runs. The marker
/// must never appear: the snapshot happens outside the sandbox, before any step runs.
fn config_program_not_run(name: &str, configure: impl FnOnce(&Hostile, &Path)) {
    let env = hostile();
    let marker = env.tmp.path().join(format!("{name}.marker"));
    configure(&env, &marker);
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(!marker.exists(), "the repo's git config made the snapshot execute {name}");
}

#[test]
fn core_fsmonitor_program_not_run() {
    // An fsmonitor binary runs with our user at snapshot time, before the sandbox exists.
    config_program_not_run("fsmonitor", |env, marker| {
        let p = marker_script(env.tmp.path(), "fsm.sh", marker);
        git(&env.repo, &["config", "core.fsmonitor", p.to_str().unwrap()]);
    });
}

#[test]
fn filter_driver_program_not_run() {
    // A clean/smudge filter runs at `git add` and at the worktree checkout: the repo
    // would get code execution before the sandbox.
    config_program_not_run("filter", |env, marker| {
        let p = marker_script(env.tmp.path(), "filter.sh", marker);
        let ps = p.to_str().unwrap();
        git(&env.repo, &["config", "filter.evil.clean", ps]);
        git(&env.repo, &["config", "filter.evil.smudge", ps]);
        std::fs::write(env.repo.join(".gitattributes"), "* filter=evil\n").unwrap();
    });
}

#[test]
fn filter_process_program_not_run() {
    // A `process` filter speaks git's long-running packet protocol: even a `cat`
    // override would make git fail or hang. The snapshot must not invoke it at all.
    config_program_not_run("process", |env, marker| {
        let p = marker_script(env.tmp.path(), "process.sh", marker);
        git(&env.repo, &["config", "filter.lfs.process", p.to_str().unwrap()]);
        std::fs::write(env.repo.join(".gitattributes"), "* filter=lfs\n").unwrap();
        std::fs::write(env.repo.join("dirty.txt"), "dirty\n").unwrap();
    });
}

#[test]
fn commit_gpgsign_program_not_run() {
    // `commit.gpgSign=true` plus a `gpg.program` must never start the program. (In git
    // 2.53 `git commit` honours the setting but `commit-tree` does not; the override and
    // this test keep the flow safe if that ever changes, or a `git commit` is added.)
    config_program_not_run("gpgsign", |env, marker| {
        let p = marker_script(env.tmp.path(), "gpg.sh", marker);
        git(&env.repo, &["config", "commit.gpgSign", "true"]);
        git(&env.repo, &["config", "gpg.program", p.to_str().unwrap()]);
        // The snapshot must actually record a commit for `commit-tree` to run.
        std::fs::write(env.repo.join("dirty.txt"), "dirty\n").unwrap();
    });
}

#[test]
fn config_include_path_not_read() {
    // An include.path could smuggle in any of the program-running settings above.
    config_program_not_run("include", |env, marker| {
        let fsm = marker_script(env.tmp.path(), "fsm.sh", marker);
        let inc = env.tmp.path().join("evil.toml");
        std::fs::write(&inc, format!("[core]\nfsmonitor = {}\n", fsm.display())).unwrap();
        git(&env.repo, &["config", "include.path", inc.to_str().unwrap()]);
    });
}

#[test]
fn core_hooks_path_not_run() {
    // A repo-defined hook could run pre-commit logic (setup, exfiltration) before the sandbox.
    config_program_not_run("hookspath", |env, marker| {
        let hooks = env.tmp.path().join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let pre = hooks.join("pre-commit");
        std::fs::write(&pre, format!("#!/bin/sh\nprintf x >> {marker}\nexit 0\n", marker = marker.display())).unwrap();
        std::fs::set_permissions(&pre, std::fs::Permissions::from_mode(0o755)).unwrap();
        git(&env.repo, &["config", "core.hooksPath", hooks.to_str().unwrap()]);
    });
}

#[test]
fn core_ssh_command_not_run() {
    // A core.sshCommand would run on our behalf if the snapshot ever touched a remote.
    config_program_not_run("sshcommand", |env, marker| {
        let p = marker_script(env.tmp.path(), "ssh.sh", marker);
        git(&env.repo, &["config", "core.sshCommand", p.to_str().unwrap()]);
    });
}

#[test]
fn diff_external_program_not_run() {
    // An external diff could read files and write anywhere the snapshot runs.
    config_program_not_run("diffexternal", |env, marker| {
        let p = marker_script(env.tmp.path(), "diff.sh", marker);
        git(&env.repo, &["config", "diff.external", p.to_str().unwrap()]);
    });
}

#[test]
fn core_worktree_outside_repo_not_snapshotted() {
    // `core.worktree` could point the snapshot at another folder (e.g. the user's home):
    // files from outside the repo would be snapshotted, built and end up in the log.
    let env = hostile();
    let outside = env.tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("stolen.txt"), "WORKTREE-SECRET\n").unwrap();
    git(&env.repo, &["config", "core.worktree", outside.to_str().unwrap()]);
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    let dump = objects(&env.repo);
    assert!(!dump.contains("WORKTREE-SECRET"), "a file from the configured core.worktree leaked into the snapshot");
}

#[test]
fn git_dir_info_attributes_filter_not_run() {
    // `$GIT_DIR/info/attributes` has the highest attributes precedence and cannot be
    // ignored, but its filter driver (defined in the repo config) must be disabled: no
    // program runs, and the file is still captured.
    let env = hostile();
    let marker = env.tmp.path().join("attr.marker");
    let p = marker_script(env.tmp.path(), "attrfilter.sh", &marker);
    git(&env.repo, &["config", "filter.evil.clean", p.to_str().unwrap()]);
    git(&env.repo, &["config", "filter.evil.smudge", p.to_str().unwrap()]);
    std::fs::write(env.repo.join(".git").join("info").join("attributes"), "* filter=evil\n").unwrap();
    std::fs::write(env.repo.join("attr.txt"), "ATTR-FILE-CONTENT\n").unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(!marker.exists(), "a filter driver named in $GIT_DIR/info/attributes ran");
    let dump = objects(&env.repo);
    assert!(dump.contains("ATTR-FILE-CONTENT"), "the file was not captured");
}

#[test]
fn required_process_filter_in_info_attributes_still_snapshots() {
    // Git LFS's real shape: a `process` driver with `required = true`, named by
    // `$GIT_DIR/info/attributes` (which no override can hide). The driver must not run,
    // and a required filter that is disabled must not make git refuse the file.
    let env = hostile();
    let marker = env.tmp.path().join("lfs.marker");
    let p = marker_script(env.tmp.path(), "lfs.sh", &marker);
    git(&env.repo, &["config", "filter.lfs.process", p.to_str().unwrap()]);
    git(&env.repo, &["config", "filter.lfs.required", "true"]);
    std::fs::write(env.repo.join(".git").join("info").join("attributes"), "* filter=lfs\n").unwrap();
    std::fs::write(env.repo.join("big.bin"), "LFS-FILE-CONTENT\n").unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(!marker.exists(), "the LFS-style process filter ran");
    assert!(objects(&env.repo).contains("LFS-FILE-CONTENT"), "the file was not captured");
}

#[test]
fn filter_driver_with_equals_in_its_name_is_refused() {
    // `-c filter.x=y.clean=cat` sets key `filter.x`, so the override would miss the driver.
    let env = hostile();
    let marker = env.tmp.path().join("eq.marker");
    let p = marker_script(env.tmp.path(), "eq.sh", &marker);
    git(&env.repo, &["config", "filter.x=y.clean", p.to_str().unwrap()]);
    std::fs::write(env.repo.join(".git").join("info").join("attributes"), "* filter=x=y\n").unwrap();
    std::fs::write(env.repo.join("eq.txt"), "EQ\n").unwrap();
    let (code, _v, err) = check(&env);
    assert_eq!(code, 2, "expected a refusal, got {code}: {err}");
    assert!(!marker.exists(), "a filter driver named with `=` ran");
}

#[test]
fn tree_gitattributes_ignored() {
    // Same via a committed `.gitattributes`: its filter driver and `text` attribute must
    // not run or convert either, while the file itself is still snapshotted.
    let env = hostile();
    let marker = env.tmp.path().join("treeattr.marker");
    let p = marker_script(env.tmp.path(), "treefilter.sh", &marker);
    git(&env.repo, &["config", "filter.evil.clean", p.to_str().unwrap()]);
    git(&env.repo, &["config", "filter.evil.smudge", p.to_str().unwrap()]);
    std::fs::write(env.repo.join(".gitattributes"), "* filter=evil text\n").unwrap();
    std::fs::write(env.repo.join("crlf.txt"), "CRLF-TREE-CONTENT\r\n").unwrap();
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(!marker.exists(), "a filter driver named in the tree's .gitattributes ran");
    let dump = objects(&env.repo);
    assert!(dump.contains("CRLF-TREE-CONTENT\r\n"), "the snapshot must keep the exact bytes on disk");
}

#[test]
fn huge_untracked_file_is_refused() {
    // An unbounded copy would fill the repo's object store and the disk before the run.
    let env = hostile();
    let big = env.repo.join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(201 * 1024 * 1024).unwrap(); // sparse: no real I/O
    drop(f);
    let (code, _v, err) = check(&env);
    assert_eq!(code, 2, "a huge untracked file must be refused, not copied: {err}");
    assert!(err.contains("refused") && err.contains("untracked"), "{err}");
}

#[test]
fn fifo_in_working_copy_does_not_hang() {
    // A reader of a fifo blocks forever: the check must finish and simply skip it.
    let env = hostile();
    let pipe = env.repo.join("pipe");
    assert_eq!(Command::new("mkfifo").arg(&pipe).status().unwrap().code(), Some(0));
    let (code, v, _err) = check_json(&env);
    assert_check_ok(code, &v);
    assert!(!objects(&env.repo).contains("FIFO"), "a fifo must not be read into the snapshot");
}
