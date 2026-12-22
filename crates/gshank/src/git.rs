//! Git plumbing for `gshank check`: snapshot a working copy without touching its
//! index, and check that snapshot out into a throwaway worktree.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context, Result, bail};
use gshank_core::Snapshot;

/// Why a check was refused before it started (exit code 2).
#[derive(Debug)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

/// A git call in the repo at `dir`. Every `GIT_*` variable of this process is removed
/// first (the environment is untrusted input: it can point at another repo or set
/// config), then gshank's own settings are applied.
pub(crate) fn git(dir: &Path) -> Command {
    let mut c = git_base(dir);
    for kv in OVERRIDES {
        c.args(["-c", kv]);
    }
    c
}

/// Same hygiene as `git()` but without gshank's `-c` overrides, for `git config` queries:
/// the overrides would show up in `--show-origin` as "command line" and mask what the
/// user really has set. The caller decides which config scopes to read.
pub(crate) fn git_config_query(dir: &Path) -> Command {
    git_base(dir)
}

fn git_base(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C").arg(dir);
    for (k, _) in std::env::vars_os() {
        if k.as_encoded_bytes().starts_with(b"GIT_") {
            c.env_remove(k);
        }
    }
    // Never prompt, never use the agent; snapshots are local operations. A partial clone
    // would fetch missing objects from its remote, running the repo's `uploadpack` setting:
    // never fetch.
    c.env("GIT_TERMINAL_PROMPT", "0").env("GIT_NO_LAZY_FETCH", "1").env_remove("SSH_AUTH_SOCK");
    // The repo's own config is hostile input: the snapshot runs git outside any sandbox.
    // Never read system or user config either, so the snapshot is exactly the bytes on
    // disk (no autocrlf re-encoding, no user-installed LFS or other filters). Pin the
    // work tree to the repo folder itself, whatever `core.worktree` says; override every
    // key that could make git run a program the repo points at. Per-directory attribute
    // lookups are pointed at an empty tree per snapshot (see `attr_source`), so a
    // working-tree or committed `.gitattributes` cannot name a filter driver or change
    // line endings; `$GIT_DIR/info/attributes` stays readable (highest precedence), so
    // `filter_overrides` also disables every driver the config defines.
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_WORK_TREE", dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_ATTR_SOURCE");
    c
}

/// Keys gshank pins for every snapshot call. The repo's config is hostile input; these
/// are the settings that could make git run a program the repo points at.
const OVERRIDES: &[&str] = &[
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "core.sshCommand=false",
    "diff.external=",
    "core.untrackedCache=false",
    "commit.gpgSign=false",
    "core.autocrlf=false",
    "core.eol=unset",
    "core.attributesFile=/dev/null",
];

/// An empty tree of this repo, used as `GIT_ATTR_SOURCE`: the per-directory
/// `.gitattributes` lookups (working tree and index) are replaced by this tree, so a
/// `.gitattributes` in the working copy or in HEAD cannot name a filter driver, change
/// line endings or set `skip-worktree`. It does not reach `$GIT_DIR/info/attributes` (the
/// highest-precedence source); for that, `filter_overrides` disables every driver the
/// config defines. The tree is created in the repo itself so the hash is valid even in a
/// repo with a non-default object format.
fn attr_source(repo: &Path) -> Result<String> {
    let mut c = git(repo);
    c.args(["mktree"]);
    run(c, "create the empty attribute tree")
}

/// `-c` overrides disabling every filter driver the repo's config defines, so a
/// `$GIT_DIR/info/attributes` (the one attributes file no override can hide) cannot
/// start a program: `clean`/`smudge` become `cat`, and `process` becomes an empty value,
/// which turns the driver into a no-op, and `required` is set false so git doesn't refuse the file (`cat` would be wrong: a `process` filter speaks
/// git's long-running packet protocol, so git would fail or hang). Driver names are
/// arbitrary and readable only from the config itself; `git config` merges include.path
/// files, so drivers smuggled in that way are covered. Attributes can only name a driver;
/// a driver that is not configured is skipped by git.
fn filter_overrides(repo: &Path) -> Result<Vec<String>> {
    let mut c = git(repo);
    c.args(["config", "--get-regexp", "-z", r"filter\..*\.(clean|smudge|process)$"]);
    let Ok(out) = c.output() else { return Ok(Vec::new()) };
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let keys: Vec<String> = out.stdout.split(|b| *b == 0).filter_map(|e| String::from_utf8_lossy(e).split_once('\n').map(|(k, _)| k.to_string())).collect();
    // `-c` splits at the first `=`, so a driver named `x=y` could not be overridden.
    if let Some(k) = keys.iter().find(|k| k.contains('=')) {
        return Err(Refusal(format!("the repo's git config defines a filter driver with `=` in its name ({k}); gshank check refuses it")).into());
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        // Each entry is "filter.<name>.<what>\n<program>"; override that exact key.
        .filter_map(|e| {
            let entry = String::from_utf8_lossy(e);
            let (key, _program) = entry.split_once('\n')?;
            let driver = key.rsplit_once('.')?.0;
            // A disabled `required` driver (Git LFS sets it) would make git refuse the file.
            let keep = if key.ends_with(".process") { format!("{key}=") } else { format!("{key}=cat") };
            Some([keep, format!("{driver}.required=false")])
        })
        .flatten()
        .collect())
}

fn run(mut c: Command, what: &str) -> Result<String> {
    let out: Output = c.output().with_context(|| format!("cannot run git to {what}"))?;
    if !out.status.success() {
        bail!("git failed to {what}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The top of the working copy containing `path`, or a refusal if it is not one.
pub fn toplevel(path: &Path) -> Result<PathBuf> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Walk up to the nearest `.git`. Unlike `rev-parse --show-toplevel`, this cannot be
    // redirected by a `core.worktree` setting in the repo's own config, which could
    // otherwise point the snapshot at another folder (e.g. the user's home).
    let mut dir = path.clone();
    let top = loop {
        if dir.join(".git").exists() {
            break dir;
        }
        dir = match dir.parent() {
            Some(p) => p.to_path_buf(),
            None => return Err(Refusal(format!("{} is not inside a git working copy", path.display())).into()),
        };
    };
    // Verify that git really recognises this as a working copy (rejects a broken `.git`
    // file). The output is not used: the top is the folder that contains `.git`.
    let mut c = git(&top);
    c.args(["rev-parse", "--show-toplevel"]);
    let out = c.output().context("cannot run git (is it installed?)")?;
    if !out.status.success() {
        return Err(Refusal(format!("{} is not inside a git working copy", path.display())).into());
    }
    if top.join(".gitmodules").exists() {
        return Err(Refusal("this repo uses git submodules, which gshank check does not support yet".into()).into());
    }
    Ok(top)
}

/// The repo a `--commit` check runs in (design §1): `git rev-parse --git-common-dir`
/// of `dir`, as an absolute path. That is the main clone's `.git` whether the caller is
/// in the main clone or in a linked worktree, and `git -C` and `add_worktree` both accept it.
pub fn common_dir(dir: &Path) -> Result<PathBuf> {
    let out = git(dir).args(["rev-parse", "--git-common-dir"]).output().context("cannot run git (is it installed?)")?;
    if !out.status.success() {
        return Err(Refusal(format!("{} is not inside a git working copy", dir.display())).into());
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(if p.is_absolute() { p } else { dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()).join(p) })
}

/// The git folder of the working copy at `dir` (`--absolute-git-dir`), which, unlike
/// [`common_dir`], doesn't follow a `commondir` file: the sandbox keys on it.
pub fn absolute_git_dir(dir: &Path) -> Result<PathBuf> {
    let out = git(dir).args(["rev-parse", "--absolute-git-dir"]).output().context("cannot run git (is it installed?)")?;
    if !out.status.success() {
        return Err(Refusal(format!("{} is not inside a git working copy", dir.display())).into());
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

/// The "snapshot" for a `--commit` check (design §1, "What is checked"): the commit
/// itself, never the working copy. The commit must exist, and it is pinned by
/// `refs/gshank/local/<id>` the way `snapshot` pins its own, so `cleanup` unpins it.
pub fn verify_commit(repo: &Path, sha: &str) -> Result<()> {
    let mut c = git(repo);
    c.args(["cat-file", "-e", &format!("{sha}^{{commit}}")]);
    let out = c.output().context("cannot run git")?;
    if !out.status.success() {
        return Err(Refusal(format!("commit {sha} does not exist in this repo")).into());
    }
    Ok(())
}

pub fn commit_snapshot(repo: &Path, id: &str, sha: &str) -> Result<Snapshot> {
    verify_commit(repo, sha)?;
    let mut c = git(repo);
    c.args(["rev-parse", &format!("{sha}^{{tree}}")]);
    let tree = run(c, "read the commit's tree")?;
    let mut pin = git(repo);
    pin.args(["update-ref", &format!("refs/gshank/local/{id}"), sha]);
    run(pin, "pin the commit")?;
    Ok(Snapshot { commit: sha.to_string(), tree, base: Some(sha.to_string()), dirty: false })
}

/// Limits on untracked files a snapshot will copy into the repo's object store.
pub const MAX_UNTRACKED_FILES: usize = 5_000;
pub const MAX_UNTRACKED_BYTES: u64 = 200 * 1024 * 1024;

/// Snapshot `repo`'s working copy (HEAD plus every change, including untracked files
/// that are not ignored) as a commit, without touching the real index. The commit is
/// pinned by `refs/gshank/local/<id>` so git does not garbage-collect it mid-run.
///
/// The repo's git config is treated as hostile (it runs outside the sandbox): system and
/// user config are not read, and every key that could run a program is overridden before
/// each command - `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `diff.external`,
/// `commit.gpgSign`, `core.autocrlf` (see `git`) and every configured filter driver
/// (see `filter_overrides`). Per-directory `.gitattributes` lookups are pointed at an
/// empty tree (see `attr_source`) so they cannot name a driver or change line endings, and
/// the work tree is pinned to `repo` (see `git`). An `include.path` can only smuggle in
/// these same keys, which are already overridden, so it cannot add a program-running
/// setting. `$GIT_DIR/info/attributes` cannot be ignored (highest precedence); its filter
/// drivers are disabled by `filter_overrides`, and its line-ending or `ident` settings
/// may still change bytes of the files it applies to.
pub fn snapshot(repo: &Path, id: &str, scratch: &Path) -> Result<Snapshot> {
    let filters = filter_overrides(repo)?;
    let attrs = attr_source(repo)?;
    let g = || {
        let mut c = git(repo);
        c.env("GIT_ATTR_SOURCE", &attrs);
        for f in &filters {
            c.args(["-c", f.as_str()]);
        }
        c
    };
    let index_path = {
        let mut c = g();
        c.args(["rev-parse", "--git-path", "index"]);
        let p = PathBuf::from(run(c, "find the index")?);
        if p.is_absolute() { p } else { repo.join(p) }
    };
    // A sparse checkout has files missing on purpose: a snapshot of it is not the project.
    {
        let mut c = g();
        c.args(["config", "--bool", "core.sparseCheckout"]);
        if run(c, "read core.sparseCheckout").unwrap_or_default() == "true" {
            return Err(Refusal("this working copy is a sparse checkout, which gshank check does not support".into()).into());
        }
    }
    check_untracked(repo, &filters)?;

    let tmp_index = scratch.join("snapshot.index");
    if index_path.exists() {
        std::fs::copy(&index_path, &tmp_index).context("cannot copy the git index")?;
        // Files marked skip-worktree or assume-unchanged would hide their edits from
        // `add -A`; clear those marks in the copy so the snapshot is what is on disk.
        let mut ls = g();
        ls.env("GIT_INDEX_FILE", &tmp_index).args(["ls-files", "-v", "-z"]);
        let listing = ls.output().context("cannot list the index")?.stdout;
        let flagged: Vec<String> = listing
            .split(|b| *b == 0)
            .filter_map(|e| {
                let e = String::from_utf8_lossy(e);
                let (tag, path) = e.split_once(' ')?;
                let marked = tag == "S" || tag.chars().all(|c| c.is_ascii_lowercase());
                marked.then(|| path.to_string())
            })
            .collect();
        for chunk in flagged.chunks(500) {
            // One flag per call: given both at once, git applies only the last.
            for flag in ["--no-skip-worktree", "--no-assume-unchanged"] {
                let mut c = g();
                c.env("GIT_INDEX_FILE", &tmp_index).args(["update-index", flag, "--"]).args(chunk);
                run(c, "clear skip-worktree and assume-unchanged marks in the snapshot index")?;
            }
            // Their cached file details were never refreshed while marked, so `add -A` would
            // trust them; drop the entries so `add -A` reads these files afresh.
            let mut rm = g();
            rm.env("GIT_INDEX_FILE", &tmp_index).args(["rm", "--cached", "--quiet", "--ignore-unmatch", "--"]).args(chunk);
            run(rm, "refresh marked files in the snapshot index")?;
        }
    }

    let mut add = g();
    add.env("GIT_INDEX_FILE", &tmp_index).args(["add", "-A"]);
    run(add, "stage the working copy")?;

    let mut wt = g();
    wt.env("GIT_INDEX_FILE", &tmp_index).arg("write-tree");
    let tree = run(wt, "write the snapshot tree")?;
    let _ = std::fs::remove_file(&tmp_index);

    let head = {
        let mut c = g();
        c.args(["rev-parse", "--verify", "--quiet", "HEAD"]);
        let out = c.output().context("cannot run git")?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let head_tree = match &head {
        Some(h) => {
            let mut c = g();
            c.args(["rev-parse", &format!("{h}^{{tree}}")]);
            Some(run(c, "read HEAD's tree")?)
        }
        None => None,
    };
    let dirty = head_tree.as_deref() != Some(tree.as_str());

    let commit = if !dirty {
        head.clone().expect("clean implies HEAD exists")
    } else {
        let mut c = g();
        c.args(["commit-tree", &tree, "-m", &format!("gshank snapshot {id}")]);
        if let Some(h) = &head {
            c.args(["-p", h]);
        }
        // A fixed identity, so a repo with no user.name configured still works.
        for (k, v) in [("GIT_AUTHOR_NAME", "gshank"), ("GIT_AUTHOR_EMAIL", "gshank@localhost"), ("GIT_COMMITTER_NAME", "gshank"), ("GIT_COMMITTER_EMAIL", "gshank@localhost")] {
            c.env(k, v);
        }
        run(c, "record the snapshot commit")?
    };

    let mut pin = g();
    pin.args(["update-ref", &format!("refs/gshank/local/{id}"), &commit]);
    run(pin, "pin the snapshot")?;

    Ok(Snapshot { commit, tree, base: head, dirty })
}

/// Refuse a snapshot that would copy a huge pile of untracked files (a build dir that is
/// not in .gitignore, a data dump) into the repo's object store.
fn check_untracked(repo: &Path, filters: &[String]) -> Result<()> {
    let mut c = git(repo);
    for f in filters {
        c.args(["-c", f.as_str()]);
    }
    c.args(["ls-files", "-o", "--exclude-standard", "-z"]);
    let out = c.output().context("cannot list untracked files")?.stdout;
    let mut count = 0usize;
    let mut bytes = 0u64;
    for p in out.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        let rel = String::from_utf8_lossy(p).to_string();
        if rel == "target" || rel.starts_with("target/") {
            return Err(Refusal("target/ is not in .gitignore, so the snapshot would copy the whole build dir; add `target` to .gitignore".into()).into());
        }
        count += 1;
        bytes += std::fs::symlink_metadata(repo.join(&rel)).map(|m| m.len()).unwrap_or(0);
        if count > MAX_UNTRACKED_FILES || bytes > MAX_UNTRACKED_BYTES {
            return Err(Refusal(format!(
                "more than {MAX_UNTRACKED_FILES} untracked files or {} MB of them; add the generated ones to .gitignore",
                MAX_UNTRACKED_BYTES / 1024 / 1024
            ))
            .into());
        }
    }
    Ok(())
}

/// Delete the snapshot pin (used when a check fails before its run starts).
pub fn unpin(repo: &Path, id: &str) {
    let mut c = git(repo);
    c.args(["update-ref", "-d", &format!("refs/gshank/local/{id}")]);
    let _ = c.output();
}

/// Check the snapshot out into a fresh detached worktree at `dest`.
pub fn add_worktree(repo: &Path, dest: &Path, commit: &str) -> Result<()> {
    // The checkout would otherwise apply filter drivers and line-ending conversions from
    // the tree's attributes and $GIT_DIR/info/attributes; the attribute source and the
    // filter overrides together give the worktree exactly the snapshot's bytes.
    let filters = filter_overrides(repo)?;
    let attrs = attr_source(repo)?;
    let mut c = git(repo);
    c.env("GIT_ATTR_SOURCE", &attrs);
    for f in &filters {
        c.args(["-c", f.as_str()]);
    }
    // `worktree add` copies a sparse clone's patterns into the new worktree: a `--commit`
    // check must see the whole tree.
    c.args(["-c", "core.sparseCheckout=false", "-c", "core.sparseCheckoutCone=false"]);
    c.args(["worktree", "add", "--detach", "--quiet"]).arg(dest).arg(commit);
    run(c, "create the snapshot worktree")?;
    Ok(())
}

/// Remove the worktree and the pin. Errors are ignored: cleanup must not fail a run.
pub fn cleanup(repo: &Path, dest: &Path, id: &str) {
    let mut rm = git(repo);
    rm.args(["worktree", "remove", "--force"]).arg(dest);
    let _ = rm.output();
    if dest.exists() {
        let _ = std::fs::remove_dir_all(dest);
        let mut prune = git(repo);
        prune.args(["worktree", "prune"]);
        let _ = prune.output();
    }
    let mut unpin = git(repo);
    unpin.args(["update-ref", "-d", &format!("refs/gshank/local/{id}")]);
    let _ = unpin.output();
}

#[cfg(test)]
mod tests {
    use super::*;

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
        std::fs::write(d.path().join(".gitignore"), "ignored.txt\n").unwrap();
        sh(d.path(), &["add", "-A"]);
        sh(d.path(), &["commit", "-q", "-m", "first"]);
        d
    }

    #[test]
    fn clean_snapshot_is_head() {
        let r = repo();
        let scratch = tempfile::tempdir().unwrap();
        let s = snapshot(r.path(), "c-20261009-000000-0001", scratch.path()).unwrap();
        assert!(!s.dirty);
        assert_eq!(Some(s.commit.clone()), s.base);
    }

    #[test]
    fn dirty_snapshot_includes_untracked_but_not_ignored_and_leaves_index_alone() {
        let r = repo();
        std::fs::write(r.path().join("a.txt"), "two\n").unwrap();
        std::fs::write(r.path().join("new.txt"), "untracked\n").unwrap();
        std::fs::write(r.path().join("ignored.txt"), "secret\n").unwrap();
        sh(r.path(), &["add", "a.txt"]); // something staged too
        let status_before = Command::new("git").arg("-C").arg(r.path()).args(["status", "--porcelain"]).output().unwrap().stdout;

        let scratch = tempfile::tempdir().unwrap();
        let id = "c-20261009-000000-0002";
        let s = snapshot(r.path(), id, scratch.path()).unwrap();
        assert!(s.dirty);
        assert_ne!(Some(s.commit.clone()), s.base);

        let status_after = Command::new("git").arg("-C").arg(r.path()).args(["status", "--porcelain"]).output().unwrap().stdout;
        assert_eq!(status_before, status_after, "the real index is untouched");

        let wt = scratch.path().join("wt");
        add_worktree(r.path(), &wt, &s.commit).unwrap();
        assert_eq!(std::fs::read_to_string(wt.join("a.txt")).unwrap(), "two\n");
        assert_eq!(std::fs::read_to_string(wt.join("new.txt")).unwrap(), "untracked\n");
        assert!(!wt.join("ignored.txt").exists());

        cleanup(r.path(), &wt, id);
        assert!(!wt.exists());
        let refs = Command::new("git").arg("-C").arg(r.path()).args(["for-each-ref", "refs/gshank"]).output().unwrap().stdout;
        assert!(refs.is_empty());
    }

    #[test]
    fn skip_worktree_edits_are_snapshotted() {
        let r = repo();
        sh(r.path(), &["update-index", "--skip-worktree", "a.txt"]);
        std::fs::write(r.path().join("a.txt"), "edited behind git's back\n").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let id = "c-20261009-000000-0004";
        let s = snapshot(r.path(), id, scratch.path()).unwrap();
        assert!(s.dirty, "the skip-worktree edit must count");
        let wt = scratch.path().join("wt");
        add_worktree(r.path(), &wt, &s.commit).unwrap();
        assert_eq!(std::fs::read_to_string(wt.join("a.txt")).unwrap(), "edited behind git's back\n");
        cleanup(r.path(), &wt, id);
    }

    #[test]
    fn unignored_target_dir_is_refused() {
        let r = repo();
        std::fs::create_dir_all(r.path().join("target/debug")).unwrap();
        std::fs::write(r.path().join("target/debug/big"), "x").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let e = snapshot(r.path(), "c-20261009-000000-0005", scratch.path()).unwrap_err();
        assert!(e.downcast_ref::<Refusal>().is_some(), "{e}");
    }

    #[test]
    fn refuses_non_repo_and_submodules() {
        let d = tempfile::tempdir().unwrap();
        let e = toplevel(d.path()).unwrap_err();
        assert!(e.downcast_ref::<Refusal>().is_some());
        let r = repo();
        std::fs::write(r.path().join(".gitmodules"), "").unwrap();
        let e = toplevel(r.path()).unwrap_err();
        assert!(e.downcast_ref::<Refusal>().is_some());
    }

    #[test]
    fn toplevel_is_the_nearest_folder_with_a_git_folder() {
        let r = repo();
        assert_eq!(toplevel(r.path()).unwrap(), std::fs::canonicalize(r.path()).unwrap());
        let sub = r.path().join("deep/nest");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(toplevel(&sub).unwrap(), std::fs::canonicalize(r.path()).unwrap(), "a subfolder's top is the repo");
        // A .git that is not a working copy git accepts is refused, not trusted by name.
        let broken = tempfile::tempdir().unwrap();
        std::fs::write(broken.path().join(".git"), "not a gitdir line\n").unwrap();
        assert!(toplevel(broken.path()).unwrap_err().downcast_ref::<Refusal>().is_some());
    }

    #[test]
    fn common_dir_of_a_worktree_is_the_main_clone() {
        let d = tempfile::tempdir().unwrap();
        let main = d.path().join("main");
        std::fs::create_dir_all(&main).unwrap();
        sh(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "one\n").unwrap();
        sh(&main, &["add", "-A"]);
        sh(&main, &["commit", "-q", "-m", "first"]);
        let wt = d.path().join("wt");
        sh(&main, &["worktree", "add", "-q", "--detach", wt.to_str().unwrap(), "HEAD"]);
        let want = std::fs::canonicalize(main.join(".git")).unwrap();
        assert_eq!(common_dir(&main).unwrap(), want, "the main clone's own .git");
        assert_eq!(common_dir(&wt).unwrap(), want, "a linked worktree's common dir is the main clone's .git");
        // A folder that is not a working copy is a refusal.
        let none = tempfile::tempdir().unwrap();
        assert!(common_dir(none.path()).unwrap_err().downcast_ref::<Refusal>().is_some());
    }

    #[test]
    fn verify_commit_refuses_a_missing_commit() {
        let r = repo();
        let head = String::from_utf8_lossy(&Command::new("git").arg("-C").arg(r.path()).args(["rev-parse", "HEAD"]).output().unwrap().stdout).to_string();
        let sha = head.trim();
        assert!(verify_commit(r.path(), sha).is_ok());
        let e = verify_commit(r.path(), &"0".repeat(40)).unwrap_err();
        assert!(e.downcast_ref::<Refusal>().is_some(), "{e}");
    }

    #[test]
    fn commit_snapshot_pins_the_commit_and_unpin_drops_it() {
        let r = repo();
        let head = String::from_utf8_lossy(&Command::new("git").arg("-C").arg(r.path()).args(["rev-parse", "HEAD"]).output().unwrap().stdout).to_string();
        let sha = head.trim().to_string();
        let id = "c-20261020-000000-1111";
        let s = commit_snapshot(r.path(), id, &sha).unwrap();
        assert_eq!(s.commit, sha);
        assert_eq!(s.base.as_deref(), Some(sha.as_str()));
        assert!(!s.dirty, "a commit check is never dirty");
        let ref_ =
            String::from_utf8_lossy(&Command::new("git").arg("-C").arg(r.path()).args(["rev-parse", &format!("refs/gshank/local/{id}")]).output().unwrap().stdout).to_string();
        assert_eq!(ref_.trim(), sha, "the pin points at the commit");
        unpin(r.path(), id);
        let refs = Command::new("git").arg("-C").arg(r.path()).args(["for-each-ref", "refs/gshank"]).output().unwrap().stdout;
        assert!(refs.is_empty(), "unpin removed the pin");
    }

    #[test]
    fn a_snapshot_over_the_untracked_file_limit_is_refused() {
        let r = repo();
        std::fs::create_dir_all(r.path().join("gen")).unwrap();
        for i in 0..(MAX_UNTRACKED_FILES + 1) {
            std::fs::write(r.path().join(format!("gen/f{i}")), "x").unwrap();
        }
        let scratch = tempfile::tempdir().unwrap();
        let e = snapshot(r.path(), "c-20261009-000000-0006", scratch.path()).unwrap_err();
        let refusal = e.downcast_ref::<Refusal>().unwrap_or_else(|| panic!("a Refusal was expected: {e}"));
        assert!(refusal.0.contains(&MAX_UNTRACKED_FILES.to_string()), "{}", refusal.0);
    }

    #[test]
    fn repo_without_commits_snapshots() {
        let d = tempfile::tempdir().unwrap();
        sh(d.path(), &["init", "-q"]);
        std::fs::write(d.path().join("x"), "x").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let s = snapshot(d.path(), "c-20261009-000000-0003", scratch.path()).unwrap();
        assert!(s.dirty);
        assert_eq!(s.base, None);
    }
}
