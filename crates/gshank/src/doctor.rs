//! `gshank doctor`'s clone scan (t108, docs/push-checks.md): under `$HOME`, up to two folders
//! deep, find the git clones that have a `github.com` remote and lack the current hook, so
//! the owner can be told where to `gshank hook install`. Never follows a link, skips dot
//! folders, and stops after a cap so a huge home can't hang it.

use std::path::{Path, PathBuf};

/// How many folders the scan will look at before it stops and says so.
pub const MAX_CLONE_DIRS: u32 = 500;

/// The folders under `home` that hold a git repo (a `.git` entry), up to two folders deep,
/// skipping dot folders and symlinks (a link is never followed). Each folder looked at
/// counts against `cap`; when it is reached the scan stops and `stopped` is set.
fn repo_dirs(home: &Path, cap: u32) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut count: u32 = 0;
    let mut stopped = false;

    // Look at one folder: count it, stop at the cap, and keep it if it is a repo root.
    let consider = |dir: &Path, out: &mut Vec<PathBuf>, count: &mut u32, stopped: &mut bool| -> bool {
        *count += 1;
        if *count > cap {
            *stopped = true;
            return false;
        }
        if dir.join(".git").exists() {
            out.push(dir.to_path_buf());
        }
        true
    };
    // A folder worth descending into: a real folder (not a symlink, never followed), not a dot folder.
    let descendable = |p: &Path| -> bool {
        if p.file_name().is_none_or(|n| n.to_string_lossy().starts_with('.')) {
            return false;
        }
        match std::fs::symlink_metadata(p) {
            Ok(m) => {
                let t = m.file_type();
                t.is_dir() && !t.is_symlink()
            }
            Err(_) => false,
        }
    };

    if let Ok(top) = std::fs::read_dir(home) {
        for e in top.flatten() {
            if stopped {
                break;
            }
            let p = e.path();
            if !descendable(&p) {
                continue;
            }
            if !consider(&p, &mut out, &mut count, &mut stopped) {
                break;
            }
            if let Ok(sub) = std::fs::read_dir(&p) {
                for s in sub.flatten() {
                    if stopped {
                        break;
                    }
                    let sp = s.path();
                    if !descendable(&sp) {
                        continue;
                    }
                    if !consider(&sp, &mut out, &mut count, &mut stopped) {
                        break;
                    }
                }
            }
        }
    }
    (out, stopped)
}

/// Whether any of the repo at `dir`'s remotes points at `github.com`.
fn has_github_remote(dir: &Path) -> bool {
    let o = match crate::git::git(dir).args(["remote", "-v"]).output().ok() {
        Some(o) => o,
        None => return false,
    };
    if !o.status.success() {
        return false;
    }
    String::from_utf8_lossy(&o.stdout).lines().any(|l| l.contains("github.com"))
}

/// Whether the repo at `dir` lacks the current hook: no `pre-push` hook in its common dir,
/// or one whose body differs. A repo that can't be read is not listed (we can't tell).
fn clone_lacks_hook(dir: &Path, exe: &str) -> bool {
    let common = match crate::git::common_dir(dir) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let hook = common.join("hooks").join("pre-push");
    match std::fs::read(&hook) {
        Ok(b) => b != crate::hook::hook_body(exe).as_bytes(),
        Err(_) => true,
    }
}

/// The `github.com` clones under `home` (up to two folders deep, skipping dot folders and
/// symlinks, never following a link) that lack the current hook for `exe`, and whether the
/// scan stopped at the cap. The paths are sorted, so the output is stable.
pub fn github_clones_missing_hook(home: &Path, exe: &str, cap: u32) -> (Vec<PathBuf>, bool) {
    let (dirs, stopped) = repo_dirs(home, cap);
    let mut out: Vec<PathBuf> = Vec::new();
    for d in dirs {
        if has_github_remote(&d) && clone_lacks_hook(&d, exe) {
            out.push(d);
        }
    }
    out.sort();
    (out, stopped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    const EXE: &str = "/fake/gshank";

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

    /// A real git repo with a first commit and an `origin` remote at `url`.
    fn clone(dir: &Path, url: &str) {
        std::fs::create_dir_all(dir).unwrap();
        sh(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "one\n").unwrap();
        sh(dir, &["add", "-A"]);
        sh(dir, &["commit", "-q", "-m", "first"]);
        sh(dir, &["remote", "add", "origin", url]);
    }

    fn install(dir: &Path, exe: &str) {
        let hook = dir.join(".git").join("hooks").join("pre-push");
        std::fs::write(&hook, crate::hook::hook_body(exe)).unwrap();
    }

    #[test]
    fn doctor_lists_only_the_github_clone_without_the_hook() {
        let t = tempfile::tempdir().unwrap();
        let h = t.path();
        let gh = "git@github.com:owner/repo.git";
        let lab = "git@gitlab.com:owner/repo.git";

        clone(&h.join("with-hook"), gh);
        install(&h.join("with-hook"), EXE);
        clone(&h.join("without"), gh); // github, no hook: listed
        clone(&h.join("not-github"), lab); // a non-GitHub remote, no hook: not listed
        // A github clone three folders deep: outside the two-folder reach.
        clone(&h.join("d1").join("d2").join("d3"), gh);
        // A github clone under a dot folder: the dot folder is skipped.
        clone(&h.join(".config").join("repo"), gh);
        // A github clone two deep, under a dot folder at the second level.
        clone(&h.join("keep").join(".hidden").join("repo"), gh);
        // A symlink to a github clone with no hook: never followed.
        clone(&h.join("target"), gh);
        symlink(h.join("target"), h.join("link")).unwrap();

        let (missing, stopped) = github_clones_missing_hook(h, EXE, MAX_CLONE_DIRS);
        assert!(!stopped, "a small home does not hit the cap");
        let names: Vec<String> = missing.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["target".to_string(), "without".to_string()], "sorted; the symlink itself is never listed: {names:?}");
    }

    #[test]
    fn doctor_a_different_hook_body_counts_as_missing() {
        let t = tempfile::tempdir().unwrap();
        let h = t.path();
        let gh = "git@github.com:owner/repo.git";
        clone(&h.join("stale"), gh);
        install(&h.join("stale"), "/other/gshank"); // a hook, but not the current one
        let (missing, _) = github_clones_missing_hook(h, EXE, MAX_CLONE_DIRS);
        assert_eq!(missing.len(), 1, "a hook for a different exe is not current: {missing:?}");
    }

    #[test]
    fn repo_dirs_counts_real_folders_only_and_stops_at_the_cap() {
        let t = tempfile::tempdir().unwrap();
        let h = t.path();
        std::fs::write(h.join("plain-file"), b"x").unwrap(); // a file: never a folder
        std::fs::create_dir(h.join("a")).unwrap();
        std::fs::create_dir(h.join("a").join("nested")).unwrap();
        std::fs::write(h.join("a").join("nested").join(".git"), "").unwrap(); // a worktree-style .git file, two deep
        std::fs::create_dir(h.join("a").join("nested").join("deep")).unwrap();
        std::fs::write(h.join("a").join("nested").join("deep").join(".git"), "").unwrap(); // three deep: never seen
        std::fs::create_dir(t.path().join("outside")).unwrap();
        symlink(t.path().join("outside"), h.join("link")).unwrap(); // a link: never followed
        let (dirs, stopped) = repo_dirs(h, 10);
        assert!(!stopped);
        assert_eq!(dirs, vec![h.join("a").join("nested")], "{dirs:?}");
        let (dirs, stopped) = repo_dirs(h, 1);
        assert!(stopped, "cap 1: the second folder looked at stops the scan");
        assert!(dirs.is_empty());
        assert_eq!(repo_dirs(&t.path().join("nope"), 10), (Vec::new(), false), "a missing home yields nothing");
    }

    #[test]
    fn doctor_the_scan_stops_at_the_cap_and_says_so() {
        let t = tempfile::tempdir().unwrap();
        let h = t.path();
        // More than `cap` plain folders (no repos): the scan must stop and say so.
        for i in 0..(MAX_CLONE_DIRS + 1) {
            std::fs::create_dir(h.join(format!("d{i:04}"))).unwrap();
        }
        let (missing, stopped) = github_clones_missing_hook(h, EXE, MAX_CLONE_DIRS);
        assert!(stopped, "501 folders must trip the cap");
        assert!(missing.is_empty(), "plain folders are not clones: {missing:?}");
    }
}
