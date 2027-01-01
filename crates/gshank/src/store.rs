//! Where runs live on disk: `<home>/runs/<id>/` for records and logs,
//! `<home>/<project>/` for worktrees, the shared target dir and the test lock, and
//! `<home>/<project>.<hash>/` for the same of sandboxed runs.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use gshank_core::fsutil::{local_home, read_json, write_json_atomic};
use gshank_core::time::is_valid_run_id;
use gshank_core::{RunRecord, Summary};

/// How many finished runs to keep per project.
pub const KEEP_RUNS: usize = 20;

#[derive(Debug, Clone)]
pub struct Store {
    pub home: PathBuf,
}

impl Store {
    pub fn open() -> Result<Store> {
        let home = local_home();
        std::fs::create_dir_all(home.join("runs"))
            .with_context(|| format!("cannot create {} (ask the approver to create /services/greenshank/local, or set GSHANK_HOME)", home.join("runs").display()))?;
        Ok(Store { home })
    }

    pub fn run_dir(&self, id: &str) -> Result<PathBuf> {
        if !is_valid_run_id(id) {
            bail!("{id:?} is not a run id (they look like c-20261009-221530-7f3a)");
        }
        Ok(self.home.join("runs").join(id))
    }

    /// A fresh run id and its directory, created atomically so two checks never share one.
    pub fn new_run_dir(&self) -> Result<(String, PathBuf)> {
        for _ in 0..50 {
            let id = gshank_core::time::new_run_id();
            let dir = self.run_dir(&id)?;
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok((id, dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).with_context(|| format!("cannot create {}", dir.display())),
            }
        }
        bail!("cannot allocate a run id")
    }

    pub fn project_dir(&self, project: &str) -> PathBuf {
        self.home.join(project)
    }

    pub fn worktree_dir(&self, project: &str, id: &str) -> PathBuf {
        self.project_dir(project).join(format!("wt-{id}"))
    }

    pub fn target_dir(&self, project: &str) -> PathBuf {
        self.project_dir(project).join("target")
    }

    /// A sandboxed run's project folder, named by its repo key, not by the name a
    /// repo can claim. A project name never holds a `.`, so it never meets an unsandboxed
    /// project's folder.
    pub fn sandbox_project_dir(&self, project: &str, key: &Path) -> PathBuf {
        use sha2::{Digest, Sha256};
        use std::os::unix::ffi::OsStrExt;
        let h: String = Sha256::digest(key.as_os_str().as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect();
        self.home.join(format!("{project}.{h}"))
    }

    /// The project folder a run uses: the sandboxed one when it runs sandboxed. A record
    /// from before the sandbox has no `sandbox` and ran unsandboxed. A sandboxed record with no
    /// repo key is refused, never given the unsandboxed folder.
    pub fn run_project_dir(&self, rec: &RunRecord) -> Result<PathBuf> {
        match (rec.sandbox.as_deref(), &rec.repo_key) {
            (Some("on"), Some(key)) => Ok(self.sandbox_project_dir(&rec.project, key)),
            (Some("on"), None) => bail!("run {} is sandboxed but has no repo key", rec.id),
            _ => Ok(self.project_dir(&rec.project)),
        }
    }

    pub fn run_worktree_dir(&self, rec: &RunRecord) -> Result<PathBuf> {
        Ok(self.run_project_dir(rec)?.join(format!("wt-{}", rec.id)))
    }

    pub fn run_target_dir(&self, rec: &RunRecord) -> Result<PathBuf> {
        Ok(self.run_project_dir(rec)?.join("target"))
    }

    /// Make a sandboxed project folder (0700) with its `key` file (`create_new`), or check
    /// that an existing one's `key` is `key`: a folder made for another repo is refused.
    pub fn claim_sandbox_dir(&self, dir: &Path, key: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("cannot create {}", dir.display())),
        }
        if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
            bail!("{} is a symbolic link: refused", dir.display());
        }
        use std::os::unix::ffi::OsStrExt;
        let want = key.as_os_str().as_bytes();
        let path = dir.join("key");
        // Non-blocking and not through a link: a planted FIFO or link must not hang or steer
        // the run while it holds the project lock.
        match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) {
            Ok(f) => {
                if !f.metadata()?.is_file() {
                    bail!("{} is not a regular file: refused", path.display());
                }
                let mut got = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(f, 4096), &mut got)?;
                if got != want {
                    bail!(
                        "{} belongs to another repo ({}), not {}: refused",
                        dir.display(),
                        gshank_core::text::summarize(&[String::from_utf8_lossy(&got).into_owned()]),
                        key.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Written whole, then linked into place, which fails if the name appeared
                // meanwhile: a crash never leaves a half key, and two runs never both win.
                // Named per claim, not per process: two threads must not share one.
                static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let tmp = dir.join(format!("key.tmp-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
                let _ = std::fs::remove_file(&tmp);
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).with_context(|| format!("cannot create {}", tmp.display()))?;
                f.write_all(want).with_context(|| format!("cannot write {}", tmp.display()))?;
                f.sync_all()?;
                let linked = std::fs::hard_link(&tmp, &path);
                let _ = std::fs::remove_file(&tmp);
                match linked {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return self.claim_sandbox_dir(dir, key),
                    Err(e) => return Err(e).with_context(|| format!("cannot create {}", path.display())),
                }
            }
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
        Ok(())
    }

    pub fn load(&self, id: &str) -> Result<RunRecord> {
        let p = self.run_dir(id)?.join("run.json");
        if !p.exists() {
            bail!("no run {id} (see `gshank list`)");
        }
        read_json(&p)
    }

    pub fn save(&self, rec: &RunRecord) -> Result<()> {
        write_json_atomic(&self.run_dir(&rec.id)?.join("run.json"), rec)
    }

    pub fn load_summary(&self, id: &str) -> Result<Option<Summary>> {
        let p = self.run_dir(id)?.join("summary.json");
        if !p.exists() {
            return Ok(None);
        }
        read_json(&p).map(Some)
    }

    pub fn save_summary(&self, s: &Summary) -> Result<()> {
        write_json_atomic(&self.run_dir(&s.id)?.join("summary.json"), s)
    }

    pub fn step_log(&self, id: &str, n: usize) -> Result<PathBuf> {
        Ok(self.run_dir(id)?.join(format!("{n}.log")))
    }

    /// All run ids, newest first.
    pub fn list_ids(&self) -> Result<Vec<String>> {
        let mut ids: Vec<String> = std::fs::read_dir(self.home.join("runs"))?.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| is_valid_run_id(n)).collect();
        ids.sort();
        ids.reverse();
        Ok(ids)
    }

    /// Delete the oldest finished runs of `project` beyond `KEEP_RUNS`, and any worktree
    /// left behind by a run that is finished or gone.
    pub fn prune(&self, project: &str) -> Result<()> {
        // The unsandboxed folder and every sandboxed one of this project (`<project>.<hash>`).
        let sandboxed = format!("{project}.");
        let mut dirs = vec![self.project_dir(project)];
        if let Ok(entries) = std::fs::read_dir(&self.home) {
            // Real folders only: a planted `<project>.x` link is not walked.
            dirs.extend(
                entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name().to_str().is_some_and(|n| n.starts_with(&sandboxed))).map(|e| e.path()),
            );
        }
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let Some(id) = name.strip_prefix("wt-") else { continue };
                if !is_valid_run_id(id) {
                    continue;
                }
                let stale = match self.load(id) {
                    Ok(rec) => rec.state.is_final(),
                    Err(_) => true,
                };
                if stale {
                    match self.load(id) {
                        Ok(rec) => crate::git::cleanup(&rec.repo_path, &e.path(), id),
                        Err(_) => {
                            let _ = std::fs::remove_dir_all(e.path());
                        }
                    }
                }
            }
        }
        let mut kept = 0;
        for id in self.list_ids()? {
            let Ok(rec) = self.load(&id) else { continue };
            if rec.project != project || !rec.state.is_final() {
                continue;
            }
            kept += 1;
            if kept > KEEP_RUNS {
                let _ = std::fs::remove_dir_all(self.run_dir(&id)?);
            }
        }
        Ok(())
    }
}

/// A project name from the repo directory, when `gshank.toml` gives none.
pub fn project_from_dir(top: &Path) -> String {
    project_name(top.file_name().map(|s| s.to_string_lossy().to_string()))
}

/// A project name from a git common dir, for `--commit` checks that run with no working
/// copy: the folder above a `.git`, or the dir itself (a bare repo or a `--git-dir`).
pub fn project_from_git_dir(git_dir: &Path) -> String {
    let top = if git_dir.file_name() == Some(std::ffi::OsStr::new(".git")) { git_dir.parent() } else { Some(git_dir) };
    project_name(top.and_then(|t| t.file_name()).map(|s| s.to_string_lossy().to_string()))
}

fn project_name(raw: Option<String>) -> String {
    let raw = raw.unwrap_or_else(|| "project".into());
    let clean: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let clean = clean.trim_start_matches('-').to_string();
    if clean.is_empty() { "project".into() } else { clean.chars().take(64).collect() }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use gshank_core::{RunRecord, RunState, Snapshot, Verdict};

    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().to_path_buf();
        std::fs::create_dir_all(home.join("runs")).unwrap();
        (t, Store { home })
    }

    fn mkrec(id: &str, project: &str, state: RunState) -> RunRecord {
        RunRecord {
            schema: gshank_core::record::RUN_SCHEMA.into(),
            id: id.into(),
            project: project.into(),
            repo_path: PathBuf::from("/tmp/p"),
            state,
            created_ms: 0,
            started_ms: None,
            finished_ms: None,
            snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: None, dirty: false },
            steps: vec![],
            exit: None,
            unit: None,
            pid: None,
            clean_target: false,
            heavy: false,
            steps_hash: String::new(),
            gshank_build: String::new(),
            sandbox: None,
            repo_key: None,
            machine: None,
        }
    }

    fn id(i: u32) -> String {
        format!("c-20261009-2200{i:02}-0000")
    }

    /// `new_run_dir` makes the directory; `save` only writes into it.
    fn put(s: &Store, r: &RunRecord) {
        std::fs::create_dir_all(s.run_dir(&r.id).unwrap()).unwrap();
        s.save(r).unwrap();
    }

    #[test]
    fn run_dir_rejects_ids_it_does_not_make() {
        let (_t, s) = store();
        assert_eq!(s.run_dir("c-20261009-221530-7f3a").unwrap(), s.home.join("runs").join("c-20261009-221530-7f3a"));
        assert!(s.run_dir("c-20261009-221530-7F3A").is_err(), "uppercase hex is not ours");
        assert!(s.run_dir("c-20261009-22153-7f3a").is_err());
        assert!(s.run_dir("../runs").is_err());
    }

    #[test]
    fn new_run_dir_makes_a_valid_id_and_a_fresh_dir_each_time() {
        let (_t, s) = store();
        let (a, da) = s.new_run_dir().unwrap();
        assert!(gshank_core::time::is_valid_run_id(&a));
        assert_eq!(da, s.run_dir(&a).unwrap());
        assert!(da.is_dir());
        let (b, _) = s.new_run_dir().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn project_paths_live_under_home() {
        let (_t, s) = store();
        assert_eq!(s.project_dir("p"), s.home.join("p"));
        assert_eq!(s.worktree_dir("p", "c-20261009-221530-7f3a"), s.home.join("p").join("wt-c-20261009-221530-7f3a"));
        assert_eq!(s.target_dir("p"), s.home.join("p").join("target"));
    }

    #[test]
    fn save_and_load_roundtrip_and_missing_run_is_an_error() {
        let (_t, s) = store();
        let r = mkrec("c-20261009-221530-7f3a", "p", RunState::Done);
        put(&s, &r);
        assert_eq!(s.load("c-20261009-221530-7f3a").unwrap(), r);
        let e = s.load("c-20261009-000000-0000").unwrap_err().to_string();
        assert!(e.contains("no run"), "{e}");
    }

    #[test]
    fn save_refuses_an_invalid_id() {
        let (_t, s) = store();
        assert!(s.save(&mkrec("bad/id", "p", RunState::Done)).is_err());
    }

    #[test]
    fn summary_is_none_until_saved_and_roundtrips() {
        let (_t, s) = store();
        assert_eq!(s.load_summary("c-20261009-221530-7f3a").unwrap(), None);
        let sum = Summary {
            schema: gshank_core::summary::SUMMARY_SCHEMA.into(),
            id: "c-20261009-221530-7f3a".into(),
            project: "p".into(),
            verdict: Verdict::Passed,
            exit: 0,
            narrative: "all good".into(),
            snapshot: Snapshot { commit: "c".into(), tree: "t".into(), base: None, dirty: false },
            steps_run: 1,
            steps_total: 1,
            failed_step: None,
            diagnostics: vec![],
            diagnostics_dropped: 0,
            tests: None,
            log_tail: None,
            hint: None,
            durations: gshank_core::summary::Durations { snapshot_ms: 0, steps_ms: vec![1], total_ms: 1 },
        };
        std::fs::create_dir_all(s.run_dir(&sum.id).unwrap()).unwrap();
        s.save_summary(&sum).unwrap();
        assert_eq!(s.load_summary("c-20261009-221530-7f3a").unwrap().as_ref().map(|s| &s.narrative), Some(&"all good".to_string()));
    }

    #[test]
    fn step_log_path() {
        let (_t, s) = store();
        assert_eq!(s.step_log("c-20261009-221530-7f3a", 3).unwrap(), s.home.join("runs").join("c-20261009-221530-7f3a").join("3.log"));
    }

    #[test]
    fn list_ids_is_newest_first_and_ignores_strays() {
        let (t, s) = store();
        for i in [3u32, 1, 2] {
            put(&s, &mkrec(&id(i), "p", RunState::Done));
        }
        std::fs::create_dir(t.path().join("runs").join("not-a-run")).unwrap();
        std::fs::write(t.path().join("runs").join("note.txt"), "x").unwrap();
        assert_eq!(s.list_ids().unwrap(), vec![id(3), id(2), id(1)]);
    }

    #[test]
    fn prune_keeps_the_newest_twenty_finished_runs_and_leaves_the_rest_alone() {
        let (t, s) = store();
        for i in 0..23u32 {
            put(&s, &mkrec(&id(i), "p", RunState::Done));
        }
        put(&s, &mkrec("c-20261009-210000-0000", "p", RunState::Running));
        put(&s, &mkrec("c-20261009-230000-0000", "q", RunState::Done));
        std::fs::write(t.path().join("homefile"), "x").unwrap();
        std::fs::create_dir_all(t.path().join("p").join("target")).unwrap();
        std::fs::write(t.path().join("p").join("stray.txt"), "x").unwrap();

        s.prune("p").unwrap();

        for i in 0..3u32 {
            assert!(!s.run_dir(&id(i)).unwrap().exists(), "oldest finished run {i} should be gone");
        }
        for i in 3..23u32 {
            assert!(s.run_dir(&id(i)).unwrap().exists(), "kept run {i}");
        }
        assert!(s.run_dir("c-20261009-210000-0000").unwrap().exists(), "a running run is kept");
        assert!(s.run_dir("c-20261009-230000-0000").unwrap().exists(), "another project's run is kept");
        assert!(t.path().join("homefile").exists());
        assert!(t.path().join("p").join("target").exists());
        assert!(t.path().join("p").join("stray.txt").exists());
    }

    #[test]
    fn a_sandboxed_run_has_a_folder_of_its_repo_never_of_its_name() {
        let (_t, s) = store();
        let (mi, other) = (Path::new("/home/agent/shop/.git"), Path::new("/home/agent/evil/.git"));
        let a = s.sandbox_project_dir("shop", mi);
        assert_ne!(a, s.sandbox_project_dir("shop", other), "another repo claiming the name gets another folder");
        assert_eq!(a, s.sandbox_project_dir("shop", mi));
        assert!(a.file_name().unwrap().to_str().unwrap().starts_with("shop."), "{a:?}");
        let mut r = mkrec(&id(1), "shop", RunState::Done);
        assert_eq!(s.run_project_dir(&r).unwrap(), s.project_dir("shop"), "a record without `sandbox` ran unsandboxed");
        r.repo_key = Some(mi.into());
        r.sandbox = Some("not asked (--sandbox)".into());
        assert_eq!(s.run_target_dir(&r).unwrap(), s.target_dir("shop"));
        r.sandbox = Some("on".into());
        assert_eq!(s.run_target_dir(&r).unwrap(), a.join("target"));
        assert_eq!(s.run_worktree_dir(&r).unwrap(), a.join(format!("wt-{}", id(1))));
        r.repo_key = None;
        assert!(s.run_project_dir(&r).is_err(), "sandboxed without a key never falls back to the unsandboxed folder");
    }

    #[test]
    fn a_sandboxed_folder_made_for_another_repo_is_refused() {
        let (t, s) = store();
        let key = Path::new("/r/a/.git");
        let dir = s.sandbox_project_dir("p", key);
        s.claim_sandbox_dir(&dir, key).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("key")).unwrap(), "/r/a/.git");
        s.claim_sandbox_dir(&dir, key).unwrap();
        let e = s.claim_sandbox_dir(&dir, Path::new("/r/b/.git")).unwrap_err().to_string();
        assert!(e.contains("belongs to another repo"), "{e}");
        let link = t.path().join("p.link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(s.claim_sandbox_dir(&link, key).unwrap_err().to_string().contains("symbolic link"));
        // A planted FIFO or empty key is refused at once, never waited on.
        let fifo_dir = s.sandbox_project_dir("f", key);
        std::fs::create_dir_all(&fifo_dir).unwrap();
        let c = std::ffi::CString::new(fifo_dir.join("key").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(s.claim_sandbox_dir(&fifo_dir, key).unwrap_err().to_string().contains("not a regular file"));
        let empty = s.sandbox_project_dir("e", key);
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(empty.join("key"), "").unwrap();
        assert!(s.claim_sandbox_dir(&empty, key).is_err());
    }

    #[test]
    fn prune_also_clears_the_projects_sandboxed_folders() {
        let (_t, s) = store();
        let dir = s.sandbox_project_dir("p", Path::new("/r/a/.git"));
        let gone = dir.join(format!("wt-{}", id(5)));
        std::fs::create_dir_all(&gone).unwrap();
        let other = s.sandbox_project_dir("q", Path::new("/r/a/.git")).join(format!("wt-{}", id(6)));
        std::fs::create_dir_all(&other).unwrap();
        s.prune("p").unwrap();
        assert!(!gone.exists(), "a sandboxed worktree whose run is gone is removed");
        assert!(other.exists(), "another project's sandboxed folder is left alone");
    }

    fn gdir(dir: &Path, args: &[&str]) {
        let st = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"]).arg(dir).args(args).output().unwrap();
        assert!(st.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&st.stderr));
    }

    #[test]
    fn prune_removes_worktrees_of_finished_and_gone_runs_only() {
        let (_home, s) = store();
        let repo = tempfile::tempdir().unwrap();
        gdir(repo.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(repo.path().join("a.txt"), "one\n").unwrap();
        gdir(repo.path(), &["add", "-A"]);
        gdir(repo.path(), &["commit", "-q", "-m", "first"]);

        let done = id(1);
        let mut rec = mkrec(&done, "p", RunState::Done);
        rec.repo_path = repo.path().to_path_buf();
        put(&s, &rec);
        let wt = s.worktree_dir("p", &done);
        gdir(repo.path(), &["worktree", "add", "--force", wt.to_str().unwrap(), "HEAD"]);

        let running = id(2);
        put(&s, &mkrec(&running, "p", RunState::Running));
        let wt_running = s.worktree_dir("p", &running);
        std::fs::create_dir_all(&wt_running).unwrap();

        let wt_gone = s.worktree_dir("p", &id(3));
        std::fs::create_dir_all(&wt_gone).unwrap();

        let wt_not_an_id = s.project_dir("p").join("wt-not-a-run-id");
        std::fs::create_dir_all(&wt_not_an_id).unwrap();

        s.prune("p").unwrap();

        assert!(!wt.exists(), "worktree of a finished run is removed");
        assert!(wt_running.exists(), "worktree of a running run stays");
        assert!(!wt_gone.exists(), "worktree whose run is gone is removed");
        assert!(wt_not_an_id.exists(), "a wt- name that is not a run id stays");
    }

    #[test]
    fn two_claims_of_the_same_sandbox_dir_both_win() {
        let (_t, s) = store();
        // Many rounds, each pair released together, so the two claims really do meet.
        for i in 0..50 {
            let key = PathBuf::from(format!("/r/race{i}/.git"));
            let dir = s.sandbox_project_dir("p", &key);
            let go = std::sync::Arc::new(std::sync::Barrier::new(2));
            let claim = |s: Store, d: PathBuf, k: PathBuf, go: std::sync::Arc<std::sync::Barrier>| {
                std::thread::spawn(move || {
                    go.wait();
                    s.claim_sandbox_dir(&d, &k)
                })
            };
            let t1 = claim(s.clone(), dir.clone(), key.clone(), go.clone());
            let t2 = claim(s.clone(), dir.clone(), key.clone(), go);
            t1.join().unwrap().unwrap();
            t2.join().unwrap().unwrap();
            assert_eq!(std::fs::read_to_string(dir.join("key")).unwrap(), key.to_str().unwrap(), "the key is the one both asked for");
        }
    }

    #[test]
    fn prune_of_a_sandboxed_folder_cleans_the_finished_run_and_keeps_the_running_one() {
        let (_home, s) = store();
        let repo = tempfile::tempdir().unwrap();
        gdir(repo.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(repo.path().join("a.txt"), "one\n").unwrap();
        gdir(repo.path(), &["add", "-A"]);
        gdir(repo.path(), &["commit", "-q", "-m", "first"]);
        let dir = s.sandbox_project_dir("p", Path::new("/r/a/.git"));
        let done = id(7);
        let mut rec = mkrec(&done, "p", RunState::Done);
        rec.repo_path = repo.path().to_path_buf();
        put(&s, &rec);
        let wt = dir.join(format!("wt-{done}"));
        gdir(repo.path(), &["worktree", "add", "--force", wt.to_str().unwrap(), "HEAD"]);
        let running = id(8);
        put(&s, &mkrec(&running, "p", RunState::Running));
        let wt_run = dir.join(format!("wt-{running}"));
        std::fs::create_dir_all(&wt_run).unwrap();
        s.prune("p").unwrap();
        assert!(!wt.exists(), "a finished sandboxed run's worktree is cleaned out of the repo");
        assert!(wt_run.exists(), "a running sandboxed run's worktree stays");
    }

    #[test]
    fn any_sandbox_value_other_than_on_names_the_plain_folder() {
        let (_t, s) = store();
        let key = Path::new("/r/a/.git");
        let mut r = mkrec(&id(1), "p", RunState::Done);
        r.repo_key = Some(key.into());
        r.sandbox = Some("refused: bwrap is missing".into());
        assert_eq!(s.run_project_dir(&r).unwrap(), s.project_dir("p"), "a refusal reason is not \"on\"");
        r.sandbox = Some("on".into());
        assert_eq!(s.run_project_dir(&r).unwrap(), s.sandbox_project_dir("p", key), "on is the only value that sandboxes");
    }
}
