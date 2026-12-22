//! Check caches stay bounded. Each project folder in the store (`<project>/` and the
//! sandboxed `<project>.<hash>/`) keeps a `target/` that only grows; after a run, one whose
//! folder was unused for `idle_days` loses it, and then the oldest go until the store is
//! under `max_size`. A target is only taken while its folder's `run.lock` is free: renamed
//! aside under the lock (so a run that queues meanwhile starts cold, never on a half-removed
//! folder), then deleted after the lock is let go. The rest of the folder (`run.lock`, a
//! sandboxed folder's `key`) stays.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use gshank_core::time::now_ms;

use crate::own_config::Cache;
use crate::store::Store;

/// Each run's two clean-ups keep their own hourly stamps, so the one before a run never
/// stops the one after it: the run that just grew is cleaned up after.
pub const BEFORE: &str = ".cache-evicted-before";
pub const AFTER: &str = ".cache-evicted";
/// Clean-ups around runs are at most this often; `gshank doctor` measures every time.
const EVERY: Duration = Duration::from_secs(3600);
const DAY_MS: u64 = 86_400_000;
/// A target renamed aside but not yet deleted (a run killed mid-delete): swept next time.
const ASIDE: &str = "target.evicted-";

#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    pub path: PathBuf,
    pub name: String,
    /// Disk use of the whole folder, in bytes.
    pub bytes: u64,
    /// When a run last used it, in ms: its newest run record, or `run.lock`'s mtime.
    pub last_use_ms: u64,
}

/// The store's project folders, least recently used first. Real folders only, never `runs`
/// or a dot-folder (`.crates`, the sandbox's shared registry, is not a project's).
pub fn folders(store: &Store) -> Vec<Folder> {
    let mut used: BTreeMap<PathBuf, u64> = BTreeMap::new();
    for id in store.list_ids().unwrap_or_default() {
        let Ok(rec) = store.load(&id) else { continue };
        let Ok(dir) = store.run_project_dir(&rec) else { continue };
        let t = rec.started_ms.unwrap_or(rec.created_ms);
        let e = used.entry(dir).or_default();
        *e = (*e).max(t);
    }
    let Ok(entries) = std::fs::read_dir(&store.home) else { return vec![] };
    let mut out: Vec<Folder> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let path = e.path();
            // A project folder has a `run.lock` or a `target`; `unsent` (the push queue) has neither.
            let project = ["run.lock", "target"].iter().any(|f| std::fs::symlink_metadata(path.join(f)).is_ok());
            if name == "runs" || name.starts_with('.') || !project {
                return None;
            }
            let lock_ms = std::fs::symlink_metadata(path.join("run.lock")).ok().and_then(|m| m.modified().ok()).map(ms).unwrap_or(0);
            let last_use_ms = used.get(&path).copied().unwrap_or(0).max(lock_ms);
            Some(Folder { bytes: disk_use(&path), path, name, last_use_ms })
        })
        .collect();
    out.sort_by(|a, b| (a.last_use_ms, &a.name).cmp(&(b.last_use_ms, &b.name)));
    out
}

/// Mark a folder used now (`run.lock`'s mtime), for a run that has just taken its lock.
pub fn touch(lock: &std::fs::File) {
    let _ = lock.set_modified(SystemTime::now());
}

/// Before and after a run: at most hourly, take the targets of idle folders, then the oldest until the
/// store is under the cap. Returns what it did, one line each, also appended to
/// `runs/cache.log`.
pub fn evict_hourly(store: &Store, cfg: &Cache, stamp: &str) -> Vec<String> {
    let stamp = store.home.join("runs").join(stamp);
    if std::fs::metadata(&stamp).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e < EVERY)) {
        return vec![];
    }
    let _ = std::fs::write(&stamp, b"");
    let lines = evict(store, cfg, now_ms());
    log(store, &lines);
    lines
}

/// After a run: its own folder's target, if the run left it over the cap, goes now, not at the next
/// hourly clean-up. Two checks within the hour otherwise left both builds' worth (shop's 29 GiB); the next run would start clean anyway (main's check before a run), so nothing warm is lost.
/// Measured as main measures before a run (`dir_bytes`), and again under the lock, so a newer run's target is never taken.
pub fn cap_after_run(store: &Store, dir: &Path, cfg: &Cache) -> Option<String> {
    let bytes = dir_bytes(&dir.join("target"));
    if bytes <= cfg.max_bytes {
        return None;
    }
    let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let line = match take_target(dir, None, Some(cfg.max_bytes)) {
        Take::Taken(freed) => format!("removed {name}/target ({}): over the cap of {} after its run", gb(freed), gb(cfg.max_bytes)),
        // Someone holds the lock (a queued run, a clean-up): a run that takes it starts clean if it's still over.
        Take::Busy => format!("kept {name}/target ({}, over the cap): its lock is held; a run that takes it starts clean if still over", gb(bytes)),
        Take::Failed(e) => format!("could not remove {name}/target: {e}"),
        Take::Nothing | Take::UsedSince => return None,
    };
    log(store, std::slice::from_ref(&line));
    Some(line)
}

/// Append clean-up lines to `runs/cache.log`.
fn log(store: &Store, lines: &[String]) {
    if !lines.is_empty()
        && let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o640).open(store.home.join("runs").join("cache.log"))
    {
        let at = gshank_core::time::rfc3339(now_ms());
        for l in lines {
            let _ = writeln!(f, "{at} {l}");
        }
    }
}

/// One clean-up at `now` (ms), with no hourly limit.
pub fn evict(store: &Store, cfg: &Cache, now: u64) -> Vec<String> {
    let mut lines = vec![];
    let all = folders(store);
    for f in &all {
        sweep_aside(&f.path);
    }
    let mut total: u64 = all.iter().map(|f| f.bytes).sum();
    let idle_ms = cfg.idle_days.saturating_mul(DAY_MS);
    for f in &all {
        let idle = now.saturating_sub(f.last_use_ms) >= idle_ms;
        if !idle && total <= cfg.max_bytes {
            continue;
        }
        let why = if idle { format!("unused for {} days", now.saturating_sub(f.last_use_ms) / DAY_MS) } else { "the store is over its cap".to_string() };
        // An idle folder a run took since it was measured keeps its target.
        match take_target(&f.path, idle.then(|| now.saturating_sub(idle_ms)), None) {
            Take::Taken(freed) => {
                total = total.saturating_sub(freed);
                lines.push(format!("removed {}/target ({}): {why}", f.name, gb(freed)));
            }
            Take::Busy => lines.push(format!("kept {}/target: a run holds its lock", f.name)),
            Take::Nothing | Take::UsedSince => {}
            Take::Failed(e) => lines.push(format!("could not remove {}/target: {e}", f.name)),
        }
    }
    lines
}

enum Take {
    Taken(u64),
    Busy,
    Nothing,
    UsedSince,
    Failed(String),
}

/// Rename `<dir>/target` aside while holding `<dir>/run.lock`, let go, then delete it. With
/// `unused_since` (ms), not if a run took the lock after then; with `over` (bytes), only if it is
/// still bigger than that under the lock.
fn take_target(dir: &Path, unused_since: Option<u64>, over: Option<u64>) -> Take {
    let target = dir.join("target");
    // A missing lock file is made, as a run would; never opened through a link.
    let lock = match std::fs::OpenOptions::new().create(true).truncate(false).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dir.join("run.lock")) {
        Ok(f) => f,
        Err(e) => return Take::Failed(format!("cannot open run.lock: {e}")),
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Take::Busy,
        Err(std::fs::TryLockError::Error(e)) => return Take::Failed(format!("cannot lock run.lock: {e}")),
    }
    if let Some(t) = unused_since
        && lock.metadata().and_then(|m| m.modified()).is_ok_and(|m| ms(m) > t)
    {
        return Take::UsedSince;
    }
    match std::fs::symlink_metadata(&target) {
        Ok(m) if m.is_dir() => {}
        // A link or a file named target is not a cache: left for the run to refuse.
        _ => return Take::Nothing,
    }
    if over.is_some_and(|cap| dir_bytes(&target) <= cap) {
        return Take::Nothing;
    }
    let freed = disk_use(&target);
    let aside = dir.join(format!("{ASIDE}{}-{}", std::process::id(), now_ms()));
    if let Err(e) = std::fs::rename(&target, &aside) {
        return Take::Failed(format!("cannot move it aside: {e}"));
    }
    drop(lock);
    match std::fs::remove_dir_all(&aside) {
        Ok(()) => Take::Taken(freed),
        Err(e) => Take::Failed(format!("moved aside to {} but cannot delete it: {e}", aside.display())),
    }
}

/// Delete targets an earlier clean-up moved aside but did not finish deleting.
fn sweep_aside(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        if e.file_name().to_str().is_some_and(|n| n.starts_with(ASIDE)) && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// The disk space a folder's files take, never following a link and counting a hard-linked file once (cargo
/// links each final binary from deps/ into its profile folder); what can't be read counts as nothing.
pub fn dir_bytes(p: &Path) -> u64 {
    fn walk(p: &Path, seen: &mut std::collections::HashSet<(u64, u64)>) -> u64 {
        use std::os::unix::fs::MetadataExt;
        let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
        if m.is_file() {
            return if m.nlink() > 1 && !seen.insert((m.dev(), m.ino())) { 0 } else { m.blocks() * 512 };
        }
        if !m.is_dir() {
            return 0;
        }
        let Ok(rd) = std::fs::read_dir(p) else { return 0 };
        rd.flatten().map(|e| walk(&e.path(), seen)).sum()
    }
    walk(p, &mut std::collections::HashSet::new())
}

/// Bytes on disk under `p` (512-byte blocks), never following a link or leaving its device.
pub fn disk_use(p: &Path) -> u64 {
    let Ok(top) = std::fs::symlink_metadata(p) else { return 0 };
    let dev = top.dev();
    let mut total = top.blocks() * 512;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let Ok(m) = e.metadata() else { continue };
            total += m.blocks() * 512;
            if m.is_dir() && m.dev() == dev {
                stack.push(e.path());
            }
        }
    }
    total
}

/// A size for people: `1.4 GB`, `312 MB`.
pub fn gb(b: u64) -> String {
    if b >= 1 << 30 { format!("{:.1} GB", b as f64 / (1u64 << 30) as f64) } else { format!("{} MB", b >> 20) }
}

/// How long ago, for people: `today`, `1 day ago`, `12 days ago`, `never`.
pub fn ago(last_ms: u64, now: u64) -> String {
    if last_ms == 0 {
        return "never".into();
    }
    match now.saturating_sub(last_ms) / DAY_MS {
        0 => "today".into(),
        1 => "1 day ago".into(),
        n => format!("{n} days ago"),
    }
}

fn ms(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().to_path_buf();
        std::fs::create_dir_all(home.join("runs")).unwrap();
        (t, Store { home })
    }

    /// A project folder with a target of `kb` KiB, last used `days` ago (by `run.lock`).
    fn folder(s: &Store, name: &str, kb: usize, days: u64) -> PathBuf {
        let d = s.home.join(name);
        std::fs::create_dir_all(d.join("target/debug")).unwrap();
        std::fs::write(d.join("target/debug/blob"), vec![7u8; kb * 1024]).unwrap();
        let f = std::fs::File::create(d.join("run.lock")).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(days * 86_400)).unwrap();
        d
    }

    fn cfg(max_bytes: u64) -> Cache {
        Cache { max_bytes, idle_days: 3 }
    }

    #[test]
    fn a_run_that_leaves_its_target_over_the_cap_loses_it_at_once() {
        let (_t, s) = store();
        let d = folder(&s, "mi", 256, 0);
        let other = folder(&s, "other", 256, 0);
        // The hourly clean-up has just run, so only cap_after_run can act.
        std::fs::write(s.home.join("runs").join(AFTER), b"").unwrap();
        assert!(evict_hourly(&s, &cfg(100 << 10), AFTER).is_empty());
        let line = cap_after_run(&s, &d, &cfg(100 << 10)).expect("over the cap");
        assert!(line.starts_with("removed mi/target") && line.contains("after its run"), "{line}");
        assert!(!d.join("target").exists() && d.join("run.lock").exists());
        assert!(other.join("target/debug/blob").exists(), "only the run's own folder");
        let log = std::fs::read_to_string(s.home.join("runs/cache.log")).unwrap();
        assert!(log.contains("removed mi/target"), "{log}");
        // Under the cap, or with nothing there, it does nothing.
        let e = folder(&s, "small", 4, 0);
        assert_eq!(cap_after_run(&s, &e, &cfg(1 << 30)), None);
        assert!(e.join("target/debug/blob").exists());
        assert_eq!(cap_after_run(&s, &d, &cfg(100 << 10)), None);
    }

    #[test]
    fn a_target_back_under_the_cap_by_the_time_its_lock_is_taken_is_kept() {
        let (_t, s) = store();
        // As if a newer run replaced the big target with a small one between the measuring and the lock.
        let d = folder(&s, "mi", 4, 0);
        assert!(matches!(take_target(&d, None, Some(100 << 10)), Take::Nothing));
        assert!(d.join("target/debug/blob").exists());
        let d = folder(&s, "big", 256, 0);
        assert!(matches!(take_target(&d, None, Some(100 << 10)), Take::Taken(_)));
    }

    #[test]
    fn a_hard_linked_binary_counts_once_as_it_does_before_a_run() {
        let (_t, s) = store();
        let d = folder(&s, "mi", 96, 0);
        // cargo links each binary into debug/ from deps/: 192 KiB by name, 96 KiB on disk.
        std::fs::hard_link(d.join("target/debug/blob"), d.join("target/debug/blob-link")).unwrap();
        assert_eq!(cap_after_run(&s, &d, &cfg(150 << 10)), None, "under the cap as main measures it");
        assert!(d.join("target/debug/blob").exists());
    }

    #[test]
    fn a_target_over_the_cap_whose_lock_the_next_run_holds_is_kept() {
        let (_t, s) = store();
        let d = folder(&s, "mi", 256, 0);
        let held = std::fs::OpenOptions::new().write(true).open(d.join("run.lock")).unwrap();
        held.lock().unwrap();
        let line = cap_after_run(&s, &d, &cfg(100 << 10)).unwrap();
        assert!(line.starts_with("kept mi/target") && line.contains("starts clean if still over"), "{line}");
        assert!(d.join("target/debug/blob").exists());
    }

    #[test]
    fn an_idle_folder_loses_its_target_and_keeps_its_lock() {
        let (_t, s) = store();
        let old = folder(&s, "old", 64, 4);
        let new = folder(&s, "new", 64, 1);
        let lines = evict(&s, &cfg(1 << 40), now_ms());
        assert!(!old.join("target").exists() && old.join("run.lock").exists(), "{lines:?}");
        assert!(new.join("target/debug/blob").exists(), "a folder used yesterday keeps it");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("removed old/target") && lines[0].contains("unused for 4 days"), "{lines:?}");
    }

    #[test]
    fn over_the_cap_the_oldest_go_first_until_it_fits() {
        let (_t, s) = store();
        let a = folder(&s, "a", 256, 2);
        let b = folder(&s, "b", 256, 1);
        let c = folder(&s, "c", 256, 0);
        // About 768 KiB in all; a cap of 600 KiB needs one gone, the oldest.
        let lines = evict(&s, &cfg(600 << 10), now_ms());
        assert!(!a.join("target").exists(), "{lines:?}");
        assert!(b.join("target").exists() && c.join("target").exists(), "{lines:?}");
        assert!(lines[0].contains("over its cap"), "{lines:?}");
    }

    #[test]
    fn an_idle_folder_used_since_it_was_measured_keeps_its_target() {
        let (_t, s) = store();
        let d = folder(&s, "p", 4, 5);
        assert!(matches!(take_target(&d, Some(now_ms() - DAY_MS), None), Take::Taken(_)), "still idle under the lock");
        assert!(!d.join("target").exists());
        // As if a run took the lock between the measuring and the taking.
        let d = folder(&s, "q", 4, 0);
        assert!(matches!(take_target(&d, Some(now_ms() - DAY_MS), None), Take::UsedSince));
        assert!(d.join("target/debug/blob").exists());
    }

    #[test]
    fn the_push_queue_and_empty_folders_are_not_project_folders() {
        let (_t, s) = store();
        std::fs::create_dir_all(s.home.join("unsent")).unwrap();
        std::fs::write(s.home.join("unsent/a.json"), b"{}").unwrap();
        folder(&s, "p", 4, 9);
        let names: Vec<String> = folders(&s).into_iter().map(|f| f.name).collect();
        assert_eq!(names, vec!["p".to_string()]);
        evict(&s, &cfg(1 << 30), now_ms());
        assert!(!s.home.join("unsent/run.lock").exists() && s.home.join("unsent/a.json").exists());
    }

    #[test]
    fn a_folder_whose_lock_is_held_is_kept_and_said() {
        let (_t, s) = store();
        let d = folder(&s, "busy", 64, 9);
        let held = std::fs::OpenOptions::new().write(true).open(d.join("run.lock")).unwrap();
        held.lock().unwrap();
        let lines = evict(&s, &cfg(1 << 40), now_ms());
        assert!(d.join("target/debug/blob").exists());
        assert_eq!(lines, vec!["kept busy/target: a run holds its lock".to_string()]);
    }

    #[test]
    fn a_linked_target_runs_and_dot_folders_are_never_touched() {
        let (_t, s) = store();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("precious"), b"x").unwrap();
        let d = s.home.join("linked");
        std::fs::create_dir(&d).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.join("target")).unwrap();
        std::fs::create_dir_all(s.home.join(".crates/target")).unwrap();
        std::fs::create_dir_all(s.home.join("runs/target")).unwrap();
        std::os::unix::fs::symlink(outside.path(), s.home.join("planted")).unwrap();
        let lines = evict(&s, &cfg(1 << 40), now_ms() + 30 * DAY_MS);
        assert!(lines.is_empty(), "{lines:?}");
        assert!(outside.path().join("precious").exists() && d.join("target").exists());
        assert!(s.home.join(".crates/target").exists() && s.home.join("runs/target").exists());
        let names: Vec<String> = folders(&s).into_iter().map(|f| f.name).collect();
        assert_eq!(names, vec!["linked".to_string()], "the planted link is not a folder");
    }

    #[test]
    fn last_use_is_the_newest_run_record_when_the_lock_is_older() {
        let (_t, s) = store();
        folder(&s, "p", 4, 10);
        let rec = gshank_core::RunRecord {
            schema: gshank_core::record::RUN_SCHEMA.into(),
            id: "c-20261022-040000-0001".into(),
            project: "p".into(),
            repo_path: PathBuf::from("/r"),
            state: gshank_core::RunState::Done,
            created_ms: 1,
            started_ms: Some(now_ms()),
            finished_ms: None,
            snapshot: gshank_core::Snapshot { commit: "c".into(), tree: "t".into(), base: None, dirty: false },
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
        };
        std::fs::create_dir_all(s.run_dir(&rec.id).unwrap()).unwrap();
        s.save(&rec).unwrap();
        let f = folders(&s);
        assert_eq!(ago(f[0].last_use_ms, now_ms()), "today");
        assert!(evict(&s, &cfg(1 << 40), now_ms()).is_empty());
    }

    #[test]
    fn a_target_left_aside_is_swept_and_the_hourly_stamp_holds() {
        let (_t, s) = store();
        let d = folder(&s, "p", 4, 0);
        std::fs::create_dir_all(d.join("target.evicted-1-2/debug")).unwrap();
        assert!(evict_hourly(&s, &cfg(1 << 40), AFTER).is_empty());
        assert!(!d.join("target.evicted-1-2").exists() && d.join("target").exists());
        // Within the hour, nothing is looked at, even an idle folder.
        let old = folder(&s, "old", 4, 5);
        assert!(evict_hourly(&s, &cfg(1 << 40), AFTER).is_empty());
        assert!(old.join("target").exists());
    }

    #[test]
    fn the_clean_up_before_a_run_never_stops_the_one_after_it() {
        let (_t, s) = store();
        folder(&s, "p", 4, 0);
        assert!(evict_hourly(&s, &cfg(1 << 40), BEFORE).is_empty());
        // Within the same hour, the clean-up after the run still looks: an idle folder goes.
        let old = folder(&s, "old", 4, 5);
        let lines = evict_hourly(&s, &cfg(1 << 40), AFTER);
        assert!(lines.len() == 1 && lines[0].starts_with("removed old/target"), "{lines:?}");
        assert!(!old.join("target").exists());
        // And each keeps its own hour.
        let older = folder(&s, "older", 4, 5);
        assert!(evict_hourly(&s, &cfg(1 << 40), BEFORE).is_empty() && evict_hourly(&s, &cfg(1 << 40), AFTER).is_empty());
        assert!(older.join("target").exists());
    }

    #[test]
    fn sizes_and_ages_read_plainly() {
        assert_eq!(gb(3 << 29), "1.5 GB");
        assert_eq!(gb(312 << 20), "312 MB");
        let now = 100 * DAY_MS;
        assert_eq!(
            (ago(0, now), ago(now - 1, now), ago(now - DAY_MS, now), ago(now - 12 * DAY_MS, now)),
            ("never".into(), "today".into(), "1 day ago".into(), "12 days ago".into())
        );
    }

    /// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n as u64) as usize
    }

    #[test]
    fn evict_follows_the_rules_on_random_stores() {
        let mut xs: u64 = 0x9e3779b97f4a7c15;
        for i in 0..300u64 {
            let (_t, s) = store();
            // 1-8 project folders: random target size, random last use, some held, some sandboxed.
            let mut held = Vec::new();
            let mut held_names = std::collections::BTreeSet::new();
            let mut keyed = std::collections::BTreeSet::new();
            let n = 1 + draw(&mut xs, 8);
            for j in 0..n {
                let name = format!("p{j}");
                let d = folder(&s, &name, 1 + draw(&mut xs, 128), draw(&mut xs, 31) as u64);
                if draw(&mut xs, 2) == 0 {
                    std::fs::write(d.join("key"), b"sandbox key").unwrap();
                    keyed.insert(name.clone());
                }
                if draw(&mut xs, 2) == 0 {
                    let l = std::fs::OpenOptions::new().write(true).open(d.join("run.lock")).unwrap();
                    l.lock().unwrap();
                    held.push(l);
                    held_names.insert(name);
                }
            }
            let cfg = Cache { max_bytes: draw(&mut xs, (1 << 20) + 4096) as u64, idle_days: draw(&mut xs, 16) as u64 };
            let now = now_ms();

            // The plain model from the doc comment, on the same measurement evict will use:
            // LRU order; a folder goes when it is idle or the store is over the cap then;
            // a held folder is kept and said.
            let all = folders(&s);
            let mut total: u64 = all.iter().map(|f| f.bytes).sum();
            let idle_ms = cfg.idle_days.saturating_mul(DAY_MS);
            let mut expect: Vec<(String, bool)> = Vec::new(); // name, lost its target
            for f in &all {
                let idle = now.saturating_sub(f.last_use_ms) >= idle_ms;
                if idle || total > cfg.max_bytes {
                    if held_names.contains(&f.name) {
                        expect.push((f.name.clone(), false));
                    } else {
                        total = total.saturating_sub(disk_use(&f.path.join("target")));
                        expect.push((f.name.clone(), true));
                    }
                }
                // A folder neither idle nor over the cap earns no line and keeps its target.
            }

            let lines = evict(&s, &cfg, now);
            for l in held.drain(..) {
                l.unlock().unwrap();
            }

            // What it returns names exactly the folders that lost (or were kept for) a target, in order.
            assert_eq!(lines.len(), expect.len(), "store {i}: {lines:?}");
            for (line, (name, lost)) in lines.iter().zip(&expect) {
                let want = if *lost { format!("removed {name}/target") } else { format!("kept {name}/target: a run holds its lock") };
                assert!(line.starts_with(&want), "store {i}: {line:?}");
            }

            // The folders themselves: the target goes exactly for the lost ones; the lock, and a
            // sandboxed folder's key, always stay.
            for f in &all {
                let lost = expect.iter().any(|(name, l)| name == &f.name && *l);
                assert_eq!(f.path.join("target").exists(), !lost, "store {i}: target of {} wrong", f.name);
                assert!(f.path.join("run.lock").exists(), "store {i}: {} lost its lock", f.name);
            }
            for name in &keyed {
                assert!(s.home.join(name).join("key").exists(), "store {i}: {} lost its key", name);
            }
        }
    }
}
