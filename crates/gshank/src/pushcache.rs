//! Finding a pass or a running check for a commit (design §1, step 5), over the local
//! store. The pre-push hook uses these to count a recorded pass at once (a cache hit)
//! and to join a check already queued or running for the same commit and steps.

use std::process::Command;

use gshank_core::time::now_ms;
use gshank_core::{RunRecord, RunState};

use crate::store::Store;

/// The newest run for `commit` that passed (`exit == 0`) on a clean working copy with
/// the same `steps_hash` and the same gshank build — a cache hit (design §1, "The
/// cache key").
pub fn local_pass(store: &Store, commit: &str, steps_hash: &str, build: &str) -> Option<String> {
    let ids = store.list_ids().ok()?;
    let mut best: Option<(u64, String)> = None;
    for id in ids {
        let Ok(rec) = store.load(&id) else { continue };
        if rec.snapshot.commit == commit
            && rec.exit == Some(0)
            && !rec.snapshot.dirty
            && rec.steps_hash == steps_hash
            && rec.gshank_build == build
            && best.as_ref().is_none_or(|(t, _)| rec.created_ms >= *t)
        {
            best = Some((rec.created_ms, id));
        }
    }
    best.map(|(_, id)| id)
}

/// A run for `project`'s `commit`, `steps_hash` and gshank `build` that is still queued, waiting or
/// running and alive: one the caller may join. A dirty run never counts — it checks a
/// different tree than the commit — and a dead record (gone pid, finished unit) is not
/// active.
pub fn active(store: &Store, project: &str, commit: &str, steps_hash: &str, build: &str) -> Option<String> {
    for id in store.list_ids().ok()? {
        let Ok(rec) = store.load(&id) else { continue };
        if rec.project != project || rec.snapshot.commit != commit || rec.steps_hash != steps_hash || rec.gshank_build != build || rec.snapshot.dirty {
            continue;
        }
        match rec.state {
            RunState::Queued | RunState::WaitingHeavy | RunState::WaitingLease | RunState::Running if is_alive(&rec) => return Some(id),
            _ => {}
        }
    }
    None
}

/// True when the run's process is still going: a fresh queue entry (the detached
/// process may not have picked it up yet), an active unit, or a live pid.
pub(crate) fn is_alive(rec: &RunRecord) -> bool {
    if rec.state == RunState::Queued && now_ms().saturating_sub(rec.created_ms) < 30_000 {
        return true;
    }
    if let Some(unit) = &rec.unit {
        let out = Command::new("systemctl").args(["--user", "show", "-p", "ActiveState", "--value", unit]).output();
        if let Ok(o) = out
            && o.status.success()
        {
            let state = String::from_utf8_lossy(&o.stdout).trim().to_string();
            match state.as_str() {
                "active" | "activating" | "reloading" | "deactivating" | "refreshing" => return true,
                "inactive" | "failed" => {}
                // Unknown answer: fall through to the pid check.
                _ => return pid_alive(rec),
            }
            return pid_alive(rec);
        }
        // systemctl could not answer (no bus): trust the pid instead.
    }
    pid_alive(rec)
}

/// True when `rec.pid` is a live (not zombie) `gshank run-local` for this run.
fn pid_alive(rec: &RunRecord) -> bool {
    let Some(pid) = rec.pid else { return false };
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    // The state letter follows the command name in parentheses.
    let state = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().next());
    if matches!(state, Some("Z") | Some("X") | None) {
        return false;
    }
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|c| {
            let c = String::from_utf8_lossy(&c);
            c.contains("run-local") && c.contains(&rec.id)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store as S;

    const COMMIT: &str = "cccccccccccccccccccccccccccccccccccccccc";
    const HASH: &str = "h1";
    const BUILD: &str = "b1";

    fn store() -> (tempfile::TempDir, S) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("runs")).unwrap();
        let s = S { home: tmp.path().to_path_buf() };
        (tmp, s)
    }

    fn rec(id: &str, mut r: RunRecord) -> RunRecord {
        r.id = id.into();
        r
    }

    fn base(over: impl Fn(&mut RunRecord)) -> RunRecord {
        let mut r = RunRecord {
            schema: gshank_core::record::RUN_SCHEMA.into(),
            id: "c-20261020-000000-0000".into(),
            project: "p".into(),
            repo_path: std::path::PathBuf::from("/tmp/p"),
            state: RunState::Running,
            created_ms: now_ms(),
            started_ms: None,
            finished_ms: None,
            snapshot: gshank_core::Snapshot { commit: COMMIT.into(), tree: "t".into(), base: Some(COMMIT.into()), dirty: false },
            steps: vec![],
            exit: None,
            unit: None,
            pid: None,
            clean_target: false,
            heavy: false,
            steps_hash: HASH.into(),
            gshank_build: BUILD.into(),
            sandbox: None,
            repo_key: None,
            machine: None,
        };
        over(&mut r);
        r
    }

    fn put(store: &S, r: RunRecord) -> String {
        let id = r.id.clone();
        std::fs::create_dir_all(store.run_dir(&id).unwrap()).unwrap();
        store.save(&r).unwrap();
        id
    }

    #[test]
    fn local_pass_counts_only_a_matching_clean_pass() {
        let (_tmp, store) = store();
        let ok = base(|r| r.exit = Some(0));
        let id = put(&store, rec("c-20261020-000001-aaaa", ok));
        assert_eq!(local_pass(&store, COMMIT, HASH, BUILD).as_deref(), Some(id.as_str()));

        let dirty = base(|r| r.snapshot.dirty = true);
        put(&store, rec("c-20261020-000002-bbbb", dirty));
        let failed = base(|r| r.exit = Some(1));
        put(&store, rec("c-20261020-000003-cccc", failed));
        let other_steps = base(|r| r.steps_hash = "h2".into());
        put(&store, rec("c-20261020-000004-dddd", other_steps));
        let other_build = base(|r| r.gshank_build = "b2".into());
        put(&store, rec("c-20261020-000005-eeee", other_build));
        let other_commit = base(|r| r.snapshot.commit = "d".repeat(40));
        put(&store, rec("c-20261020-000006-ffff", other_commit));
        assert_eq!(local_pass(&store, COMMIT, HASH, BUILD).as_deref(), Some(id.as_str()));
    }

    #[test]
    fn local_pass_needs_a_finished_zero_exit() {
        let (_tmp, store) = store();
        // The right key but still running, and one that ended without an exit code: no pass.
        let running = base(|r| r.state = RunState::Running);
        put(&store, rec("c-20261020-000001-aaaa", running));
        let done_no_exit = base(|r| {
            r.state = RunState::Done;
            r.finished_ms = Some(1);
        });
        put(&store, rec("c-20261020-000002-bbbb", done_no_exit));
        assert_eq!(local_pass(&store, COMMIT, HASH, BUILD), None);
        // A zero exit on the same key is a pass.
        let passed = base(|r| r.exit = Some(0));
        let id = put(&store, rec("c-20261020-000003-cccc", passed));
        assert_eq!(local_pass(&store, COMMIT, HASH, BUILD).as_deref(), Some(id.as_str()));
    }

    #[test]
    fn active_needs_proof_of_life_beyond_a_fresh_queue_entry() {
        let (_tmp, store) = store();
        // Waiting states with nothing to prove life from are dead.
        for (state, id) in [(RunState::WaitingHeavy, "c-20261020-000001-aaaa"), (RunState::WaitingLease, "c-20261020-000002-bbbb")] {
            put(&store, rec(id, base(|r| r.state = state)));
        }
        assert_eq!(active(&store, "p", COMMIT, HASH, BUILD), None);
        // A waiting run whose unit the bus cannot answer for and that has no live pid is dead.
        let r = base(|r| {
            r.state = RunState::WaitingHeavy;
            r.unit = Some("gshank-c-20261020-000003-cccc.service".into());
        });
        put(&store, rec("c-20261020-000003-cccc", r));
        assert_eq!(active(&store, "p", COMMIT, HASH, BUILD), None, "no live pid and no unit answer is dead");
    }

    #[test]
    fn local_pass_is_the_newest() {
        let (_tmp, store) = store();
        let old = base(|r| {
            r.exit = Some(0);
            r.created_ms = 1_000;
        });
        let new = base(|r| {
            r.exit = Some(0);
            r.created_ms = 2_000;
        });
        let new_id = put(&store, rec("c-20261020-000001-aaaa", new));
        put(&store, rec("c-20261020-000002-bbbb", old));
        assert_eq!(local_pass(&store, COMMIT, HASH, BUILD).as_deref(), Some(new_id.as_str()));
    }

    #[test]
    fn a_live_run_local_pid_is_active() {
        let (tmp, store) = store();
        // A script named like the runner: its /proc/<pid>/cmdline holds "run-local" and the run id.
        let id = "c-20261020-000001-aaaa";
        let script = tmp.path().join(format!("run-local-{id}"));
        // `read` is a builtin, so there is no grandchild to leak; the shell ends when stdin
        // closes, even if an assert fails first. Run through `sh`: exec of a just-written
        // file can hit ETXTBSY.
        std::fs::write(&script, "read x\n").unwrap();
        let mut child = std::process::Command::new("sh").arg(&script).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let live = base(|r| {
            r.state = RunState::Running;
            r.pid = Some(child.id());
        });
        let lid = put(&store, rec(id, live));
        assert_eq!(active(&store, "p", COMMIT, HASH, BUILD).as_deref(), Some(lid.as_str()));
        drop(child.stdin.take());
        child.wait().unwrap();
    }

    #[test]
    fn active_finds_an_alive_run_and_only_it() {
        let (_tmp, store) = store();
        // Freshly queued: alive by the 30-second rule.
        let queued = base(|r| r.state = RunState::Queued);
        let qid = put(&store, rec("c-20261020-000001-aaaa", queued));
        assert_eq!(active(&store, "p", COMMIT, HASH, BUILD).as_deref(), Some(qid.as_str()));

        // Running with a pid that is not a run-local process: dead, not active.
        let dead = base(|r| {
            r.state = RunState::Running;
            r.pid = Some(std::process::id());
        });
        put(&store, rec("c-20261020-000002-bbbb", dead));
        // Running, no unit, no pid: dead.
        let gone = base(|r| r.state = RunState::Running);
        put(&store, rec("c-20261020-000003-cccc", gone));
        // Queued longer than 30 s ago, nothing to prove life: dead.
        let stale = base(|r| {
            r.state = RunState::Queued;
            r.created_ms = now_ms() - 60_000;
        });
        put(&store, rec("c-20261020-000004-dddd", stale));
        // A different project, commit or steps_hash is never joined.
        let other_project = base(|r| {
            r.project = "q".into();
            r.state = RunState::Queued;
        });
        put(&store, rec("c-20261020-000005-eeee", other_project));
        let other_commit = base(|r| {
            r.snapshot.commit = "d".repeat(40);
            r.state = RunState::Queued;
        });
        put(&store, rec("c-20261020-000006-ffff", other_commit));
        let other_steps = base(|r| {
            r.steps_hash = "h2".into();
            r.state = RunState::Queued;
        });
        put(&store, rec("c-20261020-000007-0aaa", other_steps));
        // A run by another gshank build would record a pass this build never made.
        let other_build = base(|r| {
            r.gshank_build = "b2".into();
            r.state = RunState::Queued;
        });
        put(&store, rec("c-20261020-000010-0ddd", other_build));
        // A dirty run checks a different tree: never joined.
        let dirty = base(|r| {
            r.snapshot.dirty = true;
            r.state = RunState::Queued;
        });
        put(&store, rec("c-20261020-000008-0bbb", dirty));
        // Finished runs are not active.
        let done = base(|r| {
            r.state = RunState::Done;
            r.exit = Some(0);
        });
        put(&store, rec("c-20261020-000009-0ccc", done));
        assert_eq!(active(&store, "p", COMMIT, HASH, BUILD).as_deref(), Some(qid.as_str()));
    }
}
