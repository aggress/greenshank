//! Receiver state, kept by the receiver's own user (folders mode 0700); deployed apps have
//! no access to it.
//!
//! - `<state_root>/last`: the highest sequence number used on this machine. Deploys, locks
//!   and unlocks for every env share it (design §3.3), so it sits at the top.
//! - `<state_root>/lock`: held for the whole of any change, so one runs at a time per machine.
//! - `<state_root>/<env>/`: `current_hash`, `locked` and `phase` for that env.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::{Refused, refuse};

/// What the target was doing when it last wrote `phase`. Anything but `Idle` at the start of
/// a deploy means an earlier one stopped halfway, and the operator must look before another runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Staging,
    Switching,
    Installing,
    Checking,
    /// Handed to `gshank-apply@<env>`: see [`EnvState::applying`] for the sequence number
    /// and the step it has reached.
    Applying,
    /// Accepted with a root change: waiting for the operator to run `gshank-apply-root` on the
    /// machine (docs/apply-root.md). See [`EnvState::waiting`]. Holds only this env.
    WaitingRoot,
}

impl Phase {
    /// Whether this phase stops deploys to the machine's other envs: everything but idle and
    /// a root change waiting for the operator (which holds only its own env).
    pub fn blocks_machine(self) -> bool {
        !matches!(self, Phase::Idle | Phase::WaitingRoot)
    }

    fn as_str(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Staging => "staging",
            Phase::Switching => "switching",
            Phase::Installing => "installing",
            Phase::Checking => "checking",
            Phase::Applying => "applying",
            Phase::WaitingRoot => "waiting-root",
        }
    }

    fn parse(s: &str) -> Option<Phase> {
        Some(match s {
            "idle" => Phase::Idle,
            "staging" => Phase::Staging,
            "switching" => Phase::Switching,
            "installing" => Phase::Installing,
            "checking" => Phase::Checking,
            "applying" => Phase::Applying,
            "waiting-root" => Phase::WaitingRoot,
            _ => return None,
        })
    }
}

/// A lock on an env: the sequence number of the statement (or failed deploy) that set it,
/// when it lapses by itself (`None`: only an unlock clears it), and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvLock {
    pub seq: u64,
    pub until: Option<u64>,
    pub reason: String,
}

impl EnvLock {
    /// Does the lock still hold at `now`?
    pub fn holds(&self, now: u64) -> bool {
        self.until.is_none_or(|u| now < u)
    }
}

/// An env's state, held under the machine-wide lock for as long as this value lives.
#[derive(Debug)]
pub struct EnvState {
    env: String,
    root: PathBuf,
    dir: PathBuf,
    /// `None` for a read-only `peek`, which must never write.
    _lock: Option<File>,
}

fn sync_dir(p: &Path) -> std::io::Result<()> {
    File::open(p)?.sync_all()
}

/// Create `dir` (mode 0700) if needed and make its existence durable: flush it and its parent.
fn make_dir(dir: &Path) -> Result<(), Refused> {
    let io = |e: std::io::Error| Refused(format!("cannot create {}: {e}", dir.display()));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(io)?;
    sync_dir(dir).map_err(io)?;
    if let Some(parent) = dir.parent() {
        sync_dir(parent).map_err(io)?;
    }
    Ok(())
}

impl EnvState {
    /// Open (creating if needed) the env's state and take the machine-wide lock. Fails at
    /// once, rather than waiting, if another change holds it.
    pub fn open(state_root: &Path, env: &str) -> Result<EnvState, Refused> {
        make_dir(state_root)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(state_root.join("lock"))
            .map_err(|e| Refused(format!("cannot open the state lock: {e}")))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return refuse("another deploy, lock or unlock is running on this machine"),
            Err(std::fs::TryLockError::Error(e)) => return refuse(format!("cannot lock the state: {e}")),
        }
        let dir = state_root.join(env);
        make_dir(&dir)?;
        Ok(EnvState { env: env.to_string(), root: state_root.to_path_buf(), dir, _lock: Some(lock) })
    }

    /// As [`EnvState::open`], but waits up to `wait` for another change to finish.
    pub fn open_wait(state_root: &Path, env: &str, wait: std::time::Duration) -> Result<EnvState, Refused> {
        let until = std::time::Instant::now() + wait;
        loop {
            match EnvState::open(state_root, env) {
                Err(e) if e.0.starts_with("another deploy") && std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(100)),
                r => return r,
            }
        }
    }

    /// A read-only look that takes no lock, for `status` and the metrics, so they work
    /// while a deploy runs. Values may be mid-change; each file is still read whole.
    pub fn peek(state_root: &Path, env: &str) -> EnvState {
        EnvState { env: env.to_string(), root: state_root.to_path_buf(), dir: state_root.join(env), _lock: None }
    }

    /// The env this state belongs to.
    pub fn env(&self) -> &str {
        &self.env
    }

    fn read(&self, name: &str) -> Result<Option<String>, Refused> {
        read_in(&self.dir, name)
    }

    /// Every change goes through here: a read-only view (`peek`) can never write or remove.
    fn writable(&self) -> Result<(), Refused> {
        if self._lock.is_none() {
            return refuse("internal error: write through a read-only view");
        }
        Ok(())
    }

    fn write(&self, name: &str, value: &str) -> Result<(), Refused> {
        if self._lock.is_none() {
            return refuse("internal error: write through a read-only view");
        }
        write_in(&self.dir, name, value)
    }

    pub fn last_seq(&self) -> Result<u64, Refused> {
        match read_in(&self.root, "last")? {
            None => Ok(0),
            Some(s) => s.parse().map_err(|_| Refused(format!("state file `last` is corrupt: {s:?}"))),
        }
    }

    /// Record a sequence number as used. Called before anything else changes, so a crash
    /// part-way can never make the same approval usable twice.
    pub fn use_seq(&self, seq: u64) -> Result<(), Refused> {
        self.writable()?;
        if seq <= self.last_seq()? {
            return refuse(format!("sequence {seq} was already used"));
        }
        write_in(&self.root, "last", &seq.to_string())
    }

    /// Deploy statements this machine has accepted, ever: for the monitoring's "a deploy happened"
    /// alert. Machine-wide, persisted, and only ever goes up (locks, unlocks and refusals
    /// don't count).
    pub fn deploy_attempts(&self) -> Result<u64, Refused> {
        match read_in(&self.root, "deploy_attempts")? {
            None => Ok(0),
            Some(s) => s.parse().map_err(|_| Refused(format!("state file `deploy_attempts` is corrupt: {s:?}"))),
        }
    }

    pub fn count_deploy_attempt(&self) -> Result<(), Refused> {
        self.writable()?;
        let n = self.deploy_attempts()?.checked_add(1).ok_or_else(|| Refused("deploy_attempts overflowed".into()))?;
        write_in(&self.root, "deploy_attempts", &n.to_string())
    }

    /// The `blake3:` fingerprint of what is installed now, or `None` before the first deploy.
    pub fn current_hash(&self) -> Result<Option<String>, Refused> {
        self.read("current_hash")
    }

    pub fn set_current_hash(&self, hash: &str) -> Result<(), Refused> {
        self.write("current_hash", hash)
    }

    /// Record that no Greenshank release is installed (a release placed by hand is live).
    pub fn clear_current_hash(&self) -> Result<(), Refused> {
        self.writable()?;
        if self._lock.is_none() {
            return refuse("internal error: write through a read-only view");
        }
        match std::fs::remove_file(self.dir.join("current_hash")) {
            Ok(()) => sync_dir(&self.dir).map_err(|e| Refused(format!("cannot write state current_hash: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => refuse(format!("cannot write state current_hash: {e}")),
        }
    }

    /// The env's lock, if one was set and not cleared (it may have lapsed: see `holds`).
    /// Stored as `<seq> <until or 0> <reason>`.
    pub fn locked(&self) -> Result<Option<EnvLock>, Refused> {
        let Some(s) = self.read("locked")? else { return Ok(None) };
        let corrupt = || Refused(format!("state file `locked` is corrupt: {s:?}"));
        let mut parts = s.splitn(3, ' ');
        let seq = parts.next().and_then(|x| x.parse().ok()).ok_or_else(corrupt)?;
        let until: u64 = parts.next().and_then(|x| x.parse().ok()).ok_or_else(corrupt)?;
        let reason = parts.next().unwrap_or("").to_string();
        Ok(Some(EnvLock { seq, until: (until != 0).then_some(until), reason }))
    }

    pub fn lock(&self, seq: u64, until: Option<u64>, reason: &str) -> Result<(), Refused> {
        let reason: String = reason.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        self.write("locked", &format!("{seq} {} {reason}", until.unwrap_or(0)))
    }

    /// Set aside the lock in place before the machine locks itself over it, so clearing the
    /// machine's own lock later brings the operator's lock back rather than losing it.
    pub fn stash_lock(&self, l: &EnvLock) -> Result<(), Refused> {
        self.write("stashed_lock", &format!("{} {} {}", l.seq, l.until.unwrap_or(0), l.reason))
    }

    /// Clear the machine's own lock: the operator's set-aside lock comes back if it still holds at
    /// `now`, otherwise the env is unlocked.
    pub fn clear_own_lock(&self, now: u64) -> Result<(), Refused> {
        self.writable()?;
        let stashed = self.read("stashed_lock")?;
        let _ = std::fs::remove_file(self.dir.join("stashed_lock"));
        if let Some(s) = stashed {
            let mut f = s.splitn(3, ' ');
            if let (Some(seq), Some(until), reason) = (f.next().and_then(|x| x.parse().ok()), f.next().and_then(|x| x.parse::<u64>().ok()), f.next().unwrap_or("")) {
                let until = (until != 0).then_some(until);
                if until.is_none_or(|u| now < u) {
                    return self.lock(seq, until, reason);
                }
            }
        }
        self.unlock()
    }

    pub fn unlock(&self) -> Result<(), Refused> {
        self.writable()?;
        match std::fs::remove_file(self.dir.join("locked")) {
            Ok(()) => sync_dir(&self.dir).map_err(|e| Refused(format!("cannot flush the unlock: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => refuse(format!("cannot clear the lock: {e}")),
        }
    }

    /// The last healthy deploy: `<release> <commit> <artifact> <seq>`, for the metrics.
    pub fn last_deploy(&self) -> Result<Option<String>, Refused> {
        self.read("last_deploy")
    }

    pub fn set_last_deploy(&self, v: &str) -> Result<(), Refused> {
        self.write("last_deploy", v)
    }

    /// The last attempt of any kind: `<release> <seq> <outcome>`, so the outcome survives
    /// a dropped ssh session and shows in the metrics.
    pub fn last_attempt(&self) -> Result<Option<String>, Refused> {
        self.read("last_attempt")
    }

    pub fn set_last_attempt(&self, v: &str) -> Result<(), Refused> {
        self.write("last_attempt", v)
    }

    /// The artifact fingerprint of a release folder, recorded when it was unpacked.
    pub fn release_hash(&self, folder: &str) -> Result<Option<String>, Refused> {
        if folder.contains('/') || folder.starts_with('.') {
            return refuse(format!("{folder:?} is not a release folder name"));
        }
        self.read(&format!("release.{folder}"))
    }

    pub fn set_release_hash(&self, folder: &str, hash: &str) -> Result<(), Refused> {
        self.write(&format!("release.{folder}"), hash)
    }

    pub fn forget_release(&self, folder: &str) {
        if self.writable().is_err() {
            return;
        }
        if !folder.contains('/') && self._lock.is_some() {
            let _ = std::fs::remove_file(self.dir.join(format!("release.{folder}")));
        }
    }

    pub fn phase(&self) -> Result<Phase, Refused> {
        match self.read("phase")? {
            None => Ok(Phase::Idle),
            Some(s) => Phase::parse(&s).ok_or_else(|| Refused(format!("state file `phase` is corrupt: {s:?}"))),
        }
    }

    pub fn set_phase(&self, p: Phase) -> Result<(), Refused> {
        self.write("phase", p.as_str())
    }
}

/// The outcome of the last deploy the machine finished on its own, for `status` to report
/// (docs/receiver-wiring.md).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Finished {
    pub seq: u64,
    pub outcome: String,
    pub message: String,
}

impl EnvState {
    /// While the phase is `Applying`: the sequence number being applied and the step reached.
    pub fn applying(&self) -> Result<Option<(u64, String)>, Refused> {
        Ok(self.read("applying")?.and_then(|v| {
            let (seq, step) = v.split_once(' ')?;
            Some((seq.parse().ok()?, step.to_string()))
        }))
    }

    /// Enter `Applying` for `seq`, at `step`.
    pub fn set_applying(&self, seq: u64, step: &str) -> Result<(), Refused> {
        if !step.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return refuse(format!("step {step:?} is not a plain word"));
        }
        self.write("applying", &format!("{seq} {step}"))?;
        self.set_phase(Phase::Applying)
    }

    /// The root change waiting for the operator: (seq, until when, in unix seconds), while the
    /// phase is `WaitingRoot`.
    pub fn waiting(&self) -> Result<Option<(u64, u64)>, Refused> {
        if self.phase()? != Phase::WaitingRoot {
            return Ok(None);
        }
        Ok(self.read("waiting")?.and_then(|v| {
            let (seq, until) = v.split_once(' ')?;
            Some((seq.parse().ok()?, until.parse().ok()?))
        }))
    }

    /// Enter `WaitingRoot` for `seq`, until `until` (unix seconds).
    pub fn set_waiting(&self, seq: u64, until: u64) -> Result<(), Refused> {
        self.write("waiting", &format!("{seq} {until}"))?;
        self.set_phase(Phase::WaitingRoot)
    }

    /// The last finished deploy's outcome, if any.
    pub fn finished(&self) -> Result<Option<Finished>, Refused> {
        Ok(self.read("finished")?.and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Record a finished deploy's outcome. The message is cut to 4 KB and stripped of
    /// control characters.
    pub fn set_finished(&self, seq: u64, outcome: &str, message: &str) -> Result<(), Refused> {
        let mut m: String = message.chars().filter(|c| !c.is_control()).collect();
        while m.len() > 4096 {
            m.pop();
        }
        let f = Finished { seq, outcome: outcome.to_string(), message: m };
        self.write("finished", &serde_json::to_string(&f).map_err(|e| Refused(format!("cannot record the outcome: {e}")))?)
    }
}

fn read_in(dir: &Path, name: &str) -> Result<Option<String>, Refused> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Non-blocking and never through a link, so a fifo or link planted in the state folder
    // is refused instead of hanging the receiver or reading elsewhere.
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(dir.join(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return refuse(format!("cannot read state {}: {e} (a link or special file there must be removed by hand)", dir.join(name).display())),
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return refuse(format!("state {} is not a regular file: remove it by hand", dir.join(name).display()));
    }
    let mut s = String::new();
    (&f).read_to_string(&mut s).map_err(|e| Refused(format!("cannot read state {name}: {e}")))?;
    Ok(Some(s.trim_end_matches('\n').to_string()))
}

/// Write a state file durably: temp file, fsync, rename, fsync the directory.
fn write_in(dir: &Path, name: &str, value: &str) -> Result<(), Refused> {
    let io = |e: std::io::Error| Refused(format!("cannot write state {name}: {e}"));
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp).map_err(io)?;
    f.write_all(value.as_bytes()).map_err(io)?;
    f.write_all(b"\n").map_err(io)?;
    f.sync_all().map_err(io)?;
    std::fs::rename(&tmp, dir.join(name)).map_err(io)?;
    sync_dir(dir).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sequence_is_recorded_and_never_reused() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.last_seq().unwrap(), 0);
        s.use_seq(5).unwrap();
        assert!(s.use_seq(5).is_err());
        assert!(s.use_seq(4).is_err());
        drop(s);
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.last_seq().unwrap(), 5);
        drop(s);
        let other = EnvState::open(d.path(), "other").unwrap();
        assert!(other.use_seq(5).is_err(), "the counter is shared by every env");
        assert_eq!(other.env(), "other");
        let mode = std::fs::metadata(d.path().join("web1")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_second_deploy_is_refused_while_one_runs() {
        let d = tempfile::tempdir().unwrap();
        let _a = EnvState::open(d.path(), "web1").unwrap();
        let b = EnvState::open(d.path(), "web1");
        assert!(b.is_err_and(|e| e.0.contains("another deploy")));
        // One lock and one counter for the whole machine, across envs.
        assert!(EnvState::open(d.path(), "other").is_err());
    }

    #[test]
    fn lock_phase_and_hash_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.locked().unwrap(), None);
        s.lock(18, None, "clean-run\nperiod").unwrap();
        assert_eq!(s.locked().unwrap(), Some(EnvLock { seq: 18, until: None, reason: "clean-run period".into() }));
        s.lock(19, Some(100), "until a time").unwrap();
        let l = s.locked().unwrap().unwrap();
        assert!(l.holds(99) && !l.holds(100));
        s.unlock().unwrap();
        assert_eq!(s.locked().unwrap(), None);
        assert_eq!(s.phase().unwrap(), Phase::Idle);
        s.set_phase(Phase::Installing).unwrap();
        assert_eq!(s.phase().unwrap(), Phase::Installing);
        s.set_current_hash("blake3:00").unwrap();
        assert_eq!(s.current_hash().unwrap().as_deref(), Some("blake3:00"));
    }

    #[test]
    fn applying_and_finished_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let st = EnvState::open(d.path(), "prod").unwrap();
        assert_eq!(st.applying().unwrap(), None);
        st.set_applying(7, "preflight").unwrap();
        assert_eq!(st.phase().unwrap(), Phase::Applying);
        assert_eq!(st.applying().unwrap(), Some((7, "preflight".into())));
        assert!(st.set_applying(7, "pre flight\n").is_err());
        st.set_finished(7, "rolled_back", &format!("v2 broke\u{1b}[31m {}", "x".repeat(5000))).unwrap();
        let f = st.finished().unwrap().unwrap();
        assert_eq!((f.seq, f.outcome.as_str()), (7, "rolled_back"));
        assert!(f.message.len() <= 4096 && !f.message.contains('\u{1b}'));
        drop(st);
        assert_eq!(EnvState::peek(d.path(), "prod").finished().unwrap().unwrap().seq, 7, "status reads it without the lock");
    }

    #[test]
    fn open_wait_waits_for_the_lock_then_gives_up() {
        let d = tempfile::tempdir().unwrap();
        let held = EnvState::open(d.path(), "prod").unwrap();
        let t = std::time::Instant::now();
        assert!(EnvState::open_wait(d.path(), "prod", std::time::Duration::from_millis(300)).is_err());
        assert!(t.elapsed() >= std::time::Duration::from_millis(300));
        let p = d.path().to_path_buf();
        let waiter = std::thread::spawn(move || EnvState::open_wait(&p, "other", std::time::Duration::from_secs(5)).map(|_| ()));
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(held);
        waiter.join().unwrap().unwrap();
    }

    #[test]
    fn writes_are_plain_files_synced_and_left_without_tmps() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        s.use_seq(9).unwrap();
        s.set_current_hash("blake3:00").unwrap();
        s.set_phase(Phase::Checking).unwrap();
        s.lock(10, Some(123), "reason").unwrap();
        let rd = |p: &Path| std::fs::read_to_string(p).unwrap();
        assert_eq!(rd(&d.path().join("last")), "9\n");
        assert_eq!(rd(&d.path().join("web1/current_hash")), "blake3:00\n");
        assert_eq!(rd(&d.path().join("web1/phase")), "checking\n");
        assert_eq!(rd(&d.path().join("web1/locked")), "10 123 reason\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for p in ["last", "web1/current_hash", "web1/phase", "web1/locked"] {
            assert_eq!(mode(&d.path().join(p)), 0o600, "{p}");
        }
        // The temp file was renamed, not left behind.
        assert!(!d.path().join(".last.tmp").exists());
        for e in std::fs::read_dir(d.path().join("web1")).unwrap() {
            assert!(!e.unwrap().file_name().to_string_lossy().ends_with(".tmp"), "a temp file was left behind");
        }
    }

    #[test]
    fn a_planted_link_or_fifo_is_refused_not_followed_or_blocked() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        let dir = d.path().join("web1");
        // A link where current_hash should be: refused, never followed.
        std::os::unix::fs::symlink("/etc/hostname", dir.join("current_hash")).unwrap();
        let e = s.current_hash().unwrap_err().0;
        assert!(e.contains("must be removed by hand"), "{e}");
        std::fs::remove_file(dir.join("current_hash")).unwrap();
        // A fifo where phase should be: refused at once, never blocks.
        let fifo = dir.join("phase");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let started = std::time::Instant::now();
        let e = s.phase().unwrap_err().0;
        assert!(e.contains("not a regular file"), "{e}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "never blocks");
        std::fs::remove_file(&fifo).unwrap();
        // A fifo on the machine-wide counter too.
        s.use_seq(1).unwrap();
        let last = d.path().join("last");
        std::fs::remove_file(&last).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(&last).status().unwrap().success());
        assert!(s.last_seq().is_err(), "a fifo for last");
    }

    #[test]
    fn a_read_only_peek_never_writes() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        s.set_phase(Phase::Checking).unwrap();
        s.lock(3, None, "r").unwrap();
        s.set_release_hash("v1-3", "blake3:aa").unwrap();
        drop(s);
        let p = EnvState::peek(d.path(), "web1");
        assert_eq!(p.phase().unwrap(), Phase::Checking, "reads still work");
        assert_eq!(p.locked().unwrap().unwrap().seq, 3);
        assert!(p.use_seq(1).is_err());
        assert!(p.count_deploy_attempt().is_err());
        assert!(p.set_phase(Phase::Idle).is_err());
        assert!(p.set_current_hash("x").is_err());
        assert!(p.clear_current_hash().is_err());
        assert!(p.lock(1, None, "x").is_err());
        assert!(p.unlock().is_err());
        assert!(p.set_applying(1, "x").is_err());
        assert!(p.set_finished(1, "ok", "m").is_err());
        assert!(p.stash_lock(&EnvLock { seq: 1, until: None, reason: "r".into() }).is_err());
        p.forget_release("v1-3"); // a silent no-op, the file stays
        assert_eq!(p.release_hash("v1-3").unwrap().as_deref(), Some("blake3:aa"));
        let rd = |n: &str| std::fs::read_to_string(d.path().join("web1").join(n)).unwrap();
        assert_eq!(rd("phase"), "checking\n");
        assert_eq!(rd("locked"), "3 0 r\n");
    }

    #[test]
    fn a_stashed_lock_comes_back_only_while_it_still_holds() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        let l = EnvLock { seq: 5, until: Some(1000), reason: "alice".into() };
        s.lock(l.seq, l.until, &l.reason).unwrap();
        s.stash_lock(&l).unwrap();
        s.clear_own_lock(500).unwrap();
        assert_eq!(s.locked().unwrap(), Some(l.clone()), "still holding: it comes back");
        assert!(!d.path().join("web1/stashed_lock").exists(), "the stash itself is cleared");
        let g = EnvLock { seq: 6, until: Some(100), reason: "gone".into() };
        s.lock(g.seq, g.until, &g.reason).unwrap();
        s.stash_lock(&g).unwrap();
        s.clear_own_lock(200).unwrap();
        assert_eq!(s.locked().unwrap(), None, "lapsed: the env is unlocked");
        // And clearing with nothing stashed simply unlocks.
        s.lock(7, None, "x").unwrap();
        s.clear_own_lock(0).unwrap();
        assert_eq!(s.locked().unwrap(), None);
    }

    #[test]
    fn counters_hashes_and_attempts_persist_and_check_names() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.deploy_attempts().unwrap(), 0);
        s.count_deploy_attempt().unwrap();
        s.count_deploy_attempt().unwrap();
        assert_eq!(s.deploy_attempts().unwrap(), 2);
        assert_eq!(s.last_deploy().unwrap(), None);
        s.set_last_deploy("v1-3 abc123 blake3:aa 7").unwrap();
        assert_eq!(s.last_deploy().unwrap().as_deref(), Some("v1-3 abc123 blake3:aa 7"));
        assert_eq!(s.last_attempt().unwrap(), None);
        s.set_last_attempt("v1-3 7 deployed").unwrap();
        assert_eq!(s.last_attempt().unwrap().as_deref(), Some("v1-3 7 deployed"));
        assert_eq!(s.release_hash("v1-3").unwrap(), None);
        s.set_release_hash("v1-3", "blake3:aa").unwrap();
        assert_eq!(s.release_hash("v1-3").unwrap().as_deref(), Some("blake3:aa"));
        s.clear_current_hash().unwrap(); // nothing set: fine
        s.set_current_hash("blake3:aa").unwrap();
        s.clear_current_hash().unwrap();
        assert_eq!(s.current_hash().unwrap(), None);
        s.clear_current_hash().unwrap(); // already clear: fine
        s.forget_release("v1-3");
        assert_eq!(s.release_hash("v1-3").unwrap(), None);
        for bad in ["../x", "a/b", ".hidden"] {
            assert!(s.release_hash(bad).is_err(), "{bad}");
        }
        drop(s);
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.deploy_attempts().unwrap(), 2, "the counter survives a reopen");
    }

    #[test]
    fn waiting_holds_seq_and_until_and_needs_its_phase() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        assert_eq!(s.waiting().unwrap(), None);
        assert!(s.set_applying(1, "Preflight").is_err(), "a step is a plain lowercase word");
        s.set_waiting(9, 1799999999).unwrap();
        assert_eq!(s.phase().unwrap(), Phase::WaitingRoot);
        assert_eq!(s.waiting().unwrap(), Some((9, 1799999999)));
        s.set_phase(Phase::Idle).unwrap();
        assert_eq!(s.waiting().unwrap(), None, "outside WaitingRoot there is nothing waiting");
    }

    #[test]
    fn corrupt_state_files_are_named_not_invented() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        std::fs::write(d.path().join("last"), "abc\n").unwrap();
        let e = s.last_seq().unwrap_err().0;
        assert!(e.contains("last") && e.contains("corrupt"), "{e}");
        std::fs::write(d.path().join("deploy_attempts"), "1x\n").unwrap();
        assert!(s.deploy_attempts().unwrap_err().0.contains("corrupt"));
        std::fs::write(d.path().join("web1/phase"), "flying\n").unwrap();
        let e = s.phase().unwrap_err().0;
        assert!(e.contains("phase") && e.contains("corrupt"), "{e}");
        std::fs::write(d.path().join("web1/locked"), "not-a-lock\n").unwrap();
        let e = s.locked().unwrap_err().0;
        assert!(e.contains("locked") && e.contains("corrupt"), "{e}");
    }

    #[test]
    fn records_round_trip_and_survive_half_writes_and_older_receivers() {
        let d = tempfile::tempdir().unwrap();
        let s = EnvState::open(d.path(), "web1").unwrap();
        let env = d.path().join("web1");
        // finished: quotes, backslashes and unicode survive the JSON round trip.
        s.set_finished(11, "deployed", "he said \"hi\" \\ ok \u{fc}n\u{ef}code").unwrap();
        let f = s.finished().unwrap().unwrap();
        assert_eq!((f.seq, f.outcome.as_str(), f.message.as_str()), (11, "deployed", "he said \"hi\" \\ ok \u{fc}n\u{ef}code"));
        // A stashed lock keeps its full multi-word reason through clear_own_lock.
        let l = EnvLock { seq: 12, until: Some(2000), reason: "unhealthy; also: alice said wait".into() };
        s.lock(l.seq, l.until, &l.reason).unwrap();
        s.stash_lock(&l).unwrap();
        s.clear_own_lock(1000).unwrap();
        assert_eq!(s.locked().unwrap(), Some(l), "the whole reason comes back");
        // A half-written file is named corrupt, never guessed at.
        std::fs::write(env.join("locked"), "10 \n").unwrap();
        assert!(s.locked().unwrap_err().0.contains("corrupt"), "a lock cut off before its time");
        std::fs::write(d.path().join("last"), "").unwrap();
        let e = s.last_seq().unwrap_err().0;
        assert!(e.contains("last") && e.contains("corrupt"), "an empty last is corrupt: {e}");
        std::fs::write(d.path().join("last"), "7\n").unwrap();
        assert_eq!(s.last_seq().unwrap(), 7);
        // A leftover temp file is ignored; the real file is read.
        s.set_phase(Phase::Switching).unwrap();
        std::fs::write(env.join(".phase.tmp"), "checking\n").unwrap();
        assert_eq!(s.phase().unwrap(), Phase::Switching, "the temp file is not read");
        std::fs::remove_file(env.join(".phase.tmp")).unwrap();
        // Older receivers: a two-field lock reads with an empty reason...
        std::fs::write(env.join("locked"), "13 1500\n").unwrap();
        assert_eq!(s.locked().unwrap(), Some(EnvLock { seq: 13, until: Some(1500), reason: String::new() }));
        // ...and a finished record written before its later fields exist is read as none,
        // not an error and never invented.
        std::fs::write(env.join("finished"), "{\"seq\":14,\"outcome\":\"ok\"}\n").unwrap();
        assert_eq!(s.finished().unwrap(), None, "an old finished record is not invented");
        drop(s);
    }

    #[test]
    fn which_phases_stop_the_whole_machine_and_when_a_lock_lapses() {
        for p in [Phase::Staging, Phase::Switching, Phase::Installing, Phase::Checking, Phase::Applying] {
            assert!(p.blocks_machine(), "{p:?}");
        }
        assert!(!Phase::Idle.blocks_machine());
        assert!(!Phase::WaitingRoot.blocks_machine(), "a root change waits only on its own env");
        assert!(EnvLock { seq: 1, until: None, reason: "".into() }.holds(u64::MAX), "a lock without a time never lapses");
    }
}
