//! What the root helper lets the receiver's own user do to a non-module env (security audit
//! 27 Dec, F1; docs/security/2026-12-27.md). Without these checks a taken-over `gshank-recv`
//! could switch an env back to an older sealed release, re-run one, restore the last snapshot,
//! or stop and start the app, with no passkey.
//!
//! - `apply` only the release root sealed last for the env, and only once.
//! - The deploy's own verbs (`stop`, `start`, `switch`, `snapshot`, `restore`, `preflight`,
//!   `install`, `health`, `timers`) only from inside the env's `gshank-apply@` unit, where only
//!   systemd can put a process (`moduleenv::in_unit_cgroup`), and only for what root's request
//!   for that deploy names: `switch` to its release or root's recorded previous one, `restore`
//!   only the snapshot this deploy took. `root-install` and `root-restore` likewise, for the
//!   seq of the deploy running.
//! - `apply` never a release whose root files differ from those installed: it waits for
//!   `gshank-apply-root`.
//!
//! An ungated env's seal checks no passkey, so there the receiver can still seal an older
//! artifact under a new seq: these checks matter for gated envs.
//!
//! The operator's runbook steps (sudo from their own account) are not checked here.

use std::path::{Path, PathBuf};

use crate::Refused;

/// The verbs a deploy runs from inside its unit.
pub const DEPLOY_VERBS: [&str; 9] = ["stop", "start", "switch", "snapshot", "restore", "preflight", "install", "health", "timers"];

/// Whether `apply <env> <folder> <seq>` may start a deploy: `folder` is `<release>-<seq>`,
/// `seq` is the highest root has sealed for the env, and no deploy of it (or of a later seq)
/// was started before: by the helper (`applied`), by apply-root (`floor`), or at all
/// (`kept`: the highest seq of the live and previous releases, which covers deploys from
/// before this record existed).
pub fn apply_allowed(folder: &str, seq: u64, highest_sealed: u64, applied: u64, floor: Option<u64>, kept: u64) -> Result<(), Refused> {
    if crate::seal::seq_of(folder) != Some(seq) {
        return Err(Refused(format!("{folder} is not the release of seq {seq}")));
    }
    if seq != highest_sealed {
        return Err(Refused(format!("seq {seq} is not the release root sealed last for this env (seq {highest_sealed})")));
    }
    if seq <= applied || seq <= kept || floor.is_some_and(|f| seq <= f) {
        return Err(Refused(format!("seq {seq} was already applied to this env")));
    }
    Ok(())
}

/// Root's request for the deploy now running: its seq and release folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    pub seq: u64,
    pub folder: String,
}

/// Whether one of the deploy's verbs may run for `running`, given the env's live release and
/// root's recorded previous one. `arg` is the verb's folder (switch, preflight, install,
/// health) or snapshot time (restore); `taken` is root's note of the snapshot this deploy took.
pub fn deploy_verb_allowed(verb: &str, arg: Option<&str>, running: &Running, live: Option<&str>, previous: Option<&str>, taken: Option<(u64, i64)>) -> Result<(), Refused> {
    let folder_is = |f: &str, ok: &[Option<&str>]| ok.contains(&Some(f));
    match (verb, arg) {
        ("stop" | "start" | "snapshot" | "timers", _) => Ok(()),
        ("preflight" | "install", Some(f)) if f == running.folder => Ok(()),
        ("preflight" | "install", Some(f)) => Err(Refused(format!("this deploy is of {}, not {f}", running.folder))),
        // The rollback switches back to the release that was live (root's previous once the
        // deploy switched), and checks the health of whatever is live.
        ("switch", Some(f)) if f == running.folder || folder_is(f, &[previous]) => Ok(()),
        ("health", Some(f)) if f == running.folder || folder_is(f, &[previous, live]) => Ok(()),
        ("switch" | "health", Some(f)) => Err(Refused(format!("this deploy is of {}; {f} is neither it nor the release before it", running.folder))),
        ("restore", Some(t)) => match taken {
            Some((seq, at)) if seq == running.seq && t.parse::<i64>().ok() == Some(at) => Ok(()),
            _ => Err(Refused("restore takes only the snapshot this deploy took".into())),
        },
        _ => Err(Refused(format!("{verb} is not one of a deploy's verbs"))),
    }
}

/// Root's record of the highest seq the helper's `apply` started for each env
/// (`<dir>/<env>`, a number). Under `/services/greenshank-receive/applied`, root's alone.
pub struct Applied<'a> {
    pub dir: &'a Path,
}

impl Applied<'_> {
    fn file(&self, env: &str) -> PathBuf {
        self.dir.join(env)
    }

    /// The highest seq applied, 0 if none yet. A record that can't be read refuses.
    pub fn last(&self, env: &str) -> Result<u64, Refused> {
        match std::fs::read_to_string(self.file(env)) {
            Ok(t) => t.trim().parse().map_err(|_| Refused(format!("{}: not a number", self.file(env).display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(Refused(format!("{}: {e}", self.file(env).display()))),
        }
    }

    /// At a receiver upgrade (the operator's `seed-applied`): a missing record starts at the
    /// highest seq root sealed, so no release sealed before the record existed can be started
    /// by the helper's `apply`. A record already there is left alone. Returns the seq written.
    pub fn seed(&self, env: &str, highest_sealed: u64) -> Result<Option<u64>, Refused> {
        match std::fs::symlink_metadata(self.file(env)) {
            Ok(m) if m.is_file() => Ok(None),
            Ok(_) => Err(Refused(format!("{}: not a plain file", self.file(env).display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.note(env, highest_sealed).map(|()| Some(highest_sealed)),
            Err(e) => Err(Refused(format!("{}: {e}", self.file(env).display()))),
        }
    }

    /// Record `seq` as applied (never lowers the record).
    pub fn note(&self, env: &str, seq: u64) -> Result<(), Refused> {
        use std::os::unix::fs::DirBuilderExt;
        let seq = seq.max(self.last(env)?);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.dir).map_err(|e| Refused(format!("{}: {e}", self.dir.display())))?;
        let tmp = self.dir.join(format!(".{env}.tmp"));
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(seq.to_string().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, self.file(env))
        };
        write().map_err(|e| Refused(format!("the applied record: {e}")))
    }
}

/// Root's note of the snapshot a deploy took: `<run_dir>/<env>.taken`, "<seq> <taken>".
pub fn taken_file(run_dir: &Path, env: &str) -> PathBuf {
    run_dir.join(format!("{env}.taken"))
}

/// Note that the deploy of `seq` took the snapshot `taken`.
pub fn note_taken(run_dir: &Path, env: &str, seq: u64, taken: i64) -> Result<(), Refused> {
    let (f, tmp) = (taken_file(run_dir, env), run_dir.join(format!(".{env}.taken.tmp")));
    std::fs::write(&tmp, format!("{seq} {taken}")).and_then(|()| std::fs::rename(&tmp, &f)).map_err(|e| Refused(format!("{}: {e}", f.display())))
}

/// The snapshot the running deploy took, if root noted one: only a plain file owned by
/// `owner` (root) counts.
pub fn taken_of(run_dir: &Path, env: &str, owner: u32) -> Option<(u64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let f = taken_file(run_dir, env);
    let md = std::fs::symlink_metadata(&f).ok()?;
    if !md.is_file() || md.uid() != owner {
        return None;
    }
    let t = std::fs::read_to_string(&f).ok()?;
    let (s, at) = t.trim().split_once(' ')?;
    Some((s.parse().ok()?, at.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run() -> Running {
        Running { seq: 8, folder: "v2-8".into() }
    }

    #[test]
    fn apply_takes_only_the_last_sealed_release_once() {
        assert!(apply_allowed("v2-8", 8, 8, 7, Some(6), 7).is_ok());
        assert!(apply_allowed("v2-8", 8, 8, 0, None, 7).is_ok(), "the first deploy after the upgrade");
        for (folder, seq, highest, applied, floor, kept, why) in [
            ("v1-1", 1, 8, 7, None, 7, "an older sealed release"),
            ("v1-1", 8, 8, 7, None, 7, "a folder that isn't seq 8's"),
            ("v2-8", 8, 8, 8, None, 7, "already applied by the helper"),
            ("v2-8", 8, 8, 7, Some(8), 7, "already applied by apply-root"),
            ("v2-8", 8, 9, 7, None, 7, "a newer one is sealed"),
            ("v2", 8, 8, 7, None, 7, "a name with no seq"),
            ("v2-8", 8, 8, 0, None, 8, "live or previous already, from before the record"),
            ("v2-9", 9, 9, 0, None, 10, "a seq below one already live or previous"),
        ] {
            assert!(apply_allowed(folder, seq, highest, applied, floor, kept).is_err(), "{why}");
        }
    }

    #[test]
    fn a_deploys_verbs_reach_only_its_own_releases() {
        let r = run();
        let ok = |v: &str, a: Option<&str>| deploy_verb_allowed(v, a, &r, Some("v1-7"), Some("v1-7"), Some((8, 42))).is_ok();
        for v in ["stop", "start", "snapshot", "timers"] {
            assert!(ok(v, None), "{v}");
        }
        assert!(ok("preflight", Some("v2-8")) && ok("install", Some("v2-8")) && ok("health", Some("v2-8")));
        assert!(!ok("preflight", Some("v1-7")) && !ok("install", Some("v0-3")));
        assert!(ok("switch", Some("v2-8")) && ok("switch", Some("v1-7")), "forward, and back to the previous");
        assert!(!ok("switch", Some("v0-3")) && !ok("health", Some("v0-3")), "an older release");
        assert!(ok("restore", Some("42")));
        assert!(!ok("restore", Some("41")), "another snapshot");
        assert!(!ok("seal", None) && !ok("switch", None));
    }

    #[test]
    fn after_switching_back_the_live_release_may_be_health_checked() {
        // Switching back makes root record the new release as previous; the old one is live.
        let r = run();
        assert!(deploy_verb_allowed("health", Some("v1-7"), &r, Some("v1-7"), Some("v2-8"), None).is_ok());
        assert!(deploy_verb_allowed("switch", Some("v0-3"), &r, Some("v1-7"), Some("v2-8"), None).is_err());
    }

    #[test]
    fn restore_needs_root_s_note_for_this_deploy() {
        let r = run();
        assert!(deploy_verb_allowed("restore", Some("42"), &r, None, None, None).is_err(), "no snapshot noted");
        assert!(deploy_verb_allowed("restore", Some("42"), &r, None, None, Some((7, 42))).is_err(), "an earlier deploy's");
    }

    #[test]
    fn the_records_read_back_and_never_go_down() {
        let t = tempfile::tempdir().unwrap();
        let a = Applied { dir: &t.path().join("applied") };
        assert_eq!(a.last("e").unwrap(), 0);
        a.note("e", 8).unwrap();
        a.note("e", 5).unwrap();
        assert_eq!(a.last("e").unwrap(), 8);
        std::fs::write(t.path().join("applied/e"), "x").unwrap();
        assert!(a.last("e").is_err(), "a damaged record refuses");

        let me = nix_uid();
        assert_eq!(taken_of(t.path(), "e", me), None);
        note_taken(t.path(), "e", 8, 42).unwrap();
        assert_eq!(taken_of(t.path(), "e", me), Some((8, 42)));
        assert_eq!(taken_of(t.path(), "e", me + 1), None, "only root's own note counts");
    }
    #[test]
    fn a_missing_applied_record_is_seeded_from_the_highest_sealed_and_a_present_one_is_kept() {
        let t = tempfile::tempdir().unwrap();
        let a = Applied { dir: &t.path().join("applied") };
        // Before the seed, the helper would start seq 8, sealed before the record existed.
        assert!(apply_allowed("v2-8", 8, 8, a.last("e").unwrap(), None, 7).is_ok());
        assert_eq!(a.seed("e", 8).unwrap(), Some(8));
        assert!(apply_allowed("v2-8", 8, 8, a.last("e").unwrap(), None, 7).is_err());
        // The next seal is still started, and a second seed changes nothing.
        assert!(apply_allowed("v2-9", 9, 9, a.last("e").unwrap(), None, 8).is_ok());
        a.note("e", 9).unwrap();
        assert_eq!(a.seed("e", 12).unwrap(), None);
        assert_eq!(a.last("e").unwrap(), 9);
        // A record that is a link is refused, not followed or replaced.
        std::os::unix::fs::symlink("/nonexistent", t.path().join("applied/f")).unwrap();
        assert!(a.seed("f", 3).is_err());
    }

    fn nix_uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }
}
