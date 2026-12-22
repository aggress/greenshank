//! Accepting a deploy (design §3.3): everything a statement must pass on the target before
//! anything changes, in one call, so no step can be skipped or run against the wrong env.

use std::path::Path;

use gshank_statement::{Deploy, Lock, Statement, Unlock};

use crate::passkey::{self, Assertion};
use crate::settings::Settings;
use crate::state::EnvState;
use crate::{Refused, refuse};

/// Where the receiver keeps what it trusts.
pub struct Target<'a> {
    pub settings: &'a Settings,
    /// The receiver's state (`last`, per-env folders).
    pub state_root: &'a Path,
    /// The operator's hand-made freezes: a file `<freeze_root>/<env>` (or `<freeze_root>/all`),
    /// created by the operator as root. While one exists nothing changes that env, hotfix or not,
    /// and the receiver never removes it.
    pub freeze_root: &'a Path,
}

/// Fails closed: anything at the path counts, and so does any doubt (the freeze folder
/// missing, not a folder, or unreadable to the receiver).
pub fn frozen(freeze_root: &Path, env: &str) -> bool {
    match std::fs::metadata(freeze_root) {
        Ok(m) if m.is_dir() => {}
        _ => return true,
    }
    [env, "all"].iter().any(|n| match std::fs::symlink_metadata(freeze_root.join(n)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    })
}

/// Check `text` (with its passkey `approval`, for gated envs) against this target, for an
/// artifact whose bytes hash to `artifact_hash`. On success the statement's sequence number
/// has been recorded as used, and the returned state holds the machine-wide lock: the
/// caller installs while holding it.
pub fn accept_deploy(t: &Target, text: &str, approval: Option<&Assertion>, artifact_hash: &str, now: u64) -> Result<(Deploy, EnvState), Refused> {
    let d = match Statement::parse(text).map_err(|e| Refused(format!("statement: {e}")))? {
        Statement::Deploy(d) => d,
        _ => return refuse("expected a deploy statement"),
    };
    let env = t.settings.env(&d.env)?;
    if frozen(t.freeze_root, &d.env) {
        return refuse(format!("env {} is frozen by hand; only the operator can lift it, as root", d.env));
    }
    let state = EnvState::open(t.state_root, &d.env)?;
    check_deploy(&d, t.settings, &state, artifact_hash, now)?;
    // One deploy per machine: every env must be idle. Under the machine-wide lock, so
    // nothing can start between this check and the hand-over (docs/receiver-wiring.md).
    for name in t.settings.env.keys().filter(|n| **n != d.env) {
        let other = EnvState::peek(t.state_root, name);
        if other.phase()?.blocks_machine() {
            return refuse(format!("{name} has a deploy in progress or stopped part way; only one runs per machine"));
        }
    }
    if let Some(until) = crate::quiet::quiet_until(&env.quiet, now as i64)? {
        return refuse(format!("{} is in quiet hours until {}", d.env, gshank_statement::format_time(until as u64)));
    }
    if env.gated {
        let a = approval.ok_or_else(|| Refused(format!("env {} needs the approver's passkey approval", d.env)))?;
        let origin = env.origin.as_deref().ok_or_else(|| Refused("gated env has no origin".into()))?;
        passkey::verify(text, a, origin, &t.settings.approvers(env, now))?;
    }
    state.use_seq(d.target_seq)?;
    state.count_deploy_attempt()?;
    Ok((d, state))
}

/// The checks every statement kind shares: for this machine, an env this target knows,
/// fresh and new by the target's clock, and approved by passkey when the env is gated.
/// Returns the env's state, under the machine-wide lock.
fn open_checked(t: &Target, st: &Statement, text: &str, approval: Option<&Assertion>, now: u64) -> Result<EnvState, Refused> {
    let env = t.settings.env(st.env())?;
    if st.host() != t.settings.host {
        return refuse(format!("statement is for host {:?}, this is {:?}", st.host(), t.settings.host));
    }
    let state = EnvState::open(t.state_root, st.env())?;
    st.check_fresh(now, state.last_seq()?).map_err(|e| Refused(e.0))?;
    if env.gated {
        let a = approval.ok_or_else(|| Refused(format!("env {} needs the approver's passkey approval", st.env())))?;
        let origin = env.origin.as_deref().ok_or_else(|| Refused("gated env has no origin".into()))?;
        passkey::verify(text, a, origin, &t.settings.approvers(env, now))?;
    }
    Ok(state)
}

/// Lock an env (design §3.2): no deploys until it lapses at `until` or an unlock names it.
/// Allowed while frozen: a lock only ever adds caution. A new lock replaces an older one.
/// Returns the statement and the end time the machine actually keeps (`None`: until unlocked),
/// which can be later than the statement's own when a stronger lock is already in place.
pub fn accept_lock(t: &Target, text: &str, approval: Option<&Assertion>, now: u64) -> Result<(Lock, Option<u64>), Refused> {
    let st = Statement::parse(text).map_err(|e| Refused(format!("statement: {e}")))?;
    let Statement::Lock(l) = &st else { return refuse("expected a lock statement") };
    if l.until <= now {
        return refuse("the lock would already have lapsed");
    }
    let state = open_checked(t, &st, text, approval, now)?;
    state.use_seq(l.target_seq)?;
    // A new lock never weakens the one in place: the target's own lock (no end time)
    // stays permanent, and a later end time wins.
    // When the lock in place is the stronger one, its reason is kept too, so the reason it
    // was locked for (an unhealthy deploy, say) is never lost.
    let (until, reason) = match state.locked()? {
        Some(old) if old.holds(now) => {
            let until = old.until.map(|u| u.max(l.until));
            let reason = if until != Some(l.until) && old.reason != l.reason {
                let r = format!("{}; also: {}", old.reason, l.reason);
                r.chars().take(200).collect::<String>().trim().to_string()
            } else {
                l.reason.clone()
            };
            (until, reason)
        }
        _ => (Some(l.until), l.reason.clone()),
    };
    state.lock(l.target_seq, until, &reason)?;
    Ok((l.clone(), until))
}

/// Clear a lock (design §3.2). The unlock must name the lock in place now, so one approved
/// earlier can't be saved and used against a later lock. A freeze is untouched.
pub fn accept_unlock(t: &Target, text: &str, approval: Option<&Assertion>, now: u64) -> Result<Unlock, Refused> {
    let st = Statement::parse(text).map_err(|e| Refused(format!("statement: {e}")))?;
    let Statement::Unlock(u) = &st else { return refuse("expected an unlock statement") };
    let state = open_checked(t, &st, text, approval, now)?;
    match state.locked()? {
        Some(l) if l.seq == u.lock_seq => {}
        Some(l) => return refuse(format!("this unlock names lock {}, but the lock in place is {}", u.lock_seq, l.seq)),
        None => return refuse(format!("env {} is not locked", u.env)),
    }
    if state.phase()?.blocks_machine() {
        return refuse(format!("an earlier deploy to {} stopped halfway; check it by hand before unlocking", u.env));
    }
    state.use_seq(u.target_seq)?;
    // Clearing the machine's own lock brings back a lock of the operator's it was set over.
    state.clear_own_lock(now)?;
    Ok(u.clone())
}

/// Everything except the freeze and the passkey: the statement is for this machine, app and
/// env (and `state` is that env's), replaces what is installed now, names these bytes, is
/// fresh and new, no earlier deploy stopped halfway, and the env is not locked unless this
/// is a hotfix.
fn check_deploy(d: &Deploy, settings: &Settings, state: &EnvState, artifact_hash: &str, now: u64) -> Result<(), Refused> {
    let env = settings.env(&d.env)?;
    if state.env() != d.env {
        return refuse(format!("state for {} cannot check a statement for {}", state.env(), d.env));
    }
    if d.host != settings.host {
        return refuse(format!("statement is for host {:?}, this is {:?}", d.host, settings.host));
    }
    if d.app != env.app {
        return refuse(format!("statement is for app {:?}, env {} runs {:?}", d.app, d.env, env.app));
    }
    // A root change waiting for the operator is replaced by a newer approved deploy;
    // the caller records the old one as superseded.
    let phase = state.phase()?;
    if phase.blocks_machine() {
        return refuse(format!("an earlier deploy to {} stopped while {phase:?}; check it by hand first", d.env));
    }
    let current = state.current_hash()?;
    if d.from != current {
        return refuse(format!("statement replaces {}, but {} is installed", d.from.as_deref().unwrap_or("nothing"), current.as_deref().unwrap_or("nothing")));
    }
    if d.artifact != artifact_hash {
        return refuse("the artifact received is not the one the statement names");
    }
    Statement::Deploy(d.clone()).check_fresh(now, state.last_seq()?).map_err(|e| Refused(e.0))?;
    if let Some(l) = state.locked()?
        && l.holds(now)
        && !d.hotfix
    {
        return refuse(format!("env {} is locked (lock {}: {})", d.env, l.seq, l.reason));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey::testkit::{Knobs, ORIGIN, assertion, key, pinned};
    use gshank_statement::parse_time;

    const A: &str = "blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
    const B: &str = "blake3:77d0f9c4987336991c60f3fbab3f311bd0c053906831d7fa9268a127e0448604";

    fn settings(gated: bool) -> Settings {
        let keys = if gated { format!("passkeys = [\"{}\"]\norigin = \"{ORIGIN}\"", pinned(&key(7))) } else { String::new() };
        Settings::parse(&format!("host = \"build1\"\n[env.build1-wiki]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\ngated = {gated}\n{keys}\n")).unwrap()
    }

    fn text(from: &str, seq: u64, hotfix: bool) -> String {
        format!(
            "greenshank-deploy/1\ntarget_seq={seq}\ndeployment=1\nproject=notes\nenv=build1-wiki\nhost=build1\napp=notes\nrelease=v1\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact={A}\nfrom={from}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nlock_override={}\nnonce=33e80f836e5904ba28c5676d6f48d894\n",
            if hotfix { "hotfix" } else { "none" }
        )
    }

    fn now() -> u64 {
        parse_time("2026-11-12T10:05:00Z").unwrap()
    }

    struct Rig {
        _d: tempfile::TempDir,
        settings: Settings,
        state: std::path::PathBuf,
        freeze: std::path::PathBuf,
    }

    impl Rig {
        fn new(gated: bool) -> Rig {
            let d = tempfile::tempdir().unwrap();
            let (state, freeze) = (d.path().join("state"), d.path().join("freeze"));
            std::fs::create_dir(&freeze).unwrap();
            Rig { _d: d, settings: settings(gated), state, freeze }
        }
        fn t(&self) -> Target<'_> {
            Target { settings: &self.settings, state_root: &self.state, freeze_root: &self.freeze }
        }
        fn accept(&self, text: &str, a: Option<&Assertion>, hash: &str, now: u64) -> Result<(Deploy, EnvState), Refused> {
            accept_deploy(&self.t(), text, a, hash, now)
        }
    }

    #[test]
    fn first_deploy_passes_then_the_rules_bite() {
        let r = Rig::new(false);
        assert!(r.accept(&text("none", 1, false), None, B, now()).is_err(), "wrong artifact");
        assert!(r.accept(&text(B, 1, false), None, A, now()).is_err(), "from does not match");
        assert!(r.accept(&text("none", 1, false), None, A, now() + 3600).is_err(), "window closed");
        let (_, st) = r.accept(&text("none", 1, false), None, A, now()).unwrap();
        assert_eq!(st.last_seq().unwrap(), 1, "sequence recorded on acceptance");
        assert!(r.accept(&text("none", 2, false), None, A, now()).is_err(), "lock held by the first");
        st.set_current_hash(A).unwrap();
        st.lock(1, None, "clean run").unwrap();
        drop(st);

        assert!(r.accept(&text(A, 1, false), None, A, now()).is_err(), "replay");
        assert!(r.accept(&text(A, 2, false), None, A, now()).is_err(), "locked");
        let (_, st) = r.accept(&text(A, 2, true), None, A, now()).unwrap();
        st.unlock().unwrap();
        st.set_phase(crate::state::Phase::Installing).unwrap();
        drop(st);
        assert!(r.accept(&text(A, 3, false), None, A, now()).is_err(), "half-done deploy");
    }

    #[test]
    fn a_hand_made_freeze_holds_even_against_a_hotfix() {
        let r = Rig::new(false);
        std::fs::write(r.freeze.join("build1-wiki"), "").unwrap();
        let e = r.accept(&text("none", 1, true), None, A, now()).unwrap_err();
        assert!(e.0.contains("frozen"), "{e}");
        std::fs::remove_file(r.freeze.join("build1-wiki")).unwrap();
        std::fs::write(r.freeze.join("all"), "").unwrap();
        assert!(r.accept(&text("none", 1, true), None, A, now()).is_err());
        std::fs::remove_file(r.freeze.join("all")).unwrap();
        // Any doubt counts as frozen: a folder the receiver can't look into, or none at all.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&r.freeze, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = r.accept(&text("none", 1, true), None, A, now());
        std::fs::set_permissions(&r.freeze, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(unreadable.is_err(), "unreadable freeze folder");
        assert!(frozen(&r.freeze.join("missing"), "build1-wiki"));
        r.accept(&text("none", 1, true), None, A, now()).unwrap();
    }

    #[test]
    fn gated_envs_need_a_matching_passkey_approval() {
        let r = Rig::new(true);
        let t = text("none", 1, false);
        assert!(r.accept(&t, None, A, now()).is_err(), "no approval");
        let other = text("none", 2, false);
        let wrong = assertion(&key(7), &other, Knobs::default());
        assert!(r.accept(&t, Some(&wrong), A, now()).is_err(), "approval of another statement");
        let stranger = assertion(&key(8), &t, Knobs::default());
        assert!(r.accept(&t, Some(&stranger), A, now()).is_err(), "unpinned key");
        // Refusals do not use up the sequence number.
        let good = assertion(&key(7), &t, Knobs::default());
        let (_, st) = r.accept(&t, Some(&good), A, now()).unwrap();
        assert_eq!(st.last_seq().unwrap(), 1);
        drop(st);
        assert!(r.accept(&t, Some(&good), A, now()).is_err(), "the same approval twice");
    }

    fn lock_text(seq: u64, until: &str) -> String {
        format!(
            "greenshank-lock/1\ntarget_seq={seq}\nenv=build1-wiki\nhost=build1\nreason=clean-run period\nuntil={until}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n"
        )
    }

    fn unlock_text(seq: u64, lock_seq: u64) -> String {
        format!(
            "greenshank-unlock/1\ntarget_seq={seq}\nenv=build1-wiki\nhost=build1\nlock_seq={lock_seq}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n"
        )
    }

    #[test]
    fn locks_hold_until_named_unlock_or_they_lapse() {
        let r = Rig::new(false);
        let t = r.t();
        assert!(accept_lock(&t, &lock_text(1, "2026-11-12T10:00:00Z"), None, now()).is_err(), "already lapsed");
        accept_lock(&t, &lock_text(1, "2026-11-12T10:20:00Z"), None, now()).unwrap();
        assert!(r.accept(&text("none", 2, false), None, A, now()).is_err(), "locked");
        // Lapsed by the time of this deploy.
        r.accept(&text("none", 2, false), None, A, parse_time("2026-11-12T10:21:00Z").unwrap()).unwrap();

        accept_lock(&t, &lock_text(3, "2026-11-13T00:00:00Z"), None, now()).unwrap();
        assert!(accept_unlock(&t, &unlock_text(4, 1), None, now()).is_err(), "names an older lock");
        assert!(accept_unlock(&t, &unlock_text(3, 3), None, now()).is_err(), "sequence reused");
        accept_unlock(&t, &unlock_text(5, 3), None, now()).unwrap();
        assert!(accept_unlock(&t, &unlock_text(6, 3), None, now()).is_err(), "nothing to unlock");
        assert!(accept_lock(&t, &text("none", 7, false), None, now()).is_err(), "a deploy is not a lock");
    }

    #[test]
    fn a_lock_never_weakens_the_one_in_place() {
        let r = Rig::new(false);
        let t = r.t();
        // The target's own lock after a bad deploy: no end time.
        EnvState::open(&r.state, "build1-wiki").unwrap().lock(1, None, "unhealthy").unwrap();
        let st = EnvState::open(&r.state, "build1-wiki").unwrap();
        st.use_seq(1).unwrap();
        drop(st);
        let (_, kept) = accept_lock(&t, &lock_text(2, "2026-11-12T10:10:00Z"), None, now()).unwrap();
        assert_eq!(kept, None, "the reply says what is really kept");
        let later = parse_time("2026-11-12T10:20:00Z").unwrap();
        assert!(r.accept(&text("none", 3, false), None, A, later).is_err(), "still locked after the new lock's end");
        let held = EnvState::open(&r.state, "build1-wiki").unwrap().locked().unwrap().unwrap();
        assert_eq!(held.until, None);
        assert!(held.reason.starts_with("unhealthy; also: "), "the reason it was locked for is kept: {}", held.reason);
        // Between two timed locks, the later end wins.
        let r = Rig::new(false);
        let t = r.t();
        accept_lock(&t, &lock_text(1, "2026-11-13T00:00:00Z"), None, now()).unwrap();
        let (_, kept) = accept_lock(&t, &lock_text(2, "2026-11-12T10:20:00Z"), None, now()).unwrap();
        assert_eq!(gshank_statement::format_time(kept.unwrap()), "2026-11-13T00:00:00Z");
    }

    #[test]
    fn gated_locks_and_unlocks_need_the_passkey() {
        let r = Rig::new(true);
        let t = r.t();
        let l = lock_text(1, "2026-11-13T00:00:00Z");
        assert!(accept_lock(&t, &l, None, now()).is_err());
        accept_lock(&t, &l, Some(&assertion(&key(7), &l, Knobs::default())), now()).unwrap();
        let u = unlock_text(2, 1);
        assert!(accept_unlock(&t, &u, Some(&assertion(&key(8), &u, Knobs::default())), now()).is_err());
        accept_unlock(&t, &u, Some(&assertion(&key(7), &u, Knobs::default())), now()).unwrap();
    }

    #[test]
    fn quiet_hours_hold_deploys_but_not_locks() {
        let d = tempfile::tempdir().unwrap();
        let (state, freeze) = (d.path().join("state"), d.path().join("freeze"));
        std::fs::create_dir(&freeze).unwrap();
        let settings = Settings::parse(
            "host = \"build1\"\n[env.build1-wiki]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\ngated = false\nquiet_hours = [\"09:30 UTC - 10:10 UTC\"]\n",
        )
        .unwrap();
        let t = Target { settings: &settings, state_root: &state, freeze_root: &freeze };
        let e = accept_deploy(&t, &text("none", 1, false), None, A, now()).unwrap_err().0;
        assert!(e.contains("quiet hours") && e.contains("10:10"), "{e}");
        // Outside the window the same statement passes.
        let (_, st) = accept_deploy(&t, &text("none", 1, false), None, A, parse_time("2026-11-12T10:15:00Z").unwrap()).unwrap();
        drop(st);
        // A lock is fine in quiet hours: it adds caution, not a change.
        accept_lock(&t, &lock_text(2, "2026-11-12T10:20:00Z"), None, now()).unwrap();
    }

    #[test]
    fn only_one_deploy_runs_per_machine() {
        let d = tempfile::tempdir().unwrap();
        let (state, freeze) = (d.path().join("state"), d.path().join("freeze"));
        std::fs::create_dir(&freeze).unwrap();
        let settings = Settings::parse(
            "host = \"build1\"\n[env.build1-wiki]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\ngated = false\n[env.build1-mon]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"mon\"\ngated = false\n",
        )
        .unwrap();
        let t = Target { settings: &settings, state_root: &state, freeze_root: &freeze };
        // The other env stopped part way: its phase holds the machine.
        let st = EnvState::open(&state, "build1-mon").unwrap();
        st.set_phase(crate::state::Phase::Installing).unwrap();
        drop(st);
        let e = accept_deploy(&t, &text("none", 1, false), None, A, now()).unwrap_err().0;
        assert!(e.contains("build1-mon") && e.contains("only one runs per machine"), "{e}");
        // And while any handle holds the machine-wide lock, nothing opens at all.
        let st = EnvState::open(&state, "build1-mon").unwrap();
        let e = accept_deploy(&t, &text("none", 2, false), None, A, now()).unwrap_err().0;
        assert!(e.contains("another deploy"), "{e}");
        drop(st);
    }

    #[test]
    fn an_unlock_waits_for_a_half_done_deploy_to_be_checked() {
        let r = Rig::new(false);
        let t = r.t();
        accept_lock(&t, &lock_text(1, "2026-11-13T00:00:00Z"), None, now()).unwrap();
        let st = EnvState::open(&r.state, "build1-wiki").unwrap();
        st.set_phase(crate::state::Phase::Checking).unwrap();
        drop(st);
        let e = accept_unlock(&t, &unlock_text(2, 1), None, now()).unwrap_err().0;
        assert!(e.contains("stopped halfway"), "{e}");
        // And an unlock is not a deploy.
        let e = accept_unlock(&t, &text("none", 3, false), None, now()).unwrap_err().0;
        assert!(e.contains("expected an unlock statement"), "{e}");
    }

    #[test]
    fn a_lock_is_allowed_while_frozen_because_it_only_adds_caution() {
        let r = Rig::new(false);
        std::fs::write(r.freeze.join("build1-wiki"), "").unwrap();
        accept_lock(&r.t(), &lock_text(1, "2026-11-13T00:00:00Z"), None, now()).unwrap();
        // ...but the deploy stays frozen.
        assert!(r.accept(&text("none", 2, true), None, A, now()).is_err());
    }

    #[test]
    fn locks_and_unlocks_check_their_host_and_window() {
        let r = Rig::new(false);
        let t = r.t();
        let wrong_host = lock_text(1, "2026-11-13T00:00:00Z").replace("host=build1", "host=web1");
        let e = accept_lock(&t, &wrong_host, None, now()).unwrap_err().0;
        assert!(e.contains("host"), "{e}");
        let too_early = lock_text(1, "2026-11-13T00:00:00Z").replace("not_before=2026-11-12T10:00:00Z", "not_before=2026-11-12T12:00:00Z");
        assert!(accept_lock(&t, &too_early, None, now()).is_err(), "the window starts an hour from now");
        let gone = lock_text(1, "2026-11-13T00:00:00Z").replace("not_after=2026-11-12T10:30:00Z", "not_after=2026-11-12T09:00:00Z");
        assert!(accept_lock(&t, &gone, None, now()).is_err(), "the window is already closed");
        let u_gone = unlock_text(2, 1).replace("not_after=2026-11-12T10:30:00Z", "not_after=2026-11-12T09:00:00Z");
        assert!(accept_unlock(&t, &u_gone, None, now()).is_err());
    }

    #[test]
    fn foreign_statements_are_refused() {
        let r = Rig::new(false);
        let t = text("none", 1, false);
        for bad in [t.replace("host=build1", "host=web1"), t.replace("app=notes", "app=shop"), t.replace("env=build1-wiki", "env=web1")] {
            assert!(r.accept(&bad, None, A, now()).is_err(), "{bad}");
        }
        let lock = "greenshank-lock/1\ntarget_seq=1\nenv=build1-wiki\nhost=build1\nreason=x\nuntil=2026-11-13T00:00:00Z\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
        assert!(r.accept(lock, None, A, now()).is_err(), "a lock is not a deploy");
    }
}
